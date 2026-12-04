//! OpenAI-compatible Hub Model Gateway with per-tenant API keys, monthly token
//! budgets, per-tenant QPM rate limiting, and SQLite analytics storage.
//!
//! Mirrors `src/qwenpaw/hub/model_service/`.

#![forbid(unsafe_code)]

use chrono::Utc;
use qwenpaw_providers::catalog::ProviderManager;
use qwenpaw_providers::types::{ChatModel, ChatRequest, ChatResponse, ModelSlotConfig};
use qwenpaw_types::{QwenPawError, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantKeyRecord {
    pub key_id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub allowed_models: Vec<String>,
    pub qpm_limit: Option<u32>,
    pub monthly_token_budget: Option<u64>,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatewayAnalyticsRow {
    pub id: i64,
    pub request_id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub provider_id: String,
    pub model_id: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub estimated_cost_usd: f64,
    pub latency_ms: u64,
    pub status: String,
    pub period: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BudgetSummary {
    pub tenant_id: String,
    pub period: String,
    pub used_tokens: u64,
    pub token_limit: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub request_count: u64,
    pub total_cost_usd: f64,
}

/// OpenAI-compatible `/v1/chat/completions` JSON response payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatewayChatResponse {
    pub id: String,
    pub object: String,
    pub created: i64,
    pub model: String,
    pub choices: Vec<Value>,
    pub usage: Value,
}

const GATEWAY_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS gateway_tenant_keys (
    key_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    allowed_models_json TEXT NOT NULL DEFAULT '[]',
    qpm_limit INTEGER,
    monthly_token_budget INTEGER,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gateway_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    estimated_cost_usd REAL NOT NULL DEFAULT 0.0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    period TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gateway_requests_tenant_period
    ON gateway_requests(tenant_id, period);
"#;

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn current_period() -> String {
    Utc::now().format("%Y-%m").to_string()
}

fn map_sql_err(err: rusqlite::Error) -> QwenPawError {
    QwenPawError::Storage(format!("ModelGateway SQLite error: {err}"))
}

/// Multi-tenant OpenAI-compatible model gateway with per-tenant keys, QPM
/// sliding-window rate limits, monthly token budgets, and SQLite analytics.
pub struct ModelGateway {
    providers: Arc<ProviderManager>,
    conn: Mutex<Connection>,
    qpm_windows: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl ModelGateway {
    pub fn open(db_path: impl Into<PathBuf>, providers: Arc<ProviderManager>) -> Result<Self> {
        let path = db_path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(&path).map_err(map_sql_err)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(map_sql_err)?;
        conn.execute_batch(GATEWAY_SCHEMA_SQL)
            .map_err(map_sql_err)?;
        Ok(Self {
            providers,
            conn: Mutex::new(conn),
            qpm_windows: Mutex::new(HashMap::new()),
        })
    }

    pub fn in_memory(providers: Arc<ProviderManager>) -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(map_sql_err)?;
        conn.execute_batch(GATEWAY_SCHEMA_SQL)
            .map_err(map_sql_err)?;
        Ok(Self {
            providers,
            conn: Mutex::new(conn),
            qpm_windows: Mutex::new(HashMap::new()),
        })
    }

    pub fn issue_tenant_key(
        &self,
        tenant_id: &str,
        user_id: &str,
        allowed_models: Vec<String>,
        qpm_limit: Option<u32>,
        monthly_token_budget: Option<u64>,
    ) -> Result<(TenantKeyRecord, String)> {
        let key_id = format!("gwk_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let raw_key = format!("sk-qph-{}", Uuid::new_v4().simple());
        let key_hash = sha256_hex(&raw_key);
        let allowed_json = serde_json::to_string(&allowed_models)?;
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO gateway_tenant_keys(
                key_id, tenant_id, user_id, key_hash, allowed_models_json,
                qpm_limit, monthly_token_budget, enabled, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)",
            params![
                key_id,
                tenant_id,
                user_id,
                key_hash,
                allowed_json,
                qpm_limit.map(i64::from),
                monthly_token_budget.map(|b| b as i64),
                now
            ],
        )
        .map_err(map_sql_err)?;

        Ok((
            TenantKeyRecord {
                key_id,
                tenant_id: tenant_id.to_string(),
                user_id: user_id.to_string(),
                allowed_models,
                qpm_limit,
                monthly_token_budget,
                enabled: true,
                created_at: now,
            },
            raw_key,
        ))
    }

    pub fn revoke_tenant_key(&self, key_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn
            .execute(
                "UPDATE gateway_tenant_keys SET enabled = 0 WHERE key_id = ?1",
                params![key_id],
            )
            .map_err(map_sql_err)?;
        if changed == 0 {
            return Err(QwenPawError::NotFound(format!(
                "Gateway key '{key_id}' not found"
            )));
        }
        Ok(())
    }

    pub fn authenticate_key(&self, raw_key: &str) -> Result<TenantKeyRecord> {
        let key = raw_key.strip_prefix("Bearer ").unwrap_or(raw_key).trim();
        let hash = sha256_hex(key);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT key_id, tenant_id, user_id, allowed_models_json, qpm_limit, monthly_token_budget, enabled, created_at
             FROM gateway_tenant_keys WHERE key_hash = ?1 AND enabled = 1",
            params![hash],
            |row| {
                let allowed_str: String = row.get(3)?;
                let allowed_models: Vec<String> =
                    serde_json::from_str(&allowed_str).unwrap_or_default();
                Ok(TenantKeyRecord {
                    key_id: row.get(0)?,
                    tenant_id: row.get(1)?,
                    user_id: row.get(2)?,
                    allowed_models,
                    qpm_limit: row.get::<_, Option<i64>>(4)?.map(|v| v as u32),
                    monthly_token_budget: row.get::<_, Option<i64>>(5)?.map(|v| v as u64),
                    enabled: row.get::<_, i64>(6)? != 0,
                    created_at: row.get(7)?,
                })
            },
        )
        .optional()
        .map_err(map_sql_err)?
        .ok_or_else(|| QwenPawError::Auth("Invalid or revoked gateway API key".to_string()))
    }

    /// Return current month (or explicit `period`) token budget and usage summary.
    pub fn budget_summary(
        &self,
        tenant_id: &str,
        period: Option<&str>,
        token_limit: Option<u64>,
    ) -> Result<BudgetSummary> {
        let period = period.map(str::to_string).unwrap_or_else(current_period);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let (used, req_count, total_cost): (u64, u64, f64) = conn
            .query_row(
                "SELECT COALESCE(SUM(total_tokens), 0), COUNT(*), COALESCE(SUM(estimated_cost_usd), 0.0)
                 FROM gateway_requests WHERE tenant_id = ?1 AND period = ?2 AND status = 'ok'",
                params![tenant_id, period],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?.max(0) as u64,
                        row.get::<_, i64>(1)?.max(0) as u64,
                        row.get::<_, f64>(2)?,
                    ))
                },
            )
            .map_err(map_sql_err)?;
        let remaining_tokens = token_limit.map(|lim| lim.saturating_sub(used));
        Ok(BudgetSummary {
            tenant_id: tenant_id.to_string(),
            period,
            used_tokens: used,
            token_limit,
            remaining_tokens,
            request_count: req_count,
            total_cost_usd: total_cost,
        })
    }

    /// OpenAI-compatible `GET /v1/models` response filtered by tenant allowlist.
    pub fn list_models(&self, raw_key: &str) -> Result<Value> {
        let key = self.authenticate_key(raw_key)?;
        let mut items = Vec::new();
        for prov in self.providers.list_provider_info() {
            if !prov.enabled {
                continue;
            }
            for model in prov
                .extra_models
                .iter()
                .chain(prov.models.iter())
                .chain(prov.discovered_models.iter())
            {
                let fq_id = format!("{}/{}", prov.id, model.id);
                let allowed = key.allowed_models.is_empty()
                    || key
                        .allowed_models
                        .iter()
                        .any(|m| m == &model.id || m == &fq_id);
                if allowed {
                    items.push(json!({
                        "id": fq_id,
                        "object": "model",
                        "owned_by": prov.id,
                    }));
                }
            }
        }
        Ok(json!({"object": "list", "data": items}))
    }

    fn enforce_qpm(&self, key: &TenantKeyRecord) -> Result<()> {
        let Some(limit) = key.qpm_limit else {
            return Ok(());
        };
        if limit == 0 {
            return Ok(());
        }
        let mut guard = self.qpm_windows.lock().unwrap_or_else(|e| e.into_inner());
        let window = guard.entry(key.tenant_id.clone()).or_default();
        let now = Instant::now();
        let span = Duration::from_secs(60);
        while let Some(&front) = window.front() {
            if now.duration_since(front) >= span {
                window.pop_front();
            } else {
                break;
            }
        }
        if window.len() >= limit as usize {
            return Err(QwenPawError::RateLimitExceeded(format!(
                "Tenant '{}' exceeded QPM limit of {limit}",
                key.tenant_id
            )));
        }
        window.push_back(now);
        Ok(())
    }

    fn check_model_allowed(key: &TenantKeyRecord, requested_model: &str) -> Result<()> {
        if key.allowed_models.is_empty() {
            return Ok(());
        }
        let short = requested_model
            .split_once('/')
            .map_or(requested_model, |(_, m)| m);
        let ok = key
            .allowed_models
            .iter()
            .any(|a| a == requested_model || a == short);
        if !ok {
            return Err(QwenPawError::UnauthorizedModelAccess(format!(
                "Tenant '{}' is not permitted to use model '{requested_model}'",
                key.tenant_id
            )));
        }
        Ok(())
    }

    fn enforce_budget(&self, key: &TenantKeyRecord) -> Result<()> {
        let Some(limit) = key.monthly_token_budget else {
            return Ok(());
        };
        let summary = self.budget_summary(&key.tenant_id, None, Some(limit))?;
        if summary.used_tokens >= limit {
            return Err(QwenPawError::ModelQuotaExceeded(format!(
                "Tenant '{}' exhausted monthly token budget ({}/{limit})",
                key.tenant_id, summary.used_tokens
            )));
        }
        Ok(())
    }

    fn resolve_slot(&self, model_spec: &str) -> Result<ModelSlotConfig> {
        if let Some((provider_id, model)) = model_spec.split_once('/') {
            if self.providers.get_provider(provider_id).is_some() {
                return Ok(ModelSlotConfig::new(provider_id, model));
            }
        }
        if let Some(active) = self.providers.active_models().active_llm {
            if active.is_configured() {
                let target_model = if model_spec.is_empty() {
                    active.model
                } else {
                    model_spec.to_string()
                };
                return Ok(ModelSlotConfig::new(active.provider_id, target_model));
            }
        }
        Err(QwenPawError::ModelNotFound(format!(
            "Cannot route gateway model '{model_spec}' (use 'provider_id/model' or activate a default model)"
        )))
    }

    /// Proxy a chat completion request using `ProviderManager` with auth, QPM,
    /// budget checks, and SQLite analytics settlement.
    pub async fn chat_completions(
        &self,
        raw_key: &str,
        req: ChatRequest,
    ) -> Result<GatewayChatResponse> {
        let slot = self.resolve_slot(&req.model)?;
        let model = self.providers.build_chat_model(&slot)?;
        let mut forwarded = req;
        forwarded.model = slot.model;
        self.chat_completions_with_model(raw_key, forwarded, model)
            .await
    }

    /// Execute a chat completion against an explicit [`ChatModel`] (useful for
    /// custom pipelines and deterministic tests) while running the full gateway
    /// admission & analytics ledger.
    pub async fn chat_completions_with_model(
        &self,
        raw_key: &str,
        req: ChatRequest,
        model: Arc<dyn ChatModel>,
    ) -> Result<GatewayChatResponse> {
        let key = self.authenticate_key(raw_key)?;
        Self::check_model_allowed(&key, &req.model)?;
        self.enforce_qpm(&key)?;
        self.enforce_budget(&key)?;

        let started = Instant::now();
        let req_id = format!("chatcmpl-{}", &Uuid::new_v4().simple().to_string()[..16]);
        let period = current_period();

        match model.complete(req).await {
            Ok(resp) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let (pt, ct) = resp
                    .usage
                    .as_ref()
                    .map_or((0, 0), |u| (u.prompt_tokens, u.completion_tokens));
                let total = pt.saturating_add(ct);
                // Conservative baseline cost estimate ($0.002 / 1k tokens) when provider pricing is absent.
                let cost = (total as f64 / 1000.0) * 0.002;
                self.record_request(
                    &req_id,
                    &key,
                    model.provider_id(),
                    model.model_id(),
                    pt,
                    ct,
                    total,
                    cost,
                    latency_ms,
                    "ok",
                    &period,
                )?;
                Ok(to_gateway_chat_response(req_id, resp))
            }
            Err(err) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let _ = self.record_request(
                    &req_id,
                    &key,
                    model.provider_id(),
                    model.model_id(),
                    0,
                    0,
                    0,
                    0.0,
                    latency_ms,
                    "error",
                    &period,
                );
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_request(
        &self,
        request_id: &str,
        key: &TenantKeyRecord,
        provider_id: &str,
        model_id: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        total_tokens: u64,
        estimated_cost_usd: f64,
        latency_ms: u64,
        status: &str,
        period: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO gateway_requests(
                request_id, tenant_id, user_id, provider_id, model_id,
                prompt_tokens, completion_tokens, total_tokens, estimated_cost_usd,
                latency_ms, status, period, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                request_id,
                key.tenant_id,
                key.user_id,
                provider_id,
                model_id,
                prompt_tokens as i64,
                completion_tokens as i64,
                total_tokens as i64,
                estimated_cost_usd,
                latency_ms as i64,
                status,
                period,
                now
            ],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    pub fn query_analytics(
        &self,
        tenant_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<GatewayAnalyticsRow>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let map_row = |row: &rusqlite::Row<'_>| {
            Ok(GatewayAnalyticsRow {
                id: row.get(0)?,
                request_id: row.get(1)?,
                tenant_id: row.get(2)?,
                user_id: row.get(3)?,
                provider_id: row.get(4)?,
                model_id: row.get(5)?,
                prompt_tokens: row.get::<_, i64>(6)?.max(0) as u64,
                completion_tokens: row.get::<_, i64>(7)?.max(0) as u64,
                total_tokens: row.get::<_, i64>(8)?.max(0) as u64,
                estimated_cost_usd: row.get(9)?,
                latency_ms: row.get::<_, i64>(10)?.max(0) as u64,
                status: row.get(11)?,
                period: row.get(12)?,
                created_at: row.get(13)?,
            })
        };
        let mut out = Vec::new();
        if let Some(t) = tenant_id {
            let mut stmt = conn
                .prepare(
                    "SELECT id, request_id, tenant_id, user_id, provider_id, model_id,
                            prompt_tokens, completion_tokens, total_tokens, estimated_cost_usd,
                            latency_ms, status, period, created_at
                     FROM gateway_requests WHERE tenant_id = ?1 ORDER BY id DESC LIMIT ?2",
                )
                .map_err(map_sql_err)?;
            for r in stmt
                .query_map(params![t, limit as i64], map_row)
                .map_err(map_sql_err)?
            {
                out.push(r.map_err(map_sql_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, request_id, tenant_id, user_id, provider_id, model_id,
                            prompt_tokens, completion_tokens, total_tokens, estimated_cost_usd,
                            latency_ms, status, period, created_at
                     FROM gateway_requests ORDER BY id DESC LIMIT ?1",
                )
                .map_err(map_sql_err)?;
            for r in stmt
                .query_map(params![limit as i64], map_row)
                .map_err(map_sql_err)?
            {
                out.push(r.map_err(map_sql_err)?);
            }
        }
        Ok(out)
    }
}

fn to_gateway_chat_response(id: String, resp: ChatResponse) -> GatewayChatResponse {
    let mut msg = json!({
        "role": "assistant",
        "content": resp.content,
    });
    if let Some(ref thinking) = resp.thinking {
        msg["reasoning_content"] = json!(thinking);
    }
    if !resp.tool_calls.is_empty() {
        let calls: Vec<Value> = resp
            .tool_calls
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "type": "function",
                    "function": {"name": c.name, "arguments": c.arguments}
                })
            })
            .collect();
        msg["tool_calls"] = Value::Array(calls);
    }
    let finish_str = serde_json::to_value(resp.finish_reason)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "stop".to_string());
    let (pt, ct) = resp
        .usage
        .as_ref()
        .map_or((0, 0), |u| (u.prompt_tokens, u.completion_tokens));
    GatewayChatResponse {
        id: resp.id.unwrap_or(id),
        object: "chat.completion".to_string(),
        created: Utc::now().timestamp(),
        model: resp.model,
        choices: vec![json!({
            "index": 0,
            "message": msg,
            "finish_reason": finish_str,
        })],
        usage: json!({
            "prompt_tokens": pt,
            "completion_tokens": ct,
            "total_tokens": pt.saturating_add(ct),
        }),
    }
}

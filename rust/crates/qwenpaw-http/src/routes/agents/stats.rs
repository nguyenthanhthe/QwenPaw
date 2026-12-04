//! Agent statistics and token-usage query routes (`/api/agent-stats*`, `/api/token-usage*`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use chrono::{Duration as ChronoDuration, Local, NaiveDate};
use qwenpaw_agent::Workspace;
use qwenpaw_storage::{
    AgentStatsStore, ChannelStats, ChatRepository, LlmToolDaily, TokenUsageManager,
};
use qwenpaw_types::{
    Message, MessageType, Role, TokenUsageByModel, TokenUsageRecord, TokenUsageStats,
    TokenUsageSummary, TURN_USAGE_META_KEY,
};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ApiResult;
use crate::json::CompactJson;
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace, AppState};

// ---------------------------------------------------------------------------
// Query & Response DTOs (exact Python field parity & field order)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct DateRangeQuery {
    #[serde(default)]
    pub start_date: Option<String>,
    #[serde(default)]
    pub end_date: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct TokenUsageQuery {
    #[serde(default)]
    pub start_date: Option<String>,
    #[serde(default)]
    pub end_date: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DailyStatsView {
    pub date: String,
    pub chats: u64,
    pub active_sessions: u64,
    pub user_messages: u64,
    pub assistant_messages: u64,
    pub total_messages: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub llm_calls: u64,
    pub tool_calls: u64,
    pub agent_prompt_tokens: u64,
    pub agent_completion_tokens: u64,
    pub agent_llm_calls: u64,
    pub agent_cache_read_tokens: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AgentStatsSummaryView {
    pub total_active_sessions: u64,
    pub total_messages: u64,
    pub total_user_messages: u64,
    pub total_assistant_messages: u64,
    pub total_prompt_tokens: u64,
    pub total_completion_tokens: u64,
    pub total_llm_calls: u64,
    pub total_tool_calls: u64,
    pub by_date: Vec<DailyStatsView>,
    pub channel_stats: Vec<ChannelStats>,
    pub start_date: String,
    pub end_date: String,
    pub agent_prompt_tokens: u64,
    pub agent_completion_tokens: u64,
    pub agent_llm_calls: u64,
    pub agent_cache_read_tokens: u64,
    pub agent_cache_eligible_input_tokens: u64,
    pub agent_cache_hit_rate: Option<f64>,
}

// ---------------------------------------------------------------------------
// Date Helpers
// ---------------------------------------------------------------------------

fn parse_date(raw: Option<&str>) -> Option<NaiveDate> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()
}

fn resolved_date_range(start_raw: Option<&str>, end_raw: Option<&str>) -> (NaiveDate, NaiveDate) {
    let end_d = parse_date(end_raw).unwrap_or_else(|| Local::now().date_naive());
    let start_d = parse_date(start_raw).unwrap_or_else(|| end_d - ChronoDuration::days(30));
    if start_d > end_d {
        (end_d, start_d)
    } else {
        (start_d, end_d)
    }
}

fn iter_days(start_d: NaiveDate, end_d: NaiveDate) -> Vec<String> {
    let span = (end_d - start_d).num_days().max(0) as usize + 1;
    let mut out = Vec::with_capacity(span);
    let mut cur = start_d;
    while cur <= end_d {
        out.push(cur.format("%Y-%m-%d").to_string());
        cur += ChronoDuration::days(1);
    }
    out
}

// ---------------------------------------------------------------------------
// Stats Computation Helpers
// ---------------------------------------------------------------------------

struct ChannelAccum {
    session_count: u64,
    user_messages: u64,
    assistant_messages: u64,
    total_messages: u64,
}

struct ExtractedTurnUsage {
    prompt_tokens: u64,
    completion_tokens: u64,
    cache: Option<(u64, u64)>,
}

fn extract_turn_usage_from_message(msg: &Message) -> Option<ExtractedTurnUsage> {
    let meta = msg.metadata.as_ref()?;
    let turn_meta = meta
        .get(TURN_USAGE_META_KEY)
        .or_else(|| {
            meta.get("metadata")
                .and_then(Value::as_object)
                .and_then(|m| m.get(TURN_USAGE_META_KEY))
        })?
        .as_object()?;
    let usage = turn_meta.get("usage")?.as_object()?;
    let pt = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ct = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache = if usage
        .get("cache_observed")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let cr = usage
            .get("cache_read_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let ce = usage
            .get("cache_eligible_input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if ce > 0 {
            Some((cr, ce))
        } else {
            None
        }
    } else {
        None
    };
    if pt == 0 && ct == 0 && cache.is_none() {
        None
    } else {
        Some(ExtractedTurnUsage {
            prompt_tokens: pt,
            completion_tokens: ct,
            cache,
        })
    }
}

fn count_message_tool_calls(msg: &Message) -> u64 {
    if msg.r#type == MessageType::PluginCall {
        return 1;
    }
    let mut count = 0u64;
    for block in &msg.content {
        if let qwenpaw_types::ContentBlock::Unknown(val) = block {
            if let Some(t) = val.get("type").and_then(Value::as_str) {
                if matches!(t, "tool_use" | "tool_call") {
                    count += 1;
                }
            }
        }
    }
    count
}

#[derive(Default)]
struct TranscriptMetrics {
    total_active_sessions: u64,
    total_tool_calls: u64,
    agent_prompt_tokens: u64,
    agent_completion_tokens: u64,
    agent_llm_calls: u64,
    agent_cache_read_tokens: u64,
    agent_cache_eligible_input_tokens: u64,
    active_sessions_by_date: BTreeMap<String, HashSet<String>>,
    channel_stats: BTreeMap<String, ChannelAccum>,
    cache_read_by_date: BTreeMap<String, u64>,
}

fn collect_transcript_metrics(
    transcripts_db: &Path,
    start_str: &str,
    end_str: &str,
    daily: &mut BTreeMap<String, DailyStatsView>,
) -> TranscriptMetrics {
    let mut out = TranscriptMetrics::default();
    if !transcripts_db.is_file() {
        return out;
    }
    let Ok(conn) = Connection::open_with_flags(transcripts_db, OpenFlags::SQLITE_OPEN_READ_ONLY)
    else {
        return out;
    };
    let _ = conn.busy_timeout(Duration::from_secs(3));

    let mut session_channels: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT session_id, channel FROM transcript_sessions") {
        if let Ok(rows) =
            stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        {
            for row in rows.flatten() {
                session_channels.insert(row.0, row.1);
            }
        }
    }

    let Ok(mut msg_stmt) = conn.prepare(
        "SELECT session_id, payload_json, created_at \
         FROM transcript_message_payloads \
         WHERE superseded_at IS NULL \
         ORDER BY session_id, turn_id, ordinal",
    ) else {
        return out;
    };
    let Ok(rows) = msg_stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    }) else {
        return out;
    };

    let mut sessions_with_msgs: HashSet<String> = HashSet::new();
    let mut sessions_by_channel_counted: HashSet<(String, String)> = HashSet::new();

    for row in rows.flatten() {
        let (session_id, payload_json, row_created_at) = row;
        let Ok(msg) = serde_json::from_str::<Message>(&payload_json) else {
            continue;
        };
        let ts_str = msg
            .extra
            .get("created_at")
            .or_else(|| msg.extra.get("timestamp"))
            .and_then(Value::as_str)
            .unwrap_or(&row_created_at);
        let date_str: String = ts_str.chars().take(10).collect();
        if date_str.len() < 10 || date_str.as_str() < start_str || date_str.as_str() > end_str {
            continue;
        }
        let Some(ds) = daily.get_mut(&date_str) else {
            continue;
        };

        let channel = session_channels
            .get(&session_id)
            .cloned()
            .unwrap_or_else(|| "console".to_string());
        let ch = out
            .channel_stats
            .entry(channel.clone())
            .or_insert(ChannelAccum {
                session_count: 0,
                user_messages: 0,
                assistant_messages: 0,
                total_messages: 0,
            });
        if sessions_by_channel_counted.insert((channel, session_id.clone())) {
            ch.session_count += 1;
        }
        sessions_with_msgs.insert(session_id.clone());
        out.active_sessions_by_date
            .entry(date_str.clone())
            .or_default()
            .insert(session_id);

        match msg.role {
            Some(Role::User) => {
                ds.user_messages += 1;
                ds.total_messages += 1;
                ch.user_messages += 1;
                ch.total_messages += 1;
            }
            Some(Role::Assistant) => {
                ds.assistant_messages += 1;
                ds.total_messages += 1;
                ch.assistant_messages += 1;
                ch.total_messages += 1;

                if let Some(usage) = extract_turn_usage_from_message(&msg) {
                    out.agent_prompt_tokens += usage.prompt_tokens;
                    out.agent_completion_tokens += usage.completion_tokens;
                    out.agent_llm_calls += 1;
                    ds.agent_prompt_tokens += usage.prompt_tokens;
                    ds.agent_completion_tokens += usage.completion_tokens;
                    ds.agent_llm_calls += 1;
                    if let Some((cr, ce)) = usage.cache {
                        out.agent_cache_read_tokens += cr;
                        out.agent_cache_eligible_input_tokens += ce;
                        *out.cache_read_by_date.entry(date_str.clone()).or_default() += cr;
                        ds.agent_cache_read_tokens += cr;
                    }
                }
            }
            _ => {}
        }

        let tc = count_message_tool_calls(&msg);
        if tc > 0 {
            ds.tool_calls += tc;
            out.total_tool_calls += tc;
        }
    }

    out.total_active_sessions = sessions_with_msgs.len() as u64;
    out
}

async fn compute_workspace_summary(
    state: Option<&AppState>,
    ws_dir: &Path,
    transcripts_db: &Path,
    start_d: NaiveDate,
    end_d: NaiveDate,
    include_token_overlay: bool,
) -> ApiResult<AgentStatsSummaryView> {
    let start_str = start_d.format("%Y-%m-%d").to_string();
    let end_str = end_d.format("%Y-%m-%d").to_string();

    let mut daily_map: BTreeMap<String, DailyStatsView> = BTreeMap::new();
    for day in iter_days(start_d, end_d) {
        daily_map.insert(
            day.clone(),
            DailyStatsView {
                date: day,
                ..DailyStatsView::default()
            },
        );
    }

    let chats_path = ws_dir.join("chats.json");
    if chats_path.is_file() {
        let repo = qwenpaw_storage::JsonChatRepository::new(chats_path);
        if let Ok(chats) = repo.list_chats().await {
            for chat in chats {
                let day = chat.created_at.date_naive().format("%Y-%m-%d").to_string();
                if let Some(ds) = daily_map.get_mut(&day) {
                    ds.chats += 1;
                }
            }
        }
    }

    let mut tm = collect_transcript_metrics(transcripts_db, &start_str, &end_str, &mut daily_map);

    // Incorporate any direct AgentStatsStore counters recorded without transcript turn metadata
    let agent_stats_store = AgentStatsStore::new(ws_dir.join("agent_stats.json"));
    if let Ok(lt_rows) =
        agent_stats_store.get_global_llm_tool_by_date(Some(&start_str), Some(&end_str))
    {
        for lt in lt_rows {
            if let Some(ds) = daily_map.get_mut(&lt.date) {
                if ds.agent_llm_calls == 0 && lt.agent_llm_calls > 0 {
                    ds.agent_llm_calls = lt.agent_llm_calls;
                    tm.agent_llm_calls += lt.agent_llm_calls;
                }
                if ds.tool_calls == 0 && lt.tool_calls > 0 {
                    ds.tool_calls = lt.tool_calls;
                    tm.total_tool_calls += lt.tool_calls;
                }
            }
        }
    }

    for (day, set) in &tm.active_sessions_by_date {
        if let Some(ds) = daily_map.get_mut(day) {
            ds.active_sessions = set.len() as u64;
        }
    }

    let mut total_prompt_tokens = 0u64;
    let mut total_completion_tokens = 0u64;
    let mut total_llm_calls = 0u64;

    if include_token_overlay {
        let overlay = collect_merged_token_summary(
            state,
            Some(ws_dir),
            Some(&start_str),
            Some(&end_str),
            None,
            None,
        )?;
        total_prompt_tokens = overlay.total_prompt_tokens;
        total_completion_tokens = overlay.total_completion_tokens;
        total_llm_calls = overlay.total_calls;
        for (day, ts) in overlay.by_date {
            if let Some(ds) = daily_map.get_mut(&day) {
                ds.prompt_tokens = ts.prompt_tokens;
                ds.completion_tokens = ts.completion_tokens;
                ds.llm_calls = ts.call_count;
            }
        }
    }

    let by_date: Vec<DailyStatsView> = daily_map.into_values().collect();
    let total_user_messages: u64 = by_date.iter().map(|d| d.user_messages).sum();
    let total_assistant_messages: u64 = by_date.iter().map(|d| d.assistant_messages).sum();
    let total_messages = total_user_messages + total_assistant_messages;

    let channel_stats: Vec<ChannelStats> = tm
        .channel_stats
        .into_iter()
        .map(|(channel, acc)| ChannelStats {
            channel,
            session_count: acc.session_count,
            user_messages: acc.user_messages,
            assistant_messages: acc.assistant_messages,
            total_messages: acc.total_messages,
        })
        .collect();

    let agent_cache_hit_rate = if tm.agent_cache_eligible_input_tokens > 0 {
        Some(
            tm.agent_cache_read_tokens as f64 / tm.agent_cache_eligible_input_tokens as f64 * 100.0,
        )
    } else {
        None
    };

    Ok(AgentStatsSummaryView {
        total_active_sessions: tm.total_active_sessions,
        total_messages,
        total_user_messages,
        total_assistant_messages,
        total_prompt_tokens,
        total_completion_tokens,
        total_llm_calls,
        total_tool_calls: tm.total_tool_calls,
        by_date,
        channel_stats,
        start_date: start_str,
        end_date: end_str,
        agent_prompt_tokens: tm.agent_prompt_tokens,
        agent_completion_tokens: tm.agent_completion_tokens,
        agent_llm_calls: tm.agent_llm_calls,
        agent_cache_read_tokens: tm.agent_cache_read_tokens,
        agent_cache_eligible_input_tokens: tm.agent_cache_eligible_input_tokens,
        agent_cache_hit_rate,
    })
}

fn collect_all_token_details(
    state: &AppState,
    ws_override: Option<&Path>,
    start_str: Option<&str>,
    end_str: Option<&str>,
    model: Option<&str>,
    provider: Option<&str>,
) -> ApiResult<Vec<TokenUsageRecord>> {
    let mut records = state
        .token_usage
        .get_details(start_str, end_str, model, provider, None)?;

    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    seen_paths.insert(state.working_dir.join("token_usage.json"));

    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    if let Some(ws_dir) = ws_override {
        candidate_dirs.push(ws_dir.to_path_buf());
    } else if let Ok(cfg) = state.config_store.load_config() {
        for p in cfg.agents.profiles.values() {
            candidate_dirs.push(PathBuf::from(&p.workspace_dir));
        }
    }

    for dir in candidate_dirs {
        let p = dir.join("token_usage.json");
        if p.is_file() && seen_paths.insert(p.clone()) {
            let mgr = TokenUsageManager::new(p);
            if let Ok(extra) = mgr.get_details(start_str, end_str, model, provider, None) {
                records.extend(extra);
            }
        }
    }

    records.sort_by(|a, b| {
        a.date
            .cmp(&b.date)
            .then_with(|| a.provider_id.cmp(&b.provider_id))
            .then_with(|| a.model.cmp(&b.model))
    });
    Ok(records)
}

fn collect_merged_token_summary(
    state: Option<&AppState>,
    ws_override: Option<&Path>,
    start_str: Option<&str>,
    end_str: Option<&str>,
    model: Option<&str>,
    provider: Option<&str>,
) -> ApiResult<TokenUsageSummary> {
    let records = match state {
        Some(st) => {
            collect_all_token_details(st, ws_override, start_str, end_str, model, provider)?
        }
        None => Vec::new(),
    };

    let mut summary = TokenUsageSummary::default();
    let mut by_model: BTreeMap<String, TokenUsageByModel> = BTreeMap::new();
    let mut by_date: BTreeMap<String, TokenUsageStats> = BTreeMap::new();

    for rec in &records {
        summary.total_prompt_tokens = summary
            .total_prompt_tokens
            .saturating_add(rec.prompt_tokens);
        summary.total_completion_tokens = summary
            .total_completion_tokens
            .saturating_add(rec.completion_tokens);
        summary.total_cache_read_tokens = summary
            .total_cache_read_tokens
            .saturating_add(rec.cache_read_tokens);
        summary.total_cache_write_tokens = summary
            .total_cache_write_tokens
            .saturating_add(rec.cache_write_tokens);
        summary.total_cache_eligible_input_tokens = summary
            .total_cache_eligible_input_tokens
            .saturating_add(rec.cache_eligible_input_tokens);
        summary.cache_observed_calls = summary
            .cache_observed_calls
            .saturating_add(rec.cache_observed_calls);
        summary.total_calls = summary.total_calls.saturating_add(rec.call_count);

        let model_key = format!("{}:{}", rec.provider_id, rec.model);
        let entry = by_model
            .entry(model_key)
            .or_insert_with(|| TokenUsageByModel {
                provider_id: rec.provider_id.clone(),
                model: rec.model.clone(),
                ..TokenUsageByModel::default()
            });
        entry.prompt_tokens = entry.prompt_tokens.saturating_add(rec.prompt_tokens);
        entry.completion_tokens = entry
            .completion_tokens
            .saturating_add(rec.completion_tokens);
        entry.cache_read_tokens = entry
            .cache_read_tokens
            .saturating_add(rec.cache_read_tokens);
        entry.cache_write_tokens = entry
            .cache_write_tokens
            .saturating_add(rec.cache_write_tokens);
        entry.cache_eligible_input_tokens = entry
            .cache_eligible_input_tokens
            .saturating_add(rec.cache_eligible_input_tokens);
        entry.cache_observed_calls = entry
            .cache_observed_calls
            .saturating_add(rec.cache_observed_calls);
        entry.call_count = entry.call_count.saturating_add(rec.call_count);

        by_date
            .entry(rec.date.clone())
            .or_default()
            .add_assign(&rec.stats());
    }

    summary.cache_hit_rate = if summary.total_cache_eligible_input_tokens > 0 {
        Some(
            summary.total_cache_read_tokens as f64
                / summary.total_cache_eligible_input_tokens as f64,
        )
    } else {
        None
    };
    summary.by_model = by_model;
    summary.by_date = by_date;
    Ok(summary)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /api/agent-stats`
pub async fn get_agent_statistics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestAgentContext>,
    Query(q): Query<DateRangeQuery>,
) -> ApiResult<CompactJson<AgentStatsSummaryView>> {
    let (start_d, end_d) = resolved_date_range(q.start_date.as_deref(), q.end_date.as_deref());
    let ws: Arc<Workspace> =
        resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let summary = compute_workspace_summary(
        Some(&state),
        &ws.workspace_dir,
        ws.transcript_store.path(),
        start_d,
        end_d,
        true,
    )
    .await?;
    Ok(CompactJson(summary))
}

/// `GET /api/agent-stats/llm-tool-trend`
pub async fn get_global_llm_tool_trend(
    State(state): State<Arc<AppState>>,
    Query(q): Query<DateRangeQuery>,
) -> ApiResult<CompactJson<Vec<LlmToolDaily>>> {
    let (mut start_d, end_d) = resolved_date_range(q.start_date.as_deref(), q.end_date.as_deref());
    if (end_d - start_d).num_days() + 1 > 365 {
        start_d = end_d - ChronoDuration::days(364);
    }

    let mut totals: BTreeMap<String, LlmToolDaily> = BTreeMap::new();
    for day in iter_days(start_d, end_d) {
        totals.insert(
            day.clone(),
            LlmToolDaily {
                date: day,
                agent_llm_calls: 0,
                tool_calls: 0,
            },
        );
    }

    let cfg = state.config_store.load_config()?;
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    for profile in cfg.agents.profiles.values() {
        let p = PathBuf::from(&profile.workspace_dir);
        let key = std::fs::canonicalize(&p).unwrap_or(p.clone());
        if !seen_dirs.insert(key) {
            continue;
        }
        let db = p.join("transcripts.db");
        let summary = compute_workspace_summary(None, &p, &db, start_d, end_d, false).await?;
        for ds in summary.by_date {
            if let Some(entry) = totals.get_mut(&ds.date) {
                entry.agent_llm_calls = entry.agent_llm_calls.saturating_add(ds.agent_llm_calls);
                entry.tool_calls = entry.tool_calls.saturating_add(ds.tool_calls);
            }
        }
    }

    Ok(CompactJson(totals.into_values().collect()))
}

/// `GET /api/token-usage`
pub async fn get_token_usage(
    State(state): State<Arc<AppState>>,
    Query(q): Query<TokenUsageQuery>,
) -> ApiResult<CompactJson<TokenUsageSummary>> {
    let (start_d, end_d) = resolved_date_range(q.start_date.as_deref(), q.end_date.as_deref());
    let start_str = start_d.format("%Y-%m-%d").to_string();
    let end_str = end_d.format("%Y-%m-%d").to_string();
    let summary = collect_merged_token_summary(
        Some(&state),
        None,
        Some(&start_str),
        Some(&end_str),
        q.model.as_deref(),
        q.provider.as_deref(),
    )?;
    Ok(CompactJson(summary))
}

/// `GET /api/token-usage/details`
pub async fn get_token_usage_details(
    State(state): State<Arc<AppState>>,
    Query(q): Query<TokenUsageQuery>,
) -> ApiResult<CompactJson<Vec<TokenUsageRecord>>> {
    let (start_d, end_d) = resolved_date_range(q.start_date.as_deref(), q.end_date.as_deref());
    let start_str = start_d.format("%Y-%m-%d").to_string();
    let end_str = end_d.format("%Y-%m-%d").to_string();
    let records = collect_all_token_details(
        &state,
        None,
        Some(&start_str),
        Some(&end_str),
        q.model.as_deref(),
        q.provider.as_deref(),
    )?;
    Ok(CompactJson(records))
}

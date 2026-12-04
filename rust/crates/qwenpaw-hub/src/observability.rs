//! Batched Langfuse / OTLP HTTP trace & generation exporter.
//!
//! Mirrors `src/qwenpaw/observability/langfuse.py` using pure-Rust `reqwest`.

#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chrono::{DateTime, Utc};
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::http::trust_env_for_url;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::sync::Mutex;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservabilityConfig {
    pub enabled: bool,
    pub host: String,
    pub public_key: String,
    pub secret_key: String,
    pub batch_size: usize,
    pub flush_timeout_secs: u64,
    pub environment: Option<String>,
    pub release: Option<String>,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: "https://cloud.langfuse.com".to_string(),
            public_key: String::new(),
            secret_key: String::new(),
            batch_size: 20,
            flush_timeout_secs: 10,
            environment: None,
            release: None,
        }
    }
}

impl ObservabilityConfig {
    /// Load Langfuse credentials and endpoint from standard environment variables.
    pub fn from_env() -> Self {
        let host = env::var("LANGFUSE_HOST")
            .or_else(|_| env::var("LANGFUSE_BASE_URL"))
            .unwrap_or_else(|_| "https://cloud.langfuse.com".to_string());
        let public_key = env::var("LANGFUSE_PUBLIC_KEY").unwrap_or_default();
        let secret_key = env::var("LANGFUSE_SECRET_KEY").unwrap_or_default();
        let enabled = !public_key.is_empty() && !secret_key.is_empty();
        Self {
            enabled,
            host,
            public_key,
            secret_key,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IngestionEventKind {
    TraceCreate,
    SpanCreate,
    GenerationCreate,
}

impl IngestionEventKind {
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::TraceCreate => "trace-create",
            Self::SpanCreate => "span-create",
            Self::GenerationCreate => "generation-create",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceObservation {
    pub id: String,
    pub trace_id: String,
    pub kind: IngestionEventKind,
    pub name: String,
    #[serde(default)]
    pub parent_observation_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub input: Option<Value>,
    #[serde(default)]
    pub output: Option<Value>,
    #[serde(default)]
    pub usage: Option<Value>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub status_message: Option<String>,
    pub start_time: DateTime<Utc>,
    #[serde(default)]
    pub end_time: Option<DateTime<Utc>>,
}

impl TraceObservation {
    pub fn new_trace(trace_id: impl Into<String>, name: impl Into<String>) -> Self {
        let tid = trace_id.into();
        Self {
            id: tid.clone(),
            trace_id: tid,
            kind: IngestionEventKind::TraceCreate,
            name: name.into(),
            parent_observation_id: None,
            model: None,
            input: None,
            output: None,
            usage: None,
            metadata: BTreeMap::new(),
            level: None,
            status_message: None,
            start_time: Utc::now(),
            end_time: None,
        }
    }

    pub fn new_generation(
        trace_id: impl Into<String>,
        name: impl Into<String>,
        model: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            trace_id: trace_id.into(),
            kind: IngestionEventKind::GenerationCreate,
            name: name.into(),
            parent_observation_id: None,
            model: Some(model.into()),
            input: None,
            output: None,
            usage: None,
            metadata: BTreeMap::new(),
            level: None,
            status_message: None,
            start_time: Utc::now(),
            end_time: Some(Utc::now()),
        }
    }

    fn to_langfuse_event(&self) -> Value {
        let mut body = serde_json::Map::new();
        body.insert("id".to_string(), json!(self.id));
        body.insert("traceId".to_string(), json!(self.trace_id));
        body.insert("name".to_string(), json!(self.name));
        body.insert("startTime".to_string(), json!(self.start_time.to_rfc3339()));
        if let Some(ref p) = self.parent_observation_id {
            body.insert("parentObservationId".to_string(), json!(p));
        }
        if let Some(ref m) = self.model {
            body.insert("model".to_string(), json!(m));
        }
        if let Some(ref inp) = self.input {
            body.insert("input".to_string(), inp.clone());
        }
        if let Some(ref out) = self.output {
            body.insert("output".to_string(), out.clone());
        }
        if let Some(ref u) = self.usage {
            body.insert("usage".to_string(), u.clone());
        }
        if !self.metadata.is_empty() {
            body.insert("metadata".to_string(), json!(self.metadata));
        }
        if let Some(ref lvl) = self.level {
            body.insert("level".to_string(), json!(lvl));
        }
        if let Some(ref msg) = self.status_message {
            body.insert("statusMessage".to_string(), json!(msg));
        }
        if let Some(end) = self.end_time {
            body.insert("endTime".to_string(), json!(end.to_rfc3339()));
        }

        json!({
            "id": Uuid::new_v4().to_string(),
            "type": self.kind.as_wire_str(),
            "timestamp": Utc::now().to_rfc3339(),
            "body": Value::Object(body),
        })
    }
}

/// Batched HTTP ingestion exporter targeting Langfuse (`/api/public/ingestion`).
pub struct LangfuseExporter {
    config: ObservabilityConfig,
    client: Client,
    queue: Mutex<Vec<TraceObservation>>,
}

impl LangfuseExporter {
    pub fn new(config: ObservabilityConfig) -> Result<Self> {
        let mut builder =
            Client::builder().timeout(Duration::from_secs(config.flush_timeout_secs.max(1)));
        if !trust_env_for_url(&config.host).unwrap_or(true) {
            builder = builder.no_proxy();
        }
        let client = builder.build().map_err(|e| {
            QwenPawError::ExternalService(format!("Failed to build Langfuse HTTP client: {e}"))
        })?;
        Ok(Self {
            config,
            client,
            queue: Mutex::new(Vec::new()),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
            && !self.config.public_key.is_empty()
            && !self.config.secret_key.is_empty()
    }

    pub fn pending_count(&self) -> usize {
        self.queue.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Enqueue an observation; auto-flushes when batch size threshold is reached.
    pub async fn record(&self, obs: TraceObservation) -> Result<usize> {
        if !self.is_enabled() {
            return Ok(0);
        }
        let should_flush = {
            let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.push(obs);
            q.len() >= self.config.batch_size.max(1)
        };
        if should_flush {
            self.flush().await
        } else {
            Ok(0)
        }
    }

    /// Flush all queued observations to `{host}/api/public/ingestion`.
    pub async fn flush(&self) -> Result<usize> {
        if !self.is_enabled() {
            return Ok(0);
        }
        let batch: Vec<TraceObservation> = {
            let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *q)
        };
        if batch.is_empty() {
            return Ok(0);
        }
        let count = batch.len();
        let events: Vec<Value> = batch
            .iter()
            .map(TraceObservation::to_langfuse_event)
            .collect();
        let payload = json!({
            "batch": events,
            "metadata": {
                "environment": self.config.environment,
                "release": self.config.release,
            }
        });
        let creds = BASE64_STANDARD.encode(format!(
            "{}:{}",
            self.config.public_key, self.config.secret_key
        ));
        let url = format!(
            "{}/api/public/ingestion",
            self.config.host.trim_end_matches('/')
        );
        let resp = self
            .client
            .post(&url)
            .header("Authorization", format!("Basic {creds}"))
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                // Re-queue on transport error so caller can retry.
                let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                let mut restored = batch;
                restored.append(&mut *q);
                *q = restored;
                QwenPawError::ExternalService(format!("Langfuse ingestion failed: {e}"))
            })?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let body = resp.text().await.unwrap_or_default();
            return Err(QwenPawError::ExternalService(format!(
                "Langfuse ingestion returned HTTP {status}: {body}"
            )));
        }
        Ok(count)
    }
}

//! OpenAI-compatible `/embeddings` and `/rerank` HTTP clients.

#![forbid(unsafe_code)]

use crate::types::{EmbeddingModel, RerankerModel};
use crate::wire::sse::{build_http_client, map_http_status_error, map_reqwest_error};
use async_trait::async_trait;
use qwenpaw_types::{QwenPawError, Result};
use reqwest::Client;
use serde_json::{json, Value};

/// OpenAI-compatible `/embeddings` client implementing [`EmbeddingModel`].
#[derive(Clone)]
pub struct OpenAiEmbeddingClient {
    model_id: String,
    base_url: String,
    api_key: String,
    client: Client,
}

impl OpenAiEmbeddingClient {
    pub fn new(
        model_id: impl Into<String>,
        base_url: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Result<Self> {
        let base_url = base_url.into();
        let client = build_http_client(&base_url, 120)?;
        Ok(Self {
            model_id: model_id.into(),
            base_url,
            api_key: api_key.into(),
            client,
        })
    }

    fn endpoint_url(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        if base.ends_with("/embeddings") {
            base.to_string()
        } else {
            format!("{base}/embeddings")
        }
    }
}

#[async_trait]
impl EmbeddingModel for OpenAiEmbeddingClient {
    async fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        let body = json!({
            "model": self.model_id,
            "input": texts,
        });
        let mut builder = self.client.post(self.endpoint_url()).json(&body);
        if !self.api_key.is_empty() {
            builder = builder.bearer_auth(&self.api_key);
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| map_reqwest_error(e, &self.model_id))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| map_reqwest_error(e, &self.model_id))?;
        if !(200..300).contains(&status) {
            return Err(map_http_status_error(status, &text, &self.model_id));
        }

        let payload: Value = serde_json::from_str(&text)?;
        let items = payload
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                QwenPawError::ModelExecution("Embeddings response missing 'data' array".to_string())
            })?;

        let mut indexed: Vec<(usize, Vec<f32>)> = Vec::with_capacity(items.len());
        for (fallback_idx, item) in items.iter().enumerate() {
            let idx = item
                .get("index")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(fallback_idx);
            let vec: Vec<f32> = item
                .get("embedding")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    QwenPawError::ModelExecution("Embedding item missing 'embedding'".to_string())
                })?
                .iter()
                .map(|v| v.as_f64().unwrap_or(0.0) as f32)
                .collect();
            indexed.push((idx, vec));
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        Ok(indexed.into_iter().map(|(_, v)| v).collect())
    }
}

/// Standard HTTP `/rerank` client (Jina / DashScope / SiliconFlow / vLLM / Cohere format).
#[derive(Clone)]
pub struct HttpRerankerClient {
    model_id: String,
    base_url: String,
    api_key: String,
    client: Client,
}

impl HttpRerankerClient {
    pub fn new(
        model_id: impl Into<String>,
        base_url: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Result<Self> {
        let base_url = base_url.into();
        let client = build_http_client(&base_url, 120)?;
        Ok(Self {
            model_id: model_id.into(),
            base_url,
            api_key: api_key.into(),
            client,
        })
    }

    fn endpoint_url(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        if base.ends_with("/rerank") {
            base.to_string()
        } else {
            format!("{base}/rerank")
        }
    }
}

#[async_trait]
impl RerankerModel for HttpRerankerClient {
    async fn rerank(
        &self,
        query: &str,
        docs: &[String],
        top_k: usize,
    ) -> Result<Vec<(usize, f32)>> {
        if docs.is_empty() || top_k == 0 {
            return Ok(Vec::new());
        }
        let body = json!({
            "model": self.model_id,
            "query": query,
            "documents": docs,
            "top_n": top_k.min(docs.len()),
        });
        let mut builder = self.client.post(self.endpoint_url()).json(&body);
        if !self.api_key.is_empty() {
            builder = builder.bearer_auth(&self.api_key);
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| map_reqwest_error(e, &self.model_id))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| map_reqwest_error(e, &self.model_id))?;
        if !(200..300).contains(&status) {
            return Err(map_http_status_error(status, &text, &self.model_id));
        }

        let payload: Value = serde_json::from_str(&text)?;
        let results = payload
            .get("results")
            .or_else(|| payload.get("output").and_then(|o| o.get("results")))
            .and_then(Value::as_array)
            .ok_or_else(|| {
                QwenPawError::ModelExecution("Rerank response missing 'results' array".to_string())
            })?;

        let mut scored: Vec<(usize, f32)> = results
            .iter()
            .filter_map(|item| {
                let idx = item.get("index").and_then(Value::as_u64)? as usize;
                let score = item
                    .get("relevance_score")
                    .or_else(|| item.get("score"))
                    .and_then(Value::as_f64)? as f32;
                Some((idx, score))
            })
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1));
        scored.truncate(top_k);
        Ok(scored)
    }
}

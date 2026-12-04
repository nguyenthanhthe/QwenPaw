//! Unified skill marketplace schemas, provider trait, HTTP catalog client,
//! and multi-provider search service (`src/qwenpaw/market/`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_MARKET_LIMIT: usize = 50;

/// Unified skill market search result (`market/schema.py::MarketResult`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MarketResult {
    pub source: String,
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub source_url: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub icon_url: Option<String>,
    #[serde(default)]
    pub stats: Option<BTreeMap<String, Value>>,
}

/// Non-fatal per-provider search failure (`MarketSearchError`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketSearchError {
    pub provider: String,
    pub message: String,
}

/// Market provider availability descriptor (`ProviderInfo`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketProviderInfo {
    pub key: String,
    pub label: String,
    pub available: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default = "default_true")]
    pub supports_browse: bool,
}

fn default_true() -> bool {
    true
}

/// Pagination metadata returned per provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketProviderPageStats {
    pub has_more: bool,
    pub total: usize,
}

/// Aggregated search outcome matching `market/service.py::search_market`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MarketSearchResponse {
    pub results: Vec<MarketResult>,
    pub errors: Vec<MarketSearchError>,
    pub by_provider: BTreeMap<String, MarketProviderPageStats>,
}

/// Pluggable skill marketplace provider backend.
#[async_trait]
pub trait MarketProvider: Send + Sync {
    fn info(&self) -> MarketProviderInfo;
    async fn search(
        &self,
        query: &str,
        limit: usize,
        page: usize,
        lang: &str,
        category: Option<&str>,
    ) -> Result<(Vec<MarketResult>, bool, usize)>;
}

/// Static in-memory catalog provider (useful for offline catalogs and tests).
#[derive(Debug, Clone)]
pub struct StaticCatalogProvider {
    info: MarketProviderInfo,
    items: Vec<MarketResult>,
}

impl StaticCatalogProvider {
    pub fn new(key: impl Into<String>, label: impl Into<String>, items: Vec<MarketResult>) -> Self {
        Self {
            info: MarketProviderInfo {
                key: key.into(),
                label: label.into(),
                available: true,
                reason: None,
                supports_browse: true,
            },
            items,
        }
    }
}

#[async_trait]
impl MarketProvider for StaticCatalogProvider {
    fn info(&self) -> MarketProviderInfo {
        self.info.clone()
    }

    async fn search(
        &self,
        query: &str,
        limit: usize,
        page: usize,
        _lang: &str,
        _category: Option<&str>,
    ) -> Result<(Vec<MarketResult>, bool, usize)> {
        let q = query.trim().to_ascii_lowercase();
        let filtered: Vec<MarketResult> = self
            .items
            .iter()
            .filter(|item| {
                q.is_empty()
                    || item.name.to_ascii_lowercase().contains(&q)
                    || item.slug.to_ascii_lowercase().contains(&q)
                    || item
                        .description
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&q))
            })
            .cloned()
            .collect();
        let total = filtered.len();
        let start = page.saturating_sub(1).saturating_mul(limit);
        let page_items: Vec<MarketResult> = filtered.into_iter().skip(start).take(limit).collect();
        let has_more = start + page_items.len() < total;
        Ok((page_items, has_more, total))
    }
}

/// HTTP JSON skill hub provider (`reqwest`).
pub struct HttpMarketProvider {
    info: MarketProviderInfo,
    search_url: String,
    http: reqwest::Client,
}

impl std::fmt::Debug for HttpMarketProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpMarketProvider")
            .field("key", &self.info.key)
            .field("search_url", &self.search_url)
            .finish()
    }
}

impl HttpMarketProvider {
    pub fn new(
        key: impl Into<String>,
        label: impl Into<String>,
        search_url: impl Into<String>,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| QwenPawError::ExternalService(format!("market HTTP client error: {e}")))?;
        Ok(Self {
            info: MarketProviderInfo {
                key: key.into(),
                label: label.into(),
                available: true,
                reason: None,
                supports_browse: true,
            },
            search_url: search_url.into(),
            http,
        })
    }
}

#[async_trait]
impl MarketProvider for HttpMarketProvider {
    fn info(&self) -> MarketProviderInfo {
        self.info.clone()
    }

    async fn search(
        &self,
        query: &str,
        limit: usize,
        page: usize,
        lang: &str,
        category: Option<&str>,
    ) -> Result<(Vec<MarketResult>, bool, usize)> {
        let mut params = vec![
            ("q", query.to_string()),
            ("limit", limit.to_string()),
            ("page", page.to_string()),
            ("lang", lang.to_string()),
        ];
        if let Some(cat) = category {
            params.push(("category", cat.to_string()));
        }
        let resp = self
            .http
            .get(&self.search_url)
            .query(&params)
            .send()
            .await
            .map_err(|e| QwenPawError::ExternalService(format!("market request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::ExternalService(format!(
                "market provider '{}' returned HTTP {}",
                self.info.key,
                resp.status()
            )));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::ExternalService(format!("invalid market JSON: {e}")))?;
        let raw_items = body
            .get("results")
            .or_else(|| body.get("items"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut results = Vec::with_capacity(raw_items.len());
        for raw in raw_items {
            if let Ok(item) = serde_json::from_value::<MarketResult>(raw) {
                results.push(item);
            }
        }
        let total = body
            .get("total")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(results.len());
        let has_more = body
            .get("has_more")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Ok((results, has_more, total))
    }
}

/// Multi-provider skill marketplace aggregator and zip downloader.
pub struct MarketService {
    providers: BTreeMap<String, Arc<dyn MarketProvider>>,
    http: reqwest::Client,
}

impl std::fmt::Debug for MarketService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MarketService")
            .field("providers", &self.providers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Default for MarketService {
    fn default() -> Self {
        Self::new()
    }
}

impl MarketService {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            providers: BTreeMap::new(),
            http,
        }
    }

    pub fn register_provider(&mut self, provider: Arc<dyn MarketProvider>) {
        let key = provider.info().key;
        self.providers.insert(key, provider);
    }

    pub fn list_providers(&self) -> Vec<MarketProviderInfo> {
        self.providers.values().map(|p| p.info()).collect()
    }

    /// Search selected providers and aggregate results/errors (`search_market`).
    pub async fn search(
        &self,
        query: &str,
        provider_pages: &BTreeMap<String, usize>,
        limit: usize,
        lang: &str,
        category: Option<&str>,
    ) -> MarketSearchResponse {
        let capped_limit = limit.clamp(1, MAX_MARKET_LIMIT);
        let mut out = MarketSearchResponse::default();

        for (key, &page_raw) in provider_pages {
            let Some(provider) = self.providers.get(key) else {
                continue;
            };
            let info = provider.info();
            if !info.available {
                out.errors.push(MarketSearchError {
                    provider: key.clone(),
                    message: info
                        .reason
                        .unwrap_or_else(|| "provider unavailable".to_string()),
                });
                continue;
            }
            let page = page_raw.max(1);
            match provider
                .search(query, capped_limit, page, lang, category)
                .await
            {
                Ok((items, has_more, total)) => {
                    out.results.extend(items);
                    out.by_provider
                        .insert(key.clone(), MarketProviderPageStats { has_more, total });
                }
                Err(e) => {
                    out.errors.push(MarketSearchError {
                        provider: key.clone(),
                        message: e.to_string(),
                    });
                }
            }
        }
        out
    }

    /// Download a skill `.zip` archive from a verified HTTP(S) hub URL.
    pub async fn download_skill_zip(&self, url: &str) -> Result<Vec<u8>> {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(QwenPawError::Skills(format!(
                "unsupported market download URL scheme: {url}"
            )));
        }
        let resp =
            self.http.get(url).send().await.map_err(|e| {
                QwenPawError::ExternalService(format!("skill download failed: {e}"))
            })?;
        if !resp.status().is_success() {
            return Err(QwenPawError::ExternalService(format!(
                "skill download HTTP {}",
                resp.status()
            )));
        }
        let bytes = resp.bytes().await.map_err(|e| {
            QwenPawError::ExternalService(format!("skill download read failed: {e}"))
        })?;
        Ok(bytes.to_vec())
    }
}

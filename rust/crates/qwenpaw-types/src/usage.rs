//! Token usage aggregation, recording, and per-turn usage DTOs.
//!
//! Mirrors `src/qwenpaw/token_usage/{manager,buffer,turn_usage,model_wrapper}.py`.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Metadata key written onto closing assistant messages with turn/context usage.
pub const TURN_USAGE_META_KEY: &str = "qwenpaw_turn_usage";

/// Format a token count for terminal output (`"1.5K"` for `>= 1000`, else digits).
pub fn fmt_tokens(n: u64) -> String {
    if n >= 1000 {
        format!("{:.1}K", n as f64 / 1000.0)
    } else {
        n.to_string()
    }
}

/// Token, prompt-cache, and call-count statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsageStats {
    #[serde(default)]
    pub prompt_tokens: u64,
    #[serde(default)]
    pub completion_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    #[serde(default)]
    pub cache_eligible_input_tokens: u64,
    #[serde(default)]
    pub cache_observed_calls: u64,
    #[serde(default)]
    pub call_count: u64,
}

impl TokenUsageStats {
    /// Total prompt + completion tokens.
    pub fn total_tokens(&self) -> u64 {
        self.prompt_tokens.saturating_add(self.completion_tokens)
    }

    /// Accumulate another stats record into `self`.
    pub fn add_assign(&mut self, other: &Self) {
        self.prompt_tokens = self.prompt_tokens.saturating_add(other.prompt_tokens);
        self.completion_tokens = self
            .completion_tokens
            .saturating_add(other.completion_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(other.cache_write_tokens);
        self.cache_eligible_input_tokens = self
            .cache_eligible_input_tokens
            .saturating_add(other.cache_eligible_input_tokens);
        self.cache_observed_calls = self
            .cache_observed_calls
            .saturating_add(other.cache_observed_calls);
        self.call_count = self.call_count.saturating_add(other.call_count);
    }
}

/// Single row from a token usage query (`date`, `agent`, `provider`, `model`).
///
/// Field order matches Pydantic `TokenUsageRecord(TokenUsageStats)` serialization.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsageRecord {
    #[serde(default, alias = "input_tokens")]
    pub prompt_tokens: u64,
    #[serde(default, alias = "output_tokens")]
    pub completion_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    #[serde(default)]
    pub cache_eligible_input_tokens: u64,
    #[serde(default)]
    pub cache_observed_calls: u64,
    #[serde(default)]
    pub call_count: u64,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub agent_id: Option<String>,
}

impl TokenUsageRecord {
    /// Total prompt + completion tokens.
    pub fn total_tokens(&self) -> u64 {
        self.prompt_tokens.saturating_add(self.completion_tokens)
    }

    /// Extract the numeric counters as [`TokenUsageStats`].
    pub fn stats(&self) -> TokenUsageStats {
        TokenUsageStats {
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
            cache_read_tokens: self.cache_read_tokens,
            cache_write_tokens: self.cache_write_tokens,
            cache_eligible_input_tokens: self.cache_eligible_input_tokens,
            cache_observed_calls: self.cache_observed_calls,
            call_count: self.call_count,
        }
    }
}

/// Per-model aggregate in [`TokenUsageSummary`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsageByModel {
    #[serde(default)]
    pub prompt_tokens: u64,
    #[serde(default)]
    pub completion_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    #[serde(default)]
    pub cache_eligible_input_tokens: u64,
    #[serde(default)]
    pub cache_observed_calls: u64,
    #[serde(default)]
    pub call_count: u64,
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub model: String,
}

/// Per-date per-model aggregate (`TokenUsageByDateModel`).
pub type TokenUsageByDateModel = TokenUsageByModel;

/// Aggregated token usage summary returned by `/api/token-usage`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TokenUsageSummary {
    #[serde(default)]
    pub total_prompt_tokens: u64,
    #[serde(default)]
    pub total_completion_tokens: u64,
    #[serde(default)]
    pub total_cache_read_tokens: u64,
    #[serde(default)]
    pub total_cache_write_tokens: u64,
    #[serde(default)]
    pub total_cache_eligible_input_tokens: u64,
    #[serde(default)]
    pub cache_observed_calls: u64,
    #[serde(default)]
    pub cache_hit_rate: Option<f64>,
    #[serde(default)]
    pub total_calls: u64,
    #[serde(default)]
    pub by_model: BTreeMap<String, TokenUsageByModel>,
    #[serde(default)]
    pub by_date: BTreeMap<String, TokenUsageStats>,
}

/// Immutable usage event enqueued into the token-usage write buffer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageEvent {
    pub provider_id: String,
    pub model_name: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub date_str: String,
    pub now_iso: String,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    #[serde(default)]
    pub cache_eligible_input_tokens: u64,
    #[serde(default)]
    pub cache_observed: bool,
    #[serde(default)]
    pub agent_id: String,
}

/// Per-turn token and prompt-cache usage snapshot.
///
/// Accepts both `prompt_tokens`/`completion_tokens` (Python wire format) and
/// `input_tokens`/`output_tokens` aliases on deserialization.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TurnUsage {
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub model_name: String,
    #[serde(default, alias = "input_tokens")]
    pub prompt_tokens: u64,
    #[serde(default, alias = "output_tokens")]
    pub completion_tokens: u64,
    #[serde(default)]
    pub total_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    #[serde(default)]
    pub cache_eligible_input_tokens: u64,
    #[serde(default)]
    pub cache_observed: bool,
    #[serde(default)]
    pub cache_hit_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_prompt_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact_threshold: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_cache_read_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_cache_eligible_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_cache_observed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_cache_hit_rate: Option<f64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl TurnUsage {
    /// Build a `TurnUsage` from raw token counts.
    pub fn from_counts(
        input_tokens: u64,
        output_tokens: u64,
        cache_read_tokens: u64,
        cache_write_tokens: u64,
    ) -> Self {
        Self {
            prompt_tokens: input_tokens,
            completion_tokens: output_tokens,
            total_tokens: input_tokens.saturating_add(output_tokens),
            cache_read_tokens,
            cache_write_tokens,
            ..Self::default()
        }
    }

    pub fn input_tokens(&self) -> u64 {
        self.prompt_tokens
    }

    pub fn output_tokens(&self) -> u64 {
        self.completion_tokens
    }
}

/// Context window utilization snapshot persisted alongside turn usage.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ContextUsageSnapshot {
    pub estimated_tokens: u64,
    pub max_input_length: u64,
    pub context_usage_ratio: f64,
}

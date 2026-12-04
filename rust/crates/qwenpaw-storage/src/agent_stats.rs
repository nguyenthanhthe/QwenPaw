//! Agent usage & conversation statistics matching `agent_stats/{models,service}.py`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use qwenpaw_types::{ChatsFile, QwenPawError, Result, TokenUsageSummary};
use serde::{Deserialize, Serialize};

use crate::io::{read_json_or_default, with_file_lock, write_json_atomic};

/// Per-channel aggregated message and session counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelStats {
    pub channel: String,
    #[serde(default)]
    pub session_count: u64,
    #[serde(default)]
    pub user_messages: u64,
    #[serde(default)]
    pub assistant_messages: u64,
    #[serde(default)]
    pub total_messages: u64,
}

/// Daily aggregated chat, message, token, LLM-call, and tool-call metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyStats {
    pub date: String,
    #[serde(default)]
    pub chats: u64,
    #[serde(default)]
    pub active_sessions: u64,
    #[serde(default)]
    pub user_messages: u64,
    #[serde(default)]
    pub assistant_messages: u64,
    #[serde(default)]
    pub total_messages: u64,
    #[serde(default)]
    pub prompt_tokens: u64,
    #[serde(default)]
    pub completion_tokens: u64,
    #[serde(default)]
    pub llm_calls: u64,
    #[serde(default)]
    pub tool_calls: u64,
    #[serde(default)]
    pub agent_prompt_tokens: u64,
    #[serde(default)]
    pub agent_completion_tokens: u64,
}

/// Summary returned by `/api/agent-stats`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatsSummary {
    #[serde(default)]
    pub total_active_sessions: u64,
    #[serde(default)]
    pub total_messages: u64,
    #[serde(default)]
    pub total_user_messages: u64,
    #[serde(default)]
    pub total_assistant_messages: u64,
    #[serde(default)]
    pub total_prompt_tokens: u64,
    #[serde(default)]
    pub total_completion_tokens: u64,
    #[serde(default)]
    pub total_llm_calls: u64,
    #[serde(default)]
    pub total_tool_calls: u64,
    #[serde(default)]
    pub by_date: Vec<DailyStats>,
    #[serde(default)]
    pub channel_stats: Vec<ChannelStats>,
    #[serde(default)]
    pub start_date: String,
    #[serde(default)]
    pub end_date: String,
}

/// Per-date LLM and tool call totals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmToolDaily {
    pub date: String,
    #[serde(default)]
    pub agent_llm_calls: u64,
    #[serde(default)]
    pub tool_calls: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedDailyCounters {
    #[serde(default)]
    by_date: BTreeMap<String, LlmToolDaily>,
    #[serde(default)]
    messages_by_date: BTreeMap<String, (u64, u64)>,
    #[serde(default)]
    messages_by_channel: BTreeMap<String, (u64, u64)>,
}

/// Persistent store and aggregator for per-agent statistics.
#[derive(Debug, Clone)]
pub struct AgentStatsStore {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl AgentStatsStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Record LLM calls, tool calls, and message counts for `date` (defaults to UTC today).
    pub fn record_activity(
        &self,
        date: Option<&str>,
        channel: &str,
        user_messages: u64,
        assistant_messages: u64,
        llm_calls: u64,
        tool_calls: u64,
    ) -> Result<()> {
        let day = date
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| Utc::now().format("%Y-%m-%d").to_string());
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("agent stats mutex poisoned".to_string()))?;
        with_file_lock(&self.path, || {
            let mut state: PersistedDailyCounters = read_json_or_default(&self.path)?;
            let entry = state
                .by_date
                .entry(day.clone())
                .or_insert_with(|| LlmToolDaily {
                    date: day.clone(),
                    agent_llm_calls: 0,
                    tool_calls: 0,
                });
            entry.agent_llm_calls = entry.agent_llm_calls.saturating_add(llm_calls);
            entry.tool_calls = entry.tool_calls.saturating_add(tool_calls);

            let msg_day = state.messages_by_date.entry(day).or_insert((0, 0));
            msg_day.0 = msg_day.0.saturating_add(user_messages);
            msg_day.1 = msg_day.1.saturating_add(assistant_messages);

            let msg_ch = state
                .messages_by_channel
                .entry(channel.to_string())
                .or_insert((0, 0));
            msg_ch.0 = msg_ch.0.saturating_add(user_messages);
            msg_ch.1 = msg_ch.1.saturating_add(assistant_messages);

            write_json_atomic(&self.path, &state)
        })
    }

    /// Read global daily LLM + tool call counters filtered by optional `[start_date, end_date]`.
    pub fn get_global_llm_tool_by_date(
        &self,
        start_date: Option<&str>,
        end_date: Option<&str>,
    ) -> Result<Vec<LlmToolDaily>> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("agent stats mutex poisoned".to_string()))?;
        let state: PersistedDailyCounters =
            with_file_lock(&self.path, || read_json_or_default(&self.path))?;
        Ok(state
            .by_date
            .into_iter()
            .filter(|(d, _)| start_date.is_none_or(|s| d.as_str() >= s))
            .filter(|(d, _)| end_date.is_none_or(|e| d.as_str() <= e))
            .map(|(_, v)| v)
            .collect())
    }

    /// Combine `ChatsFile`, `TokenUsageSummary`, and stored daily counters into [`AgentStatsSummary`].
    pub fn get_summary(
        &self,
        chats: &ChatsFile,
        token_summary: &TokenUsageSummary,
        start_date: Option<&str>,
        end_date: Option<&str>,
    ) -> Result<AgentStatsSummary> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("agent stats mutex poisoned".to_string()))?;
        let state: PersistedDailyCounters =
            with_file_lock(&self.path, || read_json_or_default(&self.path))?;

        let mut daily_map: BTreeMap<String, DailyStats> = BTreeMap::new();
        let mut channel_map: BTreeMap<String, ChannelStats> = BTreeMap::new();

        for chat in &chats.chats {
            let day = chat.created_at.format("%Y-%m-%d").to_string();
            if start_date.is_some_and(|s| day.as_str() < s)
                || end_date.is_some_and(|e| day.as_str() > e)
            {
                continue;
            }
            let d = daily_map.entry(day.clone()).or_insert_with(|| DailyStats {
                date: day,
                ..DailyStats::default()
            });
            d.chats = d.chats.saturating_add(1);
            d.active_sessions = d.active_sessions.saturating_add(1);

            let ch = channel_map
                .entry(chat.channel.clone())
                .or_insert_with(|| ChannelStats {
                    channel: chat.channel.clone(),
                    ..ChannelStats::default()
                });
            ch.session_count = ch.session_count.saturating_add(1);
        }

        for (day, stats) in &token_summary.by_date {
            if start_date.is_some_and(|s| day.as_str() < s)
                || end_date.is_some_and(|e| day.as_str() > e)
            {
                continue;
            }
            let d = daily_map.entry(day.clone()).or_insert_with(|| DailyStats {
                date: day.clone(),
                ..DailyStats::default()
            });
            d.prompt_tokens = d.prompt_tokens.saturating_add(stats.prompt_tokens);
            d.completion_tokens = d.completion_tokens.saturating_add(stats.completion_tokens);
            d.agent_prompt_tokens = d.agent_prompt_tokens.saturating_add(stats.prompt_tokens);
            d.agent_completion_tokens = d
                .agent_completion_tokens
                .saturating_add(stats.completion_tokens);
            d.llm_calls = d.llm_calls.saturating_add(stats.call_count);
        }

        for (day, lt) in &state.by_date {
            if start_date.is_some_and(|s| day.as_str() < s)
                || end_date.is_some_and(|e| day.as_str() > e)
            {
                continue;
            }
            let d = daily_map.entry(day.clone()).or_insert_with(|| DailyStats {
                date: day.clone(),
                ..DailyStats::default()
            });
            d.llm_calls = d.llm_calls.max(lt.agent_llm_calls);
            d.tool_calls = d.tool_calls.saturating_add(lt.tool_calls);
        }

        for (day, (u_cnt, a_cnt)) in &state.messages_by_date {
            if start_date.is_some_and(|s| day.as_str() < s)
                || end_date.is_some_and(|e| day.as_str() > e)
            {
                continue;
            }
            let d = daily_map.entry(day.clone()).or_insert_with(|| DailyStats {
                date: day.clone(),
                ..DailyStats::default()
            });
            d.user_messages = d.user_messages.saturating_add(*u_cnt);
            d.assistant_messages = d.assistant_messages.saturating_add(*a_cnt);
            d.total_messages = d.user_messages.saturating_add(d.assistant_messages);
        }

        for (channel, (u_cnt, a_cnt)) in &state.messages_by_channel {
            let ch = channel_map
                .entry(channel.clone())
                .or_insert_with(|| ChannelStats {
                    channel: channel.clone(),
                    ..ChannelStats::default()
                });
            ch.user_messages = ch.user_messages.saturating_add(*u_cnt);
            ch.assistant_messages = ch.assistant_messages.saturating_add(*a_cnt);
            ch.total_messages = ch.user_messages.saturating_add(ch.assistant_messages);
        }

        let by_date: Vec<DailyStats> = daily_map.into_values().collect();
        let channel_stats: Vec<ChannelStats> = channel_map.into_values().collect();

        let total_active_sessions = by_date.iter().map(|d| d.active_sessions).sum();
        let total_user_messages = by_date.iter().map(|d| d.user_messages).sum();
        let total_assistant_messages = by_date.iter().map(|d| d.assistant_messages).sum();
        let total_messages = by_date.iter().map(|d| d.total_messages).sum();
        let total_prompt_tokens = by_date.iter().map(|d| d.prompt_tokens).sum();
        let total_completion_tokens = by_date.iter().map(|d| d.completion_tokens).sum();
        let total_llm_calls = by_date.iter().map(|d| d.llm_calls).sum();
        let total_tool_calls = by_date.iter().map(|d| d.tool_calls).sum();

        Ok(AgentStatsSummary {
            total_active_sessions,
            total_messages,
            total_user_messages,
            total_assistant_messages,
            total_prompt_tokens,
            total_completion_tokens,
            total_llm_calls,
            total_tool_calls,
            by_date,
            channel_stats,
            start_date: start_date.unwrap_or("").to_string(),
            end_date: end_date.unwrap_or("").to_string(),
        })
    }
}

//! Built-in time, usage, multi-agent, batch execution, and mode tools (11 tools):
//! `get_current_time`, `set_user_timezone`, `get_token_usage`, `list_agents`,
//! `chat_with_agent`, `submit_to_agent`, `check_agent_task`, `spawn_subagent`,
//! `delegate_external_agent`, `run_tool_batch`, `activate_f1_exploration_mode`.

use std::fs;
use std::str::FromStr;
use std::sync::atomic::Ordering;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use chrono_tz::Tz;
use qwenpaw_config::{detect_system_timezone, normalize_tz};
use qwenpaw_types::{QwenPawError, Result};
use serde_json::{json, Value};

use crate::registry::{Tool, ToolContext, ToolDefinition, ToolOutput};

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| QwenPawError::Validation(format!("missing required parameter '{key}'")))
}

// ---------------------------------------------------------------------------
// 16. get_current_time
// ---------------------------------------------------------------------------

pub struct GetCurrentTimeTool;

#[async_trait]
impl Tool for GetCurrentTimeTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_current_time".to_string(),
            description: "Return the current date, time, weekday, and configured IANA timezone."
                .to_string(),
            parameters: json!({ "type": "object", "properties": {} }),
            enabled_by_default: true,
            tool_type: "internal".to_string(),
            requires_sandbox: Vec::new(),
            target_param: None,
            policy_name: Some("GetCurrentTime".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, _args: Value) -> Result<ToolOutput> {
        let tz_name = ctx
            .config_store
            .as_ref()
            .and_then(|s| s.load_config().ok())
            .map(|c| c.user_timezone)
            .filter(|t| !t.is_empty())
            .unwrap_or_else(detect_system_timezone);
        let tz = Tz::from_str(&tz_name).unwrap_or(Tz::UTC);
        let now = Utc::now().with_timezone(&tz);
        Ok(ToolOutput::text(format!(
            "{} ({})",
            now.format("%Y-%m-%d %H:%M:%S %Z (%A)"),
            tz.name()
        )))
    }
}

// ---------------------------------------------------------------------------
// 17. set_user_timezone
// ---------------------------------------------------------------------------

pub struct SetUserTimezoneTool;

#[async_trait]
impl Tool for SetUserTimezoneTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "set_user_timezone".to_string(),
            description: "Validate and persist the user's preferred IANA timezone.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "timezone_name": { "type": "string" }
                },
                "required": ["timezone_name"]
            }),
            enabled_by_default: true,
            tool_type: "internal".to_string(),
            requires_sandbox: Vec::new(),
            target_param: Some("timezone_name".to_string()),
            policy_name: Some("SetUserTimezone".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let raw_tz = req_str(&args, "timezone_name")?;
        let Some(canonical) = normalize_tz(raw_tz) else {
            return Ok(ToolOutput::error(format!(
                "Invalid IANA timezone: '{raw_tz}'."
            )));
        };
        if let Some(store) = &ctx.config_store {
            let tz_clone = canonical.clone();
            store.mutate_config(|cfg| {
                cfg.user_timezone = tz_clone;
                Ok(())
            })?;
        }
        Ok(ToolOutput::text(format!(
            "User timezone updated to {canonical}."
        )))
    }
}

// ---------------------------------------------------------------------------
// 18. get_token_usage
// ---------------------------------------------------------------------------

pub struct GetTokenUsageTool;

#[async_trait]
impl Tool for GetTokenUsageTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "get_token_usage".to_string(),
            description: "Query aggregated LLM token usage statistics over recent days."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "days": { "type": "integer", "default": 7 },
                    "model_name": { "type": "string" },
                    "provider_id": { "type": "string" }
                }
            }),
            enabled_by_default: true,
            tool_type: "internal".to_string(),
            requires_sandbox: Vec::new(),
            target_param: None,
            policy_name: Some("GetTokenUsage".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let Some(mgr) = &ctx.token_usage else {
            return Ok(ToolOutput::json(&json!({
                "total_prompt_tokens": 0,
                "total_completion_tokens": 0,
                "total_calls": 0,
                "by_model": {},
                "by_date": {}
            })));
        };
        let days = args.get("days").and_then(Value::as_i64).unwrap_or(7).max(1);
        let end_date = Utc::now().format("%Y-%m-%d").to_string();
        let start_date = (Utc::now() - Duration::days(days - 1))
            .format("%Y-%m-%d")
            .to_string();
        let model_name = args.get("model_name").and_then(Value::as_str);
        let provider_id = args.get("provider_id").and_then(Value::as_str);
        let summary = mgr.get_summary(
            Some(&start_date),
            Some(&end_date),
            model_name,
            provider_id,
            None,
        )?;
        let val = serde_json::to_value(&summary)?;
        Ok(ToolOutput::json(&val))
    }
}

// ---------------------------------------------------------------------------
// 19..=24. Multi-agent & external delegation tools (via AgentToolBridge)
// ---------------------------------------------------------------------------

pub struct ListAgentsTool;

#[async_trait]
impl Tool for ListAgentsTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "list_agents".to_string(),
            description: "List all configured agents in this QwenPaw instance.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": { "base_url": { "type": "string" } }
            }),
            enabled_by_default: true,
            tool_type: "internal".to_string(),
            requires_sandbox: Vec::new(),
            target_param: None,
            policy_name: Some("ListAgents".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, _args: Value) -> Result<ToolOutput> {
        let Some(bridge) = &ctx.agent_bridge else {
            return Ok(ToolOutput::json(&json!({ "agents": [] })));
        };
        Ok(ToolOutput::json(&bridge.list_agents().await?))
    }
}

pub struct ChatWithAgentTool;

#[async_trait]
impl Tool for ChatWithAgentTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "chat_with_agent".to_string(),
            description:
                "Send a synchronous prompt to another configured agent and wait for its reply."
                    .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "to_agent": { "type": "string" },
                    "text": { "type": "string" },
                    "session_id": { "type": "string" },
                    "timeout": { "type": "integer", "default": 120 }
                },
                "required": ["to_agent", "text"]
            }),
            enabled_by_default: true,
            tool_type: "internal".to_string(),
            requires_sandbox: Vec::new(),
            target_param: Some("to_agent".to_string()),
            policy_name: Some("ChatWithAgent".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let to_agent = req_str(&args, "to_agent")?;
        let text = req_str(&args, "text")?;
        let session_id = args.get("session_id").and_then(Value::as_str);
        let timeout = args.get("timeout").and_then(Value::as_u64).unwrap_or(120);
        let Some(bridge) = &ctx.agent_bridge else {
            return Ok(ToolOutput::error("Multi-agent bridge is not configured."));
        };
        let res = bridge
            .chat_with_agent(to_agent, text, session_id, timeout)
            .await?;
        Ok(ToolOutput::json(&res))
    }
}

pub struct SubmitToAgentTool;

#[async_trait]
impl Tool for SubmitToAgentTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "submit_to_agent".to_string(),
            description:
                "Submit an asynchronous background task to another agent and return its task_id."
                    .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "to_agent": { "type": "string" },
                    "text": { "type": "string" },
                    "session_id": { "type": "string" },
                    "task_timeout": { "type": "number" }
                },
                "required": ["to_agent", "text"]
            }),
            enabled_by_default: true,
            tool_type: "internal".to_string(),
            requires_sandbox: Vec::new(),
            target_param: Some("to_agent".to_string()),
            policy_name: Some("SubmitToAgent".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let to_agent = req_str(&args, "to_agent")?;
        let text = req_str(&args, "text")?;
        let session_id = args.get("session_id").and_then(Value::as_str);
        let task_timeout = args.get("task_timeout").and_then(Value::as_f64);
        let Some(bridge) = &ctx.agent_bridge else {
            return Ok(ToolOutput::error("Multi-agent bridge is not configured."));
        };
        let res = bridge
            .submit_to_agent(to_agent, text, session_id, task_timeout)
            .await?;
        Ok(ToolOutput::json(&res))
    }
}

pub struct CheckAgentTaskTool;

#[async_trait]
impl Tool for CheckAgentTaskTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "check_agent_task".to_string(),
            description: "Poll the status and result of a background agent task by task_id."
                .to_string(),
            parameters: json!({
                "type": "object",
                "properties": { "task_id": { "type": "string" } },
                "required": ["task_id"]
            }),
            enabled_by_default: true,
            tool_type: "internal".to_string(),
            requires_sandbox: Vec::new(),
            target_param: Some("task_id".to_string()),
            policy_name: Some("CheckAgentTask".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let task_id = req_str(&args, "task_id")?;
        let Some(bridge) = &ctx.agent_bridge else {
            return Ok(ToolOutput::error("Multi-agent bridge is not configured."));
        };
        let res = bridge.check_agent_task(task_id).await?;
        Ok(ToolOutput::json(&res))
    }
}

pub struct SpawnSubagentTool;

#[async_trait]
impl Tool for SpawnSubagentTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "spawn_subagent".to_string(),
            description:
                "Spawn a focused subagent (or batch of subagents) to solve a delegated task."
                    .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "task": { "type": "string" },
                    "fork": { "type": "boolean", "default": false },
                    "background": { "type": "boolean", "default": false },
                    "timeout": { "type": "number" },
                    "allowed_tools": { "type": "array", "items": { "type": "string" } },
                    "skills": { "type": "array", "items": { "type": "string" } },
                    "batch": { "type": "array", "items": { "type": "object" } }
                },
                "required": ["task"]
            }),
            enabled_by_default: true,
            tool_type: "internal".to_string(),
            requires_sandbox: Vec::new(),
            target_param: None,
            policy_name: Some("SpawnSubagent".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let Some(bridge) = &ctx.agent_bridge else {
            return Ok(ToolOutput::error("Subagent bridge is not configured."));
        };
        let res = bridge.spawn_subagent(args).await?;
        Ok(ToolOutput::json(&res))
    }
}

pub struct DelegateExternalAgentTool;

#[async_trait]
impl Tool for DelegateExternalAgentTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "delegate_external_agent".to_string(),
            description: "Delegate work to a configured external ACP coding runner.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string" },
                    "runner": { "type": "string" },
                    "message": { "type": "string" },
                    "cwd": { "type": "string" },
                    "max_runtime": { "type": "number" }
                },
                "required": ["action", "runner", "message"]
            }),
            enabled_by_default: false,
            tool_type: "internal".to_string(),
            requires_sandbox: Vec::new(),
            target_param: Some("runner".to_string()),
            policy_name: Some("DelegateExternalAgent".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let Some(bridge) = &ctx.agent_bridge else {
            return Ok(ToolOutput::error(
                "External agent delegation bridge is not configured.",
            ));
        };
        let res = bridge.delegate_external_agent(args).await?;
        Ok(ToolOutput::json(&res))
    }
}

// ---------------------------------------------------------------------------
// 25. run_tool_batch
// ---------------------------------------------------------------------------

pub struct RunToolBatchTool;

#[async_trait]
impl Tool for RunToolBatchTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "run_tool_batch".to_string(),
            description: "Execute a sequence of tool calls in one batch with optional stop_on_error, last_only, and maxstep controls.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "actions": { "type": "array", "items": { "type": "object" } },
                    "file_path": { "type": "string" },
                    "args": { "type": "object" },
                    "stop_on_error": { "type": "boolean", "default": true },
                    "last_only": { "type": "boolean", "default": false },
                    "maxstep": { "type": "integer", "default": 50 }
                }
            }),
            enabled_by_default: true,
            tool_type: "internal".to_string(),
            requires_sandbox: Vec::new(),
            target_param: None,
            policy_name: Some("RunToolBatch".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let Some(toolkit) = ctx.toolkit.as_ref() else {
            return Ok(ToolOutput::error(
                "run_tool_batch requires ToolContext.toolkit to be set.",
            ));
        };
        let stop_on_error = args
            .get("stop_on_error")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let last_only = args
            .get("last_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let maxstep = args
            .get("maxstep")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, 200) as usize;

        let actions: Vec<Value> = if let Some(arr) = args.get("actions").and_then(Value::as_array) {
            arr.clone()
        } else if let Some(s) = args.get("actions").and_then(Value::as_str) {
            serde_json::from_str(s)?
        } else if let Some(fp) = args
            .get("file_path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let full = ctx.resolve_path(fp);
            let raw = fs::read_to_string(full)?;
            serde_json::from_str(&raw)?
        } else {
            return Ok(ToolOutput::error(
                "run_tool_batch requires either 'actions' or 'file_path'.",
            ));
        };

        let mut results = Vec::new();
        let mut any_error = false;

        for (idx, step) in actions.into_iter().take(maxstep).enumerate() {
            let tool_name = step
                .get("tool")
                .or_else(|| step.get("name"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    QwenPawError::Validation(format!("batch step {idx} missing 'tool'/'name'"))
                })?;
            if tool_name == "run_tool_batch" {
                return Ok(ToolOutput::error("nested run_tool_batch is not allowed."));
            }
            let step_args = step
                .get("args")
                .or_else(|| step.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            match toolkit.execute(ctx, tool_name, step_args).await {
                Ok(out) => {
                    let is_err = out.is_error;
                    results.push(json!({
                        "step": idx,
                        "tool": tool_name,
                        "ok": !is_err,
                        "output": out.text_content()
                    }));
                    if is_err {
                        any_error = true;
                        if stop_on_error {
                            break;
                        }
                    }
                }
                Err(err) => {
                    any_error = true;
                    results.push(json!({
                        "step": idx,
                        "tool": tool_name,
                        "ok": false,
                        "error": err.to_string()
                    }));
                    if stop_on_error {
                        break;
                    }
                }
            }
        }

        let payload = if last_only {
            results.last().cloned().unwrap_or_else(|| json!({}))
        } else {
            json!({ "steps": results })
        };
        let mut out = ToolOutput::json(&payload);
        out.is_error = any_error;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 26. activate_f1_exploration_mode
// ---------------------------------------------------------------------------

pub struct ActivateF1ExplorationModeTool;

#[async_trait]
impl Tool for ActivateF1ExplorationModeTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "activate_f1_exploration_mode".to_string(),
            description: "Activate F1 deep mailbox exploration mode for the active agent session."
                .to_string(),
            parameters: json!({ "type": "object", "properties": {} }),
            enabled_by_default: true,
            tool_type: "internal".to_string(),
            requires_sandbox: Vec::new(),
            target_param: None,
            policy_name: Some("ActivateF1ExplorationMode".to_string()),
            display_to_user: true,
            async_execution: true,
            icon: None,
        }
    }

    async fn call(&self, ctx: &ToolContext, _args: Value) -> Result<ToolOutput> {
        ctx.f1_exploration_mode.store(true, Ordering::SeqCst);
        Ok(ToolOutput::text(
            "F1 exploration mode activated for current session.",
        ))
    }
}

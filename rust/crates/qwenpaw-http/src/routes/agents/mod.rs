//! Agents, agent status/stats, token usage, chats, console SSE, loops,
//! coding/advisor modes, fork, and messages routes.

#![forbid(unsafe_code)]

#[allow(clippy::module_inception)]
pub mod agents;
pub mod chats;
pub mod console;
pub mod modes;
pub mod stats;

use std::fs;
use std::path::Path;
use std::sync::Arc;

use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use qwenpaw_config::{AgentMailConfig, AgentProfileConfig};
use qwenpaw_providers::ProviderManager;
use qwenpaw_utils::write_bytes_atomic;
use serde_json::{json, Value};

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Routes mounted under `/api`.
pub fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        // Agents CRUD & catalogs
        .route("/agents/backends", get(agents::list_backends))
        .route("/agents/memory/backends", get(agents::list_memory_backends))
        .route(
            "/agents",
            get(agents::list_agents).post(agents::create_agent),
        )
        .route("/agents/order", put(agents::reorder_agents))
        .route(
            "/agents/{agentId}",
            get(agents::get_agent)
                .put(agents::update_agent)
                .delete(agents::delete_agent),
        )
        // Agent stats & token usage
        .route("/agent-stats", get(stats::get_agent_statistics))
        .route(
            "/agent-stats/llm-tool-trend",
            get(stats::get_global_llm_tool_trend),
        )
        .route("/token-usage", get(stats::get_token_usage))
        .route("/token-usage/details", get(stats::get_token_usage_details))
        // Chats (top-level active/header-resolved)
        .merge(chat_subrouter())
        // Console (top-level active/header-resolved)
        .merge(console_subrouter())
        // Loops, Coding Mode, Advisor Mode, Fork, Messages
        .route("/loops", get(modes::list_loops))
        .route("/loops/status", get(modes::get_loop_status))
        .route("/loops/gates/catalog", get(modes::list_gate_catalog))
        .route(
            "/loops/custom",
            get(modes::list_custom_modes).post(modes::create_custom_mode),
        )
        .route(
            "/loops/custom/{mode_id}",
            put(modes::update_custom_mode).delete(modes::delete_custom_mode),
        )
        .route(
            "/loops/custom/{mode_id}/duplicate",
            post(modes::duplicate_custom_mode),
        )
        .route(
            "/coding-mode",
            get(modes::get_coding_mode).post(modes::post_coding_mode_toggle),
        )
        .route(
            "/advisor-mode",
            get(modes::get_advisor_mode).post(modes::post_advisor_mode_update),
        )
        .route(
            "/advisor-mode/session/exit",
            post(modes::exit_advisor_session),
        )
        .route("/fork/agent", post(modes::fork_agent))
        .route("/messages/send", post(modes::send_message))
}

/// Top-level non-`/api` routes (none for this module).
pub fn root_routes() -> Router<Arc<AppState>> {
    Router::new()
}

/// Routes mounted under `/api/agents/{agentId}`.
pub fn agent_scoped_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/agent-status", get(agents::get_agent_status))
        .route("/pin", patch(agents::pin_agent))
        .route("/copy", post(agents::copy_agent))
        .route("/toggle", patch(agents::toggle_agent))
        .route("/backend-settings", patch(agents::update_backend_settings))
        .route("/model-settings", patch(agents::update_model_settings))
        .route("/memory/reindex", post(agents::reindex_memory))
        .route("/memory/reindex/undo", post(agents::undo_memory_reindex))
        .route("/memory/runtime-status", get(agents::memory_runtime_status))
        .route("/memory/status", get(agents::memory_status))
        .route("/memory/tags", get(agents::memory_tags))
        .route("/memory/tag-files", get(agents::memory_tag_files))
        .route("/memory/graph", get(agents::memory_graph))
        .merge(chat_subrouter())
        .merge(console_subrouter())
}

fn chat_subrouter() -> Router<Arc<AppState>> {
    Router::new()
        .route("/chats", get(chats::list_chats).post(chats::create_chat))
        .route("/chats/resolve", get(chats::resolve_chat))
        .route("/chats/thinking-default", get(chats::get_default_thinking))
        .route(
            "/chats/groups",
            get(chats::list_chat_groups).post(chats::create_chat_group),
        )
        .route("/chats/groups/order", put(chats::reorder_chat_groups))
        .route(
            "/chats/groups/{group_id}",
            put(chats::update_chat_group).delete(chats::delete_chat_group),
        )
        .route("/chats/batch-delete", post(chats::batch_delete_chats))
        .route(
            "/chats/actions/batch-archive",
            post(chats::batch_archive_chats),
        )
        .route(
            "/chats/actions/batch-unarchive",
            post(chats::batch_unarchive_chats),
        )
        .route("/chats/{chat_id}/archive", post(chats::archive_chat))
        .route("/chats/{chat_id}/unarchive", post(chats::unarchive_chat))
        .route(
            "/chats/{chat_id}/project-dir",
            get(chats::get_chat_project_dir)
                .put(chats::put_chat_project_dir)
                .delete(chats::delete_chat_project_dir),
        )
        .route(
            "/chats/{chat_id}/project-dirs",
            get(chats::get_chat_project_dirs)
                .put(chats::put_chat_project_dirs)
                .delete(chats::delete_chat_project_dirs),
        )
        .route(
            "/chats/{chat_id}/thinking",
            get(chats::get_chat_thinking).put(chats::put_chat_thinking),
        )
        .route("/chats/{chat_id}/model", put(chats::put_chat_model))
        .route("/chats/{chat_id}/status", get(chats::get_chat_status))
        .route("/chats/{chat_id}/messages", get(chats::get_chat_messages))
        .route(
            "/chats/{chat_id}/user-messages",
            get(chats::get_chat_user_messages),
        )
        .route(
            "/chats/{chat_id}/user-messages/{message_id}",
            get(chats::get_chat_user_message_text),
        )
        .route(
            "/chats/{chat_id}/steer",
            get(chats::get_chat_steer).post(chats::post_chat_steer),
        )
        .route(
            "/chats/{chat_id}/fork-capability",
            get(chats::get_fork_capability),
        )
        .route("/chats/{chat_id}/fork", post(chats::post_fork_chat))
        .route(
            "/chats/{chat_id}",
            get(chats::get_chat)
                .put(chats::update_chat)
                .delete(chats::delete_chat),
        )
}

fn console_subrouter() -> Router<Arc<AppState>> {
    Router::new()
        .route("/console/chat", post(console::post_console_chat))
        .route("/console/chat/stop", post(console::post_console_chat_stop))
        .route("/console/upload", post(console::post_console_upload))
        .route(
            "/console/debug/backend-logs",
            get(console::get_backend_debug_logs),
        )
        .route("/console/push-messages", get(console::get_push_messages))
        .route("/console/inbox/events", get(console::get_inbox_events))
        .route("/console/inbox/read", post(console::post_mark_inbox_read))
        .route(
            "/console/inbox/events/{event_id}",
            delete(console::delete_inbox_event),
        )
        .route(
            "/console/inbox/traces/{run_id}",
            get(console::get_inbox_trace),
        )
        .route("/console/chat/task", post(console::post_console_chat_task))
        .route(
            "/console/chat/task/{task_id}",
            get(console::get_console_chat_task),
        )
}

// ---------------------------------------------------------------------------
// Shared Module Helpers
// ---------------------------------------------------------------------------

/// Schedule an asynchronous non-blocking reload of an agent workspace.
pub(crate) fn schedule_agent_reload(state: &AppState, agent_id: String) {
    let mgr = Arc::clone(&state.multi_agent_manager);
    tokio::spawn(async move {
        let _ = mgr.reload_agent(&agent_id).await;
    });
}

/// Validate a `(provider_id, model_id)` slot against [`ProviderManager`].
pub(crate) fn validate_model_slot_http(
    provider_mgr: &ProviderManager,
    provider_id: &str,
    model_id: &str,
    model_type: &str,
) -> ApiResult<()> {
    let Some(provider) = provider_mgr.get_provider_with_secret(provider_id) else {
        return Err(ApiError::not_found_detail(format!(
            "Provider '{provider_id}' not found."
        )));
    };
    let Some(model) = provider.find_model(model_id) else {
        return Err(ApiError::bad_request(format!(
            "Model '{provider_id}/{model_id}' not found"
        )));
    };
    if model.model_type != model_type {
        return Err(ApiError::bad_request(format!(
            "Model '{model_id}' is not a {model_type} model"
        )));
    }
    if matches!(
        model.availability_status.as_str(),
        "permission_denied" | "model_not_found" | "incompatible_api"
    ) {
        return Err(ApiError::bad_request(format!(
            "Model '{model_id}' cannot be activated: {}",
            model.availability_status
        )));
    }
    if model_type == "decision" {
        if !provider.enabled {
            return Err(ApiError::bad_request(
                "Decision model provider is unavailable",
            ));
        }
        if provider.require_api_key && provider.api_key.trim().is_empty() {
            return Err(ApiError::bad_request(
                "Decision model API key is not configured",
            ));
        }
    }
    Ok(())
}

/// Serialize any `Serialize` value to `serde_json::Value`, mapping serialization errors to `ApiError`.
pub(crate) fn to_json_value<T: serde::Serialize>(value: &T) -> ApiResult<Value> {
    serde_json::to_value(value).map_err(|e| ApiError::internal(e.to_string()))
}

/// Strip secret mail credential fields when returning `AgentProfileConfig` over HTTP.
pub(crate) fn redact_agent_profile_json(cfg: &AgentProfileConfig) -> ApiResult<Value> {
    let mut val = to_json_value(cfg)?;
    if let Some(mail_cred) = val
        .get_mut("mail")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut("credential"))
        .and_then(Value::as_object_mut)
    {
        mail_cred.remove("auth_code");
        mail_cred.remove("password");
        mail_cred.remove("phone_number");
    }
    Ok(val)
}

/// Synchronize the secret-free `drivers/mcp/qwenpawmail.yaml` driver card for an agent workspace.
pub(crate) fn sync_qwenpawmail_driver_card(
    workspace_dir: &Path,
    mail: Option<&AgentMailConfig>,
    backend: &str,
) -> bool {
    let card_path = workspace_dir
        .join("drivers")
        .join("mcp")
        .join("qwenpawmail.yaml");
    if backend != "qwenpaw" || mail.is_none() {
        let _ = fs::remove_file(&card_path);
        return true;
    }
    let Some(mail) = mail else {
        return true;
    };
    if fs::create_dir_all(workspace_dir.join("mail_state")).is_err() {
        return false;
    }
    if let Some(parent) = card_path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return false;
        }
    }

    let mut env_obj = serde_json::Map::new();
    if !mail.is_new_account
        && !mail.credential.name.is_empty()
        && !mail.credential.auth_code.is_empty()
    {
        let email = if mail.credential.name.contains('@') {
            mail.credential.name.clone()
        } else {
            format!("{}@{}", mail.credential.name, mail.credential.domain)
        };
        env_obj.insert("QWENPAWMAIL_EMAIL".to_string(), Value::String(email));
        env_obj.insert(
            "QWENPAWMAIL_AUTH_CODE".to_string(),
            json!({
                "source": "credential",
                "credential": "mail",
                "field": "auth_code",
            }),
        );
        env_obj.insert(
            "QWENPAWMAIL_STATE_DIR".to_string(),
            Value::String(
                workspace_dir
                    .join("mail_state")
                    .to_string_lossy()
                    .into_owned(),
            ),
        );
        env_obj.insert(
            "QWENPAWMAIL_WORKSPACE_DIR".to_string(),
            Value::String(workspace_dir.to_string_lossy().into_owned()),
        );
    }

    let card = json!({
        "name": "qwenpawmail",
        "protocol": "mcp",
        "endpoint": {
            "transport": "stdio",
            "command": "python",
            "args": ["-m", "qwenpawmail_mcp"],
            "env": env_obj,
        },
        "credentials": if env_obj.is_empty() {
            json!({})
        } else {
            json!({
                "mail": {
                    "kind": "static",
                    "ref": "agent_mail",
                }
            })
        },
        "config": {
            "display_name": "qwenpawmail",
            "description": "",
            "tools": Value::Null,
            "managed_by": "agent_mail",
        },
        "enabled": true,
        "policy": {
            "default_effect": "ask",
            "rules": [],
        },
    });
    let Ok(text) = serde_json::to_string_pretty(&card) else {
        return false;
    };
    write_bytes_atomic(&card_path, text.as_bytes(), Some(0o600)).is_ok()
}

// ---------------------------------------------------------------------------
// Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use chrono::Local;
    use http_body_util::BodyExt;
    use qwenpaw_config::AgentsConfig;
    use qwenpaw_providers::ModelInfo;
    use qwenpaw_storage::{InboxTraceStore, TokenUsageManager};
    use serde_json::{json, Value};
    use tempfile::tempdir;
    use tower::ServiceExt;

    use crate::router::build_app;

    async fn setup_app() -> (tempfile::TempDir, Arc<AppState>, Router) {
        let tmp = tempdir().unwrap();
        let state = AppState::from_dirs(
            tmp.path().join("work"),
            tmp.path().join("secret"),
            tmp.path().join("backup"),
            Some(tmp.path().join("missing_dist")),
        )
        .await
        .unwrap();
        let app = build_app(Arc::clone(&state));
        (tmp, state, app)
    }

    async fn call_json(
        app: &Router,
        method: &str,
        uri: &str,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> (StatusCode, String, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let req = match body {
            Some(val) => builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&val).unwrap()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let parsed = serde_json::from_str::<Value>(&text).unwrap_or(Value::Null);
        (status, text, parsed)
    }

    #[tokio::test]
    async fn golden_parity_agents_catalogs_and_404_envelope() {
        let (_tmp, _state, app) = setup_app().await;

        // 33-agents-backends
        let (st, raw, val) = call_json(&app, "GET", "/api/agents/backends", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            raw,
            r#"{"backends":[{"id":"qwenpaw","label":"QwenPaw","plugin_id":null,"status":"available","capabilities":{},"config_fields":[]}]}"#
        );
        assert_eq!(val["backends"][0]["id"], "qwenpaw");

        // 34-agents-memory-backends
        let (st, raw, _) = call_json(&app, "GET", "/api/agents/memory/backends", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            raw,
            r#"[{"id":"remelight","label":"ReMe Light","source":"core","available":true,"metadata":{}},{"id":"none","label":"none (disabled)","source":"core","available":true,"metadata":{}}]"#
        );

        // 32-agents-list
        let (st, _, list_val) = call_json(&app, "GET", "/api/agents", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        let agents = list_val["agents"].as_array().unwrap();
        assert_eq!(agents[0]["id"], "default");
        assert_eq!(agents[0]["pinned"], true);
        assert_eq!(agents[0]["startup_status"], "running");
        assert_eq!(agents[0]["backend_capabilities"]["workspace_ui"], true);
        assert_eq!(agents[0]["available_in_chat"], true);
        assert!(agents.iter().any(|a| a["id"] == "QwenPaw_QA_Agent_0.2"));

        // 74-agent-get-not-found
        let (st, raw, _) =
            call_json(&app, "GET", "/api/agents/nonexistent-agent-999", None, &[]).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(
            raw,
            r#"{"detail":"Agent 'nonexistent-agent-999' not found in config"}"#
        );

        // 35-agent-default-status
        let (st, raw, _) =
            call_json(&app, "GET", "/api/agents/default/agent-status", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            raw,
            r#"{"status":"idle","running_task_count":0,"last_run_at":null,"last_finish_at":null}"#
        );
    }

    #[tokio::test]
    async fn agent_crud_pin_copy_toggle_order_and_model_settings_work() {
        let (_tmp, state, app) = setup_app().await;

        // Seed a custom model for model-settings validation
        state
            .provider_manager
            .add_model(
                "openai",
                ModelInfo::new("gpt-4o-custom-test", "GPT-4o Custom"),
            )
            .unwrap();

        // Create agent
        let (st, _, created) = call_json(
            &app,
            "POST",
            "/api/agents",
            Some(json!({
                "id": "custom_alpha",
                "name": "Alpha Agent",
                "description": "Test agent",
                "language": "en"
            })),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(created["id"], "custom_alpha");
        assert_eq!(created["enabled"], true);

        // Get agent
        let (st, _, fetched) = call_json(&app, "GET", "/api/agents/custom_alpha", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(fetched["name"], "Alpha Agent");

        // Pin agent
        let (st, _, pinned) = call_json(
            &app,
            "PATCH",
            "/api/agents/custom_alpha/pin",
            Some(json!({"pinned": true})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(pinned["pinned"], true);

        // Model settings validation + persistence
        let (st, _, patched_model) = call_json(
            &app,
            "PATCH",
            "/api/agents/custom_alpha/model-settings",
            Some(json!({
                "active_model": {"provider_id": "openai", "model": "gpt-4o-custom-test"},
                "thinking_level": "medium"
            })),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(patched_model["active_model"]["model"], "gpt-4o-custom-test");
        assert_eq!(patched_model["thinking_level"], "medium");

        // Null non-nullable field rejected with 422
        let (st, _, _) = call_json(
            &app,
            "PATCH",
            "/api/agents/custom_alpha/model-settings",
            Some(json!({"thinking_level": null})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

        // Backend settings rejected for qwenpaw backend with 409
        let (st, _, _) = call_json(
            &app,
            "PATCH",
            "/api/agents/custom_alpha/backend-settings",
            Some(json!({"model": "other"})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);

        // Copy agent
        let (st, _, copied) = call_json(
            &app,
            "POST",
            "/api/agents/custom_alpha/copy",
            Some(json!({"name": "Alpha Copy"})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let copy_id = copied["id"].as_str().unwrap().to_string();

        // Toggle agent off -> agent-status returns disabled
        let (st, _, toggled) = call_json(
            &app,
            "PATCH",
            &format!("/api/agents/{copy_id}/toggle"),
            Some(json!({"enabled": false})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(toggled["enabled"], false);
        let (st, _, copy_status) = call_json(
            &app,
            "GET",
            &format!("/api/agents/{copy_id}/agent-status"),
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(copy_status["status"], "disabled");

        // Reorder agents
        let (st, _, ordered) = call_json(
            &app,
            "PUT",
            "/api/agents/order",
            Some(json!({
                "agent_ids": ["default", "custom_alpha", "QwenPaw_QA_Agent_0.2", copy_id]
            })),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(ordered["success"], true);

        // Delete copied & custom agents (cannot delete default)
        let (st, _, _) = call_json(&app, "DELETE", "/api/agents/default", None, &[]).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        let (st, _, del_res) =
            call_json(&app, "DELETE", "/api/agents/custom_alpha", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(del_res["deleted"], Value::Null);
        assert_eq!(del_res["success"], true);
    }

    #[tokio::test]
    async fn memory_endpoints_tags_graph_status_and_reindex_work() {
        let (_tmp, state, app) = setup_app().await;
        let ws = state
            .multi_agent_manager
            .get_agent("default")
            .await
            .unwrap();
        let mem = ws
            .memory_store
            .read()
            .unwrap()
            .clone()
            .expect("default agent has remelight memory");
        mem.write_note(
            "2026-12-04.md",
            "Linked to [[topic_alpha]].",
            &["Rust".to_string()],
        )
        .await
        .unwrap();

        let (st, _, rt_status) = call_json(
            &app,
            "GET",
            "/api/agents/default/memory/runtime-status",
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rt_status["worker"]["status"], "idle");

        let (st, _, full_status) =
            call_json(&app, "GET", "/api/agents/default/memory/status", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert!(full_status["components"]["memory_store"].is_object());

        let (st, _, tags) =
            call_json(&app, "GET", "/api/agents/default/memory/tags", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(tags["total_tags"], 1);
        assert_eq!(tags["items"][0]["tag"], "rust");

        let (st, _, tag_files) = call_json(
            &app,
            "GET",
            "/api/agents/default/memory/tag-files?tag=rust",
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(tag_files["total_files"], 1);
        assert_eq!(tag_files["items"][0]["source"], "daily");

        let (st, _, graph) =
            call_json(&app, "GET", "/api/agents/default/memory/graph", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(graph["version"], 1);
        assert!(!graph["nodes"].as_array().unwrap().is_empty());

        let (st, _, reindex) = call_json(
            &app,
            "POST",
            "/api/agents/default/memory/reindex?scope=all",
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(reindex["status"], "completed");

        let (st, _, undo) = call_json(
            &app,
            "POST",
            "/api/agents/default/memory/reindex/undo",
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(undo.is_object());
    }

    #[tokio::test]
    async fn golden_parity_chats_stats_token_usage_and_modes() {
        let (tmp, state, app) = setup_app().await;

        // 36-chats-list
        let (st, raw, _) = call_json(&app, "GET", "/api/chats", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(raw, "[]");

        // 73-chat-invalid-body
        let (st, raw, _) = call_json(
            &app,
            "POST",
            "/api/chats",
            Some(json!({"invalid_field": true})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            raw,
            r#"{"detail":[{"type":"missing","loc":["body","session_id"],"msg":"Field required","input":{"invalid_field":true}},{"type":"missing","loc":["body","user_id"],"msg":"Field required","input":{"invalid_field":true}}]}"#
        );

        // 39-chats-thinking-default
        let (st, raw, _) = call_json(&app, "GET", "/api/chats/thinking-default", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            raw,
            r#"{"decision_model_configured":false,"model_source":"global","model":null,"model_name":null,"provider_id":null,"model_key":"","effective_max_input_length":null,"control":{"kind":"unknown","efforts":[],"supports_off":false,"budget_min":null,"budget_max":null,"budget_default":null,"wire":"native"},"value":{"level":"inherit","budget_tokens":null},"effective":{"level":"inherit","budget_tokens":null},"source":"model","reason":null}"#
        );

        // 40-chat-create -> creates chat with fresh UUID
        let (st, _, created) = call_json(
            &app,
            "POST",
            "/api/chats",
            Some(json!({
                "name": "Parity Test Chat",
                "session_id": "console:parity-user",
                "user_id": "parity-user",
                "channel": "console"
            })),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let chat_id = created["id"].as_str().unwrap().to_string();
        assert_eq!(created["group_id"], "default");
        assert_eq!(created["archived"], false);

        // Chat groups, project-dirs, archive, unarchive, resolve, steer, delete
        let (st, _, grp) = call_json(
            &app,
            "POST",
            "/api/chats/groups",
            Some(json!({"name": "Work"})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let gid = grp["id"].as_str().unwrap().to_string();

        let (st, _, _) = call_json(
            &app,
            "PUT",
            &format!("/api/chats/{chat_id}"),
            Some(json!({"group_id": gid, "pinned": true})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let proj_dir = tmp.path().join("proj");
        fs::create_dir_all(&proj_dir).unwrap();
        let (st, _, pview) = call_json(
            &app,
            "PUT",
            &format!("/api/chats/{chat_id}/project-dirs"),
            Some(json!({"project_dirs": [{"path": proj_dir.to_string_lossy(), "label": "Proj"}]})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(pview["source"], "session");

        let (st, _, resolved) = call_json(
            &app,
            "GET",
            &format!("/api/chats/resolve?reference_id={chat_id}"),
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(resolved["agent_id"], "default");

        let (st, _, arch) = call_json(
            &app,
            "POST",
            &format!("/api/chats/{chat_id}/archive"),
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(arch["archived"], true);

        let (st, _, unarch) = call_json(
            &app,
            "POST",
            &format!("/api/chats/{chat_id}/unarchive"),
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(unarch["archived"], false);

        // 58-agent-stats (31 days, 18 top fields, 14 daily fields)
        let (st, _, stats) = call_json(&app, "GET", "/api/agent-stats", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(stats["by_date"].as_array().unwrap().len(), 31);
        assert!(stats["start_date"].is_string());
        assert!(stats["end_date"].is_string());
        assert_eq!(stats["agent_cache_hit_rate"], Value::Null);
        let today_str = Local::now().date_naive().format("%Y-%m-%d").to_string();
        assert!(stats["by_date"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["date"] == today_str && d["chats"].as_u64() >= Some(1)));

        // 59-token-usage
        let (st, raw, _) = call_json(&app, "GET", "/api/token-usage", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            raw,
            r#"{"total_prompt_tokens":0,"total_completion_tokens":0,"total_cache_read_tokens":0,"total_cache_write_tokens":0,"total_cache_eligible_input_tokens":0,"cache_observed_calls":0,"cache_hit_rate":null,"total_calls":0,"by_model":{},"by_date":{}}"#
        );

        // 60-token-usage-details
        let (st, raw, _) = call_json(&app, "GET", "/api/token-usage/details", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(raw, "[]");

        // 61-loops-list
        let (st, raw, _) = call_json(&app, "GET", "/api/loops", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            raw,
            r#"[{"id":"default","name":"default","slash_command":"","description":"The standard guarded agent loop.","source":"builtin","name_i18n":null,"description_i18n":null},{"id":"mission","name":"mission","slash_command":"mission","description":"Run a persistent multi-step mission.","source":"builtin","name_i18n":null,"description_i18n":null},{"id":"goal","name":"goal","slash_command":"goal","description":"Set a goal and work until it is done.","source":"builtin","name_i18n":null,"description_i18n":null}]"#
        );

        // 62-loops-status
        let (st, raw, _) = call_json(&app, "GET", "/api/loops/status", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(raw, r#"{"state":"idle","mode":null}"#);

        // 63-loops-gates-catalog (exact declaration order inside schema.properties & $defs)
        let (st, raw_gates, gates) =
            call_json(&app, "GET", "/api/loops/gates/catalog", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(gates.as_array().unwrap().len(), 7);
        assert_eq!(
            raw_gates,
            concat!(
                r#"[{"type":"iteration","title":"Iteration limit","description":"Stop after a fixed number of loop iterations.","category":"limits","schema":{"additionalProperties":false,"description":"Iteration gate parameters.","properties":{"max_iterations":{"default":40,"maximum":500,"minimum":1,"title":"Max Iterations","type":"integer"}},"title":"IterationParams","type":"object"},"cost":"none","exclusive_group":null},"#,
                r##"{"type":"doom_loop","title":"Repetition protection","description":"Detect repeated tool calls and change strategy.","category":"safety","schema":{"$defs":{"DoomLoopStageConfig":{"description":"One escalation stage in doom loop detection.","properties":{"after":{"description":"Trigger after N consecutive repetitions","minimum":1,"title":"After","type":"integer"},"action":{"default":"modify_prompt","description":"Action when triggered: 'modify_prompt' or 'stop'","title":"Action","type":"string"},"prompt":{"default":"","description":"Warning text (modify_prompt) or stop reason (stop)","title":"Prompt","type":"string"}},"required":["after"],"title":"DoomLoopStageConfig","type":"object"}},"additionalProperties":false,"description":"Repetition protection parameters.","properties":{"window_size":{"default":3,"maximum":20,"minimum":2,"title":"Window Size","type":"integer"},"similarity_threshold":{"default":1.0,"maximum":1.0,"minimum":0.0,"title":"Similarity Threshold","type":"number"},"stages":{"items":{"$ref":"#/$defs/DoomLoopStageConfig"},"title":"Stages","type":"array"}},"title":"DoomLoopParams","type":"object"},"cost":"none","exclusive_group":null},"##,
                r#"{"type":"token_budget","title":"Token budget","description":"Limit prompt and completion token usage.","category":"limits","schema":{"additionalProperties":false,"description":"Token budget parameters.","properties":{"max_total_tokens":{"anyOf":[{"minimum":1,"type":"integer"},{"type":"null"}],"default":120000,"title":"Max Total Tokens"},"max_prompt_tokens":{"anyOf":[{"minimum":1,"type":"integer"},{"type":"null"}],"default":null,"title":"Max Prompt Tokens"},"max_completion_tokens":{"anyOf":[{"minimum":1,"type":"integer"},{"type":"null"}],"default":null,"title":"Max Completion Tokens"}},"title":"TokenBudgetParams","type":"object"},"cost":"none","exclusive_group":null},"#,
                r#"{"type":"timeout","title":"Loop time limit","description":"Stop at the next loop boundary after elapsed time.","category":"limits","schema":{"additionalProperties":false,"description":"Elapsed time limit checked only at loop boundaries.","properties":{"max_seconds":{"default":1800.0,"maximum":86400.0,"minimum":1.0,"title":"Max Seconds","type":"number"}},"title":"TimeoutParams","type":"object"},"cost":"none","exclusive_group":null},"#,
                r#"{"type":"tool_call_budget","title":"Tool-call budget","description":"Limit all calls and selected tools.","category":"limits","schema":{"additionalProperties":false,"description":"Global and per-tool call limits.","properties":{"max_calls":{"anyOf":[{"maximum":10000,"minimum":1,"type":"integer"},{"type":"null"}],"default":30,"title":"Max Calls"},"per_tool":{"additionalProperties":{"type":"integer"},"title":"Per Tool","type":"object"}},"title":"ToolCallBudgetParams","type":"object"},"cost":"none","exclusive_group":null},"#,
                r#"{"type":"qualitative_rubric","title":"Qualitative completion check","description":"Check text responses without tool calls using natural-language criteria.","category":"quality","schema":{"additionalProperties":false,"description":"Natural-language rubric parameters.","properties":{"use_decision_model":{"default":false,"title":"Use Decision Model","type":"boolean"},"rubric":{"default":"Verify the task before stopping. Continue if work remains.","maxLength":8192,"minLength":1,"title":"Rubric","type":"string"},"max_evaluations":{"default":1,"maximum":10,"minimum":1,"title":"Max Evaluations","type":"integer"}},"title":"QualitativeRubricParams","type":"object"},"cost":"model_call","exclusive_group":"completion_rubric"},"#,
                r#"{"type":"completion_rubric","title":"Completion signal check","description":"Check text responses without tool calls for a completion signal.","category":"quality","schema":{"additionalProperties":false,"description":"Agent-native binary completion rubric parameters.","properties":{"prompt":{"default":"Treat the task as complete only when every explicit user requirement has been addressed. If any requirement remains, the task is incomplete and work must continue until it is addressed.","maxLength":8192,"minLength":1,"title":"Prompt","type":"string"},"completion_signal":{"default":"COMPLETED","maxLength":64,"minLength":1,"pattern":"^[^\\r\\n]+$","title":"Completion Signal","type":"string"},"max_evaluations":{"default":3,"maximum":10,"minimum":1,"title":"Max Evaluations","type":"integer"}},"title":"CompletionRubricParams","type":"object"},"cost":"model_call","exclusive_group":"completion_rubric"}]"#
            )
        );

        // Custom loop CRUD + duplicate
        let (st, _, custom) = call_json(
            &app,
            "POST",
            "/api/loops/custom",
            Some(json!({
                "id": "strict",
                "name": "Strict Loop",
                "description": "Strict",
                "slash_command": "strict",
                "enabled": true,
                "gates": [{"id": "g1", "type": "iteration", "enabled": true, "params": {"max_iterations": 10}}]
            })),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(custom["id"], "strict");

        let (st, _, dup) = call_json(
            &app,
            "POST",
            "/api/loops/custom/strict/duplicate",
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(dup["id"], "strict-copy");

        let (st, _, _) =
            call_json(&app, "DELETE", "/api/loops/custom/strict-copy", None, &[]).await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // 64-coding-mode-get + POST toggle
        let (st, raw, _) = call_json(&app, "GET", "/api/coding-mode", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(raw, r#"{"enabled":false,"agent_id":"default"}"#);

        let (st, raw, _) = call_json(
            &app,
            "POST",
            "/api/coding-mode",
            Some(json!({"enabled": true})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(raw, r#"{"enabled":true,"agent_id":"default"}"#);

        // 65-advisor-mode-get + update + exit
        let (st, raw, _) = call_json(&app, "GET", "/api/advisor-mode", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            raw,
            r#"{"enabled":false,"plan_enabled":true,"followup_enabled":true,"on_demand_enabled":true,"max_consults":32,"recent_messages":20,"intervention":{"consecutive_failures":3,"window_size":10,"window_failures":4,"cooldown_steps":0,"max_interventions":3},"agent_id":"default","advisor_model":null,"worker_model":null,"advisor_model_override":null,"worker_model_override":null,"advisor_thinking":"off","main_model":null,"subagent_model":null}"#
        );

        let (st, _, _) = call_json(
            &app,
            "POST",
            "/api/advisor-mode/session/exit",
            Some(json!({"chat_id": chat_id})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // Verify state.provider_manager active_llm propagates to thinking-default (39) & advisor-mode (65)
        let _ = state.provider_manager.add_model(
            "kilo",
            ModelInfo::new("kilo-auto/free", "Kilo Auto (Free Router)"),
        );
        state
            .provider_manager
            .activate_model(qwenpaw_providers::ModelSlotConfig {
                provider_id: "kilo".to_string(),
                model: "kilo-auto/free".to_string(),
            })
            .unwrap();
        let (st, _, td_kilo) =
            call_json(&app, "GET", "/api/chats/thinking-default", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(td_kilo["provider_id"], "kilo");
        assert_eq!(td_kilo["model"], "kilo-auto/free");

        let (st, _, am_kilo) = call_json(&app, "GET", "/api/advisor-mode", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(am_kilo["advisor_model"]["provider_id"], "kilo");
        assert_eq!(am_kilo["main_model"]["model"], "kilo-auto/free");

        // Record token usage in state.token_usage and confirm /api/token-usage reflects it
        state.token_usage.record(
            "openai",
            "gpt-4o",
            100,
            50,
            20,
            0,
            80,
            true,
            Some("default"),
            None,
        );
        let (st, _, usage) = call_json(&app, "GET", "/api/token-usage", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(usage["total_prompt_tokens"], 100);
        assert_eq!(usage["total_completion_tokens"], 50);

        let _ = AgentsConfig::default();
        let _ = TokenUsageManager::new(tmp.path().join("unused.json"));
        let _ = InboxTraceStore::new(tmp.path().join("unused_traces"));
    }

    #[tokio::test]
    async fn console_push_inbox_logs_upload_messages_send_and_fork_work() {
        let (_tmp, state, app) = setup_app().await;

        // 37-console-push-messages
        let (st, raw, _) = call_json(&app, "GET", "/api/console/push-messages", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            raw,
            r#"{"messages":[],"pending_approvals":[],"notification_events":[]}"#
        );

        // 38-console-inbox-events
        let (st, raw, _) = call_json(&app, "GET", "/api/console/inbox/events", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(raw, r#"{"events":[],"total":0,"unread_count":0}"#);

        // POST /api/messages/send to console pushes message -> GET /api/console/push-messages receives it
        let (st, _, sent) = call_json(
            &app,
            "POST",
            "/api/messages/send",
            Some(json!({
                "channel": "console",
                "target_user": "alice",
                "target_session": "console:alice",
                "text": "Hello Alice"
            })),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(sent["success"], true);

        let (st, _, pushed) = call_json(
            &app,
            "GET",
            "/api/console/push-messages?session_id=console:alice",
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(pushed["messages"][0]["text"], "Hello Alice");

        // Inbox append + read + delete + trace lookup
        let ws = state
            .multi_agent_manager
            .get_agent("default")
            .await
            .unwrap();
        let _ = ws.inbox_trace_store.create_trace("run-xyz", None).unwrap();
        let ev = ws
            .inbox_store
            .append_event(
                Some("default"),
                "cron",
                Some("job-1"),
                "completed",
                "success",
                "Done",
                "OK",
                None,
                Some(std::collections::BTreeMap::from([(
                    "run_id".to_string(),
                    json!("run-xyz"),
                )])),
            )
            .unwrap();

        let (st, _, ev_list) = call_json(
            &app,
            "GET",
            "/api/console/inbox/events?source_types=cron&unread_only=true",
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(ev_list["total"], 1);
        assert_eq!(ev_list["unread_count"], 1);

        let (st, _, trace) =
            call_json(&app, "GET", "/api/console/inbox/traces/run-xyz", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(trace["run_id"], "run-xyz");

        let (st, _, read_res) = call_json(
            &app,
            "POST",
            "/api/console/inbox/read",
            Some(json!({"event_ids": [ev.id]})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(read_res["updated"], 1);

        let (st, _, del_res) = call_json(
            &app,
            "DELETE",
            &format!("/api/console/inbox/events/{}", ev.id),
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(del_res["deleted"], true);
        assert_eq!(del_res["trace_deleted"], true);

        // Backend debug logs
        let (st, _, logs) = call_json(
            &app,
            "GET",
            "/api/console/debug/backend-logs?lines=50",
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(logs["lines"], 50);

        // Fork agent (non-git workspace -> in-place session clone)
        let (st, _, forked) = call_json(
            &app,
            "POST",
            "/api/fork/agent",
            Some(json!({
                "agent_id": "default",
                "parent_session_id": "console:alice",
                "user_id": "alice",
                "channel": "console"
            })),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(forked["fork_session_id"]
            .as_str()
            .unwrap()
            .starts_with("sub-"));

        // Console chat validation + reconnect empty SSE + stop
        let (st, _, _) = call_json(
            &app,
            "POST",
            "/api/console/chat",
            Some(json!({"input": [], "session_id": "console:empty"})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        let req_recon = Request::builder()
            .method("POST")
            .uri("/api/console/chat")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"reconnect":true,"session_id":"console:none"}"#,
            ))
            .unwrap();
        let resp_recon = app.clone().oneshot(req_recon).await.unwrap();
        assert_eq!(resp_recon.status(), StatusCode::OK);
        assert!(resp_recon
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/event-stream"));

        let (st, _, stop_res) = call_json(
            &app,
            "POST",
            "/api/console/chat/stop?chat_id=nonexistent",
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(stop_res["stopped"], false);

        // Console upload multipart
        let boundary = "----qwenpawtestboundary";
        let multipart_body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"hello.txt\"\r\nContent-Type: text/plain\r\n\r\nhello upload\r\n--{boundary}--\r\n"
        );
        let req_up = Request::builder()
            .method("POST")
            .uri("/api/console/upload")
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(multipart_body))
            .unwrap();
        let resp_up = app.clone().oneshot(req_up).await.unwrap();
        assert_eq!(resp_up.status(), StatusCode::OK);
        let up_bytes = resp_up.into_body().collect().await.unwrap().to_bytes();
        let up_json: Value = serde_json::from_slice(&up_bytes).unwrap();
        assert_eq!(up_json["file_name"], "hello.txt");
        assert_eq!(up_json["size"], 12);

        // LLM tool trend
        let (st, _, trend) =
            call_json(&app, "GET", "/api/agent-stats/llm-tool-trend", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(trend.as_array().unwrap().len(), 31);

        // Agent-scoped chats (36), groups (38), 404 envelopes (41, 43, 72), and batch ops
        let (st, raw, _) = call_json(&app, "GET", "/api/agents/default/chats", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(raw, "[]");

        let (st, raw, _) = call_json(&app, "GET", "/api/chats/groups", None, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            raw,
            r#"[{"id":"default","name":"Uncategorized","order":0,"kind":"default","source":"chat","pinned":false},{"id":"cron","name":"Scheduled tasks","order":1,"kind":"cron","source":"cron","pinned":false},{"id":"subagents","name":"Subagents","order":2,"kind":"subagents","source":"subagent","pinned":false}]"#
        );

        for (method, path) in [
            ("GET", "/api/chats/chat-parity-001"),
            ("DELETE", "/api/chats/chat-parity-001"),
        ] {
            let (st, raw, _) = call_json(&app, method, path, None, &[]).await;
            assert_eq!(st, StatusCode::NOT_FOUND);
            assert_eq!(raw, r#"{"detail":"Chat not found: chat-parity-001"}"#);
        }

        let (st, raw, _) =
            call_json(&app, "GET", "/api/chats/nonexistent-chat-999", None, &[]).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(raw, r#"{"detail":"Chat not found: nonexistent-chat-999"}"#);

        // Scoped chat creation + steer conflict + batch archive/unarchive/delete
        let (st, _, sc_chat) = call_json(
            &app,
            "POST",
            "/api/agents/default/chats",
            Some(json!({"session_id": "console:scoped", "user_id": "scoped"})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let sc_id = sc_chat["id"].as_str().unwrap().to_string();

        let (st, _, steer_err) = call_json(
            &app,
            "POST",
            &format!("/api/agents/default/chats/{sc_id}/steer"),
            Some(json!({
                "turn_id": "turn-none",
                "client_message_id": "cm-1",
                "content": [{"type": "text", "text": "steer"}]
            })),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(steer_err["detail"]["code"], "no_active_turn");

        let (st, _, batch_arch) = call_json(
            &app,
            "POST",
            "/api/chats/actions/batch-archive",
            Some(json!({"chat_ids": [sc_id]})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(batch_arch["succeeded"][0], sc_id);

        let (st, _, batch_unarch) = call_json(
            &app,
            "POST",
            "/api/chats/actions/batch-unarchive",
            Some(json!({"chat_ids": [sc_id]})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(batch_unarch["succeeded"][0], sc_id);

        let (st, _, batch_del) = call_json(
            &app,
            "POST",
            "/api/chats/batch-delete",
            Some(json!([sc_id])),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(batch_del["deleted"], true);

        // Console chat task validation & missing lookup
        let (st, _, _) = call_json(
            &app,
            "POST",
            "/api/console/chat/task",
            Some(json!({"timeout": -1, "input": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}]})),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        let (st, _, _) = call_json(
            &app,
            "GET",
            "/api/console/chat/task/task-missing",
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
}

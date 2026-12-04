//! MCP client management (`/api/mcp/*`), MCP OAuth (`/api/mcp/oauth/*`),
//! and optional MCP plugin routes (`/api/mcp-plugin*`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::Router;
use chrono::Utc;
use qwenpaw_skills_mcp::{
    McpAccessPolicy, McpAccessPrincipalOption, McpClientCreateRequest, McpClientInfo,
    McpClientUpdateRequest, McpToolInfo, McpTransport,
};
use qwenpaw_storage::ChatRepository;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{ApiError, ApiResult};
use crate::extract::{JsonBody, PathParamMap, RequiredFields, ValidatedJson};
use crate::json::{compact_json_response, CompactJson};
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace, AppState};

const MCP_PLUGIN_ID: &str = "qwenpaw-mcp";
const RESERVED_KEY_PREFIXES: &[&str] = &[
    "access-principals/",
    "tools/",
    "toggle/",
    "oauth/",
    "policy/",
];

pub fn agent_and_api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/mcp-plugin", get(get_mcp_plugin))
        .route("/mcp-plugin/install", post(install_mcp_plugin))
        .route("/mcp", get(list_mcp_clients).post(create_mcp_client))
        .route("/mcp/access-principals", get(list_mcp_access_principals))
        .route(
            "/mcp/tools/{*client_key}",
            get(list_mcp_tools).put(update_mcp_tool_whitelist),
        )
        .route(
            "/mcp/policy/{*client_key}",
            get(get_mcp_policy).put(update_mcp_policy),
        )
        .route("/mcp/toggle/{*client_key}", patch(toggle_mcp_client))
        .route("/mcp/oauth/callback", get(oauth_callback))
        .route("/mcp/oauth/start/{*client_key}", post(oauth_start))
        .route("/mcp/oauth/status/{*client_key}", get(oauth_status))
        .route("/mcp/oauth/{*client_key}", delete(oauth_revoke))
        .route(
            "/mcp/{*client_key}",
            get(get_mcp_client)
                .put(update_mcp_client)
                .delete(delete_mcp_client),
        )
}

// ---------------------------------------------------------------------------
// MCP Plugin Status & Install
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct McpPluginUpgrade {
    status: String,
    diagnostics: Vec<String>,
}

#[derive(Debug, Serialize)]
struct McpPluginWorkspace {
    id: String,
    status: String,
    eligible: bool,
    diagnostics: Vec<String>,
}

#[derive(Debug, Serialize)]
struct McpPluginStateResponse {
    id: String,
    installed: bool,
    enabled: bool,
    status: String,
    diagnostics: Vec<String>,
    legacy_mcp_archived: bool,
    available: bool,
    official_plugins_path: String,
    version: Option<String>,
    update: Option<Value>,
    update_diagnostics: Vec<String>,
    upgrade: McpPluginUpgrade,
    workspace: McpPluginWorkspace,
}

async fn get_mcp_plugin(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<McpPluginStateResponse>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let plugin_dir = state.working_dir.join("plugins").join(MCP_PLUGIN_ID);
    let installed_on_disk = plugin_dir.join("plugin.json").is_file();

    let (installed, enabled, status, version) = {
        let reg = state
            .plugin_registry
            .read()
            .map_err(|_| ApiError::internal("Plugin registry lock poisoned"))?;
        if let Some(info) = reg.get(MCP_PLUGIN_ID) {
            let st = if info.enabled { "active" } else { "disabled" };
            (
                true,
                info.enabled,
                st.to_string(),
                Some(info.version.clone()),
            )
        } else if installed_on_disk {
            (true, true, "inactive".to_string(), None)
        } else {
            (false, false, "not_installed".to_string(), None)
        }
    };

    let has_clients = !ws.mcp_manager.list_clients().await.is_empty();
    let ws_status = if has_clients { "used" } else { "unused" };
    let available = installed && enabled && status == "active";

    Ok(CompactJson(McpPluginStateResponse {
        id: MCP_PLUGIN_ID.to_string(),
        installed,
        enabled,
        status,
        diagnostics: Vec::new(),
        legacy_mcp_archived: false,
        available,
        official_plugins_path: "/market?tab=plugins&view=official".to_string(),
        version,
        update: None,
        update_diagnostics: Vec::new(),
        upgrade: McpPluginUpgrade {
            status: "skipped".to_string(),
            diagnostics: Vec::new(),
        },
        workspace: McpPluginWorkspace {
            id: ws.agent_id.clone(),
            status: ws_status.to_string(),
            eligible: installed && enabled,
            diagnostics: Vec::new(),
        },
    }))
}

async fn install_mcp_plugin(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<McpPluginStateResponse>> {
    let installed = {
        let reg = state
            .plugin_registry
            .read()
            .map_err(|_| ApiError::internal("Plugin registry lock poisoned"))?;
        reg.get(MCP_PLUGIN_ID).is_some()
    };
    if !installed {
        return Err(ApiError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            detail: crate::error::ApiErrorDetail::ConflictCode {
                code: "mcp_plugin_unavailable".to_string(),
                message: "MCP plugin is unavailable".to_string(),
            },
        });
    }
    get_mcp_plugin(State(state), headers, axum::Extension(ctx)).await
}

// ---------------------------------------------------------------------------
// MCP Clients & Policy Endpoints
// ---------------------------------------------------------------------------

fn validate_client_key(key: &str) -> ApiResult<()> {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return Err(ApiError::bad_request("MCP client key must not be empty"));
    }
    for prefix in RESERVED_KEY_PREFIXES {
        if lower == prefix.trim_end_matches('/') || lower.starts_with(prefix) {
            return Err(ApiError::bad_request(format!(
                "MCP client key must not start with reserved prefix '{prefix}'. Please choose a different key."
            )));
        }
    }
    Ok(())
}

fn mask_client_info(mut info: McpClientInfo) -> McpClientInfo {
    for val in info.headers.values_mut() {
        if !val.is_empty() {
            *val = "***".to_string();
        }
    }
    for val in info.env.values_mut() {
        if !val.is_empty() {
            *val = "***".to_string();
        }
    }
    info
}

async fn list_mcp_clients(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<McpClientInfo>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let clients = ws
        .mcp_manager
        .list_clients()
        .await
        .into_iter()
        .map(mask_client_info)
        .collect();
    Ok(CompactJson(clients))
}

#[derive(Debug, Deserialize)]
struct CreateMcpClientEnvelope {
    client_key: String,
    client: McpClientCreateRequest,
}

impl RequiredFields for CreateMcpClientEnvelope {
    fn required_fields() -> &'static [&'static str] {
        &["client_key", "client"]
    }
}

async fn create_mcp_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<CreateMcpClientEnvelope>,
) -> ApiResult<Response> {
    validate_client_key(&body.client_key)?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;

    let existing = ws.mcp_manager.list_clients().await;
    if existing.iter().any(|c| c.key == body.client_key) {
        return Err(ApiError::bad_request(format!(
            "MCP client '{}' already exists. Use PUT to update.",
            body.client_key
        )));
    }
    let desired_name = if body.client.name.trim().is_empty() {
        body.client_key.as_str()
    } else {
        body.client.name.trim()
    }
    .to_lowercase();
    for c in &existing {
        if c.key.to_lowercase() == desired_name {
            return Err(ApiError::bad_request(format!(
                "MCP client name '{}' conflicts with existing MCP client key '{}'.",
                body.client.name, c.key
            )));
        }
        if c.name.trim().to_lowercase() == desired_name {
            return Err(ApiError::bad_request(format!(
                "MCP client name '{}' already exists for MCP client '{}'.",
                body.client.name, c.key
            )));
        }
    }

    let created = ws
        .mcp_manager
        .create_client(body.client_key, body.client)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let masked = mask_client_info(created);
    Ok(compact_json_response(StatusCode::CREATED, &masked))
}

async fn get_mcp_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<McpClientInfo>> {
    let client_key = params.require("client_key")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let info = ws.mcp_manager.get_client(client_key).await.ok_or_else(|| {
        ApiError::not_found_detail(format!("MCP client '{client_key}' not found"))
    })?;
    Ok(CompactJson(mask_client_info(info)))
}

#[derive(Debug, Default, Deserialize)]
struct McpClientUpdateBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    transport: Option<McpTransport>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    http_timeout: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    tools: Option<Option<Vec<String>>>,
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

async fn update_mcp_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(body): JsonBody<McpClientUpdateBody>,
) -> ApiResult<CompactJson<McpClientInfo>> {
    let client_key = params.require("client_key")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let existing = ws.mcp_manager.get_client(client_key).await.ok_or_else(|| {
        ApiError::not_found_detail(format!("MCP client '{client_key}' not found"))
    })?;

    // Preserve existing secret values when "***" placeholder is sent back
    let merged_headers = body.headers.map(|mut h| {
        for (k, v) in h.iter_mut() {
            if v == "***" {
                if let Some(old_v) = existing.headers.get(k) {
                    *v = old_v.clone();
                }
            }
        }
        h
    });
    let merged_env = body.env.map(|mut e| {
        for (k, v) in e.iter_mut() {
            if v == "***" {
                if let Some(old_v) = existing.env.get(k) {
                    *v = old_v.clone();
                }
            }
        }
        e
    });

    let updated = ws
        .mcp_manager
        .update_client(
            client_key,
            McpClientUpdateRequest {
                name: body.name,
                description: body.description,
                enabled: body.enabled,
                transport: body.transport,
                url: body.url,
                headers: merged_headers,
                command: body.command,
                args: body.args,
                env: merged_env,
                cwd: body.cwd,
                http_timeout: body.http_timeout,
                tools: body.tools,
            },
        )
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    Ok(CompactJson(mask_client_info(updated)))
}

async fn delete_mcp_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let client_key = params.require("client_key")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let removed = ws
        .mcp_manager
        .delete_client(client_key)
        .await
        .map_err(ApiError::from)?;
    if !removed {
        return Err(ApiError::not_found_detail(format!(
            "MCP client '{client_key}' not found"
        )));
    }
    Ok(CompactJson(json!({
        "message": format!("MCP client '{client_key}' deleted successfully")
    })))
}

async fn toggle_mcp_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<McpClientInfo>> {
    let client_key = params.require("client_key")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    if ws.mcp_manager.get_client(client_key).await.is_none() {
        return Err(ApiError::not_found_detail(format!(
            "MCP client '{client_key}' not found"
        )));
    }
    let toggled = ws
        .mcp_manager
        .toggle_client(client_key)
        .await
        .map_err(ApiError::from)?;
    Ok(CompactJson(mask_client_info(toggled)))
}

async fn list_mcp_tools(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Vec<McpToolInfo>>> {
    let client_key = params.require("client_key")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let info = ws.mcp_manager.get_client(client_key).await.ok_or_else(|| {
        ApiError::not_found_detail(format!("MCP client '{client_key}' not found"))
    })?;
    if !info.enabled {
        return Ok(CompactJson(Vec::new()));
    }
    let tools = ws.mcp_manager.list_tools(client_key).await.map_err(|e| {
        ApiError::with_message(
            StatusCode::BAD_GATEWAY,
            format!("Failed to query tools from MCP server: {e}"),
        )
    })?;
    Ok(CompactJson(tools))
}

#[derive(Debug, Default, Deserialize)]
struct ToolWhitelistRequest {
    #[serde(default)]
    tools: Option<Vec<String>>,
}

async fn update_mcp_tool_whitelist(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(body): JsonBody<ToolWhitelistRequest>,
) -> ApiResult<CompactJson<Vec<McpToolInfo>>> {
    let client_key = params.require("client_key")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    if ws.mcp_manager.get_client(client_key).await.is_none() {
        return Err(ApiError::not_found_detail(format!(
            "MCP client '{client_key}' not found"
        )));
    }
    ws.mcp_manager
        .update_tool_whitelist(client_key, body.tools)
        .await
        .map_err(ApiError::from)?;
    let tools = ws
        .mcp_manager
        .list_tools(client_key)
        .await
        .unwrap_or_default();
    Ok(CompactJson(tools))
}

async fn get_mcp_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<McpAccessPolicy>> {
    let client_key = params.require("client_key")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    if ws.mcp_manager.get_client(client_key).await.is_none() {
        return Err(ApiError::not_found_detail(format!(
            "MCP client '{client_key}' not found"
        )));
    }
    Ok(CompactJson(ws.mcp_manager.get_policy(client_key).await))
}

async fn update_mcp_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(policy): JsonBody<McpAccessPolicy>,
) -> ApiResult<CompactJson<McpAccessPolicy>> {
    let client_key = params.require("client_key")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    if ws.mcp_manager.get_client(client_key).await.is_none() {
        return Err(ApiError::not_found_detail(format!(
            "MCP client '{client_key}' not found"
        )));
    }
    for td in &policy.tool_defaults {
        let tn = td.tool_name.trim();
        if tn.is_empty() || tn == "*" {
            return Err(ApiError::bad_request("MCP tool default name is empty"));
        }
    }
    for rule in &policy.client_overrides {
        if rule.source_value.trim().is_empty() {
            return Err(ApiError::bad_request("MCP policy source value is empty"));
        }
        if rule.subject_type == "user" && rule.subject_value.trim().is_empty() {
            return Err(ApiError::bad_request("MCP policy user value is empty"));
        }
    }
    for ov in &policy.tool_overrides {
        if ov.tool_name.trim().is_empty() {
            return Err(ApiError::bad_request("MCP tool override name is empty"));
        }
        if ov.source_value.trim().is_empty() {
            return Err(ApiError::bad_request("MCP policy source value is empty"));
        }
        if ov.subject_type == "user" && ov.subject_value.trim().is_empty() {
            return Err(ApiError::bad_request("MCP policy user value is empty"));
        }
    }
    let updated = ws
        .mcp_manager
        .update_policy(client_key, policy)
        .await
        .map_err(ApiError::from)?;
    Ok(CompactJson(updated))
}

async fn list_mcp_access_principals(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<McpAccessPrincipalOption>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let chats = ws.chat_repo.list_chats().await.unwrap_or_default();
    let mut by_identity: BTreeMap<(String, String, String), McpAccessPrincipalOption> =
        BTreeMap::new();
    for chat in chats {
        let src = chat.channel.trim().to_string();
        let subj = chat.user_id.trim().to_string();
        if src.is_empty() || subj.is_empty() {
            continue;
        }
        let label = if chat.name.trim().is_empty() {
            format!("{src}: {subj}")
        } else {
            format!("{src}: {subj} ({})", chat.name.trim())
        };
        let key = ("channel".to_string(), src.clone(), subj.clone());
        let opt = McpAccessPrincipalOption {
            source_type: "channel".to_string(),
            source_value: src,
            subject_type: "user".to_string(),
            subject_value: subj,
            label,
            chat_id: chat.id,
            chat_name: chat.name,
            session_id: chat.session_id,
            updated_at: Some(chat.updated_at),
        };
        let replace = by_identity
            .get(&key)
            .is_none_or(|prev| opt.updated_at >= prev.updated_at);
        if replace {
            by_identity.insert(key, opt);
        }
    }
    let mut list: Vec<McpAccessPrincipalOption> = by_identity.into_values().collect();
    list.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
    list.truncate(100);
    Ok(CompactJson(list))
}

// ---------------------------------------------------------------------------
// MCP OAuth Endpoints
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct McpOAuthStartRequest {
    url: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    auth_endpoint: String,
    #[serde(default)]
    #[allow(dead_code)]
    token_endpoint: String,
}

impl RequiredFields for McpOAuthStartRequest {
    fn required_fields() -> &'static [&'static str] {
        &["url"]
    }
}

async fn oauth_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    ValidatedJson(body): ValidatedJson<McpOAuthStartRequest>,
) -> ApiResult<CompactJson<Value>> {
    let client_key = params.require("client_key")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let session_id = ws
        .mcp_manager
        .start_oauth_pending(client_key, &body.scope)
        .await;
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:8088");
    let redirect_uri = format!("http://{host}/api/mcp/oauth/callback");
    let base_auth = if body.auth_endpoint.trim().is_empty() {
        format!("{}/authorize", body.url.trim_end_matches('/'))
    } else {
        body.auth_endpoint.trim().to_string()
    };
    let enc = |v: &str| url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
    let auth_url = format!(
        "{base_auth}?response_type=code&client_id={}&redirect_uri={}&state={}&scope={}",
        enc(&body.client_id),
        enc(&redirect_uri),
        enc(&session_id),
        enc(&body.scope),
    );
    Ok(CompactJson(json!({
        "auth_url": auth_url,
        "session_id": session_id,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct McpOAuthCallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

fn mcp_popup_html(status: &str, body_html: &str, extra: Option<Value>) -> String {
    let mut data = serde_json::Map::new();
    data.insert("type".to_string(), json!("mcp-oauth"));
    data.insert("status".to_string(), json!(status));
    if let Some(Value::Object(map)) = extra {
        for (k, v) in map {
            data.insert(k, v);
        }
    }
    let json_data = serde_json::to_string(&Value::Object(data))
        .unwrap_or_else(|_| "{}".to_string())
        .replace('<', "\\u003c");
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>OAuth - QwenPaw</title></head>\
         <body><div class=\"card\">{body_html}<button class=\"close-btn\" onclick=\"window.close()\">Close</button></div>\
         <script>(function(){{var data={json_data};var KEY='mcp_oauth_result';try{{localStorage.setItem(KEY,JSON.stringify(data));}}catch(e){{}}if(window.opener&&!window.opener.closed){{try{{window.opener.postMessage(data,'*');}}catch(e){{}}}}setTimeout(function(){{window.close();}},1500);}})();</script></body></html>"
    )
}

async fn oauth_callback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<McpOAuthCallbackQuery>,
) -> Response {
    if let Some(err) = query.error {
        let msg = query.error_description.unwrap_or(err);
        let safe = msg
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let html = mcp_popup_html(
            "error",
            &format!(
                "<p style='color:#c0392b'><strong>Authorization failed</strong></p><p>{safe}</p>"
            ),
            None,
        );
        return (StatusCode::BAD_REQUEST, Html(html)).into_response();
    }

    let Some(state_tok) = query.state.filter(|s| !s.is_empty()) else {
        let html = mcp_popup_html(
            "error",
            "<p style='color:#c0392b'><strong>Authorization failed</strong></p><p>Missing state parameter</p>",
            None,
        );
        return (StatusCode::BAD_REQUEST, Html(html)).into_response();
    };
    let _code = query.code.unwrap_or_default();

    let Ok(ws) = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await
    else {
        let html = mcp_popup_html(
            "error",
            "<p style='color:#c0392b'><strong>Authorization failed</strong></p><p>Workspace unavailable</p>",
            None,
        );
        return (StatusCode::BAD_REQUEST, Html(html)).into_response();
    };

    let expires = (Utc::now().timestamp() + 3600) as f64;
    match ws.mcp_manager.complete_oauth(&state_tok, "", expires).await {
        Ok(_) => {
            let html = mcp_popup_html(
                "success",
                "<p>Authorization successful!</p><p>This window will close shortly.</p>",
                Some(json!({ "clientKey": "", "agentId": ws.agent_id })),
            );
            (StatusCode::OK, Html(html)).into_response()
        }
        Err(err) => {
            let html = mcp_popup_html(
                "error",
                &format!("<p style='color:#c0392b'><strong>Authorization failed</strong></p><p>{err}</p>"),
                None,
            );
            (StatusCode::BAD_REQUEST, Html(html)).into_response()
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct McpOAuthStatusQuery {
    #[serde(default)]
    #[allow(dead_code)]
    session_id: Option<String>,
}

async fn oauth_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(_query): Query<McpOAuthStatusQuery>,
) -> ApiResult<CompactJson<Value>> {
    let client_key = params.require("client_key")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let info = ws.mcp_manager.get_client(client_key).await.ok_or_else(|| {
        ApiError::not_found_detail(format!("MCP client '{client_key}' not found"))
    })?;
    if let Some(st) = info.oauth_status {
        Ok(CompactJson(json!({
            "authorized": st.authorized,
            "expires_at": st.expires_at,
            "scope": st.scope,
            "can_revoke": st.can_revoke,
        })))
    } else {
        Ok(CompactJson(json!({
            "authorized": false,
            "expires_at": 0.0,
            "scope": "",
        })))
    }
}

async fn oauth_revoke(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let client_key = params.require("client_key")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    ws.mcp_manager
        .revoke_oauth(client_key)
        .await
        .map_err(ApiError::from)?;
    Ok(CompactJson(json!({ "revoked": true })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::build_app;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tempfile::tempdir;
    use tower::ServiceExt;

    #[tokio::test]
    async fn mcp_list_and_mcp_plugin_match_cases_49_and_50() {
        let tmp = tempdir().unwrap();
        let state = AppState::from_dirs(
            tmp.path().join("work"),
            tmp.path().join("secret"),
            tmp.path().join("backup"),
            Some(tmp.path().join("missing_dist")),
        )
        .await
        .unwrap();
        let app = build_app(state);

        // 49-mcp-list
        let r_mcp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/mcp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_mcp.status(), StatusCode::OK);
        let b_mcp = String::from_utf8(
            r_mcp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(b_mcp, "[]");

        // 50-mcp-plugin
        let r_plugin = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/mcp-plugin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_plugin.status(), StatusCode::OK);
        let b_plugin = String::from_utf8(
            r_plugin
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(
            b_plugin,
            r#"{"id":"qwenpaw-mcp","installed":false,"enabled":false,"status":"not_installed","diagnostics":[],"legacy_mcp_archived":false,"available":false,"official_plugins_path":"/market?tab=plugins&view=official","version":null,"update":null,"update_diagnostics":[],"upgrade":{"status":"skipped","diagnostics":[]},"workspace":{"id":"default","status":"unused","eligible":false,"diagnostics":[]}}"#
        );

        // Create & delete MCP client
        let create_req = Request::builder()
            .method("POST")
            .uri("/api/mcp")
            .body(Body::from(
                r#"{"client_key":"demo","client":{"name":"Demo MCP","transport":"stdio","command":"echo"}}"#,
            ))
            .unwrap();
        let r_create = app.clone().oneshot(create_req).await.unwrap();
        assert_eq!(r_create.status(), StatusCode::CREATED);

        let r_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/agents/default/mcp/demo")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_get.status(), StatusCode::OK);

        let r_pol = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/mcp/policy/demo")
                    .body(Body::from(
                        r#"{"default_effect":"allow","client_overrides":[],"tool_defaults":[],"tool_overrides":[],"unmanaged_rules_count":0}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_pol.status(), StatusCode::OK);

        let r_tog = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/mcp/toggle/demo")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_tog.status(), StatusCode::OK);
        let tog_val: Value =
            serde_json::from_slice(&r_tog.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(tog_val["enabled"], false);

        let r_del = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/mcp/demo")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_del.status(), StatusCode::OK);
    }
}

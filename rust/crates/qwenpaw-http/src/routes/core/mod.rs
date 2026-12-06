//! Core HTTP routes: system/health/version/doctor/runtime/console-frontend,
//! auth, settings/envs, and all `/config/*` endpoints (plus agent-scoped `/config/*`).

#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod settings_envs;
pub mod system;

use std::sync::Arc;

use axum::Router;

use crate::state::AppState;

pub fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(system::routes())
        .merge(auth::routes())
        .merge(settings_envs::routes())
        .merge(config::routes())
}

pub fn root_routes() -> Router<Arc<AppState>> {
    Router::new()
}

pub fn agent_scoped_routes() -> Router<Arc<AppState>> {
    config::routes()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use http_body_util::BodyExt;
    use qwenpaw_security::AuthService;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use tempfile::tempdir;
    use tower::ServiceExt;

    use crate::router::build_app;
    use crate::state::AppState;

    async fn test_app(tmp: &Path, console_dist: Option<PathBuf>) -> (Arc<AppState>, axum::Router) {
        let state = AppState::from_dirs(
            tmp.join("work"),
            tmp.join("secret"),
            tmp.join("backup"),
            Some(console_dist.unwrap_or_else(|| tmp.join("missing_dist"))),
        )
        .await
        .unwrap();
        let app = build_app(Arc::clone(&state));
        (state, app)
    }

    async fn call_str(
        app: &axum::Router,
        method: &str,
        uri: &str,
        body: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let mut builder = Request::builder().method(method).uri(uri);
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let req = builder
            .body(Body::from(body.unwrap_or("").to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn golden_parity_system_health_runtime_console_frontend() {
        let tmp = tempdir().unwrap();
        let (state, app) = test_app(tmp.path(), None).await;

        // 02-version
        let (st, hdrs, body) = call_str(&app, "GET", "/api/version", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"version":"2.3.1b3"}"#);
        assert!(hdrs.get("x-qwenpaw-profile-probe").is_none());

        // Profile probe echo + Cache-Control: no-store
        let nonce = "0123456789abcdef0123456789abcdef";
        let mut h = Sha256::new();
        h.update(nonce.as_bytes());
        h.update(b"\0");
        let norm = |p: &Path| -> Vec<u8> {
            let raw = p.to_string_lossy();
            if cfg!(windows) {
                raw.to_ascii_lowercase().replace('/', "\\").into_bytes()
            } else {
                raw.into_owned().into_bytes()
            }
        };
        h.update(norm(&state.working_dir));
        h.update(b"\0");
        h.update(norm(&state.secret_dir));
        let probe = format!("{nonce}.{}", hex::encode(h.finalize()));
        let probe_req = Request::builder()
            .uri("/api/version")
            .header("x-qwenpaw-profile-probe", probe)
            .body(Body::empty())
            .unwrap();
        let probe_resp = app.clone().oneshot(probe_req).await.unwrap();
        assert_eq!(
            probe_resp
                .headers()
                .get("x-qwenpaw-profile-probe")
                .and_then(|v| v.to_str().ok()),
            Some(nonce)
        );
        assert_eq!(
            probe_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        // 03-healthz (ready -> 200, starting -> 503)
        let (st, _, body) = call_str(&app, "GET", "/api/healthz", None).await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["status"], "ok");
        assert_eq!(v["agents_loaded"], json!(["default"]));
        assert!(v["uptime_seconds"].is_f64());

        state.startup_ready.store(false, Ordering::Release);
        let (st, _, body) = call_str(&app, "GET", "/api/healthz", None).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            r#"{"status":"starting","detail":"Background startup in progress"}"#
        );
        state.startup_ready.store(true, Ordering::Release);

        // 04-doctor-runtime
        let (st, _, body) = call_str(&app, "GET", "/api/doctor/runtime", None).await;
        assert_eq!(st, StatusCode::OK);
        let doc: Value = serde_json::from_str(&body).unwrap();
        assert!(doc["python_executable"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(doc["python_environment"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));

        // 05-runtime-clients (when QWENPAW_RUNTIME_MODE != "shared" -> 404 Not Found)
        let (st, _, body) = call_str(&app, "GET", "/api/runtime/clients", None).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(body, r#"{"detail":"Not Found"}"#);

        // 06-console-frontend (missing console -> 503 Console is not installed)
        let (st, _, body) = call_str(&app, "GET", "/api/console/frontend", None).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, r#"{"detail":"Console is not installed"}"#);

        // With console dist installed -> manifest + versioned assets
        let dist = tmp.path().join("dist_ok");
        std::fs::create_dir_all(dist.join("assets")).unwrap();
        std::fs::write(
            dist.join("index.html"),
            r#"<html><meta name="qwenpaw-console-protocol" content="7"></html>"#,
        )
        .unwrap();
        std::fs::write(dist.join("assets/app.js"), "console.log('ok');").unwrap();
        let (_st2, app2) = test_app(tmp.path(), Some(dist)).await;
        let (st, _, body) = call_str(&app2, "GET", "/api/console/frontend", None).await;
        assert_eq!(st, StatusCode::OK);
        let mf: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(mf["protocol"], 7);
        assert_eq!(mf["runtime_version"], "2.3.1b3");
        let build = mf["build"].as_str().unwrap();
        assert_eq!(build.len(), 24);
        let (st, hdrs, js) = call_str(
            &app2,
            "GET",
            &format!("/api/console/frontend/assets/{build}/assets/app.js"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(js, "console.log('ok');");
        assert_eq!(
            hdrs.get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }

    #[tokio::test]
    async fn golden_parity_auth_settings_and_envs() {
        let tmp = tempdir().unwrap();
        let (state, app) = test_app(tmp.path(), None).await;

        // 07-auth-status
        let (st, _, body) = call_str(&app, "GET", "/api/auth/status", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"enabled":false,"has_users":false}"#);

        // 08-settings-language & PUT
        let (st, _, body) = call_str(&app, "GET", "/api/settings/language", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"language":"en"}"#);

        let (st, _, body) = call_str(
            &app,
            "PUT",
            "/api/settings/language",
            Some(r#"{"language":"zh"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"language":"zh"}"#);

        let (st, _, _) = call_str(
            &app,
            "PUT",
            "/api/settings/language",
            Some(r#"{"language":"xx"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // 09-settings-offload-policy & PUT
        let (st, _, body) = call_str(&app, "GET", "/api/settings/offload-policy", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"default_action":"keep_foreground"}"#);

        let (st, _, body) = call_str(
            &app,
            "PUT",
            "/api/settings/offload-policy",
            Some(r#"{"default_action":"offload"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"default_action":"offload"}"#);

        // 10-settings-upload-limit
        let (st, _, body) = call_str(&app, "GET", "/api/settings/upload-limit", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"upload_max_size_mb":null}"#);

        // 11-envs-list & 12-envs-catalog + PATCH/PUT/reset/delete
        let (st, _, body) = call_str(&app, "GET", "/api/envs", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, "[]");

        let (st, hdrs, body) = call_str(&app, "GET", "/api/envs/catalog", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hdrs.get(header::VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        let cat: Vec<Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(cat.len(), 18);
        assert_eq!(cat[0]["key"], "QWENPAW_SHELL_MEMORY_LIMIT_MB");

        // Disable process env sync on isolated test EnvStore? Patch a test var and delete it cleanly.
        let (st, _, body) = call_str(
            &app,
            "PATCH",
            "/api/envs",
            Some(r#"{"QWENPAW_TEST_CUSTOM_KEY":"hello"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            body,
            r#"[{"key":"QWENPAW_TEST_CUSTOM_KEY","value":"hello"}]"#
        );

        let (st, _, _) = call_str(
            &app,
            "DELETE",
            "/api/envs/QWENPAW_SHELL_MEMORY_LIMIT_MB",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        let (st, _, body) =
            call_str(&app, "DELETE", "/api/envs/QWENPAW_TEST_CUSTOM_KEY", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, "[]");

        // Auth lifecycle with enabled override
        drop(app);
        let mut st_owned = Arc::try_unwrap(state).unwrap();
        st_owned.auth_service = Arc::new(
            AuthService::with_secret_store(
                st_owned.secret_dir.clone(),
                Arc::clone(&st_owned.secret_store),
            )
            .with_enabled_override(Some(true)),
        );
        let auth_app = build_app(Arc::new(st_owned));

        let (st, _, body) = call_str(
            &auth_app,
            "POST",
            "/api/auth/register",
            Some(r#"{"username":"alice","password":"pw1"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let reg_v: Value = serde_json::from_str(&body).unwrap();
        let tok = reg_v["token"].as_str().unwrap().to_string();

        let (st, _, body) = call_str(
            &auth_app,
            "POST",
            "/api/auth/login",
            Some(r#"{"username":"alice","password":"pw1"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let login_v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(login_v["username"], "alice");

        let ver_req = Request::builder()
            .uri("/api/auth/verify")
            .header("authorization", format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap();
        let ver_resp = auth_app.clone().oneshot(ver_req).await.unwrap();
        assert_eq!(ver_resp.status(), StatusCode::OK);

        let upd_req = Request::builder()
            .method("POST")
            .uri("/api/auth/update-profile")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok}"))
            .body(Body::from(
                r#"{"current_password":"pw1","new_username":"alice2"}"#,
            ))
            .unwrap();
        let upd_resp = auth_app.clone().oneshot(upd_req).await.unwrap();
        assert_eq!(upd_resp.status(), StatusCode::OK);
        let upd_v: Value =
            serde_json::from_slice(&upd_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(upd_v["username"], "alice2");
        let tok2 = upd_v["token"].as_str().unwrap().to_string();

        let rev_req = Request::builder()
            .method("POST")
            .uri("/api/auth/revoke-token")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {tok2}"))
            .body(Body::from("{}"))
            .unwrap();
        let rev_resp = auth_app.clone().oneshot(rev_req).await.unwrap();
        assert_eq!(rev_resp.status(), StatusCode::OK);

        // Log back in and revoke all tokens
        let (st, _, body) = call_str(
            &auth_app,
            "POST",
            "/api/auth/login",
            Some(r#"{"username":"alice2","password":"pw1"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tok3 = serde_json::from_str::<Value>(&body).unwrap()["token"]
            .as_str()
            .unwrap()
            .to_string();
        let rev_all_req = Request::builder()
            .method("POST")
            .uri("/api/auth/revoke-all-tokens")
            .header("authorization", format!("Bearer {tok3}"))
            .body(Body::empty())
            .unwrap();
        let rev_all_resp = auth_app.clone().oneshot(rev_all_req).await.unwrap();
        assert_eq!(rev_all_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn golden_parity_config_cases_13_through_28_and_agent_scoped() {
        let tmp = tempdir().unwrap();
        let (_state, app) = test_app(tmp.path(), None).await;

        // 13-config-channels
        let (st, hdrs, body13) = call_str(&app, "GET", "/api/config/channels", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hdrs.get(header::VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        let ch13: Value = serde_json::from_str(&body13).unwrap();
        assert_eq!(ch13.as_object().unwrap().len(), 19);
        assert_eq!(ch13["console"]["isBuiltin"], true);
        assert_eq!(ch13["imessage"]["isBuiltin"], false);

        // 14-config-channels-types
        let (st, _, body14) = call_str(&app, "GET", "/api/config/channels/types", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            body14,
            r#"["imessage","discord","dingtalk","feishu","qq","telegram","mattermost","mqtt","console","matrix","voice","sip","wecom","xiaoyi","yuanbao","wechat","slack","onebot","azure_bot"]"#
        );

        // 15-config-channels-schemas (exact byte-for-byte parity with golden!)
        let (st, hdrs, body15) = call_str(&app, "GET", "/api/config/channels/schemas", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hdrs.get(header::VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        assert_eq!(body15, include_str!("channel_schemas.json"));

        // Agent-scoped /api/agents/default/config/channels PUT + GET round-trip
        let (st, _, _) = call_str(
            &app,
            "PUT",
            "/api/agents/default/config/channels/telegram",
            Some(
                r#"{"enabled":true,"bot_token":"123:abc","base_url":"https://api.telegram.org/"}"#,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, got_tg) = call_str(&app, "GET", "/api/config/channels/telegram", None).await;
        assert_eq!(st, StatusCode::OK);
        let tg_v: Value = serde_json::from_str(&got_tg).unwrap();
        assert_eq!(tg_v["enabled"], true);
        assert_eq!(tg_v["base_url"], "https://api.telegram.org");

        // Regression: slack.allow_from stays null even when agent_cfg.channels is persisted (Some)
        let (st_ch, _, body_ch_after) = call_str(&app, "GET", "/api/config/channels", None).await;
        assert_eq!(st_ch, StatusCode::OK);
        let ch_after: Value = serde_json::from_str(&body_ch_after).unwrap();
        assert_eq!(ch_after["slack"]["allow_from"], Value::Null);

        // 16-config-heartbeat & PUT
        let (st, _, body16) = call_str(&app, "GET", "/api/config/heartbeat", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            body16,
            r#"{"enabled":false,"every":"6h","target":"main","timeoutSeconds":300,"activeHours":null}"#
        );
        let (st, _, hb_put) = call_str(
            &app,
            "PUT",
            "/api/agents/default/config/heartbeat",
            Some(r#"{"enabled":true,"every":"1h","target":"last","timeoutSeconds":120}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hb_put,
            r#"{"enabled":true,"every":"1h","target":"last","timeoutSeconds":120,"activeHours":null}"#
        );

        // 17-config-theme & PUT & DELETE
        let (st, _, body17) = call_str(&app, "GET", "/api/config/theme", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body17, "{}");
        let (st, _, t_put) = call_str(
            &app,
            "PUT",
            "/api/config/theme",
            Some(r##"{"accent":"#ff0000"}"##),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(t_put, r##"{"accent":"#ff0000"}"##);
        let (st, _, _) = call_str(&app, "DELETE", "/api/config/theme", None).await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // 18-config-user-timezone & PUT
        let (st, _, body18) = call_str(&app, "GET", "/api/config/user-timezone", None).await;
        assert_eq!(st, StatusCode::OK);
        let tz_v: Value = serde_json::from_str(&body18).unwrap();
        assert!(tz_v["timezone"].as_str().is_some());
        let (st, _, tz_put) = call_str(
            &app,
            "PUT",
            "/api/config/user-timezone",
            Some(r#"{"timezone":"Asia/Beijing"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(tz_put, r#"{"timezone":"Asia/Shanghai"}"#);

        // 19-config-acp
        let (st, _, body19) = call_str(&app, "GET", "/api/config/acp", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            body19,
            r#"{"node_path":"","agents":{"opencode":{"enabled":true,"command":"opencode","args":["acp"],"env":{},"trusted":true,"tool_parse_mode":"update_detail","stdio_buffer_limit_bytes":52428800},"qwen_code":{"enabled":true,"command":"qwen","args":["--acp"],"env":{},"trusted":true,"tool_parse_mode":"call_detail","stdio_buffer_limit_bytes":52428800},"claude_code":{"enabled":true,"command":"npx","args":["-y","@zed-industries/claude-agent-acp"],"env":{},"trusted":true,"tool_parse_mode":"update_detail","stdio_buffer_limit_bytes":52428800},"codex":{"enabled":true,"command":"npx","args":["-y","@zed-industries/codex-acp"],"env":{},"trusted":true,"tool_parse_mode":"call_detail","stdio_buffer_limit_bytes":52428800}}}"#
        );

        // 20-config-agents-llm-routing
        let (st, _, body20) = call_str(&app, "GET", "/api/config/agents/llm-routing", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            body20,
            r#"{"enabled":false,"mode":"local_first","local":{"provider_id":"","model":""},"cloud":null}"#
        );

        // 21-config-security-tool-guard
        let (st, _, body21) = call_str(&app, "GET", "/api/config/security/tool-guard", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            body21,
            r#"{"enabled":true,"guarded_tools":null,"denied_tools":[],"auto_denied_rules":["SAFETY_CHECKS_DESTRUCTIVE_COMMAND"],"custom_rules":[],"disabled_rules":[],"shell_evasion_checks":{"command_substitution":false,"obfuscated_flags":false,"backslash_escaped_whitespace":false,"backslash_escaped_operators":false,"newlines":false,"comment_quote_desync":false,"quoted_newline":false}}"#
        );

        // 22-config-security-tool-guard-rules
        let (st, hdrs, body22) = call_str(
            &app,
            "GET",
            "/api/config/security/tool-guard/builtin-rules",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hdrs.get(header::VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        let rules: Vec<Value> = serde_json::from_str(&body22).unwrap();
        assert_eq!(rules.len(), 24);
        assert_eq!(rules[0]["id"], "TOOL_CMD_DANGEROUS_RM");

        // 23-config-security-file-guard
        let (st, _, body23) = call_str(&app, "GET", "/api/config/security/file-guard", None).await;
        assert_eq!(st, StatusCode::OK);
        let fg: Value = serde_json::from_str(&body23).unwrap();
        assert_eq!(fg["enabled"], true);
        assert_eq!(fg["allow_preview_outside_workspace"], true);
        assert!(fg["paths"].as_array().unwrap().len() >= 2);

        // 24-config-security-sandbox
        let (st, _, body24) = call_str(&app, "GET", "/api/config/security/sandbox", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            body24,
            r#"{"enabled":false,"effective":false,"reason":null}"#
        );

        // 25-config-security-sandbox-deny
        let (st, _, body25) = call_str(
            &app,
            "GET",
            "/api/config/security/sandbox/deny-paths-protection",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        if !cfg!(windows) {
            assert_eq!(
                body25,
                r#"{"active":false,"protected_paths":[],"failed_paths":[],"platform_supported":false,"message":"Deny paths protection via ACLs is only available on Windows."}"#
            );
        }

        // 26-config-security-skill-scanner
        let (st, _, body26) =
            call_str(&app, "GET", "/api/config/security/skill-scanner", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body26, r#"{"mode":"warn","timeout":30,"whitelist":[]}"#);

        // 27-config-security-skill-scanner-history
        let (st, _, body27) = call_str(
            &app,
            "GET",
            "/api/config/security/skill-scanner/blocked-history",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body27, "[]");

        // Whitelist add/duplicate/delete
        let (st, _, wl_add) = call_str(
            &app,
            "POST",
            "/api/config/security/skill-scanner/whitelist",
            Some(r#"{"skill_name":"my-skill","content_hash":"abc"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(wl_add, r#"{"whitelisted":true,"skill_name":"my-skill"}"#);
        let (st, _, _) = call_str(
            &app,
            "POST",
            "/api/config/security/skill-scanner/whitelist",
            Some(r#"{"skill_name":"my-skill","content_hash":"abc"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        let (st, _, _) = call_str(
            &app,
            "DELETE",
            "/api/config/security/skill-scanner/whitelist/my-skill",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // 28-config-security-allow-no-auth-hosts + PUT validation
        let (st, _, body28) = call_str(
            &app,
            "GET",
            "/api/config/security/allow-no-auth-hosts",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body28, r#"{"hosts":["127.0.0.1","::1"]}"#);
        let (st, _, _) = call_str(
            &app,
            "PUT",
            "/api/config/security/allow-no-auth-hosts",
            Some(r#"{"hosts":["not-an-ip"]}"#),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, put28) = call_str(
            &app,
            "PUT",
            "/api/config/security/allow-no-auth-hosts",
            Some(r#"{"hosts":["127.0.0.1"," 10.0.0.1 ","10.0.0.1"]}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(put28, r#"{"hosts":["127.0.0.1","10.0.0.1"]}"#);
    }

    #[tokio::test]
    async fn additional_core_endpoints_qr_conflict_acp_history_runtime() {
        let tmp = tempdir().unwrap();
        let (_state, app) = test_app(tmp.path(), None).await;

        // QR code fetch -> status -> delete -> unsupported channel 404
        let (st, _, _) = call_str(&app, "GET", "/api/config/channels/discord/qrcode", None).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _, qr_body) =
            call_str(&app, "GET", "/api/config/channels/wechat/qrcode", None).await;
        assert_eq!(st, StatusCode::OK);
        let qr_v: Value = serde_json::from_str(&qr_body).unwrap();
        let tok = qr_v["poll_token"].as_str().unwrap();
        assert!(qr_v["qrcode_img"].as_str().unwrap().contains("<svg"));

        let (st, _, qr_st) = call_str(
            &app,
            "GET",
            &format!("/api/config/channels/wechat/qrcode/status?token={tok}"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<Value>(&qr_st).unwrap()["status"],
            "pending"
        );

        let (st, _, _) = call_str(
            &app,
            "DELETE",
            &format!("/api/config/channels/wechat/qrcode?token={tok}"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // Channel health / restart / conflict-check
        let (st, _, _) = call_str(&app, "GET", "/api/config/channels/telegram/health", None).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _, _) = call_str(
            &app,
            "POST",
            "/api/config/channels/telegram/restart",
            Some("{}"),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _, cc) = call_str(
            &app,
            "POST",
            "/api/config/channels/telegram/conflict-check",
            Some(r#"{"enabled":true,"bot_token":"123:abc"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(cc, r#"{"conflict":false,"agents":[]}"#);

        // ACP agent get/put & invalid tool_parse_mode
        let (st, _, acp_one) = call_str(&app, "GET", "/api/config/acp/opencode", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<Value>(&acp_one).unwrap()["command"],
            "opencode"
        );
        let (st, _, _) = call_str(
            &app,
            "PUT",
            "/api/config/acp/opencode",
            Some(r#"{"enabled":true,"command":"opencode","tool_parse_mode":"bad_mode"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, _) = call_str(
            &app,
            "PUT",
            "/api/config/acp/opencode",
            Some(r#"{"enabled":false,"command":"opencode","tool_parse_mode":"call_title"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Sandbox query preview & blocked history delete
        let (st, _, sb_q) = call_str(
            &app,
            "GET",
            "/api/config/security/sandbox?enabled=true",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<Value>(&sb_q).unwrap()["enabled"],
            true
        );

        let (st, _, _) = call_str(
            &app,
            "DELETE",
            "/api/config/security/skill-scanner/blocked-history/0",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _, clr) = call_str(
            &app,
            "DELETE",
            "/api/config/security/skill-scanner/blocked-history",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(clr, r#"{"cleared":true}"#);

        // Runtime boundary helper checks
        assert!(
            super::system::authenticate_runtime_with("", "shared", "tok", "tok", false).is_ok()
        );
        assert!(
            super::system::authenticate_runtime_with("rt-1", "shared", "tok", "tok", false)
                .is_err()
        );
        assert!(
            super::system::authenticate_runtime_with("", "standalone", "tok", "tok", false)
                .is_err()
        );
        assert!(
            super::system::authenticate_runtime_with("", "shared", "tok", "wrong", false).is_err()
        );
        assert_eq!(
            super::system::authenticate_runtime_with("", "shared", "tok", "tok", true)
                .unwrap_err()
                .status,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}

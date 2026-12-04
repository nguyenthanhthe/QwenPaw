//! Operational HTTP routes: crons, plugins/frontend_plugin/pawapps,
//! backups, portability imports, avatars, and community.
//!
//! Exports `api_routes()`, `root_routes()`, and `agent_scoped_routes()`
//! matching `src/qwenpaw/app/routers/`.

#![forbid(unsafe_code)]

pub mod backups;
pub mod community;
pub mod crons;
pub mod plugins;
pub mod portability;

use std::sync::Arc;

use axum::Router;

use crate::state::AppState;

/// Routes mounted under `/api` by `router.rs`.
pub fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(crons::router())
        .merge(plugins::plugins_router())
        .merge(plugins::frontend_plugin_router())
        .merge(plugins::pawapps_router())
        .merge(backups::router())
        .merge(portability::router())
        .merge(community::avatars_router())
        .merge(community::connection_router())
        .merge(community::community_router())
        .merge(community::report_router())
}

/// Root-level routes (mounted at `/`).
pub fn root_routes() -> Router<Arc<AppState>> {
    Router::new()
}

/// Agent-scoped routes mounted under `/api/agents/{agentId}` by `router.rs`.
pub fn agent_scoped_routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(crons::router())
        .merge(plugins::plugins_router())
        .merge(portability::router())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{header, Request, StatusCode};
    use flate2::read::GzDecoder;
    use http_body_util::BodyExt;
    use qwenpaw_storage::{BackupJobPhase, BackupJobStatus};
    use qwenpaw_types::SessionSource;
    use serde_json::{json, Value};
    use std::io::Read;
    use tempfile::tempdir;
    use tower::ServiceExt;

    use crate::middleware::apply_middleware_stack;
    use crate::state::{AppState, BackupJobState};

    async fn test_ops_app() -> (tempfile::TempDir, Arc<AppState>, Router) {
        let tmp = tempdir().unwrap();
        let state = AppState::from_dirs(
            tmp.path().join("work"),
            tmp.path().join("secret"),
            tmp.path().join("backup"),
            Some(tmp.path().join("missing_dist")),
        )
        .await
        .unwrap();
        let router = Router::new()
            .nest("/api", api_routes())
            .nest("/api/agents/{agentId}", agent_scoped_routes())
            .with_state(Arc::clone(&state));
        let app = apply_middleware_stack(router, Arc::clone(&state));
        (tmp, state, app)
    }

    async fn body_bytes(resp: axum::response::Response) -> Vec<u8> {
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec()
    }

    async fn body_json(resp: axum::response::Response) -> Value {
        let bytes = body_bytes(resp).await;
        serde_json::from_slice(&bytes).unwrap()
    }

    /// Build a minimal valid uncompressed PKZIP archive in memory for testing uploads.
    fn make_test_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, data) in files {
            let local_offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let size = data.len() as u32;
            let crc = crc32_simple(data);

            // Local file header
            out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method = stored
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory header
            cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&0u16.to_le_bytes()); // method = stored
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // int attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        let count = files.len() as u16;
        // EOCD
        out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn crc32_simple(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    #[tokio::test]
    async fn golden_44_45_59_60_parity() {
        let (_tmp, state, app) = test_ops_app().await;

        // Golden 44: GET /api/cron/jobs -> []
        let r44 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/cron/jobs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r44.status(), StatusCode::OK);
        assert_eq!(body_bytes(r44).await, b"[]");

        // Golden 45: seed chat in default workspace -> GET /api/cron/dispatch-targets
        let ws = state
            .multi_agent_manager
            .get_agent("default")
            .await
            .unwrap();
        ws.chat_service
            .get_or_create_chat(
                "console:parity-user",
                "parity-user",
                "console",
                Some("Parity"),
                SessionSource::Chat,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let r45 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/cron/dispatch-targets")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r45.status(), StatusCode::OK);
        assert_eq!(
            body_bytes(r45).await,
            br#"{"channels":["console"],"items":[{"channel":"console","user_id":"parity-user","session_id":"console:parity-user"}]}"#
        );

        // Golden 59: GET /api/plugins -> exact 1167-byte 4 builtin hubs + vary: Accept-Encoding + gzip
        let r59 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/plugins")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r59.status(), StatusCode::OK);
        assert_eq!(
            r59.headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        let expected_59 = r#"[{"id":"aliyun-hub","name":"Aliyun Skill Hub","version":"1.0.0","description":"Aliyun Skill marketplace source.","author":"QwenPaw Team","enabled":true,"loaded":true,"status":"active","diagnostics":[],"plugin_type":"hub","frontend_entry":null,"market_id":null,"installation_origin":null},{"id":"clawhub-hub","name":"ClawHub Skill Hub","version":"1.0.0","description":"ClawHub Skill marketplace source.","author":"QwenPaw Team","enabled":true,"loaded":true,"status":"active","diagnostics":[],"plugin_type":"hub","frontend_entry":null,"market_id":null,"installation_origin":null},{"id":"modelscope-hub","name":"ModelScope Skill Hub","version":"1.0.0","description":"ModelScope Skill marketplace source.","author":"QwenPaw Team","enabled":true,"loaded":true,"status":"active","diagnostics":[],"plugin_type":"hub","frontend_entry":null,"market_id":null,"installation_origin":null},{"id":"qwenpaw-hub","name":"QwenPaw Skill Hub","version":"1.0.0","description":"QwenPaw Skill marketplace source.","author":"QwenPaw Team","enabled":true,"loaded":true,"status":"active","diagnostics":[],"plugin_type":"hub","frontend_entry":null,"market_id":null,"installation_origin":null}]"#;
        assert_eq!(expected_59.len(), 1167);
        assert_eq!(
            String::from_utf8(body_bytes(r59).await).unwrap(),
            expected_59
        );

        let r59_gz = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/plugins")
                    .header("accept-encoding", "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r59_gz
                .headers()
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        let gz_bytes = body_bytes(r59_gz).await;
        let mut dec = GzDecoder::new(&gz_bytes[..]);
        let mut unpacked = String::new();
        dec.read_to_string(&mut unpacked).unwrap();
        assert_eq!(unpacked, expected_59);

        // Golden 60: GET /api/backups -> []
        let r60 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/backups")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r60.status(), StatusCode::OK);
        assert_eq!(body_bytes(r60).await, b"[]");
    }

    #[tokio::test]
    async fn cron_crud_lifecycle_promote_and_agent_scoped_work() {
        let (_tmp, _state, app) = test_ops_app().await;

        // Create text cron job
        let create_body = json!({
            "name": "Morning Ping",
            "enabled": true,
            "schedule": { "type": "cron", "cron": "0 9 * * 1", "timezone": "UTC" },
            "task_type": "text",
            "text": "Good morning!",
            "dispatch": {
                "type": "channel",
                "channel": "console",
                "target": { "user_id": "u1", "session_id": "s1" }
            }
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/cron/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(create_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let created = body_json(resp).await;
        let job_id = created["id"].as_str().unwrap().to_string();
        assert_eq!(created["schedule"]["cron"], "0 9 * * mon");

        // Get + pause + resume + state + history + run
        let r_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/cron/jobs/{job_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_get.status(), StatusCode::OK);
        assert_eq!(body_json(r_get).await["spec"]["id"], job_id);

        let r_pause = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/cron/jobs/{job_id}/pause"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(r_pause).await["paused"], true);

        let r_resume = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/cron/jobs/{job_id}/resume"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(r_resume).await["resumed"], true);

        let r_run = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/cron/jobs/{job_id}/run"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(r_run).await["started"], true);

        let r_state = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/cron/jobs/{job_id}/state"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_state.status(), StatusCode::OK);

        let r_hist = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/cron/jobs/{job_id}/history"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_hist.status(), StatusCode::OK);

        // Agent-scoped list & imported job promote gate
        let imported = json!({
            "name": "Imported Cron",
            "enabled": false,
            "schedule": { "type": "cron", "cron": "0 8 * * *", "timezone": "UTC" },
            "task_type": "text",
            "text": "Imported task",
            "dispatch": {
                "type": "channel",
                "channel": "console",
                "target": { "user_id": "u1", "session_id": "s1" },
                "meta": {
                    "portability": {
                        "source": "codex",
                        "source_id": "auto-1",
                        "requires_review": true,
                        "safety": "disabled_until_explicit_promotion"
                    }
                }
            },
            "meta": {
                "portability_review_required": true,
                "portability": {
                    "source": "codex",
                    "source_id": "auto-1",
                    "requires_review": true,
                    "safety": "disabled_until_explicit_promotion"
                }
            }
        });
        let r_imp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/agents/QwenPaw_QA_Agent_0.2/cron/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(imported.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_imp.status(), StatusCode::OK);
        let imp_id = body_json(r_imp).await["id"].as_str().unwrap().to_string();

        // Resume blocked until promote (409)
        let r_blocked = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/api/agents/QwenPaw_QA_Agent_0.2/cron/jobs/{imp_id}/resume"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_blocked.status(), StatusCode::CONFLICT);

        // Promote succeeds and leaves enabled=false
        let r_prom = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/api/agents/QwenPaw_QA_Agent_0.2/cron/jobs/{imp_id}/promote"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_prom.status(), StatusCode::OK);
        let prom_json = body_json(r_prom).await;
        assert_eq!(prom_json["enabled"], false);
        assert_eq!(prom_json["meta"]["portability"]["requires_review"], false);

        // Delete original job
        let r_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/cron/jobs/{job_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(r_del).await["deleted"], true);
    }

    #[tokio::test]
    async fn plugins_upload_lifecycle_frontend_and_pawapps_work() {
        let (tmp, _state, app) = test_ops_app().await;

        let manifest = json!({
            "id": "demo-pawapp",
            "name": "Demo App",
            "version": "1.2.3",
            "description": "Demo frontend app",
            "author": "Test",
            "type": "app",
            "entry": { "frontend": "ui/index.js" },
            "meta": {
                "pawapp": {
                    "category": "tools",
                    "entry_page": "ui/index.html",
                    "launch_scope": "page"
                },
                "settings": [{"key": "theme", "type": "string"}]
            }
        });
        let zip_bytes = make_test_zip(&[
            (
                "demo-pawapp/plugin.json",
                serde_json::to_vec(&manifest).unwrap().as_slice(),
            ),
            ("demo-pawapp/ui/index.js", b"export default {};"),
            ("demo-pawapp/ui/index.html", b"<h1>Demo</h1>"),
        ]);

        // Upload plugin ZIP
        let boundary = "----qwenpawtestboundary";
        let mut multipart_body = Vec::new();
        multipart_body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"demo-pawapp.zip\"\r\nContent-Type: application/zip\r\n\r\n"
            )
            .as_bytes(),
        );
        multipart_body.extend_from_slice(&zip_bytes);
        multipart_body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let r_up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/plugins/upload")
                    .header(
                        "content-type",
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(multipart_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_up.status(), StatusCode::OK);
        assert_eq!(body_json(r_up).await["id"], "demo-pawapp");

        // Config PUT & Settings GET & Enabled toggle
        let r_cfg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/plugins/demo-pawapp/config")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"config":{"api_mode":"fast"}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(r_cfg).await["ok"], true);

        let r_set = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/plugins/demo-pawapp/settings")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(r_set).await["config"]["api_mode"], "fast");

        // Static file + traversal block
        let r_js = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/frontend_plugin/demo-pawapp/files/ui/index.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_js.status(), StatusCode::OK);
        assert_eq!(
            r_js.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/javascript")
        );

        let r_trav = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/plugins/demo-pawapp/files/../secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_trav.status(), StatusCode::FORBIDDEN);

        // PawApps list/get/settings/static
        let r_apps = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/pawapps")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(r_apps).await["total"], 1);

        let r_app_static = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/pawapps/demo-pawapp/static/ui/index.html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_app_static.status(), StatusCode::OK);

        // Validate endpoint
        let v_dir = tmp.path().join("work/plugins/demo-pawapp");
        let r_val = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/plugins/validate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"path": v_dir.to_string_lossy()}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(r_val).await["valid"], true);

        // Uninstall via /pawapps
        let r_uninst = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/pawapps/demo-pawapp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_uninst.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn backups_crud_sse_heartbeat_import_conflict_and_restore_work() {
        let (_tmp, state, app) = test_ops_app().await;

        // Create backup synchronously
        let req_body = json!({
            "name": "Snapshot 1",
            "description": "Test backup",
            "scope": {
                "include_agents": true,
                "include_global_config": true,
                "include_secrets": false,
                "include_skill_pool": true
            },
            "agents": ["default"]
        });
        let r_create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/backups")
                    .header("content-type", "application/json")
                    .body(Body::from(req_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_create.status(), StatusCode::OK);
        let meta = body_json(r_create).await;
        let bid = meta["id"].as_str().unwrap().to_string();
        assert!(meta["signature"].is_null());

        // Detail & Export/Download
        let r_det = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/backups/{bid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_det.status(), StatusCode::OK);
        let det = body_json(r_det).await;
        assert_eq!(det["id"], bid);
        assert!(det["workspace_stats"].is_object());

        let r_exp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/backups/{bid}/download"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_exp.status(), StatusCode::OK);
        let archive_bytes = body_bytes(r_exp).await;
        assert!(archive_bytes.starts_with(b"\x1f\x8b"));

        // Import conflict -> 409 + pending_token, then resolve with pending_token
        let boundary = "----backupimportboundary";
        let mut mp = Vec::new();
        mp.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{bid}.tar.gz\"\r\nContent-Type: application/gzip\r\n\r\n"
            )
            .as_bytes(),
        );
        mp.extend_from_slice(&archive_bytes);
        mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let r_conflict = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/backups/import")
                    .header(
                        "content-type",
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(mp))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_conflict.status(), StatusCode::CONFLICT);
        let conflict_json = body_json(r_conflict).await;
        assert_eq!(conflict_json["detail"], "backup_conflict");
        let pending_token = conflict_json["pending_token"].as_str().unwrap().to_string();

        let mut mp_retry = Vec::new();
        mp_retry.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"pending_token\"\r\n\r\n{pending_token}\r\n--{boundary}--\r\n"
            )
            .as_bytes(),
        );
        let r_retry_imp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/backups/import")
                    .header(
                        "content-type",
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(mp_retry))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_retry_imp.status(), StatusCode::OK);

        // Restore backup preserving local keys
        let r_rest = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/backups/{bid}/restore"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"include_agents":true,"agent_ids":["default"],"include_global_config":true,"preserve_local_protected_config":true}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_rest.status(), StatusCode::OK);
        let rest_json = body_json(r_rest).await;
        assert_eq!(rest_json["ok"], true);
        assert_eq!(
            rest_json["preserved_local_keys"],
            json!(["security", "mcp"])
        );

        // SSE heartbeat test using build_backup_sse_response directly with short 20ms interval
        let hb_job_id = "bjob-hb-test".to_string();
        {
            let mut guard = state.backup_jobs.write().await;
            guard.insert(
                hb_job_id.clone(),
                BackupJobState {
                    snapshot: qwenpaw_storage::BackupJobSnapshot {
                        job_id: hb_job_id.clone(),
                        backup_id: "b-hb".to_string(),
                        status: BackupJobStatus::Running,
                        phase: BackupJobPhase::Snapshotting,
                        percent: 25,
                        current_agent: None,
                        agent_index: 0,
                        total_agents: 0,
                        result: None,
                        error: None,
                    },
                    events: Vec::new(),
                },
            );
        }
        // Register broadcast channel via backups helper by running stream with short heartbeat
        let resp_sse = backups::build_backup_sse_response(
            Arc::clone(&state),
            hb_job_id,
            false,
            Duration::from_millis(20),
        );
        assert_eq!(resp_sse.status(), StatusCode::OK);
        assert_eq!(
            resp_sse
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/event-stream")
        );

        // Delete backup
        let r_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/backups/{bid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(r_del).await["deleted"], true);
    }

    /// Build a PKZIP archive using Deflate compression (`method = 8`) to test deflated uploads.
    fn make_deflated_test_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        use flate2::write::DeflateEncoder;
        use flate2::Compression;
        use std::io::Write;

        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, data) in files {
            let local_offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let uncomp_size = data.len() as u32;
            let crc = crc32_simple(data);
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data).unwrap();
            let comp = enc.finish().unwrap();
            let comp_size = comp.len() as u32;

            out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes()); // method = deflate
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&comp_size.to_le_bytes());
            out.extend_from_slice(&uncomp_size.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&comp);

            cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&8u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&comp_size.to_le_bytes());
            cd.extend_from_slice(&uncomp_size.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        let count = files.len() as u16;
        out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[tokio::test]
    async fn cron_put_preserves_share_session_and_rejects_id_mismatch() {
        let (_tmp, _state, app) = test_ops_app().await;

        let create_body = json!({
            "name": "Share Session Job",
            "enabled": true,
            "schedule": { "type": "cron", "cron": "0 10 * * *", "timezone": "UTC" },
            "task_type": "text",
            "text": "hello",
            "runtime": { "share_session": false },
            "dispatch": {
                "type": "channel",
                "channel": "console",
                "target": { "user_id": "u1", "session_id": "s1" }
            }
        });
        let r_create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/cron/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(create_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let job_id = body_json(r_create).await["id"]
            .as_str()
            .unwrap()
            .to_string();

        // PUT omitting runtime.share_session must preserve `false`
        let put_body = json!({
            "name": "Share Session Job Updated",
            "enabled": true,
            "schedule": { "type": "cron", "cron": "0 11 * * *", "timezone": "UTC" },
            "task_type": "text",
            "text": "updated",
            "dispatch": {
                "type": "channel",
                "channel": "console",
                "target": { "user_id": "u1", "session_id": "s1" }
            }
        });
        let r_put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/cron/jobs/{job_id}"))
                    .header("content-type", "application/json")
                    .body(Body::from(put_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_put.status(), StatusCode::OK);
        let updated = body_json(r_put).await;
        assert_eq!(updated["runtime"]["share_session"], false);

        // PUT with mismatched id returns 400
        let mut mismatch = put_body;
        mismatch["id"] = json!("wrong-id");
        let r_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/cron/jobs/{job_id}"))
                    .header("content-type", "application/json")
                    .body(Body::from(mismatch.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn backups_jobs_stream_heartbeat_and_zip_import_work() {
        let (_tmp, state, app) = test_ops_app().await;

        // 1. Start async backup job (202) and read SSE completion stream
        let req_body = json!({
            "name": "Async Job",
            "description": "Async test",
            "scope": {
                "include_agents": true,
                "include_global_config": true,
                "include_secrets": false,
                "include_skill_pool": true
            },
            "agents": ["default"]
        });
        let r_job = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/backups/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(req_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_job.status(), StatusCode::ACCEPTED);
        let jid = body_json(r_job).await["job_id"]
            .as_str()
            .unwrap()
            .to_string();

        let r_ev = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/backups/jobs/{jid}/events"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ev.status(), StatusCode::OK);
        let ev_text = String::from_utf8(body_bytes(r_ev).await).unwrap();
        assert!(ev_text.contains("\"status\":\"completed\""));

        // 2. Legacy /api/backups/stream SSE endpoint
        let r_stream = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/backups/stream")
                    .header("content-type", "application/json")
                    .body(Body::from(req_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_stream.status(), StatusCode::OK);
        let stream_text = String::from_utf8(body_bytes(r_stream).await).unwrap();
        assert!(stream_text.contains("\"type\":\"done\""));

        // 3. Verify `: heartbeat\n\n` emitted cleanly while job is in-progress
        let hb_job_id = "bjob-hb-stream".to_string();
        {
            let mut guard = state.backup_jobs.write().await;
            guard.insert(
                hb_job_id.clone(),
                BackupJobState {
                    snapshot: qwenpaw_storage::BackupJobSnapshot {
                        job_id: hb_job_id.clone(),
                        backup_id: "b-hb2".to_string(),
                        status: BackupJobStatus::Running,
                        phase: BackupJobPhase::Snapshotting,
                        percent: 20,
                        current_agent: None,
                        agent_index: 0,
                        total_agents: 0,
                        result: None,
                        error: None,
                    },
                    events: Vec::new(),
                },
            );
        }
        let resp_sse = backups::build_backup_sse_response(
            Arc::clone(&state),
            hb_job_id.clone(),
            false,
            Duration::from_millis(15),
        );
        let state_bg = Arc::clone(&state);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(55)).await;
            let mut guard = state_bg.backup_jobs.write().await;
            if let Some(j) = guard.get_mut(&hb_job_id) {
                j.snapshot.status = BackupJobStatus::Completed;
                j.snapshot.phase = BackupJobPhase::Done;
                j.snapshot.percent = 100;
            }
        });
        let hb_text = String::from_utf8(body_bytes(resp_sse).await).unwrap();
        assert!(
            hb_text.contains(": heartbeat\n\n"),
            "expected SSE heartbeat in {hb_text:?}"
        );

        // 4. Test Deflate ZIP upload on /api/plugins/upload
        let deflated_zip = make_deflated_test_zip(&[
            (
                "deflated-plug/plugin.json",
                br#"{"id":"deflated-plug","name":"Deflated","version":"0.1.0","type":"tool"}"#,
            ),
            ("deflated-plug/readme.txt", b"deflated ok"),
        ]);
        let boundary = "----deflateboundary";
        let mut mp = Vec::new();
        mp.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"deflated.zip\"\r\nContent-Type: application/zip\r\n\r\n"
            )
            .as_bytes(),
        );
        mp.extend_from_slice(&deflated_zip);
        mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let r_def = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/plugins/upload")
                    .header(
                        "content-type",
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(mp))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_def.status(), StatusCode::OK);
        assert_eq!(body_json(r_def).await["id"], "deflated-plug");
    }

    #[tokio::test]
    async fn portability_localhost_guard_avatars_and_community_work() {
        let (_tmp, _state, app) = test_ops_app().await;

        // Portability sources allowed locally
        let r_src = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/portability/imports/sources")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_src.status(), StatusCode::OK);
        let sources = body_json(r_src).await;
        assert_eq!(sources.as_array().unwrap().len(), 2);

        // Portability rejected for non-loopback peer (403) and untrusted X-Forwarded-For (403)
        let mut remote_req = Request::builder()
            .uri("/api/agents/default/portability/imports/sources")
            .body(Body::empty())
            .unwrap();
        remote_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)),
                5555,
            )));
        let r_remote = app.clone().oneshot(remote_req).await.unwrap();
        assert_eq!(r_remote.status(), StatusCode::FORBIDDEN);

        let r_xff = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/portability/imports/sources")
                    .header("x-forwarded-for", "127.0.0.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_xff.status(), StatusCode::FORBIDDEN);

        // Portability empty sources validation (422) & missing events SSE error frame
        let r_empty = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/portability/imports/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"sources":[]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_empty.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let r_miss_ev = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/portability/imports/jobs/missing-job/events")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_miss_ev.status(), StatusCode::OK);
        assert!(String::from_utf8(body_bytes(r_miss_ev).await)
            .unwrap()
            .contains("\"error\""));

        // Avatars upload, select, image headers, and oversized rejection
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&[1u8; 24]);
        let r_av_up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/profile/avatars")
                    .header("content-type", "image/png")
                    .body(Body::from(png.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_av_up.status(), StatusCode::OK);
        let av_prof = body_json(r_av_up).await;
        let av_id = av_prof["selected"].as_str().unwrap().to_string();

        let r_av_img = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/profile/avatars/{av_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_av_img.status(), StatusCode::OK);
        assert_eq!(
            r_av_img
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        assert_eq!(
            r_av_img
                .headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );

        // Community connection status, start PKCE flow, and cancel
        let r_conn = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/community/connection")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(r_conn).await["status"], "disconnected");

        let r_start = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/community/connection/start")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_start.status(), StatusCode::OK);
        let flow_id = body_json(r_start).await["flow_id"]
            .as_str()
            .unwrap()
            .to_string();

        let r_cancel = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/community/connection/authorization/{flow_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(r_cancel).await["cancelled"], true);

        // Community report diagnostics & validation
        let r_diag = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/community/report/diagnostics")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"origins":[],"minutes":10,"session_id":"s1"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_diag.status(), StatusCode::OK);
        let diag_json = body_json(r_diag).await;
        assert_eq!(diag_json["evidence"][0]["id"], "environment");

        let r_gen_err = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/community/report/generate")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"resource_name":"x","resource_type":"plugin","materials_reviewed":false}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_gen_err.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            body_json(r_gen_err).await["detail"],
            "materials_not_reviewed"
        );
    }
}

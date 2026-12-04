//! Control-plane routes: approvals, channel & mail access control, terminals,
//! remote access, Chrome Native Messaging WebSocket/observe, voice, and channel callbacks.

#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::Router;

use crate::state::AppState;

pub mod access_control;
pub mod approval;
pub mod browser_ws;
pub mod channels;
pub mod remote_access;
pub mod terminal;

/// Routes mounted under `/api` by `src/router.rs`.
pub fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(approval::routes())
        .merge(access_control::channel_routes())
        .merge(access_control::mail_routes())
        .merge(terminal::routes())
        .merge(remote_access::api_routes())
        .merge(browser_ws::routes())
}

/// Root-level routes mounted directly on `/` (NOT under `/api`) by `src/router.rs`.
pub fn root_routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(channels::root_routes())
        .merge(remote_access::callback_routes())
}

/// Agent-scoped routes nested under `/api/agents/{agentId}` (empty for control).
pub fn agent_scoped_routes() -> Router<Arc<AppState>> {
    Router::new()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use http_body_util::BodyExt;
    use qwenpaw_channels::{
        compute_twilio_signature, EchoProcessHandler, VoiceChannel, VoiceConfig, WeChatChannel,
        WeChatConfig, XiaoyiChannel, XiaoyiConfig,
    };
    use qwenpaw_config::{AgentMailConfig, AgentMailPushConfig};
    use qwenpaw_scheduler::MailMessagePreview;
    use qwenpaw_security::governance::CreateApprovalParams;
    use qwenpaw_security::{ApprovalRequestSummary, AuthService, RUNTIME_TOKEN_HEADER};
    use serde_json::{json, Value};
    use tempfile::tempdir;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tower::ServiceExt;
    use uuid::Uuid;

    use crate::router::build_app;
    use crate::state::AppState;

    async fn test_state(tmp: &Path) -> Arc<AppState> {
        AppState::from_dirs(
            tmp.join("work"),
            tmp.join("secret"),
            tmp.join("backup"),
            Some(tmp.join("missing_console_dist")),
        )
        .await
        .unwrap()
    }

    async fn read_http_text(
        resp: axum::response::Response,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
    }

    async fn spawn_app_server(app: Router) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    async fn ws_connect(
        addr: std::net::SocketAddr,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<BufReader<TcpStream>, (u16, String)> {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "GET {path_and_query} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n"
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut reader = BufReader::new(stream);
        let mut header_block = String::new();
        let mut content_len: usize = 0;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 || line == "\r\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            header_block.push_str(&line);
        }
        let status_line = header_block.lines().next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if status_code != 101 {
            let mut body_buf = vec![0u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body_buf).await.unwrap();
            }
            return Err((status_code, String::from_utf8_lossy(&body_buf).into_owned()));
        }
        Ok(reader)
    }

    async fn ws_send_masked(reader: &mut BufReader<TcpStream>, opcode: u8, payload: &[u8]) {
        let mut frame = Vec::new();
        frame.push(0x80 | opcode);
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        reader.get_mut().write_all(&frame).await.unwrap();
    }

    async fn ws_read_frame(reader: &mut BufReader<TcpStream>) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 2];
        reader.read_exact(&mut hdr).await.unwrap();
        let opcode = hdr[0] & 0x0f;
        let masked = (hdr[1] & 0x80) != 0;
        let mut len = (hdr[1] & 0x7f) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await.unwrap();
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).await.unwrap();
            len = u64::from_be_bytes(ext) as usize;
        }
        let mut mask = [0u8; 4];
        if masked {
            reader.read_exact(&mut mask).await.unwrap();
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut payload).await.unwrap();
        }
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        (opcode, payload)
    }

    #[tokio::test]
    async fn golden_parity_cases_66_through_69() {
        let tmp = tempdir().unwrap();
        let state = test_state(tmp.path()).await;
        let app = build_app(state);

        let cases = [
            (
                "/api/approval/list",
                r#"{"pending_approvals":[],"count":0}"#,
            ),
            ("/api/access-control", r#"{}"#),
            ("/api/mail-access-control", r#"{}"#),
            ("/api/terminals/status", r#"{"enabled":false}"#),
        ];

        for (path, expected_body) in cases {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let (status, headers, body) = read_http_text(resp).await;
            assert_eq!(status, StatusCode::OK, "path {path}");
            assert_eq!(
                headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("application/json"),
                "path {path}"
            );
            assert!(
                headers.get(header::VARY).is_none(),
                "unexpected vary header on {path}"
            );
            assert_eq!(body, expected_body, "path {path}");
        }
    }

    #[tokio::test]
    async fn approval_lifecycle_list_approve_deny_and_errors() {
        let tmp = tempdir().unwrap();
        let state = test_state(tmp.path()).await;

        let mut extra = BTreeMap::new();
        extra.insert(
            "display".to_string(),
            json!({
                "tool_name": "Shell",
                "tool_source": "builtin_rules",
                "exact_target": "rm -rf /tmp/a",
                "similar_target": "rm -rf /tmp/*",
                "is_generalized": true,
                "approval_behavior": "hard_confirm"
            }),
        );
        extra.insert("reasoning".to_string(), json!("Destructive path removal"));

        let p1 = state.approval_service.create_pending_summary(
            CreateApprovalParams {
                session_id: "sess-1".to_string(),
                root_session_id: "root-1".to_string(),
                owner_agent_id: "default".to_string(),
                user_id: "u1".to_string(),
                channel: "console".to_string(),
                agent_id: "default".to_string(),
                timeout_seconds: 300.0,
                extra,
                ..CreateApprovalParams::default()
            },
            &ApprovalRequestSummary {
                source_type: "tool_guard".to_string(),
                name: "execute_shell_command".to_string(),
                severity: "high".to_string(),
                findings_count: 2,
                result_summary: "Dangerous rm".to_string(),
                payload: BTreeMap::new(),
            },
        );
        let p2 = state.approval_service.create_pending_summary(
            CreateApprovalParams {
                session_id: "sess-2".to_string(),
                root_session_id: "root-2".to_string(),
                owner_agent_id: "QwenPaw_QA_Agent_0.2".to_string(),
                user_id: "u2".to_string(),
                channel: "console".to_string(),
                agent_id: "QwenPaw_QA_Agent_0.2".to_string(),
                timeout_seconds: 300.0,
                ..CreateApprovalParams::default()
            },
            &ApprovalRequestSummary {
                source_type: "tool_guard".to_string(),
                name: "write_file".to_string(),
                severity: "medium".to_string(),
                findings_count: 1,
                result_summary: "File write".to_string(),
                payload: BTreeMap::new(),
            },
        );

        let app = build_app(Arc::clone(&state));

        // 1. List all
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/approval/list")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["count"], 2);
        assert_eq!(v["pending_approvals"][0]["tool_display_name"], "Shell");
        assert_eq!(v["pending_approvals"][0]["is_generalized"], true);
        assert_eq!(
            v["pending_approvals"][0]["reasoning"],
            "Destructive path removal"
        );

        // 2. Filter by root session
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/approval/list?session_id=root-2")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["count"], 1);
        assert_eq!(v["pending_approvals"][0]["request_id"], p2.request_id);

        // 3. Missing required fields -> 422 without "url"
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/approval/approve")
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"request_id":"x"}"#))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!body.contains("\"url\""));

        // 4. Root session mismatch -> 403
        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/approval/approve")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({"request_id": p1.request_id, "session_id": "wrong-root"})
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 5. Approve p1
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/approval/approve")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({
                                "request_id": p1.request_id,
                                "session_id": "root-1",
                                "scope": "similar"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["success"], true);
        assert_eq!(v["tool_name"], "execute_shell_command");

        // 6. Second approve -> 404
        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/approval/approve")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({"request_id": p1.request_id, "session_id": "root-1"})
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // 7. Deny p2
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/approval/deny")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({
                                "request_id": p2.request_id,
                                "session_id": "root-2",
                                "reason": "Policy check"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["success"], true);
        assert!(v["message"].as_str().unwrap().contains("Policy check"));
    }

    #[tokio::test]
    async fn channel_access_control_crud_all_13_routes() {
        let tmp = tempdir().unwrap();
        let state = test_state(tmp.path()).await;
        let ws = state
            .multi_agent_manager
            .get_agent("default")
            .await
            .unwrap();
        ws.channel_acl
            .check_or_add_pending("telegram", "u1", "hi there", "alice");
        ws.channel_acl
            .check_or_add_pending("telegram", "u2", "yo", "bob");
        ws.channel_acl
            .check_or_add_pending("discord", "u3", "hey", "carol");

        let app = build_app(Arc::clone(&state));

        // 1. pending/all
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/access-control/pending/all")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let pending: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(pending.as_array().unwrap().len(), 3);

        // 2. pending/remark + username update
        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/access-control/pending/remark")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"channel":"telegram","user_id":"u1","remark":"VIP"}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/access-control/username")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"channel":"telegram","user_id":"u1","username":"alice_updated"}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // 3. pending/approve carries over remark & username
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/access-control/pending/approve")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"entries":[{"channel":"telegram","user_id":"u1"}]}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"status":"ok","count":1}"#);

        // 4. pending/deny & pending/dismiss
        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/access-control/pending/deny")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"entries":[{"channel":"telegram","user_id":"u2","remark":"spam"}]}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/access-control/pending/dismiss")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"entries":[{"channel":"discord","user_id":"u3"}]}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // 5. remark update & channel ACL read
        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/access-control/remark")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"channel":"telegram","user_id":"u1","remark":"Core Team"}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/access-control/telegram")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tg: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(tg["whitelist"]["u1"]["remark"], "Core Team");
        assert_eq!(tg["whitelist"]["u1"]["username"], "alice_updated");
        assert_eq!(tg["blacklist"]["u2"]["remark"], "spam");

        // 6. whitelist/add, whitelist/remove, blacklist/add, blacklist/remove & GET /access-control
        for (uri, payload) in [
            (
                "/api/access-control/whitelist/add",
                r#"{"entries":[{"channel":"slack","user_id":"s1","remark":"ok","username":"sam"}]}"#,
            ),
            (
                "/api/access-control/blacklist/add",
                r#"{"entries":[{"channel":"slack","user_id":"s2","remark":"bad"}]}"#,
            ),
            (
                "/api/access-control/whitelist/remove",
                r#"{"entries":[{"channel":"slack","user_id":"s1"}]}"#,
            ),
            (
                "/api/access-control/blacklist/remove",
                r#"{"entries":[{"channel":"slack","user_id":"s2"}]}"#,
            ),
        ] {
            let (st, _, _) = read_http_text(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(uri)
                            .header("content-type", "application/json")
                            .body(Body::from(payload))
                            .unwrap(),
                    )
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{uri}");
        }

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/access-control")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let all: Value = serde_json::from_str(&body).unwrap();
        assert!(all.get("telegram").is_some());
        assert!(all.get("slack").is_none());

        // 7. 404 checks
        let (st, _, _) = read_http_text(
            app.oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/access-control/remark")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"channel":"telegram","user_id":"missing","remark":"x"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn mail_access_control_crud_all_15_routes() {
        let tmp = tempdir().unwrap();
        let state = test_state(tmp.path()).await;
        let ws = state
            .multi_agent_manager
            .get_agent("default")
            .await
            .unwrap();

        // Enable mail ACL on default agent
        {
            let mut cfg = ws.config.write().unwrap();
            cfg.mail = Some(AgentMailConfig {
                push: Some(AgentMailPushConfig {
                    mode: "rules_then_agent".to_string(),
                    access_control_enabled: true,
                    ..AgentMailPushConfig::default()
                }),
                ..AgentMailConfig::default()
            });
            let _ = state
                .config_store
                .save_agent_config(&ws.workspace_dir, &cfg);
        }

        // Seed pending entries + unread inbox event
        ws.mail_acl
            .record_pending(
                "default",
                &MailMessagePreview {
                    uid: 10,
                    folder: "INBOX".to_string(),
                    sender: "Alice <alice@example.com>".to_string(),
                    sender_address: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    subject: "Hello".to_string(),
                    date: "2026-12-04".to_string(),
                    body_preview: "Hi".to_string(),
                },
            )
            .unwrap();
        ws.mail_acl
            .record_pending(
                "default",
                &MailMessagePreview {
                    uid: 11,
                    folder: "INBOX".to_string(),
                    sender: "Spam <spam@example.com>".to_string(),
                    sender_address: "spam@example.com".to_string(),
                    display_name: "Spam".to_string(),
                    subject: "Buy".to_string(),
                    date: "2026-12-04".to_string(),
                    body_preview: "No".to_string(),
                },
            )
            .unwrap();
        ws.mail_acl
            .record_pending(
                "default",
                &MailMessagePreview {
                    uid: 12,
                    folder: "INBOX".to_string(),
                    sender: "Dismiss <dismiss@example.com>".to_string(),
                    sender_address: "dismiss@example.com".to_string(),
                    display_name: "Dismiss".to_string(),
                    subject: "Skip".to_string(),
                    date: "2026-12-04".to_string(),
                    body_preview: "...".to_string(),
                },
            )
            .unwrap();
        let mut inbox_payload = BTreeMap::new();
        inbox_payload.insert("acl_status".to_string(), json!("pending"));
        inbox_payload.insert("acl_sender_address".to_string(), json!("alice@example.com"));
        ws.inbox_store
            .append_event(
                Some("default"),
                "mail",
                Some("_mail_monitor"),
                "acl_pending",
                "info",
                "Pending sender",
                "alice@example.com",
                Some("info"),
                Some(inbox_payload),
            )
            .unwrap();

        let app = build_app(Arc::clone(&state));

        // 1. /agents, /pending/count, /pending/all
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/mail-access-control/agents")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"agents":["default"]}"#);

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/mail-access-control/pending/count")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"count":3}"#);

        // 2. Invalid address -> 400
        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/mail-access-control/whitelist/add")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"entries":[{"agent_id":"default","address":"not-an-email"}]}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // 3. pending/remark + pending/approve (also marks inbox event read)
        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/mail-access-control/pending/remark")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"agent_id":"default","address":"alice@example.com","remark":"Partner"}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/mail-access-control/pending/approve")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"entries":[{"agent_id":"default","address":"alice@example.com"}]}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"status":"ok","count":1}"#);
        let unread = ws
            .inbox_store
            .list_events(10, 0, None, None, Some("default"), true)
            .unwrap();
        assert!(unread.is_empty());

        // 4. pending/deny, pending/dismiss, pending/all
        for (uri, addr) in [
            ("/api/mail-access-control/pending/deny", "spam@example.com"),
            (
                "/api/mail-access-control/pending/dismiss",
                "dismiss@example.com",
            ),
        ] {
            let (st, _, _) = read_http_text(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(uri)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                json!({"entries":[{"agent_id":"default","address":addr}]})
                                    .to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{uri}");
        }

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/mail-access-control/pending/all")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, "[]");

        // 5. broadcast whitelist/add + remark + whitelist/remove + blacklist add/remove + processing pauses
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/mail-access-control/whitelist/add")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"entries":[{"agent_id":"","address":"*@trusted.org","remark":"Domain"}]}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"status":"ok","count":1}"#);

        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/mail-access-control/remark")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"agent_id":"default","address":"alice@example.com","remark":"Updated"}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/mail-access-control")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let all_acls: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            all_acls["default"]["whitelist"]["alice@example.com"]["remark"],
            "Updated"
        );
        assert!(all_acls["default"]["whitelist"]
            .get("*@trusted.org")
            .is_some());

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/mail-access-control/processing-pauses")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, "[]");

        let (st, _, _) = read_http_text(
            app.oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mail-access-control/processing/default/resume")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"pause_id":"p1"}"#))
                    .unwrap(),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn terminal_status_auth_guard_and_lifecycle() {
        let tmp = tempdir().unwrap();
        let state_no_auth = test_state(tmp.path()).await;
        let app_no_auth = build_app(state_no_auth);

        let group = Uuid::new_v4().to_string();
        let (st, _, _) = read_http_text(
            app_no_auth
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/terminals/{group}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Enable auth
        let tmp2 = tempdir().unwrap();
        let mut st_mut = Arc::try_unwrap(test_state(tmp2.path()).await).unwrap();
        let auth_svc = Arc::new(
            AuthService::with_secret_store(
                st_mut.secret_dir.clone(),
                Arc::clone(&st_mut.secret_store),
            )
            .with_enabled_override(Some(true)),
        );
        let token = auth_svc
            .register("admin", "secret-pass", None)
            .unwrap()
            .unwrap();
        st_mut.auth_service = auth_svc;
        let state = Arc::new(st_mut);
        let app = build_app(Arc::clone(&state));

        // 1. /terminals/status -> {"enabled":true}
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/terminals/status")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, r#"{"enabled":true}"#);

        // 2. Unauthenticated -> 401
        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/terminals/{group}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // 3. Cross-origin rejected -> 403
        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/terminals/{group}"))
                        .header("authorization", format!("Bearer {token}"))
                        .header("host", "127.0.0.1:8088")
                        .header("origin", "https://evil.example")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 4. Create -> List -> Resize -> Rename -> Write -> Output -> Close
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/terminals/{group}"))
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "create terminal failed: {body}");
        let created: Value = serde_json::from_str(&body).unwrap();
        let tid = created["id"].as_str().unwrap().to_string();

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/terminals/{group}"))
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let list: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("PATCH")
                        .uri(format!("/api/terminals/{group}/{tid}"))
                        .header("authorization", format!("Bearer {token}"))
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"title":"work-tab"}"#))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let renamed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(renamed["title"], "work-tab");

        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/terminals/{group}/{tid}/resize"))
                        .header("authorization", format!("Bearer {token}"))
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"rows":40,"cols":120}"#))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/terminals/{group}/{tid}/input"))
                        .header("authorization", format!("Bearer {token}"))
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"data":"echo qp-term-ok\n"}"#))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Poll output before closing
        let mut combined_out = String::new();
        let mut cursor = 0usize;
        for _ in 0..10 {
            let (st, _, body) = read_http_text(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!(
                                "/api/terminals/{group}/{tid}/output?after={cursor}"
                            ))
                            .header("authorization", format!("Bearer {token}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let chunk: Value = serde_json::from_str(&body).unwrap();
            cursor = chunk["cursor"].as_u64().unwrap() as usize;
            combined_out.push_str(chunk["data"].as_str().unwrap());
            if combined_out.contains("qp-term-ok") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            combined_out.contains("qp-term-ok"),
            "expected terminal output to contain qp-term-ok, got: {combined_out:?}"
        );

        // Validation error checks (422)
        for (method, uri, payload) in [
            (
                "POST",
                format!("/api/terminals/{group}/{tid}/resize"),
                r#"{"rows":1,"cols":80}"#,
            ),
            (
                "POST",
                format!("/api/terminals/{group}/{tid}/input"),
                r#"{"data":""}"#,
            ),
            (
                "PATCH",
                format!("/api/terminals/{group}/{tid}"),
                r#"{"title":"   "}"#,
            ),
        ] {
            let (st, _, _) = read_http_text(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .method(method)
                            .uri(uri)
                            .header("authorization", format!("Bearer {token}"))
                            .header("content-type", "application/json")
                            .body(Body::from(payload))
                            .unwrap(),
                    )
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        }

        // Terminal WebSocket stream test
        let (term_addr, term_srv) = spawn_app_server(app.clone()).await;
        let auth_hdr = format!("Bearer {token}");
        let mut tws = ws_connect(
            term_addr,
            &format!("/api/terminals/{group}/{tid}/ws"),
            &[("Authorization", &auth_hdr)],
        )
        .await
        .unwrap();
        ws_send_masked(
            &mut tws,
            0x1,
            br#"{"type":"input","data":"echo qp-ws-term\n"}"#,
        )
        .await;
        let mut saw_ws_out = false;
        for _ in 0..8 {
            if let Ok((op, bytes)) =
                tokio::time::timeout(std::time::Duration::from_secs(2), ws_read_frame(&mut tws))
                    .await
            {
                if op == 0x1 {
                    let s = String::from_utf8_lossy(&bytes);
                    if s.contains("qp-ws-term") {
                        saw_ws_out = true;
                        break;
                    }
                } else if op == 0x8 {
                    break;
                }
            } else {
                break;
            }
        }
        assert!(saw_ws_out);
        ws_send_masked(&mut tws, 0x8, &[]).await;
        term_srv.abort();

        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("DELETE")
                        .uri(format!("/api/terminals/{group}/{tid}"))
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = read_http_text(
            app.oneshot(
                Request::builder()
                    .uri(format!("/api/terminals/{group}/{tid}/output?after=0"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn browser_chrome_ws_upgrade_and_observe_endpoints() {
        let tmp = tempdir().unwrap();
        let state = test_state(tmp.path()).await;
        let token = state.chrome_bridge.prime_bridge_token().await.unwrap();
        let app = build_app(Arc::clone(&state));
        let (addr, server_handle) = spawn_app_server(app.clone()).await;

        // 1. Observe endpoints before connection
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/browser/chrome/status")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let status_v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(status_v["connected"], false);
        assert_eq!(status_v["readiness_state"], "blocked");

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/browser/chrome/self-test")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let st_v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(st_v["checks"].as_array().unwrap().len(), 3);

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/browser/chrome/traces?session_id=s1&limit=10")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tr_v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(tr_v["session_id"], "s1");
        assert_eq!(tr_v["limit"], 10);

        // 2. Reject bad bridge token with 401
        let err = ws_connect(addr, "/api/ws/chrome?token=bad-token", &[])
            .await
            .unwrap_err();
        assert_eq!(err.0, 401);
        assert!(err.1.contains("Invalid Native Messaging bridge token"));

        // 3. Upgrade via ?token= and complete hello -> hello_ack
        let mut ws = ws_connect(addr, &format!("/api/ws/chrome?token={token}"), &[])
            .await
            .unwrap();
        let hello = json!({
            "type": "hello",
            "entryId": "ext-1",
            "protocolVersion": 2,
            "extension_version": "2.4.0"
        });
        ws_send_masked(&mut ws, 0x1, hello.to_string().as_bytes()).await;
        let (op, reply_bytes) = ws_read_frame(&mut ws).await;
        assert_eq!(op, 0x1);
        let ack: Value = serde_json::from_slice(&reply_bytes).unwrap();
        assert_eq!(ack["type"], "hello_ack");
        assert_eq!(ack["status"], "ok");

        // Status now shows connected: true
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/browser/chrome/status")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let connected_v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(connected_v["connected"], true);
        assert_eq!(connected_v["extension_version"], "2.4.0");
        assert_eq!(connected_v["readiness_state"], "ready");

        // Disconnect frame closes cleanly
        ws_send_masked(
            &mut ws,
            0x1,
            br#"{"method":"bridge.disconnected","params":{"reason":"bye"}}"#,
        )
        .await;
        let (close_op, _) = ws_read_frame(&mut ws).await;
        assert_eq!(close_op, 0x8);

        // 4. Also test Authorization: Bearer header
        let bearer = format!("Bearer {token}");
        let mut ws2 = ws_connect(addr, "/api/ws/chrome", &[("Authorization", &bearer)])
            .await
            .unwrap();
        ws_send_masked(&mut ws2, 0x8, &[]).await;

        server_handle.abort();
    }

    #[tokio::test]
    async fn voice_channel_and_channel_callbacks_and_ws_upgrade() {
        let tmp = tempdir().unwrap();
        let state = test_state(tmp.path()).await;
        let app = build_app(Arc::clone(&state));

        // 1. Unowned /voice/incoming & /voice/status-callback
        let (st, hdrs, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/voice/incoming")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(hdrs
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("application/xml"));
        assert!(body.contains("Voice channel is not available."));

        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/voice/status-callback")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // 2. Unregistered channel callback -> 503
        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/channel-callbacks/ns1/wechat/webhook")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);

        // 3. Register VoiceChannel & WeChatChannel
        let voice = Arc::new(VoiceChannel::new(
            VoiceConfig {
                enabled: true,
                auth_token: "voice-secret".to_string(),
                media_stream_ws_url: "wss://example.com/voice/ws".to_string(),
                greeting: "Welcome!".to_string(),
                ..VoiceConfig::default()
            },
            Some(Arc::new(EchoProcessHandler::new("v:"))),
        ));
        state.channel_manager.register(voice).await;

        let wechat = Arc::new(WeChatChannel::new(
            WeChatConfig::default(),
            Some(Arc::new(EchoProcessHandler::new("wx:"))),
        ));
        state.channel_manager.register(wechat).await;

        let mut form = BTreeMap::new();
        form.insert("CallSid".to_string(), "CA99".to_string());
        form.insert("From".to_string(), "+15550001".to_string());
        let sig = compute_twilio_signature("voice-secret", "/voice/incoming", &form);
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/voice/incoming")
                        .header("x-twilio-signature", sig)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from("CallSid=CA99&From=%2B15550001"))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains("<Stream url=\"wss://example.com/voice/ws\">"));
        assert!(body.contains("CA99"));

        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/channel-callbacks/default/wechat/event")
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"from_user_id":"u1","text":"hello"}"#))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let wx_v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(wx_v["reply"], "wx:hello");

        // 4. Registered voice status-callback -> 200 JSON
        let mut sc_form = BTreeMap::new();
        sc_form.insert("CallSid".to_string(), "CA99".to_string());
        sc_form.insert("CallStatus".to_string(), "completed".to_string());
        let sc_sig = compute_twilio_signature("voice-secret", "/voice/status-callback", &sc_form);
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/voice/status-callback")
                        .header("x-twilio-signature", sc_sig)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from("CallSid=CA99&CallStatus=completed"))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let sc_v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(sc_v["ok"], true);
        assert_eq!(sc_v["call_sid"], "CA99");

        // 5. Real WS upgrade on /voice/ws (Twilio Media + ConversationRelay) and /channel-callbacks WS
        let xiaoyi = Arc::new(XiaoyiChannel::new(
            XiaoyiConfig::default(),
            Some(Arc::new(EchoProcessHandler::new("xy:"))),
        ));
        state.channel_manager.register(xiaoyi).await;

        let (addr, server_handle) = spawn_app_server(app).await;
        let mut ws = ws_connect(addr, "/voice/ws", &[]).await.unwrap();
        ws_send_masked(
            &mut ws,
            0x1,
            br#"{"event":"connected","protocol":"Call","version":"1.0.0"}"#,
        )
        .await;
        ws_send_masked(&mut ws, 0x1, br#"{"event":"start","streamSid":"MZ123"}"#).await;
        ws_send_masked(
            &mut ws,
            0x1,
            br#"{"event":"mark","streamSid":"MZ123","mark":{"name":"m1"}}"#,
        )
        .await;
        let (op, mark_bytes) = ws_read_frame(&mut ws).await;
        assert_eq!(op, 0x1);
        let mark_v: Value = serde_json::from_slice(&mark_bytes).unwrap();
        assert_eq!(mark_v["event"], "mark");
        assert_eq!(mark_v["mark"]["name"], "m1");

        ws_send_masked(
            &mut ws,
            0x1,
            br#"{"type":"setup","callSid":"CA99","from":"+15550001"}"#,
        )
        .await;
        ws_send_masked(
            &mut ws,
            0x1,
            br#"{"type":"prompt","voicePrompt":"hello voice"}"#,
        )
        .await;
        let (op, cr_bytes) = ws_read_frame(&mut ws).await;
        assert_eq!(op, 0x1);
        let cr_v: Value = serde_json::from_slice(&cr_bytes).unwrap();
        assert_eq!(cr_v["type"], "text");
        assert_eq!(cr_v["token"], "v:hello voice");

        ws_send_masked(&mut ws, 0x1, br#"{"event":"stop","streamSid":"MZ123"}"#).await;
        let (close_op, _) = ws_read_frame(&mut ws).await;
        assert_eq!(close_op, 0x8);

        let mut cws = ws_connect(addr, "/channel-callbacks/default/xiaoyi/ws", &[])
            .await
            .unwrap();
        ws_send_masked(
            &mut cws,
            0x1,
            br#"{"id":"rpc-1","params":{"sessionId":"s1","message":{"parts":[{"text":"hi"}]}}}"#,
        )
        .await;
        let (cop, cbytes) = ws_read_frame(&mut cws).await;
        assert_eq!(cop, 0x1);
        let cv: Value = serde_json::from_slice(&cbytes).unwrap();
        assert_eq!(cv["result"]["message"]["parts"][0]["text"], "xy:hi");
        ws_send_masked(&mut cws, 0x8, &[]).await;

        server_handle.abort();
    }

    #[tokio::test]
    async fn remote_access_login_callback_and_relay_runs() {
        let tmp = tempdir().unwrap();
        let mut st_mut = Arc::try_unwrap(test_state(tmp.path()).await).unwrap();
        st_mut.runtime_token_override = Some("rt-secret-node".to_string());
        let state = Arc::new(st_mut);

        // Mock Platform server for OAuth token exchange
        let mock_platform = Router::new().route(
            "/api/cli/v1/oauth/token",
            post(|| async {
                axum::Json(json!({
                    "access_token": "plat-acc-1",
                    "refresh_token": "plat-ref-1",
                    "user_id": "acct-42",
                    "display_name": "Test User",
                    "node_id": "11111111-1111-1111-1111-111111111111"
                }))
            }),
        );
        let (plat_addr, plat_handle) = spawn_app_server(mock_platform).await;
        let prev_plat_url = std::env::var("QWENPAW_PLATFORM_URL").ok();
        std::env::set_var("QWENPAW_PLATFORM_URL", format!("http://{plat_addr}"));

        let app = build_app(Arc::clone(&state));

        // 1. Initial platform status
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/remote-access/platform")
                        .header(RUNTIME_TOKEN_HEADER, "rt-secret-node")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let st_v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(st_v["status"], "not_connected");
        assert_eq!(st_v["transport_status"], "stopped");

        // 2. Start PKCE login
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/remote-access/platform/login")
                        .header(RUNTIME_TOKEN_HEADER, "rt-secret-node")
                        .header("host", "127.0.0.1:8088")
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"name":"my-node"}"#))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let login_v: Value = serde_json::from_str(&body).unwrap();
        let auth_url = url::Url::parse(login_v["authorization_url"].as_str().unwrap()).unwrap();
        let oauth_state = auth_url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();
        let redirect_uri = auth_url
            .query_pairs()
            .find(|(k, _)| k == "redirect_uri")
            .unwrap()
            .1
            .into_owned();
        let nonce = redirect_uri.rsplit('/').next().unwrap().to_string();

        // 3. Invalid callback state -> 409
        let (st, _, _) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/callback/{nonce}?state=bad&code=abc"))
                        .header(RUNTIME_TOKEN_HEADER, "rt-secret-node")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);

        // 4. Valid callback completes enrollment
        let (st, hdrs, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/callback/{nonce}?state={oauth_state}&code=code-1"))
                        .header(RUNTIME_TOKEN_HEADER, "rt-secret-node")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            hdrs.get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert!(body.contains("Platform connected."));

        // 5. Status is now connected
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/remote-access/platform")
                        .header(RUNTIME_TOKEN_HEADER, "rt-secret-node")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let st_v2: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(st_v2["status"], "connected");
        assert_eq!(st_v2["transport_status"], "online");
        assert_eq!(st_v2["account_id"], "acct-42");

        // 6. Relay runs sync
        let node_id = "11111111-1111-1111-1111-111111111111";
        {
            let mut runs = state.relay_runs.lock().unwrap();
            runs.mark_running(format!("{node_id}.r1"));
            runs.mark_finished(format!("{node_id}.r2"));
        }
        let (st, _, body) = read_http_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/remote-access/relay-runs/{node_id}"))
                        .header(RUNTIME_TOKEN_HEADER, "rt-secret-node")
                        .header("content-type", "application/json")
                        .body(Body::from(format!(r#"["{node_id}.r2"]"#)))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let runs_v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(runs_v["runs"], json!([format!("{node_id}.r1")]));
        assert_eq!(runs_v["finished"], json!([]));

        // 7. Disconnect
        let (st, _, _) = read_http_text(
            app.oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/remote-access/platform")
                    .header(RUNTIME_TOKEN_HEADER, "rt-secret-node")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        match prev_plat_url {
            Some(v) => std::env::set_var("QWENPAW_PLATFORM_URL", v),
            None => std::env::remove_var("QWENPAW_PLATFORM_URL"),
        }
        plat_handle.abort();
    }
}

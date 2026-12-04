//! Comprehensive unit & live mock HTTP/WS integration tests for `qwenpaw-hub`.

#![forbid(unsafe_code)]

use async_trait::async_trait;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use qwenpaw_hub::control::{HubControlService, HubPawAppRecord, RuntimeState};
use qwenpaw_hub::model_gateway::ModelGateway;
use qwenpaw_hub::observability::{LangfuseExporter, ObservabilityConfig, TraceObservation};
use qwenpaw_hub::provisioner::{
    decode_docker_log_stream, DockerProvisioner, LocalProvisioner, RuntimeProvisioner, RuntimeSpec,
};
use qwenpaw_hub::remote_access::{
    decode_frame, encode_frame, PlatformRuntimeConnection, RelayFrame, RelayFrameType,
    RemoteAccessConfig, RemoteOperation, RemoteOperationHandler, RemoteOperationResult,
    CONSOLE_REQUEST_OP,
};
use qwenpaw_hub::tunnel::{
    extract_trycloudflare_url, StaticTunnelDriver, TunnelConfig, TunnelKind, TunnelManager,
    TunnelState,
};
use qwenpaw_providers::catalog::ProviderManager;
use qwenpaw_providers::types::{
    ChatModel, ChatRequest, ChatResponse, ChatStream, FinishReason, StreamEvent,
};
use qwenpaw_types::usage::TokenUsageRecord;
use qwenpaw_types::{QwenPawError, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

fn make_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// ---------------------------------------------------------------------------
// 1. SQLite HubControlService CRUD, credentials, settings, audit, overview
// ---------------------------------------------------------------------------

#[test]
fn hub_control_service_sqlite_crud_and_overview() {
    let dir = make_temp_dir("qwenpaw-hub-ctrl");
    let db_path = dir.join("control.db");
    let svc = HubControlService::open(&db_path).unwrap();

    let admin = svc
        .create_user("alice", "Alice Admin", "admin", Some("tenant-a"))
        .unwrap();
    let member = svc
        .create_user("bob", "Bob User", "user", Some("tenant-a"))
        .unwrap();
    assert_eq!(svc.list_users().unwrap().len(), 2);

    svc.set_user_disabled(&member.user_id, true).unwrap();
    assert!(svc.get_user(&member.user_id).unwrap().unwrap().disabled);

    // Credentials: issue, verify, revoke
    let (cred, raw_tok) = svc
        .issue_credential(
            "tenant-a",
            &admin.user_id,
            "api_token",
            "ci-key",
            vec!["runtimes:read".into()],
        )
        .unwrap();
    let verified = svc.verify_credential(&raw_tok).unwrap().unwrap();
    assert_eq!(verified.credential_id, cred.credential_id);
    assert_eq!(svc.list_credentials(Some("tenant-a")).unwrap().len(), 1);

    // Settings
    let mut settings = svc.get_settings().unwrap();
    assert_eq!(settings.registration_mode, "closed");
    settings.registration_mode = "invite".to_string();
    settings.member_token_limit = Some(500_000);
    let updated_settings = svc.update_settings(&settings).unwrap();
    assert_eq!(updated_settings.registration_mode, "invite");
    assert_eq!(updated_settings.member_token_limit, Some(500_000));

    // Images & PawApps
    let img = svc
        .upsert_image("qwenpaw/runtime:2.3", "Latest runtime", true)
        .unwrap();
    assert!(img.default_image);
    assert_eq!(svc.list_images().unwrap().len(), 1);

    let now = Utc::now().to_rfc3339();
    svc.upsert_pawapp(&HubPawAppRecord {
        app_id: "app-1".into(),
        name: "Docs Bot".into(),
        tenant_id: "tenant-a".into(),
        runtime_id: None,
        public: true,
        enabled: true,
        metadata: BTreeMap::new(),
        created_at: now.clone(),
        updated_at: now,
    })
    .unwrap();
    assert_eq!(svc.list_pawapps(Some("tenant-a")).unwrap().len(), 1);

    // Audit & Overview
    svc.record_audit(
        &admin.user_id,
        "user.disable",
        "user",
        &member.user_id,
        json!({"reason": "test"}),
    )
    .unwrap();
    assert_eq!(svc.list_audit_entries(10).unwrap().len(), 1);

    let ov = svc.overview().unwrap();
    assert_eq!(ov.total_users, 2);
    assert_eq!(ov.active_users, 1);
    assert_eq!(ov.total_credentials, 1);
    assert_eq!(ov.total_pawapps, 1);
    assert_eq!(ov.total_audit_entries, 1);

    svc.revoke_credential(&cred.credential_id).unwrap();
    assert!(svc.verify_credential(&raw_tok).unwrap().is_none());

    svc.delete_user(&member.user_id).unwrap();
    assert_eq!(svc.list_users().unwrap().len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 2. Provisioners: LocalProvisioner + Mock HTTP DockerProvisioner
// ---------------------------------------------------------------------------

#[tokio::test]
async fn local_and_docker_http_provisioners_lifecycle() {
    // 2a. LocalProvisioner
    let local_dir = make_temp_dir("qwenpaw-hub-local-prov");
    let local = LocalProvisioner::new(&local_dir);
    assert!(local.preflight().await.available);

    let spec = RuntimeSpec {
        runtime_id: "rt-local-1".into(),
        tenant_id: "ten-1".into(),
        owner_user_id: "usr-1".into(),
        image: None,
        host: None,
        port: Some(18088),
        env: BTreeMap::new(),
        metadata: BTreeMap::new(),
    };
    let rt = local.provision(&spec).await.unwrap();
    assert_eq!(rt.state, RuntimeState::Created);
    let rt = local.start(&rt).await.unwrap();
    assert_eq!(rt.state, RuntimeState::Running);
    assert_eq!(
        local.status(&rt).await.unwrap().state,
        RuntimeState::Running
    );
    assert!(local.logs(&rt, 10).await.unwrap().contains("started"));
    let rt = local.stop(&rt).await.unwrap();
    assert_eq!(rt.state, RuntimeState::Stopped);
    local.destroy(&rt).await.unwrap();
    let _ = fs::remove_dir_all(&local_dir);

    // 2b. DockerProvisioner against local mock Docker Engine HTTP API
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let calls_srv = Arc::clone(&calls);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let calls_c = Arc::clone(&calls_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("").to_string();
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                calls_c.lock().unwrap().push(format!("{method} {path}"));

                let (status, body): (u16, Vec<u8>) = match (method, path) {
                    ("GET", "/_ping") => (200, b"OK".to_vec()),
                    ("POST", p) if p.starts_with("/containers/create") => {
                        (201, br#"{"Id":"cid-docker-123"}"#.to_vec())
                    }
                    ("POST", "/containers/cid-docker-123/start") => (204, Vec::new()),
                    ("GET", "/containers/cid-docker-123/json") => (
                        200,
                        br#"{"State":{"Status":"running","Pid":4321}}"#.to_vec(),
                    ),
                    ("GET", p) if p.starts_with("/containers/cid-docker-123/logs") => {
                        // Docker 8-byte multiplexed stdout frame: stream=1, len=11, "hello logs\n"
                        let msg = b"hello logs\n";
                        let mut frame = vec![1, 0, 0, 0, 0, 0, 0, msg.len() as u8];
                        frame.extend_from_slice(msg);
                        (200, frame)
                    }
                    ("POST", p) if p.starts_with("/containers/cid-docker-123/stop") => {
                        (204, Vec::new())
                    }
                    ("DELETE", p) if p.starts_with("/containers/cid-docker-123") => {
                        (204, Vec::new())
                    }
                    _ => (404, b"not found".to_vec()),
                };

                let hdr = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let docker_dir = make_temp_dir("qwenpaw-hub-docker-prov");
    let docker = DockerProvisioner::from_http(
        format!("http://127.0.0.1:{}", addr.port()),
        "qwenpaw/runtime:latest",
        &docker_dir,
    )
    .unwrap();
    assert!(docker.preflight().await.available);

    let dspec = RuntimeSpec {
        runtime_id: "rt-dk-1".into(),
        tenant_id: "ten-1".into(),
        owner_user_id: "usr-1".into(),
        image: None,
        host: None,
        port: Some(19000),
        env: BTreeMap::from([("FOO".into(), "bar".into())]),
        metadata: BTreeMap::new(),
    };
    let drt = docker.provision(&dspec).await.unwrap();
    assert_eq!(
        drt.metadata.get("container_id").and_then(Value::as_str),
        Some("cid-docker-123")
    );
    let drt = docker.start(&drt).await.unwrap();
    let inspected = docker.status(&drt).await.unwrap();
    assert_eq!(inspected.state, RuntimeState::Running);
    assert_eq!(inspected.pid, Some(4321));
    assert_eq!(docker.logs(&drt, 50).await.unwrap(), "hello logs\n");
    let drt = docker.stop(&drt).await.unwrap();
    assert_eq!(drt.state, RuntimeState::Stopped);
    docker.destroy(&drt).await.unwrap();

    // Also test plain log decoding fallback
    assert_eq!(decode_docker_log_stream(b"plain text"), "plain text");
    assert!(calls.lock().unwrap().len() >= 7);

    let _ = fs::remove_dir_all(&docker_dir);
}

// ---------------------------------------------------------------------------
// 3. ModelGateway: auth, allowlist, QPM rate limit, monthly budget, analytics
// ---------------------------------------------------------------------------

struct StubChatModel {
    prompt_tokens: u64,
    completion_tokens: u64,
}

#[async_trait]
impl ChatModel for StubChatModel {
    fn model_id(&self) -> &str {
        "gpt-5"
    }

    fn provider_id(&self) -> &str {
        "openai"
    }

    fn context_window(&self) -> u32 {
        272_000
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        Ok(ChatResponse {
            id: Some("resp-1".into()),
            model: req.model,
            content: "hello from gateway".into(),
            usage: Some(TokenUsageRecord {
                prompt_tokens: self.prompt_tokens,
                completion_tokens: self.completion_tokens,
                provider_id: "openai".into(),
                model: "gpt-5".into(),
                call_count: 1,
                ..TokenUsageRecord::default()
            }),
            finish_reason: FinishReason::Stop,
            ..ChatResponse::default()
        })
    }

    async fn stream(&self, _req: ChatRequest) -> Result<ChatStream> {
        Ok(Box::pin(futures_util::stream::iter(vec![Ok(
            StreamEvent::Done {
                finish_reason: FinishReason::Stop,
            },
        )])))
    }
}

#[tokio::test]
async fn model_gateway_enforces_keys_allowlist_budget_and_qpm() {
    let providers = Arc::new(ProviderManager::in_memory());
    let gw = ModelGateway::in_memory(providers).unwrap();

    let (key_rec, raw_key) = gw
        .issue_tenant_key(
            "tenant-1",
            "user-1",
            vec!["gpt-5".into()],
            Some(2),
            Some(150),
        )
        .unwrap();

    // /v1/models allowlist filter
    let models_list = gw.list_models(&raw_key).unwrap();
    let arr = models_list["data"].as_array().unwrap();
    assert!(!arr.is_empty());
    assert!(arr
        .iter()
        .all(|m| m["id"].as_str().unwrap().ends_with("/gpt-5")));

    let stub: Arc<dyn ChatModel> = Arc::new(StubChatModel {
        prompt_tokens: 60,
        completion_tokens: 40,
    });

    // Disallowed model rejected
    let denied = gw
        .chat_completions_with_model(
            &raw_key,
            ChatRequest {
                model: "claude-sonnet".into(),
                ..ChatRequest::default()
            },
            Arc::clone(&stub),
        )
        .await;
    assert!(matches!(
        denied,
        Err(QwenPawError::UnauthorizedModelAccess(_))
    ));

    // Request 1 succeeds (100 / 150 tokens used)
    let r1 = gw
        .chat_completions_with_model(
            &raw_key,
            ChatRequest {
                model: "gpt-5".into(),
                ..ChatRequest::default()
            },
            Arc::clone(&stub),
        )
        .await
        .unwrap();
    assert_eq!(
        r1.choices[0]["message"]["content"],
        json!("hello from gateway")
    );
    assert_eq!(r1.usage["total_tokens"], json!(100));

    // Request 2 succeeds (200 / 150 tokens total after settle -> hits QPM=2 too)
    let _ = gw
        .chat_completions_with_model(
            &raw_key,
            ChatRequest {
                model: "gpt-5".into(),
                ..ChatRequest::default()
            },
            Arc::clone(&stub),
        )
        .await
        .unwrap();

    // Request 3 hits QPM limit of 2
    let qpm_err = gw
        .chat_completions_with_model(
            &raw_key,
            ChatRequest {
                model: "gpt-5".into(),
                ..ChatRequest::default()
            },
            Arc::clone(&stub),
        )
        .await;
    assert!(matches!(qpm_err, Err(QwenPawError::RateLimitExceeded(_))));

    // Issue a second key on same tenant with higher QPM to verify monthly budget check!
    let (_, raw_key_2) = gw
        .issue_tenant_key("tenant-1", "user-1", vec![], Some(100), Some(150))
        .unwrap();
    let budget_err = gw
        .chat_completions_with_model(
            &raw_key_2,
            ChatRequest {
                model: "gpt-5".into(),
                ..ChatRequest::default()
            },
            Arc::clone(&stub),
        )
        .await;
    assert!(matches!(
        budget_err,
        Err(QwenPawError::ModelQuotaExceeded(_))
    ));

    // Verify analytics & budget summary
    let rows = gw.query_analytics(Some("tenant-1"), 10).unwrap();
    assert_eq!(rows.len(), 2);
    let summary = gw.budget_summary("tenant-1", None, Some(150)).unwrap();
    assert_eq!(summary.used_tokens, 200);
    assert_eq!(summary.remaining_tokens, Some(0));

    // Revoke key
    gw.revoke_tenant_key(&key_rec.key_id).unwrap();
    assert!(gw.authenticate_key(&raw_key).is_err());
}

// ---------------------------------------------------------------------------
// 4. Remote Access: binary framing, enrollment, and live WS dispatch
// ---------------------------------------------------------------------------

struct EchoHandler;

#[async_trait]
impl RemoteOperationHandler for EchoHandler {
    async fn handle(&self, op: RemoteOperation) -> Result<RemoteOperationResult> {
        Ok(RemoteOperationResult {
            request_id: op.request_id,
            stream_id: op.stream_id,
            status_code: 200,
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            body: format!(r#"{{"method":"{}","path":"{}"}}"#, op.method, op.path).into_bytes(),
            error: None,
        })
    }
}

#[tokio::test]
async fn remote_access_framing_enrollment_and_ws_dispatch() {
    // Binary frame encode/decode parity
    let mut open = RelayFrame::new(RelayFrameType::Open);
    open.stream_id = Some("s1".into());
    open.request_id = Some("req1".into());
    open.metadata
        .insert("operation_id".into(), json!(CONSOLE_REQUEST_OP));
    open.metadata.insert("schema_version".into(), json!(1));
    open.metadata.insert("method".into(), json!("GET"));
    open.metadata.insert("path".into(), json!("/api/healthz"));
    let encoded = encode_frame(&open).unwrap();
    let decoded = decode_frame(&encoded).unwrap();
    assert_eq!(decoded, open);

    // Enrollment persistence
    let dir = make_temp_dir("qwenpaw-hub-ra");
    let state_file = dir.join("remote_access.json");
    let conn = PlatformRuntimeConnection::new(
        RemoteAccessConfig::default(),
        Some(state_file),
        Arc::new(EchoHandler),
    )
    .unwrap();
    let pending = conn
        .start_enrollment(
            "https://platform.example.com",
            "node-1",
            "http://127.0.0.1:8088",
        )
        .unwrap();
    assert_eq!(pending.status, "authorization_pending");
    let enrolled = conn
        .complete_enrollment("node-abc", "acc-1", "Alice")
        .unwrap();
    assert_eq!(enrolled.status, "connected");
    assert!(enrolled.logged_in);

    // Live mock WebSocket Relay server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        // Expect Hello from node
        let hello_bin = match ws.next().await.unwrap().unwrap() {
            WsMessage::Binary(b) => b,
            other => panic!("expected binary hello, got {other:?}"),
        };
        let hello = decode_frame(&hello_bin).unwrap();
        assert_eq!(hello.frame_type, RelayFrameType::Hello);

        // Send Ping -> expect Pong
        let mut ping = RelayFrame::new(RelayFrameType::Ping);
        ping.sequence = Some(7);
        ws.send(WsMessage::Binary(encode_frame(&ping).unwrap()))
            .await
            .unwrap();
        let pong_bin = match ws.next().await.unwrap().unwrap() {
            WsMessage::Binary(b) => b,
            other => panic!("expected pong, got {other:?}"),
        };
        let pong = decode_frame(&pong_bin).unwrap();
        assert_eq!(pong.frame_type, RelayFrameType::Pong);
        assert_eq!(pong.sequence, Some(7));

        // Send Open -> expect ResultMeta + Data + End
        ws.send(WsMessage::Binary(encoded)).await.unwrap();
        let mut replies = Vec::new();
        for _ in 0..3 {
            let bin = match ws.next().await.unwrap().unwrap() {
                WsMessage::Binary(b) => b,
                other => panic!("expected binary reply, got {other:?}"),
            };
            replies.push(decode_frame(&bin).unwrap());
        }
        assert_eq!(replies[0].frame_type, RelayFrameType::ResultMeta);
        assert_eq!(replies[0].metadata["status_code"], json!(200));
        assert_eq!(replies[1].frame_type, RelayFrameType::Data);
        assert!(String::from_utf8_lossy(&replies[1].payload).contains("/api/healthz"));
        assert_eq!(replies[2].frame_type, RelayFrameType::End);
        let _ = ws.close(None).await;
    });

    let count = conn
        .run_ws_session(&format!("ws://127.0.0.1:{}", ws_addr.port()))
        .await
        .unwrap();
    assert_eq!(count, 2);
    server_task.await.unwrap();

    conn.disconnect().unwrap();
    assert_eq!(conn.status().status, "not_connected");
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 5. Tunnel Manager & Langfuse Batched Exporter
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tunnel_manager_and_langfuse_batch_export() {
    // Tunnel URL extractor & manager lifecycle
    assert_eq!(
        extract_trycloudflare_url("INF | https://warm-sky-42.trycloudflare.com |"),
        Some("https://warm-sky-42.trycloudflare.com".to_string())
    );
    assert_eq!(extract_trycloudflare_url("no url here"), None);

    let mgr = TunnelManager::new(Arc::new(StaticTunnelDriver::new()));
    let info = mgr
        .start(&TunnelConfig {
            kind: TunnelKind::Custom,
            local_port: 8088,
            custom_public_url: Some("https://demo.trycloudflare.com".into()),
            timeout_secs: 10,
        })
        .await
        .unwrap();
    assert_eq!(info.public_wss_url, "wss://demo.trycloudflare.com");
    assert_eq!(mgr.status().state, TunnelState::Running);
    assert!(mgr.health_check().await);
    mgr.stop().await.unwrap();
    assert_eq!(mgr.status().state, TunnelState::Stopped);

    // Langfuse batched HTTP ingestion exporter
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    let rec_srv = Arc::clone(&received);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let rec_c = Arc::clone(&rec_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            for line in String::from_utf8_lossy(&buf[..pos]).lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(h) = header_end {
                        if buf.len() >= h + content_len {
                            break;
                        }
                    }
                }
                let h = header_end.unwrap_or(buf.len());
                let hdr = String::from_utf8_lossy(&buf[..h]).to_string();
                let body: Value = serde_json::from_slice(&buf[h..]).unwrap_or(Value::Null);
                rec_c.lock().unwrap().push((hdr, body));
                let resp = "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let exporter = LangfuseExporter::new(ObservabilityConfig {
        enabled: true,
        host: format!("http://127.0.0.1:{}", addr.port()),
        public_key: "pk-lf-1".into(),
        secret_key: "sk-lf-2".into(),
        batch_size: 2,
        flush_timeout_secs: 5,
        environment: Some("test".into()),
        release: Some("2.3.1".into()),
    })
    .unwrap();

    // First record queues without flushing
    assert_eq!(
        exporter
            .record(TraceObservation::new_trace("tr-1", "agent.turn"))
            .await
            .unwrap(),
        0
    );
    assert_eq!(exporter.pending_count(), 1);

    // Second record reaches batch_size=2 and auto-flushes both
    assert_eq!(
        exporter
            .record(TraceObservation::new_generation(
                "tr-1",
                "llm.gpt-5",
                "gpt-5"
            ))
            .await
            .unwrap(),
        2
    );
    assert_eq!(exporter.pending_count(), 0);

    let sent = received.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].0.starts_with("POST /api/public/ingestion "));
    assert!(sent[0].0.to_lowercase().contains("authorization: basic "));
    assert_eq!(sent[0].1["batch"].as_array().unwrap().len(), 2);
}

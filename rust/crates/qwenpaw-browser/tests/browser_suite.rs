#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use qwenpaw_browser::cdp::CdpClient;
use qwenpaw_browser::chrome_bridge::{
    close_code_catalog, contract_snapshot, ChromeBridgeHub, CommandObservedState, ReceiptState,
    NM_CLOSE_INBOUND_TOO_LARGE, NM_MAX_OUTBOUND_BYTES, PROTOCOL_VERSION,
};
use qwenpaw_browser::contracts::{
    classify_browser_error, ActionLevel, ActionResult, BrowserErrorCode, BrowserOwner,
    BrowserRuntimeConfig, Context, ContextVersion, Coverage, CurrentSurface, DialogInfo,
    ErrorCategory, ErrorCause, Observation, ObservedElement, PageRef, RuntimeCapability,
    RuntimeStatus, SessionStatus, Variant, COMPUTER_USE_PROTOCOL_VERSION,
};
use qwenpaw_browser::kernel::{BrowserKernelManager, BrowserService};
use qwenpaw_browser::screenshot::{
    decode_base64_image, encode_rgba_to_jpeg, encode_rgba_to_png, normalize_screenshot_path,
    DesktopScreenshotter, ScreenCaptureBackend, ScreenshotFormat,
};
use qwenpaw_types::Result;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

fn tiny_png_base64() -> String {
    let rgba = [
        255u8, 0, 0, 255, // red
        0, 255, 0, 255, // green
        0, 0, 255, 255, // blue
        255, 255, 0, 255, // yellow
    ];
    let png = encode_rgba_to_png(2, 2, &rgba).expect("encode 2x2 png");
    BASE64_STANDARD.encode(png)
}

async fn spawn_mock_cdp_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let png_b64 = tiny_png_base64();

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let png_b64 = png_b64.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(frame)) = ws.next().await {
                    let WsMessage::Text(text) = frame else {
                        if matches!(frame, WsMessage::Close(_)) {
                            break;
                        }
                        continue;
                    };
                    let Ok(req) = serde_json::from_str::<Value>(&text) else {
                        continue;
                    };
                    let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

                    match method {
                        "Page.navigate" => {
                            let url = params.get("url").and_then(Value::as_str).unwrap_or("");
                            let reply = json!({
                                "id": id,
                                "result": {
                                    "frameId": "frame-main",
                                    "loaderId": format!("loader-{url}"),
                                }
                            });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                            let event = json!({
                                "method": "Page.loadEventFired",
                                "sessionId": req.get("sessionId"),
                                "params": { "timestamp": 123.45 }
                            });
                            let _ = ws.send(WsMessage::Text(event.to_string())).await;
                        }
                        "Runtime.evaluate" => {
                            let expr = params
                                .get("expression")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let reply = json!({
                                "id": id,
                                "result": {
                                    "result": {
                                        "type": "string",
                                        "value": format!("eval:{expr}")
                                    }
                                }
                            });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                        "Page.captureScreenshot" => {
                            let reply = json!({
                                "id": id,
                                "result": { "data": png_b64 }
                            });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                        "Accessibility.getFullAXTree" => {
                            let reply = json!({
                                "id": id,
                                "result": {
                                    "nodes": [
                                        {
                                            "nodeId": "1",
                                            "ignored": false,
                                            "role": { "type": "role", "value": "RootWebArea" },
                                            "name": { "type": "computedString", "value": "Example Domain" }
                                        },
                                        {
                                            "nodeId": "2",
                                            "ignored": true,
                                            "role": { "type": "role", "value": "generic" }
                                        },
                                        {
                                            "nodeId": "3",
                                            "ignored": false,
                                            "role": { "type": "role", "value": "button" },
                                            "name": { "type": "computedString", "value": "Submit" }
                                        }
                                    ]
                                }
                            });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                        "DOM.getDocument" => {
                            let reply = json!({
                                "id": id,
                                "result": { "root": { "nodeId": 1, "nodeName": "#document" } }
                            });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                        "Target.getTargets" => {
                            let reply = json!({
                                "id": id,
                                "result": {
                                    "targetInfos": [
                                        {
                                            "targetId": "t-1",
                                            "type": "page",
                                            "title": "Home",
                                            "url": "https://example.com",
                                            "attached": true
                                        },
                                        {
                                            "targetId": "w-1",
                                            "type": "service_worker",
                                            "title": "SW",
                                            "url": "https://example.com/sw.js",
                                            "attached": false
                                        }
                                    ]
                                }
                            });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                        "Target.createTarget" => {
                            let reply = json!({ "id": id, "result": { "targetId": "t-new" } });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                        "Target.attachToTarget" => {
                            let reply = json!({ "id": id, "result": { "sessionId": "sid-new" } });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                        "Target.activateTarget" => {
                            let reply = json!({ "id": id, "result": {} });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                        "Target.closeTarget" => {
                            let reply = json!({ "id": id, "result": { "success": true } });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                        "Test.error" => {
                            let reply = json!({
                                "id": id,
                                "error": { "code": -32000, "message": "boom" }
                            });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                        "Test.slow" => {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            let reply = json!({ "id": id, "result": { "ok": true } });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                        _ => {
                            let reply = json!({ "id": id, "result": { "echo": method } });
                            let _ = ws.send(WsMessage::Text(reply.to_string())).await;
                        }
                    }
                }
            });
        }
    });

    (format!("ws://127.0.0.1:{}", addr.port()), handle)
}

#[test]
fn contracts_and_error_classification_roundtrip() {
    let owner = BrowserOwner::new("ws-1", "sess-42");
    assert!(owner.is_valid());
    assert_eq!(owner.worker_key(), "ws-1/sess-42");
    assert!(!BrowserOwner::new("", "sess").is_valid());

    let status = SessionStatus {
        owner: owner.clone(),
        variant: Variant::Cdp,
        context: Context::Profile,
        identity: "avatar".to_string(),
        connected: true,
    };
    let encoded = serde_json::to_string(&status).expect("serialize status");
    let decoded: SessionStatus = serde_json::from_str(&encoded).expect("deserialize status");
    assert_eq!(decoded, status);
    assert!(encoded.contains("\"variant\":\"cdp\""));
    assert!(encoded.contains("\"context\":\"profile\""));

    let obs = Observation {
        elements: vec![ObservedElement {
            role: "button".into(),
            name: "Save".into(),
            text: "Save".into(),
            ref_id: Some("e1".into()),
        }],
        coverage: Coverage::Complete,
        gaps: vec![],
        context_version: ContextVersion::new("v1"),
        cursor: None,
        text: "[button] Save".into(),
        match_count: Some(1),
        coverage_note: String::new(),
    };
    let obs_json = serde_json::to_value(&obs).expect("obs json");
    assert_eq!(obs_json["coverage"], "COMPLETE");

    let action_res = ActionResult {
        level: ActionLevel::Dispatched,
        evidence: "clicked".into(),
        pending_dialog: Some(DialogInfo {
            kind: "alert".into(),
            message: "Saved!".into(),
        }),
        pending_file_chooser: None,
    };
    let ar_json = serde_json::to_value(&action_res).expect("action result json");
    assert_eq!(ar_json["level"], "DISPATCHED");

    let surface = CurrentSurface {
        url: "https://example.com".into(),
        title: "Example".into(),
        page_id: "p1".into(),
        load_state: "complete".into(),
    };
    let page = PageRef {
        id: "p1".into(),
        url: surface.url.clone(),
        title: surface.title.clone(),
        active: true,
    };
    assert_eq!(page.id, surface.page_id);

    let c1 = classify_browser_error(BrowserErrorCode::BridgeDisconnected);
    assert_eq!(c1.category, ErrorCategory::Reroute);
    assert_eq!(c1.suggested_action, "reroute");
    assert_eq!(c1.cause, Some(ErrorCause::Timing));

    let c2 = classify_browser_error(BrowserErrorCode::BrowserProtocolVersionMismatch);
    assert_eq!(c2.category, ErrorCategory::Fatal);
    assert_eq!(c2.cause, Some(ErrorCause::CapabilityUnsupported));

    let cap1 = RuntimeCapability::new("pipe-a", "secret-1", COMPUTER_USE_PROTOCOL_VERSION);
    let cap2 = RuntimeCapability::new("pipe-a", "secret-2", COMPUTER_USE_PROTOCOL_VERSION);
    assert!(cap1.is_valid());
    assert!(cap1.names_same_endpoint(&cap2));
    assert!(RuntimeStatus {
        supported_platform: true,
        host_reachable: true,
    }
    .available());
    assert!(!RuntimeStatus {
        supported_platform: false,
        host_reachable: true,
    }
    .available());
}

#[tokio::test]
async fn cdp_client_end_to_end_over_local_mock_ws() {
    let (ws_url, server) = spawn_mock_cdp_server().await;
    let client = CdpClient::connect(&ws_url).await.expect("connect cdp");
    assert!(client.is_connected());

    let mut events = client.subscribe();
    let nav = client
        .page_navigate("https://example.com", Some("sid-1"))
        .await
        .expect("navigate");
    assert_eq!(nav.frame_id, "frame-main");

    let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("event timeout")
        .expect("event recv");
    assert_eq!(ev.method, "Page.loadEventFired");
    assert_eq!(ev.session_id.as_deref(), Some("sid-1"));

    let eval = client
        .runtime_evaluate("1 + 1", true, true, None)
        .await
        .expect("evaluate");
    assert_eq!(eval["result"]["value"], "eval:1 + 1");

    let png_bytes = client
        .capture_screenshot_bytes("png", None, None)
        .await
        .expect("screenshot bytes");
    let decoded = image::load_from_memory(&png_bytes).expect("valid png");
    assert_eq!((decoded.width(), decoded.height()), (2, 2));

    let obs = client
        .accessibility_snapshot(Some(4), None)
        .await
        .expect("ax snapshot");
    assert_eq!(obs.coverage, Coverage::Complete);
    assert_eq!(obs.elements.len(), 2);
    assert_eq!(obs.elements[0].role, "RootWebArea");
    assert_eq!(obs.elements[1].name, "Submit");

    let dom = client.dom_document(2, None).await.expect("dom");
    assert_eq!(dom["root"]["nodeName"], "#document");

    let targets = client.target_list().await.expect("target list");
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0].target_id, "t-1");

    let new_tid = client
        .target_create("https://rust-lang.org")
        .await
        .expect("create target");
    assert_eq!(new_tid, "t-new");
    let sid = client.target_attach(&new_tid).await.expect("attach");
    assert_eq!(sid, "sid-new");
    client.target_activate(&new_tid).await.expect("activate");
    assert!(client.target_close(&new_tid).await.expect("close target"));

    let err = client
        .send("Test.error", json!({}), None, None)
        .await
        .expect_err("expected cdp error");
    assert!(err.to_string().contains("boom"));

    let timeout_err = client
        .send(
            "Test.slow",
            json!({}),
            None,
            Some(Duration::from_millis(30)),
        )
        .await
        .expect_err("expected timeout");
    assert!(timeout_err.to_string().contains("timed out"));

    client.close().await;
    assert!(!client.is_connected());
    server.abort();
}

#[tokio::test]
async fn cdp_http_json_version_discovery_connects() {
    let (ws_url, cdp_server) = spawn_mock_cdp_server().await;
    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_port = http_listener.local_addr().expect("addr").port();
    let ws_url_for_http = ws_url.clone();

    let http_server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = http_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = json!({ "webSocketDebuggerUrl": ws_url_for_http }).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let client = CdpClient::connect(&format!("http://127.0.0.1:{http_port}"))
        .await
        .expect("connect via http discovery");
    assert_eq!(client.endpoint(), ws_url);
    assert!(client.is_connected());
    client.close().await;
    http_server.abort();
    cdp_server.abort();
}

#[tokio::test]
async fn chrome_bridge_hub_token_handshake_requests_and_receipts() {
    let tmp_dir = std::env::temp_dir().join(format!("qwenpaw-bridge-{}", Uuid::new_v4().simple()));
    let cfg_path = tmp_dir.join("nm-bridge.json");
    let hub = Arc::new(ChromeBridgeHub::with_config(
        cfg_path.clone(),
        "ws://127.0.0.1:9999/api/ws/chrome".to_string(),
    ));

    let token = hub.prime_bridge_token().await.expect("prime token");
    assert!(token.len() >= 32);
    assert!(cfg_path.exists());
    assert!(hub.verify_token(&token).await.expect("verify ok"));
    assert!(!hub.verify_token("wrong-token").await.expect("verify bad"));
    assert_eq!(
        ChromeBridgeHub::extract_request_token(Some(&format!("Bearer {token}")), None),
        token
    );
    assert_eq!(
        ChromeBridgeHub::extract_request_token(None, Some(&token)),
        token
    );

    // Spawn local WS server backed directly by hub.serve_ws_stream
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let hub_srv = Arc::clone(&hub);
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hub_conn = Arc::clone(&hub_srv);
            tokio::spawn(async move {
                if let Ok(ws) = tokio_tungstenite::accept_async(stream).await {
                    let _ = hub_conn.serve_ws_stream(ws).await;
                }
            });
        }
    });

    // 1. Incompatible protocol version should be rejected.
    let (mut bad_ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}"))
        .await
        .expect("connect bad");
    bad_ws
        .send(WsMessage::Text(
            json!({ "type": "hello", "protocolVersion": 1, "entryId": "e-bad" }).to_string(),
        ))
        .await
        .expect("send bad hello");
    let bad_ack: Value = match bad_ws.next().await.expect("frame").expect("ok") {
        WsMessage::Text(t) => serde_json::from_str(&t).expect("json"),
        other => panic!("unexpected frame: {other:?}"),
    };
    assert_eq!(bad_ack["status"], "error");
    assert_eq!(bad_ack["code"], "browser_protocol_version_mismatch");
    assert!(!hub.is_connected().await);

    // 2. Valid protocol v2 handshake + mock extension responder loop.
    let (mut ext_ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}"))
        .await
        .expect("connect ext");
    ext_ws
        .send(WsMessage::Text(
            json!({
                "type": "hello",
                "protocolVersion": PROTOCOL_VERSION,
                "entryId": "e-good",
                "extensionVersion": "2.4.0",
                "contract": contract_snapshot(),
                "build": { "commit": "abc123", "builtAt": "2026-08-01T00:00:00Z" }
            })
            .to_string(),
        ))
        .await
        .expect("send hello");
    let ack: Value = match ext_ws.next().await.expect("ack").expect("ok") {
        WsMessage::Text(t) => serde_json::from_str(&t).expect("json"),
        other => panic!("unexpected frame: {other:?}"),
    };
    assert_eq!(ack["type"], "hello_ack");
    assert_eq!(ack["status"], "ok");
    assert_eq!(ack["protocolVersion"], PROTOCOL_VERSION);

    let ext_task = tokio::spawn(async move {
        while let Some(Ok(WsMessage::Text(text))) = ext_ws.next().await {
            let req: Value = serde_json::from_str(&text).expect("req json");
            let id = req["id"].as_u64().expect("id");
            let method = req["method"].as_str().unwrap_or("");
            let reply = match method {
                "tabs.list" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": [{ "id": 7, "url": "https://example.com", "title": "Tab 7" }]
                }),
                "cdp.send" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tabId": req["params"]["tabId"], "ok": true }
                }),
                "command.execute" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "receipt": {
                            "sessionId": req["params"]["sessionId"],
                            "commandId": req["params"]["commandId"],
                            "commandFingerprint": req["params"]["commandFingerprint"],
                            "state": "COMPLETED",
                            "result": { "clicked": true }
                        }
                    }
                }),
                "command.status" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "targetReceipt": {
                            "sessionId": req["params"]["sessionId"],
                            "commandId": req["params"]["targetCommandId"],
                            "commandFingerprint": req["params"]["targetCommandFingerprint"],
                            "state": "COMPLETED",
                            "result": { "clicked": true }
                        },
                        "targetCommandFact": { "observedState": "COMPLETED" }
                    }
                }),
                _ => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            };
            let _ = ext_ws.send(WsMessage::Text(reply.to_string())).await;
        }
    });

    assert!(hub.is_connected().await);
    let status = hub.connection_status("auto").await;
    assert!(status.connected);
    assert_eq!(status.readiness_state, "ready");
    assert_eq!(status.extension_version, "2.4.0");
    assert_eq!(status.contract_health.code, "contract_match");
    assert!(status.backend.chrome_available);

    let tabs = hub.discover_tabs().await.expect("discover tabs");
    assert_eq!(tabs.len(), 1);
    assert_eq!(tabs[0]["id"], 7);

    let cdp_res = hub
        .send_cdp(7, "Page.navigate", json!({ "url": "https://example.com" }))
        .await
        .expect("send_cdp");
    assert_eq!(cdp_res["tabId"], 7);

    let exec_resp = hub
        .execute_command("s1", "cmd-1", "fp-1", "click", json!({}), json!({}), None)
        .await
        .expect("execute_command");
    assert_eq!(exec_resp.receipt.state, ReceiptState::Completed);
    assert!(hub.cached_receipt("s1", "cmd-1").await.is_some());

    let cmd_status = hub
        .query_command_status("s1", "cmd-1", "fp-1", None)
        .await
        .expect("query_command_status");
    assert_eq!(
        cmd_status.target_command_fact.observed_state,
        CommandObservedState::Completed
    );
    assert!(cmd_status
        .target_command_fact
        .observed_state
        .is_conclusive());

    // Oversized outbound payload must be rejected before hitting the wire.
    let huge = "x".repeat(NM_MAX_OUTBOUND_BYTES + 128);
    let oversized_err = hub
        .request("cdp.send", json!({ "blob": huge }), None)
        .await
        .expect_err("expected oversized rejection");
    assert!(oversized_err
        .to_string()
        .contains("host-to-extension limit"));

    let self_test = hub.run_self_test().await;
    assert_eq!(self_test.checks.len(), 3);
    assert!(self_test.checks[0].passed);

    let traces = hub.traces("s1", 50);
    assert_eq!(traces.code, "semantic_control_not_integrated");
    assert_eq!(
        close_code_catalog().get(&NM_CLOSE_INBOUND_TOO_LARGE),
        Some(&"inbound_frame_too_large")
    );

    hub.close().await;
    ext_task.abort();
    server.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn kernel_manager_lifecycle_cdp_execution_and_idle_watchdog() {
    let (ws_url, server) = spawn_mock_cdp_server().await;
    let tmp_dir = std::env::temp_dir().join(format!("qwenpaw-kernel-{}", Uuid::new_v4().simple()));

    let config = BrowserRuntimeConfig {
        backend: "connect_cdp".to_string(),
        cdp_url: Some(ws_url),
        idle_ttl_seconds: 1.0,
        ..BrowserRuntimeConfig::default()
    };
    let hub = Arc::new(ChromeBridgeHub::with_config(
        tmp_dir.join("nm-bridge.json"),
        "ws://127.0.0.1:8088/api/ws/chrome".to_string(),
    ));
    let manager = BrowserKernelManager::new(config, hub);

    let owner_a = BrowserOwner::new("ws-alpha", "s1");
    let owner_b = BrowserOwner::new("ws-alpha", "s2");
    let owner_c = BrowserOwner::new("ws-beta", "s1");

    // Execute actions over live mock CDP via BrowserService trait
    let nav_res = manager
        .execute(
            &owner_a,
            json!({
                "action": "navigate",
                "params": { "url": "https://example.com" }
            }),
        )
        .await
        .expect("navigate");
    assert_eq!(nav_res["ok"], true);
    assert_eq!(nav_res["data"]["frameId"], "frame-main");

    let eval_res = manager
        .execute(
            &owner_a,
            json!({
                "action": "evaluate",
                "params": { "expression": "document.title" }
            }),
        )
        .await
        .expect("evaluate");
    assert_eq!(eval_res["data"]["result"]["value"], "eval:document.title");

    let snap_res = manager
        .execute(&owner_a, json!({ "action": "snapshot" }))
        .await
        .expect("snapshot");
    assert_eq!(snap_res["data"]["coverage"], "COMPLETE");
    assert_eq!(
        snap_res["data"]["elements"].as_array().map(Vec::len),
        Some(2)
    );

    let shot_path = tmp_dir.join("page_shot.png");
    let shot_res = manager
        .execute(
            &owner_a,
            json!({
                "action": "screenshot",
                "params": {
                    "format": "png",
                    "path": shot_path.to_string_lossy(),
                    "base_dir": tmp_dir.to_string_lossy()
                }
            }),
        )
        .await
        .expect("screenshot");
    assert_eq!(shot_res["ok"], true);
    assert!(shot_path.exists());

    let tabs_res = manager
        .execute(&owner_a, json!({ "action": "tabs" }))
        .await
        .expect("tabs");
    assert_eq!(tabs_res["data"].as_array().map(Vec::len), Some(1));

    let status_a = manager.status(&owner_a).await.expect("status");
    assert!(status_a.connected);
    assert_eq!(status_a.variant, Variant::Cdp);

    // Create two more sessions & verify workspace close + idle eviction with pinning.
    let _ = manager
        .execute(&owner_b, json!({ "action": "status" }))
        .await
        .expect("status b");
    let _ = manager
        .execute(&owner_c, json!({ "action": "status" }))
        .await
        .expect("status c");
    assert_eq!(manager.active_session_count().await, 3);

    // Pin owner_b, backdate both owner_a and owner_b beyond TTL -> only owner_a evicted.
    manager.mark_handoff_pending(&owner_b).await.expect("pin b");
    let past = Instant::now() - Duration::from_secs(5);
    manager
        .set_last_activity_for_idle_check(&owner_a, past)
        .await;
    manager
        .set_last_activity_for_idle_check(&owner_b, past)
        .await;

    let discarded = manager.discard_idle_workers().await.expect("discard idle");
    assert_eq!(discarded, 1);
    assert_eq!(manager.active_session_count().await, 2);

    // Start background watchdog briefly and verify clean shutdown.
    let watchdog = manager.start_idle_watchdog(Duration::from_millis(25));
    manager.unpin_session(&owner_b).await;
    manager
        .set_last_activity_for_idle_check(&owner_b, past)
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    watchdog.stop().await;
    assert_eq!(manager.active_session_count().await, 1);

    // Close remaining workspace ws-beta.
    manager.close_workspace("ws-beta").await.expect("close ws");
    assert_eq!(manager.active_session_count().await, 0);

    server.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

struct MockCaptureBackend;

#[async_trait]
impl ScreenCaptureBackend for MockCaptureBackend {
    async fn capture_frame(&self, _capture_window: bool) -> Result<(u32, u32, Vec<u8>)> {
        let rgba = vec![
            10, 20, 30, 255, 40, 50, 60, 255, 70, 80, 90, 255, 100, 110, 120, 255,
        ];
        Ok((2, 2, rgba))
    }
}

#[tokio::test]
async fn screenshot_encoding_paths_and_headless_handling() {
    let tmp_dir = std::env::temp_dir().join(format!("qwenpaw-shot-{}", Uuid::new_v4().simple()));

    let rgba = vec![255u8; 4 * 4 * 4];
    let png = encode_rgba_to_png(4, 4, &rgba).expect("png");
    let jpg = encode_rgba_to_jpeg(4, 4, &rgba, 85).expect("jpeg");
    assert!(!png.is_empty());
    assert!(!jpg.is_empty());

    let b64 = BASE64_STANDARD.encode(&png);
    let (w, h, raw) = decode_base64_image(&format!("data:image/png;base64,{b64}")).expect("decode");
    assert_eq!((w, h), (4, 4));
    assert_eq!(raw, png);

    let normalized_default = normalize_screenshot_path(None, &tmp_dir);
    assert!(normalized_default.to_string_lossy().ends_with(".png"));
    let normalized_ext = normalize_screenshot_path(Some("capture/out"), &tmp_dir);
    assert_eq!(normalized_ext, tmp_dir.join("capture/out.png"));

    let mock_shot = DesktopScreenshotter::with_backend(Arc::new(MockCaptureBackend));
    assert!(mock_shot.is_display_available());
    let captured = mock_shot
        .capture_to_file(Some("desk"), &tmp_dir, false)
        .await
        .expect("capture");
    assert_eq!((captured.width, captured.height), (2, 2));
    assert_eq!(captured.format, ScreenshotFormat::Png);
    assert!(captured.to_data_url().starts_with("data:image/png;base64,"));
    assert!(captured.path.as_ref().expect("saved path").exists());

    // Default headless screenshotter must fail cleanly with a descriptive error (no panic).
    let default_shot = DesktopScreenshotter::new();
    let err = default_shot
        .capture_to_file(Some("headless"), &tmp_dir, false)
        .await
        .expect_err("expected unavailable error");
    assert!(err.to_string().contains("desktop_screenshot unavailable"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
    let _unused: BTreeMap<String, Value> = BTreeMap::new();
}

#[tokio::test]
async fn kernel_cdp_page_lifecycle_and_chrome_bridge_routing() {
    let (ws_url, cdp_server) = spawn_mock_cdp_server().await;
    let tmp_dir = std::env::temp_dir().join(format!("qwenpaw-k2-{}", Uuid::new_v4().simple()));

    // 1. Direct CDP new_page / close_page / raw cdp passthrough / reset_session
    let cfg = BrowserRuntimeConfig {
        backend: "connect_cdp".to_string(),
        cdp_url: Some(ws_url),
        ..BrowserRuntimeConfig::default()
    };
    let hub = Arc::new(ChromeBridgeHub::with_config(
        tmp_dir.join("nm-bridge-1.json"),
        "ws://127.0.0.1:8088/api/ws/chrome".to_string(),
    ));
    let mgr = BrowserKernelManager::new(cfg, hub);
    let owner = BrowserOwner::new("ws-1", "s-life");

    let created = mgr
        .execute(
            &owner,
            json!({ "action": "new_page", "params": { "url": "https://example.org" } }),
        )
        .await
        .expect("new_page");
    assert_eq!(created["data"]["target_id"], "t-new");
    assert_eq!(created["data"]["session_id"], "sid-new");

    let raw = mgr
        .execute(
            &owner,
            json!({ "action": "cdp", "params": { "method": "Custom.ping", "params": {} } }),
        )
        .await
        .expect("raw cdp");
    assert_eq!(raw["data"]["echo"], "Custom.ping");

    let closed = mgr
        .execute(
            &owner,
            json!({ "action": "close_page", "params": { "target_id": "t-new" } }),
        )
        .await
        .expect("close_page");
    assert_eq!(closed["ok"], true);

    mgr.reset_session(&owner).await.expect("reset");
    assert_eq!(mgr.active_session_count().await, 0);

    // 2. Auto-routing to connected ChromeBridgeHub when no CDP URL is configured
    let bridge = Arc::new(ChromeBridgeHub::with_config(
        tmp_dir.join("nm-bridge-2.json"),
        "ws://127.0.0.1:8088/api/ws/chrome".to_string(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let bridge_srv = Arc::clone(&bridge);
    let ws_srv = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(ws) = tokio_tungstenite::accept_async(stream).await {
                let _ = bridge_srv.serve_ws_stream(ws).await;
            }
        }
    });
    let (mut ext_ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}"))
        .await
        .expect("connect");
    ext_ws
        .send(WsMessage::Text(
            json!({ "type": "hello", "protocolVersion": PROTOCOL_VERSION, "entryId": "auto-1" })
                .to_string(),
        ))
        .await
        .expect("hello");
    let _ = ext_ws.next().await;

    let ext_loop = tokio::spawn(async move {
        while let Some(Ok(WsMessage::Text(t))) = ext_ws.next().await {
            let req: Value = serde_json::from_str(&t).expect("json");
            let id = req["id"].as_u64().expect("id");
            let method = req["method"].as_str().unwrap_or("");
            let reply = match method {
                "cdp.send" => {
                    json!({ "jsonrpc": "2.0", "id": id, "result": { "via": "chrome_bridge" } })
                }
                "tabs.list" => json!({ "jsonrpc": "2.0", "id": id, "result": [{ "id": 1 }] }),
                _ => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            };
            let _ = ext_ws.send(WsMessage::Text(reply.to_string())).await;
        }
    });

    let auto_mgr = BrowserKernelManager::new(BrowserRuntimeConfig::default(), Arc::clone(&bridge));
    let chrome_owner = BrowserOwner::new("ws-chrome", "s-ext");
    let nav = auto_mgr
        .execute(
            &chrome_owner,
            json!({ "action": "navigate", "params": { "url": "https://qwen.ai", "tab_id": 1 } }),
        )
        .await
        .expect("chrome navigate");
    assert_eq!(nav["data"]["via"], "chrome_bridge");

    let eval = auto_mgr
        .execute(
            &chrome_owner,
            json!({ "action": "evaluate", "params": { "expression": "42", "tab_id": 1 } }),
        )
        .await
        .expect("chrome evaluate");
    assert_eq!(eval["data"]["via"], "chrome_bridge");

    let tabs = auto_mgr
        .execute(&chrome_owner, json!({ "action": "tabs" }))
        .await
        .expect("chrome tabs");
    assert_eq!(tabs["data"][0]["id"], 1);

    let st = auto_mgr.status(&chrome_owner).await.expect("status");
    assert_eq!(st.variant, Variant::Chrome);
    assert!(st.connected);

    auto_mgr.close_session(&chrome_owner).await.expect("close");
    bridge.close().await;
    ext_loop.abort();
    ws_srv.abort();
    cdp_server.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn chrome_bridge_extract_request_token_handles_non_ascii_utf8_headers() {
    assert_eq!(
        ChromeBridgeHub::extract_request_token(Some("中中中中"), Some("fallback-tok")),
        "fallback-tok"
    );
    assert_eq!(
        ChromeBridgeHub::extract_request_token(Some("ééééé"), Some("fallback-tok")),
        "fallback-tok"
    );
    assert_eq!(
        ChromeBridgeHub::extract_request_token(Some("Bearéé tok"), Some("fallback-tok")),
        "fallback-tok"
    );
    assert_eq!(
        ChromeBridgeHub::extract_request_token(Some("中中中中"), None),
        ""
    );
    assert_eq!(
        ChromeBridgeHub::extract_request_token(Some("  bEaReR  中文token  "), Some("fallback-tok")),
        "中文token"
    );
    assert_eq!(
        ChromeBridgeHub::extract_request_token(Some("Bearer   "), Some("fallback-tok")),
        "fallback-tok"
    );
}

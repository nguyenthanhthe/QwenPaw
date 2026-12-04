//! End-to-end integration test suite for `qwenpaw-channels` using real local
//! mock HTTP, WebSocket, and TCP MQTT servers (zero external network calls).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use qwenpaw_channels::base::{
    Channel, ChannelStatus, ChannelTarget, EchoProcessHandler, QrLoginState, WebhookRequest,
};
use qwenpaw_channels::manager::{builtin_channel_catalog, ChannelAccessControl, ChannelManager};
use qwenpaw_channels::tier1::{
    ConsoleChannel, ConsoleChannelConfig, DingTalkChannel, DingTalkConfig, DiscordChannel,
    DiscordConfig, FeishuChannel, FeishuConfig, SlackChannel, SlackConfig, TelegramChannel,
    TelegramConfig,
};
use qwenpaw_channels::tier2::{
    build_say_twiml, build_stream_twiml, compute_twilio_signature,
    content_blocks_to_onebot_segments, decode_onebot_message_text, encode_mqtt_packet,
    read_mqtt_packet, validate_bot_framework_jwt_claims, AzureBotChannel, AzureBotConfig,
    IMessageChannel, IMessageConfig, MatrixChannel, MatrixConfig, MattermostChannel,
    MattermostConfig, MqttChannel, MqttConfig, MqttPacket, OneBotChannel, OneBotConfig, QqChannel,
    QqConfig, SipChannel, SipConfig, TwilioMediaFrame, VoiceChannel, VoiceConfig, WeChatChannel,
    WeChatConfig, WeComChannel, WeComConfig, XiaoyiChannel, XiaoyiConfig, YuanbaoChannel,
    YuanbaoConfig,
};
use qwenpaw_storage::ConsolePushStore;
use qwenpaw_types::schemas::{AgentRequest, ContentBlock, Message};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as WsMessage;

// ---------------------------------------------------------------------------
// Minimal pure-Tokio mock HTTP/1.1 server for REST tests
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    path: String,
    body: String,
}

async fn spawn_mock_http_server<F>(responder: F) -> (String, Arc<Mutex<Vec<RecordedHttpRequest>>>)
where
    F: Fn(&str, &str, &str) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = recorded.clone();
    let responder = Arc::new(responder);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let recorded = recorded_clone.clone();
            let responder = responder.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_length = 0usize;

                loop {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head_str = String::from_utf8_lossy(&buf[..pos]);
                            for line in head_str.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_length = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if buf.len() >= end + content_length {
                            break;
                        }
                    }
                }

                let Some(end) = header_end else {
                    return;
                };
                let head = String::from_utf8_lossy(&buf[..end - 4]);
                let first_line = head.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();
                let body =
                    String::from_utf8_lossy(&buf[end..(end + content_length).min(buf.len())])
                        .into_owned();

                recorded.lock().await.push(RecordedHttpRequest {
                    method: method.clone(),
                    path: path.clone(),
                    body: body.clone(),
                });

                let (status, resp_body) = responder(&method, &path, &body);
                let status_text = if status == 200 { "OK" } else { "ERROR" };
                let reply = format!(
                    "HTTP/1.1 {status} {status_text}\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), recorded)
}

// ---------------------------------------------------------------------------
// 1. ConsoleChannel + ChannelManager + 19-channel catalog
// ---------------------------------------------------------------------------

#[tokio::test]
async fn console_channel_and_manager_lifecycle() {
    assert_eq!(builtin_channel_catalog().len(), 19);

    let tmp = tempfile::tempdir().unwrap();
    let acl = Arc::new(ChannelAccessControl::for_workspace(Some(tmp.path())));
    let mgr = ChannelManager::new(acl);

    let push_store = Arc::new(ConsolePushStore::new());
    let echo = Arc::new(EchoProcessHandler::new("echo:"));
    let console = Arc::new(ConsoleChannel::new(
        ConsoleChannelConfig::default(),
        push_store.clone(),
        Some(echo),
    ));

    let mut sse_rx = console.subscribe_sse();
    mgr.register(console.clone()).await;
    let started = mgr.start_all().await;
    assert!(started["console"].is_ok());

    let health = mgr.list_health().await;
    assert_eq!(health["console"].status, ChannelStatus::Running);

    let target = ChannelTarget::new("console", "u1", "sess-console");
    mgr.send_to_channel(
        "console",
        &target,
        &[ContentBlock::text("Hello Console!")],
        &json!({ "sticky": true }),
    )
    .await
    .unwrap();

    let pushes = console.take_push_messages("sess-console");
    assert_eq!(pushes.len(), 1);
    assert_eq!(pushes[0].text, "Hello Console!");
    assert!(pushes[0].sticky);

    // Live SSE event emitted
    let frame = sse_rx.recv().await.unwrap();
    assert_eq!(frame.session_id, "sess-console");

    // Process full chat request into SSE wire frames
    let req = AgentRequest {
        input: vec![Message::user("ping")],
        session_id: Some("sess-console".to_string()),
        user_id: Some("u1".to_string()),
        ..AgentRequest::default()
    };
    let wire_frames = console.process_chat_request(req).await.unwrap();
    assert_eq!(wire_frames.len(), 1);
    assert!(wire_frames[0].starts_with("data: "));
    assert!(wire_frames[0].contains("echo:ping"));

    mgr.restart_channel("console").await.unwrap();
    mgr.stop_all().await;
    assert_eq!(console.health().await.status, ChannelStatus::Stopped);
}

// ---------------------------------------------------------------------------
// 2. Tier-1 Mock HTTP & Live WebSocket Protocol Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dingtalk_oauth_rest_stream_ws_and_hmac_webhook() {
    let (base_url, calls) = spawn_mock_http_server(|_method, path, _body| {
        if path == "/v1.0/oauth2/accessToken" {
            (
                200,
                json!({"accessToken": "dt-tok-1", "expireIn": 7200}).to_string(),
            )
        } else {
            (200, json!({"processQueryKey": "q1"}).to_string())
        }
    })
    .await;

    let echo = Arc::new(EchoProcessHandler::new("dt:"));
    let ch = DingTalkChannel::new(
        DingTalkConfig {
            enabled: true,
            client_id: "cid".to_string(),
            client_secret: "csec".to_string(),
            api_base: base_url.clone(),
            ..DingTalkConfig::default()
        },
        Some(echo),
    );
    ch.start().await.unwrap();

    // REST send triggers token fetch + oToMessages/batchSend
    let target = ChannelTarget::new("dingtalk", "staff-1", "dingtalk:staff-1");
    ch.send(&target, &[ContentBlock::text("hello dt")], &json!({}))
        .await
        .unwrap();
    let reqs = calls.lock().await;
    assert!(reqs
        .iter()
        .any(|r| r.method == "POST" && r.path == "/v1.0/oauth2/accessToken"));
    assert!(reqs.iter().any(|r| {
        r.method == "POST"
            && r.path == "/v1.0/robot/oToMessages/batchSend"
            && r.body.contains("hello dt")
    }));
    drop(reqs);

    // Webhook HMAC verification (bad -> 401, good -> 200 with echo reply)
    let mut bad_req = WebhookRequest::post_json("/dingtalk", &json!({"text": {"content": "hi"}}));
    bad_req
        .headers
        .insert("timestamp".to_string(), "1700000000".to_string());
    bad_req
        .headers
        .insert("sign".to_string(), "bad".to_string());
    assert_eq!(ch.handle_webhook(&bad_req).await.unwrap().status, 401);

    let sign = DingTalkChannel::compute_webhook_sign("csec", "1700000000");
    let mut ok_req = WebhookRequest::post_json(
        "/dingtalk",
        &json!({"senderStaffId": "u1", "conversationId": "c1", "text": {"content": "ping"}}),
    );
    ok_req
        .headers
        .insert("timestamp".to_string(), "1700000000".to_string());
    ok_req.headers.insert("sign".to_string(), sign);
    let resp = ch.handle_webhook(&ok_req).await.unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.body_str().contains("dt:ping"));

    // Live Stream WebSocket ping/pong + callback ACK test
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let server_acks = Arc::new(Mutex::new(Vec::<String>::new()));
    let acks_clone = server_acks.clone();
    tokio::spawn(async move {
        let (stream, _) = ws_listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        ws.send(WsMessage::Text(
            json!({
                "type": "SYSTEM",
                "headers": { "topic": "ping", "messageId": "m-ping" },
                "data": "{\"opaque\":\"abc\"}"
            })
            .to_string(),
        ))
        .await
        .unwrap();
        if let Some(Ok(WsMessage::Text(ack))) = ws.next().await {
            acks_clone.lock().await.push(ack);
        }
        let _ = ws.send(WsMessage::Close(None)).await;
    });

    let count = ch
        .run_stream_once(&format!("ws://{ws_addr}"))
        .await
        .unwrap();
    assert_eq!(count, 1);
    let acks = server_acks.lock().await;
    assert_eq!(acks.len(), 1);
    assert!(acks[0].contains("m-ping"));
}

#[tokio::test]
async fn feishu_telegram_discord_and_slack_protocols() {
    // Shared mock HTTP server handling Feishu, Telegram, Discord, and Slack routes
    let (base_url, calls) = spawn_mock_http_server(|_method, path, _body| {
        if path.contains("tenant_access_token") {
            (
                200,
                json!({"code": 0, "tenant_access_token": "fs-tok", "expire": 7200}).to_string(),
            )
        } else if path.contains("getUpdates") {
            (
                200,
                json!({
                    "ok": true,
                    "result": [{
                        "update_id": 42,
                        "message": {
                            "message_id": 7,
                            "chat": { "id": 999 },
                            "from": { "id": 123 },
                            "text": "hello tg"
                        }
                    }]
                })
                .to_string(),
            )
        } else if path.contains("apps.connections.open") {
            (
                200,
                json!({"ok": true, "url": "wss://mock.slack/ws"}).to_string(),
            )
        } else {
            (200, json!({"ok": true, "code": 0}).to_string())
        }
    })
    .await;

    let echo = Arc::new(EchoProcessHandler::new("reply:"));

    // --- Feishu ---
    let feishu = FeishuChannel::new(
        FeishuConfig {
            enabled: true,
            app_id: "cli_1".to_string(),
            app_secret: "sec_1".to_string(),
            verification_token: "vtok".to_string(),
            api_base: Some(base_url.clone()),
            ..FeishuConfig::default()
        },
        Some(echo.clone()),
    );
    let chal = WebhookRequest::post_json(
        "/feishu",
        &json!({"type": "url_verification", "token": "vtok", "challenge": "ch-123"}),
    );
    let chal_resp = feishu.handle_webhook(&chal).await.unwrap();
    assert_eq!(chal_resp.json_body().unwrap()["challenge"], "ch-123");

    feishu
        .send(
            &ChannelTarget::new("feishu", "oc_chat1", "feishu:oc_chat1"),
            &[ContentBlock::text("card body")],
            &json!({"card_title": "Notice"}),
        )
        .await
        .unwrap();

    // --- Telegram ---
    let tg = TelegramChannel::new(
        TelegramConfig {
            enabled: true,
            bot_token: "123:ABC".to_string(),
            webhook_secret_token: "tg-sec".to_string(),
            api_base: base_url.clone(),
            ..TelegramConfig::default()
        },
        Some(echo.clone()),
    );
    let polled = tg.poll_updates_once().await.unwrap();
    assert_eq!(polled, 1);
    tg.send(
        &ChannelTarget::new("telegram", "999", "telegram:999"),
        &[
            ContentBlock::text("caption"),
            ContentBlock::image("https://example.com/a.png"),
        ],
        &json!({}),
    )
    .await
    .unwrap();
    let bad_tg = WebhookRequest::post_json("/tg", &json!({}));
    assert_eq!(tg.handle_webhook(&bad_tg).await.unwrap().status, 401);

    // --- Discord live Gateway WS + REST ---
    let discord = DiscordChannel::new(
        DiscordConfig {
            enabled: true,
            bot_token: "disc-tok".to_string(),
            api_base: base_url.clone(),
            ..DiscordConfig::default()
        },
        Some(echo.clone()),
    );
    let dc_ping = WebhookRequest::post_json("/discord", &json!({"type": 1}));
    assert_eq!(
        discord
            .handle_webhook(&dc_ping)
            .await
            .unwrap()
            .json_body()
            .unwrap()["type"],
        1
    );

    let dc_ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dc_ws_addr = dc_ws_listener.local_addr().unwrap();
    let dc_seen_identify = Arc::new(Mutex::new(false));
    let dc_flag = dc_seen_identify.clone();
    tokio::spawn(async move {
        let (stream, _) = dc_ws_listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        // Send Op 10 HELLO
        ws.send(WsMessage::Text(
            json!({"op": 10, "d": {"heartbeat_interval": 41250}}).to_string(),
        ))
        .await
        .unwrap();
        // Expect Op 2 IDENTIFY & Op 1 HEARTBEAT
        for _ in 0..2 {
            if let Some(Ok(WsMessage::Text(t))) = ws.next().await {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["op"] == 2 {
                    *dc_flag.lock().await = true;
                }
            }
        }
        // Dispatch Op 0 MESSAGE_CREATE
        ws.send(WsMessage::Text(
            json!({
                "op": 0,
                "s": 1,
                "t": "MESSAGE_CREATE",
                "d": {
                    "id": "m1",
                    "channel_id": "chan-7",
                    "author": { "id": "user-9", "bot": false },
                    "content": "hello discord"
                }
            })
            .to_string(),
        ))
        .await
        .unwrap();
        let _ = ws.send(WsMessage::Close(None)).await;
    });
    let dc_events = discord
        .run_gateway_once(&format!("ws://{dc_ws_addr}"))
        .await
        .unwrap();
    assert_eq!(dc_events, 1);
    assert!(*dc_seen_identify.lock().await);

    // --- Slack Events API HMAC-SHA256 + Socket Mode WS ---
    let slack = SlackChannel::new(
        SlackConfig {
            enabled: true,
            bot_token: "xoxb-1".to_string(),
            app_token: "xapp-1".to_string(),
            signing_secret: "slack-sec".to_string(),
            api_base: base_url.clone(),
            ..SlackConfig::default()
        },
        Some(echo.clone()),
    );
    let slack_body = json!({"type": "url_verification", "challenge": "sl-chal"});
    let mut sl_req = WebhookRequest::post_json("/slack", &slack_body);
    let sig = SlackChannel::compute_signature("slack-sec", "1700000001", &sl_req.body);
    sl_req.headers.insert(
        "x-slack-request-timestamp".to_string(),
        "1700000001".to_string(),
    );
    sl_req.headers.insert("x-slack-signature".to_string(), sig);
    let sl_resp = slack.handle_webhook(&sl_req).await.unwrap();
    assert_eq!(sl_resp.json_body().unwrap()["challenge"], "sl-chal");

    let sl_ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sl_ws_addr = sl_ws_listener.local_addr().unwrap();
    let sl_ack = Arc::new(Mutex::new(String::new()));
    let sl_ack_c = sl_ack.clone();
    tokio::spawn(async move {
        let (stream, _) = sl_ws_listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        ws.send(WsMessage::Text(
            json!({
                "envelope_id": "env-99",
                "type": "events_api",
                "payload": {
                    "event": {
                        "type": "app_mention",
                        "channel": "C123",
                        "user": "U456",
                        "text": "hi slack",
                        "ts": "1700.1"
                    }
                }
            })
            .to_string(),
        ))
        .await
        .unwrap();
        if let Some(Ok(WsMessage::Text(ack))) = ws.next().await {
            *sl_ack_c.lock().await = ack;
        }
        let _ = ws.send(WsMessage::Close(None)).await;
    });
    assert_eq!(
        slack
            .run_socket_mode_once(&format!("ws://{sl_ws_addr}"))
            .await
            .unwrap(),
        1
    );
    assert!(sl_ack.lock().await.contains("env-99"));

    let recorded = calls.lock().await;
    assert!(recorded
        .iter()
        .any(|r| r.path.contains("/open-apis/im/v1/messages")));
    assert!(recorded.iter().any(|r| r.path.contains("/sendMessage")));
    assert!(recorded.iter().any(|r| r.path.contains("/sendPhoto")));
    assert!(recorded
        .iter()
        .any(|r| r.path.contains("/channels/chan-7/messages")));
    assert!(recorded
        .iter()
        .any(|r| r.path.contains("/chat.postMessage")));
}

// ---------------------------------------------------------------------------
// 3. Tier-2 Native Adapters (HTTP/WS/MQTT/TwiML/SIP/Azure/Xiaoyi/Yuanbao)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tier2_http_ws_and_webhook_channels_end_to_end() {
    let (base_url, calls) = spawn_mock_http_server(|_method, path, _body| {
        if path.contains("getAppAccessToken")
            || path.contains("gettoken")
            || path.contains("oauth2")
        {
            (
                200,
                json!({"access_token": "tok-t2", "expires_in": 7200, "errcode": 0}).to_string(),
            )
        } else if path.contains("getupdates") {
            (
                200,
                json!({
                    "get_updates_buf": "cur-2",
                    "msgs": [{ "from_user_id": "wx1", "text": "hi wechat" }]
                })
                .to_string(),
            )
        } else if path.contains("/_matrix/client/v3/sync") {
            (
                200,
                json!({
                    "next_batch": "s2",
                    "rooms": {
                        "join": {
                            "!room1:local": {
                                "timeline": {
                                    "events": [{
                                        "type": "m.room.message",
                                        "sender": "@alice:local",
                                        "content": { "body": "hi matrix" }
                                    }]
                                }
                            }
                        }
                    }
                })
                .to_string(),
            )
        } else {
            (200, json!({"ok": true, "errcode": 0}).to_string())
        }
    })
    .await;

    let echo = Arc::new(EchoProcessHandler::new("t2:"));

    // QQ
    let qq = QqChannel::new(
        QqConfig {
            app_id: "qq1".to_string(),
            client_secret: "qqsec".to_string(),
            api_base: base_url.clone(),
            token_url: format!("{base_url}/getAppAccessToken"),
            ..QqConfig::default()
        },
        Some(echo.clone()),
    );
    let qq_val = qq
        .handle_webhook(&WebhookRequest::post_json(
            "/qq",
            &json!({"op": 13, "d": {"plain_token": "pt", "event_ts": "123"}}),
        ))
        .await
        .unwrap();
    assert_eq!(qq_val.json_body().unwrap()["plain_token"], "pt");
    qq.send(
        &ChannelTarget::new("qq", "u1", "qq:u1"),
        &[ContentBlock::text("hi")],
        &json!({}),
    )
    .await
    .unwrap();

    // WeCom
    let wecom = WeComChannel::new(
        WeComConfig {
            bot_id: "wc1".to_string(),
            corp_id: "corp".to_string(),
            secret: "sec".to_string(),
            callback_token: "cbtok".to_string(),
            api_base: base_url.clone(),
            ..WeComConfig::default()
        },
        Some(echo.clone()),
    );
    let mut wc_get = WebhookRequest {
        method: "GET".to_string(),
        path: "/wecom".to_string(),
        ..WebhookRequest::default()
    };
    let wc_sig = WeComChannel::compute_callback_signature("cbtok", "100", "n1", "echo123");
    wc_get.query.insert("msg_signature".to_string(), wc_sig);
    wc_get
        .query
        .insert("timestamp".to_string(), "100".to_string());
    wc_get.query.insert("nonce".to_string(), "n1".to_string());
    wc_get
        .query
        .insert("echostr".to_string(), "echo123".to_string());
    assert_eq!(
        wecom.handle_webhook(&wc_get).await.unwrap().body_str(),
        "echo123"
    );
    wecom
        .send(
            &ChannelTarget::new("wecom", "u1", "wecom:u1"),
            &[ContentBlock::text("hi")],
            &json!({}),
        )
        .await
        .unwrap();

    // WeChat iLink + QR SVG
    let wechat = WeChatChannel::new(
        WeChatConfig {
            bot_token: "wx-tok".to_string(),
            base_url: base_url.clone(),
            ..WeChatConfig::default()
        },
        Some(echo.clone()),
    );
    let qr = wechat.begin_qr_login("ticket-7").await.unwrap();
    assert_eq!(qr.state, QrLoginState::Pending);
    assert!(qr.qr_svg.as_deref().unwrap().contains("<svg"));
    assert_eq!(wechat.poll_updates_once().await.unwrap(), 1);

    // iMessage
    let imsg = IMessageChannel::new(
        IMessageConfig {
            bridge_url: base_url.clone(),
            api_token: "im-tok".to_string(),
            ..IMessageConfig::default()
        },
        Some(echo.clone()),
    );
    imsg.send(
        &ChannelTarget::new("imessage", "+1555", "im:+1555"),
        &[ContentBlock::text("hi")],
        &json!({}),
    )
    .await
    .unwrap();

    // Matrix /sync + PUT room send
    let matrix = MatrixChannel::new(
        MatrixConfig {
            homeserver: base_url.clone(),
            user_id: "@bot:local".to_string(),
            access_token: "mx-tok".to_string(),
            ..MatrixConfig::default()
        },
        Some(echo.clone()),
    );
    assert_eq!(matrix.sync_once().await.unwrap(), 1);

    // OneBot v11 CQ segments + HMAC-SHA1 webhook
    let segs = content_blocks_to_onebot_segments(&[
        ContentBlock::text("hello "),
        ContentBlock::image("https://img.local/1.png"),
    ]);
    assert_eq!(segs.len(), 2);
    assert_eq!(decode_onebot_message_text(&Value::Array(segs)), "hello ");
    let onebot = OneBotChannel::new(
        OneBotConfig {
            api_base: base_url.clone(),
            webhook_secret: "ob-sec".to_string(),
            ..OneBotConfig::default()
        },
        Some(echo.clone()),
    );
    let mut ob_req = WebhookRequest::post_json(
        "/onebot",
        &json!({"post_type": "message", "message_type": "private", "user_id": 1001, "message": "yo"}),
    );
    ob_req.headers.insert(
        "x-signature".to_string(),
        format!(
            "sha1={}",
            qwenpaw_channels::hmac_sha1_hex(b"ob-sec", &ob_req.body)
        ),
    );
    assert_eq!(
        onebot
            .handle_webhook(&ob_req)
            .await
            .unwrap()
            .json_body()
            .unwrap()["reply"],
        "t2:yo"
    );

    // Mattermost live WS + REST post
    let mm = MattermostChannel::new(
        MattermostConfig {
            url: base_url.clone(),
            bot_token: "mm-tok".to_string(),
            bot_user_id: "bot-id".to_string(),
            ..MattermostConfig::default()
        },
        Some(echo.clone()),
    );
    let mm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mm_addr = mm_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = mm_listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let _auth = ws.next().await;
        ws.send(WsMessage::Text(
            json!({
                "event": "posted",
                "data": {
                    "post": json!({"id": "p1", "channel_id": "ch1", "user_id": "u9", "message": "hi mm"}).to_string()
                }
            })
            .to_string(),
        ))
        .await
        .unwrap();
        let _ = ws.send(WsMessage::Close(None)).await;
    });
    assert_eq!(mm.run_ws_once(&format!("ws://{mm_addr}")).await.unwrap(), 1);

    // Voice (Twilio TwiML + signature + media frame + Calls REST)
    let voice = VoiceChannel::new(
        VoiceConfig {
            account_sid: "AC123".to_string(),
            auth_token: "tw-sec".to_string(),
            phone_number: "+15550001".to_string(),
            media_stream_ws_url: "wss://example.com/voice/ws".to_string(),
            api_base: base_url.clone(),
            ..VoiceConfig::default()
        },
        Some(echo.clone()),
    );
    assert!(build_stream_twiml("Hi", "wss://a/ws", Some("CA1")).contains("<Stream"));
    assert!(build_say_twiml("Bye").contains("<Say>Bye</Say>"));
    let mut form_map = BTreeMap::new();
    form_map.insert("CallSid".to_string(), "CA1".to_string());
    let tw_sig = compute_twilio_signature("tw-sec", "/voice/incoming", &form_map);
    let mut v_req = WebhookRequest {
        method: "POST".to_string(),
        path: "/voice/incoming".to_string(),
        body: b"CallSid=CA1".to_vec(),
        ..WebhookRequest::default()
    };
    v_req
        .headers
        .insert("x-twilio-signature".to_string(), tw_sig);
    let v_resp = voice.handle_webhook(&v_req).await.unwrap();
    assert_eq!(v_resp.status, 200);
    assert!(v_resp.body_str().contains("<Stream"));
    let frame_json = VoiceChannel::encode_outbound_media_frame("MZ1", "AAAA");
    assert!(matches!(
        VoiceChannel::parse_media_frame(&frame_json).unwrap(),
        TwilioMediaFrame::Media { .. }
    ));

    // SIP RFC 3261 INVITE + SDP answer + MESSAGE + BYE
    let sip = SipChannel::new(SipConfig::default(), Some(echo.clone()));
    let invite = "INVITE sip:bot@sip.local SIP/2.0\r\n\
                  Via: SIP/2.0/UDP 192.0.2.1:5060\r\n\
                  From: <sip:alice@sip.local>\r\n\
                  To: <sip:bot@sip.local>\r\n\
                  Call-ID: call-42\r\n\
                  CSeq: 1 INVITE\r\n\r\n\
                  v=0\r\n\
                  c=IN IP4 192.0.2.1\r\n\
                  m=audio 4000 RTP/AVP 0 8\r\n";
    let invite_resp = sip.handle_sip_packet(invite).await.unwrap();
    assert!(invite_resp.starts_with("SIP/2.0 200 OK"));
    assert!(invite_resp.contains("PCMU/8000"));
    assert_eq!(sip.active_call_count().await, 1);

    let sip_msg =
        "MESSAGE sip:bot@sip.local SIP/2.0\r\nCall-ID: call-42\r\nFrom: alice\r\n\r\nhello sip";
    assert!(sip
        .handle_sip_packet(sip_msg)
        .await
        .unwrap()
        .contains("t2:hello sip"));

    let bye = "BYE sip:bot@sip.local SIP/2.0\r\nCall-ID: call-42\r\nCSeq: 2 BYE\r\n\r\n";
    let _ = sip.handle_sip_packet(bye).await.unwrap();
    assert_eq!(sip.active_call_count().await, 0);

    // Azure Bot JWT validation + Activity webhook -> REST reply
    let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
    let payload_b64 = URL_SAFE_NO_PAD.encode(
        json!({"aud": "az-app", "exp": 4102444800i64})
            .to_string()
            .as_bytes(),
    );
    let fake_jwt = format!("{header_b64}.{payload_b64}.sig");
    assert!(validate_bot_framework_jwt_claims(&fake_jwt, "az-app").is_ok());
    assert!(validate_bot_framework_jwt_claims(&fake_jwt, "wrong-app").is_err());

    let az = AzureBotChannel::new(
        AzureBotConfig {
            app_id: "az-app".to_string(),
            require_bearer_jwt: true,
            ..AzureBotConfig::default()
        },
        Some(echo.clone()),
    );
    let mut az_req = WebhookRequest::post_json(
        "/api/messages",
        &json!({
            "type": "message",
            "id": "act-1",
            "serviceUrl": base_url,
            "conversation": { "id": "conv-1" },
            "from": { "id": "u1" },
            "text": "hi azure"
        }),
    );
    az_req
        .headers
        .insert("authorization".to_string(), format!("Bearer {fake_jwt}"));
    assert_eq!(az.handle_webhook(&az_req).await.unwrap().status, 200);

    // Xiaoyi A2A JSON-RPC 2.0 + HMAC webhook
    let xiaoyi = XiaoyiChannel::new(
        XiaoyiConfig {
            agent_id: "xy1".to_string(),
            sk: "xy-sk".to_string(),
            ..XiaoyiConfig::default()
        },
        Some(echo.clone()),
    );
    let mut xy_req = WebhookRequest::post_json(
        "/xiaoyi",
        &json!({
            "jsonrpc": "2.0",
            "id": "rpc-1",
            "params": {
                "sessionId": "s1",
                "message": { "parts": [{ "type": "text", "text": "hi xiaoyi" }] }
            }
        }),
    );
    xy_req
        .headers
        .insert("x-ts".to_string(), "1700".to_string());
    xy_req.headers.insert(
        "x-signature".to_string(),
        XiaoyiChannel::compute_signature("xy-sk", "1700"),
    );
    let xy_resp = xiaoyi.handle_webhook(&xy_req).await.unwrap();
    assert!(xy_resp.body_str().contains("t2:hi xiaoyi"));

    // Yuanbao HMAC webhook + ping/reply envelope
    let yb = YuanbaoChannel::new(
        YuanbaoConfig {
            app_id: "yb1".to_string(),
            app_secret: "yb-sec".to_string(),
            ..YuanbaoConfig::default()
        },
        Some(echo.clone()),
    );
    let mut yb_req = WebhookRequest::post_json(
        "/yuanbao",
        &json!({"cmd": "msg", "seq": 5, "body": {"session_id": "s2", "user_id": "u2", "text": "hi yuanbao"}}),
    );
    yb_req
        .headers
        .insert("x-yuanbao-timestamp".to_string(), "1700".to_string());
    yb_req
        .headers
        .insert("x-yuanbao-nonce".to_string(), "n1".to_string());
    yb_req.headers.insert(
        "x-yuanbao-signature".to_string(),
        YuanbaoChannel::compute_auth_signature("yb1", "yb-sec", "1700", "n1"),
    );
    let yb_resp = yb.handle_webhook(&yb_req).await.unwrap();
    assert!(yb_resp.body_str().contains("t2:hi yuanbao"));

    let recorded = calls.lock().await;
    assert!(recorded
        .iter()
        .any(|r| r.path.contains("/v2/users/u1/messages")));
    assert!(recorded
        .iter()
        .any(|r| r.path.contains("/cgi-bin/message/send")));
    assert!(recorded
        .iter()
        .any(|r| r.path.contains("/ilink/bot/sendmessage")));
    assert!(recorded
        .iter()
        .any(|r| r.path.contains("/api/messages/send")));
    assert!(recorded
        .iter()
        .any(|r| r.path.contains("/_matrix/client/v3/rooms/")));
    assert!(recorded.iter().any(|r| r.path.contains("/api/v4/posts")));
    assert!(recorded
        .iter()
        .any(|r| r.path.contains("/v3/conversations/conv-1/activities/act-1")));
}

// ---------------------------------------------------------------------------
// 4. Live Local TCP Mock MQTT 3.1.1 Broker Test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mqtt_channel_live_tcp_connect_subscribe_and_publish() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let published_topics = Arc::new(Mutex::new(Vec::<String>::new()));
    let pub_clone = published_topics.clone();
    let pub_notify = Arc::new(tokio::sync::Notify::new());
    let notify_clone = pub_notify.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let pub_clone = pub_clone.clone();
            let notify_clone = notify_clone.clone();
            tokio::spawn(async move {
                while let Ok(pkt) = read_mqtt_packet(&mut sock).await {
                    match pkt {
                        MqttPacket::Connect { .. } => {
                            let ack = encode_mqtt_packet(&MqttPacket::ConnAck {
                                session_present: false,
                                return_code: 0,
                            });
                            let _ = sock.write_all(&ack).await;
                        }
                        MqttPacket::Subscribe { packet_id, .. } => {
                            let suback = encode_mqtt_packet(&MqttPacket::SubAck {
                                packet_id,
                                return_codes: vec![0],
                            });
                            let _ = sock.write_all(&suback).await;
                            // Immediately deliver one inbound PUBLISH message
                            let inbound = encode_mqtt_packet(&MqttPacket::Publish {
                                topic: "qwenpaw/inbound/dev1".to_string(),
                                payload: br#"{"sender_id":"dev1","text":"temp?"}"#.to_vec(),
                                qos: 0,
                                packet_id: None,
                            });
                            let _ = sock.write_all(&inbound).await;
                        }
                        MqttPacket::Publish { topic, .. } => {
                            pub_clone.lock().await.push(topic);
                            notify_clone.notify_one();
                        }
                        MqttPacket::Disconnect => break,
                        _ => {}
                    }
                }
            });
        }
    });

    let echo = Arc::new(EchoProcessHandler::new("mqtt:"));
    let mqtt = MqttChannel::new(
        MqttConfig {
            enabled: true,
            host: "127.0.0.1".to_string(),
            port,
            ..MqttConfig::default()
        },
        Some(echo),
    );

    let replies = mqtt.subscribe_and_receive(1).await.unwrap();
    assert_eq!(replies, vec!["mqtt:temp?"]);

    let notified = pub_notify.notified();
    mqtt.send(
        &ChannelTarget::new("mqtt", "dev1", "mqtt:dev1"),
        &[ContentBlock::text("22C")],
        &json!({}),
    )
    .await
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), notified)
        .await
        .expect("broker received PUBLISH");
    assert!(published_topics
        .lock()
        .await
        .iter()
        .any(|t| t == "qwenpaw/outbound/dev1"));
}

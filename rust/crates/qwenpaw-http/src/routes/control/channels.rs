//! Root-level Voice Channel (`POST /voice/incoming`, `WS /voice/ws`,
//! `POST /voice/status-callback`) and Channel Callback routes
//! (`ANY /channel-callbacks/{namespace}/{channel_key}/{*path}`).
//!
//! Mirrors `src/qwenpaw/app/routers/{voice,channel_callbacks}.py` backed by
//! [`AppState::channel_manager`] and `qwenpaw_channels`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path as AxumPath, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use qwenpaw_channels::{
    Channel, TwilioMediaFrame, VoiceChannel, VoiceConfig, WebhookRequest, WebhookResponse,
};
use serde_json::{json, Value};

use crate::error::ApiError;
use crate::state::AppState;

const MAX_CALLBACK_BODY_BYTES: usize = 1024 * 1024;
const VOICE_UNAVAILABLE_XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Response><Say>Voice channel is not available.</Say></Response>";

/// Root-level routes mounted directly on `/` (NOT under `/api`).
pub fn root_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/voice/incoming", post(voice_incoming))
        .route("/voice/ws", get(voice_ws))
        .route("/voice/status-callback", post(voice_status_callback))
        .route(
            "/channel-callbacks/{namespace}/{channel_key}",
            any(channel_callback_root),
        )
        .route(
            "/channel-callbacks/{namespace}/{channel_key}/{*path}",
            any(channel_callback_with_path),
        )
}

fn headers_to_btree(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (name, value) in headers {
        if let Ok(val) = value.to_str() {
            map.insert(name.as_str().to_ascii_lowercase(), val.to_string());
        }
    }
    map
}

fn query_to_btree(query_str: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(q) = query_str {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            map.insert(k.into_owned(), v.into_owned());
        }
    }
    map
}

fn webhook_response_to_axum(resp: WebhookResponse) -> Response {
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut out = Response::new(Body::from(resp.body));
    *out.status_mut() = status;
    if !resp.content_type.is_empty() {
        if let Ok(hv) = HeaderValue::from_str(&resp.content_type) {
            out.headers_mut().insert(header::CONTENT_TYPE, hv);
        }
    }
    for (k, v) in resp.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            out.headers_mut().insert(hn, hv);
        }
    }
    out
}

async fn find_channel_adapter(
    state: &AppState,
    namespace: Option<&str>,
    channel_key: &str,
) -> Option<Arc<dyn Channel>> {
    if let Some(ch) = state.channel_manager.get(channel_key).await {
        return Some(ch);
    }
    if let Some(ns) = namespace {
        if let Some(ws) = state.multi_agent_manager.get_loaded_agent(ns).await {
            if let Some(ch) = ws.channel_manager.get(channel_key).await {
                return Some(ch);
            }
        }
    }
    if let Some(ws) = state.multi_agent_manager.get_loaded_agent("default").await {
        if let Some(ch) = ws.channel_manager.get(channel_key).await {
            return Some(ch);
        }
    }
    None
}

async fn resolve_voice_adapter(state: &AppState) -> Option<Arc<dyn Channel>> {
    if let Some(ch) = find_channel_adapter(state, Some("voice"), "voice").await {
        return Some(ch);
    }
    if let Ok(cfg) = state.config_store.load_config() {
        let v = cfg.channels.voice;
        if v.base.enabled {
            let voice = VoiceChannel::new(
                VoiceConfig {
                    enabled: true,
                    account_sid: v.twilio_account_sid,
                    auth_token: v.twilio_auth_token,
                    phone_number: v.phone_number,
                    phone_number_sid: v.phone_number_sid,
                    media_stream_ws_url: String::new(),
                    greeting: v.welcome_greeting,
                    ..VoiceConfig::default()
                },
                None,
            );
            return Some(Arc::new(voice));
        }
    }
    None
}

async fn read_bounded_body(body: Body) -> Result<Vec<u8>, StatusCode> {
    let collected = body
        .collect()
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .to_bytes();
    if collected.len() > MAX_CALLBACK_BODY_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(collected.to_vec())
}

async fn voice_incoming(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let Ok(bytes) = read_bounded_body(body).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let Some(adapter) = resolve_voice_adapter(&state).await else {
        let mut resp = Response::new(Body::from(VOICE_UNAVAILABLE_XML));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml"),
        );
        return resp;
    };

    let webhook_req = WebhookRequest {
        method: parts.method.as_str().to_string(),
        path: parts.uri.path().to_string(),
        headers: headers_to_btree(&parts.headers),
        query: query_to_btree(parts.uri.query()),
        body: bytes,
    };
    match adapter.handle_webhook(&webhook_req).await {
        Ok(resp) => webhook_response_to_axum(resp),
        Err(err) => ApiError::from(err).into_response(),
    }
}

async fn voice_status_callback(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let Ok(bytes) = read_bounded_body(body).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let Some(adapter) = resolve_voice_adapter(&state).await else {
        return StatusCode::NO_CONTENT.into_response();
    };

    let webhook_req = WebhookRequest {
        method: parts.method.as_str().to_string(),
        path: parts.uri.path().to_string(),
        headers: headers_to_btree(&parts.headers),
        query: query_to_btree(parts.uri.query()),
        body: bytes,
    };
    match adapter.handle_webhook(&webhook_req).await {
        Ok(resp) => webhook_response_to_axum(resp),
        Err(err) => ApiError::from(err).into_response(),
    }
}

async fn voice_ws(State(state): State<Arc<AppState>>, ws: WebSocketUpgrade) -> Response {
    let adapter = resolve_voice_adapter(&state).await;
    ws.on_upgrade(move |socket| serve_voice_socket(adapter, socket))
        .into_response()
}

async fn serve_voice_socket(adapter: Option<Arc<dyn Channel>>, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let mut active_stream_sid: Option<String> = None;
    let mut active_call_sid: String = String::new();
    let mut active_caller: String = "caller".to_string();

    while let Some(frame) = stream.next().await {
        match frame {
            Ok(Message::Text(text)) => {
                if let Ok(parsed) = VoiceChannel::parse_media_frame(&text) {
                    match parsed {
                        TwilioMediaFrame::Connected { .. } => {}
                        TwilioMediaFrame::Start { stream_sid, .. } => {
                            active_stream_sid = Some(stream_sid);
                        }
                        TwilioMediaFrame::Media { stream_sid, .. } => {
                            if active_stream_sid.is_none() {
                                active_stream_sid = Some(stream_sid);
                            }
                        }
                        TwilioMediaFrame::Mark { stream_sid, mark } => {
                            let ack = json!({
                                "event": "mark",
                                "streamSid": stream_sid,
                                "mark": { "name": mark.name },
                            });
                            if sink
                                .send(Message::Text(ack.to_string().into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        TwilioMediaFrame::Stop { .. } => {
                            let _ = sink
                                .send(Message::Close(Some(CloseFrame {
                                    code: 1000,
                                    reason: "stream stopped".into(),
                                })))
                                .await;
                            break;
                        }
                    }
                    continue;
                }

                // ConversationRelay fallback handling (`type: "setup" | "prompt"`)
                if let Ok(val) = serde_json::from_str::<Value>(&text) {
                    match val.get("type").and_then(Value::as_str) {
                        Some("setup") => {
                            if let Some(csid) = val.get("callSid").and_then(Value::as_str) {
                                active_call_sid = csid.to_string();
                            }
                            if let Some(from) = val.get("from").and_then(Value::as_str) {
                                active_caller = from.to_string();
                            }
                        }
                        Some("prompt") => {
                            let prompt =
                                val.get("voicePrompt").and_then(Value::as_str).unwrap_or("");
                            let mut token_text = prompt.to_string();
                            if let Some(ref ch) = adapter {
                                let encoded_form: String =
                                    url::form_urlencoded::Serializer::new(String::new())
                                        .append_pair("CallSid", &active_call_sid)
                                        .append_pair("From", &active_caller)
                                        .append_pair("SpeechResult", prompt)
                                        .finish();
                                let req = WebhookRequest {
                                    method: "POST".to_string(),
                                    path: "/voice/incoming".to_string(),
                                    headers: BTreeMap::new(),
                                    query: BTreeMap::new(),
                                    body: encoded_form.into_bytes(),
                                };
                                if let Ok(resp) = ch.handle_webhook(&req).await {
                                    let xml = resp.body_str();
                                    if let (Some(start), Some(end)) =
                                        (xml.find("<Say>"), xml.find("</Say>"))
                                    {
                                        if end >= start + 5 {
                                            token_text = xml[start + 5..end].to_string();
                                        }
                                    }
                                }
                            }
                            let reply = json!({
                                "type": "text",
                                "token": token_text,
                                "last": true,
                            });
                            if sink
                                .send(Message::Text(reply.to_string().into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(Message::Binary(_)) | Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {}
        }
    }
}

async fn channel_callback_root(
    State(state): State<Arc<AppState>>,
    AxumPath((namespace, channel_key)): AxumPath<(String, String)>,
    req: Request,
) -> Response {
    dispatch_channel_callback(state, namespace, channel_key, String::new(), req).await
}

async fn channel_callback_with_path(
    State(state): State<Arc<AppState>>,
    AxumPath((namespace, channel_key, path)): AxumPath<(String, String, String)>,
    req: Request,
) -> Response {
    dispatch_channel_callback(state, namespace, channel_key, path, req).await
}

fn is_ws_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"))
}

async fn dispatch_channel_callback(
    state: Arc<AppState>,
    namespace: String,
    channel_key: String,
    sub_path: String,
    req: Request,
) -> Response {
    let (mut parts, body) = req.into_parts();
    let Some(adapter) = find_channel_adapter(&state, Some(&namespace), &channel_key).await else {
        return ApiError::service_unavailable("Channel ingress unavailable").into_response();
    };

    let callback_path = if sub_path.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", sub_path.trim_start_matches('/'))
    };

    if is_ws_upgrade(&parts.headers) {
        if !adapter.descriptor().supports_websocket {
            return ApiError::service_unavailable("Channel WebSocket ingress unavailable")
                .into_response();
        }
        let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
            Ok(ws) => ws,
            Err(rej) => return rej.into_response(),
        };
        if channel_key == "voice" {
            return ws
                .on_upgrade(move |socket| serve_voice_socket(Some(adapter), socket))
                .into_response();
        }
        let hdrs = headers_to_btree(&parts.headers);
        let query = query_to_btree(parts.uri.query());
        return ws
            .on_upgrade(move |socket| serve_adapter_ws(adapter, callback_path, hdrs, query, socket))
            .into_response();
    }

    let Ok(bytes) = read_bounded_body(body).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };

    let webhook_req = WebhookRequest {
        method: parts.method.as_str().to_string(),
        path: callback_path,
        headers: headers_to_btree(&parts.headers),
        query: query_to_btree(parts.uri.query()),
        body: bytes,
    };
    match adapter.handle_webhook(&webhook_req).await {
        Ok(resp) => webhook_response_to_axum(resp),
        Err(err) => ApiError::from(err).into_response(),
    }
}

async fn serve_adapter_ws(
    adapter: Arc<dyn Channel>,
    callback_path: String,
    headers: BTreeMap<String, String>,
    query: BTreeMap<String, String>,
    socket: WebSocket,
) {
    let (mut sink, mut stream) = socket.split();
    while let Some(frame) = stream.next().await {
        match frame {
            Ok(Message::Text(text)) => {
                let req = WebhookRequest {
                    method: "POST".to_string(),
                    path: callback_path.clone(),
                    headers: headers.clone(),
                    query: query.clone(),
                    body: text.as_bytes().to_vec(),
                };
                if let Ok(resp) = adapter.handle_webhook(&req).await {
                    if !resp.body.is_empty() {
                        let text_out = String::from_utf8_lossy(&resp.body).into_owned();
                        if sink.send(Message::Text(text_out.into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
            Ok(Message::Binary(bin)) => {
                let req = WebhookRequest {
                    method: "POST".to_string(),
                    path: callback_path.clone(),
                    headers: headers.clone(),
                    query: query.clone(),
                    body: bin.to_vec(),
                };
                if let Ok(resp) = adapter.handle_webhook(&req).await {
                    if !resp.body.is_empty()
                        && sink.send(Message::Binary(resp.body.into())).await.is_err()
                    {
                        break;
                    }
                }
            }
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {}
        }
    }
}

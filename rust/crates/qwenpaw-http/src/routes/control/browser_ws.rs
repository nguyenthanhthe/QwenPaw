//! Chrome Native Messaging WebSocket bridge (`WS /api/ws/chrome`) and
//! bridge observation endpoints (`/api/browser/chrome/{status,self-test,traces}`).
//!
//! Mirrors `src/qwenpaw/browser/control_link/chrome/{ws_handler,observe}.py`
//! backed by [`AppState::chrome_bridge`].

#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use qwenpaw_browser::{
    BridgeSelfTestResult, BridgeTraceResponse, ChromeBridgeHub, ChromeConnectionStatus,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::json::CompactJson;
use crate::state::AppState;

/// Sub-router mounted under `/api` for `/api/ws/chrome` and `/api/browser/chrome/*`.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/ws/chrome", get(chrome_ws_upgrade))
        .route("/browser/chrome/status", get(chrome_status))
        .route("/browser/chrome/self-test", post(chrome_self_test))
        .route("/browser/chrome/traces", get(chrome_traces))
}

#[derive(Debug, Deserialize, Default)]
struct ChromeWsQuery {
    #[serde(default)]
    token: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct ChromeTracesQuery {
    #[serde(default)]
    session_id: String,
    #[serde(default = "default_trace_limit")]
    limit: i64,
}

fn default_trace_limit() -> i64 {
    100
}

async fn chrome_ws_upgrade(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<ChromeWsQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let candidate = ChromeBridgeHub::extract_request_token(auth_header, query.token.as_deref());
    let valid = state
        .chrome_bridge
        .verify_token(&candidate)
        .await
        .unwrap_or(false);
    if !valid {
        return Err(ApiError::unauthorized(
            "Invalid Native Messaging bridge token",
        ));
    }

    let hub = Arc::clone(&state.chrome_bridge);
    Ok(ws
        .on_upgrade(move |socket| serve_chrome_socket(hub, socket))
        .into_response())
}

async fn serve_chrome_socket(hub: Arc<ChromeBridgeHub>, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    let Ok(conn_id) = hub.attach_connection(out_tx.clone()).await else {
        let _ = sink
            .send(Message::Close(Some(CloseFrame {
                code: 1013,
                reason: "NM bridge closed".into(),
            })))
            .await;
        return;
    };

    let writer = tokio::spawn(async move {
        while let Some(val) = out_rx.recv().await {
            if let Ok(text) = serde_json::to_string(&val) {
                if sink.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
        }
        let _ = sink.send(Message::Close(None)).await;
    });

    let mut detach_reason = "websocket_disconnect".to_string();
    let mut close_code: Option<u16> = None;
    let mut close_reason = String::new();
    let mut already_detached = false;

    while let Some(frame) = stream.next().await {
        match frame {
            Ok(Message::Text(text)) => {
                let Ok(msg) = serde_json::from_str::<Value>(&text) else {
                    detach_reason = "invalid_json".to_string();
                    close_code = Some(1002);
                    break;
                };
                let is_hello = msg.get("type").and_then(Value::as_str) == Some("hello");
                let is_disconnect =
                    msg.get("method").and_then(Value::as_str) == Some("bridge.disconnected");
                let disconnect_reason = msg
                    .get("params")
                    .and_then(|p| p.get("reason"))
                    .and_then(Value::as_str)
                    .unwrap_or("disconnected")
                    .to_string();

                if let Some(reply) = hub.handle_ws_message(conn_id, msg).await {
                    let ok = reply.get("status").and_then(Value::as_str) == Some("ok");
                    let _ = out_tx.send(reply);
                    if is_hello && !ok {
                        detach_reason = "bridge_hello_rejected".to_string();
                        close_code = Some(1002);
                        already_detached = true;
                        break;
                    }
                }
                if is_disconnect {
                    detach_reason = disconnect_reason;
                    close_code = Some(1000);
                    already_detached = true;
                    break;
                }
            }
            Ok(Message::Close(frame_opt)) => {
                if let Some(cf) = frame_opt {
                    close_code = Some(cf.code);
                    close_reason = cf.reason.to_string();
                }
                break;
            }
            Ok(Message::Binary(_)) => {}
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {}
            Err(_) => break,
        }
    }

    drop(out_tx);
    let _ = writer.await;
    if !already_detached {
        hub.detach_connection(conn_id, &detach_reason, close_code, &close_reason)
            .await;
    }
}

async fn chrome_status(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<ChromeConnectionStatus>> {
    let identity_config = state
        .config_store
        .load_config()
        .map(|cfg| cfg.browser.identity)
        .unwrap_or_else(|_| "auto".to_string());
    Ok(CompactJson(
        state
            .chrome_bridge
            .connection_status(&identity_config)
            .await,
    ))
}

async fn chrome_self_test(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<BridgeSelfTestResult>> {
    Ok(CompactJson(state.chrome_bridge.run_self_test().await))
}

async fn chrome_traces(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ChromeTracesQuery>,
) -> ApiResult<CompactJson<BridgeTraceResponse>> {
    if !(0..=1000).contains(&query.limit) {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: if query.limit < 0 {
                "greater_than_equal"
            } else {
                "less_than_equal"
            }
            .to_string(),
            loc: vec![
                Value::String("query".to_string()),
                Value::String("limit".to_string()),
            ],
            msg: if query.limit < 0 {
                "Input should be greater than or equal to 0".to_string()
            } else {
                "Input should be less than or equal to 1000".to_string()
            },
            input: Value::from(query.limit),
        }]));
    }
    Ok(CompactJson(
        state
            .chrome_bridge
            .traces(&query.session_id, query.limit as usize),
    ))
}

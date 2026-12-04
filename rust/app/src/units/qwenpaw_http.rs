#![forbid(unsafe_code)]

//! Glue from the front door to `qwenpaw-http`: lazily initialize `AppState`
//! from the environment (`QWENPAW_WORKING_DIR`, etc.), assemble the full
//! `qwenpaw_http::build_app(state)` router, and dispatch incoming requests
//! without leaking outer front-door Axum `UrlParams` extensions.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use qwenpaw_http::{AppState, build_app};
use tokio::sync::{Mutex, OnceCell};
use tokio::task::JoinHandle;
use tower::ServiceExt;

static APP_STATE: OnceCell<Arc<AppState>> = OnceCell::const_new();
static APP_ROUTER: OnceCell<Router> = OnceCell::const_new();
static BG_AGENTS_TASK: OnceCell<Mutex<Option<JoinHandle<()>>>> = OnceCell::const_new();

async fn get_state() -> &'static Arc<AppState> {
    APP_STATE
        .get_or_init(|| async {
            AppState::from_env()
                .await
                .expect("initialize qwenpaw-http AppState from environment")
        })
        .await
}

async fn get_router() -> Router {
    let state = get_state().await;
    APP_ROUTER
        .get_or_init(|| async { build_app(Arc::clone(state)) })
        .await
        .clone()
}

/// `route` is the route as wired (`GET /users/{id}`, or `*`), `params` its path parameters.
pub async fn handle(_route: &str, _params: HashMap<String, String>, req: Request) -> Response {
    let state = get_state().await;
    let router = get_router().await;

    let path = req.uri().path();
    if !matches!(path, "/" | "/api/version" | "/api/healthz") {
        let bg_lock = BG_AGENTS_TASK
            .get_or_init(|| async {
                let bg_state = Arc::clone(state);
                Mutex::new(Some(tokio::spawn(async move {
                    bg_state.start_background_agents().await;
                })))
            })
            .await;
        if path == "/api/agents" {
            let handle = bg_lock.lock().await.take();
            if let Some(join) = handle {
                let _ = join.await;
            }
        }
    }

    // Strip outer front-door Axum extensions (`UrlParams`, `MatchedPath`) so inner
    // `qwenpaw_http` `Path<T>` extractors never see double-extracted path arguments.
    let (parts, body) = req.into_parts();
    let mut builder = Request::builder()
        .method(parts.method)
        .uri(parts.uri)
        .version(parts.version);
    if let Some(headers) = builder.headers_mut() {
        *headers = parts.headers;
    }
    let mut clean_req = builder
        .body(body)
        .expect("rebuild request for qwenpaw-http");
    if let Some(on_upgrade) = parts.extensions.get::<hyper::upgrade::OnUpgrade>().cloned() {
        clean_req.extensions_mut().insert(on_upgrade);
    }

    match router.oneshot(clean_req).await {
        Ok(resp) => resp,
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("qwenpaw-http router error: {err}"),
        )
            .into_response(),
    }
}

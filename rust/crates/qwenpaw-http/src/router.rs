//! Top-level Axum router assembly (`build_router` and `build_app`),
//! merging all 5 disjoint route submodules + SPA static fallback + 6 middlewares.

#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::response::Response;
use axum::Router;

use crate::error::ApiError;
use crate::middleware::apply_middleware_stack;
use crate::routes::{agents, control, core, ops, tools_ws};
use crate::state::AppState;
use crate::static_spa::{read_root, spa_fallback};
use axum::response::IntoResponse;
use axum::routing::get;

/// Default fallback handler emitting `404 {"detail":"Not Found"}`.
pub async fn fallback_not_found() -> Response {
    ApiError::not_found().into_response()
}

/// Assemble the stateful Axum [`Router`] (without the 6-layer outer middleware stack)
/// combining root routes, `/api/*`, `/api/agents/{agentId}/*`, SPA static routes,
/// and the `404 {"detail":"Not Found"}` fallback.
pub fn build_router(state: Arc<AppState>) -> Router {
    let api_router = Router::new()
        .merge(core::api_routes())
        .merge(agents::api_routes())
        .merge(tools_ws::api_routes())
        .merge(ops::api_routes())
        .merge(control::api_routes());

    let agent_scoped_router = Router::new()
        .merge(core::agent_scoped_routes())
        .merge(agents::agent_scoped_routes())
        .merge(tools_ws::agent_scoped_routes())
        .merge(ops::agent_scoped_routes())
        .merge(control::agent_scoped_routes());

    Router::new()
        .merge(core::root_routes())
        .merge(agents::root_routes())
        .merge(tools_ws::root_routes())
        .merge(ops::root_routes())
        .merge(control::root_routes())
        .nest("/api", api_router)
        .nest("/api/agents/{agentId}", agent_scoped_router)
        .route("/", get(read_root))
        .fallback(spa_fallback)
        .with_state(state)
}

/// Build the complete production Axum application with the 6-layer middleware stack
/// (`Cors`, `RuntimeBoundary`, `TrustedProxyScheme`, `Auth`, `AgentContext`,
/// `ResponseCompression >= 1000B`).
pub fn build_app(state: Arc<AppState>) -> Router {
    let router = build_router(Arc::clone(&state));
    apply_middleware_stack(router, state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use http_body_util::BodyExt;
    use tempfile::tempdir;
    use tower::ServiceExt;

    use crate::extract::PathParamMap;
    use crate::json::CompactJson;
    use crate::middleware::RequestAgentContext;
    use crate::state::resolve_agent_workspace;

    #[tokio::test]
    async fn build_app_with_missing_console_dist_serves_root_json_and_404_fallback() {
        let tmp = tempdir().unwrap();
        let state = AppState::from_dirs(
            tmp.path().join("work"),
            tmp.path().join("secret"),
            tmp.path().join("backup"),
            Some(tmp.path().join("nonexistent_console_dist")),
        )
        .await
        .unwrap();

        let app = build_app(state);

        // 1. GET / returns exact unavailable message
        let r_root = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_root.status(), StatusCode::OK);
        let root_body = String::from_utf8(
            r_root
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(
            root_body,
            r#"{"message":"QwenPaw web console is not available. If you installed the project from source code, please run `npm ci && npm run build` in the `console/` directory, and restart QwenPaw to enable the web console."}"#
        );

        // 2. Unmatched routes return 404 {"detail":"Not Found"}
        for (method, path) in [
            ("GET", "/api/nonexistent-parity-probe"),
            ("POST", "/event"),
            ("POST", "/pet"),
            ("GET", "/console/test"),
            ("GET", "/assets/missing.js"),
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{method} {path}");
            let body =
                String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec())
                    .unwrap();
            assert_eq!(body, r#"{"detail":"Not Found"}"#, "{method} {path}");
        }
    }

    #[tokio::test]
    async fn axum_nested_api_and_agent_scoped_routes_and_path_param_map_coexist() {
        let tmp = tempdir().unwrap();
        let state = AppState::from_dirs(
            tmp.path().join("work"),
            tmp.path().join("secret"),
            tmp.path().join("backup"),
            Some(tmp.path().join("missing")),
        )
        .await
        .unwrap();

        async fn get_agent(
            axum::extract::Path(agent_id): axum::extract::Path<String>,
        ) -> CompactJson<serde_json::Value> {
            CompactJson(serde_json::json!({"agent": agent_id}))
        }

        async fn get_chat_shared(
            axum::extract::State(st): axum::extract::State<Arc<AppState>>,
            headers: axum::http::HeaderMap,
            axum::Extension(ctx): axum::Extension<RequestAgentContext>,
            params: PathParamMap,
        ) -> crate::error::ApiResult<CompactJson<serde_json::Value>> {
            let ws = resolve_agent_workspace(&st, &headers, ctx.path_agent_id.as_deref()).await?;
            let chat_id = params.require("chat_id")?;
            Ok(CompactJson(serde_json::json!({
                "agent_id": ws.agent_id,
                "chat_id": chat_id,
            })))
        }

        let api = Router::new()
            .route(
                "/agents/backends",
                get(|| async { CompactJson(serde_json::json!({"backends": []})) }),
            )
            .route("/agents/{agentId}", get(get_agent))
            .route("/chats/{chat_id}", get(get_chat_shared));

        let scoped = Router::new().route("/chats/{chat_id}", get(get_chat_shared));

        let router = Router::new()
            .nest("/api", api)
            .nest("/api/agents/{agentId}", scoped)
            .route("/", get(read_root))
            .fallback(spa_fallback)
            .with_state(Arc::clone(&state));
        let app = apply_middleware_stack(router, state);

        // Static /api/agents/backends
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/agents/backends")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);

        // Dynamic /api/agents/{agentId}
        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/agents/default")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);

        // Top-level /api/chats/{chat_id}
        let r3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/chats/c1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        let b3: serde_json::Value =
            serde_json::from_slice(&r3.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(b3["agent_id"], "default");
        assert_eq!(b3["chat_id"], "c1");

        // Agent-scoped /api/agents/{agentId}/chats/{chat_id} using SAME handler!
        let r4 = app
            .oneshot(
                Request::builder()
                    .uri("/api/agents/QwenPaw_QA_Agent_0.2/chats/c2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r4.status(), StatusCode::OK);
        let b4: serde_json::Value =
            serde_json::from_slice(&r4.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(b4["agent_id"], "QwenPaw_QA_Agent_0.2");
        assert_eq!(b4["chat_id"], "c2");
    }
}

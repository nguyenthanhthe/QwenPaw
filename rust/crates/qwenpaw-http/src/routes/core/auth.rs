//! Authentication routes (`/api/auth/*`) matching `src/qwenpaw/app/routers/auth.py`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::extract::State;
use axum::http::header::HeaderMap;
use axum::routing::{get, post};
use axum::{Extension, Router};
use qwenpaw_security::resolve_client_ip;
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ApiResult};
use crate::extract::JsonBody;
use crate::json::CompactJson;
use crate::middleware::ClientIp;
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/status", get(auth_status))
        .route("/auth/verify", get(verify))
        .route("/auth/login", post(login))
        .route("/auth/register", post(register))
        .route("/auth/update-profile", post(update_profile))
        .route("/auth/revoke-token", post(revoke_single_token))
        .route("/auth/revoke-all-tokens", post(revoke_all_sessions))
}

#[derive(Serialize)]
struct AuthStatusResponse {
    enabled: bool,
    has_users: bool,
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
    #[serde(default)]
    expires_in: Option<i64>,
}

#[derive(Serialize)]
struct LoginResponse {
    token: String,
    username: String,
}

#[derive(Deserialize)]
struct RegisterRequest {
    username: String,
    password: String,
    #[serde(default)]
    expires_in: Option<i64>,
}

#[derive(Serialize)]
struct VerifyResponse {
    valid: bool,
    username: String,
}

#[derive(Deserialize)]
struct UpdateProfileRequest {
    current_password: String,
    #[serde(default)]
    new_username: Option<String>,
    #[serde(default)]
    new_password: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
}

#[derive(Deserialize, Default)]
struct RevokeTokenRequest {
    #[serde(default)]
    token: Option<String>,
}

#[derive(Serialize)]
struct RevokeSingleResponse {
    message: &'static str,
    revoked: bool,
    revoked_current_token: bool,
}

#[derive(Serialize)]
struct RevokeAllResponse {
    message: &'static str,
    revoked: bool,
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|s| !s.is_empty())
}

fn resolved_ip(state: &AppState, headers: &HeaderMap, ext: Option<&ClientIp>) -> String {
    if let Some(ip) = ext {
        if !ip.0.is_empty() {
            return ip.0.clone();
        }
    }
    let trusted = state
        .config_store
        .load_config()
        .map(|c| c.security.trusted_proxies)
        .unwrap_or_default();
    let xff = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    let x_real = headers.get("x-real-ip").and_then(|v| v.to_str().ok());
    resolve_client_ip("", xff, x_real, &trusted)
}

async fn auth_status(State(state): State<Arc<AppState>>) -> CompactJson<AuthStatusResponse> {
    CompactJson(AuthStatusResponse {
        enabled: state.auth_service.is_enabled(),
        has_users: state.auth_service.has_registered_users(),
    })
}

async fn verify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<CompactJson<VerifyResponse>> {
    if !state.auth_service.is_enabled() {
        return Ok(CompactJson(VerifyResponse {
            valid: true,
            username: String::new(),
        }));
    }
    let Some(token) = extract_bearer_token(&headers) else {
        return Err(ApiError::unauthorized("No token provided"));
    };
    let Some(username) = state.auth_service.verify_token(token) else {
        return Err(ApiError::unauthorized("Invalid or expired token"));
    };
    Ok(CompactJson(VerifyResponse {
        valid: true,
        username,
    }))
}

async fn login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    client_ip_ext: Option<Extension<ClientIp>>,
    JsonBody(req): JsonBody<LoginRequest>,
) -> ApiResult<CompactJson<LoginResponse>> {
    if !state.auth_service.is_enabled() {
        return Ok(CompactJson(LoginResponse {
            token: String::new(),
            username: String::new(),
        }));
    }
    let client_ip = resolved_ip(
        &state,
        &headers,
        client_ip_ext.as_ref().map(|Extension(ip)| ip),
    );

    {
        let mut limiter = state
            .login_limiter
            .lock()
            .map_err(|_| ApiError::internal("Login rate limiter lock poisoned"))?;
        if limiter.is_user_locked(&req.username) {
            return Err(ApiError::locked(
                "Account temporarily locked. Please try again later",
            ));
        }
        if limiter.is_ip_locked(&client_ip) {
            return Err(ApiError::locked(
                "Too many login attempts. Please try again later",
            ));
        }
        if limiter.is_ip_rate_limited(&client_ip) {
            return Err(ApiError::too_many_requests(
                "Too many requests. Please slow down",
            ));
        }
    }

    let token = state
        .auth_service
        .authenticate(&req.username, &req.password, req.expires_in)
        .map_err(ApiError::from)?;
    let mut limiter = state
        .login_limiter
        .lock()
        .map_err(|_| ApiError::internal("Login rate limiter lock poisoned"))?;
    match token {
        None => {
            limiter.record_login_attempt(&client_ip, &req.username, false);
            Err(ApiError::unauthorized("Invalid username or password"))
        }
        Some(tok) => {
            limiter.record_login_attempt(&client_ip, &req.username, true);
            Ok(CompactJson(LoginResponse {
                token: tok,
                username: req.username,
            }))
        }
    }
}

async fn register(
    State(state): State<Arc<AppState>>,
    JsonBody(req): JsonBody<RegisterRequest>,
) -> ApiResult<CompactJson<LoginResponse>> {
    if !state.auth_service.is_enabled() {
        return Err(ApiError::forbidden("Authentication is not enabled"));
    }
    if state.auth_service.has_registered_users() {
        return Err(ApiError::forbidden("User already registered"));
    }
    let username = req.username.trim();
    if username.is_empty() || req.password.trim().is_empty() {
        return Err(ApiError::bad_request("Username and password are required"));
    }
    let token = state
        .auth_service
        .register(username, &req.password, req.expires_in)
        .map_err(ApiError::from)?;
    let Some(token) = token else {
        return Err(ApiError::conflict("Registration failed"));
    };
    Ok(CompactJson(LoginResponse {
        token,
        username: username.to_string(),
    }))
}

async fn update_profile(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    JsonBody(req): JsonBody<UpdateProfileRequest>,
) -> ApiResult<CompactJson<LoginResponse>> {
    if !state.auth_service.is_enabled() {
        return Err(ApiError::forbidden("Authentication is not enabled"));
    }
    if !state.auth_service.has_registered_users() {
        return Err(ApiError::forbidden("No user registered"));
    }
    let Some(caller_token) = extract_bearer_token(&headers) else {
        return Err(ApiError::unauthorized("Not authenticated"));
    };
    if state.auth_service.verify_token(caller_token).is_none() {
        return Err(ApiError::unauthorized("Not authenticated"));
    }
    if req.new_username.is_none() && req.new_password.is_none() {
        return Err(ApiError::bad_request("Nothing to update"));
    }
    if let Some(ref u) = req.new_username {
        if u.trim().is_empty() {
            return Err(ApiError::bad_request("Username cannot be empty"));
        }
    }
    if let Some(ref p) = req.new_password {
        if p.trim().is_empty() {
            return Err(ApiError::bad_request("Password cannot be empty"));
        }
    }

    let updated = state
        .auth_service
        .update_credentials(
            &req.current_password,
            req.new_username.as_deref(),
            req.new_password.as_deref(),
            req.expires_in,
        )
        .map_err(ApiError::from)?;
    let Some(token) = updated else {
        return Err(ApiError::unauthorized("Current password is incorrect"));
    };
    let username = req
        .new_username
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    Ok(CompactJson(LoginResponse { token, username }))
}

async fn revoke_single_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    JsonBody(req): JsonBody<RevokeTokenRequest>,
) -> ApiResult<CompactJson<RevokeSingleResponse>> {
    if !state.auth_service.is_enabled() {
        return Err(ApiError::forbidden("Authentication is not enabled"));
    }
    let Some(caller_token) = extract_bearer_token(&headers) else {
        return Err(ApiError::unauthorized("Not authenticated"));
    };
    if state.auth_service.verify_token(caller_token).is_none() {
        return Err(ApiError::unauthorized("Not authenticated"));
    }
    let target = req
        .token
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(caller_token);
    let is_current = target == caller_token;
    let ok = state
        .auth_service
        .revoke_token(target)
        .map_err(ApiError::from)?;
    if !ok {
        return Err(ApiError::internal("Failed to revoke token"));
    }
    let message = if is_current {
        "Current token has been revoked. Please login again."
    } else {
        "Specified token has been revoked."
    };
    Ok(CompactJson(RevokeSingleResponse {
        message,
        revoked: true,
        revoked_current_token: is_current,
    }))
}

async fn revoke_all_sessions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<CompactJson<RevokeAllResponse>> {
    if !state.auth_service.is_enabled() {
        return Err(ApiError::forbidden("Authentication is not enabled"));
    }
    let Some(caller_token) = extract_bearer_token(&headers) else {
        return Err(ApiError::unauthorized("Not authenticated"));
    };
    if state.auth_service.verify_token(caller_token).is_none() {
        return Err(ApiError::unauthorized("Not authenticated"));
    }
    state
        .auth_service
        .revoke_all_tokens()
        .map_err(ApiError::from)?;
    Ok(CompactJson(RevokeAllResponse {
        message: "All tokens have been revoked. Please login again.",
        revoked: true,
    }))
}

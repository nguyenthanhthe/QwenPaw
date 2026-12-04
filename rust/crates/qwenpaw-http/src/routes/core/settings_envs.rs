//! Global UI settings (`/api/settings/*`) and persisted environment variable
//! management (`/api/envs*`) matching `settings.py` and `envs.py`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Path as AxumPath, State};
use axum::routing::{delete, get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use qwenpaw_types::constants::{EnvVarLoader, UPLOAD_MAX_SIZE_MB_ENV};
use qwenpaw_utils::envs::{
    get_env_var_spec, validate_env_key, validate_env_value, validate_unique_env_keys,
    EnvMutability, EnvReadonlyReason, EnvValueType, ENV_VAR_SPECS,
};
use qwenpaw_utils::write_json_atomic;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::JsonBody;
use crate::json::CompactJson;
use crate::state::AppState;

const VALID_LANGUAGES: &[&str] = &["en", "zh", "ja", "ru", "pt-BR", "id", "vi"];

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/settings/language", get(get_language).put(put_language))
        .route("/settings/upload-limit", get(get_upload_limit))
        .route(
            "/settings/offload-policy",
            get(get_offload_policy).put(set_offload_policy),
        )
        .route("/envs", get(list_envs).patch(patch_envs).put(put_envs))
        .route("/envs/catalog", get(list_env_catalog))
        .route("/envs/{key}/reset", post(reset_env))
        .route("/envs/{key}", delete(delete_env))
}

fn settings_path(state: &AppState) -> PathBuf {
    state.working_dir.join("settings.json")
}

fn load_settings_map(state: &AppState) -> Map<String, Value> {
    let path = settings_path(state);
    if !path.is_file() {
        return Map::new();
    }
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Map::new();
    };
    match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn save_settings_map(state: &AppState, data: &Map<String, Value>) -> ApiResult<()> {
    write_json_atomic(&settings_path(state), data, Some(0o644)).map_err(ApiError::from)
}

#[derive(Serialize)]
struct LanguageResponse {
    language: String,
}

#[derive(Deserialize)]
struct LanguageRequest {
    #[serde(default)]
    language: String,
}

async fn get_language(State(state): State<Arc<AppState>>) -> CompactJson<LanguageResponse> {
    let map = load_settings_map(&state);
    let language = map
        .get("language")
        .and_then(Value::as_str)
        .unwrap_or("en")
        .to_string();
    CompactJson(LanguageResponse { language })
}

async fn put_language(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<LanguageRequest>,
) -> ApiResult<CompactJson<LanguageResponse>> {
    let language = body.language.trim().to_string();
    if !VALID_LANGUAGES.contains(&language.as_str()) {
        return Err(ApiError::bad_request(format!(
            "Invalid language, must be one of {VALID_LANGUAGES:?}"
        )));
    }
    let mut map = load_settings_map(&state);
    map.insert("language".to_string(), Value::String(language.clone()));
    save_settings_map(&state, &map)?;
    Ok(CompactJson(LanguageResponse { language }))
}

#[derive(Serialize)]
struct UploadLimitResponse {
    upload_max_size_mb: Option<i64>,
}

async fn get_upload_limit() -> CompactJson<UploadLimitResponse> {
    let raw = EnvVarLoader::get_str(UPLOAD_MAX_SIZE_MB_ENV, "");
    let limit = raw.trim().parse::<i64>().ok().filter(|&v| v > 0);
    CompactJson(UploadLimitResponse {
        upload_max_size_mb: limit,
    })
}

#[derive(Serialize)]
struct OffloadPolicyResponse {
    default_action: String,
}

#[derive(Deserialize)]
struct OffloadPolicyRequest {
    #[serde(default = "default_keep_foreground")]
    default_action: String,
}

fn default_keep_foreground() -> String {
    "keep_foreground".to_string()
}

async fn get_offload_policy(
    State(state): State<Arc<AppState>>,
) -> CompactJson<OffloadPolicyResponse> {
    let map = load_settings_map(&state);
    let action = map
        .get("offload_policy")
        .and_then(Value::as_str)
        .unwrap_or("keep_foreground")
        .to_string();
    CompactJson(OffloadPolicyResponse {
        default_action: action,
    })
}

async fn set_offload_policy(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<OffloadPolicyRequest>,
) -> ApiResult<CompactJson<OffloadPolicyResponse>> {
    if !matches!(body.default_action.as_str(), "keep_foreground" | "offload") {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "string_pattern_mismatch".to_string(),
            loc: vec![
                Value::String("body".into()),
                Value::String("default_action".into()),
            ],
            msg: "String should match pattern '^(keep_foreground|offload)$'".to_string(),
            input: Value::String(body.default_action),
        }]));
    }
    let mut map = load_settings_map(&state);
    map.insert(
        "offload_policy".to_string(),
        Value::String(body.default_action.clone()),
    );
    save_settings_map(&state, &map)?;
    Ok(CompactJson(OffloadPolicyResponse {
        default_action: body.default_action,
    }))
}

// ---------------------------------------------------------------------------
// Environment variables (`/api/envs*`)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct EnvVarItem {
    key: String,
    value: String,
}

fn env_items(envs: BTreeMap<String, String>) -> Vec<EnvVarItem> {
    envs.into_iter()
        .map(|(key, value)| EnvVarItem { key, value })
        .collect()
}

#[derive(Serialize)]
struct EnvSpecResponse {
    key: &'static str,
    default: &'static str,
    effective_value: String,
    source: &'static str,
    description_key: String,
    editable: bool,
    value_type: EnvValueType,
    readonly_reason_code: Option<EnvReadonlyReason>,
    mutability: EnvMutability,
    configured: bool,
}

async fn list_envs(State(state): State<Arc<AppState>>) -> ApiResult<CompactJson<Vec<EnvVarItem>>> {
    let envs = state.env_store.load().map_err(ApiError::from)?;
    Ok(CompactJson(env_items(envs)))
}

async fn list_env_catalog(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Vec<EnvSpecResponse>>> {
    let configured = state.env_store.load().map_err(ApiError::from)?;
    let mut out = Vec::with_capacity(ENV_VAR_SPECS.len());
    for spec in ENV_VAR_SPECS {
        let is_configured = configured.contains_key(spec.key);
        let (effective_value, source) = if let Some(val) = configured.get(spec.key) {
            (val.clone(), "user")
        } else if let Ok(sys_val) = std::env::var(spec.key) {
            (sys_val, "system")
        } else {
            (spec.default.to_string(), "default")
        };
        out.push(EnvSpecResponse {
            key: spec.key,
            default: spec.default,
            effective_value,
            source,
            description_key: format!("environments.variableDescriptions.{}", spec.key),
            editable: spec.editable(),
            value_type: spec.value_type,
            readonly_reason_code: spec.readonly_reason_code,
            mutability: spec.mutability,
            configured: is_configured,
        });
    }
    Ok(CompactJson(out))
}

fn validate_env_updates(raw: BTreeMap<String, String>) -> ApiResult<BTreeMap<String, String>> {
    let mut cleaned = BTreeMap::new();
    for (raw_key, value) in raw {
        let key = raw_key.trim().to_string();
        validate_env_key(&key).map_err(|e| ApiError::bad_request(e.to_string()))?;
        validate_env_value(&key, &value).map_err(|e| ApiError::bad_request(e.to_string()))?;
        if cleaned.contains_key(&key) {
            return Err(ApiError::bad_request(format!(
                "Environment variable names conflict: {key}"
            )));
        }
        cleaned.insert(key, value);
    }
    validate_unique_env_keys(cleaned.keys().map(String::as_str))
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(cleaned)
}

async fn patch_envs(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<BTreeMap<String, String>>,
) -> ApiResult<CompactJson<Vec<EnvVarItem>>> {
    let cleaned = validate_env_updates(body)?;
    let updated = state
        .env_store
        .update(&cleaned)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(CompactJson(env_items(updated)))
}

async fn put_envs(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<BTreeMap<String, String>>,
) -> ApiResult<CompactJson<Vec<EnvVarItem>>> {
    let cleaned = validate_env_updates(body)?;
    state
        .env_store
        .save(&cleaned)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(CompactJson(env_items(cleaned)))
}

async fn reset_env(
    State(state): State<Arc<AppState>>,
    AxumPath(key): AxumPath<String>,
) -> ApiResult<CompactJson<Vec<EnvVarItem>>> {
    if get_env_var_spec(&key).is_none() {
        return Err(ApiError::bad_request(format!(
            "Variable cannot be reset: {key}"
        )));
    }
    let envs = state.env_store.load().map_err(ApiError::from)?;
    if !envs.contains_key(&key) {
        return Ok(CompactJson(env_items(envs)));
    }
    let updated = state.env_store.delete(&key).map_err(ApiError::from)?;
    Ok(CompactJson(env_items(updated)))
}

async fn delete_env(
    State(state): State<Arc<AppState>>,
    AxumPath(key): AxumPath<String>,
) -> ApiResult<CompactJson<Vec<EnvVarItem>>> {
    if get_env_var_spec(&key).is_some() {
        return Err(ApiError::bad_request(format!(
            "Known variable must be reset: {key}"
        )));
    }
    let envs = state.env_store.load().map_err(ApiError::from)?;
    if !envs.contains_key(&key) {
        return Ok(CompactJson(env_items(envs)));
    }
    let updated = state.env_store.delete(&key).map_err(ApiError::from)?;
    Ok(CompactJson(env_items(updated)))
}

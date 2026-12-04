//! Custom Axum extractors emitting Pydantic v2 HTTP 422 JSON errors (no `"url"` field)
//! and multi-mount path parameter helpers.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, RawPathParams, Request};
use axum::http::request::Parts;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::{ApiError, ValidationErrorItem};

/// Validate that all `required` top-level keys exist on a JSON object `value` in declaration order.
///
/// Emits HTTP 422 `{"detail":[{"type":"missing","loc":["body","<field>"],"msg":"Field required","input":...}, ...]}`
/// matching Pydantic v2 without a `"url"` field (e.g. `73-chat-invalid-body`).
pub fn validate_required_fields(value: &Value, required: &[&str]) -> Result<(), ApiError> {
    let Some(obj) = value.as_object() else {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "model_attributes_type".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: "Input should be a valid dictionary or object to extract fields from".to_string(),
            input: value.clone(),
        }]));
    };

    let mut missing = Vec::new();
    for &field in required {
        if !obj.contains_key(field) {
            missing.push(ValidationErrorItem::missing_body_field(
                field,
                value.clone(),
            ));
        }
    }

    if missing.is_empty() {
        Ok(())
    } else {
        Err(ApiError::validation(missing))
    }
}

/// Optional trait for request DTOs that declare required top-level JSON fields in declaration order,
/// enabling [`ValidatedJson<T>`] to report ALL missing fields simultaneously.
pub trait RequiredFields {
    fn required_fields() -> &'static [&'static str];
}

/// Custom JSON body extractor replacing `axum::Json<T>` so malformed/missing/typed JSON errors
/// produce Pydantic v2 HTTP 422 envelopes instead of Axum's plain-text 400/415/422 rejections.
#[derive(Debug, Clone, Copy, Default)]
pub struct JsonBody<T>(pub T);

impl<S, T> FromRequest<S> for JsonBody<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|e| ApiError::bad_request(format!("Failed to read request body: {e}")))?;
        parse_json_body::<T>(&bytes).map(JsonBody)
    }
}

/// Validating JSON body extractor that checks `T::required_fields()` before deserializing `T`,
/// reporting ALL missing fields in declaration order.
#[derive(Debug, Clone, Copy, Default)]
pub struct ValidatedJson<T>(pub T);

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned + RequiredFields,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|e| ApiError::bad_request(format!("Failed to read request body: {e}")))?;
        let raw = parse_raw_json_value(&bytes)?;
        validate_required_fields(&raw, T::required_fields())?;
        deserialize_from_value::<T>(raw).map(ValidatedJson)
    }
}

fn parse_raw_json_value(bytes: &[u8]) -> Result<Value, ApiError> {
    if bytes.is_empty() {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "missing".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: "Field required".to_string(),
            input: Value::Null,
        }]));
    }
    serde_json::from_slice::<Value>(bytes).map_err(|err| {
        let raw_text = String::from_utf8_lossy(bytes).into_owned();
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "json_invalid".to_string(),
            loc: vec![Value::String("body".to_string()), Value::from(0)],
            msg: format!("JSON decode error: {err}"),
            input: Value::String(raw_text),
        }])
    })
}

fn deserialize_from_value<T: DeserializeOwned>(raw: Value) -> Result<T, ApiError> {
    serde_json::from_value::<T>(raw.clone()).map_err(|err| map_serde_error_to_422(&err, raw))
}

/// Parse raw JSON bytes into `T` with Pydantic v2 422 error mapping.
pub fn parse_json_body<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    let raw = parse_raw_json_value(bytes)?;
    deserialize_from_value::<T>(raw)
}

fn map_serde_error_to_422(err: &serde_json::Error, input: Value) -> ApiError {
    let msg = err.to_string();
    if let Some(field) = extract_backticked_after(&msg, "missing field `") {
        return ApiError::validation(vec![ValidationErrorItem::missing_body_field(field, input)]);
    }
    if let Some(field) = extract_backticked_after(&msg, "unknown field `") {
        return ApiError::validation(vec![ValidationErrorItem {
            error_type: "extra_forbidden".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String(field.to_string()),
            ],
            msg: "Extra inputs are not permitted".to_string(),
            input,
        }]);
    }
    let error_type = if msg.contains("invalid type:") {
        "value_error"
    } else {
        "validation_error"
    };
    ApiError::validation(vec![ValidationErrorItem {
        error_type: error_type.to_string(),
        loc: vec![Value::String("body".to_string())],
        msg,
        input,
    }])
}

fn extract_backticked_after<'a>(haystack: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = haystack.split_once(prefix)?.1;
    let (ident, _) = rest.split_once('`')?;
    Some(ident)
}

/// Extracts all matched route path parameters as a `BTreeMap<String, String>`.
///
/// Useful for handlers mounted at BOTH `/api/.../{id}` and `/api/agents/{agentId}/.../{id}`,
/// avoiding Axum's `Path<T>` tuple-arity mismatch when `agentId` is present.
#[derive(Debug, Clone, Default)]
pub struct PathParamMap(pub BTreeMap<String, String>);

impl PathParamMap {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    pub fn require(&self, key: &str) -> Result<&str, ApiError> {
        self.get(key)
            .ok_or_else(|| ApiError::bad_request(format!("Missing path parameter '{key}'")))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for PathParamMap {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let raw = RawPathParams::from_request_parts(parts, state)
            .await
            .map_err(|e| ApiError::bad_request(format!("Invalid path parameters: {e}")))?;
        let mut map = BTreeMap::new();
        for (k, v) in &raw {
            map.insert(k.to_string(), v.to_string());
        }
        Ok(PathParamMap(map))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::Router;
    use http_body_util::BodyExt;
    use serde::Deserialize;
    use serde_json::json;
    use tower::ServiceExt;

    use crate::json::CompactJson;

    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct CreateChatReq {
        session_id: String,
        user_id: String,
    }

    impl RequiredFields for CreateChatReq {
        fn required_fields() -> &'static [&'static str] {
            &["session_id", "user_id"]
        }
    }

    async fn create_chat_validated(
        ValidatedJson(req): ValidatedJson<CreateChatReq>,
    ) -> CompactJson<Value> {
        CompactJson(json!({"session_id": req.session_id, "user_id": req.user_id}))
    }

    async fn create_chat_manual(
        JsonBody(raw): JsonBody<Value>,
    ) -> Result<CompactJson<Value>, ApiError> {
        validate_required_fields(&raw, &["session_id", "user_id"])?;
        Ok(CompactJson(raw))
    }

    #[tokio::test]
    async fn json_body_and_validate_required_fields_match_case_73() {
        let expected = r#"{"detail":[{"type":"missing","loc":["body","session_id"],"msg":"Field required","input":{"invalid_field":true}},{"type":"missing","loc":["body","user_id"],"msg":"Field required","input":{"invalid_field":true}}]}"#;

        let app = Router::new()
            .route("/validated", post(create_chat_validated))
            .route("/manual", post(create_chat_manual));

        for path in ["/validated", "/manual"] {
            let req = Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"invalid_field":true}"#))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let s = std::str::from_utf8(&body).unwrap();
            assert_eq!(s, expected);
            assert!(!s.contains("\"url\""));
        }
    }

    #[tokio::test]
    async fn json_body_rejects_malformed_and_missing_single_field_as_422_without_url() {
        async fn echo_req(JsonBody(req): JsonBody<CreateChatReq>) -> CompactJson<Value> {
            CompactJson(json!({"session_id": req.session_id}))
        }
        let app = Router::new().route("/test", post(echo_req));

        // Missing single field (even without Content-Type header, matching FastAPI)
        let req = Request::builder()
            .method("POST")
            .uri("/test")
            .body(Body::from(r#"{"user_id":"u1"}"#))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(
            body,
            r#"{"detail":[{"type":"missing","loc":["body","session_id"],"msg":"Field required","input":{"user_id":"u1"}}]}"#
        );

        // Invalid JSON syntax
        let bad_req = Request::builder()
            .method("POST")
            .uri("/test")
            .body(Body::from("{bad"))
            .unwrap();
        let bad_resp = app.oneshot(bad_req).await.unwrap();
        assert_eq!(bad_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bad_body = String::from_utf8(
            bad_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(bad_body.contains(r#""type":"json_invalid""#));
        assert!(!bad_body.contains(r#""url""#));
    }
}

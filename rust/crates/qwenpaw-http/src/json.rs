//! Compact JSON wire serializer matching FastAPI/Starlette's compact JSON encoding
//! (`separators=(",", ":")`, raw UTF-8, zero trailing newline, `content-type: application/json`).

#![forbid(unsafe_code)]

use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::sse::{Event as SseEvent, Sse};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

/// Axum JSON response wrapper that serializes via compact `serde_json::to_vec`
/// with exact `content-type: application/json` and zero extra headers or trailing newline.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompactJson<T>(pub T);

impl<T> From<T> for CompactJson<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

/// Build an HTTP `Response` carrying compact UTF-8 JSON with the given `StatusCode`.
pub fn compact_json_response<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => {
            let mut resp = Response::new(Body::from(bytes));
            *resp.status_mut() = status;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            resp
        }
        Err(_) => {
            let mut resp = Response::new(Body::from(
                br#"{"detail":"JSON serialization error"}"#.to_vec(),
            ));
            *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            resp
        }
    }
}

/// Build an HTTP `Response` from an already-serialized compact JSON byte slice or static string.
pub fn compact_raw_json_response(status: StatusCode, body: impl Into<Body>) -> Response {
    let mut resp = Response::new(body.into());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

/// Wrap an `mpsc::Receiver` of SSE events into an Axum `Sse` stream.
pub fn sse_from_mpsc(
    rx: mpsc::Receiver<std::result::Result<SseEvent, std::convert::Infallible>>,
) -> Sse<ReceiverStream<std::result::Result<SseEvent, std::convert::Infallible>>> {
    Sse::new(ReceiverStream::new(rx))
}

impl<T: Serialize> IntoResponse for CompactJson<T> {
    fn into_response(self) -> Response {
        compact_json_response(StatusCode::OK, &self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use serde_json::json;

    #[tokio::test]
    async fn compact_json_emits_raw_utf8_no_spaces_no_newline() {
        let payload = json!({
            "msg": "你好🚀",
            "score": 1.0_f64,
            "items": [1, 2]
        });
        let resp = CompactJson(payload).into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        assert_eq!(resp.headers().len(), 1);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(!s.ends_with('\n'));
        assert!(!s.contains(": "));
        assert!(s.contains("你好🚀"));
        assert!(s.contains("1.0"));
    }
}

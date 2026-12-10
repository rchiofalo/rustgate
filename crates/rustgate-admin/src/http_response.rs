// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Shared JSON response helpers for the management HTTP APIs.
//!
//! The operator-facing REST surfaces served by the admin HTTP server (ACL,
//! management, missions) and the server's `mgmt_api` speak the same
//! envelope: `{"data": ...}` on success and `{"error": "..."}` on failure,
//! with `content-type: application/json`. The Marti-compatible endpoints
//! have their own success bodies and share only the error envelope.
//! Keeping one implementation here stops those surfaces drifting apart.
//!
//! `rustgate-federation` keeps its own copy in `api::helpers`: this
//! crate depends on federation only optionally, and federation cannot
//! depend on this crate without a dependency cycle.

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::CONTENT_TYPE;
use hyper::{Response, StatusCode};
use serde::Serialize;

#[derive(Serialize)]
struct SuccessResponse<'a, T: Serialize> {
    data: &'a T,
}

#[derive(Serialize)]
struct ErrorResponse<'a> {
    error: &'a str,
}

/// Build a 500 Internal Server Error response with the plain-text body
/// `internal server error` and no headers.
///
/// Used as the fallback when [`Response::builder`] fails, so it must not
/// itself go through the builder.
pub fn internal_error_response() -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from("internal server error")));
    *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    resp
}

/// Build a 200 OK JSON response wrapping `data` in a `{"data": ...}`
/// envelope.
///
/// A serialization failure yields an empty body rather than an error,
/// matching the historical behaviour of every management API.
pub fn json_ok<T: Serialize>(data: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&SuccessResponse { data }).unwrap_or_default();
    json_body(StatusCode::OK, body)
}

/// Build a JSON error response with the given `status` and a
/// `{"error": "<message>"}` envelope.
pub fn json_error(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&ErrorResponse { error: message }).unwrap_or_default();
    json_body(status, body)
}

fn json_body(status: StatusCode, body: Vec<u8>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| internal_error_response())
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;

    use super::*;

    async fn body_of(resp: Response<Full<Bytes>>) -> Bytes {
        resp.into_body().collect().await.unwrap().to_bytes()
    }

    #[tokio::test]
    async fn internal_error_is_plain_500_without_headers() {
        let resp = internal_error_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(resp.headers().is_empty());
        assert_eq!(body_of(resp).await, Bytes::from("internal server error"));
    }

    #[tokio::test]
    async fn json_ok_wraps_data_envelope() {
        let resp = json_ok(&serde_json::json!({"n": 1}));
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[CONTENT_TYPE], "application/json");
        assert_eq!(body_of(resp).await, Bytes::from(r#"{"data":{"n":1}}"#));
    }

    #[tokio::test]
    async fn json_error_wraps_error_envelope_with_status() {
        let resp = json_error(StatusCode::NOT_FOUND, "no \"such\" thing");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(resp.headers()[CONTENT_TYPE], "application/json");
        assert_eq!(
            body_of(resp).await,
            Bytes::from(r#"{"error":"no \"such\" thing"}"#)
        );
    }
}

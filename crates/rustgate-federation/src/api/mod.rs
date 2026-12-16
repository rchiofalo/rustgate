// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! REST API for federation management.
//!
//! Provides HTTP endpoints for managing federation peers, certificates,
//! and monitoring connection status. Designed to be mounted alongside
//! the existing metrics HTTP server in `rustgate-server`.
//!
//! ## Routes
//!
//! ### Connections
//! - `GET  /api/federation/connections`      -- list all active connections
//! - `GET  /api/federation/connections/{id}`  -- get specific connection
//!
//! ### Federates
//! - `GET    /api/federation/federates`            -- list all configured federates
//! - `POST   /api/federation/federates`            -- add new federate
//! - `GET    /api/federation/federates/{id}`        -- get federate details
//! - `PUT    /api/federation/federates/{id}`        -- update federate
//! - `DELETE /api/federation/federates/{id}`        -- remove federate
//! - `PUT    /api/federation/federates/{id}/enable`  -- enable federate
//! - `PUT    /api/federation/federates/{id}/disable` -- disable federate
//! - `PUT    /api/federation/federates/{id}/routing-mode` -- set routing mode
//!
//! ### Certificates
//! - `GET    /api/federation/certificates`      -- list trusted CA certificates
//! - `POST   /api/federation/certificates`      -- upload CA certificate (PEM body)
//! - `GET    /api/federation/certificates/{id}` -- get certificate info
//! - `DELETE /api/federation/certificates/{id}` -- remove certificate
//!
//! `{id}` is a SHA-256 fingerprint (colon-separated or plain hex) or a
//! common name. A common name several certificates share answers `409`
//! listing their fingerprints.
//!
//! Every `{id}` and `{cn}` is a percent-encoded UTF-8 path segment:
//! `%C3%A9` is `é`, `%2F` a `/` inside the id, and `+` a literal plus. A
//! malformed escape or a segment that does not decode to UTF-8 gets
//! `400 Bad Request`.
//!
//! ### Status
//! - `GET /api/federation/stats`  -- aggregated statistics
//! - `GET /api/federation/status` -- federation manager status
//!
//! ### JWKS (closes #760)
//! - `GET /.well-known/jwks.json` -- RFC 7517 JSON Web Key Set
//!   advertising the federation JWT verifier's currently-trusted public
//!   keys. HS256 secrets are intentionally excluded from this view —
//!   only ES256 / EdDSA public keys are published. See [`crate::jwks`]
//!   for the key-rotation state machine and the algorithm-confusion
//!   defense.

mod handlers;
mod helpers;
mod types;

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Method, Response, StatusCode};
use rustgate_core::url::{UrlDecodeError, decode_path_segment};

use self::handlers::{
    handle_add_certificate, handle_create_federate, handle_delete_certificate,
    handle_delete_federate, handle_enable_federate, handle_get_certificate, handle_get_connection,
    handle_get_federate, handle_jwks, handle_list_certificates, handle_list_connections,
    handle_list_federates, handle_set_routing_mode, handle_stats, handle_status,
    handle_update_federate,
};
use self::helpers::json_error;
pub use self::types::{CreateFederateRequest, SetRoutingModeRequest, UpdateFederateRequest};
use crate::jwks::JwkSet;
use crate::manager::FederationStatus;
use crate::peer::PeerStatus;
use crate::store::FederateStore;
use crate::trust_store::TrustStore;

/// Callback type for looking up a peer's status by ID.
pub type PeerStatusFn = Arc<dyn Fn(&str) -> Option<PeerStatus> + Send + Sync>;

/// Callback type that returns the federation JWT verifier's
/// currently-trusted JWKS. Keyed by the workspace's lock-free
/// hot-reload pattern (see `transport::router`) so an operator can
/// swap key material at runtime without restarting the API surface.
/// Returning `None` (the default when JWT auth is not configured)
/// causes `/.well-known/jwks.json` to respond with `404` so consumers
/// can distinguish "JWKS not configured" from "empty key set".
pub type JwkSetFn = Arc<dyn Fn() -> Option<JwkSet> + Send + Sync>;

/// Shared state provided to the API handler.
///
/// The caller (e.g., `rustgate-server`) constructs this and passes it
/// to [`handle_request`] for each incoming HTTP request that matches
/// the `/api/federation/` prefix.
pub struct ApiState<S: FederateStore> {
    /// The federation peer store.
    pub store: Arc<std::sync::RwLock<S>>,
    /// The federation manager's live CA trust store
    /// ([`crate::manager::FederationManager::trust_store`]), so that a
    /// certificate added or removed here changes what its verifiers
    /// trust. `None` when no trust store directory is configured; the
    /// certificate routes then answer `503`.
    pub trust_store: Option<Arc<TrustStore>>,
    /// A closure that returns the current federation status snapshot.
    pub status_fn: Arc<dyn Fn() -> FederationStatus + Send + Sync>,
    /// A closure that returns a specific peer's status by ID.
    pub peer_status_fn: PeerStatusFn,
    /// A closure that returns the federation JWT verifier's
    /// currently-trusted JWKS for `/.well-known/jwks.json`. Wire it
    /// to `Arc::new(|| None)` to disable the endpoint (the handler
    /// returns `404`). See [`crate::jwks`] for the rotation workflow.
    pub jwks_fn: JwkSetFn,
}

impl<S: FederateStore> std::fmt::Debug for ApiState<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiState").finish()
    }
}

/// Handle a federation API request.
///
/// Routes all requests under `/api/federation/` to the appropriate
/// handler, plus the cross-cutting RFC 8615 `/.well-known/jwks.json`
/// endpoint that the JWT verifier publishes (closes #760). Returns
/// `None` if the request path does not match either prefix, allowing
/// the caller to fall through to other handlers.
///
/// The `body` parameter should contain the pre-read request body bytes.
pub fn handle_request<S: FederateStore>(
    method: &Method,
    path: &str,
    body: &[u8],
    state: &ApiState<S>,
) -> Option<Response<Full<Bytes>>> {
    // RFC 8615 well-known prefix carries the JWKS endpoint. We honour
    // GET only — POST/PUT against a discovery URI is meaningless and
    // some clients probe with HEAD; falling through to 404 is fine.
    if path == "/.well-known/jwks.json" && method == Method::GET {
        return Some(handle_jwks(state));
    }

    if !path.starts_with("/api/federation/") {
        return None;
    }

    let sub_path = &path["/api/federation/".len()..];

    Some(route(method, sub_path, body, state))
}

/// Internal routing logic.
fn route<S: FederateStore>(
    method: &Method,
    sub_path: &str,
    body: &[u8],
    state: &ApiState<S>,
) -> Response<Full<Bytes>> {
    match (method, sub_path) {
        // ── Connections ─────────────────────────────────────────
        (&Method::GET, "connections") => handle_list_connections(state),
        (&Method::GET, path) if path.starts_with("connections/") => {
            match decode_path_segment(&path["connections/".len()..]) {
                Ok(id) => handle_get_connection(state, &id),
                Err(e) => invalid_segment_response("connection id", e),
            }
        }

        // ── Federates ───────────────────────────────────────────
        (&Method::GET, "federates") => handle_list_federates(state),
        (&Method::POST, "federates") => handle_create_federate(state, body),
        (&Method::PUT, path) if path.starts_with("federates/") => {
            let rest = &path["federates/".len()..];
            // Split off the action before decoding, so an id holding an
            // encoded `/` stays one segment.
            let (raw_id, action) = match rest.split_once('/') {
                Some((id, action)) => (id, Some(action)),
                None => (rest, None),
            };
            let id = match decode_path_segment(raw_id) {
                Ok(id) => id,
                Err(e) => return invalid_segment_response("federate id", e),
            };
            match action {
                Some("enable") => handle_enable_federate(state, &id, true),
                Some("disable") => handle_enable_federate(state, &id, false),
                Some("routing-mode") => handle_set_routing_mode(state, &id, body),
                Some(_) => json_error(StatusCode::NOT_FOUND, "unknown action"),
                None => handle_update_federate(state, &id, body),
            }
        }
        (&Method::DELETE, path) if path.starts_with("federates/") => {
            let rest = &path["federates/".len()..];
            match decode_path_segment(rest.split('/').next().unwrap_or(rest)) {
                Ok(id) => handle_delete_federate(state, &id),
                Err(e) => invalid_segment_response("federate id", e),
            }
        }
        (&Method::GET, path) if path.starts_with("federates/") => {
            let rest = &path["federates/".len()..];
            match decode_path_segment(rest.split('/').next().unwrap_or(rest)) {
                Ok(id) => handle_get_federate(state, &id),
                Err(e) => invalid_segment_response("federate id", e),
            }
        }

        // ── Certificates ────────────────────────────────────────
        (&Method::GET, "certificates") => handle_list_certificates(state),
        (&Method::POST, "certificates") => handle_add_certificate(state, body),
        (&Method::GET, path) if path.starts_with("certificates/") => {
            match decode_path_segment(&path["certificates/".len()..]) {
                Ok(cn) => handle_get_certificate(state, &cn),
                Err(e) => invalid_segment_response("certificate CN", e),
            }
        }
        (&Method::DELETE, path) if path.starts_with("certificates/") => {
            match decode_path_segment(&path["certificates/".len()..]) {
                Ok(cn) => handle_delete_certificate(state, &cn),
                Err(e) => invalid_segment_response("certificate CN", e),
            }
        }

        // ── Stats / Status ──────────────────────────────────────
        (&Method::GET, "stats") => handle_stats(state),
        (&Method::GET, "status") => handle_status(state),

        // ── Fallthrough ─────────────────────────────────────────
        _ => json_error(StatusCode::NOT_FOUND, "not found"),
    }
}

/// 400 response for a path segment (a certificate CN, federate id or
/// connection id) that is not valid percent-encoded UTF-8.
///
/// Refusing the request beats looking the entry up under a mis-decoded
/// name: a lenient decode could make a GET report "not found" for an
/// entry that exists, or point a DELETE at the wrong one. The message
/// carries only the decode error (an offset or "not UTF-8"), never the
/// raw segment.
fn invalid_segment_response(what: &str, err: UrlDecodeError) -> Response<Full<Bytes>> {
    json_error(
        StatusCode::BAD_REQUEST,
        &format!("invalid {what} in path: {err}"),
    )
}

#[cfg(test)]
mod tests {
    use self::helpers::{internal_error_response, json_created, json_ok};
    use super::*;
    use crate::manager::FederationStatus;
    use crate::peer::PeerStatus;
    use crate::store::file::FileStore;

    fn make_state() -> ApiState<FileStore> {
        let store = FileStore::new(None);
        let trust_store = TrustStore::new(None);

        ApiState {
            store: Arc::new(std::sync::RwLock::new(store)),
            trust_store: Some(Arc::new(trust_store)),
            status_fn: Arc::new(|| FederationStatus {
                running: true,
                v1_server_active: true,
                v2_server_active: false,
                total_peers: 2,
                connected_peers: 1,
                peers: vec![],
                ha_enabled: false,
                pod_id: None,
            }),
            peer_status_fn: Arc::new(|_id| None),
            jwks_fn: Arc::new(|| None),
        }
    }

    /// Extract the body bytes from a `Full<Bytes>` response.
    ///
    /// `Full<Bytes>` yields exactly one data frame and completes
    /// immediately, so we can poll it synchronously with a no-op
    /// waker -- no tokio runtime needed.
    fn body_string(resp: Response<Full<Bytes>>) -> String {
        use std::pin::Pin;
        use std::task::{Context, Waker};

        use http_body::Body;

        let (_, mut body) = resp.into_parts();
        let mut cx = Context::from_waker(Waker::noop());

        let mut buf = bytes::BytesMut::new();
        while let std::task::Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx)
        {
            if let Ok(data) = frame.into_data() {
                buf.extend_from_slice(&data);
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    // ── Routing tests ───────────────────────────────────────────

    #[test]
    fn non_federation_path_returns_none() {
        let state = make_state();
        assert!(handle_request(&Method::GET, "/healthz", &[], &state).is_none());
    }

    #[test]
    fn unknown_federation_path_returns_404() {
        let state = make_state();
        let resp =
            handle_request(&Method::GET, "/api/federation/unknown", &[], &state).expect("handle");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn route_connections() {
        let state = make_state();
        let resp =
            handle_request(&Method::GET, "/api/federation/connections", &[], &state).expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn route_federates() {
        let state = make_state();
        let resp =
            handle_request(&Method::GET, "/api/federation/federates", &[], &state).expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn route_certificates() {
        let state = make_state();
        let resp =
            handle_request(&Method::GET, "/api/federation/certificates", &[], &state).expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn route_stats() {
        let state = make_state();
        let resp = handle_request(&Method::GET, "/api/federation/stats", &[], &state).expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn route_status() {
        let state = make_state();
        let resp = handle_request(&Method::GET, "/api/federation/status", &[], &state).expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // ── Connection tests ────────────────────────────────────────

    #[test]
    fn list_connections_returns_peers() {
        let state = make_state();
        let resp = handle_list_connections(&state);
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp);
        assert!(body.contains("\"data\""));
    }

    #[test]
    fn get_connection_not_found() {
        let state = make_state();
        let resp = handle_get_connection(&state, "nonexistent");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn get_connection_found() {
        let store = FileStore::new(None);
        let trust_store = TrustStore::new(None);

        let state = ApiState {
            store: Arc::new(std::sync::RwLock::new(store)),
            trust_store: Some(Arc::new(trust_store)),
            status_fn: Arc::new(|| FederationStatus {
                running: true,
                v1_server_active: true,
                v2_server_active: false,
                total_peers: 1,
                connected_peers: 1,
                peers: vec![],
                ha_enabled: false,
                pod_id: None,
            }),
            jwks_fn: Arc::new(|| None),
            peer_status_fn: Arc::new(|id| {
                if id == "peer-1" {
                    Some(PeerStatus {
                        id: "peer-1".into(),
                        address: "10.0.0.1:9001".into(),
                        state: crate::peer::PeerState::Connected,
                        groups: vec!["Alpha".into()],
                        inbound_groups: None,
                        outbound_groups: None,
                        enabled: true,
                        is_outbound: true,
                        messages_sent: 10,
                        messages_recv: 5,
                        last_error: None,
                        connected_duration_secs: Some(120),
                        reconnect_count: 0,
                        circuit_state: crate::peer::CircuitState::Closed,
                        circuit_trips: 0,
                    })
                } else {
                    None
                }
            }),
        };

        let resp = handle_get_connection(&state, "peer-1");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp);
        assert!(body.contains("peer-1"));
    }

    // ── Federate tests ──────────────────────────────────────────

    #[test]
    fn list_federates_empty() {
        let state = make_state();
        let resp = handle_list_federates(&state);
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp);
        assert!(body.contains("\"data\":[]"));
    }

    #[test]
    fn create_federate_success() {
        let state = make_state();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "new-peer",
            "address": "10.0.0.2:9001",
            "groups": ["Alpha"],
            "is_outbound": true
        }))
        .expect("serialize");

        let resp = handle_create_federate(&state, &body);
        assert_eq!(resp.status(), StatusCode::CREATED);
        let resp_body = body_string(resp);
        assert!(resp_body.contains("new-peer"));

        // Verify it persists in store
        let resp = handle_list_federates(&state);
        let resp_body = body_string(resp);
        assert!(resp_body.contains("new-peer"));
    }

    #[test]
    fn create_federate_empty_id_fails() {
        let state = make_state();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "",
            "address": "10.0.0.2:9001"
        }))
        .expect("serialize");

        let resp = handle_create_federate(&state, &body);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn create_federate_empty_address_fails() {
        let state = make_state();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "peer-1",
            "address": ""
        }))
        .expect("serialize");

        let resp = handle_create_federate(&state, &body);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn create_federate_invalid_json_fails() {
        let state = make_state();
        let resp = handle_create_federate(&state, b"not json");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn get_federate_not_found() {
        let state = make_state();
        let resp = handle_get_federate(&state, "nonexistent");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn get_federate_found() {
        let state = make_state();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "peer-1",
            "address": "10.0.0.1:9001",
            "groups": ["Alpha"],
            "is_outbound": true
        }))
        .expect("serialize");
        let _ = handle_create_federate(&state, &body);

        let resp = handle_get_federate(&state, "peer-1");
        assert_eq!(resp.status(), StatusCode::OK);
        let resp_body = body_string(resp);
        assert!(resp_body.contains("peer-1"));
    }

    #[test]
    fn update_federate_success() {
        let state = make_state();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "peer-1",
            "address": "10.0.0.1:9001",
            "groups": ["Alpha"]
        }))
        .expect("serialize");
        let _ = handle_create_federate(&state, &body);

        let update = serde_json::to_vec(&serde_json::json!({
            "address": "10.0.0.2:9001"
        }))
        .expect("serialize");
        let resp = handle_update_federate(&state, "peer-1", &update);
        assert_eq!(resp.status(), StatusCode::OK);
        let resp_body = body_string(resp);
        assert!(resp_body.contains("10.0.0.2:9001"));
    }

    #[test]
    fn update_federate_not_found() {
        let state = make_state();
        let update = serde_json::to_vec(&serde_json::json!({
            "address": "10.0.0.2:9001"
        }))
        .expect("serialize");
        let resp = handle_update_federate(&state, "nonexistent", &update);
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn delete_federate_success() {
        let state = make_state();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "peer-1",
            "address": "10.0.0.1:9001"
        }))
        .expect("serialize");
        let _ = handle_create_federate(&state, &body);

        let resp = handle_delete_federate(&state, "peer-1");
        assert_eq!(resp.status(), StatusCode::OK);
        let resp_body = body_string(resp);
        assert!(resp_body.contains("peer-1"));

        // Verify it's gone
        let resp = handle_get_federate(&state, "peer-1");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn delete_federate_not_found() {
        let state = make_state();
        let resp = handle_delete_federate(&state, "nonexistent");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn enable_federate_success() {
        let state = make_state();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "peer-1",
            "address": "10.0.0.1:9001",
            "enabled": false
        }))
        .expect("serialize");
        let _ = handle_create_federate(&state, &body);

        let resp = handle_enable_federate(&state, "peer-1", true);
        assert_eq!(resp.status(), StatusCode::OK);
        let resp_body = body_string(resp);
        assert!(resp_body.contains("\"enabled\":true"));
    }

    #[test]
    fn enable_federate_not_found() {
        let state = make_state();
        let resp = handle_enable_federate(&state, "nonexistent", true);
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn disable_federate() {
        let state = make_state();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "peer-1",
            "address": "10.0.0.1:9001",
            "enabled": true
        }))
        .expect("serialize");
        let _ = handle_create_federate(&state, &body);

        let resp = handle_enable_federate(&state, "peer-1", false);
        assert_eq!(resp.status(), StatusCode::OK);
        let resp_body = body_string(resp);
        assert!(resp_body.contains("\"enabled\":false"));
    }

    #[test]
    fn set_routing_mode_success() {
        let state = make_state();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "peer-1",
            "address": "10.0.0.1:9001"
        }))
        .expect("serialize");
        let _ = handle_create_federate(&state, &body);

        let mode_body = serde_json::to_vec(&serde_json::json!({
            "routing_mode": "broadcast"
        }))
        .expect("serialize");
        let resp = handle_set_routing_mode(&state, "peer-1", &mode_body);
        assert_eq!(resp.status(), StatusCode::OK);
        let resp_body = body_string(resp);
        assert!(resp_body.contains("broadcast"));
    }

    #[test]
    fn set_routing_mode_invalid_json() {
        let state = make_state();
        let resp = handle_set_routing_mode(&state, "peer-1", b"bad");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // ── Certificate tests ───────────────────────────────────────

    #[test]
    fn list_certificates_empty() {
        let state = make_state();
        let resp = handle_list_certificates(&state);
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp);
        assert!(body.contains("\"data\":[]"));
    }

    #[test]
    fn add_certificate_empty_body_fails() {
        let state = make_state();
        let resp = handle_add_certificate(&state, &[]);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn add_certificate_invalid_pem_fails() {
        let state = make_state();
        let resp = handle_add_certificate(&state, b"not a PEM certificate");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn add_certificate_success() {
        use rustgate_test_utils::certs::TestCa;

        let ca = TestCa::new("API Test CA");
        let pem_bytes = ca.cert_pem.into_bytes();

        let tmp = tempfile::tempdir().expect("tempdir");
        let trust_store = TrustStore::new(Some(tmp.path().to_path_buf()));

        let state = ApiState {
            store: Arc::new(std::sync::RwLock::new(FileStore::new(None))),
            trust_store: Some(Arc::new(trust_store)),
            status_fn: Arc::new(|| FederationStatus {
                running: false,
                v1_server_active: false,
                v2_server_active: false,
                total_peers: 0,
                connected_peers: 0,
                peers: vec![],
                ha_enabled: false,
                pod_id: None,
            }),
            peer_status_fn: Arc::new(|_| None),
            jwks_fn: Arc::new(|| None),
        };

        let resp = handle_add_certificate(&state, &pem_bytes);
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = body_string(resp);
        assert!(body.contains("API Test CA"));

        // Verify it appears in list
        let resp = handle_list_certificates(&state);
        let body = body_string(resp);
        assert!(body.contains("API Test CA"));
    }

    /// A removal answers 200 either way, so the body must say when the CA
    /// is still trusted from outside the store (the `--ca` file here).
    #[test]
    fn delete_certificate_reports_when_the_ca_is_still_trusted() {
        use rustgate_test_utils::certs::TestCa;

        let in_ca_file = TestCa::new("Also In CA File");
        let store_only = TestCa::new("Store Only");
        let tmp = tempfile::tempdir().expect("tempdir");
        let trust_store = TrustStore::new(Some(tmp.path().to_path_buf()));
        trust_store.record_other_trust(in_ca_file.cert_pem.as_bytes(), None);
        let state = ApiState {
            store: Arc::new(std::sync::RwLock::new(FileStore::new(None))),
            trust_store: Some(Arc::new(trust_store)),
            status_fn: Arc::new(|| FederationStatus {
                running: false,
                v1_server_active: false,
                v2_server_active: false,
                total_peers: 0,
                connected_peers: 0,
                peers: vec![],
                ha_enabled: false,
                pod_id: None,
            }),
            peer_status_fn: Arc::new(|_| None),
            jwks_fn: Arc::new(|| None),
        };
        for ca in [&in_ca_file, &store_only] {
            let resp = handle_add_certificate(&state, ca.cert_pem.as_bytes());
            assert_eq!(resp.status(), StatusCode::CREATED);
        }

        let resp = handle_delete_certificate(&state, "Also In CA File");
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body_string(resp)).expect("json");
        assert_eq!(
            body["data"]["still_trusted"],
            serde_json::json!(true),
            "{body}"
        );
        assert_eq!(
            body["data"]["still_trusted_by"],
            serde_json::json!(["ca_file"]),
            "{body}"
        );

        let resp = handle_delete_certificate(&state, "Store Only");
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body_string(resp)).expect("json");
        assert_eq!(
            body["data"]["still_trusted"],
            serde_json::json!(false),
            "{body}"
        );
        assert_eq!(
            body["data"]["still_trusted_by"],
            serde_json::json!([]),
            "{body}"
        );
    }

    #[test]
    fn get_certificate_not_found() {
        let state = make_state();
        let resp = handle_get_certificate(&state, "nonexistent");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn delete_certificate_not_found() {
        let state = make_state();
        let resp = handle_delete_certificate(&state, "nonexistent");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // ── Stats / Status tests ────────────────────────────────────

    #[test]
    fn stats_endpoint() {
        let state = make_state();
        let resp = handle_stats(&state);
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp);
        assert!(body.contains("\"total_peers\""));
        assert!(body.contains("\"connected_peers\""));
        assert!(body.contains("\"running\""));
    }

    #[test]
    fn status_endpoint() {
        let state = make_state();
        let resp = handle_status(&state);
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp);
        assert!(body.contains("\"running\":true"));
        assert!(body.contains("\"v1_server_active\":true"));
    }

    // ── JSON helper tests ───────────────────────────────────────

    #[test]
    fn json_ok_response_format() {
        let resp = json_ok(&serde_json::json!({"key": "value"}));
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .map(|v| v.to_str().unwrap_or("")),
            Some("application/json")
        );
    }

    #[test]
    fn json_created_response_format() {
        let resp = json_created(&serde_json::json!({"id": "new"}));
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .map(|v| v.to_str().unwrap_or("")),
            Some("application/json")
        );
    }

    #[test]
    fn json_error_response_format() {
        let resp = json_error(StatusCode::BAD_REQUEST, "test error");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = body_string(resp);
        assert!(body.contains("test error"));
    }

    // ── Certificate CN path-segment decoding ────────────────────

    /// `make_state()` with a self-signed CA named `cn` in its trust store,
    /// added through the API so these tests do not depend on how
    /// `ApiState` holds the store.
    fn state_with_ca(cn: &str) -> ApiState<FileStore> {
        let state = make_state();
        let ca = rustgate_test_utils::certs::TestCa::new(cn);
        let resp = handle_request(
            &Method::POST,
            "/api/federation/certificates",
            ca.cert_pem.as_bytes(),
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::CREATED);
        state
    }

    /// Whether the certificate list holds a certificate named `cn`.
    fn ca_listed(state: &ApiState<FileStore>, cn: &str) -> bool {
        let resp =
            handle_request(&Method::GET, "/api/federation/certificates", &[], state).expect("h");
        let body: serde_json::Value = serde_json::from_str(&body_string(resp)).expect("json");
        body["data"]
            .as_array()
            .expect("list")
            .iter()
            .any(|c| c["common_name"] == cn)
    }

    /// A percent-encoded multi-byte CN resolves to the stored entry. The
    /// old decoder pushed each byte as a Latin-1 char (`Café` became
    /// `CafÃ©`), so this lookup used to miss.
    #[test]
    fn route_certificate_cn_decodes_utf8() {
        let state = state_with_ca("Café CA");
        let resp = handle_request(
            &Method::GET,
            "/api/federation/certificates/Caf%C3%A9%20CA",
            &[],
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(body_string(resp).contains("Café CA"));

        let resp = handle_request(
            &Method::DELETE,
            "/api/federation/certificates/Caf%C3%A9%20CA",
            &[],
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!ca_listed(&state, "Café CA"));
    }

    /// `+` in a path segment is a literal plus (RFC 3986), not a space.
    #[test]
    fn route_certificate_cn_keeps_plus_literal() {
        let state = state_with_ca("A+B CA");
        let resp = handle_request(
            &Method::GET,
            "/api/federation/certificates/A+B%20CA",
            &[],
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(body_string(resp).contains("A+B CA"));
    }

    /// A malformed escape or a non-UTF-8 decode is a 400 with the JSON
    /// error envelope, on both GET and DELETE, and DELETE removes
    /// nothing.
    #[test]
    fn route_certificate_cn_rejects_malformed_encoding() {
        let state = state_with_ca("my-ca");
        for method in [Method::GET, Method::DELETE] {
            for segment in ["%GG", "my-ca%", "my%2", "%4Z", "%FF", "caf%C3"] {
                let path = format!("/api/federation/certificates/{segment}");
                let resp = handle_request(&method, &path, &[], &state).expect("h");
                assert_eq!(
                    resp.status(),
                    StatusCode::BAD_REQUEST,
                    "{method} {segment:?} must be rejected"
                );
                let body: serde_json::Value =
                    serde_json::from_str(&body_string(resp)).expect("json");
                assert!(
                    body["error"]
                        .as_str()
                        .is_some_and(|e| e.starts_with("invalid certificate CN in path")),
                    "unexpected body {body}"
                );
            }
        }
        assert!(ca_listed(&state, "my-ca"));
    }

    /// Federate ids are free-form and often CNs with spaces; every
    /// federate route decodes the id, so such a peer can be read,
    /// toggled, updated and deleted.
    #[test]
    fn route_federate_id_is_percent_decoded() {
        let state = make_state();
        let resp = handle_request(
            &Method::POST,
            "/api/federation/federates",
            br#"{"id":"Field Server 1","address":"10.0.0.9:9000"}"#,
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::CREATED);

        let path = "/api/federation/federates/Field%20Server%201";
        let resp = handle_request(&Method::GET, path, &[], &state).expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(body_string(resp).contains("Field Server 1"));

        let resp =
            handle_request(&Method::PUT, &format!("{path}/disable"), &[], &state).expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = handle_request(
            &Method::PUT,
            path,
            br#"{"address":"10.0.0.10:9000"}"#,
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
        {
            let store = state.store.read().expect("store");
            let info = store.get("Field Server 1").expect("federate");
            assert!(!info.enabled);
            assert_eq!(info.address, "10.0.0.10:9000");
        }

        let resp = handle_request(&Method::DELETE, path, &[], &state).expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            state
                .store
                .read()
                .expect("store")
                .get("Field Server 1")
                .is_none()
        );
    }

    /// An encoded `/` in a federate id stays part of the id; the action
    /// is split off first.
    #[test]
    fn route_federate_id_keeps_an_encoded_slash() {
        let state = make_state();
        let resp = handle_request(
            &Method::POST,
            "/api/federation/federates",
            br#"{"id":"site/a","address":"10.0.0.9:9000"}"#,
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::CREATED);
        let resp = handle_request(
            &Method::PUT,
            "/api/federation/federates/site%2Fa/disable",
            &[],
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            !state
                .store
                .read()
                .expect("store")
                .get("site/a")
                .expect("federate")
                .enabled
        );
    }

    /// The connection id is decoded before the status lookup.
    #[test]
    fn route_connection_id_is_percent_decoded() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut state = make_state();
        let record = Arc::clone(&seen);
        state.peer_status_fn = Arc::new(move |id: &str| {
            record.lock().expect("lock").push(id.to_string());
            None
        });
        let resp = handle_request(
            &Method::GET,
            "/api/federation/connections/Field%20Server%201",
            &[],
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            *seen.lock().expect("lock"),
            vec!["Field Server 1".to_string()]
        );
    }

    /// A malformed id is a 400 on every federate and connection route,
    /// and changes nothing.
    #[test]
    fn route_ids_reject_malformed_encoding() {
        let state = make_state();
        let resp = handle_request(
            &Method::POST,
            "/api/federation/federates",
            br#"{"id":"peer","address":"10.0.0.9:9000"}"#,
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::CREATED);
        for segment in ["%GG", "peer%", "%FF"] {
            for (method, path, what) in [
                (
                    Method::GET,
                    format!("/api/federation/federates/{segment}"),
                    "federate id",
                ),
                (
                    Method::DELETE,
                    format!("/api/federation/federates/{segment}"),
                    "federate id",
                ),
                (
                    Method::PUT,
                    format!("/api/federation/federates/{segment}"),
                    "federate id",
                ),
                (
                    Method::PUT,
                    format!("/api/federation/federates/{segment}/disable"),
                    "federate id",
                ),
                (
                    Method::GET,
                    format!("/api/federation/connections/{segment}"),
                    "connection id",
                ),
            ] {
                let resp = handle_request(&method, &path, br#"{}"#, &state).expect("h");
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{method} {path}");
                let body = body_string(resp);
                assert!(body.contains(&format!("invalid {what} in path")), "{body}");
            }
        }
        assert!(
            state
                .store
                .read()
                .expect("store")
                .get("peer")
                .expect("federate")
                .enabled
        );
    }

    // ── Misc tests ──────────────────────────────────────────────

    #[test]
    fn api_state_debug() {
        let state = make_state();
        let debug = format!("{state:?}");
        assert!(debug.contains("ApiState"));
    }

    #[test]
    fn create_federate_with_all_fields() {
        let state = make_state();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "full-peer",
            "address": "10.0.0.5:9001",
            "groups": ["Alpha", "Bravo"],
            "enabled": true,
            "is_outbound": true,
            "trust_cert_cn": "peer-cert",
            "routing_mode": "broadcast"
        }))
        .expect("serialize");

        let resp = handle_create_federate(&state, &body);
        assert_eq!(resp.status(), StatusCode::CREATED);
        let resp_body = body_string(resp);
        assert!(resp_body.contains("full-peer"));
        assert!(resp_body.contains("broadcast"));
    }

    #[test]
    fn update_federate_groups() {
        let state = make_state();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": "peer-1",
            "address": "10.0.0.1:9001",
            "groups": ["Alpha"]
        }))
        .expect("serialize");
        let _ = handle_create_federate(&state, &body);

        let update = serde_json::to_vec(&serde_json::json!({
            "groups": ["Alpha", "Bravo", "Charlie"]
        }))
        .expect("serialize");
        let resp = handle_update_federate(&state, "peer-1", &update);
        assert_eq!(resp.status(), StatusCode::OK);
        let resp_body = body_string(resp);
        assert!(resp_body.contains("Charlie"));
    }

    #[test]
    fn route_get_connection_by_id() {
        let state = make_state();
        let resp = handle_request(
            &Method::GET,
            "/api/federation/connections/peer-1",
            &[],
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn route_delete_federate() {
        let state = make_state();
        let resp = handle_request(
            &Method::DELETE,
            "/api/federation/federates/peer-1",
            &[],
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn route_get_certificate_by_cn() {
        let state = make_state();
        let resp = handle_request(
            &Method::GET,
            "/api/federation/certificates/my-ca",
            &[],
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn route_delete_certificate() {
        let state = make_state();
        let resp = handle_request(
            &Method::DELETE,
            "/api/federation/certificates/my-ca",
            &[],
            &state,
        )
        .expect("h");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn internal_error_response_returns_500() {
        let resp = internal_error_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    // ── JWKS endpoint tests (closes #760) ───────────────────────

    /// JWKS endpoint returns 404 when no provider is wired up — the
    /// caller can distinguish "JWKS not configured" from "empty keys".
    #[test]
    fn jwks_endpoint_returns_404_when_unconfigured() {
        let state = make_state();
        let resp = handle_request(&Method::GET, "/.well-known/jwks.json", &[], &state).expect("h");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// Wired-up JWKS endpoint serves an RFC 7517 envelope with the
    /// expected `keys` field, the right content-type, and a
    /// `cache-control` header so verifiers don't hammer the endpoint.
    #[test]
    fn jwks_endpoint_serves_jwk_set_with_rfc7517_envelope() {
        use crate::jwks::{Jwk, JwkSet};

        let store = crate::store::file::FileStore::new(None);
        let trust_store = TrustStore::new(None);
        let jwk = Jwk {
            kty: "EC".to_string(),
            kid: "k-1".to_string(),
            alg: "ES256".to_string(),
            r#use: "sig".to_string(),
            crv: Some("P-256".to_string()),
            x: Some("AAAA".to_string()),
            y: Some("BBBB".to_string()),
        };
        let jwks = JwkSet { keys: vec![jwk] };
        let state = ApiState {
            store: Arc::new(std::sync::RwLock::new(store)),
            trust_store: Some(Arc::new(trust_store)),
            status_fn: Arc::new(|| FederationStatus {
                running: false,
                v1_server_active: false,
                v2_server_active: false,
                total_peers: 0,
                connected_peers: 0,
                peers: vec![],
                ha_enabled: false,
                pod_id: None,
            }),
            peer_status_fn: Arc::new(|_| None),
            jwks_fn: Arc::new(move || Some(jwks.clone())),
        };

        let resp = handle_request(&Method::GET, "/.well-known/jwks.json", &[], &state).expect("h");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/jwk-set+json")
        );
        assert!(
            resp.headers().get("cache-control").is_some(),
            "JWKS responses must carry a cache-control hint"
        );

        let body = body_string(resp);
        let parsed: serde_json::Value =
            serde_json::from_str(&body).expect("JWKS body must be valid JSON");
        let keys = parsed
            .get("keys")
            .and_then(|v| v.as_array())
            .expect("JWKS must have a `keys` array");
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0].get("kid").and_then(|v| v.as_str()),
            Some("k-1"),
            "kid must round-trip through the wire"
        );
        assert_eq!(keys[0].get("alg").and_then(|v| v.as_str()), Some("ES256"));
        assert_eq!(keys[0].get("kty").and_then(|v| v.as_str()), Some("EC"));
    }

    /// JWKS only responds to GET — POST / PUT against the discovery
    /// URI must fall through to the default not-found path so a
    /// caller cannot upload JWKS material via the public endpoint.
    #[test]
    fn jwks_endpoint_rejects_non_get_methods() {
        let state = make_state();
        // Provide a JwkSet so we know any non-GET response is purely
        // method-driven, not "not configured".
        let store = crate::store::file::FileStore::new(None);
        let trust_store = TrustStore::new(None);
        let state = ApiState {
            store: Arc::new(std::sync::RwLock::new(store)),
            trust_store: Some(Arc::new(trust_store)),
            status_fn: state.status_fn.clone(),
            peer_status_fn: state.peer_status_fn.clone(),
            jwks_fn: Arc::new(|| Some(crate::jwks::JwkSet { keys: vec![] })),
        };
        let post = handle_request(&Method::POST, "/.well-known/jwks.json", &[], &state);
        assert!(
            post.is_none(),
            "POST against JWKS must not match — fall through to 404"
        );
    }
}

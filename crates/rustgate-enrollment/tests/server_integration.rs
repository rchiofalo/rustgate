// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::panic, clippy::unwrap_used)]

//! Integration tests for the enrollment HTTPS server.
//!
//! Spins up a real enrollment server on localhost with ephemeral certs,
//! then makes HTTP requests over TLS to verify endpoint behavior.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustgate_core::b64;
use rustgate_enrollment::{Credentials, CsrSigner, DataPackageStore, EnrollmentServer};
use rustgate_test_utils::certs::TestCa;
use rustls_pki_types::pem::PemObject;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Bind a listener on a free port and keep it open. Releasing the port and
/// binding it again later would let a test running in parallel take it in
/// between, and the client would then reach that test's server.
fn bound_listener() -> (std::net::TcpListener, SocketAddr) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a free port");
    listener
        .set_nonblocking(true)
        .expect("non-blocking listener");
    let addr = listener.local_addr().expect("local_addr");
    (listener, addr)
}

/// Connect to the given address, retrying briefly while the background server
/// finishes binding its listener.
///
/// `spawn_server_with` launches the server in a detached tokio task and
/// returns immediately, so the first `TcpStream::connect` can race the
/// listener `bind` and hit `ECONNREFUSED`. Retry for up to ~2 s to cover
/// slow-starting runners without masking a genuinely dead server.
async fn connect_with_retry(addr: SocketAddr) -> TcpStream {
    let mut last_err = None;
    for _ in 0..100 {
        match TcpStream::connect(addr).await {
            Ok(stream) => return stream,
            Err(e) => {
                last_err = Some(e);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    panic!(
        "TCP connect to {addr} never succeeded after retries: {:?}",
        last_err
    );
}

/// Build test infrastructure: CA, server cert, signer, credentials.
struct TestEnv {
    addr: SocketAddr,
    /// The listener on `addr`, until a server takes it.
    listener: std::sync::Mutex<Option<std::net::TcpListener>>,
    server_cert_pem: String,
    server_key_pem: String,
    ca_cert_pem: String,
    ca_key_pem: String,
}

impl TestEnv {
    fn new() -> Self {
        let ca = TestCa::new("Test Enrollment CA");
        let server = ca.issue_server_cert("localhost", &["localhost"]);

        let (listener, addr) = bound_listener();

        Self {
            addr,
            listener: std::sync::Mutex::new(Some(listener)),
            server_cert_pem: server.cert_pem,
            server_key_pem: server.key_pem,
            ca_cert_pem: ca.cert_pem,
            ca_key_pem: ca.key_pem,
        }
    }

    /// The environment's listener as a tokio listener, for the one server
    /// a test starts on it.
    fn take_listener(&self) -> tokio::net::TcpListener {
        let listener = self
            .listener
            .lock()
            .expect("listener lock")
            .take()
            .expect("the listener was already taken");
        tokio::net::TcpListener::from_std(listener).expect("tokio listener")
    }

    /// Spawn the enrollment server as a background task.
    fn spawn_server(&self) -> tokio::task::JoinHandle<()> {
        self.spawn_server_with_rate_limit(10)
    }

    /// Spawn the enrollment server with a custom CSR rate limit (per minute).
    fn spawn_server_with_rate_limit(&self, max_per_minute: usize) -> tokio::task::JoinHandle<()> {
        self.spawn_server_with(max_per_minute, None, None)
    }

    /// Spawn the server with a data package store behind `/Marti/sync/*`.
    fn spawn_server_with_packages(&self, store: DataPackageStore) -> tokio::task::JoinHandle<()> {
        self.spawn_server_with(10, None, Some(store))
    }

    /// Spawn the server with a rate limit and optional callback fired on
    /// every rate-limited request.
    fn spawn_server_with(
        &self,
        max_per_minute: usize,
        on_rate_limit: Option<rustgate_enrollment::RateLimitCallback>,
        packages: Option<DataPackageStore>,
    ) -> tokio::task::JoinHandle<()> {
        let signer = CsrSigner::from_pem(&self.ca_cert_pem, &self.ca_key_pem, "TestOrg")
            .expect("build signer for server");
        let credentials = Credentials::new(
            "admin".to_string(),
            zeroize::Zeroizing::new("secret".to_string()),
        );
        let mut server = EnrollmentServer::new(signer, credentials)
            .with_rate_limit(max_per_minute, std::time::Duration::from_secs(60));
        if let Some(cb) = on_rate_limit {
            server = server.with_rate_limit_callback(cb);
        }
        if let Some(store) = packages {
            server = server.with_packages(store);
        }

        let listener = self.take_listener();
        let cert_pem = self.server_cert_pem.clone();
        let key_pem = self.server_key_pem.clone();

        tokio::spawn(async move {
            let _ = server.run_on_listener(listener, &cert_pem, &key_pem).await;
        })
    }

    /// Build a TLS connector that trusts the test CA.
    fn tls_connector(&self) -> TlsConnector {
        let mut root_store = rustls::RootCertStore::empty();
        let certs: Vec<rustls_pki_types::CertificateDer<'static>> =
            rustls_pki_types::CertificateDer::pem_slice_iter(self.ca_cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .expect("parse CA cert");
        for cert in certs {
            root_store.add(cert).expect("add CA cert to root store");
        }

        let tls_config = rustgate_core::tls_provider::client_config_builder()
            .expect("TLS protocol versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();

        TlsConnector::from(Arc::new(tls_config))
    }

    /// Send an HTTP request to the enrollment server and return the response.
    async fn send_request(
        &self,
        req: Request<Full<Bytes>>,
    ) -> hyper::Response<hyper::body::Incoming> {
        let tcp = connect_with_retry(self.addr).await;

        let server_name = rustls_pki_types::ServerName::try_from("localhost").expect("server name");
        let tls = self
            .tls_connector()
            .connect(server_name, tcp)
            .await
            .expect("TLS connect");

        let io = TokioIo::new(tls);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .expect("HTTP handshake");

        let _conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        sender.send_request(req).await.expect("send request")
    }
}

fn encode_basic_auth(user: &str, pass: &str) -> String {
    let encoded = b64::encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}

fn generate_csr(cn: &str) -> String {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

    let key = KeyPair::generate().expect("keygen");
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;

    let csr = params.serialize_request(&key).expect("csr");
    csr.pem().expect("pem")
}

#[tokio::test]
async fn sign_client_valid_csr() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let csr = generate_csr("test-client");
    let req = Request::builder()
        .method("POST")
        .uri(format!(
            "https://localhost:{}/Marti/api/tls/signClient/v2",
            env.addr.port()
        ))
        .header("Authorization", encode_basic_auth("admin", "secret"))
        .header("Host", "localhost")
        .body(Full::new(Bytes::from(csr)))
        .expect("build request");

    let resp = env.send_request(req).await;
    assert_eq!(resp.status(), 200);

    let body = resp.collect().await.expect("collect body").to_bytes();
    let json: serde_json::Value =
        serde_json::from_slice(&body).expect("response should be valid JSON");
    assert!(json.get("signedCert").is_some(), "missing signedCert key");
    assert!(json.get("ca0").is_some(), "missing ca0 key");
}

/// POST a CSR to signClient/v2 with the given query string.
async fn sign_v2_with_query(env: &TestEnv, query: &str) -> hyper::Response<hyper::body::Incoming> {
    let req = Request::builder()
        .method("POST")
        .uri(format!(
            "https://localhost:{}/Marti/api/tls/signClient/v2?{query}",
            env.addr.port()
        ))
        .header("Authorization", encode_basic_auth("admin", "secret"))
        .header("Host", "localhost")
        .body(Full::new(Bytes::from(generate_csr("test-client"))))
        .expect("build request");
    env.send_request(req).await
}

/// A percent-encoded UTF-8 `clientUID` is accepted and the CSR is signed.
#[tokio::test]
async fn sign_client_accepts_utf8_client_uid() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let resp = sign_v2_with_query(&env, "clientUID=caf%C3%A9+unit").await;
    assert_eq!(resp.status(), 200);
}

/// A `clientUID` with a malformed or truncated escape, or one that does
/// not decode to UTF-8, is a 400; the CSR is not signed, so no audit
/// record carries a garbled or empty UID.
#[tokio::test]
async fn sign_client_rejects_malformed_client_uid() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    for query in ["clientUID=%GG", "clientUID=abc%", "clientUid=%FF"] {
        let resp = sign_v2_with_query(&env, query).await;
        assert_eq!(resp.status(), 400, "{query:?} must be rejected");
        let body = resp.collect().await.expect("collect body").to_bytes();
        assert_eq!(body.as_ref(), b"malformed clientUID parameter");
    }
}

/// `syncSecago` keeps its lenient default for a missing or non-numeric
/// value, but a malformed percent-escape is a 400.
#[tokio::test]
async fn device_profile_rejects_malformed_sync_param() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    for (query, expected) in [
        ("", 200),
        ("?syncSecago=60", 200),
        ("?syncSecago=soon", 200),
        ("?syncSecago=%ZZ", 400),
        ("?syncSecago=6%", 400),
    ] {
        let req = Request::builder()
            .method("GET")
            .uri(format!(
                "https://localhost:{}/Marti/api/device/profile/connection{query}",
                env.addr.port()
            ))
            .header("Host", "localhost")
            .body(Full::new(Bytes::new()))
            .expect("build request");
        let resp = env.send_request(req).await;
        assert_eq!(resp.status(), expected, "query {query:?}");
    }
}

/// POST a CSR to signClient (v1) with the given query string.
async fn sign_v1_with_query(env: &TestEnv, query: &str) -> hyper::Response<hyper::body::Incoming> {
    let req = Request::builder()
        .method("POST")
        .uri(format!(
            "https://localhost:{}/Marti/api/tls/signClient?{query}",
            env.addr.port()
        ))
        .header("Authorization", encode_basic_auth("admin", "secret"))
        .header("Host", "localhost")
        .body(Full::new(Bytes::from(generate_csr("test-client"))))
        .expect("build request");
    env.send_request(req).await
}

/// The v1 endpoint rejects a malformed `clientUID` the same way v2 does.
#[tokio::test]
async fn sign_client_v1_rejects_malformed_client_uid() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    for query in ["clientUID=%GG", "clientUid=abc%", "clientUID=%FF"] {
        let resp = sign_v1_with_query(&env, query).await;
        assert_eq!(resp.status(), 400, "{query:?} must be rejected");
        let body = resp.collect().await.expect("collect body").to_bytes();
        assert_eq!(body.as_ref(), b"malformed clientUID parameter");
    }
}

/// Authentication is checked before the query is decoded: a malformed
/// `clientUID` without credentials is a 401 on both signing endpoints,
/// so an unauthenticated caller learns nothing about parameter parsing.
#[tokio::test]
async fn sign_client_checks_auth_before_decoding_client_uid() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    for path in ["signClient", "signClient/v2"] {
        let req = Request::builder()
            .method("POST")
            .uri(format!(
                "https://localhost:{}/Marti/api/tls/{path}?clientUID=%GG",
                env.addr.port()
            ))
            .header("Host", "localhost")
            .body(Full::new(Bytes::from(generate_csr("test-client"))))
            .expect("build request");
        let resp = env.send_request(req).await;
        assert_eq!(resp.status(), 401, "{path}: auth must be checked first");
    }
}

/// An empty, non-strict package store in a fresh temporary directory.
async fn package_store() -> (tempfile::TempDir, DataPackageStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = DataPackageStore::new(dir.path().join("packages"))
        .await
        .expect("package store");
    (dir, store)
}

/// Send a GET to the given path-and-query and return status and body.
async fn get_body(env: &TestEnv, path_and_query: &str) -> (u16, Bytes) {
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "https://localhost:{}{path_and_query}",
            env.addr.port()
        ))
        .header("Host", "localhost")
        .body(Full::new(Bytes::new()))
        .expect("build request");
    let resp = env.send_request(req).await;
    let status = resp.status().as_u16();
    let body = resp.collect().await.expect("collect body").to_bytes();
    (status, body)
}

/// Upload `data` to `/Marti/sync/upload` with the given query string.
async fn upload_with_query(
    env: &TestEnv,
    query: &str,
    data: &'static [u8],
) -> hyper::Response<hyper::body::Incoming> {
    let req = Request::builder()
        .method("POST")
        .uri(format!(
            "https://localhost:{}/Marti/sync/upload{query}",
            env.addr.port()
        ))
        .header("Authorization", encode_basic_auth("admin", "secret"))
        .header("Host", "localhost")
        .body(Full::new(Bytes::from_static(data)))
        .expect("build request");
    env.send_request(req).await
}

/// A malformed `sig` query value with no `X-Package-Signature` header is
/// a 400 and nothing is stored. Treating it as "no signature" would store
/// the upload unsigned on a non-strict store.
#[tokio::test]
async fn package_upload_rejects_malformed_sig_query() {
    let env = TestEnv::new();
    let (_dir, store) = package_store().await;
    let _server = env.spawn_server_with_packages(store);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let resp = upload_with_query(&env, "?sig=%GG", b"PK\x03\x04malformed sig").await;
    assert_eq!(resp.status(), 400);
    let body = resp.collect().await.expect("collect body").to_bytes();
    assert_eq!(body.as_ref(), b"malformed sig parameter");

    let (status, body) = get_body(&env, "/Marti/sync/search").await;
    assert_eq!(status, 200);
    let listed: Vec<serde_json::Value> = serde_json::from_slice(&body).expect("search JSON");
    assert!(listed.is_empty(), "nothing may be stored: {listed:?}");
}

/// A malformed `keyword` is a 400; it must not fall back to the missing
/// keyword's "list everything".
#[tokio::test]
async fn package_search_rejects_malformed_keyword() {
    let env = TestEnv::new();
    let (_dir, store) = package_store().await;
    let _server = env.spawn_server_with_packages(store);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let resp = upload_with_query(&env, "", b"PK\x03\x04listed package").await;
    assert_eq!(resp.status(), 200, "seed upload");

    let (status, body) = get_body(&env, "/Marti/sync/search").await;
    assert_eq!(status, 200);
    let listed: Vec<serde_json::Value> = serde_json::from_slice(&body).expect("search JSON");
    assert_eq!(listed.len(), 1, "the seeded package is listed");

    let (status, body) = get_body(&env, "/Marti/sync/search?keyword=%GG").await;
    assert_eq!(status, 400);
    assert_eq!(body.as_ref(), b"malformed keyword parameter");
}

/// A `syncSecago` at the top of the `u64` range means "everything": the
/// window arithmetic must not overflow (a panic in debug builds, a wrapped
/// and therefore empty window in release builds).
#[tokio::test]
async fn device_profile_accepts_a_huge_sync_window() {
    let env = TestEnv::new();
    let (_dir, store) = package_store().await;
    let _server = env.spawn_server_with_packages(store);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let resp = upload_with_query(&env, "", b"PK\x03\x04windowed package").await;
    assert_eq!(resp.status(), 200, "seed upload");

    let (status, body) = get_body(
        &env,
        "/Marti/api/device/profile/connection?syncSecago=18446744073709551615",
    )
    .await;
    assert_eq!(status, 200);
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("\"hash\""),
        "the seeded package must be inside an unbounded window: {text}"
    );
}

/// A malformed `hash` is reported as malformed, not as missing.
#[tokio::test]
async fn package_download_rejects_malformed_hash() {
    let env = TestEnv::new();
    let (_dir, store) = package_store().await;
    let _server = env.spawn_server_with_packages(store);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let (status, body) = get_body(&env, "/Marti/sync/content?hash=%GG").await;
    assert_eq!(status, 400);
    assert_eq!(body.as_ref(), b"malformed hash parameter");

    let (status, body) = get_body(&env, "/Marti/sync/content").await;
    assert_eq!(status, 400);
    assert_eq!(body.as_ref(), b"missing hash parameter");
}

#[tokio::test]
async fn missing_auth_returns_401() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let req = Request::builder()
        .method("POST")
        .uri(format!(
            "https://localhost:{}/Marti/api/tls/signClient/v2",
            env.addr.port()
        ))
        .header("Host", "localhost")
        .body(Full::new(Bytes::new()))
        .expect("build request");

    let resp = env.send_request(req).await;
    assert_eq!(resp.status(), 401);

    let www_auth = resp
        .headers()
        .get("WWW-Authenticate")
        .expect("should have WWW-Authenticate header");
    assert!(
        www_auth.to_str().expect("header to str").contains("Basic"),
        "WWW-Authenticate should indicate Basic auth"
    );
}

#[tokio::test]
async fn wrong_credentials_returns_401() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let req = Request::builder()
        .method("POST")
        .uri(format!(
            "https://localhost:{}/Marti/api/tls/signClient/v2",
            env.addr.port()
        ))
        .header("Authorization", encode_basic_auth("admin", "wrong"))
        .header("Host", "localhost")
        .body(Full::new(Bytes::new()))
        .expect("build request");

    let resp = env.send_request(req).await;
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn oversized_body_rejected() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // 70KB body exceeds the 64KB limit
    let oversized = vec![b'A'; 70 * 1024];
    let req = Request::builder()
        .method("POST")
        .uri(format!(
            "https://localhost:{}/Marti/api/tls/signClient/v2",
            env.addr.port()
        ))
        .header("Authorization", encode_basic_auth("admin", "secret"))
        .header("Host", "localhost")
        .body(Full::new(Bytes::from(oversized)))
        .expect("build request");

    let resp = env.send_request(req).await;
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn xml_content_negotiation() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let csr = generate_csr("xml-client");
    let req = Request::builder()
        .method("POST")
        .uri(format!(
            "https://localhost:{}/Marti/api/tls/signClient/v2",
            env.addr.port()
        ))
        .header("Authorization", encode_basic_auth("admin", "secret"))
        .header("Accept", "application/xml")
        .header("Host", "localhost")
        .body(Full::new(Bytes::from(csr)))
        .expect("build request");

    let resp = env.send_request(req).await;
    assert_eq!(resp.status(), 200);

    let content_type = resp
        .headers()
        .get("Content-Type")
        .expect("should have Content-Type")
        .to_str()
        .expect("header to str");
    assert!(
        content_type.contains("application/xml"),
        "expected XML content type, got: {content_type}"
    );

    let body = resp.collect().await.expect("collect body").to_bytes();
    let body_str = std::str::from_utf8(&body).expect("body is UTF-8");
    assert!(
        body_str.contains("<enrollment>"),
        "XML response should contain enrollment element"
    );
}

#[tokio::test]
async fn get_tls_config() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "https://localhost:{}/Marti/api/tls/config",
            env.addr.port()
        ))
        .header("Host", "localhost")
        .body(Full::new(Bytes::new()))
        .expect("build request");

    let resp = env.send_request(req).await;
    assert_eq!(resp.status(), 200);

    let body = resp.collect().await.expect("collect body").to_bytes();
    let body_str = std::str::from_utf8(&body).expect("body is UTF-8");
    assert!(
        body_str.contains("certificateConfig"),
        "should contain certificateConfig"
    );
    assert!(
        body_str.contains("TestOrg"),
        "should contain the organization name"
    );
}

#[tokio::test]
async fn csr_rate_limit_returns_429_and_fires_callback() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    let env = TestEnv::new();
    let counter = Arc::new(AtomicU64::new(0));
    let cb_counter = Arc::clone(&counter);
    let cb: rustgate_enrollment::RateLimitCallback = Arc::new(move || {
        let _ = cb_counter.fetch_add(1, Ordering::Relaxed);
    });

    // Allow only 2 requests per minute per IP, with a callback registered.
    let _server = env.spawn_server_with(2, Some(cb), None);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let make_req = || {
        let csr = generate_csr("rl-client");
        Request::builder()
            .method("POST")
            .uri(format!(
                "https://localhost:{}/Marti/api/tls/signClient/v2",
                env.addr.port()
            ))
            .header("Authorization", encode_basic_auth("admin", "secret"))
            .header("Host", "localhost")
            .body(Full::new(Bytes::from(csr)))
            .expect("build request")
    };

    // First two requests should succeed.
    for _ in 0..2 {
        let resp = env.send_request(make_req()).await;
        assert_eq!(resp.status(), 200, "request under limit should succeed");
    }

    // Third request from the same IP must be rejected with 429.
    let resp = env.send_request(make_req()).await;
    assert_eq!(
        resp.status(),
        429,
        "third request should exceed the rate limit"
    );

    let body = resp.collect().await.expect("collect body").to_bytes();
    let body_str = std::str::from_utf8(&body).expect("body is UTF-8");
    assert!(
        body_str.contains("rate limit"),
        "429 body should mention rate limit, got: {body_str}"
    );

    assert!(
        counter.load(Ordering::Relaxed) >= 1,
        "rate-limit callback should fire on rejection"
    );
}

#[tokio::test]
async fn unknown_path_returns_404() {
    let env = TestEnv::new();
    let _server = env.spawn_server();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let req = Request::builder()
        .method("GET")
        .uri(format!("https://localhost:{}/nonexistent", env.addr.port()))
        .header("Host", "localhost")
        .body(Full::new(Bytes::new()))
        .expect("build request");

    let resp = env.send_request(req).await;
    assert_eq!(resp.status(), 404);
}

// -------------------------------------------------------------------------
// F-40: refuse to start without TLS (issue #767)
//
// PKCS#12 enrollment responses embed unencrypted certificate bags
// integrity-protected only by the standardized "atakatak" password.
// TLS is therefore the only real confidentiality boundary on this
// endpoint; running plaintext would leak client certs to anyone on the
// path. `EnrollmentServer::run` must reject an empty cert_pem or
// key_pem up front, with an error that names the invariant.
// -------------------------------------------------------------------------

#[tokio::test]
async fn run_rejects_empty_cert_pem_to_prevent_plaintext() {
    let env = TestEnv::new();
    let signer =
        CsrSigner::from_pem(&env.ca_cert_pem, &env.ca_key_pem, "TestOrg").expect("build signer");
    let credentials = Credentials::new(
        "admin".to_string(),
        zeroize::Zeroizing::new("secret".to_string()),
    );
    let server = EnrollmentServer::new(signer, credentials);

    let err = server
        .run(env.addr, "   \n\t", &env.server_key_pem)
        .await
        .expect_err("run() must refuse to start without a TLS cert");

    let msg = err.to_string();
    assert!(
        msg.contains("TLS"),
        "error must mention TLS requirement, got: {msg}"
    );
    assert!(
        msg.to_lowercase().contains("plaintext")
            || msg.to_lowercase().contains("refusing to start")
            || msg.to_lowercase().contains("refuse"),
        "error must explain the refusal, got: {msg}"
    );
}

#[tokio::test]
async fn run_rejects_empty_key_pem_to_prevent_plaintext() {
    let env = TestEnv::new();
    let signer =
        CsrSigner::from_pem(&env.ca_cert_pem, &env.ca_key_pem, "TestOrg").expect("build signer");
    let credentials = Credentials::new(
        "admin".to_string(),
        zeroize::Zeroizing::new("secret".to_string()),
    );
    let server = EnrollmentServer::new(signer, credentials);

    let err = server
        .run(env.addr, &env.server_cert_pem, "")
        .await
        .expect_err("run() must refuse to start without a TLS key");

    assert!(
        err.to_string().contains("TLS"),
        "error must mention TLS requirement, got: {err}"
    );
}

/// `run_on_listener` applies the same F-40 precondition as `run`: an
/// empty or whitespace-only certificate or key is refused with the
/// TLS-required error instead of serving on the listener.
#[tokio::test]
async fn run_on_listener_rejects_empty_tls_material() {
    let env = TestEnv::new();
    for (cert, key, what) in [
        ("   \n\t", env.server_key_pem.as_str(), "cert"),
        (env.server_cert_pem.as_str(), "", "key"),
    ] {
        let signer = CsrSigner::from_pem(&env.ca_cert_pem, &env.ca_key_pem, "TestOrg")
            .expect("build signer");
        let credentials = Credentials::new(
            "admin".to_string(),
            zeroize::Zeroizing::new("secret".to_string()),
        );
        let server = EnrollmentServer::new(signer, credentials);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");

        let err = tokio::time::timeout(
            Duration::from_secs(5),
            server.run_on_listener(listener, cert, key),
        )
        .await
        .unwrap_or_else(|_| panic!("run_on_listener served with an empty {what}"))
        .expect_err("run_on_listener() must refuse to start without TLS");

        let msg = err.to_string();
        assert!(
            msg.contains("enrollment server requires TLS") && msg.contains("Refusing to start"),
            "empty {what}: expected the F-40 TLS-required error, got: {msg}"
        );
    }
}

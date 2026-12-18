// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! `TlsListener` handshake scheduling: handshakes run concurrently, each
//! bounded by the handshake timeout, up to the configured limit.
//!
//! The listener used to run each handshake inline in `accept()` with no
//! timeout, so one client that opened a TCP connection and sent nothing
//! kept every later client from being accepted.

#![allow(clippy::panic, clippy::unwrap_used)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustgate_test_utils::certs::{TestCa, TestCert};
use rustgate_test_utils::tls::build_client_tls_config;
use rustgate_tls::{TlsConfig, TlsListener};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

struct Fixture {
    ca: TestCa,
    client: TestCert,
    config: TlsConfig,
}

fn fixture() -> Fixture {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca = TestCa::new("Handshake Concurrency CA");
    let server = ca.issue_server_cert("localhost", &["localhost"]);
    let client = ca.issue_client_cert("REAL-CLIENT", &["Team"]);
    let config = TlsConfig::from_pem(&server.cert_pem, &server.key_pem, &ca.cert_pem).unwrap();
    Fixture { ca, client, config }
}

/// Start a client with a valid certificate connecting to `addr`. It stays
/// connected until the returned task is dropped.
fn spawn_real_client(fx: &Fixture, addr: std::net::SocketAddr) -> tokio::task::JoinHandle<()> {
    let client_tls =
        build_client_tls_config(&fx.client.cert_pem, &fx.client.key_pem, &fx.ca.cert_pem);
    tokio::spawn(async move {
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let _stream = connector.connect(name, tcp).await.unwrap();
        std::future::pending::<()>().await;
    })
}

/// A client that connects and never sends a byte must not stop a later,
/// valid client from being accepted.
#[tokio::test]
async fn an_idle_connection_does_not_block_a_real_client() {
    let fx = fixture();
    let listener = TlsListener::bind("127.0.0.1:0", &fx.config).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let _idle = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _client = spawn_real_client(&fx, addr);

    let session = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("an idle connection held up accept()")
        .unwrap();
    assert_eq!(&*session.identity().cn, "REAL-CLIENT");
}

/// A handshake that does not finish within the timeout is dropped: the
/// stalled connection is closed and reported as a handshake failure.
#[tokio::test]
async fn a_stalled_handshake_is_dropped_after_the_timeout() {
    let fx = fixture();
    let mut listener = TlsListener::bind("127.0.0.1:0", &fx.config).await.unwrap();
    listener.set_handshake_timeout(Duration::from_millis(300));
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&errors);
    listener.set_on_handshake_error(Arc::new(move |_addr, msg: &str| {
        seen.lock().unwrap().push(msg.to_owned());
    }));
    let addr = listener.local_addr().unwrap();

    let mut idle = TcpStream::connect(addr).await.unwrap();
    // `accept` drives the listener; it never returns here because no
    // handshake completes, so bound it.
    let _ = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await;

    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), idle.read(&mut buf))
        .await
        .expect("the stalled connection was not closed");
    assert!(matches!(read, Ok(0) | Err(_)), "expected EOF, got {read:?}");
    let errors = errors.lock().unwrap();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("timed out"), "{errors:?}");
}

/// The handshake limit holds: with one slot taken by a stalled client, a
/// real client is not accepted until the stalled handshake times out and
/// frees the slot.
#[tokio::test]
async fn handshakes_beyond_the_limit_wait_for_a_free_slot() {
    let fx = fixture();
    let mut listener = TlsListener::bind_with_handshake_limit("127.0.0.1:0", &fx.config, 1)
        .await
        .unwrap();
    let handshake_timeout = Duration::from_millis(800);
    listener.set_handshake_timeout(handshake_timeout);
    let addr = listener.local_addr().unwrap();

    let _idle = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let start = Instant::now();
    let _client = spawn_real_client(&fx, addr);

    let session = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("the real client was never accepted")
        .unwrap();
    assert_eq!(&*session.identity().cn, "REAL-CLIENT");
    // Nothing is accepted until `accept` is first polled, after `start`,
    // so the idle client's slot frees about `handshake_timeout` after
    // `start`; the margin allows for timer slack.
    assert!(
        start.elapsed() >= handshake_timeout - Duration::from_millis(250),
        "the real client was accepted after {:?}, before the only slot freed",
        start.elapsed()
    );
}

/// Dropping an `accept` future while a handshake is in progress does not
/// lose that handshake: the next call returns its session.
#[tokio::test]
async fn a_dropped_accept_keeps_handshakes_in_progress() {
    let fx = fixture();
    let listener = TlsListener::bind("127.0.0.1:0", &fx.config).await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Connect TCP but hold the ClientHello back, so the first `accept`
    // call takes the connection and starts its handshake task, then is
    // dropped with that handshake still waiting.
    let tcp = TcpStream::connect(addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "no handshake can have completed yet"
    );

    let client_tls =
        build_client_tls_config(&fx.client.cert_pem, &fx.client.key_pem, &fx.ca.cert_pem);
    let _client = tokio::spawn(async move {
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls));
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let _stream = connector.connect(name, tcp).await.unwrap();
        std::future::pending::<()>().await;
    });

    let session = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("the handshake was lost when accept() was dropped")
        .unwrap();
    assert_eq!(&*session.identity().cn, "REAL-CLIENT");
}

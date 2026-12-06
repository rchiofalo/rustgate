// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! The enrollment server's CRL must be issued by the enrollment CA.
//!
//! `start_enrollment` used to build the revocation store from the server's
//! own TLS certificate and key, so `/api/crl` served CRLs that named the
//! server as issuer. No verifier applies such a CRL to client certificates:
//! a revoked client stayed valid everywhere, and rustgate given its own CRL
//! through `--crl` rejected every client with `UnknownRevocationStatus`.
//! This drives the real binary: revoke a client through `/api/revoke`, fetch
//! `/api/crl`, and check it with rustls's client-certificate verifier.
#![cfg(feature = "enrollment")]
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::io::Write as _;
use std::net::TcpListener;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustgate_test_utils::certs::TestCa;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

/// Kills the server process when the test ends, pass or fail.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Two distinct free ports. Both listeners are held until both numbers are
/// known, so the two can never be the same port.
fn free_ports() -> (u16, u16) {
    let a = TcpListener::bind("127.0.0.1:0").unwrap();
    let b = TcpListener::bind("127.0.0.1:0").unwrap();
    (
        a.local_addr().unwrap().port(),
        b.local_addr().unwrap().port(),
    )
}

fn write_file(dir: &std::path::Path, name: &str, contents: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::File::create(&path)
        .unwrap()
        .write_all(contents.as_bytes())
        .unwrap();
    // The server refuses private keys readable by group or other.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

async fn wait_for_listener(port: u16, log: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let log = std::fs::read_to_string(log).unwrap_or_default();
    panic!("server did not start listening on port {port}; log:\n{log}");
}

fn der(pem: &str) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(pem.as_bytes()).expect("certificate PEM")
}

/// One HTTPS request to the enrollment server; returns (status line, body).
async fn https(port: u16, ca_pem: &str, method: &str, path: &str, body: &str) -> (String, String) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der(ca_pem)).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("TLS to the enrollment server");

    let auth = rustgate_core::b64::encode(b"admin:enrollment-test-password");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {auth}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response).await;
    let response = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = response.split_once("\r\n\r\n").expect("HTTP response");
    (
        head.lines().next().unwrap_or_default().to_string(),
        body.to_string(),
    )
}

#[tokio::test]
async fn served_crl_is_issued_by_the_enrollment_ca() {
    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new("Enrollment CRL Test CA");
    let server_cert = ca.issue_server_cert("localhost", &["localhost"]);
    let revoked = ca.issue_client_cert("revoked-client", &["blue"]);
    let fresh = ca.issue_client_cert("fresh-client", &["blue"]);

    let cert = write_file(dir.path(), "server.pem", &server_cert.cert_pem);
    let key = write_file(dir.path(), "server.key", &server_cert.key_pem);
    let ca_path = write_file(dir.path(), "ca.pem", &ca.cert_pem);
    let ca_key = write_file(dir.path(), "ca.key", &ca.key_pem);
    let db = dir.path().join("revocations.json");
    let (port, enroll_port) = free_ports();
    let log_path = dir.path().join("server.log");
    let log = std::fs::File::create(&log_path).unwrap();

    let _server = Server(
        Command::new(env!("CARGO_BIN_EXE_rustgate"))
            .args([
                "--bind",
                &format!("127.0.0.1:{port}"),
                "--cert",
                cert.to_str().unwrap(),
                "--key",
                key.to_str().unwrap(),
                "--ca",
                ca_path.to_str().unwrap(),
                "--enrollment-bind",
                &format!("127.0.0.1:{enroll_port}"),
                "--ca-key",
                ca_key.to_str().unwrap(),
                "--enrollment-user",
                "admin",
                "--enrollment-password",
                "enrollment-test-password",
                "--revocation-db",
                db.to_str().unwrap(),
            ])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("start rustgate"),
    );
    wait_for_listener(enroll_port, &log_path).await;

    // Revoke one client through the API. The serial is the hex the server
    // stores and puts in the CRL.
    let revoked_der = der(&revoked.cert_pem);
    let (_, parsed) = x509_parser::parse_x509_certificate(&revoked_der).unwrap();
    let serial = hex_upper(parsed.raw_serial());
    let (status, body) = https(
        enroll_port,
        &ca.cert_pem,
        "POST",
        "/api/revoke",
        &format!(r#"{{"serial":"{serial}","reason":"key_compromise"}}"#),
    )
    .await;
    assert!(status.contains("200"), "revoke failed: {status} {body}");

    let (status, crl_pem) = https(enroll_port, &ca.cert_pem, "GET", "/api/crl", "").await;
    assert!(status.contains("200"), "CRL fetch failed: {status}");
    let crl = CertificateRevocationListDer::from_pem_slice(crl_pem.as_bytes()).expect("CRL PEM");

    // The issuer is the CA, not the server certificate.
    let (_, parsed_crl) = x509_parser::parse_x509_crl(&crl).unwrap();
    let ca_der = der(&ca.cert_pem);
    let (_, ca_cert) = x509_parser::parse_x509_certificate(&ca_der).unwrap();
    assert_eq!(
        parsed_crl.issuer().as_raw(),
        ca_cert.subject().as_raw(),
        "CRL must be issued by the enrollment CA"
    );

    // The CRL is usable for revocation: the revoked client is rejected as
    // revoked, and a client that was never revoked still verifies.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der.clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .with_crls(vec![crl])
    .build()
    .unwrap();
    // Compare a fixed label rather than formatting the verifier's result
    // into the failure message, which would log certificate data.
    let revoked_outcome = match verifier.verify_client_cert(&revoked_der, &[], UnixTime::now()) {
        Ok(_) => "accepted",
        Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)) => "revoked",
        Err(_) => "rejected for another reason",
    };
    assert_eq!(
        revoked_outcome, "revoked",
        "revoked client must be rejected as revoked"
    );
    assert!(
        verifier
            .verify_client_cert(&der(&fresh.cert_pem), &[], UnixTime::now())
            .is_ok(),
        "a client that was never revoked must still verify"
    );
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

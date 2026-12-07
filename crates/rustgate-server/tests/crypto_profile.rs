// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Crypto profiles end to end (#1834), against the real binary: the server
//! enforces the profile on live handshakes, refuses to start when an explicit
//! choice or an enabled component would weaken the profile, audits classical
//! fallbacks under `pq-preferred`, and enrolls ML-DSA clients under `pq-only`
//! (#1833).
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::io::Write as _;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, SignatureAlgorithm,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::TcpStream;

/// Kills the server process when the test ends, pass or fail.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Leaf {
    cert: String,
    key: String,
}

/// A CA, a `localhost` server leaf and a client leaf, all with keys of one
/// algorithm, plus an ECDSA P-384 client leaf (`ecdsa-client`) issued by the
/// same CA.
struct Pki {
    ca: String,
    /// Read only by the enrollment tests.
    #[cfg_attr(not(feature = "enrollment"), allow(dead_code))]
    ca_key: String,
    server: Leaf,
    client: Leaf,
    ecdsa_client: Leaf,
}

fn name(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

fn leaf(
    issuer: &CertifiedIssuer<'_, KeyPair>,
    alg: &'static SignatureAlgorithm,
    cn: &str,
    eku: ExtendedKeyUsagePurpose,
) -> Leaf {
    let mut params = CertificateParams::default();
    params.distinguished_name = name(cn);
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![eku];
    if cn == "localhost" {
        params.subject_alt_names = vec![SanType::DnsName("localhost".try_into().unwrap())];
    }
    let key = KeyPair::generate_for(alg).unwrap();
    let cert = params.signed_by(&key, issuer).unwrap();
    Leaf {
        cert: cert.pem(),
        key: key.serialize_pem(),
    }
}

fn pki(alg: &'static SignatureAlgorithm, client_cn: &str) -> Pki {
    let mut params = CertificateParams::default();
    params.distinguished_name = name("Profile Test CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate_for(alg).unwrap();
    let ca_key_pem = ca_key.serialize_pem();
    let issuer = CertifiedIssuer::self_signed(params, ca_key).unwrap();
    Pki {
        ca: issuer.pem(),
        ca_key: ca_key_pem,
        server: leaf(
            &issuer,
            alg,
            "localhost",
            ExtendedKeyUsagePurpose::ServerAuth,
        ),
        client: leaf(&issuer, alg, client_cn, ExtendedKeyUsagePurpose::ClientAuth),
        ecdsa_client: leaf(
            &issuer,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            "ecdsa-client",
            ExtendedKeyUsagePurpose::ClientAuth,
        ),
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_file(dir: &Path, name: &str, contents: &str) -> PathBuf {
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

/// Start rustgate with `pki`'s server identity and `extra` arguments.
fn spawn(dir: &Path, pki: &Pki, port: u16, extra: &[&str]) -> (Child, PathBuf) {
    let cert = write_file(dir, "server.pem", &pki.server.cert);
    let key = write_file(dir, "server.key", &pki.server.key);
    let ca = write_file(dir, "ca.pem", &pki.ca);
    let log_path = dir.join("server.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let bind = format!("127.0.0.1:{port}");
    let mut args = vec![
        "--bind",
        &bind,
        "--cert",
        cert.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
        "--ca",
        ca.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let child = Command::new(env!("CARGO_BIN_EXE_rustgate"))
        .args(&args)
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .expect("start rustgate");
    (child, log_path)
}

fn read(log: &Path) -> String {
    std::fs::read_to_string(log).unwrap_or_default()
}

async fn wait_for_listener(port: u16, log: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "server did not start listening on port {port}; log:\n{}",
        read(log)
    );
}

async fn log_shows(log: &Path, needle: &str, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if read(log).contains(needle) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// Start rustgate expecting it to refuse to start; returns its output.
fn refused_startup(pki: &Pki, extra: &[&str]) -> String {
    let dir = tempfile::tempdir().unwrap();
    let (child, log) = spawn(dir.path(), pki, free_port(), extra);
    let mut server = Server(child);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            assert!(!status.success(), "rustgate must exit with an error");
            return read(&log);
        }
        assert!(
            Instant::now() < deadline,
            "rustgate started instead of refusing; log:\n{}",
            read(&log)
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A client-side TLS handshake with `client`, offering only `groups`.
async fn connect(
    port: u16,
    ca_pem: &str,
    client: &Leaf,
    groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
) {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(groups) = groups {
        provider.kx_groups = groups;
    }
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap())
        .unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from_pem_slice(client.cert.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(client.key.as_bytes()).unwrap(),
        )
        .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // The verdict that matters is the server's, read from its log: in TLS
    // 1.3 the client can finish before the server has checked its
    // certificate.
    let _ = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
}

fn connected(cn: &str) -> String {
    format!(r#""event_type":"client.connected","cn":"{cn}""#)
}

#[tokio::test]
async fn pq_only_accepts_ml_dsa_and_rejects_classical() {
    let mldsa = pki(&rcgen::PKCS_ML_DSA_87, "pq-client");

    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let (child, log) = spawn(dir.path(), &mldsa, port, &["--crypto-profile", "pq-only"]);
    let _server = Server(child);
    wait_for_listener(port, &log).await;

    let applied = read(&log);
    assert!(
        applied.contains("crypto.policy_applied") && applied.contains(r#""profile":"pq-only""#),
        "missing crypto.policy_applied audit event; log:\n{applied}"
    );

    connect(port, &mldsa.ca, &mldsa.client, None).await;
    assert!(
        log_shows(&log, &connected("pq-client"), Duration::from_secs(10)).await,
        "an ML-DSA client with post-quantum key exchange must be accepted; log:\n{}",
        read(&log)
    );
    let tls_errors_before = read(&log).matches(TLS_ERROR).count();

    // Same certificate, classical key exchange only.
    connect(
        port,
        &mldsa.ca,
        &mldsa.client,
        Some(vec![rustls::crypto::aws_lc_rs::kx_group::X25519]),
    )
    .await;

    // An ECDSA client key under the same ML-DSA CA: the chain is post-quantum
    // but the client's own key is not.
    connect(port, &mldsa.ca, &mldsa.ecdsa_client, None).await;

    tokio::time::sleep(Duration::from_secs(2)).await;
    let log_text = read(&log);
    assert_eq!(
        log_text.matches(&connected("pq-client")).count(),
        1,
        "the classical key exchange attempt must not connect; log:\n{log_text}"
    );
    assert!(
        !log_text.contains(&connected("ecdsa-client")),
        "a classical client key must be rejected; log:\n{log_text}"
    );
    assert!(
        log_text.matches(TLS_ERROR).count() >= tls_errors_before + 2,
        "both classical attempts must fail the handshake; log:\n{log_text}"
    );
}

const TLS_ERROR: &str = r#""event_type":"client.tls_error""#;

/// A certificate rotated in on disk is held to the profile like the one
/// loaded at startup: the classical replacement is refused and the ML-DSA
/// certificate keeps serving.
#[tokio::test]
async fn strict_profile_refuses_a_classical_certificate_rotation() {
    let mldsa = pki(&rcgen::PKCS_ML_DSA_87, "pq-client");
    let classical = pki(&rcgen::PKCS_ECDSA_P384_SHA384, "unused");
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let (child, log) = spawn(
        dir.path(),
        &mldsa,
        port,
        &["--crypto-profile", "pq-only", "--cert-reload-interval", "1"],
    );
    let _server = Server(child);
    wait_for_listener(port, &log).await;

    let _ = write_file(dir.path(), "server.key", &classical.server.key);
    let _ = write_file(dir.path(), "server.pem", &classical.server.cert);
    assert!(
        log_shows(
            &log,
            "has a ecdsa-p384 key, which crypto profile `pq-only` does not allow",
            Duration::from_secs(10)
        )
        .await,
        "the classical rotation must be refused; log:\n{}",
        read(&log)
    );

    connect(port, &mldsa.ca, &mldsa.client, None).await;
    assert!(
        log_shows(&log, &connected("pq-client"), Duration::from_secs(10)).await,
        "the ML-DSA certificate must keep serving; log:\n{}",
        read(&log)
    );
}

#[tokio::test]
async fn pq_preferred_admits_and_audits_classical_fallback() {
    let classical = pki(&rcgen::PKCS_ECDSA_P384_SHA384, "legacy-client");
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    // No --crypto-profile: pq-preferred is the default.
    let (child, log) = spawn(dir.path(), &classical, port, &[]);
    let _server = Server(child);
    wait_for_listener(port, &log).await;

    connect(
        port,
        &classical.ca,
        &classical.client,
        Some(vec![rustls::crypto::aws_lc_rs::kx_group::X25519]),
    )
    .await;
    assert!(
        log_shows(&log, &connected("legacy-client"), Duration::from_secs(10)).await,
        "pq-preferred must still admit a classical client; log:\n{}",
        read(&log)
    );
    assert!(
        log_shows(&log, "tls.classical_fallback", Duration::from_secs(5)).await,
        "the classical fallback must be audited; log:\n{}",
        read(&log)
    );
    let log_text = read(&log);
    assert!(log_text.contains(r#""kx_group":"X25519""#), "{log_text}");
    assert!(
        log_text.contains(r#""peer_key":"ecdsa-p384""#),
        "{log_text}"
    );
}

#[test]
fn strict_profile_refuses_a_classical_server_certificate() {
    let classical = pki(&rcgen::PKCS_ECDSA_P384_SHA384, "unused");
    let out = refused_startup(&classical, &["--crypto-profile", "pq-only"]);
    assert!(
        out.contains("does not allow") && out.contains("ecdsa-p384"),
        "expected a refusal naming the server key; got:\n{out}"
    );
}

#[test]
fn choices_outside_the_profile_refuse_to_start() {
    let mldsa = pki(&rcgen::PKCS_ML_DSA_87, "unused");
    for (args, expected) in [
        (
            &["--crypto-profile", "pq-only", "--kx-groups", "X25519"][..],
            "does not allow key exchange group `X25519`",
        ),
        (
            &["--crypto-profile", "cnsa2", "--tls-min-version", "1.2"][..],
            "does not allow minimum TLS version `1.2`",
        ),
        (
            &[
                "--crypto-profile",
                "cnsa2",
                "--signature-algorithms",
                "ml-dsa-65",
            ][..],
            "does not allow signature algorithm `ml-dsa-65`",
        ),
    ] {
        let out = refused_startup(&mldsa, args);
        assert!(
            out.contains(expected),
            "{args:?}: expected `{expected}`; got:\n{out}"
        );
    }
}

#[cfg(feature = "nats")]
#[test]
fn strict_profile_refuses_a_plaintext_destination() {
    let mldsa = pki(&rcgen::PKCS_ML_DSA_87, "unused");
    let out = refused_startup(
        &mldsa,
        &[
            "--crypto-profile",
            "pq-only",
            "--nats-url",
            "nats://bridge:hunter2@broker.example:4222",
        ],
    );
    assert!(
        out.contains("cannot be enforced with") && out.contains("`broker.example` without TLS"),
        "expected a refusal naming the NATS host; got:\n{out}"
    );
    assert!(
        !out.contains("hunter2"),
        "credentials must not be echoed:\n{out}"
    );
}

#[cfg(feature = "enrollment")]
#[test]
fn strict_profile_refuses_classical_enrollment() {
    let mldsa = pki(&rcgen::PKCS_ML_DSA_87, "unused");
    let out = refused_startup(
        &mldsa,
        &[
            "--crypto-profile",
            "pq-only",
            "--enrollment-bind",
            "127.0.0.1:0",
            "--ca-key",
            "ca.key",
        ],
    );
    assert!(
        out.contains("cannot be enforced with")
            && out.contains("--ca-key (the enrollment server would issue classical"),
        "expected a refusal naming --ca-key; got:\n{out}"
    );
}

/// A profile narrowed to ML-DSA signatures refuses a classical enrollment CA
/// at startup: it would issue certificates the server cannot accept.
#[cfg(feature = "enrollment")]
#[test]
fn narrowed_profile_refuses_a_classical_enrollment_ca() {
    let mut mldsa = pki(&rcgen::PKCS_ML_DSA_87, "unused");
    let classical = pki(&rcgen::PKCS_ECDSA_P384_SHA384, "unused");
    mldsa.ca = format!("{}{}", mldsa.ca, classical.ca);
    let keys = tempfile::tempdir().unwrap();
    let ca_key = write_file(keys.path(), "ca.key", &classical.ca_key);
    let out = refused_startup(
        &mldsa,
        &[
            "--signature-algorithms",
            "ml-dsa-87",
            "--enrollment-bind",
            "127.0.0.1:0",
            "--ca-key",
            ca_key.to_str().unwrap(),
            "--enrollment-user",
            "pq-device",
            "--enrollment-password",
            "enrollment-test-password",
        ],
    );
    assert!(
        out.contains("the enrollment CA certificate (--ca-key) has a ecdsa-p384 key"),
        "expected a refusal naming the enrollment CA; got:\n{out}"
    );
}

/// Under a profile narrowed to ML-DSA-87 and ECDSA P-384, a P-384 enrollment
/// CA issues a certificate for a P-384 key but refuses a P-256 key: the
/// server would not accept that certificate from a client. The CA itself is
/// signed by an Ed25519 root the profile rules out, which does not matter:
/// it is a trust anchor in `--ca`, so its own signature is never verified.
#[cfg(feature = "enrollment")]
#[tokio::test]
async fn narrowed_profile_issues_only_certificates_it_accepts() {
    let mut mldsa = pki(&rcgen::PKCS_ML_DSA_87, "unused");
    let root = CertifiedIssuer::self_signed(
        CertificateParams::default(),
        KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap(),
    )
    .unwrap();
    let ca_key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.distinguished_name = name("Narrowed Enrollment CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.signed_by(&ca_key_pair, &root).unwrap();
    mldsa.ca = format!("{}{}", mldsa.ca, ca_cert.pem());
    let dir = tempfile::tempdir().unwrap();
    let ca_key = write_file(dir.path(), "ca.key", &ca_key_pair.serialize_pem());
    let port = free_port();
    let enroll_port = free_port();
    let enroll_bind = format!("127.0.0.1:{enroll_port}");
    let (child, log) = spawn(
        dir.path(),
        &mldsa,
        port,
        &[
            "--signature-algorithms",
            "ml-dsa-87,ecdsa-p384",
            "--enrollment-bind",
            &enroll_bind,
            "--ca-key",
            ca_key.to_str().unwrap(),
            "--enrollment-user",
            "pq-device",
            "--enrollment-password",
            "enrollment-test-password",
        ],
    );
    let _server = Server(child);
    wait_for_listener(enroll_port, &log).await;

    for (alg, issued) in [
        (&rcgen::PKCS_ECDSA_P384_SHA384, true),
        (&rcgen::PKCS_ECDSA_P256_SHA256, false),
    ] {
        let key = KeyPair::generate_for(alg).unwrap();
        let csr = CertificateParams::default()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap();
        let (status, _) = https(
            enroll_port,
            &mldsa.ca,
            "POST",
            "/Marti/api/tls/signClient/v2?clientUid=pq-device",
            &csr,
        )
        .await;
        assert_eq!(status.contains("200"), issued, "{status}");
    }
    assert!(
        log_shows(
            &log,
            "the requested certificate has a ecdsa-p256 key",
            Duration::from_secs(5)
        )
        .await,
        "the refusal must name the key; log:\n{}",
        read(&log)
    );
}

/// Two enrollment CAs with one subject name are refused: verifiers pick a
/// CRL by issuer name, so one CA's CRL would be applied to the other's
/// clients.
#[cfg(feature = "enrollment")]
#[test]
fn enrollment_cas_with_one_name_are_refused() {
    let mut mldsa = pki(&rcgen::PKCS_ML_DSA_87, "unused");
    let classical = pki(&rcgen::PKCS_ECDSA_P384_SHA384, "unused");
    mldsa.ca = format!("{}{}", mldsa.ca, classical.ca);
    let keys = tempfile::tempdir().unwrap();
    let ca_key = write_file(keys.path(), "ca.key", &classical.ca_key);
    let mldsa_ca_key = write_file(keys.path(), "mldsa-ca.key", &mldsa.ca_key);
    let out = refused_startup(
        &mldsa,
        &[
            "--enrollment-bind",
            "127.0.0.1:0",
            "--ca-key",
            ca_key.to_str().unwrap(),
            "--mldsa-ca-key",
            mldsa_ca_key.to_str().unwrap(),
            "--enrollment-user",
            "pq-device",
            "--enrollment-password",
            "enrollment-test-password",
        ],
    );
    assert!(
        out.contains("CA certificates have the same subject name"),
        "expected a refusal naming the shared subject; got:\n{out}"
    );
}

/// Under `pq-only`, data-package signatures from an ML-DSA-87 signing CA
/// are verified (#1835): a signed package is stored, a tampered one is not.
#[cfg(feature = "enrollment")]
#[tokio::test]
async fn pq_only_verifies_ml_dsa_package_signatures() {
    use rcgen::SigningKey as _;

    let mldsa = pki(&rcgen::PKCS_ML_DSA_87, "unused");
    let dir = tempfile::tempdir().unwrap();
    let ca_key = write_file(dir.path(), "mldsa-ca.key", &mldsa.ca_key);
    let signing_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name = name("Package Signing CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let signing_ca = params.self_signed(&signing_key).unwrap();
    let signing_ca_path = write_file(dir.path(), "package-ca.pem", &signing_ca.pem());
    let packages = dir.path().join("packages");
    let port = free_port();
    let enroll_port = free_port();
    let enroll_bind = format!("127.0.0.1:{enroll_port}");
    let (child, log) = spawn(
        dir.path(),
        &mldsa,
        port,
        &[
            "--crypto-profile",
            "pq-only",
            "--enrollment-bind",
            &enroll_bind,
            "--mldsa-ca-key",
            ca_key.to_str().unwrap(),
            "--enrollment-user",
            "pq-device",
            "--enrollment-password",
            "enrollment-test-password",
            "--data-package-dir",
            packages.to_str().unwrap(),
            "--package-signature-ca",
            signing_ca_path.to_str().unwrap(),
            "--package-strict-signatures",
        ],
    );
    let _server = Server(child);
    wait_for_listener(enroll_port, &log).await;

    let package = "PK signed package";
    let signature = rustgate_core::b64::encode(signing_key.sign(package.as_bytes()).unwrap());
    let header = format!("X-Package-Signature: {signature}\r\n");
    let upload = |body: &'static str| {
        https_with_header(
            enroll_port,
            &mldsa.ca,
            "POST",
            "/Marti/sync/upload",
            &header,
            body,
        )
    };
    let (status, _) = upload(package).await;
    assert!(status.contains("200"), "signed package refused: {status}");
    let (status, _) = upload("PK tampered package").await;
    assert!(
        status.contains("400"),
        "tampered package accepted: {status}"
    );
}

/// A classical package signing CA is refused under `pq-only`.
#[cfg(feature = "enrollment")]
#[test]
fn pq_only_refuses_a_classical_package_signing_ca() {
    let mldsa = pki(&rcgen::PKCS_ML_DSA_87, "unused");
    let classical = pki(&rcgen::PKCS_ECDSA_P384_SHA384, "unused");
    let files = tempfile::tempdir().unwrap();
    let ca_key = write_file(files.path(), "mldsa-ca.key", &mldsa.ca_key);
    let package_ca = write_file(files.path(), "package-ca.pem", &classical.ca);
    let packages = files.path().join("packages");
    let out = refused_startup(
        &mldsa,
        &[
            "--crypto-profile",
            "pq-only",
            "--enrollment-bind",
            "127.0.0.1:0",
            "--mldsa-ca-key",
            ca_key.to_str().unwrap(),
            "--enrollment-user",
            "pq-device",
            "--enrollment-password",
            "enrollment-test-password",
            "--data-package-dir",
            packages.to_str().unwrap(),
            "--package-signature-ca",
            package_ca.to_str().unwrap(),
        ],
    );
    assert!(
        out.contains("the package signature CA (--package-signature-ca) has a ecdsa-p384 key"),
        "expected a refusal naming the package CA; got:\n{out}"
    );
}

/// A previous package signing CA, kept after a rotation, is held to the
/// profile like the current one (#1846).
#[cfg(feature = "enrollment")]
#[test]
fn pq_only_refuses_a_classical_previous_package_signing_ca() {
    let mldsa = pki(&rcgen::PKCS_ML_DSA_87, "unused");
    let classical = pki(&rcgen::PKCS_ECDSA_P384_SHA384, "unused");
    let files = tempfile::tempdir().unwrap();
    let ca_key = write_file(files.path(), "mldsa-ca.key", &mldsa.ca_key);
    let package_ca = write_file(files.path(), "package-ca.pem", &mldsa.ca);
    let previous_ca = write_file(files.path(), "previous-ca.pem", &classical.ca);
    let packages = files.path().join("packages");
    let out = refused_startup(
        &mldsa,
        &[
            "--crypto-profile",
            "pq-only",
            "--enrollment-bind",
            "127.0.0.1:0",
            "--mldsa-ca-key",
            ca_key.to_str().unwrap(),
            "--enrollment-user",
            "pq-device",
            "--enrollment-password",
            "enrollment-test-password",
            "--data-package-dir",
            packages.to_str().unwrap(),
            "--package-signature-ca",
            package_ca.to_str().unwrap(),
            "--package-signature-previous-ca",
            previous_ca.to_str().unwrap(),
        ],
    );
    assert!(
        out.contains(
            "a previous package signature CA (--package-signature-previous-ca) has a ecdsa-p384 key"
        ),
        "expected a refusal naming the previous package CA; got:\n{out}"
    );
}

/// One HTTPS request to the enrollment server, authenticated as
/// `pq-device`; returns (status line, body).
#[cfg(feature = "enrollment")]
async fn https(port: u16, ca_pem: &str, method: &str, path: &str, body: &str) -> (String, String) {
    https_with_header(port, ca_pem, method, path, "", body).await
}

/// [`https`] with an extra header line, such as `X-Package-Signature: ...`.
#[cfg(feature = "enrollment")]
async fn https_with_header(
    port: u16,
    ca_pem: &str,
    method: &str,
    path: &str,
    header: &str,
    body: &str,
) -> (String, String) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap())
        .unwrap();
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
    let auth = rustgate_core::b64::encode(b"pq-device:enrollment-test-password");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {auth}\r\n\
         {header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

/// Under `pq-only`, the enrollment server issues ML-DSA-87 certificates from
/// `--mldsa-ca-key` and signs its CRL with that CA (#1833). A client enrolled
/// this way connects, and once revoked, the served CRL revokes it.
#[cfg(feature = "enrollment")]
#[tokio::test]
async fn pq_only_enrollment_issues_ml_dsa_certificates() {
    let mldsa = pki(&rcgen::PKCS_ML_DSA_87, "unused");
    let dir = tempfile::tempdir().unwrap();
    let ca_key = write_file(dir.path(), "mldsa-ca.key", &mldsa.ca_key);
    let db = dir.path().join("revocations.json");
    let port = free_port();
    let enroll_port = free_port();
    let enroll_bind = format!("127.0.0.1:{enroll_port}");
    let (child, log) = spawn(
        dir.path(),
        &mldsa,
        port,
        &[
            "--crypto-profile",
            "pq-only",
            "--enrollment-bind",
            &enroll_bind,
            "--mldsa-ca-key",
            ca_key.to_str().unwrap(),
            "--enrollment-user",
            "pq-device",
            "--enrollment-password",
            "enrollment-test-password",
            "--revocation-db",
            db.to_str().unwrap(),
        ],
    );
    let _server = Server(child);
    wait_for_listener(port, &log).await;
    wait_for_listener(enroll_port, &log).await;

    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let (status, body) = https(
        enroll_port,
        &mldsa.ca,
        "POST",
        "/Marti/api/tls/signClient/v2?clientUid=pq-device",
        &csr,
    )
    .await;
    assert!(status.contains("200"), "enrollment failed: {status}");
    // The v1 PKCS#12 response is MACed with SHA-1, which pq-only refuses.
    let (v1_status, _) = https(
        enroll_port,
        &mldsa.ca,
        "POST",
        "/Marti/api/tls/signClient?clientUid=pq-device",
        &csr,
    )
    .await;
    assert!(v1_status.contains("403"), "{v1_status}");
    let response: serde_json::Value = serde_json::from_str(&body).unwrap();
    let field = |name: &str| -> Vec<u8> {
        let b64: String = response[name]
            .as_str()
            .unwrap()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        rustgate_core::b64::decode(&b64).unwrap()
    };
    let ca_der = CertificateDer::from_pem_slice(mldsa.ca.as_bytes()).unwrap();
    assert_eq!(field("ca0"), ca_der.as_ref(), "the issuing CA is returned");
    let cert_der = field("signedCert");
    let (_, cert) = x509_parser::parse_x509_certificate(&cert_der).unwrap();
    assert_eq!(
        cert.signature_algorithm.algorithm.to_id_string(),
        "2.16.840.1.101.3.4.3.19",
        "the certificate is signed with ML-DSA-87"
    );
    let serial: String = cert
        .raw_serial()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();

    let enrolled = Leaf {
        cert: format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            rustgate_core::b64::encode(&cert_der)
        ),
        key: key.serialize_pem(),
    };
    connect(port, &mldsa.ca, &enrolled, None).await;
    assert!(
        log_shows(&log, &connected("pq-device"), Duration::from_secs(10)).await,
        "the enrolled ML-DSA client must connect; log:\n{}",
        read(&log)
    );

    let (status, body) = https(
        enroll_port,
        &mldsa.ca,
        "POST",
        "/api/revoke",
        &format!(r#"{{"serial":"{serial}","reason":"key_compromise"}}"#),
    )
    .await;
    assert!(status.contains("200"), "revoke failed: {status} {body}");
    let (status, crl_pem) = https(enroll_port, &mldsa.ca, "GET", "/api/crl", "").await;
    assert!(status.contains("200"), "CRL fetch failed: {status}");
    let crl = rustls::pki_types::CertificateRevocationListDer::from_pem_slice(crl_pem.as_bytes())
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .with_crls(vec![crl])
    .build()
    .unwrap();
    // Compare a fixed label rather than formatting the verifier's result,
    // which would log certificate data.
    let outcome = match verifier.verify_client_cert(
        &CertificateDer::from(cert_der),
        &[],
        rustls::pki_types::UnixTime::now(),
    ) {
        Ok(_) => "accepted",
        Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)) => "revoked",
        Err(_) => "rejected for another reason",
    };
    assert_eq!(outcome, "revoked", "the ML-DSA CRL must revoke the client");
}

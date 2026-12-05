// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::panic, clippy::unwrap_used)]
//! Pure ML-DSA-87 leaf certificates through `rustgate-client` (#1722).
//!
//! rustls (0.23.46+) loads ML-DSA PKCS#8 keys through the aws-lc-rs
//! `key_provider` and signs the TLS 1.3 `CertificateVerify` with them, so the
//! client's ordinary PEM loading path is enough. These tests pin that:
//!
//! - [`pure_mldsa87_leaves_on_both_sides`] runs a live mTLS handshake where
//!   the CA, the server leaf and the client leaf are all ML-DSA-87, with the
//!   client loading its key from disk the way an operator would.
//! - [`corrupted_mldsa87_certificate_verify_is_rejected`] is the negative
//!   control. It corrupts the client's ML-DSA-87 `CertificateVerify` and
//!   requires the server to refuse the session. If it ever passes, the
//!   positive test is not proving the signature is checked.

use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_87, SanType,
};
use rustgate_client::{Client, ClientConfig, Codec};
use rustgate_core::constants::HANDSHAKE_TIMEOUT;
use rustgate_tls::{TlsConfig, TlsListener};
use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::{CertifiedKey, Signer, SigningKey};

fn install_default_provider_once() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::CryptoProvider::install_default(
            rustls::crypto::aws_lc_rs::default_provider(),
        );
    });
}

struct Leaf {
    cert_pem: String,
    key_pem: String,
}

/// An ML-DSA-87 CA with ML-DSA-87 server and client leaves.
struct MldsaPki {
    ca_pem: String,
    server: Leaf,
    client: Leaf,
}

fn mldsa_key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap()
}

fn leaf(
    issuer: &CertifiedIssuer<'_, KeyPair>,
    cn: &str,
    eku: ExtendedKeyUsagePurpose,
    san_dns: Option<&str>,
) -> Leaf {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::NoCa;
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.extended_key_usages.push(eku);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    if let Some(name) = san_dns {
        params.subject_alt_names = vec![SanType::DnsName(name.try_into().unwrap())];
    }

    let key = mldsa_key();
    let cert = params.signed_by(&key, issuer).unwrap();
    Leaf {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

fn mldsa_pki(client_cn: &str) -> MldsaPki {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::CrlSign);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "rustgate ML-DSA-87 Test CA");
    params.distinguished_name = dn;
    let issuer = CertifiedIssuer::self_signed(params, mldsa_key()).unwrap();

    MldsaPki {
        ca_pem: issuer.pem(),
        server: leaf(
            &issuer,
            "localhost",
            ExtendedKeyUsagePurpose::ServerAuth,
            Some("localhost"),
        ),
        client: leaf(
            &issuer,
            client_cn,
            ExtendedKeyUsagePurpose::ClientAuth,
            None,
        ),
    }
}

async fn mldsa_listener(pki: &MldsaPki) -> TlsListener {
    let tls_config = TlsConfig::from_pem(&pki.server.cert_pem, &pki.server.key_pem, &pki.ca_pem)
        .expect("server TLS config loads an ML-DSA-87 leaf and key");
    TlsListener::bind("127.0.0.1:0", &tls_config)
        .await
        .expect("listener binds")
}

fn secret_file(contents: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file.flush().unwrap();
    file
}

/// CA, server leaf and client leaf are all ML-DSA-87, so both sides sign
/// their `CertificateVerify` with ML-DSA-87 and both sides verify one.
#[tokio::test]
async fn pure_mldsa87_leaves_on_both_sides() {
    install_default_provider_once();
    let pki = mldsa_pki("MLDSA-LEAF-1");
    let listener = mldsa_listener(&pki).await;
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let session = tokio::time::timeout(HANDSHAKE_TIMEOUT, listener.accept())
            .await
            .expect("handshake completes within deadline")
            .expect("server accepts the ML-DSA-87 client leaf");
        assert_eq!(&*session.identity().cn, "MLDSA-LEAF-1");
    });

    // Load from disk: the operator path, including the client's private-key
    // size cap, which an ML-DSA-87 PKCS#8 key must fit under.
    let cert = secret_file(&pki.client.cert_pem);
    let key = secret_file(&pki.client.key_pem);
    let ca = secret_file(&pki.ca_pem);
    let config = ClientConfig::builder()
        .server_addr(addr.to_string())
        .server_name("localhost")
        .mtls_pem_files(cert.path(), key.path(), ca.path())
        .codec(Codec::LengthPrefixed4)
        .connect_timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let _client = Client::connect(config)
        .await
        .expect("client presents an ML-DSA-87 leaf and verifies the server's");

    server.await.expect("server task joins");
}

/// Wraps the real ML-DSA-87 signing key and flips a bit in every signature.
#[derive(Debug)]
struct CorruptingKey {
    inner: Arc<dyn SigningKey>,
    signed_mldsa87: Arc<AtomicBool>,
}

impl SigningKey for CorruptingKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let inner = self.inner.choose_scheme(offered)?;
        Some(Box::new(CorruptingSigner {
            inner,
            signed_mldsa87: Arc::clone(&self.signed_mldsa87),
        }))
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.inner.algorithm()
    }
}

#[derive(Debug)]
struct CorruptingSigner {
    inner: Box<dyn Signer>,
    signed_mldsa87: Arc<AtomicBool>,
}

impl Signer for CorruptingSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        if self.inner.scheme() == SignatureScheme::ML_DSA_87 {
            self.signed_mldsa87.store(true, Ordering::SeqCst);
        }
        let mut sig = self.inner.sign(message)?;
        sig[0] ^= 0x01;
        Ok(sig)
    }

    fn scheme(&self) -> SignatureScheme {
        self.inner.scheme()
    }
}

#[derive(Debug)]
struct FixedClientCert(Arc<CertifiedKey>);

impl ResolvesClientCert for FixedClientCert {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Negative control: a corrupted ML-DSA-87 `CertificateVerify` from the
/// client must make the server reject the session.
#[tokio::test]
async fn corrupted_mldsa87_certificate_verify_is_rejected() {
    install_default_provider_once();
    let pki = mldsa_pki("MLDSA-LEAF-2");
    let mut listener = mldsa_listener(&pki).await;
    let addr = listener.local_addr().unwrap();

    // A failed handshake does not end `accept()` (it logs and keeps
    // listening), so the server's verdict comes through the error callback.
    let (err_tx, mut err_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    listener.set_on_handshake_error(Arc::new(move |_addr, msg: &str| {
        let _ = err_tx.send(msg.to_owned());
    }));
    let server = tokio::spawn(async move { listener.accept().await });

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let key_der = PrivateKeyDer::from_pem_slice(pki.client.key_pem.as_bytes()).unwrap();
    let real_key = provider
        .key_provider
        .load_private_key(key_der)
        .expect("aws-lc-rs key provider loads the ML-DSA-87 PKCS#8 key");
    let signed_mldsa87 = Arc::new(AtomicBool::new(false));
    let certified = CertifiedKey::new(
        vec![CertificateDer::from_pem_slice(pki.client.cert_pem.as_bytes()).unwrap()],
        Arc::new(CorruptingKey {
            inner: real_key,
            signed_mldsa87: Arc::clone(&signed_mldsa87),
        }),
    );

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(pki.ca_pem.as_bytes()).unwrap())
        .unwrap();
    let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(FixedClientCert(Arc::new(certified))));

    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    // In TLS 1.3 the client may finish its side before the server has checked
    // the CertificateVerify, so the verdict is read from the server.
    let _ = connector.connect(server_name, tcp).await;

    let server_error = tokio::time::timeout(HANDSHAKE_TIMEOUT, err_rx.recv())
        .await
        .expect("server reports a handshake failure within deadline")
        .expect("error callback fired");
    assert!(
        server_error.contains("BadSignature"),
        "server must reject the corrupted ML-DSA-87 CertificateVerify, got: {server_error}"
    );
    assert!(
        !server.is_finished(),
        "server must not have accepted a session"
    );
    server.abort();
    assert!(
        signed_mldsa87.load(Ordering::SeqCst),
        "the client must have signed with ML-DSA-87, otherwise this test checks nothing"
    );
}

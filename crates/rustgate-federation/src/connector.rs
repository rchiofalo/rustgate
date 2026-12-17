// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Outbound mTLS connector for federation peer connections.
//!
//! Establishes TLS client connections to remote federation peers,
//! extracting the server's certificate identity for peer identification.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use rustgate_core::constants::HANDSHAKE_TIMEOUT;
use rustgate_core::identity::Identity;
use rustgate_core::masking::hash_cn;
use rustgate_core::net::configure_tactical_socket;
use rustgate_core::pem::{parse_ca_store, parse_certs, parse_key};
use rustgate_core::secrets::{SecretFileOpts, read_secret_file};
use rustgate_tls::extract_identity;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::debug;
use zeroize::Zeroizing;

use crate::error::{FederationError, Result};

/// Outbound connector that supports both static and dynamic TLS configurations.
///
/// When a trust store is configured, uses [`DynamicPeerConnector`] which
/// rebuilds its `ClientConfig` when the trust store generation changes.
/// Otherwise, uses the static [`PeerConnector`].
#[derive(Clone, Debug)]
pub enum OutboundConnector {
    /// Static TLS config — root store is fixed at creation time.
    Static(PeerConnector),
    /// Dynamic TLS config — root store refreshes from the trust store.
    Dynamic(DynamicPeerConnector),
}

impl OutboundConnector {
    /// Connect to a remote federation peer over mTLS.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, Arc<Identity>)> {
        match self {
            Self::Static(c) => c.connect(addr, server_name).await,
            Self::Dynamic(c) => c.connect(addr, server_name).await,
        }
    }
}

/// Outbound mTLS connector for establishing federation peer connections.
///
/// Manages the client-side TLS configuration and provides a `connect` method
/// that establishes an authenticated connection to a remote federation peer.
#[derive(Clone)]
pub struct PeerConnector {
    client_config: Arc<rustls::ClientConfig>,
}

impl std::fmt::Debug for PeerConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConnector")
            .field("client_config", &"<ClientConfig>")
            .finish()
    }
}

impl PeerConnector {
    /// Create a new peer connector from PEM-encoded certificate files.
    ///
    /// # Arguments
    /// * `cert` - Path to the client certificate PEM file
    /// * `key` - Path to the client private key PEM file
    /// * `ca` - Path to the CA certificate PEM file for verifying server certs
    /// * `skip_hostname_verify` - If true, skip TLS hostname verification
    ///   (useful when federation peers use certificate CNs that don't match their hostname)
    pub fn new(cert: &Path, key: &Path, ca: &Path, skip_hostname_verify: bool) -> Result<Self> {
        let cert_pem = std::fs::read_to_string(cert).map_err(|e| {
            FederationError::io(
                format!("reading federation cert from {}", cert.display()),
                e,
            )
        })?;
        // The federation client key is secret material — route through the
        // shared `read_secret_file` helper so the size cap, mode 0o077
        // permissions gate, and `Zeroizing<String>` wrapping are unified
        // with every other secret reader in the workspace. PEM keys can
        // exceed the default 8 KiB token cap when wrapped with
        // certificate metadata, so widen the cap to 16 KiB which still
        // bounds RAM but covers RSA-4096 / ed25519 / EC P-384 PKCS#8.
        let key_pem =
            read_secret_file(key, &SecretFileOpts::with_max_bytes(16 * 1024)).map_err(|e| {
                FederationError::other(format!(
                    "reading federation key from {}: {e}",
                    key.display()
                ))
            })?;
        let ca_pem = std::fs::read_to_string(ca).map_err(|e| {
            FederationError::io(format!("reading federation CA from {}", ca.display()), e)
        })?;

        Self::from_pem(&cert_pem, &key_pem, &ca_pem, skip_hostname_verify)
    }

    /// Create a new peer connector from PEM strings.
    ///
    /// This is the primary constructor used by tests and when certificates
    /// are loaded from configuration rather than files.
    pub fn from_pem(
        cert_pem: &str,
        key_pem: &str,
        ca_pem: &str,
        skip_hostname_verify: bool,
    ) -> Result<Self> {
        let certs = parse_certs(cert_pem.as_bytes())
            .map_err(|e| FederationError::pem("loading federation client certificate", e))?;
        let key = parse_key(key_pem.as_bytes())
            .map_err(|e| FederationError::pem("loading federation client key", e))?;
        let root_store = parse_ca_store(ca_pem.as_bytes())
            .map_err(|e| FederationError::pem("loading federation CA store", e))?;

        let config = if skip_hostname_verify {
            build_config_no_hostname_verify(root_store, certs, key)?
        } else {
            build_config_with_hostname_verify(root_store, certs, key)?
        };

        Ok(Self {
            client_config: Arc::new(config),
        })
    }

    /// Connect to a remote federation peer over mTLS.
    ///
    /// Returns the TLS stream and the peer's extracted identity from their
    /// server certificate. TCP keepalive is configured on the connection.
    ///
    /// # Arguments
    /// * `addr` - The remote peer's socket address
    /// * `server_name` - The TLS server name to use for SNI/verification
    pub async fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, Arc<Identity>)> {
        debug!(peer_addr = %addr, server_name = %server_name, "connecting to federation peer");

        let tcp = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                FederationError::timeout(format!("TCP connect to {addr}"), HANDSHAKE_TIMEOUT)
            })?
            .map_err(|e| FederationError::io(format!("TCP connect to {addr}"), e))?;

        configure_tactical_socket(&tcp);

        let sni: ServerName<'static> = server_name
            .to_string()
            .try_into()
            .map_err(|_| FederationError::InvalidServerName(server_name.to_string()))?;

        let connector = TlsConnector::from(Arc::clone(&self.client_config));
        let tls_stream = timeout(HANDSHAKE_TIMEOUT, connector.connect(sni, tcp))
            .await
            .map_err(|_| {
                FederationError::timeout(format!("TLS handshake with {addr}"), HANDSHAKE_TIMEOUT)
            })?
            .map_err(|e| FederationError::io(format!("TLS handshake with {addr}"), e))?;

        let conn = tls_stream.get_ref().1;
        let kx_group = conn.negotiated_key_exchange_group().map(|g| g.name());
        debug!(peer_addr = %addr, kx_group = ?kx_group, "TLS handshake completed");
        rustgate_tls::policy::observe_handshake(
            "federation",
            addr,
            kx_group,
            conn.peer_certificates(),
        );

        let identity = extract_server_identity(&tls_stream).map_err(|e| {
            FederationError::other(format!("extracting identity from peer at {addr}: {e}"))
        })?;

        debug!(
            peer_addr = %addr,
            cn = %hash_cn(&identity.cn),
            groups = ?identity.groups,
            "federation peer authenticated"
        );

        Ok((tls_stream, Arc::new(identity)))
    }
}

/// Provider that returns `(generation, RootCertStore)` for dynamic refresh.
pub type OutboundRootStoreProvider = Arc<dyn Fn() -> (u64, RootCertStore) + Send + Sync>;

/// Outbound mTLS connector with dynamic trust store refresh.
///
/// On each `connect` call, checks whether the trust store generation
/// has changed. If so, rebuilds the `ClientConfig` with the fresh
/// root store. Existing connections are not affected.
///
/// # Security note
///
/// The private key DER bytes are retained in `key_der` so the key can
/// be re-parsed into a `PrivateKeyDer` on each config rebuild (`rustls`
/// consumes the key by value). The bytes are wrapped in
/// [`Zeroizing`] so they are automatically zeroed on drop.
#[derive(Clone)]
pub struct DynamicPeerConnector {
    provider: OutboundRootStoreProvider,
    certs: Vec<CertificateDer<'static>>,
    key_der: Zeroizing<Vec<u8>>,
    skip_hostname_verify: bool,
    cached: Arc<std::sync::Mutex<(u64, Arc<rustls::ClientConfig>)>>,
}

impl std::fmt::Debug for DynamicPeerConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let generation = self.cached.lock().map(|c| c.0).unwrap_or(u64::MAX);
        f.debug_struct("DynamicPeerConnector")
            .field("generation", &generation)
            .field("skip_hostname_verify", &self.skip_hostname_verify)
            .finish()
    }
}

impl DynamicPeerConnector {
    /// Create a new dynamic peer connector.
    ///
    /// `provider` is called on each `connect` to check if the root
    /// store has changed. The connector rebuilds its `ClientConfig`
    /// only when the generation counter advances.
    pub fn new(
        cert_pem: &str,
        key_pem: &str,
        provider: OutboundRootStoreProvider,
        skip_hostname_verify: bool,
    ) -> Result<Self> {
        let certs = parse_certs(cert_pem.as_bytes())
            .map_err(|e| FederationError::pem("loading federation client certificate", e))?;
        let key = parse_key(key_pem.as_bytes())
            .map_err(|e| FederationError::pem("loading federation client key", e))?;
        let key_der = Zeroizing::new(key.secret_der().to_vec());

        let (initial_gen, root_store) = provider();
        let config = if skip_hostname_verify {
            build_config_no_hostname_verify(root_store, certs.clone(), key)?
        } else {
            build_config_with_hostname_verify(root_store, certs.clone(), key)?
        };

        Ok(Self {
            provider,
            certs,
            key_der,
            skip_hostname_verify,
            cached: Arc::new(std::sync::Mutex::new((initial_gen, Arc::new(config)))),
        })
    }

    /// Get the current client config, rebuilding if generation changed.
    fn current_config(&self) -> Result<Arc<rustls::ClientConfig>> {
        let (current_gen, root_store) = (self.provider)();

        let mut cached = self
            .cached
            .lock()
            .map_err(|e| FederationError::lock("DynamicPeerConnector lock poisoned", e))?;

        if cached.0 == current_gen {
            return Ok(Arc::clone(&cached.1));
        }

        debug!(
            old_generation = cached.0,
            new_generation = current_gen,
            "trust store changed, rebuilding outbound TLS config"
        );

        let key = PrivateKeyDer::try_from((*self.key_der).clone())
            .map_err(|e| FederationError::other(format!("re-parse private key: {e}")))?;

        let config = if self.skip_hostname_verify {
            build_config_no_hostname_verify(root_store, self.certs.clone(), key)?
        } else {
            build_config_with_hostname_verify(root_store, self.certs.clone(), key)?
        };

        let config = Arc::new(config);
        *cached = (current_gen, Arc::clone(&config));
        Ok(config)
    }

    /// Connect to a remote federation peer over mTLS.
    ///
    /// If the trust store has changed since the last connection, the
    /// TLS configuration is rebuilt automatically before connecting.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, Arc<Identity>)> {
        let config = self.current_config()?;

        debug!(peer_addr = %addr, server_name = %server_name, "connecting to federation peer (dynamic)");

        let tcp = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                FederationError::timeout(format!("TCP connect to {addr}"), HANDSHAKE_TIMEOUT)
            })?
            .map_err(|e| FederationError::io(format!("TCP connect to {addr}"), e))?;

        configure_tactical_socket(&tcp);

        let sni: ServerName<'static> = server_name
            .to_string()
            .try_into()
            .map_err(|_| FederationError::InvalidServerName(server_name.to_string()))?;

        let connector = TlsConnector::from(config);
        let tls_stream = timeout(HANDSHAKE_TIMEOUT, connector.connect(sni, tcp))
            .await
            .map_err(|_| {
                FederationError::timeout(format!("TLS handshake with {addr}"), HANDSHAKE_TIMEOUT)
            })?
            .map_err(|e| FederationError::io(format!("TLS handshake with {addr}"), e))?;

        let conn = tls_stream.get_ref().1;
        let kx_group = conn.negotiated_key_exchange_group().map(|g| g.name());
        debug!(peer_addr = %addr, kx_group = ?kx_group, "TLS handshake completed");
        rustgate_tls::policy::observe_handshake(
            "federation",
            addr,
            kx_group,
            conn.peer_certificates(),
        );

        let identity = extract_server_identity(&tls_stream).map_err(|e| {
            FederationError::other(format!("extracting identity from peer at {addr}: {e}"))
        })?;

        debug!(
            peer_addr = %addr,
            cn = %hash_cn(&identity.cn),
            groups = ?identity.groups,
            "federation peer authenticated"
        );

        Ok((tls_stream, Arc::new(identity)))
    }
}

/// Extract the server's identity from a client-side TLS connection.
///
/// Retrieves the peer certificate from the TLS session and extracts
/// the CN, groups (from OU fields), and fingerprint.
fn extract_server_identity(
    tls_stream: &tokio_rustls::client::TlsStream<TcpStream>,
) -> Result<Identity> {
    let (_, client_conn) = tls_stream.get_ref();

    let certs = client_conn.peer_certificates().ok_or_else(|| {
        FederationError::IdentityExtraction("no server certificate presented".into())
    })?;

    let server_cert = certs.first().ok_or_else(|| {
        FederationError::IdentityExtraction("empty server certificate chain".into())
    })?;

    extract_identity(server_cert).map_err(|e| FederationError::IdentityExtraction(e.to_string()))
}

/// Build a standard ClientConfig with hostname verification enabled.
fn build_config_with_hostname_verify(
    root_store: RootCertStore,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<rustls::ClientConfig> {
    rustgate_core::tls_provider::client_config_builder()
        .map_err(|e| FederationError::tls("unsupported TLS protocol versions", e))?
        .with_root_certificates(root_store)
        .with_client_auth_cert(certs, key)
        .map_err(|e| FederationError::tls("invalid client certificate", e))
}

/// Build a ClientConfig that skips hostname verification but still
/// verifies the server certificate against the CA trust chain.
///
/// This is needed for federation peers whose certificate CN/SAN
/// doesn't match the hostname we're connecting to (common in
/// TAK Server federation where peers use descriptive CNs).
fn build_config_no_hostname_verify(
    root_store: RootCertStore,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<rustls::ClientConfig> {
    let verifier = NoHostnameVerifier::new(root_store);

    let config = rustgate_core::tls_provider::client_config_builder()
        .map_err(|e| FederationError::tls("unsupported TLS protocol versions", e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(certs, key)
        .map_err(|e| FederationError::tls("invalid client certificate", e))?;

    Ok(config)
}

/// Custom TLS server certificate verifier that validates the certificate
/// chain against a trusted CA store but skips hostname/SNI verification.
///
/// The standard WebPKI verifier requires the server certificate's SAN
/// entries to match the SNI name. For federation, peer certificates
/// typically have a descriptive CN (like "federation-server-prod") that
/// doesn't match the IP/hostname we connect to.
#[derive(Debug)]
struct NoHostnameVerifier {
    roots: Arc<RootCertStore>,
}

impl NoHostnameVerifier {
    fn new(roots: RootCertStore) -> Self {
        Self {
            roots: Arc::new(roots),
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for NoHostnameVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Delegate to the standard WebPKI verifier for full chain validation.
        // The verifier checks both the certificate chain AND hostname match.
        // We catch only the hostname mismatch error and allow it through,
        // while all other errors (bad chain, expired, untrusted CA, etc.)
        // are propagated normally.
        let webpki_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::clone(&self.roots),
            rustgate_core::tls_provider::process_provider(),
        )
        .build()
        .map_err(|e| rustls::Error::General(format!("verifier build error: {e}")))?;

        match webpki_verifier.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            // In rustls 0.23+, WebPkiServerVerifier returns the context variant
            // with details about which names are valid. Match both for
            // forward-compatibility with future rustls versions.
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName))
            | Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForNameContext { .. },
            )) => {
                // Certificate chain is valid but hostname doesn't match.
                // This is expected for federation — we trust the CA, not the hostname.
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            Err(other) => Err(other),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .ok_or_else(|| rustls::Error::General("no crypto provider installed".to_string()))?;
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .ok_or_else(|| rustls::Error::General("no crypto provider installed".to_string()))?;
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_default()
    }
}

/// Server-certificate verifier that performs full chain validation **and**
/// pins the peer's leaf-certificate Common Name to an expected value (SEC-1).
///
/// This is the V2 (gRPC / tonic) counterpart to the V1 post-handshake CN
/// check in `v1/client.rs`. tonic's `ClientTlsConfig` never surfaces the
/// server leaf certificate to application code, so for V2 the pin must run
/// inside the TLS layer — installed via
/// [`tonic::transport::Endpoint::tls_config_with_verifier`].
///
/// Chain validation is delegated to [`NoHostnameVerifier`], so hostname/SNI
/// mismatch is tolerated exactly as elsewhere in federation (peers commonly
/// use descriptive CNs / IP-literal addresses) — the CN pin, not the
/// hostname, is the identity binding. On mismatch the handshake fails closed
/// with a rustls `ApplicationVerificationFailure`, so the gRPC channel never
/// opens, and an `audit::federation_peer_rejected` event is emitted.
///
/// Gated on `v2` — tonic (the gRPC transport) is the only consumer; without
/// it this would be dead code.
#[cfg(feature = "v2")]
#[derive(Debug)]
pub(crate) struct PinnedServerCertVerifier {
    inner: NoHostnameVerifier,
    expected_cn: String,
    /// Configured peer address, for the audit trail on rejection. Not a
    /// secret — it is the operator's own peer config.
    peer_addr: String,
}

#[cfg(feature = "v2")]
impl PinnedServerCertVerifier {
    fn new(roots: RootCertStore, expected_cn: String, peer_addr: String) -> Self {
        Self {
            inner: NoHostnameVerifier::new(roots),
            expected_cn,
            peer_addr,
        }
    }
}

#[cfg(feature = "v2")]
impl rustls::client::danger::ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // 1. Full chain validation against the federation CA (hostname
        //    tolerated — see `NoHostnameVerifier`).
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        // 2. Pin the leaf-certificate CN. The chain is trusted, but without
        //    this any CA-issued certificate could impersonate any peer.
        let identity = extract_identity(end_entity).map_err(|e| {
            rustls::Error::General(format!("peer certificate CN extraction failed: {e}"))
        })?;
        if !identity.cn.eq_ignore_ascii_case(&self.expected_cn) {
            rustgate_core::audit::federation_peer_rejected(
                &self.peer_addr,
                &format!(
                    "V2 peer certificate CN mismatch (expected {}, presented {})",
                    hash_cn(&self.expected_cn),
                    hash_cn(&identity.cn)
                ),
            );
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Build a CN-pinning server-certificate verifier for V2 (gRPC) federation
/// from the federation CA PEM, the expected peer CN, and the peer address
/// (SEC-1). Returns a trait object ready to hand to
/// [`tonic::transport::Endpoint::tls_config_with_verifier`].
#[cfg(feature = "v2")]
pub(crate) fn build_pinned_server_cert_verifier(
    ca_pem: &str,
    expected_cn: String,
    peer_addr: String,
) -> Result<Arc<dyn rustls::client::danger::ServerCertVerifier>> {
    let roots = parse_ca_store(ca_pem.as_bytes())
        .map_err(|e| FederationError::other(format!("building CN-pin verifier root store: {e}")))?;
    Ok(Arc::new(PinnedServerCertVerifier::new(
        roots,
        expected_cn,
        peer_addr,
    )))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustgate_test_utils::certs::TestCa;
    use rustgate_tls::{TlsConfig, TlsListener};

    use super::*;

    /// Helper to start a TLS listener for testing the connector.
    async fn start_test_server(ca: &TestCa) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let server_cert = ca.issue_server_cert("localhost", &["localhost"]);
        let tls_config =
            TlsConfig::from_pem(&server_cert.cert_pem, &server_cert.key_pem, &ca.cert_pem)
                .expect("tls config");
        let listener = TlsListener::bind("127.0.0.1:0", &tls_config)
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");

        let handle = tokio::spawn(async move {
            // Accept one connection and hold it until the task is cancelled
            let _session = listener.accept().await.expect("accept");
            // Keep the session alive by sleeping
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        (addr, handle)
    }

    #[tokio::test]
    async fn connect_with_hostname_verify() {
        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("test-connector", &["Alpha"]);
        let (addr, server_handle) = start_test_server(&ca).await;

        let connector = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &ca.cert_pem,
            false,
        )
        .expect("create connector");

        let (_, identity) = connector.connect(addr, "localhost").await.expect("connect");

        assert_eq!(&*identity.cn, "localhost");
        server_handle.abort();
    }

    #[tokio::test]
    async fn connect_extracts_server_identity() {
        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("federation-client", &["Alpha", "Bravo"]);
        let (addr, server_handle) = start_test_server(&ca).await;

        let connector = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &ca.cert_pem,
            false,
        )
        .expect("create connector");

        let (_, identity) = connector.connect(addr, "localhost").await.expect("connect");

        // Server cert CN is "localhost"
        assert_eq!(&*identity.cn, "localhost");
        // Server cert has no OU groups
        assert!(identity.groups.is_empty());
        // Fingerprint should be set
        assert!(!identity.fingerprint.is_empty());

        server_handle.abort();
    }

    #[tokio::test]
    async fn connect_with_skip_hostname_verify() {
        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("federation-client", &["Alpha"]);
        let (addr, server_handle) = start_test_server(&ca).await;

        // Use skip_hostname_verify to connect with a non-matching server name
        let connector = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &ca.cert_pem,
            true,
        )
        .expect("create connector");

        // Connect with a name that doesn't match the server cert SAN
        let (_, identity) = connector
            .connect(addr, "some-federation-peer")
            .await
            .expect("connect with skip hostname verify");

        assert_eq!(&*identity.cn, "localhost");
        server_handle.abort();
    }

    #[tokio::test]
    async fn connect_hostname_mismatch_fails_without_skip() {
        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("federation-client", &["Alpha"]);
        let (addr, server_handle) = start_test_server(&ca).await;

        // Without skip_hostname_verify, non-matching name should fail
        let connector = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &ca.cert_pem,
            false,
        )
        .expect("create connector");

        let result = connector.connect(addr, "wrong-hostname").await;
        assert!(result.is_err(), "should fail with hostname mismatch");

        server_handle.abort();
    }

    #[tokio::test]
    async fn connect_wrong_ca_fails() {
        let ca = TestCa::new("Test CA");
        let other_ca = TestCa::new("Other CA");
        let client_cert = other_ca.issue_client_cert("federation-client", &["Alpha"]);
        let (addr, server_handle) = start_test_server(&ca).await;

        // Client uses other_ca's cert — server cert won't be trusted
        let connector = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &other_ca.cert_pem,
            false,
        )
        .expect("create connector");

        let result = connector.connect(addr, "localhost").await;
        assert!(result.is_err(), "should fail with untrusted CA");

        server_handle.abort();
    }

    #[tokio::test]
    async fn connect_unreachable_address_fails() {
        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("federation-client", &["Alpha"]);

        let connector = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &ca.cert_pem,
            false,
        )
        .expect("create connector");

        // Use a port that's (almost certainly) not listening
        let addr: SocketAddr = "127.0.0.1:1".parse().expect("parse addr");
        let result = connector.connect(addr, "localhost").await;
        assert!(
            result.is_err(),
            "should fail connecting to unreachable addr"
        );
    }

    #[test]
    fn from_pem_invalid_cert() {
        let result = PeerConnector::from_pem("not a cert", "not a key", "not a ca", false);
        assert!(result.is_err());
    }

    #[test]
    fn from_pem_empty_cert() {
        let result = PeerConnector::from_pem("", "", "", false);
        assert!(result.is_err());
    }

    #[test]
    fn from_pem_valid_certs() {
        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("test", &[]);

        let result = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &ca.cert_pem,
            false,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn from_pem_skip_hostname_verify() {
        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("test", &[]);

        let result = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &ca.cert_pem,
            true,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn connector_is_clone() {
        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("test", &[]);

        let connector = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &ca.cert_pem,
            false,
        )
        .expect("create");

        let _cloned = connector.clone();
    }

    #[test]
    fn connector_debug() {
        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("test", &[]);

        let connector = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &ca.cert_pem,
            false,
        )
        .expect("create");

        let debug = format!("{connector:?}");
        assert!(debug.contains("PeerConnector"));
    }

    #[test]
    fn parse_certs_empty_pem() {
        let result = parse_certs(b"");
        assert!(result.is_err());
    }

    #[test]
    fn parse_key_empty_pem() {
        let result = parse_key(b"");
        assert!(result.is_err());
    }

    #[test]
    fn parse_ca_store_empty_pem() {
        let result = parse_ca_store(b"");
        assert!(result.is_err());
    }

    #[test]
    fn parse_certs_valid() {
        let ca = TestCa::new("Test CA");
        let cert = ca.issue_client_cert("test", &[]);
        let result = parse_certs(cert.cert_pem.as_bytes());
        assert!(result.is_ok());
        assert_eq!(result.expect("certs").len(), 1);
    }

    #[test]
    fn parse_key_valid() {
        let ca = TestCa::new("Test CA");
        let cert = ca.issue_client_cert("test", &[]);
        let result = parse_key(cert.key_pem.as_bytes());
        assert!(result.is_ok());
    }

    #[test]
    fn parse_ca_store_valid() {
        let ca = TestCa::new("Test CA");
        let result = parse_ca_store(ca.cert_pem.as_bytes());
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn connect_multiple_sequential() {
        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("multi-client", &["Alpha"]);
        let server_cert = ca.issue_server_cert("localhost", &["localhost"]);

        let tls_config =
            TlsConfig::from_pem(&server_cert.cert_pem, &server_cert.key_pem, &ca.cert_pem)
                .expect("tls config");
        let listener = TlsListener::bind("127.0.0.1:0", &tls_config)
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");

        let handle = tokio::spawn(async move {
            for _ in 0..3 {
                let _session = listener.accept().await.expect("accept");
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let connector = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &ca.cert_pem,
            false,
        )
        .expect("create connector");

        // Connect 3 times with the same connector
        let (_, id1) = connector
            .connect(addr, "localhost")
            .await
            .expect("connect 1");
        assert_eq!(&*id1.cn, "localhost");

        let (_, id2) = connector
            .connect(addr, "localhost")
            .await
            .expect("connect 2");
        assert_eq!(&*id2.cn, "localhost");

        let (_, id3) = connector
            .connect(addr, "localhost")
            .await
            .expect("connect 3");
        assert_eq!(&*id3.cn, "localhost");

        handle.abort();
    }

    #[tokio::test]
    async fn connect_with_skip_hostname_verify_still_validates_ca() {
        let ca = TestCa::new("Trusted CA");
        let other_ca = TestCa::new("Untrusted CA");
        let client_cert = ca.issue_client_cert("client", &[]);
        let (addr, server_handle) = start_test_server(&ca).await;

        // Use skip_hostname_verify=true but with wrong CA
        let connector = PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &other_ca.cert_pem, // Wrong CA!
            true,
        )
        .expect("create connector");

        let result = connector.connect(addr, "any-name").await;
        assert!(
            result.is_err(),
            "skip_hostname_verify should still validate CA chain"
        );

        server_handle.abort();
    }

    // ── DynamicPeerConnector tests ──────────────────────────────────

    fn make_dynamic_connector(
        ca: &TestCa,
        generation: Arc<std::sync::atomic::AtomicU64>,
    ) -> DynamicPeerConnector {
        let client_cert = ca.issue_client_cert("dynamic-client", &["Alpha"]);
        let ca_pem = ca.cert_pem.clone();
        let provider: OutboundRootStoreProvider = Arc::new(move || {
            let current_gen = generation.load(std::sync::atomic::Ordering::Acquire);
            let store = parse_ca_store(ca_pem.as_bytes()).expect("parse ca store in provider");
            (current_gen, store)
        });
        DynamicPeerConnector::new(&client_cert.cert_pem, &client_cert.key_pem, provider, false)
            .expect("create dynamic connector")
    }

    #[test]
    fn dynamic_connector_reuses_cached_config() {
        let ca = TestCa::new("Dynamic CA");
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let connector = make_dynamic_connector(&ca, Arc::clone(&generation));

        let c1 = connector.current_config().expect("config 1");
        let c2 = connector.current_config().expect("config 2");
        assert!(
            Arc::ptr_eq(&c1, &c2),
            "same generation should return cached config"
        );
    }

    #[test]
    fn dynamic_connector_rebuilds_on_generation_change() {
        let ca = TestCa::new("Dynamic CA");
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let connector = make_dynamic_connector(&ca, Arc::clone(&generation));

        let c1 = connector.current_config().expect("config 1");

        // Bump generation — should trigger rebuild
        generation.store(1, std::sync::atomic::Ordering::Release);

        let c2 = connector.current_config().expect("config 2");
        assert!(
            !Arc::ptr_eq(&c1, &c2),
            "new generation should rebuild config"
        );
    }

    #[test]
    fn dynamic_connector_debug_format() {
        let ca = TestCa::new("Dynamic CA");
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(42));
        let connector = make_dynamic_connector(&ca, Arc::clone(&generation));

        let debug = format!("{connector:?}");
        assert!(debug.contains("DynamicPeerConnector"));
        assert!(debug.contains("42"));
    }

    #[test]
    fn dynamic_connector_is_clone() {
        let ca = TestCa::new("Dynamic CA");
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let connector = make_dynamic_connector(&ca, Arc::clone(&generation));

        let _cloned = connector.clone();
    }

    #[tokio::test]
    async fn dynamic_connector_connect_succeeds() {
        let ca = TestCa::new("Dynamic CA");
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (addr, server_handle) = start_test_server(&ca).await;

        let client_cert = ca.issue_client_cert("dynamic-client", &["Alpha"]);
        let ca_pem = ca.cert_pem.clone();
        let gen_clone = Arc::clone(&generation);
        let provider: OutboundRootStoreProvider = Arc::new(move || {
            let current_gen = gen_clone.load(std::sync::atomic::Ordering::Acquire);
            let store = parse_ca_store(ca_pem.as_bytes()).expect("parse ca");
            (current_gen, store)
        });
        let connector =
            DynamicPeerConnector::new(&client_cert.cert_pem, &client_cert.key_pem, provider, false)
                .expect("create dynamic connector");

        let (_, identity) = connector.connect(addr, "localhost").await.expect("connect");
        assert_eq!(&*identity.cn, "localhost");

        server_handle.abort();
    }

    #[test]
    fn outbound_connector_dynamic_variant() {
        let ca = TestCa::new("Dynamic CA");
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let dynamic = make_dynamic_connector(&ca, Arc::clone(&generation));
        let connector = OutboundConnector::Dynamic(dynamic);

        // Verify debug output
        let debug = format!("{connector:?}");
        assert!(debug.contains("Dynamic"));
    }

    // ── SEC-1: V2 CN-pinning server-certificate verifier ────────────

    /// Issue a server cert with `cert_cn`, parse its chain, and build a
    /// verifier pinned to `expected_cn` (CA = the issuing CA).
    #[cfg(feature = "v2")]
    fn pin_verifier_fixture(
        cert_cn: &str,
        expected_cn: &str,
    ) -> (
        Vec<CertificateDer<'static>>,
        Arc<dyn rustls::client::danger::ServerCertVerifier>,
    ) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca = TestCa::new("V2 Pin CA");
        let server_cert = ca.issue_server_cert(cert_cn, &["localhost"]);
        let chain = parse_certs(server_cert.cert_pem.as_bytes()).expect("parse server cert");
        let verifier = build_pinned_server_cert_verifier(
            &ca.cert_pem,
            expected_cn.to_string(),
            "192.0.2.10:9001".to_string(),
        )
        .expect("build verifier");
        (chain, verifier)
    }

    #[cfg(feature = "v2")]
    fn run_verify(
        chain: &[CertificateDer<'static>],
        verifier: &Arc<dyn rustls::client::danger::ServerCertVerifier>,
    ) -> std::result::Result<(), rustls::Error> {
        let (end_entity, intermediates) = chain.split_first().expect("non-empty chain");
        let server_name = ServerName::try_from("localhost").expect("server name");
        verifier
            .verify_server_cert(
                end_entity,
                intermediates,
                &server_name,
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .map(|_| ())
    }

    #[cfg(feature = "v2")]
    #[test]
    fn pinned_verifier_accepts_matching_cn() {
        let (chain, verifier) = pin_verifier_fixture("real-v2-peer", "real-v2-peer");
        assert!(
            run_verify(&chain, &verifier).is_ok(),
            "matching CN must pass chain + pin verification"
        );
    }

    #[cfg(feature = "v2")]
    #[test]
    fn pinned_verifier_matches_cn_case_insensitively() {
        let (chain, verifier) = pin_verifier_fixture("real-v2-peer", "REAL-V2-PEER");
        assert!(
            run_verify(&chain, &verifier).is_ok(),
            "CN pin must be case-insensitive"
        );
    }

    #[cfg(feature = "v2")]
    #[test]
    fn pinned_verifier_rejects_mismatched_cn() {
        // Chain is valid against the CA, but the CN does not match the pin —
        // the exact SEC-1 impersonation case. Must fail closed.
        let (chain, verifier) = pin_verifier_fixture("real-v2-peer", "imposter-peer");
        let err = run_verify(&chain, &verifier).expect_err("mismatched CN must be rejected");
        assert!(
            matches!(
                err,
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure
                )
            ),
            "mismatch must surface as ApplicationVerificationFailure, got: {err:?}"
        );
    }

    #[cfg(feature = "v2")]
    #[test]
    fn pinned_verifier_rejects_cert_from_wrong_ca_even_if_cn_matches() {
        // Defense in depth: chain validation still runs. A cert with the
        // right CN but signed by a different CA must fail at the chain step,
        // not slip through on the CN match alone.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let real_ca = TestCa::new("Real CA");
        let rogue_ca = TestCa::new("Rogue CA");
        let rogue_cert = rogue_ca.issue_server_cert("real-v2-peer", &["localhost"]);
        let chain = parse_certs(rogue_cert.cert_pem.as_bytes()).expect("parse rogue cert");
        let verifier = build_pinned_server_cert_verifier(
            &real_ca.cert_pem,
            "real-v2-peer".to_string(),
            "192.0.2.10:9001".to_string(),
        )
        .expect("build verifier");
        assert!(
            run_verify(&chain, &verifier).is_err(),
            "a cert from an untrusted CA must be rejected even if the CN matches"
        );
    }
}

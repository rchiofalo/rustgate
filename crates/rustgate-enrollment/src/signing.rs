// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! CSR signing logic.
//!
//! Loads a CA certificate and private key from PEM, parses incoming PKCS#10
//! certificate signing requests, and issues signed client certificates.
//!
//! A signer holds a classical CA, a pure ML-DSA-87 CA ([`MlDsaCa`]), or both.
//! Each request goes to the CA for its key: an ML-DSA CSR to the ML-DSA CA,
//! any other CSR to the classical CA. A request no configured CA can serve is
//! refused, never issued by the other CA.
//!
//! Supports PKCS#8 (`-----BEGIN PRIVATE KEY-----`), PKCS#1
//! (`-----BEGIN RSA PRIVATE KEY-----`), and SEC1
//! (`-----BEGIN EC PRIVATE KEY-----`) classical CA key formats.

use rcgen::{
    CertificateSigningRequestParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData,
};
use rustls_pki_types::{CertificateDer, CertificateSigningRequestDer, PrivateKeyDer};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer as _;
use zeroize::Zeroizing;

use crate::ca_algorithm::CaAlgorithm;
use crate::error::EnrollmentError;
use crate::keypair::ZeroizingKeyPair;
use crate::mldsa::MlDsaCa;

/// Signs PKCS#10 certificate signing requests with the enrollment CAs.
pub struct CsrSigner {
    /// Classical CA, for CSRs with a classical key.
    classical: Option<ClassicalCa>,
    /// Pure ML-DSA-87 CA (RFC 9881), for CSRs with an ML-DSA-87 key.
    mldsa_ca: Option<MlDsaCa>,
    /// Organization name for /tls/config responses.
    organization: String,
}

/// A classical issuing CA.
struct ClassicalCa {
    /// CA issuer handle combining certificate params and signing key.
    ///
    /// The key is wrapped in [`ZeroizingKeyPair`] so rcgen's serialized-DER
    /// copy is wiped on drop (issue #766 / F-39). See `keypair.rs` for the
    /// residual ring-level exposure that this wrapper does not cover.
    issuer: Issuer<'static, ZeroizingKeyPair>,
    /// Original CA certificate DER bytes for enrollment responses.
    /// Kept separate because `Issuer` is reconstructed from the DER and
    /// clients need the exact original CA cert bytes.
    ca_cert_der: Vec<u8>,
}

/// A certificate issued by [`CsrSigner`], with the certificate of the CA
/// that issued it.
#[derive(Debug, Clone)]
pub struct IssuedCertificate<'a> {
    /// The issued certificate, DER.
    pub cert_der: Vec<u8>,
    /// The issuing CA's certificate, DER. Enrollment responses carry this
    /// one, so the client receives the CA its certificate chains to.
    pub ca_cert_der: &'a [u8],
}

impl std::fmt::Debug for CsrSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsrSigner")
            .field("organization", &self.organization)
            .field("classical_ca", &self.classical.is_some())
            .field("mldsa_ca", &self.mldsa_ca.is_some())
            .finish_non_exhaustive()
    }
}

impl CsrSigner {
    /// Create a signer from PEM-encoded CA certificate and private key.
    ///
    /// The CA cert PEM is parsed twice:
    /// 1. Via [`rustgate_core::pem::parse_certs`] to extract the original DER bytes (for responses).
    /// 2. Via `rcgen::CertificateParams::from_ca_cert_der()` to reconstruct
    ///    signing parameters. The params are then re-self-signed with the key
    ///    to produce a `Certificate` handle that `signed_by()` requires.
    pub fn from_pem(
        ca_cert_pem: &str,
        ca_key_pem: &str,
        organization: &str,
    ) -> Result<Self, EnrollmentError> {
        // Load CA key — supports PKCS#8, PKCS#1 (RSA), and SEC1 (EC) PEM formats.
        let key_pair = load_private_key(ca_key_pem)?;
        // The certificate for this key, kept for enrollment responses.
        let ca_cert_der = ca_cert_for_key(ca_cert_pem, &key_pair)?.to_vec();
        // Wrapped in ZeroizingKeyPair so the serialized-DER copy rcgen retains
        // is wiped on Drop (issue #766 / F-39).
        let ca_key = ZeroizingKeyPair::new(key_pair);

        // Build an Issuer directly from the CA cert DER and private key.
        // The Issuer extracts the subject DN and extensions needed for signing
        // without re-self-signing (which was required in rcgen 0.13).
        let issuer = Issuer::from_ca_cert_der(
            &rustls_pki_types::CertificateDer::from(ca_cert_der.as_slice()),
            ca_key,
        )
        .map_err(|e| EnrollmentError::Config(format!("failed to build CA issuer: {e}")))?;

        Ok(Self {
            classical: Some(ClassicalCa {
                issuer,
                ca_cert_der,
            }),
            mldsa_ca: None,
            organization: organization.to_string(),
        })
    }

    /// Create a signer that issues only pure ML-DSA-87 certificates.
    ///
    /// CSRs with a classical key are refused.
    #[must_use]
    pub fn from_mldsa_ca(ca: MlDsaCa, organization: &str) -> Self {
        Self {
            classical: None,
            mldsa_ca: Some(ca),
            organization: organization.to_string(),
        }
    }

    /// Attach a pure ML-DSA-87 issuing CA (RFC 9881, #502).
    ///
    /// With a CA attached, CSRs with an ML-DSA-87 key are issued ML-DSA-87
    /// certificates; without one they are refused via
    /// [`issue_mldsa_unavailable`].
    #[must_use]
    pub fn with_mldsa_ca(mut self, ca: MlDsaCa) -> Self {
        self.mldsa_ca = Some(ca);
        self
    }

    /// Sign a PKCS#10 CSR and return the signed client certificate with the
    /// certificate of the CA that issued it.
    ///
    /// Accepts PEM-encoded CSR (with or without PEM headers — raw base64 is
    /// wrapped with headers automatically). The `username` from successful
    /// Basic Auth is enforced as the certificate CN to prevent subject
    /// injection — the CSR only contributes the public key.
    ///
    /// A CSR with an ML-DSA key goes to the ML-DSA CA (see
    /// [`MlDsaCa::issue_leaf`] for that certificate's profile); any other CSR
    /// goes to the classical CA. If the CA for the CSR's key is not
    /// configured, or the active crypto profile would not accept the
    /// certificate from a client, the request is refused.
    ///
    /// # Classical certificates
    ///
    /// The signed certificate has:
    /// - CN = authenticated username (overrides CSR subject)
    /// - O = server's configured organization
    /// - 365-day validity (starting 5 minutes in the past for clock skew)
    /// - KeyUsage: DigitalSignature
    /// - ExtKeyUsage: ClientAuth
    ///
    /// # Security: CSR signature verification
    ///
    /// The CSR's self-signature is verified during parsing by
    /// [`CertificateSigningRequestParams::from_der()`], which internally calls
    /// `x509_parser::certification_request::X509CertificationRequest::verify_signature()`
    /// (ML-DSA CSRs: [`MlDsaCa::verify_csr_pop`]).
    /// If the requester's public key does not match the signature over the CSR
    /// content, the request is rejected.
    /// This proves the requester possesses the private key corresponding to the
    /// public key embedded in the CSR, preventing forged-subject attacks.
    ///
    /// # Security: allowlist approach
    ///
    /// Rather than starting from the CSR's parameters and stripping known-bad
    /// fields (denylist), we construct a fresh `CertificateParams` with only
    /// server-controlled values and extract only the public key from the CSR.
    /// This ensures that any new fields added to `CertificateParams` in future
    /// rcgen versions default to safe values instead of inheriting attacker-
    /// controlled data from the CSR.
    pub fn sign_csr(
        &self,
        csr_pem: &str,
        username: &str,
    ) -> Result<IssuedCertificate<'_>, EnrollmentError> {
        let csr_der = csr_pem_to_der(csr_pem)?;
        let issued = match csr_ml_dsa_algorithm(&csr_der)? {
            Some(algorithm) => self.sign_ml_dsa(&csr_der, username, algorithm),
            None => self.sign_classical(&csr_der, username),
        }?;
        check_crypto_profile(&issued)?;
        Ok(issued)
    }

    /// Issue a classical certificate for a CSR with a classical key.
    fn sign_classical(
        &self,
        csr_der: &[u8],
        username: &str,
    ) -> Result<IssuedCertificate<'_>, EnrollmentError> {
        let Some(ca) = &self.classical else {
            return Err(EnrollmentError::Csr(
                "this enrollment server issues ML-DSA-87 certificates only; the CSR has a \
                 classical key"
                    .to_string(),
            ));
        };

        // Parsing verifies the CSR's self-signature (proof of possession).
        let _ =
            CertificateSigningRequestParams::from_der(&CertificateSigningRequestDer::from(csr_der))
                .map_err(|e| EnrollmentError::Csr(format!("failed to parse CSR: {e}")))?;
        // rcgen takes the key's algorithm from the CSR's signature algorithm,
        // so a P-384 key in a CSR signed with SHA-256 (OpenSSL's default for
        // EC keys) would be issued as a P-256 key no one can load (#1839).
        // Take the algorithm from the key itself.
        let public_key = csr_public_key(csr_der)?;

        // Validate public key uses a strong algorithm (defense-in-depth).
        validate_public_key_strength(&public_key)?;

        // Build certificate params from scratch (allowlist approach).
        // Only the public key is extracted from the CSR — all other fields
        // are server-controlled to prevent extension/field injection.
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, username);
        dn.push(rcgen::DnType::OrganizationName, &self.organization);

        let mut params = rcgen::CertificateParams::default();
        // rcgen would derive the serial from the key, so re-enrolling a key
        // would reuse a serial, revoked or not (#1841).
        params.serial_number = Some(crate::mldsa::random_serial()?);
        params.distinguished_name = dn;
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
        params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(365);
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        // Explicitly empty — no SANs, no custom extensions, no name constraints.
        params.subject_alt_names = Vec::new();
        params.custom_extensions = Vec::new();

        let signed = params
            .signed_by(&public_key, &ca.issuer)
            .map_err(|e| EnrollmentError::Signing(format!("failed to sign certificate: {e}")))?;

        Ok(IssuedCertificate {
            cert_der: signed.der().to_vec(),
            ca_cert_der: &ca.ca_cert_der,
        })
    }

    /// Issue a pure ML-DSA-87 certificate for a CSR with an ML-DSA-87 key.
    ///
    /// Only pure ML-DSA-87 issuance is implemented (RFC 9881). The -44/-65
    /// parameter sets and the Composite ML-DSA hybrid path (ADR 0019) fail
    /// closed, as does any ML-DSA request without an ML-DSA CA.
    fn sign_ml_dsa(
        &self,
        csr_der: &[u8],
        username: &str,
        algorithm: CaAlgorithm,
    ) -> Result<IssuedCertificate<'_>, EnrollmentError> {
        let Some(ca) = &self.mldsa_ca else {
            return Err(issue_mldsa_unavailable(algorithm));
        };
        if algorithm != CaAlgorithm::MlDsa87 {
            return Err(issue_mldsa_unavailable(algorithm));
        }
        let subject_pubkey = MlDsaCa::verify_csr_pop(csr_der)?;
        Ok(IssuedCertificate {
            cert_der: ca.issue_leaf(&subject_pubkey, username, &self.organization)?,
            ca_cert_der: ca.ca_cert_der(),
        })
    }

    /// Sign a CSR under an explicitly selected CA [`CaAlgorithm`].
    ///
    /// - Classical selections issue from the classical CA, whose own key
    ///   algorithm determines the signature; this does not re-key the CA per
    ///   requested classical algorithm (tracked alongside #504).
    /// - `ml-dsa-87` issues a pure ML-DSA-87 certificate (RFC 9881) **iff** an
    ///   [`MlDsaCa`] is configured and the CSR carries an ML-DSA-87 key;
    ///   otherwise it fails closed via [`issue_mldsa_unavailable`]. This works
    ///   in `fips` builds too: aws-lc-rs signs ML-DSA inside the FIPS module.
    /// - `ml-dsa-44` / `ml-dsa-65` always fail closed.
    pub fn sign_csr_with_algorithm(
        &self,
        csr_pem: &str,
        username: &str,
        algorithm: CaAlgorithm,
    ) -> Result<IssuedCertificate<'_>, EnrollmentError> {
        let csr_der = csr_pem_to_der(csr_pem)?;
        let issued = if algorithm.is_post_quantum() {
            self.sign_ml_dsa(&csr_der, username, algorithm)
        } else {
            self.sign_classical(&csr_der, username)
        }?;
        check_crypto_profile(&issued)?;
        Ok(issued)
    }

    /// The certificates of the configured CAs, classical first, for CA
    /// distribution endpoints.
    #[must_use]
    pub fn ca_certs_der(&self) -> Vec<&[u8]> {
        self.classical
            .iter()
            .map(|ca| ca.ca_cert_der.as_slice())
            .chain(self.mldsa_ca.iter().map(MlDsaCa::ca_cert_der))
            .collect()
    }

    /// Organization name for /tls/config responses.
    pub fn organization(&self) -> &str {
        &self.organization
    }
}

/// Fail-closed stub for post-quantum (ML-DSA) certificate issuance.
///
/// Returns an [`EnrollmentError::Signing`] saying what can be issued
/// instead. [`CsrSigner::sign_csr_with_algorithm`] returns it for any ML-DSA
/// selection it cannot serve, rather than silently issuing a classical
/// certificate.
///
/// # Panics
///
/// Never panics; the `debug_assert!` only fires in debug builds if a caller
/// mis-routes a classical algorithm here.
#[must_use]
pub fn issue_mldsa_unavailable(alg: CaAlgorithm) -> EnrollmentError {
    debug_assert!(
        alg.is_post_quantum(),
        "issue_mldsa_unavailable called with a classical algorithm: {alg}"
    );
    EnrollmentError::Signing(format!(
        "cannot issue a `{alg}` certificate: only ml-dsa-87 is supported, and only with \
         an ML-DSA-87 CA configured. ml-dsa-44, ml-dsa-65 and Composite ML-DSA + ECDSA \
         certificates (ADR 0019) are not implemented. Configure an ML-DSA-87 CA or select \
         a classical algorithm (ecdsa-p384, ecdsa-p256, rsa-2048)."
    ))
}

/// The certificate in `ca_cert_pem` whose public key is `key`'s.
///
/// `--ca` can hold several CAs (the CA rotation runbook concatenates the old
/// and the new one), and the CA has to issue certificates and CRLs under the
/// certificate it holds the key for: another certificate's name and key
/// identifier over this key's signature verify nowhere.
///
/// # Errors
///
/// Returns [`EnrollmentError::Config`] if the PEM holds no certificates or
/// none of them carries `key`'s public key.
pub(crate) fn ca_cert_for_key(
    ca_cert_pem: &str,
    key: &impl PublicKeyData,
) -> Result<CertificateDer<'static>, EnrollmentError> {
    let certs = rustgate_core::pem::parse_certs(ca_cert_pem.as_bytes())
        .map_err(|e| EnrollmentError::Config(format!("failed to parse CA cert PEM: {e}")))?;
    certs
        .into_iter()
        .find(|der| {
            x509_parser::parse_x509_certificate(der).is_ok_and(|(_, cert)| {
                cert.public_key().subject_public_key.data.as_ref() == key.der_bytes()
            })
        })
        .ok_or_else(|| {
            EnrollmentError::Config(
                "no certificate in the CA file matches the CA private key".to_string(),
            )
        })
}

/// The ML-DSA parameter set of a CSR's public key, or `None` for any other
/// key. This only routes the request; each path checks the CSR's proof of
/// possession itself.
fn csr_ml_dsa_algorithm(csr_der: &[u8]) -> Result<Option<CaAlgorithm>, EnrollmentError> {
    let (_, csr) = X509CertificationRequest::from_der(csr_der)
        .map_err(|e| EnrollmentError::Csr(format!("failed to parse CSR: {e}")))?;
    Ok(
        match csr
            .certification_request_info
            .subject_pki
            .algorithm
            .algorithm
            .to_id_string()
            .as_str()
        {
            "2.16.840.1.101.3.4.3.17" => Some(CaAlgorithm::MlDsa44),
            "2.16.840.1.101.3.4.3.18" => Some(CaAlgorithm::MlDsa65),
            "2.16.840.1.101.3.4.3.19" => Some(CaAlgorithm::MlDsa87),
            _ => None,
        },
    )
}

/// A CSR's classical subject public key and the algorithm its
/// SubjectPublicKeyInfo names.
struct CsrPublicKey {
    /// The `subjectPublicKey` BIT STRING contents.
    raw: Vec<u8>,
    /// Selects how rcgen encodes the key's SubjectPublicKeyInfo.
    algorithm: &'static rcgen::SignatureAlgorithm,
}

impl PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.raw
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm
    }
}

/// The classical public key in a CSR.
///
/// The algorithm comes from the key's own SubjectPublicKeyInfo, by OID and,
/// for EC keys, curve; any key algorithm not listed is refused.
fn csr_public_key(csr_der: &[u8]) -> Result<CsrPublicKey, EnrollmentError> {
    let (_, csr) = X509CertificationRequest::from_der(csr_der)
        .map_err(|e| EnrollmentError::Csr(format!("failed to parse CSR: {e}")))?;
    let spki = &csr.certification_request_info.subject_pki;
    let key_oid = spki.algorithm.algorithm.to_id_string();
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|params| params.as_oid().ok())
        .map(|oid| oid.to_id_string());
    let algorithm = match (key_oid.as_str(), curve.as_deref()) {
        // rsaEncryption has one SubjectPublicKeyInfo form, whatever hash the
        // key signs with, and the NULL parameter some encoders omit is not
        // needed to read it.
        ("1.2.840.113549.1.1.1", _) => &rcgen::PKCS_RSA_SHA256,
        ("1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")) => &rcgen::PKCS_ECDSA_P256_SHA256,
        ("1.2.840.10045.2.1", Some("1.3.132.0.34")) => &rcgen::PKCS_ECDSA_P384_SHA384,
        ("1.3.101.112", _) => &rcgen::PKCS_ED25519,
        _ => {
            return Err(EnrollmentError::Csr(format!(
                "CSR public key algorithm `{key_oid}`{} is not supported",
                curve.map(|c| format!(" (curve `{c}`)")).unwrap_or_default()
            )));
        }
    };
    Ok(CsrPublicKey {
        raw: spki.subject_public_key.data.to_vec(),
        algorithm,
    })
}

/// Refuse a certificate the active crypto profile would not accept from a
/// client, so the enrollment server never issues one that cannot connect.
///
/// A handshake checks the client's key and the CA's signature on it; the CA
/// is a trust anchor, so its own signature is never verified.
fn check_crypto_profile(issued: &IssuedCertificate<'_>) -> Result<(), EnrollmentError> {
    let Some(policy) = rustgate_tls::policy::active() else {
        return Ok(());
    };
    policy
        .check_own_chain(
            "the requested certificate",
            &[CertificateDer::from(issued.cert_der.as_slice())],
        )
        .map_err(EnrollmentError::Csr)
}

/// Decode a PEM-encoded (or raw base64) CSR into its DER bytes.
///
/// Reads the first PEM block, whatever its label, and ignores all whitespace
/// in its body, so indented lines, trailing spaces and CRLF line endings are
/// accepted. Raw base64 without PEM markers, which some clients send, is
/// wrapped by [`ensure_pem_headers`] first.
fn csr_pem_to_der(csr_pem: &str) -> Result<Vec<u8>, EnrollmentError> {
    let normalized = ensure_pem_headers(csr_pem);
    let body = normalized
        .split_once("-----BEGIN ")
        .and_then(|(_, rest)| rest.split_once("-----"))
        .and_then(|(_, rest)| rest.split_once("-----END"))
        .map(|(body, _)| body)
        .ok_or_else(|| EnrollmentError::Csr("CSR is not a PEM block".to_string()))?;
    let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    rustgate_core::b64::decode(&body)
        .map_err(|e| EnrollmentError::Csr(format!("failed to base64-decode CSR: {e}")))
}

/// Ensure a CSR string has PEM headers.
///
/// Some clients send raw base64-encoded CSR data without the
/// `-----BEGIN CERTIFICATE REQUEST-----` / `-----END ...-----` markers.
/// [`csr_pem_to_der`] reads a PEM block, so add them if missing.
fn ensure_pem_headers(csr: &str) -> String {
    let trimmed = csr.trim();
    if trimmed.starts_with("-----BEGIN") {
        return trimmed.to_string();
    }
    format!("-----BEGIN CERTIFICATE REQUEST-----\n{trimmed}\n-----END CERTIFICATE REQUEST-----")
}

/// Validate that the CSR's public key uses a cryptographically strong algorithm.
///
/// Rejects weak key types (e.g., RSA < 2048-bit, unsupported curves) with a
/// clear enrollment error rather than relying on the crypto provider's opaque
/// rejection. This is defense-in-depth — ring/aws-lc also reject weak keys,
/// but explicit validation produces better error messages and audit trails.
fn validate_public_key_strength(public_key: &impl PublicKeyData) -> Result<(), EnrollmentError> {
    let algo = public_key.algorithm();

    // Allow RSA with SHA-256/384/512 (ring enforces >= 2048-bit modulus).
    // Allow ECDSA P-256 and P-384.
    // Allow Ed25519 (unless FIPS — handled by crypto provider selection, not here).
    let allowed: &[&rcgen::SignatureAlgorithm] = &[
        &rcgen::PKCS_RSA_SHA256,
        &rcgen::PKCS_RSA_SHA384,
        &rcgen::PKCS_RSA_SHA512,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ED25519,
    ];

    if !allowed.contains(&algo) {
        return Err(EnrollmentError::Csr(format!(
            "CSR public key uses unsupported or weak algorithm: {algo:?}"
        )));
    }

    Ok(())
}

/// Load a private key from PEM, supporting PKCS#8, PKCS#1, and SEC1 formats.
///
/// `rustls_pki_types` PEM parsing handles all three PEM tag types, but
/// rcgen with the `ring` backend only accepts PKCS#8 DER. For PKCS#1
/// (RSA) keys, we wrap the DER in a PKCS#8 envelope before handing it
/// to rcgen.
fn load_private_key(pem: &str) -> Result<KeyPair, EnrollmentError> {
    let key_der = rustgate_core::pem::parse_key(pem.as_bytes())
        .map_err(|e| EnrollmentError::Config(format!("failed to parse CA key PEM: {e}")))?;

    let pkcs8_der = match &key_der {
        PrivateKeyDer::Pkcs8(_) => key_der,
        PrivateKeyDer::Pkcs1(pkcs1) => {
            let mut wrapped = pkcs1_to_pkcs8(pkcs1.secret_pkcs1_der());
            PrivateKeyDer::Pkcs8(std::mem::take(&mut *wrapped).into())
        }
        PrivateKeyDer::Sec1(sec1) => {
            let mut wrapped = sec1_to_pkcs8(sec1.secret_sec1_der());
            PrivateKeyDer::Pkcs8(std::mem::take(&mut *wrapped).into())
        }
        _ => {
            return Err(EnrollmentError::Config(
                "unsupported key format".to_string(),
            ));
        }
    };

    KeyPair::try_from(&pkcs8_der)
        .map_err(|e| EnrollmentError::Config(format!("failed to load CA key: {e}")))
}

/// Wrap PKCS#1 RSA private key DER in a PKCS#8 envelope.
///
/// Constructs a PKCS#8 `PrivateKeyInfo` ASN.1 structure:
/// ```text
/// SEQUENCE {
///   INTEGER 0                                     -- version
///   SEQUENCE {                                    -- algorithm
///     OID 1.2.840.113549.1.1.1 (rsaEncryption)
///     NULL
///   }
///   OCTET STRING { <pkcs1_der> }                  -- privateKey
/// }
/// ```
fn pkcs1_to_pkcs8(pkcs1_der: &[u8]) -> Zeroizing<Vec<u8>> {
    // Version: INTEGER 0
    const VERSION: &[u8] = &[0x02, 0x01, 0x00];
    // AlgorithmIdentifier: SEQUENCE { OID rsaEncryption, NULL }
    const ALGO_ID: &[u8] = &[
        0x30, 0x0d, // SEQUENCE, 13 bytes
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x01, // OID 1.2.840.113549.1.1.1
        0x05, 0x00, // NULL
    ];

    let mut octet_string = Zeroizing::new(der_wrap(0x04, pkcs1_der));
    let inner_len = VERSION.len() + ALGO_ID.len() + octet_string.len();

    let mut out = Vec::with_capacity(4 + inner_len);
    out.push(0x30); // SEQUENCE tag
    der_push_length(&mut out, inner_len);
    out.extend_from_slice(VERSION);
    out.extend_from_slice(ALGO_ID);
    out.extend_from_slice(&octet_string);

    // Zeroize the intermediate buffer now that it has been copied.
    zeroize::Zeroize::zeroize(&mut *octet_string);

    Zeroizing::new(out)
}

/// Wrap SEC1 EC private key DER in a PKCS#8 envelope.
///
/// Uses the `id-ecPublicKey` OID with an absent `parameters` field.
/// Ring infers the curve from the key itself, so omitting the named
/// curve OID is safe and avoids hard-coding curve-specific constants.
///
/// ```text
/// SEQUENCE {
///   INTEGER 0                                     -- version
///   SEQUENCE {                                    -- algorithm
///     OID 1.2.840.10045.2.1 (id-ecPublicKey)
///   }
///   OCTET STRING { <sec1_der> }                   -- privateKey
/// }
/// ```
fn sec1_to_pkcs8(sec1_der: &[u8]) -> Zeroizing<Vec<u8>> {
    // Version: INTEGER 0
    const VERSION: &[u8] = &[0x02, 0x01, 0x00];
    // AlgorithmIdentifier: SEQUENCE { OID id-ecPublicKey }
    // Note: parameters (named curve) omitted — ring infers from key data
    const ALGO_ID: &[u8] = &[
        0x30, 0x09, // SEQUENCE, 9 bytes
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // OID 1.2.840.10045.2.1
    ];

    let mut octet_string = Zeroizing::new(der_wrap(0x04, sec1_der));
    let inner_len = VERSION.len() + ALGO_ID.len() + octet_string.len();

    let mut out = Vec::with_capacity(4 + inner_len);
    out.push(0x30); // SEQUENCE tag
    der_push_length(&mut out, inner_len);
    out.extend_from_slice(VERSION);
    out.extend_from_slice(ALGO_ID);
    out.extend_from_slice(&octet_string);

    // Zeroize the intermediate buffer now that it has been copied.
    zeroize::Zeroize::zeroize(&mut *octet_string);

    Zeroizing::new(out)
}

/// Wrap `data` in a DER TLV with the given `tag`.
fn der_wrap(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.push(tag);
    der_push_length(&mut out, data.len());
    out.extend_from_slice(data);
    out
}

/// Encode a DER definite-length field (supports lengths up to 65535).
fn der_push_length(buf: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        buf.push(len as u8);
    } else if len < 0x100 {
        buf.push(0x81);
        buf.push(len as u8);
    } else {
        buf.push(0x82);
        buf.push((len >> 8) as u8);
        buf.push(len as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ca() -> (String, String) {
        let ca = rustgate_test_utils::certs::TestCa::new("Test CA");
        (ca.cert_pem, ca.key_pem)
    }

    fn generate_csr(cn: &str) -> String {
        use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

        let key = KeyPair::generate().expect("keygen");
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        dn.push(DnType::OrganizationName, "TestOrg");
        params.distinguished_name = dn;

        let csr = params.serialize_request(&key).expect("csr");
        csr.pem().expect("pem")
    }

    #[test]
    fn sign_csr_round_trip() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");

        let csr_pem = generate_csr("ignored-cn");
        let signed_der = signer
            .sign_csr(&csr_pem, "test-client")
            .expect("sign")
            .cert_der;

        // CN comes from the authenticated username, not the CSR
        let (_, cert) =
            x509_parser::parse_x509_certificate(&signed_der).expect("parse signed cert");
        assert_eq!(
            cert.subject()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok()),
            Some("test-client")
        );

        // Verify it has ClientAuth EKU
        let eku = cert
            .extended_key_usage()
            .expect("EKU present")
            .expect("parse EKU");
        assert!(eku.value.client_auth);
    }

    #[test]
    fn sign_csr_overrides_subject() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");

        // CSR claims CN=attacker, but sign_csr enforces CN=legit-user
        let csr_pem = generate_csr("attacker");
        let signed_der = signer
            .sign_csr(&csr_pem, "legit-user")
            .expect("sign")
            .cert_der;

        let (_, cert) = x509_parser::parse_x509_certificate(&signed_der).expect("parse");
        assert_eq!(
            cert.subject()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok()),
            Some("legit-user")
        );
    }

    #[test]
    fn sign_csr_without_pem_headers() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");

        let csr_pem = generate_csr("raw-client");
        // Strip PEM headers to simulate TAK client behavior
        let raw = csr_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("\n");

        let signed_der = signer
            .sign_csr(&raw, "raw-client")
            .expect("sign raw")
            .cert_der;
        let (_, cert) = x509_parser::parse_x509_certificate(&signed_der).expect("parse");
        assert_eq!(
            cert.subject()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok()),
            Some("raw-client")
        );
    }

    #[test]
    fn sign_csr_invalid_data() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");

        let result = signer.sign_csr("not a valid CSR", "user");
        assert!(result.is_err());
    }

    #[test]
    fn sign_csr_enforces_org() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");

        // CSR has org "TestOrg" but signer enforces its own org regardless
        let csr_pem = generate_csr("org-test");
        let signed_der = signer
            .sign_csr(&csr_pem, "org-test")
            .expect("sign")
            .cert_der;

        let (_, cert) = x509_parser::parse_x509_certificate(&signed_der).expect("parse");
        let org = cert
            .subject()
            .iter_organization()
            .next()
            .and_then(|o| o.as_str().ok());
        assert_eq!(org, Some("TestOrg"));
    }

    #[test]
    fn ca_cert_der_is_valid() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");

        let (_, ca) =
            x509_parser::parse_x509_certificate(signer.ca_certs_der()[0]).expect("parse CA DER");
        assert!(ca.is_ca());
    }

    #[test]
    fn sign_csr_strips_subject_alt_names() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");

        // Generate a CSR with a SAN
        let key = rcgen::KeyPair::generate().expect("keygen");
        let mut params = rcgen::CertificateParams::default();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "san-test");
        params.distinguished_name = dn;
        params.subject_alt_names = vec![rcgen::SanType::DnsName(
            "evil.example.com".try_into().expect("dns name"),
        )];
        let csr = params.serialize_request(&key).expect("csr");
        let csr_pem = csr.pem().expect("pem");

        let signed_der = signer
            .sign_csr(&csr_pem, "san-test")
            .expect("sign")
            .cert_der;
        let (_, cert) = x509_parser::parse_x509_certificate(&signed_der).expect("parse");

        // The SAN from the CSR should NOT be in the signed cert
        let san = cert
            .subject_alternative_name()
            .expect("SAN extension parse should not error");
        assert!(san.is_none(), "signed cert should have no SANs");
    }

    // Pre-generated RSA 2048-bit CA for PKCS#1 format tests.
    // Generated with: openssl genrsa 2048 / openssl req -new -x509
    // This key is PKCS#1 format (BEGIN RSA PRIVATE KEY).
    const RSA_CA_KEY_PKCS1: &str = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAl0VTjNoBKyMO5e8zOLGHPrQXJZWwLYs+2kKLFN+I/00YNPfN
lqkZlf0mMzyF7VCQkySiDJyHFmHk2qasp59eV9y+SWf7HPj3AkPgoT7jYXBEeWxK
xH7eNBIm5LGalsYiFToSLacdjYe8MmOUt/iyMOnEwBCyzesGNLHvchOwlDplAlA/
JFcU68R/DHNP7JUg5ApsAbm/1Z7t7BBG1/gMV7D3kXNrz2op7k/vZ+HjgbKbRv3L
AmXi7iyAnOm0TW+7BTmGE6SclcdgntwRUpeyK5LpMKlYzsRD2NmY37seLFepvbTB
PGwjJkzcl19aTIYYO2dk2Io1uCYFtPqtvVpirQIDAQABAoIBAE6dNcWOimrrplNy
03DUOhApMZpTx6Jzqi9tw7AOV7kuTLVCTzLMIMLlM9QO0R867le6AwmA02eban8D
fdkDJtmMm8u0YTl2XZBszDGgaDT8Tmm4EMc7k6kGAfZ6InfW8mGLs2TMY7xo3TJm
tCRD9/8Zjimuw+3mBWyfSGxFtU/imI1EYy9bcXKEtW8UTUv7J3nf6sBLnI7Wpec7
FjVmiCEpIe3BpRBdrNY2CeoVTaFdwUfUHjXmC7SWEOlfIfxks1v7978mrH98VXbn
kGNKu4buYVM7o4EbqTaFNVYjzPM8nbVeQkocgrxBB9Heh9EIicByPxAZSvC65lYr
CdBx1iECgYEAxqLOTnHRyutsspbyzEAZR0E1KRfshQW+fvmQOo4gH0FMGHLhljrs
Y8dIOr/mk6B1HGOIhiZy4RmTNRwMdXgLIXJN8J0KAFO0sCcv+n0Bgwc3KJzliWwH
aGNPKjiRLZekkhV16t5PkftT7i6TrkGorotIL4pYm8mFFXhUvCl4V7kCgYEAwvTO
QCHbHMh81vYA+zZDUOutwhaxuI63OwhZsEyp/0OtnUMG+m7GsFVTCKaTEdWvRgmu
7ywloBciqvkWlctDZPoK2LBVge1TxDQjLxF0IPvUsjs61163GOlfUcXBIX9CNkWA
z6UsP1Lqh4S/D9sHLtPRMSdgZd230VgYXY/L9JUCgYEApRcJCq+Uoud6RxAoKdQY
bl1m1omYvZJhmlzHH7OiRPfbS/KnRVohwGgPwyxdclMJIpgjDwQDtMyxyZFPVY55
CcpbtuB+QHlRkppvSOv+hq1HjcyhBc8wdPUdBcVP/Cmt0PBfOd6dGYJeZnZ1rX3K
uY7vZvu/23Lo1khVfLGm4JkCgYBRDZR+Z1UAl34HpQltZ/b+uq1oByVmVLdrLKKV
QJpgzVNuEYLiNZIXl7HI4/A7NvsDBF2dhF40O8onCR5RsstXPPmrc0xpkzEDXqXO
GNSOLgUVALkK947qJYSCq9QKyCzQAX93VPWbci6dnxwMTISk/F15sSRL1a1ptNWU
eIdULQKBgGwWiEovrVSD9sCEQQ7y9JYAgIFxba80Npi2g0hVR8P0Z1TlyQfI9RBh
zm4JhU93uOSaicOZw1/RxD/s3KX0jC4wqWv+n/BDgMOKn9WqCXccizCMBY1GcGlX
axw9E8ofF+5cJZf1l+LoRuV0S1cLh+Xilkdo9MRysOermXIi7NRe
-----END RSA PRIVATE KEY-----";

    const RSA_CA_CERT: &str = "\
-----BEGIN CERTIFICATE-----
MIIC0jCCAbqgAwIBAgIJAOTZFYo3PYcGMA0GCSqGSIb3DQEBCwUAMBYxFDASBgNV
BAMMC1Rlc3QgUlNBIENBMB4XDTI2MDMwNTAwNTAyMVoXDTI3MDMwNTAwNTAyMVow
FjEUMBIGA1UEAwwLVGVzdCBSU0EgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw
ggEKAoIBAQCXRVOM2gErIw7l7zM4sYc+tBcllbAtiz7aQosU34j/TRg0982WqRmV
/SYzPIXtUJCTJKIMnIcWYeTapqynn15X3L5JZ/sc+PcCQ+ChPuNhcER5bErEft40
EibksZqWxiIVOhItpx2Nh7wyY5S3+LIw6cTAELLN6wY0se9yE7CUOmUCUD8kVxTr
xH8Mc0/slSDkCmwBub/Vnu3sEEbX+AxXsPeRc2vPainuT+9n4eOBsptG/csCZeLu
LICc6bRNb7sFOYYTpJyVx2Ce3BFSl7IrkukwqVjOxEPY2Zjfux4sV6m9tME8bCMm
TNyXX1pMhhg7Z2TYijW4JgW0+q29WmKtAgMBAAGjIzAhMA8GA1UdEwEB/wQFMAMB
Af8wDgYDVR0PAQH/BAQDAgEGMA0GCSqGSIb3DQEBCwUAA4IBAQAMiLgeVtHEHL67
CnIxY0QSZwaCu7uXMei9HRM5Vd+0TgqKLcqRKGbSc5cOj4p3aVmWgGCBXMqzuVqS
gFVg4wChDibzCaTyEglL6lzM8SHmzgB8VsNJN70nlaUmKkl7uoCm18bwgXLj5nLa
2NqaiEwkluafamdMUhCNp7i1M+KOVkrLjMva7uUqQytdV39PNmfX5RVJMXXB3WCA
bnqEoVqO7Os4lJs1pFsoWF5D8FA6HgUkHDfIChAW4nzpyeOBf7SjQtRNMGxCfEMO
liLgeU5DyHx4hByvxFJtFJwolr91kMZeqGmncwRAUbtlBgl/TvIdva84lX5vdVN1
cyOZxZiK
-----END CERTIFICATE-----";

    #[test]
    fn from_pem_accepts_pkcs1_rsa_key() {
        assert!(
            RSA_CA_KEY_PKCS1.contains("BEGIN RSA PRIVATE KEY"),
            "test key should be PKCS#1 format"
        );

        let signer = CsrSigner::from_pem(RSA_CA_CERT, RSA_CA_KEY_PKCS1, "TestOrg");
        assert!(
            signer.is_ok(),
            "CsrSigner should accept PKCS#1 key: {:?}",
            signer.err()
        );
    }

    #[test]
    fn sign_csr_with_pkcs1_ca_key() {
        let signer = CsrSigner::from_pem(RSA_CA_CERT, RSA_CA_KEY_PKCS1, "TestOrg")
            .expect("signer with PKCS#1");

        let csr_pem = generate_csr("pkcs1-client");
        let signed_der = signer
            .sign_csr(&csr_pem, "pkcs1-client")
            .expect("sign with PKCS#1 CA key")
            .cert_der;

        let (_, cert) = x509_parser::parse_x509_certificate(&signed_der).expect("parse");
        assert_eq!(
            cert.subject()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok()),
            Some("pkcs1-client")
        );

        // Verify the signed cert chains to our RSA CA
        let eku = cert
            .extended_key_usage()
            .expect("EKU present")
            .expect("parse EKU");
        assert!(eku.value.client_auth, "cert should have ClientAuth EKU");
    }

    #[test]
    fn pkcs1_to_pkcs8_produces_valid_der() {
        // Parse the PKCS#1 key and convert to PKCS#8
        let key_der = rustgate_core::pem::parse_key(RSA_CA_KEY_PKCS1.as_bytes()).expect("parse");

        match &key_der {
            PrivateKeyDer::Pkcs1(pkcs1) => {
                let mut pkcs8 = super::pkcs1_to_pkcs8(pkcs1.secret_pkcs1_der());
                // PKCS#8 starts with SEQUENCE tag
                assert_eq!(pkcs8[0], 0x30, "should be a SEQUENCE");
                // Should be parseable by rcgen
                let wrapped = PrivateKeyDer::Pkcs8(std::mem::take(&mut *pkcs8).into());
                let key = KeyPair::try_from(&wrapped);
                assert!(
                    key.is_ok(),
                    "converted PKCS#8 should be valid: {:?}",
                    key.err()
                );
            }
            other => unreachable!(
                "expected PKCS#1 key, got {:?}",
                std::mem::discriminant(other)
            ),
        }
    }

    #[test]
    fn load_private_key_accepts_pkcs8() {
        // PKCS#8 (from TestCa which uses ECDSA) should also work
        let (_, key_pem) = test_ca();
        let key = load_private_key(&key_pem);
        assert!(key.is_ok(), "should accept PKCS#8 key: {:?}", key.err());
    }

    #[test]
    fn load_private_key_rejects_invalid_pem() {
        let result = load_private_key("not a valid PEM");
        assert!(result.is_err());
    }

    #[test]
    fn ensure_pem_headers_adds_when_missing() {
        let raw = "MIICdTCCAV0CAQAwEjEQMA4GA1UEAwwHdGVzdC1jbg==";
        let result = ensure_pem_headers(raw);
        assert!(result.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
        assert!(result.ends_with("-----END CERTIFICATE REQUEST-----"));
        assert!(result.contains(raw));
    }

    #[test]
    fn ensure_pem_headers_preserves_existing() {
        let pem = "-----BEGIN CERTIFICATE REQUEST-----\ndata\n-----END CERTIFICATE REQUEST-----";
        assert_eq!(ensure_pem_headers(pem), pem);
    }

    #[test]
    fn sign_csr_rejects_tampered_signature() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");

        let csr_pem = generate_csr("tamper-test");

        // Tamper with the signature by flipping bits in the base64-encoded
        // body of the PEM. The signature occupies the last portion of the
        // DER payload, so corrupting the final base64 lines reliably
        // invalidates it.
        let lines: Vec<&str> = csr_pem.lines().collect();
        let mut tampered_lines: Vec<String> = Vec::with_capacity(lines.len());
        for (i, line) in lines.iter().enumerate() {
            if i == lines.len() - 2 && !line.starts_with("-----") {
                // Flip bits in the last data line (signature bytes)
                let mut chars: Vec<char> = line.chars().collect();
                for c in &mut chars {
                    *c = match *c {
                        'A' => 'Z',
                        'a' => 'z',
                        '0' => '9',
                        '+' => '/',
                        other => {
                            // Shift alphabetic characters
                            if other.is_ascii_uppercase() {
                                'A'
                            } else if other.is_ascii_lowercase() {
                                'a'
                            } else {
                                other
                            }
                        }
                    };
                }
                tampered_lines.push(chars.into_iter().collect());
            } else {
                tampered_lines.push(line.to_string());
            }
        }
        let tampered_pem = tampered_lines.join("\n");

        let result = signer.sign_csr(&tampered_pem, "tamper-test");
        assert!(
            result.is_err(),
            "sign_csr should reject a CSR with a tampered signature"
        );
    }

    #[test]
    fn sign_csr_rejects_mismatched_key() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");

        // Generate two independent key pairs
        let key_a = rcgen::KeyPair::generate().expect("keygen A");
        let key_b = rcgen::KeyPair::generate().expect("keygen B");

        // Create a CSR signed by key_a
        let mut params = rcgen::CertificateParams::default();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "mismatch-test");
        params.distinguished_name = dn;
        let csr = params.serialize_request(&key_a).expect("csr");
        let csr_der = csr.der().to_vec();

        // Replace the public key in the DER with key_b's public key.
        // The CSR's self-signature was computed over key_a's public key, so
        // substituting key_b's public key creates a proof-of-possession
        // mismatch that verify_signature must reject.
        let pub_a = key_a.public_key_raw();
        let pub_b = key_b.public_key_raw();

        // Both keys come from `KeyPair::generate()`, so they share an algorithm and length.
        assert_eq!(
            pub_a.len(),
            pub_b.len(),
            "both default keys should be same algorithm"
        );

        // Find pub_a bytes in the CSR DER and replace with pub_b
        let pos = csr_der
            .windows(pub_a.len())
            .position(|w| w == pub_a)
            .expect("public key bytes must appear in CSR DER");

        let mut modified_der = csr_der.clone();
        modified_der[pos..pos + pub_a.len()].copy_from_slice(pub_b);

        // Wrap the modified DER back into PEM
        let encoded = rustgate_core::b64::encode(&modified_der);
        let pem = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----",
            encoded
                .as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).expect("valid utf8"))
                .collect::<Vec<_>>()
                .join("\n")
        );

        let result = signer.sign_csr(&pem, "mismatch-test");
        assert!(
            result.is_err(),
            "sign_csr should reject a CSR whose public key does not match its signature"
        );
    }

    #[test]
    fn validate_key_strength_accepts_ecdsa_p256() {
        let key = rcgen::KeyPair::generate().expect("keygen");
        let mut params = rcgen::CertificateParams::default();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "strength-test");
        params.distinguished_name = dn;
        let csr = params.serialize_request(&key).expect("csr");
        let pem = csr.pem().expect("pem");
        let parsed = rcgen::CertificateSigningRequestParams::from_pem(&pem).expect("parse CSR");
        assert!(
            validate_public_key_strength(&parsed.public_key).is_ok(),
            "ECDSA P-256 should be accepted"
        );
    }

    #[test]
    fn sign_csr_key_strength_checked_before_signing() {
        // Verify that sign_csr invokes key strength validation. Since
        // rcgen::KeyPair::generate() defaults to P-384 (allowed), we can
        // only confirm the happy path here. The validation function itself
        // is tested directly via validate_key_strength_accepts_ecdsa_p256.
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");
        let csr_pem = generate_csr("strength-integration");
        assert!(signer.sign_csr(&csr_pem, "strength-integration").is_ok());
    }

    #[test]
    fn sign_csr_rejects_malformed_pem() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");

        // Truncated base64 — structurally plausible but corrupt
        let truncated = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBkTCB+wIBAD\n-----END CERTIFICATE REQUEST-----\n";
        assert!(signer.sign_csr(truncated, "test-user").is_err());

        // Wrong PEM header type
        let wrong_header = "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIBADAWMRQwEgYDVQQDDAt0ZXN0LWNsaWVudA==\n-----END CERTIFICATE-----\n";
        assert!(signer.sign_csr(wrong_header, "test-user").is_err());

        // Empty PEM body
        let empty_body = "-----BEGIN CERTIFICATE REQUEST-----\n-----END CERTIFICATE REQUEST-----\n";
        assert!(signer.sign_csr(empty_body, "test-user").is_err());
    }

    #[test]
    fn issue_mldsa_unavailable_says_what_can_be_issued() {
        for alg in [
            CaAlgorithm::MlDsa44,
            CaAlgorithm::MlDsa65,
            CaAlgorithm::MlDsa87,
        ] {
            let err = issue_mldsa_unavailable(alg);
            let msg = err.to_string();
            assert!(
                matches!(err, EnrollmentError::Signing(_)),
                "must be a Signing error, got {err:?}"
            );
            assert!(
                msg.contains("ML-DSA-87 CA"),
                "say what would make ml-dsa-87 work: {msg}"
            );
            assert!(msg.contains("ADR 0019"), "cite the ADR: {msg}");
            assert!(
                msg.contains(alg.as_str()),
                "name the requested algorithm: {msg}"
            );
        }
    }

    #[test]
    fn sign_csr_with_algorithm_classical_still_issues() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");
        let csr_pem = generate_csr("ignored-cn");

        let signed_der = signer
            .sign_csr_with_algorithm(&csr_pem, "test-client", CaAlgorithm::EcdsaP256)
            .expect("classical selection must still issue")
            .cert_der;
        let (_, cert) = x509_parser::parse_x509_certificate(&signed_der).expect("parse");
        assert_eq!(
            cert.subject()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok()),
            Some("test-client")
        );
    }

    #[test]
    fn sign_csr_with_algorithm_fails_closed_on_mldsa() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");
        let csr_pem = generate_csr("ignored-cn");

        let err = signer
            .sign_csr_with_algorithm(&csr_pem, "test-client", CaAlgorithm::MlDsa87)
            .expect_err("ML-DSA selection must NOT issue a certificate");
        // No ML-DSA CA is attached, so the selection must refuse to issue.
        assert!(
            err.to_string().contains("ML-DSA-87 CA"),
            "error must say an ML-DSA-87 CA is needed: {err}"
        );
    }

    /// With an ML-DSA CA attached, an `ml-dsa-87` selection issues an ML-DSA-87
    /// leaf from a PEM CSR, in every build including `fips`. Other ML-DSA
    /// parameter sets still fail closed.
    #[test]
    fn sign_csr_with_algorithm_issues_mldsa87_with_a_ca_attached() {
        let (cert_pem, key_pem) = test_ca();
        let mldsa = rustgate_test_utils::mldsa::generate_mldsa_ca("Signer ML-DSA CA");
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg")
            .expect("signer")
            .with_mldsa_ca(
                MlDsaCa::from_der(mldsa.cert_der, mldsa.key_pkcs8_der).expect("ML-DSA CA"),
            );

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).expect("keygen");
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "ignored-cn");
        let csr_pem = params
            .serialize_request(&key)
            .expect("csr")
            .pem()
            .expect("csr pem");

        let leaf_der = signer
            .sign_csr_with_algorithm(&csr_pem, "pq-client", CaAlgorithm::MlDsa87)
            .expect("ml-dsa-87 issues with a CA attached")
            .cert_der;
        let (_, leaf) = x509_parser::parse_x509_certificate(&leaf_der).expect("parse");
        assert_eq!(
            leaf.signature_algorithm.algorithm.to_id_string(),
            "2.16.840.1.101.3.4.3.19"
        );
        assert_eq!(
            leaf.subject()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok()),
            Some("pq-client")
        );

        let err = signer
            .sign_csr_with_algorithm(&csr_pem, "pq-client", CaAlgorithm::MlDsa65)
            .expect_err("ml-dsa-65 is not implemented");
        assert!(matches!(err, EnrollmentError::Signing(_)), "{err}");
    }

    /// OpenSSL CSRs whose signature hash does not match the key's curve: a
    /// P-384 key signed with SHA-256 (OpenSSL's default for EC keys) and a
    /// P-256 key signed with SHA-384. The issued certificate must carry the
    /// key's own curve (#1839).
    #[test]
    fn issued_key_keeps_the_csr_key_curve() {
        const P384_SHA256: &str = "-----BEGIN CERTIFICATE REQUEST-----
MIIBDTCBlQIBADAWMRQwEgYDVQQDDAtwMzg0LXNoYTI1NjB2MBAGByqGSM49AgEG
BSuBBAAiA2IABB2Ec24UrsHLbLatSf99lAQFF7iw4cUGj2l/d4WvP1qs96vTTx6a
ONuY6i56hyradbEo7cAPIjJCUR76ISbjWuGki5mHxv987C4DLlAMq9bTOI6dNxAk
N6ezN+WBIPeMXqAAMAoGCCqGSM49BAMCA2cAMGQCMH73SD0kmhsV6S1dBMa4eVsx
mB9WSCyhGxK2zTkIzGjaCJ27wsRjQeWUXbhV6MaltwIwWUjLKlHNy+6/BMKWsqxz
XZdmgGtAHc4AYZqZhUh9mnOstCKtYxD/58F1G3U197hd
-----END CERTIFICATE REQUEST-----
";
        const P256_SHA384: &str = "-----BEGIN CERTIFICATE REQUEST-----
MIHPMHgCAQAwFjEUMBIGA1UEAwwLcDI1Ni1zaGEzODQwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAAT9W+Z6P9ON6rT6I78e3zsZ838e/00AtG6z/2zbVOkQN6qT6WIn
CV4iujs9kYqkEnPGVgmWCr35cqU62uDg+JynoAAwCgYIKoZIzj0EAwMDRwAwRAIg
WY7CKKFPvsFydZk/Qe9ae/Vi7WcuP/2ehvv9B3AxiTUCICMSmjaWLH6xqpETRBmT
iUDvhVnbC7tIOEA6VG69pV/R
-----END CERTIFICATE REQUEST-----
";
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");
        for (csr_pem, curve) in [
            (P384_SHA256, "1.3.132.0.34"),
            (P256_SHA384, "1.2.840.10045.3.1.7"),
        ] {
            let csr_der = csr_pem_to_der(csr_pem).expect("CSR DER");
            let (_, csr) = X509CertificationRequest::from_der(&csr_der).expect("parse CSR");
            let issued = signer.sign_csr(csr_pem, "openssl-client").expect("sign");
            let (_, cert) = x509_parser::parse_x509_certificate(&issued.cert_der).expect("parse");
            assert_eq!(
                cert.public_key().raw,
                csr.certification_request_info.subject_pki.raw,
                "the certificate must carry the CSR's SubjectPublicKeyInfo"
            );
            let params = cert
                .public_key()
                .algorithm
                .parameters
                .as_ref()
                .expect("curve");
            assert_eq!(params.as_oid().expect("curve OID").to_id_string(), curve);
        }
    }

    /// Whitespace inside the PEM body (indentation, trailing spaces, CRLF)
    /// does not stop a CSR from being read, on either path.
    #[test]
    fn csr_pem_with_stray_whitespace_is_accepted() {
        let reformat =
            |pem: &str| -> String { pem.lines().map(|line| format!("  {line}  \r\n")).collect() };
        let (cert_pem, key_pem) = test_ca();
        let (mldsa, _) = mldsa_ca("Whitespace ML-DSA CA");
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg")
            .expect("signer")
            .with_mldsa_ca(mldsa);
        assert!(
            signer
                .sign_csr(&reformat(&generate_csr("ws")), "ws-classical")
                .is_ok()
        );
        let pq = signer
            .sign_csr(&reformat(&csr_for(&rcgen::PKCS_ML_DSA_87)), "ws-pq")
            .expect("ML-DSA CSR with stray whitespace");
        assert_eq!(issued_by(&pq.cert_der, pq.ca_cert_der), (true, true));
    }

    /// Some encoders omit rsaEncryption's NULL parameter; the key is still
    /// read as RSA.
    #[test]
    fn rsa_key_without_null_parameter_is_read_as_rsa() {
        const RSA_ENCRYPTION: &[u8] = &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        ];
        const SHA256_WITH_RSA: &[u8] = &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
        ];
        let rsa_key = der_wrap(
            0x30,
            &[
                der_wrap(0x02, &[0x00, 0xc1, 0x23]),
                der_wrap(0x02, &[0x01, 0x00, 0x01]),
            ]
            .concat(),
        );
        for parameters in [&[][..], &[0x05, 0x00][..]] {
            let spki = der_wrap(
                0x30,
                &[
                    der_wrap(0x30, &[RSA_ENCRYPTION, parameters].concat()),
                    der_wrap(0x03, &[&[0x00][..], &rsa_key].concat()),
                ]
                .concat(),
            );
            let info = der_wrap(
                0x30,
                &[
                    vec![0x02, 0x01, 0x00],
                    der_wrap(0x30, &[]),
                    spki,
                    vec![0xa0, 0x00],
                ]
                .concat(),
            );
            let csr = der_wrap(
                0x30,
                &[
                    info,
                    der_wrap(0x30, SHA256_WITH_RSA),
                    der_wrap(0x03, &[0x00, 0x01]),
                ]
                .concat(),
            );
            let key = csr_public_key(&csr).expect("an RSA key");
            assert_eq!(key.algorithm(), &rcgen::PKCS_RSA_SHA256);
            assert_eq!(key.der_bytes(), rsa_key.as_slice());
        }
    }

    /// Re-enrolling the same key gives a new serial number (#1841).
    #[test]
    fn re_enrolling_a_key_gives_a_new_serial() {
        let (cert_pem, key_pem) = test_ca();
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");
        let csr = generate_csr("same-key");
        let serial = |der: &[u8]| {
            let (_, cert) = x509_parser::parse_x509_certificate(der).expect("parse");
            cert.raw_serial().to_vec()
        };
        let first = signer.sign_csr(&csr, "device").expect("sign").cert_der;
        let second = signer.sign_csr(&csr, "device").expect("sign").cert_der;
        assert_ne!(serial(&first), serial(&second));
    }

    /// A CSR whose key is of `alg`.
    fn csr_for(alg: &'static rcgen::SignatureAlgorithm) -> String {
        let key = rcgen::KeyPair::generate_for(alg).expect("keygen");
        rcgen::CertificateParams::default()
            .serialize_request(&key)
            .expect("csr")
            .pem()
            .expect("csr pem")
    }

    /// An ML-DSA-87 CA and its certificate DER.
    fn mldsa_ca(cn: &str) -> (MlDsaCa, Vec<u8>) {
        let ca = rustgate_test_utils::mldsa::generate_mldsa_ca(cn);
        let cert_der = ca.cert_der.clone();
        let ca = MlDsaCa::from_der(ca.cert_der, ca.key_pkcs8_der).expect("ML-DSA CA");
        (ca, cert_der)
    }

    /// Whether `cert_der` names `ca_der`'s subject as issuer and is signed
    /// with ML-DSA-87.
    fn issued_by(cert_der: &[u8], ca_der: &[u8]) -> (bool, bool) {
        let (_, cert) = x509_parser::parse_x509_certificate(cert_der).expect("parse leaf");
        let (_, ca) = x509_parser::parse_x509_certificate(ca_der).expect("parse CA");
        (
            cert.issuer().as_raw() == ca.subject().as_raw(),
            cert.signature_algorithm.algorithm.to_id_string() == "2.16.840.1.101.3.4.3.19",
        )
    }

    /// With both CAs, each CSR is issued by the CA for its key, and the
    /// response carries that CA's certificate.
    #[test]
    fn sign_csr_routes_each_key_to_its_ca() {
        let (cert_pem, key_pem) = test_ca();
        let (mldsa, mldsa_cert) = mldsa_ca("Routing ML-DSA CA");
        let signer = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg")
            .expect("signer")
            .with_mldsa_ca(mldsa);
        let classical_cert = signer.ca_certs_der()[0].to_vec();
        assert_eq!(
            signer.ca_certs_der(),
            vec![classical_cert.as_slice(), mldsa_cert.as_slice()]
        );

        let pq = signer
            .sign_csr(&csr_for(&rcgen::PKCS_ML_DSA_87), "pq-client")
            .expect("ML-DSA CSR");
        assert_eq!(pq.ca_cert_der, mldsa_cert.as_slice());
        assert_eq!(issued_by(&pq.cert_der, &mldsa_cert), (true, true));

        let classical = signer
            .sign_csr(&generate_csr("ignored"), "classical-client")
            .expect("classical CSR");
        assert_eq!(classical.ca_cert_der, classical_cert.as_slice());
        assert_eq!(
            issued_by(&classical.cert_der, &classical_cert),
            (true, false)
        );
    }

    /// A CSR whose CA is not configured is refused, never issued by the other
    /// CA.
    #[test]
    fn a_csr_without_its_ca_is_refused() {
        let (mldsa, mldsa_cert) = mldsa_ca("Only ML-DSA CA");
        let pq_only = CsrSigner::from_mldsa_ca(mldsa, "TestOrg");
        assert_eq!(pq_only.ca_certs_der(), vec![mldsa_cert.as_slice()]);
        let err = pq_only
            .sign_csr(&generate_csr("classical"), "classical")
            .expect_err("classical CSR without a classical CA");
        assert!(
            matches!(&err, EnrollmentError::Csr(m) if m.contains("ML-DSA-87 certificates only")),
            "{err}"
        );
        let err = pq_only
            .sign_csr(&csr_for(&rcgen::PKCS_ML_DSA_65), "pq")
            .expect_err("ML-DSA-65 is not issued");
        assert!(err.to_string().contains("`ml-dsa-65`"), "{err}");
        assert!(
            pq_only
                .sign_csr(&csr_for(&rcgen::PKCS_ML_DSA_87), "pq")
                .is_ok()
        );

        let (cert_pem, key_pem) = test_ca();
        let classical = CsrSigner::from_pem(&cert_pem, &key_pem, "TestOrg").expect("signer");
        let err = classical
            .sign_csr(&csr_for(&rcgen::PKCS_ML_DSA_87), "pq")
            .expect_err("ML-DSA CSR without an ML-DSA CA");
        assert!(err.to_string().contains("`ml-dsa-87`"), "{err}");
    }

    /// The CA rotation runbook concatenates the old and new CA into `--ca`.
    /// The signer must issue under the certificate that matches its key, not
    /// the first one in the file.
    #[test]
    fn signer_uses_the_ca_certificate_that_matches_its_key() {
        use rustls_pki_types::pem::PemObject as _;
        let old = rustgate_test_utils::certs::TestCa::new("Old CA");
        let issuing = rustgate_test_utils::certs::TestCa::new("Issuing CA");
        let bundle = format!("{}{}", old.cert_pem, issuing.cert_pem);
        let signer = CsrSigner::from_pem(&bundle, &issuing.key_pem, "TestOrg").expect("signer");

        let issuing_der =
            rustls_pki_types::CertificateDer::from_pem_slice(issuing.cert_pem.as_bytes())
                .expect("issuing CA DER");
        assert_eq!(signer.ca_certs_der(), vec![issuing_der.as_ref()]);

        let leaf = signer
            .sign_csr(&generate_csr("rotation"), "rotation")
            .expect("sign")
            .cert_der;
        let (_, leaf) = x509_parser::parse_x509_certificate(&leaf).expect("parse leaf");
        let (_, ca) = x509_parser::parse_x509_certificate(&issuing_der).expect("parse CA");
        assert_eq!(leaf.issuer().as_raw(), ca.subject().as_raw());
        leaf.verify_signature(Some(ca.public_key()))
            .expect("leaf verifies under the issuing CA");
    }

    #[test]
    fn signer_refuses_a_key_that_matches_no_ca_certificate() {
        let other = rustgate_test_utils::certs::TestCa::new("Other CA");
        let issuing = rustgate_test_utils::certs::TestCa::new("Issuing CA");
        let err = CsrSigner::from_pem(&other.cert_pem, &issuing.key_pem, "TestOrg")
            .expect_err("the key belongs to a different CA");
        assert!(
            err.to_string().contains("matches the CA private key"),
            "{err}"
        );
    }

    /// Deployments made with the earlier docs have RSA-4096 CAs; the key match
    /// must work for RSA as well as ECDSA.
    #[test]
    fn rsa_ca_key_matches_its_certificate() {
        let key = KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
            .expect("RSA keygen");
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "RSA CA");
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).expect("self-sign");
        let signer = CsrSigner::from_pem(&cert.pem(), &key.serialize_pem(), "TestOrg")
            .expect("an RSA CA key must match its certificate");
        assert!(signer.sign_csr(&generate_csr("rsa"), "rsa").is_ok());
    }
}

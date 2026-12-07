// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Pure ML-DSA-87 X.509 certificate and CRL issuance (RFC 9881).
//!
//! Certificates and CRLs are built by `rcgen`, the same engine as the
//! classical path in [`crate::signing`] and [`crate::revocation`], and signed
//! by aws-lc-rs, the library that also verifies ML-DSA in TLS and that runs
//! inside the FIPS module on `fips` builds. rcgen 0.14 can sign with ML-DSA
//! but cannot load an existing ML-DSA private key or parse an ML-DSA public
//! key, so this module supplies both: an rcgen signing key backed by an
//! aws-lc-rs [`PqdsaKeyPair`], and a public-key wrapper for the key a CSR
//! carries. The CSR's proof-of-possession is checked with aws-lc-rs directly,
//! because x509-parser cannot verify ML-DSA signatures.
//!
//! # Scope — pure ML-DSA-87, not composite
//!
//! This delivers **pure** ML-DSA-87 issuance under the RFC 9881 OID
//! `2.16.840.1.101.3.4.3.19` (parameters absent). The Composite ML-DSA +
//! ECDSA hybrid path that ADR 0019 targets for the CNSA 2.0 transition
//! window is not implemented; see [`crate::ca_algorithm`]. Selecting an
//! ML-DSA algorithm without an [`MlDsaCa`] configured on the signer still
//! fails closed ([`crate::signing::issue_mldsa_unavailable`]).
//!
//! # Security posture
//!
//! - The subject Common Name is taken from the **authenticated username**,
//!   never from the CSR subject — mirroring the allowlist hardening in
//!   [`crate::signing::CsrSigner::sign_csr`]. The CSR contributes only its
//!   ML-DSA public key, and only after its proof-of-possession self-signature
//!   verifies ([`MlDsaCa::verify_csr_pop`]).
//! - Issued leaves carry BasicConstraints `CA:FALSE`, KeyUsage
//!   `digitalSignature`, ExtKeyUsage `clientAuth`, subject and authority key
//!   identifiers — no SANs, no custom extensions — and a random serial number.
//! - [`MlDsaCa::from_der`] refuses a CA certificate that is not exactly one
//!   DER certificate, is not a CA (BasicConstraints), has a public key that is
//!   not the CA private key's, has a KeyUsage that does not allow signing
//!   certificates and CRLs, or has a subject rcgen cannot reproduce exactly as
//!   an issuer name. A bad CA fails at load instead of issuing certificates or
//!   CRLs no client can use. Leaves and CRLs carry the CA certificate's own
//!   key identifier.
//! - The CA private key lives in an aws-lc-rs [`PqdsaKeyPair`]; the PKCS#8
//!   bytes it was parsed from are wiped once parsing is done.

use std::fmt;
use std::time::SystemTime;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use rcgen::{
    CertificateParams, CertificateRevocationListParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyUsagePurpose, PublicKeyData,
    RevocationReason, RevokedCertParams, SerialNumber, SignatureAlgorithm, SigningKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use time::OffsetDateTime;
use x509_parser::asn1_rs::{Oid, oid};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer;
use x509_parser::x509::AlgorithmIdentifier;
use zeroize::Zeroizing;

use crate::error::EnrollmentError;

/// id-ml-dsa-87 (RFC 9881 / NIST CSOR).
const ML_DSA_87_OID: Oid<'static> = oid!(2.16.840.1.101.3.4.3.19);

/// Leaf certificate validity window, matching the classical path.
const LEAF_VALIDITY: time::Duration = time::Duration::days(365);
/// Backdate `notBefore` to tolerate client/server clock skew, matching the
/// classical path.
const CLOCK_SKEW_BACKDATE: time::Duration = time::Duration::minutes(5);

/// A revoked-certificate entry for [`MlDsaCa::issue_crl`].
#[derive(Debug, Clone)]
pub struct MlDsaRevokedCert {
    /// Big-endian serial-number magnitude bytes.
    pub serial: Vec<u8>,
    /// When the certificate was revoked.
    pub revocation_time: SystemTime,
    /// Optional RFC 5280 reason code. `None` omits the reason-code entry
    /// extension.
    pub reason: Option<RevocationReason>,
}

/// An aws-lc-rs ML-DSA-87 key pair, usable as an rcgen signing key.
struct MlDsaSigningKey(PqdsaKeyPair);

impl PublicKeyData for MlDsaSigningKey {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_87
    }
}

impl SigningKey for MlDsaSigningKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        // aws-lc-rs signs pure ML-DSA with an empty context string, which is
        // what RFC 9881 requires for X.509 signatures.
        let mut signature = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let len = self
            .0
            .sign(msg, &mut signature)
            .map_err(|_| rcgen::Error::RingUnspecified)?;
        signature.truncate(len);
        Ok(signature)
    }
}

/// A subject's raw ML-DSA-87 public key, as rcgen public-key data.
struct MlDsaPublicKey<'a>(&'a [u8]);

impl PublicKeyData for MlDsaPublicKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_87
    }
}

/// A pure ML-DSA-87 issuing CA: the CA certificate DER plus the signing key
/// needed to issue leaves and CRLs.
pub struct MlDsaCa {
    /// The CA certificate as DER (returned verbatim to enrolling clients).
    ca_cert_der: Vec<u8>,
    /// rcgen issuer built from the CA certificate, signing with the CA key.
    issuer: Issuer<'static, MlDsaSigningKey>,
    /// Key identifier written into CRLs: the CA certificate's own subject key
    /// identifier when it has one. rcgen otherwise derives a fresh SHA-256
    /// identifier, which would not match a CA made by OpenSSL (SHA-1), and
    /// relying parties that match a CRL to its CA by key identifier would
    /// reject the CRL.
    crl_key_id: KeyIdMethod,
}

impl fmt::Debug for MlDsaCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaCa")
            .field("ca_cert_der_len", &self.ca_cert_der.len())
            .field("signing_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl MlDsaCa {
    /// Construct an issuing CA from its certificate DER and its ML-DSA-87
    /// private key as PKCS#8 DER.
    ///
    /// Any PKCS#8 encoding of the private key is accepted (seed, expanded, or
    /// both), so a key made with `openssl genpkey -algorithm ML-DSA-87` loads
    /// once converted from PEM to DER. The key bytes are wiped once parsed.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::Config`] if the key is not an ML-DSA-87
    /// private key, the certificate does not parse (or has trailing data), is
    /// not a CA, has a public key that is not the private key's, has a
    /// KeyUsage that does not allow signing certificates and CRLs, or has a
    /// subject name that cannot be reproduced exactly as the issuer of what it
    /// signs.
    pub fn from_der(cert_der: Vec<u8>, key_pkcs8_der: Vec<u8>) -> Result<Self, EnrollmentError> {
        let key = parse_ca_key(&Zeroizing::new(key_pkcs8_der))?;
        Self::from_cert_and_key(cert_der, key)
    }

    /// Construct an issuing CA from a PEM certificate file and an ML-DSA-87
    /// private key in PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
    ///
    /// `ca_certs_pem` may hold several certificates, like the `--ca` trust
    /// bundle; the CA certificate is the one whose public key is the private
    /// key's. Loading it from the trust bundle means a server issuing these
    /// certificates also trusts them.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::Config`] if the key is not an ML-DSA-87
    /// PKCS#8 private key, no certificate in `ca_certs_pem` carries its public
    /// key, or that certificate fails the checks of [`Self::from_der`].
    pub fn from_pem(ca_certs_pem: &str, key_pem: &str) -> Result<Self, EnrollmentError> {
        let key_der = Zeroizing::new(rustgate_core::pem::parse_key(key_pem.as_bytes()).map_err(
            |e| EnrollmentError::Config(format!("failed to parse ML-DSA CA key PEM: {e}")),
        )?);
        let PrivateKeyDer::Pkcs8(pkcs8) = &*key_der else {
            return Err(EnrollmentError::Config(
                "ML-DSA CA key must be a PKCS#8 private key (-----BEGIN PRIVATE KEY-----)"
                    .to_string(),
            ));
        };
        let key = parse_ca_key(pkcs8.secret_pkcs8_der())?;
        let cert_der = crate::signing::ca_cert_for_key(
            ca_certs_pem,
            &MlDsaPublicKey(key.public_key().as_ref()),
        )?
        .to_vec();
        Self::from_cert_and_key(cert_der, key)
    }

    /// The checks and setup shared by [`Self::from_der`] and
    /// [`Self::from_pem`].
    fn from_cert_and_key(cert_der: Vec<u8>, key: PqdsaKeyPair) -> Result<Self, EnrollmentError> {
        let public_key = key.public_key().as_ref().to_vec();

        let (rest, cert) = x509_parser::parse_x509_certificate(&cert_der).map_err(|e| {
            EnrollmentError::Config(format!("failed to parse ML-DSA CA certificate: {e}"))
        })?;
        if !rest.is_empty() {
            // The DER is handed to enrolling clients verbatim, so it must be
            // exactly one certificate.
            return Err(EnrollmentError::Config(
                "trailing data after ML-DSA CA certificate".to_string(),
            ));
        }
        if !matches!(cert.basic_constraints(), Ok(Some(bc)) if bc.value.ca) {
            return Err(EnrollmentError::Config(
                "ML-DSA CA certificate is not a CA (BasicConstraints CA:TRUE is required)"
                    .to_string(),
            ));
        }
        let spki = cert.public_key();
        if !is_ml_dsa_87(&spki.algorithm) || spki.subject_public_key.data.as_ref() != public_key {
            return Err(EnrollmentError::Config(
                "ML-DSA CA certificate's public key does not match the ML-DSA-87 CA key"
                    .to_string(),
            ));
        }
        let crl_key_id = crate::revocation::ca_key_identifier(&cert);
        let subject = cert.subject().as_raw().to_vec();

        let issuer = Issuer::from_ca_cert_der(
            &CertificateDer::from(cert_der.as_slice()),
            MlDsaSigningKey(key),
        )
        .map_err(|e| EnrollmentError::Config(format!("failed to build ML-DSA CA issuer: {e}")))?;

        let usages = issuer.key_usages();
        if !usages.is_empty()
            && !(usages.contains(&KeyUsagePurpose::KeyCertSign)
                && usages.contains(&KeyUsagePurpose::CrlSign))
        {
            return Err(EnrollmentError::Config(
                "ML-DSA CA certificate's KeyUsage must allow keyCertSign and cRLSign".to_string(),
            ));
        }

        // rcgen rebuilds the issuer name from the CA subject and cannot
        // represent every name: a repeated attribute type such as two OUs
        // collapses to one. Encode the issuer name the same way into a
        // throwaway certificate and require it to be the CA subject byte for
        // byte, so whatever this CA issues chains to it. The probe is signed
        // with a throwaway key, never the CA key.
        let probe = probe_issuer_name(&cert_der)?;
        if probe != subject {
            return Err(EnrollmentError::Config(
                "ML-DSA CA certificate's subject cannot be reproduced exactly as the issuer of \
                 the certificates it signs (for example, it repeats an attribute type such as \
                 OU), so they would not chain to it"
                    .to_string(),
            ));
        }

        Ok(Self {
            ca_cert_der: cert_der,
            issuer,
            crl_key_id,
        })
    }

    /// The CA certificate DER, for inclusion in enrollment responses.
    #[must_use]
    pub fn ca_cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    /// Verify a PKCS#10 CSR's ML-DSA-87 proof-of-possession self-signature and
    /// return the raw ML-DSA public key bytes.
    ///
    /// Checks that both the subject public key and the request's signature are
    /// id-ml-dsa-87 with absent parameters, then verifies the signature over
    /// the encoded `CertificationRequestInfo` with the embedded public key. A
    /// tampered or mismatched signature is rejected.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::Csr`] for any parse failure, non-ML-DSA
    /// algorithm, malformed key, or failed proof-of-possession.
    pub fn verify_csr_pop(csr_der: &[u8]) -> Result<Vec<u8>, EnrollmentError> {
        let (rest, csr) = X509CertificationRequest::from_der(csr_der)
            .map_err(|e| EnrollmentError::Csr(format!("failed to parse ML-DSA CSR: {e}")))?;
        if !rest.is_empty() {
            return Err(EnrollmentError::Csr(
                "trailing data after ML-DSA CSR".to_string(),
            ));
        }

        let info = &csr.certification_request_info;
        if !is_ml_dsa_87(&info.subject_pki.algorithm) {
            return Err(EnrollmentError::Csr(format!(
                "CSR subject public key algorithm is `{}`, expected id-ml-dsa-87",
                info.subject_pki.algorithm.algorithm
            )));
        }
        if !is_ml_dsa_87(&csr.signature_algorithm) {
            return Err(EnrollmentError::Csr(format!(
                "CSR signature algorithm is `{}`, expected id-ml-dsa-87",
                csr.signature_algorithm.algorithm
            )));
        }

        let public_key = &info.subject_pki.subject_public_key;
        let expected_len = ML_DSA_87_SIGNING.public_key_len();
        if public_key.unused_bits != 0 || public_key.data.len() != expected_len {
            return Err(EnrollmentError::Csr(format!(
                "CSR public key is not a {expected_len}-byte ML-DSA-87 key"
            )));
        }
        if csr.signature_value.unused_bits != 0 {
            return Err(EnrollmentError::Csr(
                "CSR signature BIT STRING has unused bits".to_string(),
            ));
        }

        UnparsedPublicKey::new(&ML_DSA_87, public_key.data.as_ref())
            .verify(info.raw, csr.signature_value.data.as_ref())
            .map_err(|_| {
                EnrollmentError::Csr(
                    "CSR proof-of-possession signature verification failed".to_string(),
                )
            })?;

        Ok(public_key.data.to_vec())
    }

    /// Issue a leaf client certificate over the given raw ML-DSA-87 public key.
    ///
    /// The `subject_pubkey` is the raw ML-DSA public key (as returned by
    /// [`Self::verify_csr_pop`]); the SubjectPublicKeyInfo is rebuilt here
    /// rather than copied from the CSR. The Common Name is the authenticated
    /// `cn` (not the CSR subject) and the Organization is `org`.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::Csr`] for a wrong-length public key and
    /// [`EnrollmentError::Signing`] for any encoding or signing failure.
    pub fn issue_leaf(
        &self,
        subject_pubkey: &[u8],
        cn: &str,
        org: &str,
    ) -> Result<Vec<u8>, EnrollmentError> {
        let expected_len = ML_DSA_87_SIGNING.public_key_len();
        if subject_pubkey.len() != expected_len {
            return Err(EnrollmentError::Csr(format!(
                "subject public key is {} bytes, expected {expected_len} for ML-DSA-87",
                subject_pubkey.len()
            )));
        }

        // rcgen encodes each name attribute itself, so `,` or `=` in `cn` or
        // `org` cannot inject extra attributes.
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        dn.push(DnType::OrganizationName, org);

        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.serial_number = Some(random_serial()?);
        params.distinguished_name = dn;
        params.not_before = now - CLOCK_SKEW_BACKDATE;
        params.not_after = now + LEAF_VALIDITY;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        // RFC 5280 §4.2.1.1: carry the CA's key identifier so relying parties
        // can pick the right issuer, for example across a CA key rollover.
        params.use_authority_key_identifier_extension = true;

        let cert = params
            .signed_by(&MlDsaPublicKey(subject_pubkey), &self.issuer)
            .map_err(|e| {
                EnrollmentError::Signing(format!("failed to sign ML-DSA-87 certificate: {e}"))
            })?;
        Ok(cert.der().to_vec())
    }

    /// Issue an ML-DSA-87-signed X.509 CRL.
    ///
    /// Mirrors the classical [`crate::revocation::RevocationStore`] CRL: a
    /// `crlNumber` extension, `thisUpdate` / `nextUpdate`, and per-entry
    /// reason codes.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::Signing`] for any encoding or signing
    /// failure.
    pub fn issue_crl(
        &self,
        revoked: &[MlDsaRevokedCert],
        this_update: SystemTime,
        next_update: SystemTime,
        crl_number: u64,
    ) -> Result<Vec<u8>, EnrollmentError> {
        let revoked_certs = revoked
            .iter()
            .map(|entry| {
                Ok(RevokedCertParams {
                    serial_number: SerialNumber::from_slice(&entry.serial),
                    revocation_time: offset_date_time(entry.revocation_time)?,
                    reason_code: entry.reason,
                    invalidity_date: None,
                })
            })
            .collect::<Result<_, EnrollmentError>>()?;

        let params = CertificateRevocationListParams {
            this_update: offset_date_time(this_update)?,
            next_update: offset_date_time(next_update)?,
            crl_number: SerialNumber::from(crl_number),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: self.crl_key_id.clone(),
        };

        let crl = params
            .signed_by(&self.issuer)
            .map_err(|e| EnrollmentError::Signing(format!("failed to sign ML-DSA-87 CRL: {e}")))?;
        Ok(crl.der().to_vec())
    }
}

/// Convert a [`SystemTime`] for rcgen, returning an error rather than
/// panicking for a time an X.509 CRL cannot carry. `time` panics past year
/// 9999 in `From<SystemTime>`, and rcgen's encoder (yasna) panics for a year
/// outside 0..=9999.
fn offset_date_time(t: SystemTime) -> Result<OffsetDateTime, EnrollmentError> {
    let seconds = match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_secs()).ok(),
        Err(before) => i64::try_from(before.duration().as_secs()).ok().map(|s| -s),
    };
    seconds
        .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
        .filter(|dt| (0..=9999).contains(&dt.year()))
        .ok_or_else(|| EnrollmentError::Signing("CRL time is out of range".to_string()))
}

/// Parse an ML-DSA-87 CA private key from any PKCS#8 encoding.
fn parse_ca_key(key_pkcs8_der: &[u8]) -> Result<PqdsaKeyPair, EnrollmentError> {
    PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, key_pkcs8_der).map_err(|e| {
        EnrollmentError::Config(format!(
            "ML-DSA CA key is not an ML-DSA-87 PKCS#8 private key: {e}"
        ))
    })
}

/// The issuer name rcgen writes for the CA certificate `ca_cert_der`, taken
/// from a throwaway certificate signed with a throwaway key.
fn probe_issuer_name(ca_cert_der: &[u8]) -> Result<Vec<u8>, EnrollmentError> {
    let probe_err = |e: &dyn fmt::Display| {
        EnrollmentError::Config(format!("failed to check the ML-DSA CA subject name: {e}"))
    };
    let key = rcgen::KeyPair::generate().map_err(|e| probe_err(&e))?;
    let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(ca_cert_der), &key)
        .map_err(|e| probe_err(&e))?;
    let probe = CertificateParams::default()
        .signed_by(&key, &issuer)
        .map_err(|e| probe_err(&e))?;
    let (_, probe) = x509_parser::parse_x509_certificate(probe.der()).map_err(|e| probe_err(&e))?;
    Ok(probe.issuer().as_raw().to_vec())
}

/// Whether an `AlgorithmIdentifier` is id-ml-dsa-87 with absent parameters,
/// as RFC 9881 requires.
fn is_ml_dsa_87(alg: &AlgorithmIdentifier<'_>) -> bool {
    alg.algorithm == ML_DSA_87_OID && alg.parameters.is_none()
}

/// Generate a random, positive, 20-byte X.509 serial number.
///
/// The high bit of the first byte is cleared (so the DER integer stays
/// positive without a leading sign octet) and the next bit is set (so the
/// value is never zero and has no leading zero byte to strip).
pub(crate) fn random_serial() -> Result<SerialNumber, EnrollmentError> {
    let mut bytes = [0u8; 20];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| EnrollmentError::Signing("failed to generate serial number".to_string()))?;
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    Ok(SerialNumber::from_slice(&bytes))
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    unused_results
)]
mod tests {
    use std::time::Duration;

    use fips204::ml_dsa_87;
    use fips204::traits::{SerDes, Verifier};
    use rcgen::KeyPair;
    use rustgate_test_utils::mldsa::{MlDsaTestCa, generate_mldsa_ca};
    use x509_parser::extensions::ParsedExtension;

    use super::*;

    fn signer_for(ca: &MlDsaTestCa) -> MlDsaCa {
        MlDsaCa::from_der(ca.cert_der.clone(), ca.key_pkcs8_der.clone()).expect("load MlDsaCa")
    }

    fn csr_params(cn: &str) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params
    }

    /// An rcgen ML-DSA-87 CSR for `cn`, returning `(csr_der, public_key)`.
    fn mldsa_csr(cn: &str) -> (Vec<u8>, Vec<u8>) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).expect("keygen");
        let csr = csr_params(cn).serialize_request(&key).expect("csr");
        (csr.der().to_vec(), key.public_key_raw().to_vec())
    }

    /// Verify a signature with `fips204`, a separate ML-DSA implementation
    /// from the aws-lc-rs signer.
    fn fips204_verifies(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let pk = ml_dsa_87::PublicKey::try_from_bytes(public_key.try_into().expect("pk length"))
            .expect("fips204 public key");
        let sig: [u8; ml_dsa_87::SIG_LEN] = sig.try_into().expect("signature length");
        pk.verify(msg, &sig, &[])
    }

    const ML_DSA_87_OID_STR: &str = "2.16.840.1.101.3.4.3.19";

    fn pem(label: &str, der: &[u8]) -> String {
        let b64 = rustgate_core::b64::encode(der);
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    /// `from_pem` finds the CA certificate in a bundle like `--ca`, whatever
    /// its position, and refuses a key that no certificate in the bundle
    /// carries or that is not ML-DSA-87.
    #[test]
    fn from_pem_finds_the_ca_certificate_in_a_bundle() {
        let ca = generate_mldsa_ca("Bundle ML-DSA CA");
        let other = generate_mldsa_ca("Other ML-DSA CA");
        let classical = rustgate_test_utils::certs::TestCa::new("Bundle Classical CA");
        let key_pem = pem("PRIVATE KEY", &ca.key_pkcs8_der);
        let bundle = format!(
            "{}{}{}",
            classical.cert_pem,
            pem("CERTIFICATE", &other.cert_der),
            pem("CERTIFICATE", &ca.cert_der)
        );

        let loaded = MlDsaCa::from_pem(&bundle, &key_pem).expect("load from bundle");
        assert_eq!(loaded.ca_cert_der(), ca.cert_der.as_slice());

        let err = MlDsaCa::from_pem(&classical.cert_pem, &key_pem)
            .expect_err("no certificate carries the key");
        assert!(err.to_string().contains("matches the CA private key"));
        let err = MlDsaCa::from_pem(&bundle, &classical.key_pem).expect_err("a classical key");
        assert!(err.to_string().contains("not an ML-DSA-87"));
    }

    /// Correctness gate: issue a leaf through the full path, re-parse it with
    /// x509-parser, and verify the signature over the TBS bytes with
    /// `fips204`. Also pins the signature algorithm OID with absent
    /// parameters.
    #[test]
    fn issue_leaf_round_trip_independently_verifies() {
        let ca = generate_mldsa_ca("Round Trip CA");
        let signer = signer_for(&ca);

        let (csr_der, csr_pk) = mldsa_csr("csr-subject-ignored");
        let verified_pk = MlDsaCa::verify_csr_pop(&csr_der).expect("PoP must verify");
        assert_eq!(
            verified_pk, csr_pk,
            "verify_csr_pop returns the CSR public key"
        );

        let leaf_der = signer
            .issue_leaf(&verified_pk, "authenticated-user", "IssuerOrg")
            .expect("issue leaf");
        let (_, leaf) = x509_parser::parse_x509_certificate(&leaf_der).expect("parse issued leaf");

        assert_eq!(
            leaf.signature_algorithm.algorithm.to_id_string(),
            ML_DSA_87_OID_STR
        );
        assert!(
            leaf.signature_algorithm.parameters.is_none(),
            "issued cert signatureAlgorithm must have absent parameters"
        );
        assert_eq!(
            leaf.public_key().subject_public_key.data.as_ref(),
            csr_pk.as_slice(),
            "leaf must carry the CSR's public key"
        );

        let tbs = leaf.tbs_certificate.as_ref();
        let sig = leaf.signature_value.data.as_ref();
        assert!(
            fips204_verifies(&ca.public_key, tbs, sig),
            "fips204 must verify the leaf signature against the CA key"
        );
        let mut tampered = tbs.to_vec();
        tampered[0] ^= 0x01;
        assert!(
            !fips204_verifies(&ca.public_key, &tampered, sig),
            "a tampered TBS must fail verification"
        );
    }

    #[test]
    fn issue_leaf_uses_authenticated_cn_and_no_sans() {
        let ca = generate_mldsa_ca("CN Test CA");
        let signer = signer_for(&ca);

        let (csr_der, _) = mldsa_csr("attacker-cn");
        let pk = MlDsaCa::verify_csr_pop(&csr_der).expect("PoP");
        let leaf_der = signer
            .issue_leaf(&pk, "real-user", "RealOrg")
            .expect("issue");
        let (_, leaf) = x509_parser::parse_x509_certificate(&leaf_der).expect("parse");

        assert_eq!(
            leaf.subject()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok()),
            Some("real-user"),
            "CN must be the authenticated username, not the CSR subject"
        );
        assert_eq!(
            leaf.subject()
                .iter_organization()
                .next()
                .and_then(|o| o.as_str().ok()),
            Some("RealOrg")
        );
        assert!(
            leaf.subject_alternative_name()
                .expect("SAN parse")
                .is_none(),
            "issued leaf must carry no SANs"
        );
        let eku = leaf
            .extended_key_usage()
            .expect("EKU parse")
            .expect("EKU present");
        assert!(eku.value.client_auth, "leaf must have clientAuth EKU");
        assert!(!eku.value.server_auth, "leaf must not have serverAuth EKU");
        let bc = leaf
            .basic_constraints()
            .expect("BasicConstraints parse")
            .expect("BasicConstraints present");
        assert!(!bc.value.ca, "leaf must be CA:FALSE");
        let ku = leaf
            .key_usage()
            .expect("KeyUsage parse")
            .expect("KeyUsage present");
        assert!(ku.value.digital_signature());
        assert!(!ku.value.key_cert_sign(), "leaf must not sign certificates");
    }

    #[test]
    fn issued_serials_are_random() {
        let ca = generate_mldsa_ca("Serial CA");
        let signer = signer_for(&ca);
        let (csr_der, _) = mldsa_csr("serial");
        let pk = MlDsaCa::verify_csr_pop(&csr_der).expect("PoP");

        let serial = |der: Vec<u8>| {
            let (_, cert) = x509_parser::parse_x509_certificate(&der).expect("parse");
            cert.raw_serial().to_vec()
        };
        let first = serial(signer.issue_leaf(&pk, "u", "O").expect("first"));
        let second = serial(signer.issue_leaf(&pk, "u", "O").expect("second"));
        assert_eq!(first.len(), 20);
        assert_ne!(
            first, second,
            "re-issuing for the same key must not reuse the serial"
        );
    }

    #[test]
    fn verify_csr_pop_rejects_tampered_signature() {
        let (mut csr_der, _) = mldsa_csr("tamper");
        // The signature is the last field of the request.
        let last = csr_der.len() - 1;
        csr_der[last] ^= 0xff;
        assert!(
            MlDsaCa::verify_csr_pop(&csr_der).is_err(),
            "tampered PoP signature must be rejected"
        );
    }

    /// Presents key A's public key but signs with key B.
    struct SwappedKey {
        presented: KeyPair,
        signer: KeyPair,
    }

    impl PublicKeyData for SwappedKey {
        fn der_bytes(&self) -> &[u8] {
            self.presented.der_bytes()
        }

        fn algorithm(&self) -> &'static SignatureAlgorithm {
            self.presented.algorithm()
        }
    }

    impl SigningKey for SwappedKey {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            self.signer.sign(msg)
        }
    }

    #[test]
    fn verify_csr_pop_rejects_mismatched_key() {
        let key = SwappedKey {
            presented: KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).expect("keygen a"),
            signer: KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).expect("keygen b"),
        };
        let csr = csr_params("mismatch").serialize_request(&key).expect("csr");
        assert!(
            MlDsaCa::verify_csr_pop(csr.der()).is_err(),
            "a CSR signed by a different key than it presents must be rejected"
        );
    }

    #[test]
    fn verify_csr_pop_rejects_classical_csr() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("keygen");
        let csr = csr_params("classical")
            .serialize_request(&key)
            .expect("csr");
        let err = MlDsaCa::verify_csr_pop(csr.der()).expect_err("ECDSA CSR must be rejected");
        assert!(err.to_string().contains("expected id-ml-dsa-87"), "{err}");
    }

    #[test]
    fn crl_round_trip_independently_verifies() {
        let ca = generate_mldsa_ca("CRL CA");
        let signer = signer_for(&ca);

        let now = SystemTime::now();
        let next = now + Duration::from_secs(7 * 24 * 60 * 60);
        let revoked = [
            MlDsaRevokedCert {
                serial: vec![0x12, 0x34, 0x56],
                revocation_time: now,
                reason: Some(RevocationReason::KeyCompromise),
            },
            MlDsaRevokedCert {
                serial: vec![0x2b, 0xcd],
                revocation_time: now,
                reason: None,
            },
        ];

        let crl_der = signer
            .issue_crl(&revoked, now, next, 42)
            .expect("issue crl");
        let (_, crl) = x509_parser::parse_x509_crl(&crl_der).expect("parse crl");

        assert_eq!(
            crl.signature_algorithm.algorithm.to_id_string(),
            ML_DSA_87_OID_STR
        );
        let entries: Vec<_> = crl.iter_revoked_certificates().collect();
        assert_eq!(entries.len(), 2, "both revoked entries must be present");
        let compromised = entries
            .iter()
            .find(|e| e.raw_serial() == [0x12, 0x34, 0x56])
            .expect("first entry");
        assert_eq!(
            compromised.reason_code().map(|(_, code)| code),
            Some(x509_parser::x509::ReasonCode::KeyCompromise)
        );
        let plain = entries
            .iter()
            .find(|e| e.raw_serial() == [0x2b, 0xcd])
            .expect("second entry");
        assert!(
            plain.reason_code().is_none(),
            "no reason means no reason-code extension"
        );

        assert!(
            fips204_verifies(
                &ca.public_key,
                crl.tbs_cert_list.as_ref(),
                crl.signature_value.data.as_ref()
            ),
            "fips204 must verify the CRL signature against the CA key"
        );
    }

    #[test]
    fn crl_number_is_monotonic_in_output() {
        let ca = generate_mldsa_ca("Monotonic CA");
        let signer = signer_for(&ca);
        let now = SystemTime::now();
        let next = now + Duration::from_secs(3600);

        let crl_low = signer.issue_crl(&[], now, next, 7).expect("crl 7");
        let crl_high = signer.issue_crl(&[], now, next, 8).expect("crl 8");

        let (_, low) = x509_parser::parse_x509_crl(&crl_low).expect("parse low");
        let (_, high) = x509_parser::parse_x509_crl(&crl_high).expect("parse high");

        let low_num = low.crl_number().expect("low CRL must carry a crlNumber");
        let high_num = high.crl_number().expect("high CRL must carry a crlNumber");
        assert!(
            high_num > low_num,
            "crlNumber must be monotonic across issued CRLs: {low_num} then {high_num}"
        );
    }

    #[test]
    fn from_der_rejects_a_classical_key() {
        let ca = generate_mldsa_ca("Reject CA");
        let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("keygen");
        let err = MlDsaCa::from_der(ca.cert_der, p384.serialize_der())
            .expect_err("a P-384 key must be rejected");
        assert!(matches!(err, EnrollmentError::Config(_)), "{err}");
    }

    #[test]
    fn from_der_rejects_a_key_that_does_not_match_the_certificate() {
        let ca = generate_mldsa_ca("Cert CA");
        let other = generate_mldsa_ca("Other CA");
        let err = MlDsaCa::from_der(ca.cert_der, other.key_pkcs8_der)
            .expect_err("another CA's key must be rejected");
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    fn ca_params(cn: &str) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
    }

    /// A self-signed ML-DSA-87 CA from `params`: `(cert_der, key_pkcs8_der)`.
    fn custom_ca(params: &CertificateParams) -> (Vec<u8>, Vec<u8>) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).expect("keygen");
        let cert = params.self_signed(&key).expect("self-sign");
        (cert.der().to_vec(), key.serialize_der())
    }

    /// Two OUs: rcgen keys names by attribute type, so re-encoding this subject
    /// as an issuer would keep one OU and leaves would not chain to the CA.
    #[test]
    fn from_der_rejects_a_subject_with_a_repeated_attribute_type() {
        let mut params = ca_params("Two OU CA");
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, "DoD");
        // Same OID as OrganizationalUnitName, but a separate rcgen key, so the
        // certificate really carries two OU attributes.
        params
            .distinguished_name
            .push(DnType::CustomDnType(vec![2, 5, 4, 11]), "PKI");
        let (cert, key) = custom_ca(&params);
        let err = MlDsaCa::from_der(cert, key).expect_err("must refuse a lossy subject");
        assert!(err.to_string().contains("cannot be reproduced"), "{err}");
    }

    #[test]
    fn from_der_rejects_a_ca_that_cannot_sign_crls() {
        let mut params = ca_params("No CRL CA");
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let (cert, key) = custom_ca(&params);
        let err = MlDsaCa::from_der(cert, key).expect_err("must refuse a CA without cRLSign");
        assert!(err.to_string().contains("cRLSign"), "{err}");
    }

    /// OpenSSL gives CAs a SHA-1 subject key identifier; rcgen would derive a
    /// SHA-256 one for the CRL unless told otherwise.
    #[test]
    fn crl_authority_key_id_is_the_ca_subject_key_id() {
        let ca_key_id = vec![0xab; 20];
        let mut params = ca_params("Key Id CA");
        params.key_identifier_method = KeyIdMethod::PreSpecified(ca_key_id.clone());
        let (cert, key) = custom_ca(&params);
        let signer = MlDsaCa::from_der(cert, key).expect("load");

        let now = SystemTime::now();
        let crl_der = signer
            .issue_crl(&[], now, now + Duration::from_secs(3600), 1)
            .expect("crl");
        let (_, crl) = x509_parser::parse_x509_crl(&crl_der).expect("parse crl");
        let aki = crl
            .extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(aki) => aki.key_identifier.as_ref(),
                _ => None,
            })
            .expect("CRL carries an authority key identifier");
        assert_eq!(aki.0, ca_key_id.as_slice());
    }

    /// Times past year 9999 (milliseconds stored as seconds) and before year 0
    /// must come back as errors: `time` and rcgen's encoder panic on them.
    #[test]
    fn crl_time_out_of_range_is_an_error_not_a_panic() {
        let ca = generate_mldsa_ca("Time CA");
        let signer = signer_for(&ca);
        let now = SystemTime::now();
        for when in [
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000_000),
            SystemTime::UNIX_EPOCH - Duration::from_secs(70_000_000_000),
        ] {
            let revoked = [MlDsaRevokedCert {
                serial: vec![0x01],
                revocation_time: when,
                reason: None,
            }];
            let err = signer
                .issue_crl(&revoked, now, now + Duration::from_secs(3600), 1)
                .expect_err("an unrepresentable time must be an error");
            assert!(err.to_string().contains("out of range"), "{err}");
        }
    }

    #[test]
    fn from_der_rejects_trailing_data() {
        let ca = generate_mldsa_ca("Trailing CA");
        let mut cert = ca.cert_der.clone();
        cert.extend_from_slice(&ca.cert_der);
        let err = MlDsaCa::from_der(cert, ca.key_pkcs8_der).expect_err("two certs in one DER");
        assert!(err.to_string().contains("trailing data"), "{err}");
    }

    #[test]
    fn from_der_rejects_a_non_ca_certificate() {
        let mut params = ca_params("Leaf Not CA");
        params.is_ca = IsCa::ExplicitNoCa;
        let (cert, key) = custom_ca(&params);
        let err = MlDsaCa::from_der(cert, key).expect_err("a CA:FALSE certificate is not a CA");
        assert!(err.to_string().contains("not a CA"), "{err}");
    }

    #[test]
    fn leaf_authority_key_id_is_the_ca_subject_key_id() {
        let ca_key_id = vec![0xcd; 20];
        let mut params = ca_params("Leaf AKI CA");
        params.key_identifier_method = KeyIdMethod::PreSpecified(ca_key_id.clone());
        let (cert, key) = custom_ca(&params);
        let signer = MlDsaCa::from_der(cert, key).expect("load");

        let (csr_der, _) = mldsa_csr("aki");
        let pk = MlDsaCa::verify_csr_pop(&csr_der).expect("PoP");
        let leaf_der = signer.issue_leaf(&pk, "aki-user", "Org").expect("issue");
        let (_, leaf) = x509_parser::parse_x509_certificate(&leaf_der).expect("parse");
        let aki = leaf
            .extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(aki) => aki.key_identifier.as_ref(),
                _ => None,
            })
            .expect("leaf carries an authority key identifier");
        assert_eq!(aki.0, ca_key_id.as_slice());
    }
}

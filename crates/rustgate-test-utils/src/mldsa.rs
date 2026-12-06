// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Self-signed ML-DSA-87 CA generation for tests.
//!
//! Produces a pure ML-DSA-87 (RFC 9881) self-signed CA certificate plus its
//! key material, so tests exercising `rustgate_enrollment::mldsa::MlDsaCa`
//! and the ML-DSA TLS-verify path can drive real issuance without a live CA.
//!
//! The certificates are built with rcgen and signed with aws-lc-rs. The key
//! is also exported in its raw FIPS 204 form so tests can sign or verify with
//! a second implementation (`fips204`).
//!
//! This is written independently of the production code in
//! `rustgate-enrollment`, since `rustgate-test-utils` cannot depend on the
//! enrollment crate (that would be a dependency cycle).

use std::time::Duration;

use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::{KeyPair as _, ML_DSA_87_SIGNING, PqdsaKeyPair};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    SubjectPublicKeyInfo,
};
use time::OffsetDateTime;

/// A self-signed ML-DSA-87 test CA.
#[derive(Debug, Clone)]
pub struct MlDsaTestCa {
    /// The self-signed CA certificate, DER-encoded.
    pub cert_der: Vec<u8>,
    /// The CA private key as PKCS#8 DER.
    pub key_pkcs8_der: Vec<u8>,
    /// The CA private key in its expanded raw FIPS 204 encoding (the form
    /// `fips204` loads).
    pub secret_key: Vec<u8>,
    /// The CA public key, raw (as carried in the certificate's
    /// SubjectPublicKeyInfo).
    pub public_key: Vec<u8>,
}

/// An aws-lc-rs ML-DSA-87 key pair as an rcgen signing key.
struct Signer(PqdsaKeyPair);

impl PublicKeyData for Signer {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_87
    }
}

impl SigningKey for Signer {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut sig = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let len = self
            .0
            .sign(msg, &mut sig)
            .map_err(|_| rcgen::Error::RingUnspecified)?;
        sig.truncate(len);
        Ok(sig)
    }
}

fn validity(days: u64) -> (OffsetDateTime, OffsetDateTime) {
    let now = OffsetDateTime::now_utc();
    (
        now - Duration::from_secs(300),
        now + Duration::from_secs(days * 24 * 60 * 60),
    )
}

/// Generate a self-signed ML-DSA-87 CA certificate with the given Common Name.
///
/// # Panics
///
/// Panics on any key-generation or encoding failure — appropriate for a test
/// helper.
#[must_use]
pub fn generate_mldsa_ca(cn: &str) -> MlDsaTestCa {
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("ML-DSA-87 keygen");
    let key_pkcs8_der = key.to_pkcs8v1().expect("PKCS#8").as_ref().to_vec();
    let secret_key = key
        .private_key()
        .as_raw_bytes()
        .expect("raw private key")
        .as_ref()
        .to_vec();
    let public_key = key.public_key().as_ref().to_vec();

    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.serial_number = Some(SerialNumber::from_slice(&[0x01]));
    (params.not_before, params.not_after) = validity(3650);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    let cert = params.self_signed(&Signer(key)).expect("self-sign CA");

    MlDsaTestCa {
        cert_der: cert.der().to_vec(),
        key_pkcs8_der,
        secret_key,
        public_key,
    }
}

/// Issue an end-entity certificate signed by an [`MlDsaTestCa`], carrying a
/// caller-supplied `SubjectPublicKeyInfo`.
///
/// The leaf's own key may be *any* algorithm rcgen can parse — in particular
/// a classical ECDSA key. That combination (ML-DSA-87 issuer, classical leaf)
/// is what the ML-DSA TLS certificate-verification path needs to exercise,
/// and it is the realistic CNSA 2.0 migration shape: a long-lived
/// post-quantum root signing short-lived classical leaves.
///
/// Deliberately not available on `rustgate_enrollment::mldsa::MlDsaCa`, whose
/// `issue_leaf` only issues ML-DSA-87 leaves — this is a test-only
/// affordance and must not widen the production issuance API.
///
/// `spki_der` must be a DER-encoded `SubjectPublicKeyInfo`.
///
/// # Panics
///
/// Panics on malformed SPKI DER or any encoding failure — appropriate for a
/// test helper.
#[must_use]
pub fn issue_leaf_with_spki(ca: &MlDsaTestCa, spki_der: &[u8], cn: &str) -> Vec<u8> {
    let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &ca.key_pkcs8_der).expect("CA key");
    let issuer =
        Issuer::from_ca_cert_der(&ca.cert_der.as_slice().into(), Signer(key)).expect("CA issuer");
    let subject_key = SubjectPublicKeyInfo::from_der(spki_der).expect("leaf spki der");

    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.serial_number = Some(SerialNumber::from_slice(&[0x02]));
    (params.not_before, params.not_after) = validity(365);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];

    params
        .signed_by(&subject_key, &issuer)
        .expect("CA signs leaf")
        .der()
        .to_vec()
}

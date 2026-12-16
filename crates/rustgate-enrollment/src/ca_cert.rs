// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Finding and identifying the CA certificate the enrollment CA issues
//! under. Shared by the classical signer, the CRL signer and the ML-DSA
//! CA.

use rcgen::{KeyIdMethod, PublicKeyData};
use rustls_pki_types::CertificateDer;

use crate::error::EnrollmentError;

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

/// The key identifier a CA's CRLs must carry: its certificate's own subject
/// key identifier.
///
/// RFC 5280 requires the CRL's authority key identifier to identify the CA's
/// key, and OpenSSL matches a CRL to its CA by it. rcgen otherwise derives a
/// fresh SHA-256 identifier, which does not match a CA made by OpenSSL
/// (SHA-1), so OpenSSL could not use the CRL. Falls back to rcgen's SHA-256
/// derivation when the certificate has no subject key identifier.
pub(crate) fn ca_key_identifier(
    cert: &x509_parser::certificate::X509Certificate<'_>,
) -> KeyIdMethod {
    cert.extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(id) => {
                Some(KeyIdMethod::PreSpecified(id.0.to_vec()))
            }
            _ => None,
        })
        .unwrap_or(KeyIdMethod::Sha256)
}

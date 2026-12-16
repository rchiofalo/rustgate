// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Process-wide rustls crypto provider fallback.
//!
//! `reqwest` is built without a provider of its own (ADR 0037), so building
//! a client panics if no process-wide default is installed. `rustgate-server`
//! installs one at startup; library callers and tests may not, so every
//! place that builds a `reqwest` client calls [`ensure_default`] first.
//!
//! Every rustls config and verifier builder in the workspace takes its
//! provider from [`process_provider`]. rustls 0.23.49 deprecated the
//! builders that looked the process default up implicitly; naming it here,
//! once, keeps the provider the server installs at startup (the FIPS one, or
//! the one built from `--kx-groups`) in every config, instead of letting a
//! call site pick its own.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};

/// Install the aws-lc-rs provider as the process default if none is
/// installed yet.
///
/// An already-installed provider, such as the one `rustgate-server` builds
/// from `--kx-groups`, is left alone. Under `--features fips` the provider
/// installed here is the FIPS one, because `rustls/fips` changes what
/// `aws_lc_rs::default_provider()` returns.
pub fn ensure_default() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // A concurrent caller may win the race; either way a provider is
        // installed afterwards, which is all this function promises.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

/// The process-default crypto provider, installing the aws-lc-rs one first
/// if none is installed yet.
///
/// This is the provider the deprecated `ClientConfig::builder()`,
/// `ServerConfig::builder()` and `WebPki*Verifier::builder()` used: an
/// installed provider is returned as is, and only an empty slot is filled,
/// as [`ensure_default`] does.
pub fn process_provider() -> Arc<CryptoProvider> {
    ensure_default();
    // `ensure_default` leaves a provider installed, so the fallback only
    // matters if another crate uninstalls it, which rustls does not allow.
    CryptoProvider::get_default()
        .map(Arc::clone)
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

/// A client config builder on [`process_provider`] with rustls's safe
/// default protocol versions (TLS 1.3 and 1.2), as `ClientConfig::builder()`
/// was.
///
/// # Errors
///
/// Fails if the provider has no cipher suite for either version.
pub fn client_config_builder() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, rustls::Error>
{
    ClientConfig::builder_with_provider(process_provider()).with_safe_default_protocol_versions()
}

/// A server config builder on [`process_provider`] with rustls's safe
/// default protocol versions (TLS 1.3 and 1.2), as `ServerConfig::builder()`
/// was.
///
/// # Errors
///
/// Fails if the provider has no cipher suite for either version.
pub fn server_config_builder() -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, rustls::Error>
{
    ServerConfig::builder_with_provider(process_provider()).with_safe_default_protocol_versions()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_a_provider_and_is_idempotent() {
        ensure_default();
        let first = rustls::crypto::CryptoProvider::get_default().map(std::sync::Arc::as_ptr);
        assert!(first.is_some());
        ensure_default();
        let second = rustls::crypto::CryptoProvider::get_default().map(std::sync::Arc::as_ptr);
        assert_eq!(first, second);
    }

    #[test]
    fn process_provider_returns_the_installed_default() {
        let provider = process_provider();
        let installed = rustls::crypto::CryptoProvider::get_default().map(Arc::as_ptr);
        assert_eq!(installed, Some(Arc::as_ptr(&provider)));
        assert!(Arc::ptr_eq(&provider, &process_provider()));
    }

    #[test]
    fn config_builders_use_the_process_provider() {
        let roots = rustls::RootCertStore::empty();
        let client = client_config_builder()
            .expect("the provider offers TLS 1.3 and 1.2")
            .with_root_certificates(roots)
            .with_no_client_auth();
        assert!(Arc::ptr_eq(client.crypto_provider(), &process_provider()));
        assert!(server_config_builder().is_ok());
    }
}

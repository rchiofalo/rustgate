// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Crypto profiles: one setting for rustgate's cryptographic posture (#1834).
//!
//! A [`CryptoProfile`] names a posture, from `compatible` up to `cnsa2`. Each
//! profile fixes which key-exchange groups, TLS versions, cipher suites and
//! certificate signature algorithms it *allows*, and a default selection
//! within that. [`CryptoPolicy::resolve`] applies an operator's explicit
//! choices, each of which may only narrow the profile: a choice outside it is
//! an error, never a silent widening.
//!
//! [`activate`] installs the policy's provider as the process-default rustls
//! provider. Every TLS surface in the server (listeners, federation, and the
//! outbound clients, including those reqwest, tonic and async-nats build
//! internally) takes its key-exchange groups, cipher suites and signature
//! verification algorithms from that provider, so the one policy governs all
//! of them.
//!
//! TLS versions are enforced through cipher suites: a policy that requires
//! TLS 1.3 leaves no TLS 1.2 suites in the provider, so no surface can
//! negotiate TLS 1.2 whatever version list it asks for.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustgate_core::error::{ConfigError, Result};
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::{NamedGroup, ProtocolVersion, SupportedCipherSuite};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, SignatureVerificationAlgorithm, alg_id,
};
use x509_parser::certificate::X509Certificate;

use crate::config::{TlsMinVersion, parse_kx_groups};

/// A named cryptographic posture. The default is [`CryptoProfile::PqPreferred`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CryptoProfile {
    /// Hybrid post-quantum key exchange preferred with classical fallback,
    /// TLS 1.2 and 1.3, classical and ML-DSA certificates. Fallbacks are not
    /// reported.
    Compatible,
    /// As `compatible`, but every handshake that falls back to classical
    /// cryptography is logged and audited (`tls.classical_fallback`).
    #[default]
    PqPreferred,
    /// Post-quantum key exchange only, TLS 1.3, ML-DSA certificates only.
    PqOnly,
    /// NSA CNSA 2.0: ML-KEM-1024 only, TLS 1.3 with AES-256-GCM only,
    /// ML-DSA-87 certificates only.
    Cnsa2,
    /// No profile restrictions; everything the build supports is allowed and
    /// the operator's explicit choices decide.
    Custom,
}

impl CryptoProfile {
    /// Every profile, from most compatible to strictest, then `custom`.
    pub const ALL: [Self; 5] = [
        Self::Compatible,
        Self::PqPreferred,
        Self::PqOnly,
        Self::Cnsa2,
        Self::Custom,
    ];

    /// The CLI and config spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "compatible",
            Self::PqPreferred => "pq-preferred",
            Self::PqOnly => "pq-only",
            Self::Cnsa2 => "cnsa2",
            Self::Custom => "custom",
        }
    }

    /// Whether every TLS connection must use post-quantum key exchange and
    /// ML-DSA certificates.
    #[must_use]
    pub const fn is_post_quantum_only(self) -> bool {
        matches!(self, Self::PqOnly | Self::Cnsa2)
    }

    /// Whether a handshake that falls back to classical cryptography is
    /// logged and audited.
    #[must_use]
    pub const fn reports_classical_fallback(self) -> bool {
        matches!(self, Self::PqPreferred)
    }
}

impl fmt::Display for CryptoProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CryptoProfile {
    type Err = ConfigError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|p| p.as_str() == s)
            .ok_or_else(|| {
                ConfigError::Other(format!(
                    "unknown crypto profile `{s}` (expected one of: compatible, pq-preferred, \
                     pq-only, cnsa2, custom)"
                ))
            })
    }
}

/// The key algorithm behind a certificate signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureFamily {
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, the CNSA 2.0 level).
    MlDsa87,
    /// ECDSA on P-256.
    EcdsaP256,
    /// ECDSA on P-384.
    EcdsaP384,
    /// ECDSA on P-521.
    EcdsaP521,
    /// Ed25519.
    Ed25519,
    /// RSA (PKCS#1 v1.5 and PSS).
    Rsa,
}

impl SignatureFamily {
    /// Every family.
    pub const ALL: [Self; 8] = [
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::EcdsaP256,
        Self::EcdsaP384,
        Self::EcdsaP521,
        Self::Ed25519,
        Self::Rsa,
    ];

    /// The CLI and config spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
            Self::EcdsaP256 => "ecdsa-p256",
            Self::EcdsaP384 => "ecdsa-p384",
            Self::EcdsaP521 => "ecdsa-p521",
            Self::Ed25519 => "ed25519",
            Self::Rsa => "rsa",
        }
    }

    /// Whether this is a post-quantum (ML-DSA) family.
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    /// The family of a public key, from its SPKI `AlgorithmIdentifier`.
    fn of_key(alg: AlgorithmIdentifier) -> Option<Self> {
        let known = [
            (alg_id::ML_DSA_44, Self::MlDsa44),
            (alg_id::ML_DSA_65, Self::MlDsa65),
            (alg_id::ML_DSA_87, Self::MlDsa87),
            (alg_id::ECDSA_P256, Self::EcdsaP256),
            (alg_id::ECDSA_P384, Self::EcdsaP384),
            (alg_id::ECDSA_P521, Self::EcdsaP521),
            (alg_id::ED25519, Self::Ed25519),
            (alg_id::RSA_ENCRYPTION, Self::Rsa),
        ];
        known
            .into_iter()
            .find(|(id, _)| id.as_ref() == alg.as_ref())
            .map(|(_, family)| family)
    }

    /// The family of a certificate's public key, or `None` for a key type
    /// rustgate does not recognise.
    #[must_use]
    pub fn of_certificate(cert: &CertificateDer<'_>) -> Option<Self> {
        let (_, cert) = x509_parser::parse_x509_certificate(cert).ok()?;
        Self::of_parsed_key(&cert)
    }

    /// A name for a certificate signature algorithm, and the families whose
    /// keys produce it. ECDSA signature OIDs name only the hash, so they map
    /// to every curve.
    fn of_signature_algorithm(oid: &str) -> (&'static str, &'static [Self]) {
        const ECDSA: [SignatureFamily; 3] = [
            SignatureFamily::EcdsaP256,
            SignatureFamily::EcdsaP384,
            SignatureFamily::EcdsaP521,
        ];
        match oid {
            "2.16.840.1.101.3.4.3.17" => ("ml-dsa-44", &[Self::MlDsa44]),
            "2.16.840.1.101.3.4.3.18" => ("ml-dsa-65", &[Self::MlDsa65]),
            "2.16.840.1.101.3.4.3.19" => ("ml-dsa-87", &[Self::MlDsa87]),
            "1.3.101.112" => ("ed25519", &[Self::Ed25519]),
            "1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3" | "1.2.840.10045.4.3.4" => {
                ("ecdsa", &ECDSA)
            }
            "1.2.840.113549.1.1.5"
            | "1.2.840.113549.1.1.10"
            | "1.2.840.113549.1.1.11"
            | "1.2.840.113549.1.1.12"
            | "1.2.840.113549.1.1.13" => ("rsa", &[Self::Rsa]),
            _ => ("an unrecognised algorithm", &[]),
        }
    }

    fn of_parsed_key(cert: &X509Certificate<'_>) -> Option<Self> {
        let spki = cert.public_key();
        let oid = spki.algorithm.algorithm.to_id_string();
        let curve = || {
            spki.algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string())
        };
        match oid.as_str() {
            "2.16.840.1.101.3.4.3.17" => Some(Self::MlDsa44),
            "2.16.840.1.101.3.4.3.18" => Some(Self::MlDsa65),
            "2.16.840.1.101.3.4.3.19" => Some(Self::MlDsa87),
            "1.3.101.112" => Some(Self::Ed25519),
            "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => Some(Self::Rsa),
            "1.2.840.10045.2.1" => match curve().as_deref() {
                Some("1.2.840.10045.3.1.7") => Some(Self::EcdsaP256),
                Some("1.3.132.0.34") => Some(Self::EcdsaP384),
                Some("1.3.132.0.35") => Some(Self::EcdsaP521),
                _ => None,
            },
            _ => None,
        }
    }
}

impl FromStr for SignatureFamily {
    type Err = ConfigError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let s = s.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|f| f.as_str() == s)
            .ok_or_else(|| {
                ConfigError::Other(format!(
                    "unknown signature algorithm `{s}` (expected one of: {})",
                    names(Self::ALL.iter().map(|f| f.as_str()))
                ))
            })
    }
}

/// Whether a key-exchange group is post-quantum (pure ML-KEM or a hybrid).
#[must_use]
pub fn is_post_quantum_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

/// An operator's explicit choices; `None` leaves the profile's default.
#[derive(Debug, Clone, Copy, Default)]
pub struct PolicyChoices<'a> {
    /// Comma-separated key-exchange groups, in preference order.
    pub kx_groups: Option<&'a str>,
    /// Minimum TLS version.
    pub tls_min_version: Option<TlsMinVersion>,
    /// Comma-separated cipher suites (rustls names, e.g.
    /// `TLS13_AES_256_GCM_SHA384`).
    pub cipher_suites: Option<&'a str>,
    /// Comma-separated signature algorithm families (e.g. `ml-dsa-87`).
    pub signature_algorithms: Option<&'a str>,
}

/// The resolved crypto policy: a profile plus the operator's narrowing
/// choices.
#[derive(Debug, Clone)]
pub struct CryptoPolicy {
    profile: CryptoProfile,
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
    min_version: TlsMinVersion,
    cipher_suites: Vec<SupportedCipherSuite>,
    signature_families: Vec<SignatureFamily>,
    /// Signature verification algorithms restricted to
    /// `signature_families`, built once at resolve time.
    verification: WebPkiSupportedAlgorithms,
}

impl CryptoPolicy {
    /// Resolve `profile` with the operator's `choices`.
    ///
    /// # Errors
    ///
    /// Returns an error when a choice names something the profile does not
    /// allow, names something unknown, or leaves nothing usable (for example
    /// TLS 1.3 with no TLS 1.3 cipher suite).
    pub fn resolve(profile: CryptoProfile, choices: &PolicyChoices<'_>) -> Result<Self> {
        let base = rustls::crypto::aws_lc_rs::default_provider();

        let allowed_kx = allowed_kx_groups(profile);
        let kx_groups = match choices.kx_groups {
            None => default_kx_groups(profile, &base),
            Some(list) => {
                let chosen = parse_kx_groups(list)?;
                for group in &chosen {
                    if !allowed_kx.iter().any(|a| a.name() == group.name()) {
                        return Err(not_allowed(
                            profile,
                            "key exchange group",
                            &group_name(group.name()),
                            allowed_kx.iter().map(|g| group_name(g.name())),
                        ));
                    }
                }
                chosen
            }
        };

        let min_version = match choices.tls_min_version {
            None if profile.is_post_quantum_only() => TlsMinVersion::Tls13,
            None => TlsMinVersion::Tls12,
            Some(TlsMinVersion::Tls12) if profile.is_post_quantum_only() => {
                return Err(not_allowed(
                    profile,
                    "minimum TLS version",
                    "1.2",
                    ["1.3".to_string()],
                ));
            }
            Some(version) => version,
        };

        let allowed_suites: Vec<SupportedCipherSuite> = base
            .cipher_suites
            .iter()
            .copied()
            .filter(|s| suite_allowed(profile, *s))
            .collect();
        let mut cipher_suites = match choices.cipher_suites {
            None => allowed_suites.clone(),
            Some(list) => parse_cipher_suites(profile, list, &allowed_suites, &base)?,
        };
        if min_version == TlsMinVersion::Tls13 {
            cipher_suites.retain(|s| s.version() == &rustls::version::TLS13);
        }
        if !cipher_suites
            .iter()
            .any(|s| s.version() == &rustls::version::TLS13)
        {
            return Err(ConfigError::Other(
                "the selected cipher suites leave no TLS 1.3 suite; TLS 1.3 needs at least one"
                    .to_string(),
            )
            .into());
        }

        let allowed_families = allowed_signature_families(profile);
        let signature_families = match choices.signature_algorithms {
            None => allowed_families.to_vec(),
            Some(list) => {
                let mut chosen = Vec::new();
                for name in list.split(',').filter(|n| !n.trim().is_empty()) {
                    let family: SignatureFamily = name.parse()?;
                    if !allowed_families.contains(&family) {
                        return Err(not_allowed(
                            profile,
                            "signature algorithm",
                            family.as_str(),
                            allowed_families.iter().map(|f| f.as_str().to_string()),
                        ));
                    }
                    if !chosen.contains(&family) {
                        chosen.push(family);
                    }
                }
                if chosen.is_empty() {
                    return Err(ConfigError::Other(
                        "--signature-algorithms must not be empty".to_string(),
                    )
                    .into());
                }
                chosen
            }
        };

        let verification =
            verification_algorithms(&signature_families, base.signature_verification_algorithms);
        Ok(Self {
            profile,
            kx_groups,
            min_version,
            cipher_suites,
            signature_families,
            verification,
        })
    }

    /// The profile this policy was resolved from.
    #[must_use]
    pub const fn profile(&self) -> CryptoProfile {
        self.profile
    }

    /// The minimum TLS version.
    #[must_use]
    pub const fn min_version(&self) -> TlsMinVersion {
        self.min_version
    }

    /// The certificate signature families the policy accepts.
    #[must_use]
    pub fn signature_families(&self) -> &[SignatureFamily] {
        &self.signature_families
    }

    /// Whether the policy accepts every signature family (no restriction).
    fn allows_every_signature_family(&self) -> bool {
        allows_every_signature_family(&self.signature_families)
    }

    /// The rustls provider that enforces this policy.
    #[must_use]
    pub fn provider(&self) -> CryptoProvider {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = self.kx_groups.clone();
        provider.cipher_suites = self.cipher_suites.clone();
        provider.signature_verification_algorithms = self.verification;
        provider
    }

    /// Check a certificate chain this process presents (a server certificate,
    /// or a client certificate for an outbound connection), so rustgate never
    /// authenticates itself with something the profile rules out. Every
    /// certificate's key and signature must be of an allowed family.
    ///
    /// # Errors
    ///
    /// Returns a description of the first mismatch.
    pub fn check_own_chain(
        &self,
        what: &str,
        chain: &[CertificateDer<'_>],
    ) -> std::result::Result<(), String> {
        if self.allows_every_signature_family() {
            return Ok(());
        }
        if chain.is_empty() {
            return Err(format!("{what} contains no certificate"));
        }
        for (index, der) in chain.iter().enumerate() {
            let label = if index == 0 {
                what.to_string()
            } else {
                format!("{what} (chain certificate {index})")
            };
            let cert = self.parse_and_check_key(&label, der)?;
            let oid = cert.signature_algorithm.algorithm.to_id_string();
            let (signature, signers) = SignatureFamily::of_signature_algorithm(&oid);
            if !signers.iter().any(|f| self.signature_families.contains(f)) {
                return Err(format!(
                    "{label} is signed with {signature}, which crypto profile `{}` does not \
                     allow (allowed: {})",
                    self.profile,
                    self.signature_family_names()
                ));
            }
        }
        Ok(())
    }

    /// Check a CA whose key signs what this process accepts (certificates it
    /// issues, data packages it verifies): its key must be of an allowed
    /// family, or those signatures use an algorithm the profile refuses.
    /// Unlike [`Self::check_own_chain`], the CA's own signature is not
    /// checked: the CA is a trust anchor, so nothing verifies it.
    ///
    /// # Errors
    ///
    /// Returns a description of the problem.
    pub fn check_issuer_key(
        &self,
        what: &str,
        ca: &CertificateDer<'_>,
    ) -> std::result::Result<(), String> {
        if self.allows_every_signature_family() {
            return Ok(());
        }
        self.parse_and_check_key(what, ca).map(drop)
    }

    /// Parse `der` and require its key to be of an allowed family.
    fn parse_and_check_key<'a>(
        &self,
        label: &str,
        der: &'a CertificateDer<'_>,
    ) -> std::result::Result<X509Certificate<'a>, String> {
        let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
            return Err(format!(
                "{label} cannot be parsed, so crypto profile `{}` cannot check it",
                self.profile
            ));
        };
        match SignatureFamily::of_parsed_key(&cert) {
            Some(family) if self.signature_families.contains(&family) => Ok(cert),
            Some(family) => Err(format!(
                "{label} has a {} key, which crypto profile `{}` does not allow (allowed: {})",
                family.as_str(),
                self.profile,
                self.signature_family_names()
            )),
            None => Err(format!(
                "{label} has a key type rustgate cannot classify, so crypto profile `{}` \
                 cannot check it",
                self.profile
            )),
        }
    }

    /// Check that a trust store can verify anything under the policy: at
    /// least one anchor must have an allowed key, since an anchor with any
    /// other key can only verify signatures the policy rejects.
    ///
    /// # Errors
    ///
    /// Returns a description of the problem.
    pub fn check_trust_anchors(
        &self,
        what: &str,
        anchors: &[CertificateDer<'_>],
    ) -> std::result::Result<(), String> {
        if self.allows_every_signature_family()
            || anchors.iter().any(|anchor| {
                SignatureFamily::of_certificate(anchor)
                    .is_some_and(|f| self.signature_families.contains(&f))
            })
        {
            return Ok(());
        }
        Err(format!(
            "{what} has no certificate with a key crypto profile `{}` allows (allowed: {}), so \
             no peer could be verified",
            self.profile,
            self.signature_family_names()
        ))
    }

    /// Key-exchange group names, in preference order.
    #[must_use]
    pub fn kx_group_names(&self) -> String {
        names(self.kx_groups.iter().map(|g| group_name(g.name())))
    }

    /// TLS versions the policy can actually negotiate.
    #[must_use]
    pub fn tls_version_names(&self) -> String {
        names(versions_for(&self.cipher_suites, &self.kx_groups))
    }

    /// Cipher suite names.
    #[must_use]
    pub fn cipher_suite_names(&self) -> String {
        names(self.cipher_suites.iter().map(|s| suite_name(*s)))
    }

    /// Signature family names.
    #[must_use]
    pub fn signature_family_names(&self) -> String {
        names(self.signature_families.iter().map(|f| f.as_str()))
    }
}

static ACTIVE: OnceLock<CryptoPolicy> = OnceLock::new();

/// Install `policy`'s provider as the process-default rustls provider and
/// record it as the active policy. Call once, before any TLS is built.
///
/// # Errors
///
/// Returns an error if a provider or policy is already installed.
pub fn activate(policy: CryptoPolicy) -> Result<&'static CryptoPolicy> {
    CryptoProvider::install_default(policy.provider())
        .map_err(|_| ConfigError::Other("a crypto provider is already installed".to_string()))?;
    ACTIVE
        .set(policy)
        .map_err(|_| ConfigError::Other("a crypto policy is already active".to_string()))?;
    ACTIVE
        .get()
        .ok_or_else(|| ConfigError::Other("crypto policy not recorded".to_string()).into())
}

/// The active policy, if [`activate`] has run.
#[must_use]
pub fn active() -> Option<&'static CryptoPolicy> {
    ACTIVE.get()
}

/// How long a reported classical fallback suppresses repeats of the same
/// kind (surface, peer address, key exchange and peer key) before the next
/// one is reported again, carrying the count of those suppressed.
pub const FALLBACK_REPORT_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Fallback kinds tracked for suppression. Past this the oldest-window
/// entries are dropped, which can only make reporting more frequent.
const MAX_TRACKED_FALLBACKS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FallbackKind {
    surface: &'static str,
    peer: IpAddr,
    kx_group: String,
    peer_key: &'static str,
}

#[derive(Debug)]
struct FallbackSeen {
    reported_at: Instant,
    suppressed: u64,
}

/// Rate-limits classical-fallback reports, so a fleet of classical clients
/// that reconnects often yields one record per peer and kind per interval
/// rather than one per connection.
#[derive(Debug, Default)]
struct FallbackLimiter {
    seen: Mutex<HashMap<FallbackKind, FallbackSeen>>,
}

impl FallbackLimiter {
    /// `Some(n)` to report now, `n` being how many reports of this kind were
    /// suppressed since the last one; `None` to suppress.
    fn admit(&self, kind: FallbackKind, now: Instant) -> Option<u64> {
        let mut seen = self.seen.lock();
        if let Some(entry) = seen.get_mut(&kind) {
            if now.saturating_duration_since(entry.reported_at) < FALLBACK_REPORT_INTERVAL {
                entry.suppressed = entry.suppressed.saturating_add(1);
                return None;
            }
            let suppressed = entry.suppressed;
            *entry = FallbackSeen {
                reported_at: now,
                suppressed: 0,
            };
            return Some(suppressed);
        }
        if seen.len() >= MAX_TRACKED_FALLBACKS {
            seen.retain(|_, e| {
                now.saturating_duration_since(e.reported_at) < FALLBACK_REPORT_INTERVAL
            });
            if seen.len() >= MAX_TRACKED_FALLBACKS {
                seen.clear();
            }
        }
        let _ = seen.insert(
            kind,
            FallbackSeen {
                reported_at: now,
                suppressed: 0,
            },
        );
        Some(0)
    }
}

static FALLBACKS: OnceLock<FallbackLimiter> = OnceLock::new();

/// Report a completed handshake under the active policy.
///
/// Under `pq-preferred`, a classical key exchange or a classical peer
/// certificate key is logged and audited (`tls.classical_fallback`), at most
/// once per [`FALLBACK_REPORT_INTERVAL`] for each surface, peer address, key
/// exchange and peer key; under the strict profiles such a handshake cannot
/// complete at all.
pub fn observe_handshake(
    surface: &'static str,
    peer: SocketAddr,
    kx_group: Option<NamedGroup>,
    peer_certificates: Option<&[CertificateDer<'_>]>,
) {
    let Some(policy) = active() else { return };
    if !policy.profile.reports_classical_fallback() {
        return;
    }
    let classical_kx = kx_group.is_none_or(|g| !is_post_quantum_group(g));
    let peer_key = peer_certificates
        .and_then(<[_]>::first)
        .map(SignatureFamily::of_certificate);
    let classical_key =
        matches!(peer_key, Some(Some(f)) if !f.is_post_quantum()) || matches!(peer_key, Some(None));
    if !classical_kx && !classical_key {
        return;
    }
    let kx = kx_group.map_or_else(|| "none".to_string(), group_name);
    let key = match peer_key {
        Some(Some(family)) => family.as_str(),
        Some(None) => "unknown",
        None => "none",
    };
    let kind = FallbackKind {
        surface,
        peer: peer.ip(),
        kx_group: kx.clone(),
        peer_key: key,
    };
    let Some(suppressed) = FALLBACKS
        .get_or_init(FallbackLimiter::default)
        .admit(kind, Instant::now())
    else {
        return;
    };
    tracing::warn!(
        surface,
        peer = %rustgate_core::masking::mask_ip(&peer.to_string()),
        kx_group = %kx,
        peer_key = key,
        suppressed,
        "TLS handshake fell back to classical cryptography"
    );
    rustgate_core::audit::tls_classical_fallback(surface, peer, &kx, key, suppressed);
}

/// The TLS versions `provider` can negotiate, oldest first. A version needs
/// a cipher suite for it, and TLS 1.2 also needs a key-exchange group usable
/// with it (the ML-KEM groups are TLS 1.3-only).
#[must_use]
pub fn negotiable_tls_versions(provider: &CryptoProvider) -> Vec<&'static str> {
    versions_for(&provider.cipher_suites, &provider.kx_groups)
}

fn versions_for(
    suites: &[SupportedCipherSuite],
    groups: &[&'static dyn SupportedKxGroup],
) -> Vec<&'static str> {
    let has_suite =
        |version: &rustls::SupportedProtocolVersion| suites.iter().any(|s| s.version() == version);
    let mut versions = Vec::new();
    if has_suite(&rustls::version::TLS12)
        && groups
            .iter()
            .any(|g| g.usable_for_version(ProtocolVersion::TLSv1_2))
    {
        versions.push("1.2");
    }
    if has_suite(&rustls::version::TLS13) && !groups.is_empty() {
        versions.push("1.3");
    }
    versions
}

/// Groups each profile allows.
fn allowed_kx_groups(profile: CryptoProfile) -> Vec<&'static dyn SupportedKxGroup> {
    match profile {
        CryptoProfile::Compatible | CryptoProfile::PqPreferred | CryptoProfile::Custom => vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::MLKEM768,
            kx_group::MLKEM1024,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        CryptoProfile::PqOnly => pq_only_groups(),
        CryptoProfile::Cnsa2 => vec![kx_group::MLKEM1024],
    }
}

/// Post-quantum groups, hybrid first. The hybrids stay secure if either
/// half holds.
fn pq_only_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::MLKEM1024,
        kx_group::MLKEM768,
    ]
}

/// Default group order for each profile. The open profiles keep rustls's
/// default (FIPS-filtered in `fips` builds).
fn default_kx_groups(
    profile: CryptoProfile,
    base: &CryptoProvider,
) -> Vec<&'static dyn SupportedKxGroup> {
    match profile {
        CryptoProfile::Compatible | CryptoProfile::PqPreferred | CryptoProfile::Custom => {
            base.kx_groups.clone()
        }
        CryptoProfile::PqOnly | CryptoProfile::Cnsa2 => {
            let mut groups = allowed_kx_groups(profile);
            if cfg!(feature = "fips") {
                groups.retain(|g| g.fips());
            }
            groups
        }
    }
}

/// Whether a cipher suite is within a profile.
fn suite_allowed(profile: CryptoProfile, suite: SupportedCipherSuite) -> bool {
    match profile {
        CryptoProfile::Compatible | CryptoProfile::PqPreferred | CryptoProfile::Custom => true,
        CryptoProfile::PqOnly => suite.version() == &rustls::version::TLS13,
        CryptoProfile::Cnsa2 => suite.suite() == cipher_suite::TLS13_AES_256_GCM_SHA384.suite(),
    }
}

/// Signature families each profile allows.
fn allowed_signature_families(profile: CryptoProfile) -> &'static [SignatureFamily] {
    match profile {
        CryptoProfile::Compatible | CryptoProfile::PqPreferred | CryptoProfile::Custom => {
            &SignatureFamily::ALL
        }
        CryptoProfile::PqOnly => &[
            SignatureFamily::MlDsa44,
            SignatureFamily::MlDsa65,
            SignatureFamily::MlDsa87,
        ],
        CryptoProfile::Cnsa2 => &[SignatureFamily::MlDsa87],
    }
}

fn parse_cipher_suites(
    profile: CryptoProfile,
    list: &str,
    allowed: &[SupportedCipherSuite],
    base: &CryptoProvider,
) -> Result<Vec<SupportedCipherSuite>> {
    let mut chosen = Vec::new();
    for name in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        let Some(suite) = base
            .cipher_suites
            .iter()
            .copied()
            .find(|s| suite_name(*s).eq_ignore_ascii_case(name))
        else {
            return Err(ConfigError::Other(format!(
                "unknown cipher suite `{name}` (available: {})",
                names(base.cipher_suites.iter().map(|s| suite_name(*s)))
            ))
            .into());
        };
        if !allowed.iter().any(|a| a.suite() == suite.suite()) {
            return Err(not_allowed(
                profile,
                "cipher suite",
                &suite_name(suite),
                allowed.iter().map(|s| suite_name(*s)),
            ));
        }
        if !chosen
            .iter()
            .any(|c: &SupportedCipherSuite| c.suite() == suite.suite())
        {
            chosen.push(suite);
        }
    }
    if chosen.is_empty() {
        return Err(ConfigError::Other("--cipher-suites must not be empty".to_string()).into());
    }
    Ok(chosen)
}

fn not_allowed(
    profile: CryptoProfile,
    what: &str,
    value: &str,
    allowed: impl IntoIterator<Item = impl AsRef<str>>,
) -> rustgate_core::error::RustgateError {
    ConfigError::Other(format!(
        "crypto profile `{profile}` does not allow {what} `{value}`; the profile allows: {}. \
         Choose a value it allows, or a less strict profile.",
        names(allowed)
    ))
    .into()
}

fn group_name(group: NamedGroup) -> String {
    group
        .as_str()
        .map_or_else(|| format!("{group:?}"), str::to_string)
}

fn suite_name(suite: SupportedCipherSuite) -> String {
    let id = suite.suite();
    id.as_str()
        .map_or_else(|| format!("{id:?}"), str::to_string)
}

fn names(items: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    items
        .into_iter()
        .map(|s| s.as_ref().to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn allows_every_signature_family(families: &[SignatureFamily]) -> bool {
    SignatureFamily::ALL.iter().all(|f| families.contains(f))
}

/// Restrict `base` to `families`: certificate chain signatures (`all`) and
/// TLS `CertificateVerify` schemes (`mapping`).
fn verification_algorithms(
    families: &[SignatureFamily],
    base: WebPkiSupportedAlgorithms,
) -> WebPkiSupportedAlgorithms {
    if allows_every_signature_family(families) {
        return base;
    }
    let keep = |alg: &&'static dyn SignatureVerificationAlgorithm| {
        SignatureFamily::of_key(alg.public_key_alg_id()).is_some_and(|f| families.contains(&f))
    };
    let all: Vec<_> = base.all.iter().copied().filter(keep).collect();
    let mapping: Vec<_> = base
        .mapping
        .iter()
        .filter_map(|(scheme, algs)| {
            let kept: Vec<_> = algs.iter().copied().filter(keep).collect();
            (!kept.is_empty()).then(|| (*scheme, leak(kept)))
        })
        .collect();
    WebPkiSupportedAlgorithms {
        all: leak(all),
        mapping: leak(mapping),
    }
}

/// rustls takes `'static` slices for signature algorithms. They are built
/// once per [`CryptoPolicy::resolve`] that narrows the signature families,
/// which the server does at startup only, so the leak is bounded.
fn leak<T>(items: Vec<T>) -> &'static [T] {
    Box::leak(items.into_boxed_slice())
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn resolve(profile: CryptoProfile) -> CryptoPolicy {
        CryptoPolicy::resolve(profile, &PolicyChoices::default()).unwrap()
    }

    fn group_names(policy: &CryptoPolicy) -> Vec<String> {
        policy
            .provider()
            .kx_groups
            .iter()
            .map(|g| group_name(g.name()))
            .collect()
    }

    fn has_tls12_suite(policy: &CryptoPolicy) -> bool {
        policy
            .provider()
            .cipher_suites
            .iter()
            .any(|s| s.version() == &rustls::version::TLS12)
    }

    #[test]
    fn profile_spellings_round_trip() {
        for profile in CryptoProfile::ALL {
            assert_eq!(profile.as_str().parse::<CryptoProfile>().unwrap(), profile);
        }
        assert_eq!(CryptoProfile::default(), CryptoProfile::PqPreferred);
        assert!(
            "PQ-ONLY".parse::<CryptoProfile>().is_err(),
            "case-sensitive"
        );
        assert!("strict".parse::<CryptoProfile>().is_err());
    }

    #[test]
    fn open_profiles_keep_the_default_provider() {
        let base = rustls::crypto::aws_lc_rs::default_provider();
        for profile in [
            CryptoProfile::Compatible,
            CryptoProfile::PqPreferred,
            CryptoProfile::Custom,
        ] {
            let policy = resolve(profile);
            let provider = policy.provider();
            assert_eq!(provider.kx_groups.len(), base.kx_groups.len());
            assert_eq!(provider.cipher_suites.len(), base.cipher_suites.len());
            assert_eq!(
                provider.signature_verification_algorithms.all.len(),
                base.signature_verification_algorithms.all.len()
            );
            assert_eq!(policy.min_version(), TlsMinVersion::Tls12);
        }
    }

    #[test]
    fn pq_only_is_post_quantum_tls13_and_ml_dsa() {
        let policy = resolve(CryptoProfile::PqOnly);
        let provider = policy.provider();
        assert!(
            provider
                .kx_groups
                .iter()
                .all(|g| is_post_quantum_group(g.name())),
            "{:?}",
            group_names(&policy)
        );
        assert_eq!(
            provider.kx_groups.first().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert!(
            !has_tls12_suite(&policy),
            "pq-only must leave no TLS 1.2 suites"
        );
        assert_eq!(policy.min_version(), TlsMinVersion::Tls13);
        for alg in provider.signature_verification_algorithms.all {
            let family = SignatureFamily::of_key(alg.public_key_alg_id());
            assert!(
                family.is_some_and(SignatureFamily::is_post_quantum),
                "{family:?}"
            );
        }
        assert!(
            provider
                .signature_verification_algorithms
                .mapping
                .iter()
                .all(|(scheme, _)| matches!(
                    scheme,
                    rustls::SignatureScheme::ML_DSA_44
                        | rustls::SignatureScheme::ML_DSA_65
                        | rustls::SignatureScheme::ML_DSA_87
                ))
        );
    }

    #[test]
    fn cnsa2_is_mlkem1024_aes256_and_ml_dsa_87_only() {
        let policy = resolve(CryptoProfile::Cnsa2);
        let provider = policy.provider();
        assert_eq!(group_names(&policy), ["MLKEM1024"]);
        assert_eq!(policy.cipher_suite_names(), "TLS13_AES_256_GCM_SHA384");
        assert_eq!(policy.signature_family_names(), "ml-dsa-87");
        assert!(
            provider
                .signature_verification_algorithms
                .all
                .iter()
                .all(|a| {
                    SignatureFamily::of_key(a.public_key_alg_id()) == Some(SignatureFamily::MlDsa87)
                })
        );
    }

    #[test]
    fn choices_may_narrow_a_profile() {
        let policy = CryptoPolicy::resolve(
            CryptoProfile::PqOnly,
            &PolicyChoices {
                kx_groups: Some("MLKEM1024"),
                signature_algorithms: Some("ml-dsa-87"),
                ..PolicyChoices::default()
            },
        )
        .unwrap();
        assert_eq!(group_names(&policy), ["MLKEM1024"]);
        assert_eq!(policy.signature_family_names(), "ml-dsa-87");
    }

    /// The central rule: an explicit choice outside the profile refuses to
    /// start rather than quietly weakening it.
    #[test]
    fn choices_outside_the_profile_are_refused() {
        let refused = [
            (
                CryptoProfile::PqOnly,
                PolicyChoices {
                    kx_groups: Some("X25519"),
                    ..PolicyChoices::default()
                },
                "key exchange group",
            ),
            (
                CryptoProfile::PqOnly,
                PolicyChoices {
                    kx_groups: Some("X25519MLKEM768,secp384r1"),
                    ..PolicyChoices::default()
                },
                "secp384r1",
            ),
            (
                CryptoProfile::PqOnly,
                PolicyChoices {
                    tls_min_version: Some(TlsMinVersion::Tls12),
                    ..PolicyChoices::default()
                },
                "minimum TLS version",
            ),
            (
                CryptoProfile::PqOnly,
                PolicyChoices {
                    signature_algorithms: Some("ecdsa-p384"),
                    ..PolicyChoices::default()
                },
                "signature algorithm",
            ),
            (
                CryptoProfile::Cnsa2,
                PolicyChoices {
                    kx_groups: Some("X25519MLKEM768"),
                    ..PolicyChoices::default()
                },
                "key exchange group",
            ),
            (
                CryptoProfile::Cnsa2,
                PolicyChoices {
                    cipher_suites: Some("TLS13_AES_128_GCM_SHA256"),
                    ..PolicyChoices::default()
                },
                "cipher suite",
            ),
            (
                CryptoProfile::Cnsa2,
                PolicyChoices {
                    signature_algorithms: Some("ml-dsa-65"),
                    ..PolicyChoices::default()
                },
                "signature algorithm",
            ),
        ];
        for (profile, choices, what) in refused {
            let err = CryptoPolicy::resolve(profile, &choices)
                .expect_err("a choice outside the profile must be refused");
            let msg = err.to_string();
            assert!(
                msg.contains(&format!("`{profile}`")) && msg.contains(what),
                "{msg}"
            );
        }
    }

    #[test]
    fn unknown_names_are_refused() {
        for choices in [
            PolicyChoices {
                kx_groups: Some("X448"),
                ..PolicyChoices::default()
            },
            PolicyChoices {
                cipher_suites: Some("TLS13_NOPE"),
                ..PolicyChoices::default()
            },
            PolicyChoices {
                signature_algorithms: Some("falcon-512"),
                ..PolicyChoices::default()
            },
        ] {
            assert!(CryptoPolicy::resolve(CryptoProfile::Custom, &choices).is_err());
        }
    }

    /// `--tls-min-version 1.3` used to reach only the client listeners; as a
    /// policy it removes the TLS 1.2 suites, which every surface shares.
    #[test]
    fn tls13_minimum_removes_tls12_suites() {
        let policy = CryptoPolicy::resolve(
            CryptoProfile::PqPreferred,
            &PolicyChoices {
                tls_min_version: Some(TlsMinVersion::Tls13),
                ..PolicyChoices::default()
            },
        )
        .unwrap();
        assert!(!has_tls12_suite(&policy));
        assert_eq!(policy.tls_version_names(), "1.3");
    }

    #[test]
    fn tls13_with_only_tls12_suites_is_refused() {
        let err = CryptoPolicy::resolve(
            CryptoProfile::Custom,
            &PolicyChoices {
                tls_min_version: Some(TlsMinVersion::Tls13),
                cipher_suites: Some("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
                ..PolicyChoices::default()
            },
        )
        .expect_err("no TLS 1.3 suite left");
        assert!(err.to_string().contains("TLS 1.3"), "{err}");
    }

    #[test]
    fn own_certificate_must_use_an_allowed_key() {
        let ecdsa = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let ecdsa_cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&ecdsa)
            .unwrap();
        let mldsa = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let mldsa_cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&mldsa)
            .unwrap();

        assert_eq!(
            SignatureFamily::of_certificate(ecdsa_cert.der()),
            Some(SignatureFamily::EcdsaP384)
        );
        assert_eq!(
            SignatureFamily::of_certificate(mldsa_cert.der()),
            Some(SignatureFamily::MlDsa87)
        );

        let pq_only = resolve(CryptoProfile::PqOnly);
        let err = pq_only
            .check_own_chain("server certificate", &[ecdsa_cert.der().clone()])
            .expect_err("pq-only must refuse a classical server certificate");
        assert!(err.contains("ecdsa-p384"), "{err}");
        assert!(
            pq_only
                .check_own_chain("server certificate", &[mldsa_cert.der().clone()])
                .is_ok()
        );
        assert!(
            resolve(CryptoProfile::PqPreferred)
                .check_own_chain("server certificate", &[ecdsa_cert.der().clone()])
                .is_ok()
        );
    }

    /// An ML-DSA leaf issued by a classical CA still authenticates through a
    /// classical signature, so the chain is checked, not just the leaf key.
    #[test]
    fn own_chain_signatures_must_be_allowed() {
        let issuer = |alg: &'static rcgen::SignatureAlgorithm| {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            rcgen::CertifiedIssuer::self_signed(params, rcgen::KeyPair::generate_for(alg).unwrap())
                .unwrap()
        };
        let ecdsa_ca = issuer(&rcgen::PKCS_ECDSA_P384_SHA384);
        let mldsa_ca = issuer(&rcgen::PKCS_ML_DSA_87);
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let params = || rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let under_ecdsa = params().signed_by(&leaf_key, &ecdsa_ca).unwrap();
        let under_mldsa = params().signed_by(&leaf_key, &mldsa_ca).unwrap();

        let pq_only = resolve(CryptoProfile::PqOnly);
        let err = pq_only
            .check_own_chain("server certificate", &[under_ecdsa.der().clone()])
            .expect_err("a classical issuer signature must be refused");
        assert!(err.contains("signed with ecdsa"), "{err}");

        // A classical intermediate in the presented chain is refused too.
        let err = pq_only
            .check_own_chain(
                "server certificate",
                &[under_mldsa.der().clone(), ecdsa_ca.der().clone()],
            )
            .expect_err("a classical chain certificate must be refused");
        assert!(err.contains("chain certificate 1"), "{err}");

        assert!(
            pq_only
                .check_own_chain("server certificate", &[under_mldsa.der().clone()])
                .is_ok()
        );
        assert!(
            resolve(CryptoProfile::Cnsa2)
                .check_own_chain("server certificate", &[under_mldsa.der().clone()])
                .is_ok()
        );

        // Trust anchors: one usable anchor is enough; none is refused.
        assert!(
            pq_only
                .check_trust_anchors("--ca", &[ecdsa_ca.der().clone(), mldsa_ca.der().clone()])
                .is_ok()
        );
        let err = pq_only
            .check_trust_anchors("--ca", &[ecdsa_ca.der().clone()])
            .expect_err("a classical-only trust store can verify nothing under pq-only");
        assert!(err.contains("no peer could be verified"), "{err}");

        // An issuing CA needs an allowed key, but its own signature is never
        // verified: an ML-DSA CA signed by a classical root still issues
        // certificates pq-only accepts.
        let cross_signed = {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.signed_by(&key, &ecdsa_ca).unwrap()
        };
        assert!(
            pq_only
                .check_issuer_key("enrollment CA", cross_signed.der())
                .is_ok()
        );
        let err = pq_only
            .check_issuer_key("enrollment CA", ecdsa_ca.der())
            .expect_err("a classical issuing CA under pq-only");
        assert!(err.contains("has a ecdsa-p384 key"), "{err}");
    }

    /// Reported versions follow what can be negotiated, not just the minimum:
    /// ML-KEM groups and TLS 1.3-only suites both rule out TLS 1.2.
    #[test]
    fn reported_versions_are_the_negotiable_ones() {
        assert_eq!(
            resolve(CryptoProfile::PqPreferred).tls_version_names(),
            "1.2,1.3"
        );
        for choices in [
            PolicyChoices {
                kx_groups: Some("MLKEM1024"),
                ..PolicyChoices::default()
            },
            PolicyChoices {
                cipher_suites: Some("TLS13_AES_256_GCM_SHA384"),
                ..PolicyChoices::default()
            },
        ] {
            let policy = CryptoPolicy::resolve(CryptoProfile::Custom, &choices).unwrap();
            assert_eq!(policy.tls_version_names(), "1.3", "{choices:?}");
            assert_eq!(negotiable_tls_versions(&policy.provider()), ["1.3"]);
        }
    }

    #[test]
    fn classical_fallbacks_are_reported_once_per_interval() {
        let limiter = FallbackLimiter::default();
        let kind = |ip: [u8; 4]| FallbackKind {
            surface: "tls",
            peer: IpAddr::from(ip),
            kx_group: "X25519".to_string(),
            peer_key: "ecdsa-p384",
        };
        let start = Instant::now();
        assert_eq!(limiter.admit(kind([10, 0, 0, 1]), start), Some(0));
        for i in 1..=3 {
            assert_eq!(
                limiter.admit(kind([10, 0, 0, 1]), start + Duration::from_secs(i)),
                None
            );
        }
        // Another peer is reported independently.
        assert_eq!(limiter.admit(kind([10, 0, 0, 2]), start), Some(0));
        // After the interval the next one is reported with the suppressed count.
        let later = start + FALLBACK_REPORT_INTERVAL;
        assert_eq!(limiter.admit(kind([10, 0, 0, 1]), later), Some(3));
        assert_eq!(limiter.admit(kind([10, 0, 0, 1]), later), None);
    }

    #[test]
    fn fallback_tracking_is_bounded() {
        let limiter = FallbackLimiter::default();
        let now = Instant::now();
        for i in 0..=MAX_TRACKED_FALLBACKS {
            let octets = u32::try_from(i).unwrap().to_be_bytes();
            let kind = FallbackKind {
                surface: "tls",
                peer: IpAddr::from(octets),
                kx_group: "X25519".to_string(),
                peer_key: "none",
            };
            assert_eq!(limiter.admit(kind, now), Some(0));
        }
        assert!(limiter.seen.lock().len() <= MAX_TRACKED_FALLBACKS);
    }

    #[test]
    fn post_quantum_groups_are_recognised() {
        assert!(is_post_quantum_group(NamedGroup::X25519MLKEM768));
        assert!(is_post_quantum_group(NamedGroup::MLKEM1024));
        assert!(!is_post_quantum_group(NamedGroup::X25519));
        assert!(!is_post_quantum_group(NamedGroup::secp384r1));
    }
}

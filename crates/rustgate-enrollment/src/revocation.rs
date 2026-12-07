// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Certificate revocation and CRL generation.
//!
//! Maintains a persistent list of revoked certificate serial numbers and
//! generates X.509 CRLs signed by the enrollment CA. With both a classical
//! and an ML-DSA enrollment CA, each signs its own CRL over the same list.
//! The revocation store is backed by a JSON file on disk for durability
//! across restarts.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rcgen::{
    CertificateRevocationListParams, Issuer, KeyIdMethod, KeyPair, RevocationReason,
    RevokedCertParams, SerialNumber,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::RwLock;

use crate::error::EnrollmentError;
use crate::keypair::ZeroizingKeyPair;
use crate::mldsa::{MlDsaCa, MlDsaRevokedCert};

/// Default CRL validity period in days.
const DEFAULT_CRL_VALIDITY_DAYS: u32 = 7;

/// On-disk format version for the revocation database. Bumped when the
/// serialized layout changes in a way that older readers would
/// misinterpret. Current readers accept format `1` and the legacy
/// (pre-#765) flat `HashMap<String, RevokedEntry>` via [`LoadedDb`].
const DB_FORMAT_VERSION: u32 = 1;

/// Serialized shape of the revocation database on disk.
///
/// Wrapping the revoked-entry map in a struct lets us persist the last-
/// issued CRL `crlNumber` alongside the revocation list. Without this,
/// every process restart would hand out CRLs starting at `crlNumber = 1`,
/// and X.509 verifiers enforcing the RFC 5280 §5.2.3 monotonic-`crlNumber`
/// rule would reject the restarted CRL as a replay of a prior one (#765 /
/// F-38). `format_version` is explicit so a future schema change can be
/// rejected cleanly rather than silently misparsed.
///
/// `format_version` deliberately has **no** default on deserialize — its
/// presence is the discriminator that the [`LoadedDb`] untagged enum uses
/// to tell a versioned document from the pre-#765 flat-map layout. Giving
/// it a serde default would let every legacy document (a bare
/// `HashMap<String, RevokedEntry>`) match this variant too, silently
/// dropping the entries into the `#[serde(default)] entries` field.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredDb {
    /// Schema version. Readers that don't know this version refuse to
    /// load. This field being **required** is load-bearing — see the
    /// type-level doc comment above.
    format_version: u32,
    /// The highest `crlNumber` this store has ever issued. The next CRL
    /// uses `last_crl_number + 1`.
    #[serde(default)]
    last_crl_number: u64,
    /// Revoked certificate entries keyed by hex serial.
    #[serde(default)]
    entries: HashMap<String, RevokedEntry>,
}

/// Loader enum that accepts either the current versioned [`StoredDb`] or
/// the pre-#765 legacy flat `HashMap` format so existing deployments
/// upgrade transparently. Serde's `#[serde(untagged)]` attribute tries
/// variants in declaration order; `Versioned` wins only when
/// `format_version` is present in the JSON, otherwise the legacy flat-map
/// variant takes over.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum LoadedDb {
    Versioned(StoredDb),
    Legacy(HashMap<String, RevokedEntry>),
}

impl LoadedDb {
    /// Split into `(entries, stored_serial)`. Legacy documents have no
    /// stored serial — callers must apply the wall-clock fallback.
    fn into_parts(self) -> (HashMap<String, RevokedEntry>, Option<u64>) {
        match self {
            Self::Versioned(db) => (db.entries, Some(db.last_crl_number)),
            Self::Legacy(entries) => (entries, None),
        }
    }
}

/// Seed value for the in-memory CRL serial counter when no prior value is
/// persisted (fresh installation, lost state file, or a legacy document
/// from before #765). Using UNIX milliseconds means the next CRL's
/// `crlNumber` exceeds any plausible small-integer serial that an older
/// build would have issued, preserving monotonicity even when persistence
/// has been lost. Falls back to `1` if the clock is broken enough to
/// return an error from `duration_since(UNIX_EPOCH)`.
fn wall_clock_fallback_serial() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(1)
}

/// A revoked certificate entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokedEntry {
    /// Hex-encoded certificate serial number.
    pub serial: String,
    /// Revocation reason.
    pub reason: String,
    /// Who initiated the revocation.
    pub revoked_by: String,
    /// Unix timestamp when the certificate was revoked.
    pub revoked_at: u64,
}

/// Persistent certificate revocation store with CRL generation.
///
/// Tracks revoked certificate serials in a JSON file and generates
/// X.509 CRLs signed by the enrollment CA on demand.
pub struct RevocationStore {
    /// Path to the JSON revocation database.
    db_path: PathBuf,
    /// In-memory copy of revoked entries, keyed by hex serial.
    entries: RwLock<HashMap<String, RevokedEntry>>,
    /// Classical (rcgen) CA issuer for CRL signing. At least one of this and
    /// [`Self::mldsa_ca`] is populated; with both, each signs a CRL.
    issuer: Option<ClassicalCrlSigner>,
    /// Pure ML-DSA-87 CA for CRL signing (RFC 9881, #502), through
    /// [`MlDsaCa::issue_crl`].
    mldsa_ca: Option<MlDsaCa>,
    /// CRL validity period in days.
    crl_validity_days: u32,
    /// Cached CRL, regenerated on revocation and once half its validity has
    /// passed.
    cached_crl: RwLock<Option<CachedCrl>>,
    /// Serializes writes of the database file, so snapshots reach disk in
    /// the order they were taken and two writers never share the temp file.
    persist_lock: tokio::sync::Mutex<()>,
    /// The last write of the database failed: memory (and the served CRL)
    /// holds revocations the disk does not. The next write records them.
    persist_pending: AtomicBool,
    /// Last-issued CRL `crlNumber`. Persisted alongside the revoked-entry
    /// map so a process restart does not reset the counter (RFC 5280
    /// §5.2.3 — CRL verifiers enforce monotonic `crlNumber`). Each
    /// [`Self::generate_crl_inner`] call does a `fetch_add(1)` and the
    /// new value is written to disk by the subsequent [`Self::persist`]
    /// call on the hot paths that regenerate the CRL ([`Self::new`] and
    /// [`Self::revoke`]).
    crl_serial: AtomicU64,
}

impl std::fmt::Debug for RevocationStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationStore")
            .field("db_path", &self.db_path)
            .field("crl_validity_days", &self.crl_validity_days)
            .field("crl_serial", &self.crl_serial.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl RevocationStore {
    /// Create a new revocation store, loading existing entries from disk.
    ///
    /// The CA certificate and key are used to sign generated CRLs.
    ///
    /// Accepts both the current versioned database format and the pre-#765
    /// legacy flat-map format — legacy documents have no stored
    /// `last_crl_number`, so the in-memory counter seeds from the
    /// wall-clock fallback. Missing files get the same fallback,
    /// ensuring a lost state file does not regress the `crlNumber`
    /// back to `1`.
    pub async fn new(
        db_path: PathBuf,
        ca_cert_pem: &str,
        ca_key_pem: &str,
    ) -> Result<Self, EnrollmentError> {
        let issuer = build_crl_issuer(ca_cert_pem, ca_key_pem)?;

        let (entries, stored_serial) = if db_path.exists() {
            let data = tokio::fs::read_to_string(&db_path).await.map_err(|e| {
                EnrollmentError::Config(format!("failed to read revocation db: {e}"))
            })?;
            let loaded: LoadedDb = serde_json::from_str(&data).map_err(|e| {
                EnrollmentError::Config(format!("failed to parse revocation db: {e}"))
            })?;
            loaded.into_parts()
        } else {
            (HashMap::new(), None)
        };

        // Treat a stored `0` the same as "no stored value". A legitimate
        // RevocationStore always issues an initial CRL in [`Self::new`] and
        // persists a non-zero serial, so `last_crl_number = 0` on disk is
        // either a hand-crafted file or a corrupted upgrade from a
        // pre-versioned layout — either way, fall back to the wall-clock
        // seed rather than handing out `crlNumber = 1`.
        let initial_serial = stored_serial
            .filter(|&n| n > 0)
            .unwrap_or_else(wall_clock_fallback_serial);

        let store = Self {
            db_path,
            entries: RwLock::new(entries),
            issuer: Some(issuer),
            mldsa_ca: None,
            crl_validity_days: DEFAULT_CRL_VALIDITY_DAYS,
            cached_crl: RwLock::new(None),
            persist_lock: tokio::sync::Mutex::new(()),
            persist_pending: AtomicBool::new(false),
            crl_serial: AtomicU64::new(initial_serial),
        };

        // Issue the initial CRL (bumps `crl_serial` by 1) then persist so a
        // crash between this point and the first revocation does not re-use
        // the same `crlNumber` on the next boot (#765).
        let crl = store.build_cached_crl().await?;
        *store.cached_crl.write().await = Some(crl);
        store.persist().await?;

        Ok(store)
    }

    /// Create a revocation store backed by a pure ML-DSA-87 CA (RFC 9881,
    /// #502).
    ///
    /// Generated CRLs are signed through [`MlDsaCa::issue_crl`], which holds
    /// the ML-DSA key (rcgen cannot load one itself). The `crlNumber`
    /// persistence, wall-clock fallback, and caching behaviour are identical
    /// to [`Self::new`].
    pub async fn new_mldsa(db_path: PathBuf, mldsa_ca: MlDsaCa) -> Result<Self, EnrollmentError> {
        let (entries, stored_serial) = if db_path.exists() {
            let data = tokio::fs::read_to_string(&db_path).await.map_err(|e| {
                EnrollmentError::Config(format!("failed to read revocation db: {e}"))
            })?;
            let loaded: LoadedDb = serde_json::from_str(&data).map_err(|e| {
                EnrollmentError::Config(format!("failed to parse revocation db: {e}"))
            })?;
            loaded.into_parts()
        } else {
            (HashMap::new(), None)
        };

        let initial_serial = stored_serial
            .filter(|&n| n > 0)
            .unwrap_or_else(wall_clock_fallback_serial);

        let store = Self {
            db_path,
            entries: RwLock::new(entries),
            issuer: None,
            mldsa_ca: Some(mldsa_ca),
            crl_validity_days: DEFAULT_CRL_VALIDITY_DAYS,
            cached_crl: RwLock::new(None),
            persist_lock: tokio::sync::Mutex::new(()),
            persist_pending: AtomicBool::new(false),
            crl_serial: AtomicU64::new(initial_serial),
        };

        let crl = store.build_cached_crl().await?;
        *store.cached_crl.write().await = Some(crl);
        store.persist().await?;

        Ok(store)
    }

    /// Also sign a CRL with a pure ML-DSA-87 CA, for a classical store whose
    /// enrollment server issues ML-DSA certificates too.
    ///
    /// Each CA's certificates can only be revoked by a CRL that CA signs, so
    /// [`Self::crl_pem`] then serves two CRLs over the same revocation list.
    /// Drops the CRL built at construction, so the first one served covers
    /// both CAs.
    #[must_use]
    pub fn with_mldsa_ca(mut self, mldsa_ca: MlDsaCa) -> Self {
        self.mldsa_ca = Some(mldsa_ca);
        *self.cached_crl.get_mut() = None;
        self
    }

    /// Set the CRL validity period in days.
    ///
    /// Drops the CRL built at construction, which used the default validity,
    /// so the first one served uses this one.
    pub fn with_crl_validity_days(mut self, days: u32) -> Self {
        self.crl_validity_days = days;
        *self.cached_crl.get_mut() = None;
        self
    }

    /// Revoke a certificate by serial number.
    ///
    /// Returns `true` if the certificate was newly revoked, `false` if it was
    /// already in the revocation list.
    pub async fn revoke(
        &self,
        serial: &str,
        reason: &str,
        revoked_by: &str,
    ) -> Result<bool, EnrollmentError> {
        let mut entries = self.entries.write().await;
        if entries.contains_key(serial) {
            drop(entries);
            // An earlier revocation reached the served CRL but not the disk.
            // Write it now, so `already revoked` is only ever reported for a
            // revocation that survives a restart.
            if self.persist_pending.load(Ordering::Acquire) {
                self.persist().await?;
            }
            return Ok(false);
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let entry = RevokedEntry {
            serial: serial.to_string(),
            reason: reason.to_string(),
            revoked_by: revoked_by.to_string(),
            revoked_at: now,
        };

        let _ = entries.insert(serial.to_string(), entry);
        drop(entries);

        // Regenerate the CRL (bumps `crl_serial`) before persisting so the
        // updated `last_crl_number` is captured atomically with the new
        // revoked entry. A crash between the two previously could drop the
        // serial bump while keeping the revocation, handing out a CRL with
        // the same `crlNumber` but different contents on next boot (#765).
        if let Err(e) = self.regenerate_crl().await {
            // Nothing was served or written: undo, so a retry starts clean.
            let _ = self.entries.write().await.remove(serial);
            return Err(e);
        }
        // If the write fails the revocation stays in effect, in memory and
        // in the served CRL, and `persist` marks the store dirty: the next
        // write (a retry of this call, another revocation, or a CRL refresh)
        // records it.
        self.persist().await?;

        rustgate_core::audit::enrollment_certificate_revoked(serial, reason, revoked_by);
        tracing::info!(serial = %serial, reason = %reason, revoked_by = %revoked_by, "certificate revoked");

        Ok(true)
    }

    /// Check if a certificate serial is revoked.
    pub async fn is_revoked(&self, serial: &str) -> bool {
        let entries = self.entries.read().await;
        entries.contains_key(serial)
    }

    /// List all revoked certificate entries.
    pub async fn list_revoked(&self) -> Vec<RevokedEntry> {
        let entries = self.entries.read().await;
        entries.values().cloned().collect()
    }

    /// Return the number of revoked certificates.
    pub async fn count(&self) -> usize {
        let entries = self.entries.read().await;
        entries.len()
    }

    /// The last-issued CRL `crlNumber`. Test-only accessor used to pin the
    /// persistence invariant without round-tripping through x509 CRL
    /// parsing.
    #[cfg(test)]
    fn current_crl_serial(&self) -> u64 {
        self.crl_serial.load(Ordering::Relaxed)
    }

    /// Get the current CRL as PEM-encoded data.
    ///
    /// Returns the cached CRL while it is less than half way through its
    /// validity, and issues a new one otherwise, so a CRL fetched from here
    /// never expires before the next fetch would replace it. With both a
    /// classical and an ML-DSA CA, the PEM holds two CRLs, classical first,
    /// that share a `crlNumber`.
    pub async fn crl_pem(&self) -> Result<String, EnrollmentError> {
        let now = OffsetDateTime::now_utc();
        if let Some(crl) = self.cached_crl.read().await.as_ref()
            && now < crl.refresh_after
        {
            return Ok(crl.pem.clone());
        }

        // Rebuild under the write lock so concurrent readers do not each
        // issue a CRL.
        let mut cache = self.cached_crl.write().await;
        if let Some(crl) = cache.as_ref()
            && now < crl.refresh_after
        {
            return Ok(crl.pem.clone());
        }
        let crl = self.build_cached_crl().await?;
        let pem = crl.pem.clone();
        *cache = Some(crl);
        drop(cache);
        // The new CRL took a fresh `crlNumber`; record it so a restart never
        // reissues it (#765).
        self.persist().await?;
        Ok(pem)
    }

    /// Persist the revocation database to disk.
    ///
    /// Writes the full versioned snapshot — format version, last-issued
    /// `crlNumber`, and the revoked-entry map — so that a restart can
    /// resume the CRL serial counter without replaying small integers that
    /// were already handed out in prior CRLs (#765). The write is atomic
    /// via temp-file + rename so a partial write does not leave a
    /// corrupted database; however, there is no fsync: a hard power cut
    /// between `write` and `rename` may still lose the update. The
    /// [`wall_clock_fallback_serial`] on load is the backstop against
    /// that class of loss.
    async fn persist(&self) -> Result<(), EnrollmentError> {
        let _guard = self.persist_lock.lock().await;
        let result = self.write_db().await;
        self.persist_pending
            .store(result.is_err(), Ordering::Release);
        result
    }

    /// Write the current snapshot to disk. Callers hold `persist_lock`.
    async fn write_db(&self) -> Result<(), EnrollmentError> {
        let entries = self.entries.read().await;
        let snapshot = StoredDb {
            format_version: DB_FORMAT_VERSION,
            last_crl_number: self.crl_serial.load(Ordering::Relaxed),
            entries: (*entries).clone(),
        };
        drop(entries);
        let data = serde_json::to_string_pretty(&snapshot)?;

        // Write atomically via temp file + rename
        let tmp_path = self.db_path.with_extension("tmp");
        tokio::fs::write(&tmp_path, data.as_bytes()).await?;
        tokio::fs::rename(&tmp_path, &self.db_path).await?;

        Ok(())
    }

    /// Regenerate the CRL from the current revocation list and update the cache.
    ///
    /// Builds under the cache lock, so a CRL built from an older snapshot of
    /// the list never replaces a newer one when revocations race (#1842).
    async fn regenerate_crl(&self) -> Result<(), EnrollmentError> {
        let mut cache = self.cached_crl.write().await;
        *cache = Some(self.build_cached_crl().await?);
        Ok(())
    }

    /// Issue a CRL and work out when to replace it: half way through its
    /// validity.
    async fn build_cached_crl(&self) -> Result<CachedCrl, EnrollmentError> {
        let issued_at = OffsetDateTime::now_utc();
        let pem = self.generate_crl_inner().await?;
        let half_validity = time::Duration::seconds(i64::from(self.crl_validity_days) * 43_200);
        Ok(CachedCrl {
            pem,
            refresh_after: issued_at + half_validity,
        })
    }

    /// Generate a CRL PEM from the current revocation entries.
    async fn generate_crl_inner(&self) -> Result<String, EnrollmentError> {
        // `fetch_add(1)` allocates the next `crlNumber`; the bumped value is
        // the one we return and sign. The subsequent `persist()` call on the
        // hot paths captures it so restarts keep the counter monotonic (#765).
        let serial = self
            .crl_serial
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);

        // One snapshot for both CRLs, so a concurrent revocation cannot land
        // in one and not the other under the same `crlNumber`.
        let entries = self.entries.read().await;
        let mut pem = String::new();
        if let Some(signer) = &self.issuer {
            pem.push_str(&self.generate_crl_classical(signer, serial, &entries)?);
            if !pem.ends_with('\n') {
                pem.push('\n');
            }
        }
        if let Some(mldsa_ca) = &self.mldsa_ca {
            pem.push_str(&self.generate_crl_mldsa(mldsa_ca, serial, &entries)?);
        }
        Ok(pem)
    }

    /// Generate a CRL PEM signed by the classical CA.
    fn generate_crl_classical(
        &self,
        signer: &ClassicalCrlSigner,
        serial: u64,
        entries: &HashMap<String, RevokedEntry>,
    ) -> Result<String, EnrollmentError> {
        let mut revoked_certs = Vec::new();
        for entry in entries.values() {
            let serial_bytes = hex_to_bytes(&entry.serial).map_err(|e| {
                EnrollmentError::Config(format!("invalid serial number '{}': {e}", entry.serial))
            })?;

            let reason = parse_revocation_reason(&entry.reason);

            revoked_certs.push(RevokedCertParams {
                serial_number: SerialNumber::from_slice(&serial_bytes),
                revocation_time: revocation_time(entry.revoked_at),
                reason_code: Some(reason),
                invalidity_date: None,
            });
        }

        let revoked_certs_count = revoked_certs.len();
        let now = OffsetDateTime::now_utc();
        let next_update = now + time::Duration::days(i64::from(self.crl_validity_days));

        let crl_params = CertificateRevocationListParams {
            this_update: now,
            next_update,
            crl_number: SerialNumber::from(serial),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: signer.key_id.clone(),
        };

        let crl = crl_params
            .signed_by(&signer.issuer)
            .map_err(|e| EnrollmentError::Signing(format!("failed to sign CRL: {e}")))?;

        let pem = crl
            .pem()
            .map_err(|e| EnrollmentError::Signing(format!("failed to encode CRL as PEM: {e}")))?;

        tracing::info!(
            revoked_count = revoked_certs_count,
            validity_days = self.crl_validity_days,
            "CRL generated"
        );

        Ok(pem)
    }

    /// Generate an ML-DSA-87-signed CRL PEM (RFC 9881, #502).
    fn generate_crl_mldsa(
        &self,
        mldsa_ca: &MlDsaCa,
        serial: u64,
        entries: &HashMap<String, RevokedEntry>,
    ) -> Result<String, EnrollmentError> {
        let mut revoked = Vec::with_capacity(entries.len());
        for entry in entries.values() {
            let serial_bytes = hex_to_bytes(&entry.serial).map_err(|e| {
                EnrollmentError::Config(format!("invalid serial number '{}': {e}", entry.serial))
            })?;
            revoked.push(MlDsaRevokedCert {
                serial: serial_bytes,
                revocation_time: revocation_time(entry.revoked_at).into(),
                reason: parse_crl_reason(&entry.reason),
            });
        }
        let revoked_count = revoked.len();

        let now = std::time::SystemTime::now();
        let next_update =
            now + std::time::Duration::from_secs(u64::from(self.crl_validity_days) * 24 * 60 * 60);

        let der = mldsa_ca.issue_crl(&revoked, now, next_update, serial)?;
        let pem = der_to_crl_pem(&der);

        tracing::info!(
            revoked_count = revoked_count,
            validity_days = self.crl_validity_days,
            algorithm = "ml-dsa-87",
            "CRL generated"
        );

        Ok(pem)
    }
}

/// PEM-encode CRL DER bytes with the `X509 CRL` label (RFC 7468), matching the
/// classical rcgen path's PEM output shape.
fn der_to_crl_pem(der: &[u8]) -> String {
    let b64 = rustgate_core::b64::encode(der);
    let wrapped = b64
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    format!("-----BEGIN X509 CRL-----\n{wrapped}\n-----END X509 CRL-----\n")
}

/// Map a revocation-reason string to an `MlDsaRevokedCert` reason code.
///
/// Returns `None` for the unspecified/unknown case, so the CRL entry omits the
/// reason-code extension rather than emitting `unspecified(0)`.
fn parse_crl_reason(reason: &str) -> Option<RevocationReason> {
    match parse_revocation_reason(reason) {
        RevocationReason::Unspecified => None,
        known => Some(known),
    }
}

/// A generated CRL and when to replace it.
struct CachedCrl {
    pem: String,
    /// Half way through the CRL's validity.
    refresh_after: OffsetDateTime,
}

/// A classical CA that signs CRLs: the rcgen issuer plus the key identifier
/// its CRLs carry.
struct ClassicalCrlSigner {
    /// The key is wrapped in [`ZeroizingKeyPair`] so rcgen's serialized-DER
    /// copy is wiped on drop (issue #766 / F-39).
    issuer: Issuer<'static, ZeroizingKeyPair>,
    /// See [`ca_key_identifier`].
    key_id: KeyIdMethod,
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

/// Build the CRL signer from CA PEM.
///
/// See `keypair.rs` for the residual ring-level key exposure that
/// [`ZeroizingKeyPair`] does not cover.
fn build_crl_issuer(
    ca_cert_pem: &str,
    ca_key_pem: &str,
) -> Result<ClassicalCrlSigner, EnrollmentError> {
    // Shared PEM helpers from `rustgate_core::pem` for consistent
    // error mapping (`ConfigError::PemParse`).
    let key_der = rustgate_core::pem::parse_key(ca_key_pem.as_bytes())
        .map_err(|e| EnrollmentError::Config(format!("failed to parse CA key PEM: {e}")))?;

    let key_pair = KeyPair::try_from(&key_der)
        .map_err(|e| EnrollmentError::Config(format!("failed to load CA key: {e}")))?;
    let ca_cert_der = crate::signing::ca_cert_for_key(ca_cert_pem, &key_pair)?;

    let (_, cert) = x509_parser::parse_x509_certificate(&ca_cert_der)
        .map_err(|e| EnrollmentError::Config(format!("failed to parse CA certificate: {e}")))?;
    let key_id = ca_key_identifier(&cert);

    let issuer = Issuer::from_ca_cert_der(&ca_cert_der, ZeroizingKeyPair::new(key_pair))
        .map_err(|e| EnrollmentError::Config(format!("failed to build CRL issuer: {e}")))?;
    Ok(ClassicalCrlSigner { issuer, key_id })
}

/// The revocation time to put in a CRL for a stored `revoked_at`.
///
/// A value a CRL cannot carry (a corrupt or hand-edited entry) falls back to
/// now rather than failing CRL generation or panicking: `revoked_at as i64`
/// can wrap negative, and rcgen's encoder panics for a year outside 0..=9999.
fn revocation_time(revoked_at: u64) -> OffsetDateTime {
    i64::try_from(revoked_at)
        .ok()
        .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
        .filter(|dt| (0..=9999).contains(&dt.year()))
        .unwrap_or_else(OffsetDateTime::now_utc)
}

/// Parse a revocation reason string into an `rcgen::RevocationReason`.
fn parse_revocation_reason(reason: &str) -> RevocationReason {
    match reason.to_lowercase().as_str() {
        "key_compromise" | "keycompromise" => RevocationReason::KeyCompromise,
        "ca_compromise" | "cacompromise" => RevocationReason::CaCompromise,
        "affiliation_changed" | "affiliationchanged" => RevocationReason::AffiliationChanged,
        "superseded" => RevocationReason::Superseded,
        "cessation_of_operation" | "cessationofoperation" => RevocationReason::CessationOfOperation,
        "privilege_withdrawn" | "privilegewithdrawn" => RevocationReason::PrivilegeWithdrawn,
        _ => RevocationReason::Unspecified,
    }
}

/// Convert a hex string to bytes.
fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex.trim_start_matches("0x").trim_start_matches("0X");
    // Left-pad odd-length hex with a leading zero. X.509 serial numbers
    // can naturally produce odd-length hex when the leading byte is < 0x10.
    let padded;
    let hex = if !hex.len().is_multiple_of(2) {
        padded = format!("0{hex}");
        &padded
    } else {
        hex
    };
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|e| format!("invalid hex at offset {i}: {e}"))
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn test_ca() -> (String, String) {
        let ca = rustgate_test_utils::certs::TestCa::new("Revocation Test CA");
        (ca.cert_pem, ca.key_pem)
    }

    fn issue_test_cert(ca_cert_pem: &str, ca_key_pem: &str) -> String {
        let signer =
            crate::signing::CsrSigner::from_pem(ca_cert_pem, ca_key_pem, "TestOrg").unwrap();

        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "test-client");
        params.distinguished_name = dn;
        let csr = params.serialize_request(&key).unwrap();
        let csr_pem = csr.pem().unwrap();

        let cert_der = signer.sign_csr(&csr_pem, "test-client").unwrap().cert_der;
        let (_, cert) = x509_parser::parse_x509_certificate(&cert_der).unwrap();
        format!("{:x}", cert.serial)
    }

    #[tokio::test]
    async fn revoke_and_list() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");

        let store = RevocationStore::new(db_path.clone(), &cert_pem, &key_pem)
            .await
            .unwrap();

        assert_eq!(store.count().await, 0);
        assert!(!store.is_revoked("aabbccdd").await);

        // Revoke a certificate
        let newly_revoked = store
            .revoke("aabbccdd", "key_compromise", "admin")
            .await
            .unwrap();
        assert!(newly_revoked);
        assert_eq!(store.count().await, 1);
        assert!(store.is_revoked("aabbccdd").await);

        // Duplicate revocation returns false
        let duplicate = store
            .revoke("aabbccdd", "key_compromise", "admin")
            .await
            .unwrap();
        assert!(!duplicate);
        assert_eq!(store.count().await, 1);

        // List entries
        let entries = store.list_revoked().await;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].serial, "aabbccdd");
        assert_eq!(entries[0].reason, "key_compromise");
        assert_eq!(entries[0].revoked_by, "admin");
    }

    #[tokio::test]
    async fn persistence_across_reload() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");

        // Create store and revoke
        let store = RevocationStore::new(db_path.clone(), &cert_pem, &key_pem)
            .await
            .unwrap();
        let _ = store
            .revoke("112233", "superseded", "operator")
            .await
            .unwrap();
        assert_eq!(store.count().await, 1);
        drop(store);

        // Reload from disk
        let store2 = RevocationStore::new(db_path, &cert_pem, &key_pem)
            .await
            .unwrap();
        assert_eq!(store2.count().await, 1);
        assert!(store2.is_revoked("112233").await);
    }

    #[tokio::test]
    async fn generate_crl_pem() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");

        let store = RevocationStore::new(db_path, &cert_pem, &key_pem)
            .await
            .unwrap();

        // Empty CRL should still be valid PEM
        let crl = store.crl_pem().await.unwrap();
        assert!(crl.contains("-----BEGIN X509 CRL-----"));
        assert!(crl.contains("-----END X509 CRL-----"));

        // Revoke and check CRL is updated
        let _ = store
            .revoke("aabbccdd", "key_compromise", "admin")
            .await
            .unwrap();
        let crl2 = store.crl_pem().await.unwrap();
        assert!(crl2.contains("-----BEGIN X509 CRL-----"));
        // CRL content should differ after revocation
        assert_ne!(crl, crl2);
    }

    #[tokio::test]
    async fn crl_validity_days_configurable() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");

        let store = RevocationStore::new(db_path, &cert_pem, &key_pem)
            .await
            .unwrap()
            .with_crl_validity_days(30);

        assert_eq!(store.crl_validity_days, 30);
        let crl = store.crl_pem().await.unwrap();
        assert!(crl.contains("-----BEGIN X509 CRL-----"));
    }

    #[test]
    fn hex_to_bytes_valid() {
        assert_eq!(hex_to_bytes("aabb").unwrap(), vec![0xaa, 0xbb]);
        assert_eq!(hex_to_bytes("0xaabb").unwrap(), vec![0xaa, 0xbb]);
        assert_eq!(hex_to_bytes("0102ff").unwrap(), vec![0x01, 0x02, 0xff]);
    }

    #[test]
    fn hex_to_bytes_errors() {
        assert!(hex_to_bytes("gggg").is_err()); // invalid hex
    }

    #[test]
    fn hex_to_bytes_odd_length_padded() {
        // Odd-length hex is left-padded with a leading zero (common for X.509 serials)
        assert_eq!(hex_to_bytes("aab").unwrap(), vec![0x0a, 0xab]);
        assert_eq!(hex_to_bytes("1").unwrap(), vec![0x01]);
    }

    #[test]
    fn parse_reason_variants() {
        assert!(matches!(
            parse_revocation_reason("key_compromise"),
            RevocationReason::KeyCompromise
        ));
        assert!(matches!(
            parse_revocation_reason("superseded"),
            RevocationReason::Superseded
        ));
        assert!(matches!(
            parse_revocation_reason("unknown_thing"),
            RevocationReason::Unspecified
        ));
    }

    #[tokio::test]
    async fn revoke_real_cert_and_generate_crl() {
        let (cert_pem, key_pem) = test_ca();
        let serial = issue_test_cert(&cert_pem, &key_pem);

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");

        let store = RevocationStore::new(db_path, &cert_pem, &key_pem)
            .await
            .unwrap();

        let _ = store
            .revoke(&serial, "key_compromise", "admin")
            .await
            .unwrap();

        assert!(store.is_revoked(&serial).await);
        let crl = store.crl_pem().await.unwrap();
        assert!(crl.contains("-----BEGIN X509 CRL-----"));
    }

    // ---- #765: CRL `crlNumber` persistence across restart -----------------

    /// A brand-new store with no prior database must seed its `crlNumber`
    /// counter from the wall-clock fallback rather than `1`. The exact
    /// value is time-dependent, so the assertion checks that the counter
    /// exceeds a conservative lower bound (a small integer like `1000`)
    /// that no wall-clock-ms reading during a realistic test run would
    /// ever produce.
    #[tokio::test]
    async fn crl_serial_seeds_from_wall_clock_when_db_missing() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");
        assert!(!db_path.exists(), "test precondition: DB starts missing");

        let store = RevocationStore::new(db_path, &cert_pem, &key_pem)
            .await
            .unwrap();

        let serial = store.current_crl_serial();
        assert!(
            serial > 1_000,
            "fresh DB must seed serial from wall-clock millis, got {serial}"
        );
    }

    /// Round-trip invariant: a store that issues a CRL, persists, and is
    /// reconstructed must produce a strictly greater `crlNumber` on the
    /// next CRL. This is the exact failure mode #765 describes — pinning
    /// it prevents a future refactor from silently reintroducing the
    /// reset-to-1 bug.
    #[tokio::test]
    async fn crl_serial_persists_and_grows_across_reload() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");

        let store1 = RevocationStore::new(db_path.clone(), &cert_pem, &key_pem)
            .await
            .unwrap();
        let first_boot_serial = store1.current_crl_serial();
        drop(store1);

        let store2 = RevocationStore::new(db_path.clone(), &cert_pem, &key_pem)
            .await
            .unwrap();
        let second_boot_serial = store2.current_crl_serial();

        assert!(
            second_boot_serial > first_boot_serial,
            "restart must produce a strictly greater crlNumber: \
             first={first_boot_serial} second={second_boot_serial}"
        );
    }

    /// Each revocation regenerates the CRL, which must bump the
    /// `crlNumber`. Two revocations on the same store must yield two
    /// distinct counter values.
    #[tokio::test]
    async fn crl_serial_increments_per_revocation() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");

        let store = RevocationStore::new(db_path, &cert_pem, &key_pem)
            .await
            .unwrap();
        let after_boot = store.current_crl_serial();

        let _ = store
            .revoke("aabbccdd", "superseded", "admin")
            .await
            .unwrap();
        let after_first_revoke = store.current_crl_serial();

        let _ = store
            .revoke("eeff0011", "superseded", "admin")
            .await
            .unwrap();
        let after_second_revoke = store.current_crl_serial();

        assert!(after_first_revoke > after_boot);
        assert!(after_second_revoke > after_first_revoke);
    }

    /// Upgrade path: a pre-#765 database file is just a flat
    /// `HashMap<String, RevokedEntry>`. Loading one must preserve the
    /// entries (so previously revoked certs stay revoked) and must seed
    /// the new `crlNumber` counter from the wall-clock fallback — a
    /// legacy file has no stored counter, so starting from `1` would
    /// re-introduce the replay window this fix closes.
    #[tokio::test]
    async fn crl_serial_accepts_legacy_flat_db_and_applies_fallback() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");

        let mut legacy: HashMap<String, RevokedEntry> = HashMap::new();
        let _ = legacy.insert(
            "deadbeef".to_string(),
            RevokedEntry {
                serial: "deadbeef".to_string(),
                reason: "key_compromise".to_string(),
                revoked_by: "legacy-operator".to_string(),
                revoked_at: 1_700_000_000,
            },
        );
        let legacy_json = serde_json::to_string_pretty(&legacy).unwrap();
        std::fs::write(&db_path, legacy_json).unwrap();

        let store = RevocationStore::new(db_path.clone(), &cert_pem, &key_pem)
            .await
            .unwrap();

        assert!(
            store.is_revoked("deadbeef").await,
            "legacy entries must survive the migration"
        );
        let serial = store.current_crl_serial();
        assert!(
            serial > 1_000,
            "legacy DB (no stored counter) must trigger wall-clock fallback, \
             got {serial}"
        );

        // After the first read-and-persist, the on-disk file must now be
        // in the versioned format so the next boot can resume without
        // another fallback.
        let on_disk = std::fs::read_to_string(&db_path).unwrap();
        assert!(
            on_disk.contains("\"format_version\""),
            "persist must write the versioned layout; saw: {on_disk}"
        );
        assert!(
            on_disk.contains("\"last_crl_number\""),
            "persist must include last_crl_number; saw: {on_disk}"
        );
    }

    /// ML-DSA-87-backed store (#502) issues an ML-DSA-signed CRL: the PEM
    /// carries the `X509 CRL` label, revoked entries survive, and the parsed
    /// CRL's signatureAlgorithm is id-ml-dsa-87.
    #[tokio::test]
    async fn mldsa_store_generates_ml_dsa_signed_crl() {
        let ca = rustgate_test_utils::mldsa::generate_mldsa_ca("Revocation ML-DSA CA");
        let mldsa_ca = MlDsaCa::from_der(ca.cert_der, ca.key_pkcs8_der).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");
        let store = RevocationStore::new_mldsa(db_path, mldsa_ca).await.unwrap();

        // Empty CRL is still valid PEM with the CRL label.
        let empty = store.crl_pem().await.unwrap();
        assert!(empty.contains("-----BEGIN X509 CRL-----"));
        assert!(empty.contains("-----END X509 CRL-----"));

        let _ = store
            .revoke("aabbcc", "key_compromise", "admin")
            .await
            .unwrap();
        assert!(store.is_revoked("aabbcc").await);

        let pem = store.crl_pem().await.unwrap();
        let der = {
            let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            rustgate_core::b64::decode(body.trim()).unwrap()
        };
        let (_, crl) = x509_parser::parse_x509_crl(&der).unwrap();
        assert_eq!(
            crl.signature_algorithm.algorithm.to_string(),
            "2.16.840.1.101.3.4.3.19",
            "CRL must be ML-DSA-87-signed"
        );
        assert_eq!(crl.iter_revoked_certificates().count(), 1);
    }

    /// With both a classical and an ML-DSA CA, the store serves one CRL from
    /// each over the same revocation list (#1833): a CA's certificates can
    /// only be revoked by a CRL that CA signs.
    #[tokio::test]
    async fn store_with_both_cas_serves_a_crl_from_each() {
        use rustls_pki_types::CertificateRevocationListDer;
        use rustls_pki_types::pem::PemObject as _;

        let (cert_pem, key_pem) = test_ca();
        let classical_cert = rustgate_core::pem::parse_certs(cert_pem.as_bytes())
            .unwrap()
            .remove(0);
        let mldsa = rustgate_test_utils::mldsa::generate_mldsa_ca("Dual ML-DSA CA");
        let mldsa_cert = mldsa.cert_der.clone();
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(dir.path().join("revocations.json"), &cert_pem, &key_pem)
            .await
            .unwrap()
            .with_mldsa_ca(MlDsaCa::from_der(mldsa.cert_der, mldsa.key_pkcs8_der).unwrap());
        let _ = store
            .revoke("aabbcc", "key_compromise", "admin")
            .await
            .unwrap();

        let pem = store.crl_pem().await.unwrap();
        let crls: Vec<_> = CertificateRevocationListDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(crls.len(), 2, "one CRL from each CA");
        let mut numbers = Vec::new();
        for (crl, ca, ml_dsa) in [
            (&crls[0], classical_cert.as_ref(), false),
            (&crls[1], mldsa_cert.as_slice(), true),
        ] {
            let (_, crl) = x509_parser::parse_x509_crl(crl).unwrap();
            let (_, ca) = x509_parser::parse_x509_certificate(ca).unwrap();
            assert_eq!(crl.issuer().as_raw(), ca.subject().as_raw());
            assert_eq!(
                crl.signature_algorithm.algorithm.to_id_string() == "2.16.840.1.101.3.4.3.19",
                ml_dsa
            );
            assert_eq!(crl.iter_revoked_certificates().count(), 1);
            numbers.push(crl.crl_number().cloned());
        }
        assert!(numbers[0].is_some());
        assert_eq!(numbers[0], numbers[1]);
    }

    /// A hand-crafted file with `last_crl_number = 0` (or a corrupted
    /// upgrade that lost the counter) must trigger the wall-clock
    /// fallback rather than handing out `crlNumber = 1`.
    #[tokio::test]
    async fn crl_serial_zero_is_treated_as_missing() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");

        let corrupted = StoredDb {
            format_version: DB_FORMAT_VERSION,
            last_crl_number: 0,
            entries: HashMap::new(),
        };
        std::fs::write(&db_path, serde_json::to_string(&corrupted).unwrap()).unwrap();

        let store = RevocationStore::new(db_path, &cert_pem, &key_pem)
            .await
            .unwrap();
        let serial = store.current_crl_serial();
        assert!(
            serial > 1_000,
            "zero-valued stored serial must trigger the wall-clock fallback, \
             got {serial}"
        );
    }

    /// `(crlNumber, thisUpdate, nextUpdate)` of a CRL PEM, times in seconds.
    fn crl_info(pem: &str) -> (u64, i64, i64) {
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = rustgate_core::b64::decode(body.trim()).unwrap();
        let (_, crl) = x509_parser::parse_x509_crl(&der).unwrap();
        (
            crl.crl_number().unwrap().to_string().parse().unwrap(),
            crl.last_update().timestamp(),
            crl.next_update().unwrap().timestamp(),
        )
    }

    /// A served CRL is replaced once half its validity has passed, so
    /// `/api/crl` never hands out one at or past its `nextUpdate`. The new
    /// `crlNumber` is written to disk.
    #[tokio::test]
    async fn crl_is_reissued_half_way_through_its_validity() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");
        let store = RevocationStore::new(db_path.clone(), &cert_pem, &key_pem)
            .await
            .unwrap();

        let first = store.crl_pem().await.unwrap();
        assert_eq!(store.crl_pem().await.unwrap(), first, "fresh CRL is reused");

        // Pretend half the validity has gone by.
        store
            .cached_crl
            .write()
            .await
            .as_mut()
            .unwrap()
            .refresh_after = OffsetDateTime::now_utc() - time::Duration::seconds(1);
        let second = store.crl_pem().await.unwrap();
        let (first_number, _, _) = crl_info(&first);
        let (second_number, _, _) = crl_info(&second);
        assert!(second_number > first_number, "a stale CRL must be reissued");

        let stored: StoredDb =
            serde_json::from_str(&std::fs::read_to_string(&db_path).unwrap()).unwrap();
        assert_eq!(
            stored.last_crl_number, second_number,
            "the reissued crlNumber must be persisted"
        );
    }

    #[tokio::test]
    async fn configured_validity_applies_to_the_first_served_crl() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(dir.path().join("revocations.json"), &cert_pem, &key_pem)
            .await
            .unwrap()
            .with_crl_validity_days(1);
        let (_, this_update, next_update) = crl_info(&store.crl_pem().await.unwrap());
        assert_eq!(next_update - this_update, 86_400);
    }

    /// A revocation whose database write fails stays in effect, and a retry
    /// writes it instead of reporting it already done.
    #[tokio::test]
    async fn failed_write_keeps_the_revocation_and_a_retry_writes_it() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");
        let store = RevocationStore::new(db_path.clone(), &cert_pem, &key_pem)
            .await
            .unwrap();

        // A directory where the temp file goes makes the write fail.
        let blocker = db_path.with_extension("tmp");
        std::fs::create_dir(&blocker).unwrap();
        assert!(store.revoke("aabb", "superseded", "admin").await.is_err());
        assert!(
            store.is_revoked("aabb").await,
            "the revocation must stay in effect while the disk is failing"
        );

        std::fs::remove_dir(&blocker).unwrap();
        assert!(
            !store.revoke("aabb", "superseded", "admin").await.unwrap(),
            "the retry finds it already revoked"
        );
        let reloaded = RevocationStore::new(db_path, &cert_pem, &key_pem)
            .await
            .unwrap();
        assert!(
            reloaded.is_revoked("aabb").await,
            "the retry must have written the revocation to disk"
        );
    }

    /// rcgen refuses to sign a CRL for a CA whose KeyUsage lacks cRLSign, and
    /// the store issues one at construction, so such a CA fails at startup
    /// with an error naming the missing usage.
    #[tokio::test]
    async fn ca_without_crl_sign_is_refused() {
        let key = KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "No CRL Sign CA");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let cert = params.self_signed(&key).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let err = RevocationStore::new(
            dir.path().join("revocations.json"),
            &cert.pem(),
            &key.serialize_pem(),
        )
        .await
        .expect_err("a CA without cRLSign cannot sign CRLs");
        assert!(err.to_string().contains("cRLSign"), "{err}");
    }

    /// OpenSSL gives CAs a SHA-1 subject key identifier. The CRL must carry
    /// that identifier, not one rcgen derives, or OpenSSL cannot match the
    /// CRL to its CA.
    #[tokio::test]
    async fn classical_crl_authority_key_id_is_the_ca_subject_key_id() {
        let ca_key_id = vec![0xee; 20];
        let key = KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Key Id CA");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        params.key_identifier_method = KeyIdMethod::PreSpecified(ca_key_id.clone());
        let cert = params.self_signed(&key).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(
            dir.path().join("revocations.json"),
            &cert.pem(),
            &key.serialize_pem(),
        )
        .await
        .unwrap();
        let pem = store.crl_pem().await.unwrap();
        let der = {
            let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            rustgate_core::b64::decode(body.trim()).unwrap()
        };
        let (_, crl) = x509_parser::parse_x509_crl(&der).unwrap();
        let aki = crl
            .extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                x509_parser::extensions::ParsedExtension::AuthorityKeyIdentifier(aki) => {
                    aki.key_identifier.as_ref()
                }
                _ => None,
            })
            .expect("CRL carries an authority key identifier");
        assert_eq!(aki.0, ca_key_id.as_slice());
    }

    /// Stored `revoked_at` values a CRL cannot carry. `u64::MAX - 69_999_999_999`
    /// wraps to a year of about -248 as `i64`, which rcgen's encoder panicked
    /// on in both CRL paths; the ML-DSA path also panicked on milliseconds
    /// stored as seconds (year ~55000). The rest are edge cases.
    fn db_with_unrepresentable_times() -> StoredDb {
        let entry = |serial: &str, revoked_at: u64| {
            (
                serial.to_string(),
                RevokedEntry {
                    serial: serial.to_string(),
                    reason: "superseded".to_string(),
                    revoked_by: "admin".to_string(),
                    revoked_at,
                },
            )
        };
        StoredDb {
            format_version: DB_FORMAT_VERSION,
            last_crl_number: 5,
            entries: HashMap::from([
                entry("aa", (1u64 << 63) + 1_000),
                entry("bb", u64::MAX),
                entry("cc", 1_700_000_000_000),
                entry("dd", u64::MAX - 69_999_999_999),
            ]),
        }
    }

    #[tokio::test]
    async fn unrepresentable_revocation_times_do_not_panic_classical_crl() {
        let (cert_pem, key_pem) = test_ca();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");
        std::fs::write(
            &db_path,
            serde_json::to_string(&db_with_unrepresentable_times()).unwrap(),
        )
        .unwrap();

        let store = RevocationStore::new(db_path, &cert_pem, &key_pem)
            .await
            .unwrap();
        let pem = store.crl_pem().await.unwrap();
        assert!(pem.contains("-----BEGIN X509 CRL-----"));
    }

    #[tokio::test]
    async fn unrepresentable_revocation_times_do_not_panic_mldsa_crl() {
        let ca = rustgate_test_utils::mldsa::generate_mldsa_ca("Time ML-DSA CA");
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("revocations.json");
        std::fs::write(
            &db_path,
            serde_json::to_string(&db_with_unrepresentable_times()).unwrap(),
        )
        .unwrap();

        let store = RevocationStore::new_mldsa(
            db_path,
            MlDsaCa::from_der(ca.cert_der, ca.key_pkcs8_der).unwrap(),
        )
        .await
        .unwrap();
        let pem = store.crl_pem().await.unwrap();
        assert!(pem.contains("-----BEGIN X509 CRL-----"));
    }

    /// With several CAs in the CA file, CRLs are issued under the one that
    /// matches the CA key, not the first one.
    #[tokio::test]
    async fn crl_issuer_is_the_ca_certificate_that_matches_the_key() {
        let old = rustgate_test_utils::certs::TestCa::new("Old CA");
        let issuing = rustgate_test_utils::certs::TestCa::new("Issuing CA");
        let bundle = format!("{}{}", old.cert_pem, issuing.cert_pem);
        let dir = tempfile::tempdir().unwrap();
        let store = RevocationStore::new(
            dir.path().join("revocations.json"),
            &bundle,
            &issuing.key_pem,
        )
        .await
        .unwrap();

        let pem = store.crl_pem().await.unwrap();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = rustgate_core::b64::decode(body.trim()).unwrap();
        let (_, crl) = x509_parser::parse_x509_crl(&der).unwrap();
        let issuing_der = {
            let body: String = issuing
                .cert_pem
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect();
            rustgate_core::b64::decode(body.trim()).unwrap()
        };
        let (_, ca) = x509_parser::parse_x509_certificate(&issuing_der).unwrap();
        assert_eq!(crl.issuer().as_raw(), ca.subject().as_raw());
        crl.verify_signature(ca.public_key())
            .expect("CRL verifies under the issuing CA");
    }
}

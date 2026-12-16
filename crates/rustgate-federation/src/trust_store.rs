// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Dynamic CA certificate management for federation trust.
//!
//! Manages trusted CA certificates that can be added and removed at runtime
//! without restarting the server. Certificates persist to disk as PEM files
//! in a configured data directory.
//!
//! Changes take effect on the next TLS handshake when the trust store is
//! queried to build a fresh [`RootCertStore`].
//!
//! Certificates are keyed by their SHA-256 fingerprint, so CAs that share
//! a common name (as across a CA rollover) are all trusted, and every
//! certificate in a PEM bundle is indexed. Each records the files that
//! hold it, so removing it also removes it from the operator's own files
//! and it is not trusted again after a restart.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, RwLock};

use rustgate_core::masking::hash_cn;
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, error, info, warn};

use crate::error::{FederationError, Result};

/// Metadata about a stored certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInfo {
    /// Subject common name. Not unique: two CAs may share one, for
    /// example across a CA rollover.
    pub common_name: String,
    /// Issuer common name.
    pub issuer: String,
    /// Validity start (human-readable).
    pub not_before: String,
    /// Validity end (human-readable).
    pub not_after: String,
    /// SHA-256 fingerprint of the DER encoding, as colon-separated
    /// lowercase hex. The store's key.
    pub fingerprint: String,
}

/// A stored certificate with its DER data, metadata and the files it
/// lives in.
struct StoredCert {
    der: CertificateDer<'static>,
    info: CertInfo,
    /// Every file in the data directory that holds this certificate:
    /// the operator's own files found at load, and the file written when
    /// it was added. Removing the certificate removes it from each.
    sources: Vec<PathBuf>,
}

/// The result of [`TrustStore::remove_certificate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Removal {
    /// The certificate was removed, from memory and from every file
    /// that held it.
    Removed(CertInfo),
    /// The certificate is no longer trusted, but a file that holds it
    /// could not be changed, so it would be trusted again after a
    /// restart. Carries the error.
    NotPersisted(CertInfo, String),
    /// No certificate matched.
    NotFound,
    /// The identifier is a common name shared by several certificates;
    /// nothing was removed. Remove each by its fingerprint.
    Ambiguous(Vec<CertInfo>),
}

/// Dynamic CA certificate store for federation TLS.
///
/// Certificates can be added and removed at runtime. Each is keyed by
/// its SHA-256 fingerprint, so CAs that share a common name are all
/// trusted. The store persists certificates to disk as PEM files if a
/// data directory is configured.
pub struct TrustStore {
    certs: RwLock<HashMap<String, StoredCert>>,
    data_dir: Option<PathBuf>,
    /// Monotonically increasing counter that increments on every add or remove.
    /// Consumers can poll this to detect when the trust store contents have changed
    /// and cached TLS configurations need rebuilding.
    generation: AtomicU64,
    /// Held for the whole of every add and remove, so their file writes
    /// never interleave: two removals rewriting one bundle would otherwise
    /// each write back the certificate the other removed.
    changes: Mutex<()>,
    /// Trust outside this store that a removal does not undo, recorded
    /// once by the federation manager at start. Unset in a store nobody
    /// layers other trust under (tests, tools).
    other_trust: OnceLock<OtherTrust>,
}

/// CAs trusted outside the store, by SHA-256 fingerprint (as in
/// [`CertInfo::fingerprint`]).
#[derive(Debug, Default)]
struct OtherTrust {
    /// The `--ca` file, which every verifier layers under this store.
    ca_file: HashSet<String>,
    /// What V2 (tonic) loaded at start: it cannot reload, so it keeps
    /// trusting these until a restart. Empty when V2 is off.
    v2_until_restart: HashSet<String>,
}

/// Why a certificate removed from the store can still be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StillTrustedBy {
    /// The CA is also in the `--ca` file; remove it there and restart.
    CaFile,
    /// V2 federation loaded the CA at start and keeps it until a restart.
    V2UntilRestart,
}

impl std::fmt::Debug for TrustStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = match self.certs.read() {
            Ok(c) => Some(c.len()),
            Err(_) => None,
        };
        f.debug_struct("TrustStore")
            .field("count", &count)
            .field("data_dir", &self.data_dir)
            .finish()
    }
}

impl TrustStore {
    /// Create a new empty trust store with optional disk persistence.
    ///
    /// # Runtime requirement
    ///
    /// This constructor is **synchronous and pure** — it allocates the in-memory
    /// data structures and returns. No file I/O, no DNS, no task spawning. It is
    /// safe to call outside any async runtime (e.g. from `main` before
    /// `tokio::runtime::Runtime::new`).
    ///
    /// Note that the `data_dir` argument is *recorded* but **not** read here.
    /// Persistence happens lazily on subsequent `add_certificate_from_pem` /
    /// `remove_certificate` calls, both of which use blocking [`std::fs`]
    /// helpers. To pre-load existing on-disk state at startup, prefer
    /// [`TrustStore::load_from_directory`] instead.
    ///
    /// # Example
    ///
    /// ```
    /// use rustgate_federation::trust_store::TrustStore;
    ///
    /// // Construct outside any tokio runtime — no .await, no spawn.
    /// let store = TrustStore::new(None);
    /// assert_eq!(store.count().expect("read empty store"), 0);
    /// ```
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        Self {
            certs: RwLock::new(HashMap::new()),
            data_dir,
            generation: AtomicU64::new(0),
            changes: Mutex::new(()),
            other_trust: OnceLock::new(),
        }
    }

    /// Record the trust the federation manager layers outside this store,
    /// so [`Self::still_trusted_by`] can tell an API caller that removing a
    /// CA here did not stop it being trusted. `ca_file_pem` is the `--ca`
    /// file; `v2_pem` is what V2 loaded at start, or `None` when V2 is off.
    /// Only the first call counts; certificates that fail to parse are
    /// skipped (the verifiers reject the same file).
    pub fn record_other_trust(&self, ca_file_pem: &[u8], v2_pem: Option<&[u8]>) {
        let fingerprints = |pem: &[u8]| -> HashSet<String> {
            rustgate_core::pem::parse_certs(pem)
                .map(|certs| certs.iter().map(fingerprint).collect())
                .unwrap_or_default()
        };
        let _ = self.other_trust.set(OtherTrust {
            ca_file: fingerprints(ca_file_pem),
            v2_until_restart: v2_pem.map(fingerprints).unwrap_or_default(),
        });
    }

    /// What still trusts the certificate with `fingerprint` (as in
    /// [`CertInfo::fingerprint`]) after it leaves this store. Empty when
    /// nothing does, or when [`Self::record_other_trust`] was never called.
    pub fn still_trusted_by(&self, fingerprint: &str) -> Vec<StillTrustedBy> {
        let Some(other) = self.other_trust.get() else {
            return Vec::new();
        };
        let mut by = Vec::new();
        if other.ca_file.contains(fingerprint) {
            by.push(StillTrustedBy::CaFile);
        }
        if other.v2_until_restart.contains(fingerprint) {
            by.push(StillTrustedBy::V2UntilRestart);
        }
        by
    }

    /// Load certificates from a directory.
    ///
    /// Reads all `.pem` and `.crt` files from the specified directory.
    /// Creates the directory if it does not exist.
    ///
    /// # Blocking I/O
    ///
    /// This constructor performs **synchronous, blocking** filesystem I/O via
    /// [`std::fs`] (`create_dir_all`, `read_dir`, `read`). It does *not*
    /// schedule async work, but it does block the calling thread for the
    /// duration of the directory scan. From a tokio worker thread, prefer
    /// `tokio::task::spawn_blocking(move || TrustStore::load_from_directory(&dir))`
    /// when the directory is large or on slow storage so the runtime's worker
    /// is not starved during startup.
    ///
    /// All currently-known call sites invoke this synchronously during
    /// `rustgate-server` startup before any tokio listeners are accepting
    /// traffic, so the blocking cost is paid before the runtime is hot.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use rustgate_federation::trust_store::TrustStore;
    ///
    /// // Synchronous filesystem load — no tokio runtime required, but
    /// // blocks the calling thread while the directory is scanned.
    /// let store = TrustStore::load_from_directory(Path::new("/var/lib/rustgate/trust"))
    ///     .expect("load trust store");
    /// let _count = store.count().expect("count");
    /// ```
    pub fn load_from_directory(dir: &Path) -> Result<Self> {
        let store = Self::new(Some(dir.to_path_buf()));

        if !dir.exists() {
            fs::create_dir_all(dir).map_err(|e| {
                FederationError::io(
                    format!("failed to create trust store directory: {}", dir.display()),
                    e,
                )
            })?;
            return Ok(store);
        }

        let entries = fs::read_dir(dir).map_err(|e| {
            FederationError::io(
                format!("failed to read trust store directory: {}", dir.display()),
                e,
            )
        })?;

        for entry in entries {
            let entry = entry.map_err(|e| FederationError::io("reading trust store entry", e))?;
            let path = entry.path();

            if path.is_dir() {
                continue;
            }

            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

            if !name.ends_with(".pem") && !name.ends_with(".crt") {
                continue;
            }

            let certs = fs::read(&path)
                .map_err(|e| FederationError::io("failed to read certificate file", e))
                .and_then(|pem| {
                    rustgate_core::pem::parse_certs(&pem)
                        .map_err(|e| FederationError::pem("failed to parse PEM data", e))
                });
            let certs = match certs {
                Ok(certs) => certs,
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "failed to load certificate file");
                    continue;
                }
            };
            // Every certificate in the file is a trust anchor, so each is
            // indexed: one left out would be trusted by nothing here but
            // also be invisible to the API.
            for der in certs {
                match store.insert(der, Some(path.clone())) {
                    Ok(info) => debug!(
                        cn = %hash_cn(&info.common_name),
                        path = %path.display(),
                        "loaded certificate"
                    ),
                    Err(e) => warn!(
                        path = %path.display(),
                        error = %e,
                        "failed to load certificate"
                    ),
                }
            }
        }

        let count = store.count()?;
        info!(count, dir = %dir.display(), "loaded trust store certificates");

        Ok(store)
    }

    /// Add a certificate from PEM-encoded data.
    ///
    /// The input must hold exactly one certificate: a bundle would make
    /// every certificate in it a trust anchor under one entry. When a data
    /// directory is configured the certificate is written there first, and
    /// an error leaves the store unchanged. Adding a certificate already in
    /// the store changes nothing. Returns metadata about the certificate.
    pub fn add_certificate_from_pem(&self, pem_data: &[u8]) -> Result<CertInfo> {
        // Shared helper — `parse_certs` already rejects empty inputs via
        // `ConfigError::EmptyPem`, so we lose the separate empty-check.
        let mut certs = rustgate_core::pem::parse_certs(pem_data)
            .map_err(|e| FederationError::pem("failed to parse PEM data", e))?;
        if certs.len() != 1 {
            return Err(FederationError::other(format!(
                "PEM data holds {} certificates; add each CA certificate on its own",
                certs.len()
            )));
        }
        let der = certs.remove(0);
        let info = extract_cert_info(&der)?;
        let _changes = self.lock_changes()?;
        if let Some(existing) = self.read()?.get(&info.fingerprint) {
            return Ok(existing.info.clone());
        }

        let source = match self.data_dir {
            Some(ref dir) => Some(persist_cert_to_disk(dir, &info, &der)?),
            None => None,
        };
        let info = self.insert(der, source)?;
        info!(cn = %hash_cn(&info.common_name), "added certificate to trust store");
        Ok(info)
    }

    /// Index one certificate, recording `source` as a file that holds it.
    fn insert(&self, der: CertificateDer<'static>, source: Option<PathBuf>) -> Result<CertInfo> {
        let info = extract_cert_info(&der)?;
        let mut certs = self.write()?;
        if let Some(existing) = certs.get_mut(&info.fingerprint) {
            if let Some(source) = source
                && !existing.sources.contains(&source)
            {
                existing.sources.push(source);
            }
            return Ok(info);
        }
        if certs
            .values()
            .any(|c| c.info.common_name == info.common_name)
        {
            info!(
                cn = %hash_cn(&info.common_name),
                "trust store holds several certificates with this common name; all are trusted"
            );
        }
        let _ = certs.insert(
            info.fingerprint.clone(),
            StoredCert {
                der,
                info: info.clone(),
                sources: source.into_iter().collect(),
            },
        );
        drop(certs);
        let _ = self.generation.fetch_add(1, Ordering::Release);
        Ok(info)
    }

    /// Remove the certificate `id` names: a SHA-256 fingerprint
    /// (colon-separated or plain hex), or a common name that exactly one
    /// certificate has.
    ///
    /// The certificate stops being trusted at once, and is then removed
    /// from every file in the data directory that holds it, including the
    /// operator's own files; a file that holds other certificates is
    /// rewritten without it. [`Removal::NotPersisted`] means a file could
    /// not be changed. An error means the store's lock was poisoned and
    /// nothing changed.
    pub fn remove_certificate(&self, id: &str) -> Result<Removal> {
        let _changes = self.lock_changes()?;
        let removed = {
            let mut certs = self.write()?;
            let keys = resolve(&certs, id);
            match keys.as_slice() {
                [] => return Ok(Removal::NotFound),
                [key] => certs.remove(key),
                _ => {
                    return Ok(Removal::Ambiguous(
                        keys.iter()
                            .filter_map(|k| certs.get(k).map(|c| c.info.clone()))
                            .collect(),
                    ));
                }
            }
        };
        let Some(removed) = removed else {
            return Ok(Removal::NotFound);
        };
        let _ = self.generation.fetch_add(1, Ordering::Release);
        info!(cn = %hash_cn(&removed.info.common_name), "removed certificate from trust store");

        let failure = removed
            .sources
            .iter()
            .filter_map(|source| remove_cert_from_file(source, &removed.info.fingerprint).err())
            .map(|e| e.to_string())
            .collect::<Vec<_>>();
        if failure.is_empty() {
            return Ok(Removal::Removed(removed.info));
        }
        // The errors name the files, and uploaded files are named after the
        // certificate's CN, so they go only to the authenticated API caller
        // (in `NotPersisted`), never to the log (#1769).
        warn!(
            cn = %hash_cn(&removed.info.common_name),
            failed_files = failure.len(),
            dir = %removed
                .sources
                .first()
                .and_then(|p| p.parent())
                .map(|d| d.display().to_string())
                .unwrap_or_default(),
            "certificate removed from memory but not from disk; it will be trusted again after a \
             restart"
        );
        Ok(Removal::NotPersisted(removed.info, failure.join("; ")))
    }

    /// Metadata for the certificates `id` names: the one with that SHA-256
    /// fingerprint (colon-separated or plain hex), or else every one with
    /// that common name.
    pub fn find_certificates(&self, id: &str) -> Result<Vec<CertInfo>> {
        let certs = self.read()?;
        Ok(resolve(&certs, id)
            .iter()
            .filter_map(|k| certs.get(k).map(|c| c.info.clone()))
            .collect())
    }

    /// Every stored certificate as concatenated PEM blocks, for TLS
    /// configurations that take a CA bundle rather than this store.
    pub fn certificates_pem(&self) -> Result<String> {
        let certs = self.read()?;
        let mut sorted: Vec<&StoredCert> = certs.values().collect();
        sorted.sort_by(|a, b| a.info.fingerprint.cmp(&b.info.fingerprint));
        Ok(sorted
            .iter()
            .map(|c| rustgate_core::pem::encode_certificate(c.der.as_ref()))
            .collect())
    }

    fn lock_changes(&self) -> Result<MutexGuard<'_, ()>> {
        self.changes.lock().map_err(|e| {
            error!("trust store change lock poisoned");
            FederationError::lock("trust store change lock poisoned", e)
        })
    }

    fn read(&self) -> Result<std::sync::RwLockReadGuard<'_, HashMap<String, StoredCert>>> {
        self.certs.read().map_err(|e| {
            error!("trust store lock poisoned");
            FederationError::lock("trust store lock poisoned", e)
        })
    }

    fn write(&self) -> Result<std::sync::RwLockWriteGuard<'_, HashMap<String, StoredCert>>> {
        self.certs.write().map_err(|e| {
            error!("trust store lock poisoned");
            FederationError::lock("trust store lock poisoned", e)
        })
    }

    /// List metadata for all stored certificates.
    pub fn list_certificates(&self) -> Result<Vec<CertInfo>> {
        let certs = self.read()?;
        Ok(certs.values().map(|c| c.info.clone()).collect())
    }

    /// Return the number of stored certificates.
    pub fn count(&self) -> Result<usize> {
        let certs = self.read()?;
        Ok(certs.len())
    }

    /// Return the current generation counter.
    ///
    /// This value increments on every `add_certificate_from_pem` or
    /// `remove_certificate` call. Consumers can compare it against a
    /// previously observed value to detect trust store changes and
    /// invalidate cached TLS configurations.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Whether `id` names a stored certificate: a SHA-256 fingerprint, or
    /// a common name at least one certificate has.
    pub fn is_trusted(&self, id: &str) -> Result<bool> {
        let certs = self.read()?;
        Ok(!resolve(&certs, id).is_empty())
    }

    /// Build a [`RootCertStore`] containing all certificates in the trust store.
    ///
    /// Used to construct TLS configurations that verify peer certificates
    /// against dynamically managed CAs.
    ///
    /// Returns an error if the internal lock is poisoned, which would
    /// otherwise silently produce an empty store and disable CA verification.
    pub fn build_root_cert_store(&self) -> Result<RootCertStore> {
        let mut store = RootCertStore::empty();

        let certs = self.certs.read().map_err(|e| {
            error!(
                "trust store lock poisoned — cannot build root cert store, CA verification disabled"
            );
            FederationError::lock("trust store lock poisoned", e)
        })?;

        for (fingerprint, cert) in certs.iter() {
            if let Err(e) = store.add(cert.der.clone()) {
                warn!(fingerprint = %fingerprint, error = %e, "failed to add certificate to root store");
            }
        }

        Ok(store)
    }

    /// Build a [`RootCertStore`] starting from a base CA PEM, then adding
    /// all certificates from the trust store.
    pub fn build_root_cert_store_with_base(&self, base_pem: &[u8]) -> Result<RootCertStore> {
        // Build the store from the base CA PEM via the shared helper; then
        // layer in per-peer certs tracked by this trust store.
        let mut store = rustgate_core::pem::parse_ca_store(base_pem)
            .map_err(|e| FederationError::pem("failed to parse base CA PEM", e))?;

        let certs = self
            .certs
            .read()
            .map_err(|e| FederationError::lock("lock poisoned", e))?;

        for (fingerprint, cert) in certs.iter() {
            if let Err(e) = store.add(cert.der.clone()) {
                warn!(fingerprint = %fingerprint, error = %e, "failed to add trust store cert to root store");
            }
        }

        Ok(store)
    }
}

/// Extract certificate metadata from DER-encoded certificate data.
fn extract_cert_info(der: &CertificateDer<'_>) -> Result<CertInfo> {
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|e| FederationError::X509(e.to_string()))?;

    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap_or("unknown")
        .to_string();

    let issuer = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap_or("unknown")
        .to_string();

    let not_before = format!("{}", cert.validity().not_before);
    let not_after = format!("{}", cert.validity().not_after);

    Ok(CertInfo {
        common_name,
        issuer,
        not_before,
        not_after,
        fingerprint: fingerprint(der),
    })
}

/// Store keys of the certificates `id` names: the one with that SHA-256
/// fingerprint (colon-separated or plain hex, any case), or else every one
/// with that common name, sorted.
fn resolve(certs: &HashMap<String, StoredCert>, id: &str) -> Vec<String> {
    let hex: String = id
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        let key = hex
            .as_bytes()
            .chunks(2)
            .map(|pair| String::from_utf8_lossy(pair).into_owned())
            .collect::<Vec<_>>()
            .join(":");
        if certs.contains_key(&key) {
            return vec![key];
        }
    }
    let mut keys: Vec<String> = certs
        .iter()
        .filter(|(_, c)| c.info.common_name == id)
        .map(|(k, _)| k.clone())
        .collect();
    keys.sort();
    keys
}

/// SHA-256 fingerprint of a DER certificate as colon-separated lowercase hex.
fn fingerprint(der: &CertificateDer<'_>) -> String {
    Sha256::digest(der.as_ref())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Write one certificate to `dir` as `{CN}-{fingerprint prefix}.pem` and
/// return the path. The fingerprint keeps CAs that share a common name in
/// separate files.
fn persist_cert_to_disk(dir: &Path, info: &CertInfo, der: &CertificateDer<'_>) -> Result<PathBuf> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| {
            FederationError::io(
                format!("failed to create trust store directory {}", dir.display()),
                e,
            )
        })?;
    }
    let prefix: String = info
        .fingerprint
        .chars()
        .filter(|c| *c != ':')
        .take(16)
        .collect();
    // A CN may be up to 64 characters by RFC 5280 but is not enforced;
    // cap the name part so a long one cannot exceed the 255-byte file
    // name limit and make the upload fail.
    let name: String = sanitize_filename(&info.common_name)
        .chars()
        .take(MAX_FILE_STEM_CHARS)
        .collect();
    let path = dir.join(format!("{name}-{prefix}.pem"));
    write_atomically(
        &path,
        rustgate_core::pem::encode_certificate(der.as_ref()).as_bytes(),
    )?;
    Ok(path)
}

/// Longest CN part of a written certificate's file name, in characters.
/// A sanitized character is at most 4 bytes, so with the 22-byte
/// `-{16 hex}.pem` suffix the name stays under 255 bytes.
const MAX_FILE_STEM_CHARS: usize = 56;

/// Replace `path` with `contents` so a crash leaves the old file or the
/// new one, never a truncated mix. The temporary file ends in `.tmp`, so
/// [`TrustStore::load_from_directory`] never loads one left by a crash.
/// Renaming over a symlink replaces the link, not the file it points to.
fn write_atomically(path: &Path, contents: &[u8]) -> Result<()> {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{file_name}.tmp"));
    let written = fs::File::create(&tmp).and_then(|mut file| {
        std::io::Write::write_all(&mut file, contents)?;
        file.sync_all()
    });
    let result = written
        .and_then(|()| fs::rename(&tmp, path))
        .and_then(|()| sync_parent_dir(path));
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(FederationError::io(
            format!("failed to write {}", path.display()),
            e,
        ));
    }
    Ok(())
}

/// Flush the directory holding `path`, so a rename or unlink just made in
/// it survives a power loss. Without this a removed CA can reappear after
/// a crash even though the API reported it removed. Not needed on
/// platforms without directory handles.
#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => fs::File::open(dir)?.sync_all(),
        _ => Ok(()),
    }
}

/// See the unix version: directory entries cannot be flushed this way here.
#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Remove the certificate with `fingerprint` from the PEM file at `path`:
/// delete the file if nothing else is left in it, else rewrite it with the
/// remaining certificates. A file that is already gone is not an error.
fn remove_cert_from_file(path: &Path, fingerprint_hex: &str) -> Result<()> {
    let pem = match fs::read(path) {
        Ok(pem) => pem,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(FederationError::io(
                format!("failed to read {}", path.display()),
                e,
            ));
        }
    };
    let keep: Vec<CertificateDer<'static>> = rustgate_core::pem::parse_certs(&pem)
        .map_err(|e| FederationError::pem(format!("failed to parse {}", path.display()), e))?
        .into_iter()
        .filter(|der| fingerprint(der) != fingerprint_hex)
        .collect();
    if keep.is_empty() {
        return match fs::remove_file(path).and_then(|()| sync_parent_dir(path)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(FederationError::io(
                format!("failed to delete {}", path.display()),
                e,
            )),
        };
    }
    let remaining: String = keep
        .iter()
        .map(|der| rustgate_core::pem::encode_certificate(der.as_ref()))
        .collect();
    write_atomically(path, remaining.as_bytes())
}

/// Sanitize a certificate common name for use as a filename.
///
/// Replaces every character that is not alphanumeric, `-`, `_`, or `.`
/// with a single underscore. This produces a filename that is safe on
/// every common filesystem (POSIX, NTFS, FAT, APFS) without depending
/// on path-quoting at the syscall site.
///
/// This is one of four sanitization helpers in the workspace; see the
/// matrix in [`rustgate_core::sanitize`] for the full set of helpers
/// and the rationale for why their rules differ. Output bytes for any
/// given input are pinned by `sanitize_filename_byte_stable_for_known_inputs`.
///
/// Note that `c.is_alphanumeric()` accepts non-ASCII alphanumerics
/// (e.g. the Cyrillic 'а', U+0430). This is intentional: a CN that
/// legitimately contains non-Latin script should round-trip through
/// the trust-store layout without losing identifying information. The
/// CN itself has already been authenticated by the certificate-issuance
/// path before reaching this helper, so there is no Unicode-equivalence
/// spoofing surface to defend against here.
fn sanitize_filename(cn: &str) -> String {
    cn.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
#[allow(unused_results, clippy::unwrap_used, clippy::panic)]
mod tests {
    use rustgate_test_utils::certs::TestCa;

    use super::*;

    #[test]
    fn still_trusted_by_reports_ca_file_and_v2_snapshot() {
        let in_ca_file = TestCa::new("CA File Root");
        let v2_only = TestCa::new("V2 Snapshot Root");
        let elsewhere = TestCa::new("Store Only Root");
        let store = TrustStore::new(None);
        let fp = |pem: &str| {
            let der = rustgate_core::pem::parse_certs(pem.as_bytes()).expect("pem");
            fingerprint(&der[0])
        };

        // Nothing recorded: nothing can be reported.
        assert!(store.still_trusted_by(&fp(&in_ca_file.cert_pem)).is_empty());

        let v2_pem = format!("{}\n{}", in_ca_file.cert_pem, v2_only.cert_pem);
        store.record_other_trust(in_ca_file.cert_pem.as_bytes(), Some(v2_pem.as_bytes()));
        assert_eq!(
            store.still_trusted_by(&fp(&in_ca_file.cert_pem)),
            vec![StillTrustedBy::CaFile, StillTrustedBy::V2UntilRestart]
        );
        assert_eq!(
            store.still_trusted_by(&fp(&v2_only.cert_pem)),
            vec![StillTrustedBy::V2UntilRestart]
        );
        assert!(store.still_trusted_by(&fp(&elsewhere.cert_pem)).is_empty());

        // Only the first record counts.
        store.record_other_trust(elsewhere.cert_pem.as_bytes(), None);
        assert!(store.still_trusted_by(&fp(&elsewhere.cert_pem)).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn sync_parent_dir_accepts_a_real_directory_and_a_bare_name() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("ca.pem");
        fs::write(&file, b"x").expect("write");
        sync_parent_dir(&file).expect("flush the containing directory");
        // A bare file name has an empty parent: nothing to flush.
        sync_parent_dir(Path::new("ca.pem")).expect("bare name");
    }

    /// Generate a self-signed CA certificate for testing.
    fn test_ca_pem() -> Vec<u8> {
        let ca = rustgate_test_utils::certs::TestCa::new("Test CA 1");
        ca.cert_pem.into_bytes()
    }

    /// Generate a second self-signed CA certificate for testing.
    fn test_ca_pem_2() -> Vec<u8> {
        let ca = rustgate_test_utils::certs::TestCa::new("Test CA 2");
        ca.cert_pem.into_bytes()
    }

    #[test]
    fn new_creates_empty_store() {
        let store = TrustStore::new(None);
        assert_eq!(store.count().unwrap(), 0);
        assert!(store.list_certificates().unwrap().is_empty());
    }

    #[test]
    fn debug_output() {
        let store = TrustStore::new(None);
        let debug = format!("{store:?}");
        assert!(debug.contains("TrustStore"));
        assert!(debug.contains("count"));
    }

    #[test]
    fn add_certificate_from_pem() {
        let store = TrustStore::new(None);
        let pem = test_ca_pem();

        let info = store
            .add_certificate_from_pem(&pem)
            .expect("add certificate");

        assert!(!info.common_name.is_empty());
        assert!(!info.fingerprint.is_empty());
        assert_eq!(store.count().unwrap(), 1);
    }

    #[test]
    fn add_certificate_invalid_pem_fails() {
        let store = TrustStore::new(None);
        let result = store.add_certificate_from_pem(b"not valid PEM data");
        assert!(result.is_err());
    }

    #[test]
    fn add_certificate_empty_pem_fails() {
        let store = TrustStore::new(None);
        let result = store.add_certificate_from_pem(b"");
        assert!(result.is_err());
    }

    #[test]
    fn certificates_pem_round_trips() {
        let store = TrustStore::new(None);
        let pem = test_ca_pem();
        let _ = store
            .add_certificate_from_pem(&pem)
            .expect("add certificate");
        assert_eq!(
            rustgate_core::pem::parse_certs(store.certificates_pem().unwrap().as_bytes()).unwrap(),
            rustgate_core::pem::parse_certs(&pem).unwrap()
        );
    }

    #[test]
    fn certificates_pem_empty_store() {
        assert_eq!(TrustStore::new(None).certificates_pem().unwrap(), "");
    }

    #[test]
    fn find_certificates_by_cn_or_fingerprint() {
        let store = TrustStore::new(None);
        let info = store
            .add_certificate_from_pem(&test_ca_pem())
            .expect("add certificate");

        assert_eq!(
            store.find_certificates(&info.common_name).unwrap(),
            vec![info.clone()]
        );
        assert_eq!(
            store.find_certificates(&info.fingerprint).unwrap(),
            vec![info.clone()]
        );
        let plain = info.fingerprint.replace(':', "").to_ascii_uppercase();
        assert_eq!(store.find_certificates(&plain).unwrap(), vec![info]);
    }

    #[test]
    fn find_certificates_nonexistent_is_empty() {
        let store = TrustStore::new(None);
        assert!(store.find_certificates("nonexistent").unwrap().is_empty());
        assert!(
            store
                .find_certificates(&"ab".repeat(32))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn remove_certificate() {
        let store = TrustStore::new(None);
        let info = store
            .add_certificate_from_pem(&test_ca_pem())
            .expect("add certificate");

        assert_eq!(
            store.remove_certificate(&info.common_name).unwrap(),
            Removal::Removed(info.clone())
        );
        assert_eq!(store.count().unwrap(), 0);
        assert!(!store.is_trusted(&info.fingerprint).unwrap());
    }

    #[test]
    fn remove_nonexistent_is_not_found() {
        let store = TrustStore::new(None);
        assert_eq!(
            store.remove_certificate("nonexistent").unwrap(),
            Removal::NotFound
        );
    }

    #[test]
    fn list_certificates() {
        let store = TrustStore::new(None);
        let _ = store
            .add_certificate_from_pem(&test_ca_pem())
            .expect("add cert 1");
        let _ = store
            .add_certificate_from_pem(&test_ca_pem_2())
            .expect("add cert 2");
        assert_eq!(store.list_certificates().unwrap().len(), 2);
    }

    #[test]
    fn is_trusted() {
        let store = TrustStore::new(None);
        let pem = test_ca_pem();
        let info = store
            .add_certificate_from_pem(&pem)
            .expect("add certificate");

        assert!(store.is_trusted(&info.common_name).unwrap());
        assert!(!store.is_trusted("untrusted").unwrap());
    }

    #[test]
    fn is_trusted_after_remove() {
        let store = TrustStore::new(None);
        let pem = test_ca_pem();
        let info = store
            .add_certificate_from_pem(&pem)
            .expect("add certificate");

        assert!(store.is_trusted(&info.common_name).unwrap());
        store.remove_certificate(&info.common_name).unwrap();
        assert!(!store.is_trusted(&info.common_name).unwrap());
    }

    #[test]
    fn build_root_cert_store() {
        let store = TrustStore::new(None);
        let pem = test_ca_pem();
        store.add_certificate_from_pem(&pem).expect("add cert");

        let root_store = store.build_root_cert_store().unwrap();
        assert!(!root_store.is_empty());
    }

    #[test]
    fn build_root_cert_store_empty() {
        let store = TrustStore::new(None);
        let root_store = store.build_root_cert_store().unwrap();
        assert!(root_store.is_empty());
    }

    #[test]
    fn build_root_cert_store_with_base() {
        let store = TrustStore::new(None);
        let base_pem = test_ca_pem();
        let extra_pem = test_ca_pem_2();
        store.add_certificate_from_pem(&extra_pem).expect("add");

        let root_store = store
            .build_root_cert_store_with_base(&base_pem)
            .expect("build");
        assert!(!root_store.is_empty());
    }

    #[test]
    fn build_root_cert_store_with_base_invalid_pem_fails() {
        let store = TrustStore::new(None);
        let result = store.build_root_cert_store_with_base(b"not valid PEM");
        assert!(result.is_err());
    }

    #[test]
    fn load_from_directory_creates_dir_if_missing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let trust_dir = dir.path().join("trust");

        let store = TrustStore::load_from_directory(&trust_dir).expect("load");
        assert_eq!(store.count().unwrap(), 0);
        assert!(trust_dir.exists());
    }

    #[test]
    fn load_from_directory_reads_pem_files() {
        let dir = tempfile::tempdir().expect("temp dir");
        let trust_dir = dir.path().join("trust");
        fs::create_dir_all(&trust_dir).expect("create dir");

        // Write a test cert
        let pem = test_ca_pem();
        fs::write(trust_dir.join("test-ca.pem"), &pem).expect("write cert");

        let store = TrustStore::load_from_directory(&trust_dir).expect("load");
        assert_eq!(store.count().unwrap(), 1);
    }

    #[test]
    fn load_from_directory_ignores_non_cert_files() {
        let dir = tempfile::tempdir().expect("temp dir");
        let trust_dir = dir.path().join("trust");
        fs::create_dir_all(&trust_dir).expect("create dir");

        // Write non-cert files
        fs::write(trust_dir.join("notes.txt"), "not a cert").expect("write");
        fs::write(trust_dir.join("config.json"), "{}").expect("write");

        let store = TrustStore::load_from_directory(&trust_dir).expect("load");
        assert_eq!(store.count().unwrap(), 0);
    }

    #[test]
    fn load_from_directory_skips_invalid_certs() {
        let dir = tempfile::tempdir().expect("temp dir");
        let trust_dir = dir.path().join("trust");
        fs::create_dir_all(&trust_dir).expect("create dir");

        // Write an invalid PEM file
        fs::write(trust_dir.join("bad.pem"), "invalid pem data").expect("write");

        // Write a valid cert
        let pem = test_ca_pem();
        fs::write(trust_dir.join("good.pem"), &pem).expect("write cert");

        let store = TrustStore::load_from_directory(&trust_dir).expect("load");
        assert_eq!(store.count().unwrap(), 1);
    }

    #[test]
    fn add_persists_to_disk() {
        let dir = tempfile::tempdir().expect("temp dir");
        let trust_dir = dir.path().join("trust");
        fs::create_dir_all(&trust_dir).expect("create dir");

        let store = TrustStore::new(Some(trust_dir.clone()));
        let pem = test_ca_pem();
        let info = store
            .add_certificate_from_pem(&pem)
            .expect("add certificate");

        // One file, named after the CN and the fingerprint.
        let names = pem_files(&trust_dir);
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(names[0].starts_with(&sanitize_filename(&info.common_name)));
        assert!(names[0].contains(&info.fingerprint.replace(':', "")[..16]));
    }

    #[test]
    fn remove_deletes_from_disk() {
        let dir = tempfile::tempdir().expect("temp dir");
        let trust_dir = dir.path().join("trust");
        fs::create_dir_all(&trust_dir).expect("create dir");

        let store = TrustStore::new(Some(trust_dir.clone()));
        let pem = test_ca_pem();
        let info = store
            .add_certificate_from_pem(&pem)
            .expect("add certificate");

        assert_eq!(pem_files(&trust_dir).len(), 1);

        let _ = store.remove_certificate(&info.common_name).unwrap();
        assert!(pem_files(&trust_dir).is_empty());
    }

    #[test]
    fn disk_persistence_round_trip() {
        let dir = tempfile::tempdir().expect("temp dir");
        let trust_dir = dir.path().join("trust");

        // Add via store (persists to disk)
        let pem = test_ca_pem();
        {
            let store = TrustStore::load_from_directory(&trust_dir).expect("load");
            store.add_certificate_from_pem(&pem).expect("add");
            assert_eq!(store.count().unwrap(), 1);
        }

        // Load from directory again
        {
            let store = TrustStore::load_from_directory(&trust_dir).expect("load");
            assert_eq!(store.count().unwrap(), 1);
        }
    }

    #[test]
    fn adding_the_same_certificate_twice_is_a_no_op() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = TrustStore::new(Some(dir.path().to_path_buf()));
        let pem = test_ca_pem();

        let info1 = store.add_certificate_from_pem(&pem).expect("add first");
        let generation = store.generation();
        let info2 = store.add_certificate_from_pem(&pem).expect("add second");

        assert_eq!(info1, info2);
        assert_eq!(store.count().unwrap(), 1);
        assert_eq!(store.generation(), generation);
        assert_eq!(pem_files(dir.path()).len(), 1);
    }

    /// Two CAs with the same CN, as across a CA rollover, are both
    /// trusted, from the API and from the directory (#85 of the audit).
    #[test]
    fn cas_sharing_a_cn_are_all_trusted() {
        let old_ca = TestCa::new("Federation CA");
        let new_ca = TestCa::new("Federation CA");
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("old-ca.pem"), &old_ca.cert_pem).unwrap();
        fs::write(dir.path().join("new-ca.pem"), &new_ca.cert_pem).unwrap();

        let store = TrustStore::load_from_directory(dir.path()).expect("load");
        assert_eq!(store.count().unwrap(), 2);
        assert_eq!(store.build_root_cert_store().unwrap().len(), 2);

        let api = TrustStore::new(None);
        let _ = api
            .add_certificate_from_pem(old_ca.cert_pem.as_bytes())
            .unwrap();
        let _ = api
            .add_certificate_from_pem(new_ca.cert_pem.as_bytes())
            .unwrap();
        assert_eq!(api.count().unwrap(), 2);
    }

    /// A common name several certificates share names none of them for
    /// removal; each is removed by its fingerprint.
    #[test]
    fn a_shared_cn_is_ambiguous_for_removal() {
        let store = TrustStore::new(None);
        let a = store
            .add_certificate_from_pem(TestCa::new("Shared").cert_pem.as_bytes())
            .unwrap();
        let b = store
            .add_certificate_from_pem(TestCa::new("Shared").cert_pem.as_bytes())
            .unwrap();

        match store.remove_certificate("Shared").unwrap() {
            Removal::Ambiguous(matches) => {
                let mut want = vec![a.clone(), b.clone()];
                want.sort_by(|x, y| x.fingerprint.cmp(&y.fingerprint));
                assert_eq!(matches, want);
            }
            other => panic!("expected Ambiguous, got {}", variant(&other)),
        }
        assert_eq!(store.count().unwrap(), 2);
        assert_eq!(
            store.remove_certificate(&a.fingerprint).unwrap(),
            Removal::Removed(a)
        );
        assert_eq!(store.find_certificates("Shared").unwrap(), vec![b.clone()]);
        assert_eq!(
            store.remove_certificate("Shared").unwrap(),
            Removal::Removed(b)
        );
    }

    /// Removing a CA loaded from the operator's own file deletes that
    /// file, so the CA is not trusted again after a restart (#84).
    #[test]
    fn removal_deletes_the_operators_file() {
        let ca = TestCa::new("Partner CA");
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("partner.crt"), &ca.cert_pem).unwrap();

        let store = TrustStore::load_from_directory(dir.path()).expect("load");
        // Loading does not write a second copy.
        assert_eq!(pem_files(dir.path()), vec!["partner.crt".to_string()]);
        assert!(matches!(
            store.remove_certificate("Partner CA").unwrap(),
            Removal::Removed(_)
        ));
        assert!(pem_files(dir.path()).is_empty());
        let reloaded = TrustStore::load_from_directory(dir.path()).expect("reload");
        assert_eq!(reloaded.count().unwrap(), 0);
    }

    /// Files written by earlier versions, named after the CN alone, are
    /// removed too.
    #[test]
    fn removal_deletes_files_from_earlier_versions() {
        let ca = TestCa::new("Legacy CA");
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("Legacy_CA.pem"), &ca.cert_pem).unwrap();
        let store = TrustStore::load_from_directory(dir.path()).expect("load");
        let _ = store.remove_certificate("Legacy CA").unwrap();
        assert!(pem_files(dir.path()).is_empty());
    }

    /// Every certificate in a bundle file is indexed, so each is visible
    /// and removable; removing one rewrites the file with the rest (#86).
    #[test]
    fn every_certificate_in_a_bundle_file_is_indexed() {
        let a = TestCa::new("Bundle A");
        let b = TestCa::new("Bundle B");
        let dir = tempfile::tempdir().expect("temp dir");
        let bundle = dir.path().join("bundle.pem");
        fs::write(&bundle, format!("{}{}", a.cert_pem, b.cert_pem)).unwrap();

        let store = TrustStore::load_from_directory(dir.path()).expect("load");
        assert_eq!(store.count().unwrap(), 2);
        assert!(matches!(
            store.remove_certificate("Bundle A").unwrap(),
            Removal::Removed(_)
        ));
        let left = rustgate_core::pem::parse_certs(&fs::read(&bundle).unwrap()).unwrap();
        assert_eq!(
            left,
            rustgate_core::pem::parse_certs(b.cert_pem.as_bytes()).unwrap()
        );
        let reloaded = TrustStore::load_from_directory(dir.path()).expect("reload");
        assert_eq!(reloaded.find_certificates("Bundle A").unwrap(), vec![]);
        assert_eq!(reloaded.find_certificates("Bundle B").unwrap().len(), 1);
    }

    /// After an upgrade the same CA can sit in two files: the operator's
    /// own and the `{CN}.pem` copy older versions wrote. Removal deletes
    /// both, so neither brings it back after a restart.
    #[test]
    fn removal_deletes_every_file_that_holds_the_certificate() {
        let ca = TestCa::new("Partner CA");
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("partner.crt"), &ca.cert_pem).unwrap();
        fs::write(dir.path().join("Partner_CA.pem"), &ca.cert_pem).unwrap();

        let store = TrustStore::load_from_directory(dir.path()).expect("load");
        assert_eq!(store.count().unwrap(), 1);
        assert!(matches!(
            store.remove_certificate("Partner CA").unwrap(),
            Removal::Removed(_)
        ));
        assert!(pem_files(dir.path()).is_empty());
        let reloaded = TrustStore::load_from_directory(dir.path()).expect("reload");
        assert_eq!(reloaded.count().unwrap(), 0);
    }

    /// Removals racing on one bundle file must not write back what the
    /// other removed: every removed CA stays gone after a restart.
    #[test]
    fn concurrent_removals_from_one_bundle_all_stick() {
        const CAS: usize = 8;
        let cas: Vec<TestCa> = (0..CAS)
            .map(|i| TestCa::new(&format!("Racer {i}")))
            .collect();
        for _ in 0..20 {
            let dir = tempfile::tempdir().expect("temp dir");
            let bundle: String = cas.iter().map(|ca| ca.cert_pem.as_str()).collect();
            fs::write(dir.path().join("bundle.pem"), bundle).unwrap();
            let store = TrustStore::load_from_directory(dir.path()).expect("load");
            let barrier = std::sync::Barrier::new(CAS);
            std::thread::scope(|scope| {
                for i in 0..CAS {
                    let (store, barrier) = (&store, &barrier);
                    let _ = scope.spawn(move || {
                        let _ = barrier.wait();
                        let removal = store.remove_certificate(&format!("Racer {i}")).unwrap();
                        assert!(
                            matches!(removal, Removal::Removed(_)),
                            "{}",
                            variant(&removal)
                        );
                    });
                }
            });
            let reloaded = TrustStore::load_from_directory(dir.path()).expect("reload");
            assert_eq!(reloaded.count().unwrap(), 0, "a removed CA came back");
        }
    }

    /// A common name too long for a file name is still accepted, and the
    /// file it is written to can be found and removed.
    #[test]
    fn long_common_names_can_be_uploaded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = TrustStore::new(Some(dir.path().to_path_buf()));
        let cn = "C".repeat(300);
        let info = store
            .add_certificate_from_pem(TestCa::new(&cn).cert_pem.as_bytes())
            .expect("add");
        assert_eq!(pem_files(dir.path()).len(), 1);
        assert!(matches!(
            store.remove_certificate(&info.fingerprint).unwrap(),
            Removal::Removed(_)
        ));
        assert!(pem_files(dir.path()).is_empty());
    }

    /// Rewriting a bundle replaces a symlink rather than writing through
    /// it, and leaves no temporary file behind.
    #[cfg(unix)]
    #[test]
    fn rewriting_a_symlinked_bundle_leaves_its_target_alone() {
        let a = TestCa::new("Link A");
        let b = TestCa::new("Link B");
        let outside = tempfile::tempdir().expect("temp dir");
        let target = outside.path().join("system.pem");
        let both = format!("{}{}", a.cert_pem, b.cert_pem);
        fs::write(&target, &both).unwrap();
        let dir = tempfile::tempdir().expect("temp dir");
        std::os::unix::fs::symlink(&target, dir.path().join("bundle.pem")).unwrap();

        let store = TrustStore::load_from_directory(dir.path()).expect("load");
        assert!(matches!(
            store.remove_certificate("Link A").unwrap(),
            Removal::Removed(_)
        ));
        assert_eq!(fs::read_to_string(&target).unwrap(), both);
        let names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, vec!["bundle.pem".to_string()]);
        let reloaded = TrustStore::load_from_directory(dir.path()).expect("reload");
        assert_eq!(reloaded.find_certificates("Link A").unwrap(), vec![]);
        assert_eq!(reloaded.find_certificates("Link B").unwrap().len(), 1);
    }

    /// An upload must hold exactly one certificate: otherwise the others
    /// would be trust anchors the API cannot list or remove (#86).
    #[test]
    fn uploads_with_several_certificates_are_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = TrustStore::new(Some(dir.path().to_path_buf()));
        let bundle = format!(
            "{}{}",
            TestCa::new("One").cert_pem,
            TestCa::new("Two").cert_pem
        );
        assert!(store.add_certificate_from_pem(bundle.as_bytes()).is_err());
        assert_eq!(store.count().unwrap(), 0);
        assert!(pem_files(dir.path()).is_empty());
    }

    /// A file that cannot be changed leaves the certificate untrusted now,
    /// and says it will be trusted again after a restart.
    #[cfg(unix)]
    #[test]
    fn removal_reports_a_file_it_cannot_change() {
        use std::os::unix::fs::PermissionsExt;

        let ca = TestCa::new("Pinned CA");
        let dir = tempfile::tempdir().expect("temp dir");
        let trust = dir.path().join("trust");
        fs::create_dir_all(&trust).unwrap();
        fs::write(trust.join("pinned.pem"), &ca.cert_pem).unwrap();
        let store = TrustStore::load_from_directory(&trust).expect("load");

        fs::set_permissions(&trust, fs::Permissions::from_mode(0o500)).unwrap();
        let removal = store.remove_certificate("Pinned CA").unwrap();
        fs::set_permissions(&trust, fs::Permissions::from_mode(0o700)).unwrap();
        // Running as root ignores the permission bits.
        if pem_files(&trust).is_empty() {
            return;
        }
        assert!(
            matches!(removal, Removal::NotPersisted(..)),
            "expected NotPersisted, got {}",
            variant(&removal)
        );
        // The error names the file, so the operator can remove it by hand.
        assert!(matches!(&removal, Removal::NotPersisted(_, e) if e.contains("pinned.pem")));
        assert!(!store.is_trusted("Pinned CA").unwrap());
    }

    /// The variant name alone, for assertion messages that must not print
    /// certificate details.
    fn variant(removal: &Removal) -> &'static str {
        match removal {
            Removal::Removed(_) => "Removed",
            Removal::NotPersisted(..) => "NotPersisted",
            Removal::NotFound => "NotFound",
            Removal::Ambiguous(_) => "Ambiguous",
        }
    }

    /// Names of the `.pem` and `.crt` files in `dir`, sorted.
    fn pem_files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".pem") || n.ends_with(".crt"))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn cert_info_serialization() {
        let info = CertInfo {
            common_name: "Test CA".into(),
            issuer: "Test CA".into(),
            not_before: "2024-01-01".into(),
            not_after: "2025-01-01".into(),
            fingerprint: "aa:bb:cc".into(),
        };

        let json = serde_json::to_string(&info).expect("serialize");
        let parsed: CertInfo = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.common_name, "Test CA");
        assert_eq!(parsed.fingerprint, "aa:bb:cc");
    }

    #[test]
    fn sanitize_filename_replaces_special_chars() {
        assert_eq!(sanitize_filename("my-cert.pem"), "my-cert.pem");
        assert_eq!(sanitize_filename("My CA/Root"), "My_CA_Root");
        assert_eq!(sanitize_filename("cert with spaces"), "cert_with_spaces");
        assert_eq!(sanitize_filename("a@b#c$d"), "a_b_c_d");
    }

    #[test]
    fn sanitize_filename_byte_stable_for_known_inputs() {
        // Pins the exact output bytes for a corpus of inputs spanning
        // every documented behavior class of `sanitize_filename`. The
        // matrix in `rustgate_core::sanitize` claims byte-stable output;
        // a wire-visible change here would rename existing trust-store
        // files on disk and break operator-facing trust layouts.
        let cases: &[(&str, &str)] = &[
            ("plain", "plain"),
            ("my-cert.pem", "my-cert.pem"),
            ("My CA/Root", "My_CA_Root"),
            ("cert with spaces", "cert_with_spaces"),
            ("a@b#c$d", "a_b_c_d"),
            // Path-traversal attempt collapses to underscores.
            ("../etc/passwd", ".._etc_passwd"),
            // Control char becomes underscore (NOT U+FFFD — distinguishes
            // from `sanitize_for_log`).
            ("a\nb", "a_b"),
            ("a\tb", "a_b"),
            // Non-ASCII alphanumeric is preserved (CN with non-Latin
            // script must round-trip).
            ("caf\u{00e9}", "caf\u{00e9}"),
            // Underscore and dot pass through.
            ("_..__", "_..__"),
            ("", ""),
        ];
        for (input, expected) in cases {
            assert_eq!(
                sanitize_filename(input),
                *expected,
                "byte-stable output regression for input {input:?}"
            );
        }
    }

    #[test]
    fn matrix_invariant_sanitize_filename_uses_underscore_not_u_fffd() {
        // Pinned axis from the module-doc matrix in `rustgate_core::sanitize`:
        // `sanitize_filename` REPLACES with `_`, NOT with `U+FFFD`. The
        // matrix claim "filename helper uses '_' as the replacement
        // character" is wire-visible — a regression that switched to
        // `U+FFFD` would create non-ASCII filenames (legal on most
        // filesystems, but a behavior change downstream tooling would
        // not expect).
        let out = sanitize_filename("a/b");
        assert!(
            !out.contains('\u{FFFD}'),
            "filename must not contain U+FFFD, got {out:?}"
        );
        assert_eq!(out, "a_b");
    }

    #[test]
    fn fingerprint_format_is_colon_separated_hex() {
        let store = TrustStore::new(None);
        let pem = test_ca_pem();
        let info = store
            .add_certificate_from_pem(&pem)
            .expect("add certificate");

        // Should be colon-separated hex pairs
        assert!(info.fingerprint.contains(':'));
        let parts: Vec<&str> = info.fingerprint.split(':').collect();
        assert_eq!(parts.len(), 32); // SHA-256 = 32 bytes
        for part in parts {
            assert_eq!(part.len(), 2);
            assert!(part.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn load_reads_crt_files_too() {
        let dir = tempfile::tempdir().expect("temp dir");
        let trust_dir = dir.path().join("trust");
        fs::create_dir_all(&trust_dir).expect("create dir");

        let pem = test_ca_pem();
        fs::write(trust_dir.join("test-ca.crt"), &pem).expect("write cert");

        let store = TrustStore::load_from_directory(&trust_dir).expect("load");
        assert_eq!(store.count().unwrap(), 1);
    }

    #[test]
    fn load_skips_directories() {
        let dir = tempfile::tempdir().expect("temp dir");
        let trust_dir = dir.path().join("trust");
        fs::create_dir_all(&trust_dir).expect("create dir");
        fs::create_dir_all(trust_dir.join("subdir.pem")).expect("create subdir");

        let pem = test_ca_pem();
        fs::write(trust_dir.join("valid.pem"), &pem).expect("write cert");

        let store = TrustStore::load_from_directory(&trust_dir).expect("load");
        assert_eq!(store.count().unwrap(), 1);
    }
}

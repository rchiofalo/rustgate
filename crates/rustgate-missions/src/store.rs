// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Filesystem-backed data-package store.
//!
//! Each package lives on disk as two files:
//!
//! ```text
//! {base_dir}/{hash}.zip          — raw ZIP body
//! {base_dir}/{hash}.meta.json    — sidecar metadata + HMAC-SHA256 tag
//! ```
//!
//! `{hash}` is the hex-encoded SHA-256 of the ZIP body, so identical
//! uploads collapse to a single on-disk entry. The sidecar is a
//! signed JSON envelope: `{ meta, tag }` where `tag` is an
//! HMAC-SHA256 over the canonical metadata blob (`hash || size ||
//! name || creator_uid || upload_time`) under the store's integrity
//! key. Tags are verified on every read using
//! [`rustgate_core::crypto::hmac_sha256_verify`], so an attacker who
//! tampers with the sidecar JSON cannot redirect a download by
//! rewriting the package name without also producing a valid HMAC.
//!
//! The tag alone does not bind a sidecar to its file or its body, so
//! every read also checks that the sidecar describes the hash it is
//! stored under and names [`crate::ZIP_MIME_TYPE`], and a download
//! checks that the body still hashes to its name. A copied sidecar,
//! a rewritten media type or a replaced body is refused like a bad
//! tag.
//!
//! # Concurrency model
//!
//! The store is `Send + Sync` and may be cloned cheaply. All
//! mutating operations (`upload`, `delete`) take an internal write
//! lock that serialises capacity arithmetic; reads (`download`,
//! `list`, `metadata`) run lock-free against the disk.
//!
//! The capacity counter is rebuilt on construction by walking the
//! base directory; uploads that race against a delete may briefly
//! observe a stale total, but the subsequent capacity check uses
//! the post-add total against the configured cap, so a soak test
//! cannot drive the store past `max_total_bytes`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use tokio::fs;
use tokio::sync::Mutex;

use crate::error::{MissionsError, Result};
use crate::{DEFAULT_MAX_PACKAGE_BYTES, DEFAULT_MAX_TOTAL_BYTES, ZIP_MIME_TYPE};

/// Tunable size caps for a [`PackageStore`].
#[derive(Debug, Clone)]
pub struct StoreLimits {
    /// Maximum sum of every package body in bytes. Uploads that
    /// would push the running total past this number are rejected
    /// with [`MissionsError::CapacityExceeded`]. Default:
    /// [`crate::DEFAULT_MAX_TOTAL_BYTES`] (1 GiB).
    pub max_total_bytes: u64,
    /// Maximum size of a single uploaded package body. Default:
    /// [`crate::DEFAULT_MAX_PACKAGE_BYTES`] (50 MiB).
    pub max_package_bytes: u64,
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_package_bytes: DEFAULT_MAX_PACKAGE_BYTES,
        }
    }
}

impl StoreLimits {
    /// Override [`StoreLimits::max_total_bytes`] with a builder-style
    /// setter so test code and CLI parsers can tune one cap without
    /// re-stating both.
    #[must_use]
    pub fn with_max_total_bytes(mut self, bytes: u64) -> Self {
        self.max_total_bytes = bytes;
        self
    }

    /// Override [`StoreLimits::max_package_bytes`].
    #[must_use]
    pub fn with_max_package_bytes(mut self, bytes: u64) -> Self {
        self.max_package_bytes = bytes;
        self
    }
}

/// Metadata sidecar for a stored package.
///
/// The fields are persisted to `{hash}.meta.json` and returned by
/// the listing/download APIs. The HMAC tag is held alongside in the
/// sidecar wrapper but is not exposed in the public API — it is an
/// integrity-check artefact, not user-visible content.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PackageMeta {
    /// Lowercase hex SHA-256 of the package body.
    pub hash: String,
    /// Operator-supplied display name (filename of the multipart
    /// upload, or the manifest `<Configuration name=…>` value).
    pub name: String,
    /// Identity that uploaded the package. Populated from the
    /// authenticated subject of the upload request — the HTTP layer
    /// in `rustgate-admin` derives this from the bearer-token
    /// principal.
    pub creator_uid: String,
    /// IANA media type for the body, served as the download's
    /// `Content-Type`. Always [`crate::ZIP_MIME_TYPE`]: the integrity
    /// tag does not cover this field, so reads refuse a sidecar that
    /// names any other type. Storing other types needs the field added
    /// to the tag under a new sidecar version.
    pub mime_type: String,
    /// Body size in bytes.
    pub size: u64,
    /// Upload timestamp as POSIX seconds since the Unix epoch.
    pub upload_time: u64,
}

/// On-disk envelope wrapping [`PackageMeta`] with an HMAC tag.
///
/// Persisted to `{hash}.meta.json`. The tag covers the canonical
/// byte sequence `hash || size || name || creator_uid || upload_time`
/// (see [`canonical_tag_input`]). On download we recompute the tag
/// over the freshly-read [`PackageMeta`] and compare in constant
/// time before serving the body.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct SidecarEnvelope {
    /// Inner metadata.
    meta: PackageMeta,
    /// Lowercase hex HMAC-SHA256 over the canonical metadata blob.
    tag: String,
}

/// Filesystem-backed package store.
///
/// Cheap to clone — the inner state is `Arc<…>` so cloning duplicates
/// only the handle, not the underlying state.
#[derive(Debug, Clone)]
pub struct PackageStore {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    base_dir: PathBuf,
    limits: StoreLimits,
    /// Integrity key for HMAC-SHA256 sidecar tagging. Held as raw
    /// bytes so [`rustgate_core::crypto::hmac_sha256_tag`] can
    /// consume `&[u8]` directly. Wrapped in `Arc<Vec<u8>>` so a
    /// follow-up that needs to rotate the key without rebuilding
    /// the whole store can swap the inner `Vec`.
    integrity_key: Arc<Vec<u8>>,
    /// Serialises capacity arithmetic for `upload`/`delete`. Reads
    /// (`download`, `list`, `metadata`) bypass this lock entirely.
    write_lock: Mutex<u64>,
}

impl PackageStore {
    /// Create a store rooted at `base_dir`, with `integrity_key`
    /// used for HMAC-SHA256 tagging of sidecar metadata.
    ///
    /// The directory is created if missing. The current sum of
    /// stored package bodies is computed by walking the directory
    /// and reading every `*.meta.json` sidecar; corrupt or
    /// HMAC-mismatched sidecars are skipped (logged at warn) so a
    /// single bad file cannot block startup.
    ///
    /// # Errors
    ///
    /// - [`MissionsError::Config`] if `integrity_key` is empty.
    /// - [`MissionsError::Io`] if the base directory cannot be
    ///   created or read.
    pub async fn new(
        base_dir: PathBuf,
        integrity_key: Vec<u8>,
        limits: StoreLimits,
    ) -> Result<Self> {
        if integrity_key.is_empty() {
            return Err(MissionsError::Config(
                "integrity_key must be non-empty".to_string(),
            ));
        }
        fs::create_dir_all(&base_dir)
            .await
            .map_err(|e| MissionsError::io(&base_dir, e))?;
        remove_stale_temp_files(&base_dir).await;

        let initial_total = compute_initial_total(&base_dir, &integrity_key).await?;

        Ok(Self {
            inner: Arc::new(Inner {
                base_dir,
                limits,
                integrity_key: Arc::new(integrity_key),
                write_lock: Mutex::new(initial_total),
            }),
        })
    }

    /// Path to the on-disk ZIP body for `hash`.
    fn package_path(&self, hash: &str) -> PathBuf {
        self.inner.base_dir.join(format!("{hash}.zip"))
    }

    /// Path to the sidecar JSON for `hash`.
    fn meta_path(&self, hash: &str) -> PathBuf {
        self.inner.base_dir.join(format!("{hash}.meta.json"))
    }

    /// Upload a package body.
    ///
    /// The hash is computed by SHA-256 of `data`. If the same hash
    /// is already stored, the existing entry is left in place and
    /// its [`PackageMeta`] is returned unchanged — this preserves
    /// the original `creator_uid` and `upload_time` and is the
    /// behaviour TAK clients expect.
    ///
    /// # Errors
    ///
    /// - [`MissionsError::EmptyUpload`] for a zero-byte body.
    /// - [`MissionsError::PackageTooLarge`] if `data.len()` exceeds
    ///   [`StoreLimits::max_package_bytes`].
    /// - [`MissionsError::CapacityExceeded`] if accepting the
    ///   upload would push the running total past
    ///   [`StoreLimits::max_total_bytes`].
    /// - [`MissionsError::Io`] for filesystem write failures.
    /// - [`MissionsError::Hmac`] if the integrity tag cannot be
    ///   produced (only the empty-key path; rejected at construction
    ///   time, so unreachable in practice).
    pub async fn upload(&self, data: &[u8], name: &str, creator_uid: &str) -> Result<PackageMeta> {
        if data.is_empty() {
            return Err(MissionsError::EmptyUpload);
        }
        let actual = data.len() as u64;
        if actual > self.inner.limits.max_package_bytes {
            return Err(MissionsError::PackageTooLarge {
                actual,
                limit: self.inner.limits.max_package_bytes,
            });
        }

        let hash = hex_sha256(data);
        let pkg_path = self.package_path(&hash);
        let meta_path = self.meta_path(&hash);

        let mut total_guard = self.inner.write_lock.lock().await;

        // Idempotent: if the same content is already stored, return
        // the existing metadata without rewriting the sidecar. A
        // missing or corrupt sidecar means the entry is absent (and
        // uncounted), so it is rebuilt below. A verified sidecar is
        // already counted, so a missing or damaged body is only
        // rewritten.
        if let Ok(existing) = read_envelope(&meta_path).await
            && verify_sidecar(&existing, &self.inner.integrity_key, &hash).is_ok()
        {
            if !body_matches(&pkg_path, data).await {
                tracing::warn!(hash = %hash, "stored package body was missing or damaged; rewriting it");
                write_atomically(&pkg_path, data).await?;
            }
            return Ok(existing.meta);
        }

        let new_total = total_guard
            .checked_add(actual)
            .ok_or_else(|| MissionsError::Config("capacity counter overflow".to_string()))?;
        if new_total > self.inner.limits.max_total_bytes {
            return Err(MissionsError::CapacityExceeded {
                actual,
                current: *total_guard,
                limit: self.inner.limits.max_total_bytes,
            });
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();

        let meta = PackageMeta {
            hash: hash.clone(),
            name: name.to_string(),
            creator_uid: creator_uid.to_string(),
            mime_type: ZIP_MIME_TYPE.to_string(),
            size: actual,
            upload_time: now,
        };
        let envelope = build_envelope(meta, &self.inner.integrity_key)?;

        // Body first, sidecar second — if the process crashes
        // between the two writes, the orphan ZIP is rebuilt on
        // next upload (idempotent fast path) or pruned by the
        // caller's GC sweep. Writing the sidecar last guarantees
        // an entry only becomes "downloadable" once both files are
        // durably present.
        write_atomically(&pkg_path, data).await?;
        let envelope_bytes = serde_json::to_vec(&envelope)?;
        // Count the package before its sidecar is written: the write runs
        // as a blocking task that finishes even if this call is cancelled,
        // and a sidecar on disk is a stored package. Only an error, which
        // means the sidecar was not renamed into place, undoes the count.
        let previous_total = std::mem::replace(&mut *total_guard, new_total);
        if let Err(e) = write_atomically(&meta_path, &envelope_bytes).await {
            *total_guard = previous_total;
            return Err(e);
        }
        tracing::info!(
            hash = %envelope.meta.hash,
            name = %envelope.meta.name,
            size = envelope.meta.size,
            creator_uid = %envelope.meta.creator_uid,
            "data package stored"
        );
        Ok(envelope.meta)
    }

    /// Read a package body by hash, after verifying its sidecar
    /// integrity tag.
    ///
    /// Returns `(metadata, body_bytes)`. The body is read into
    /// memory in full — TAK clients expect a single
    /// `Content-Length`-bounded HTTP response, and the configured
    /// per-package cap means the buffer is bounded.
    ///
    /// # Errors
    ///
    /// - [`MissionsError::InvalidHash`] if `hash` is not 64 hex chars.
    /// - [`MissionsError::NotFound`] if either the body or the
    ///   sidecar is missing.
    /// - [`MissionsError::Hmac`] if the sidecar tag fails to verify
    ///   against the stored metadata (post-upload tampering).
    /// - [`MissionsError::Tampered`] if the sidecar records another
    ///   package's hash or a media type other than `application/zip`, or
    ///   the body is not a regular file of the recorded size whose
    ///   SHA-256 is its name. The body is checked before it is read, so
    ///   an oversized file, a FIFO or a link is refused unread.
    /// - [`MissionsError::Io`] for read failures.
    pub async fn download(&self, hash: &str) -> Result<(PackageMeta, Vec<u8>)> {
        if !is_valid_hex_hash(hash) {
            return Err(MissionsError::InvalidHash);
        }
        let meta_path = self.meta_path(hash);
        let pkg_path = self.package_path(hash);
        if !meta_path.exists() || !pkg_path.exists() {
            return Err(MissionsError::NotFound {
                hash: hash.to_string(),
            });
        }

        let envelope = read_envelope(&meta_path)
            .await
            .and_then(|envelope| {
                verify_sidecar(&envelope, &self.inner.integrity_key, hash).map(|()| envelope)
            })
            .map_err(|e| audit_refusal(hash, e))?;
        // The body is stored under its own SHA-256, so a replaced file no
        // longer matches its name. Reading and hashing up to the package
        // cap is blocking, CPU-bound work: keep it off the async workers.
        let (read_path, size, owned_hash) =
            (pkg_path.clone(), envelope.meta.size, hash.to_string());
        let body =
            tokio::task::spawn_blocking(move || read_body_blocking(&read_path, size, &owned_hash))
                .await
                .map_err(|e| MissionsError::io(&pkg_path, std::io::Error::other(e)))?
                .map_err(|e| MissionsError::io(&pkg_path, e))?;
        let Some(data) = body else {
            return Err(audit_refusal(
                hash,
                MissionsError::Tampered {
                    hash: hash.to_string(),
                    reason: "content_mismatch",
                },
            ));
        };
        Ok((envelope.meta, data))
    }

    /// Look up the metadata for a package without reading its body.
    ///
    /// Useful for the `GET /api/packages/{hash}` HEAD-equivalent or
    /// internal probes that just need to test existence.
    ///
    /// # Errors
    ///
    /// Same as [`PackageStore::download`] minus the body checks:
    /// [`MissionsError::Hmac`] or [`MissionsError::Tampered`] for a
    /// sidecar that fails verification.
    pub async fn metadata(&self, hash: &str) -> Result<PackageMeta> {
        if !is_valid_hex_hash(hash) {
            return Err(MissionsError::InvalidHash);
        }
        let meta_path = self.meta_path(hash);
        if !meta_path.exists() {
            return Err(MissionsError::NotFound {
                hash: hash.to_string(),
            });
        }
        let envelope = read_envelope(&meta_path).await?;
        verify_sidecar(&envelope, &self.inner.integrity_key, hash)?;
        Ok(envelope.meta)
    }

    /// Delete a package and its sidecar.
    ///
    /// Returns the deleted [`PackageMeta`] so callers can emit an
    /// audit event with the package's display name.
    ///
    /// # Errors
    ///
    /// - [`MissionsError::NotFound`] for an unknown hash.
    /// - [`MissionsError::Hmac`] or [`MissionsError::Tampered`] if the
    ///   sidecar fails verification; nothing is deleted. Uploading the
    ///   original bytes again restores a valid sidecar.
    /// - [`MissionsError::Io`] for filesystem failures.
    pub async fn delete(&self, hash: &str) -> Result<PackageMeta> {
        if !is_valid_hex_hash(hash) {
            return Err(MissionsError::InvalidHash);
        }
        let meta_path = self.meta_path(hash);
        let pkg_path = self.package_path(hash);
        if !meta_path.exists() || !pkg_path.exists() {
            return Err(MissionsError::NotFound {
                hash: hash.to_string(),
            });
        }

        let envelope = read_envelope(&meta_path).await?;
        verify_sidecar(&envelope, &self.inner.integrity_key, hash)?;
        let size = envelope.meta.size;

        let mut total_guard = self.inner.write_lock.lock().await;

        // Sidecar first so a crash mid-delete cannot leave a body
        // visible without the sidecar that anchors its trust.
        fs::remove_file(&meta_path)
            .await
            .map_err(|e| MissionsError::io(&meta_path, e))?;
        fs::remove_file(&pkg_path)
            .await
            .map_err(|e| MissionsError::io(&pkg_path, e))?;

        *total_guard = total_guard.saturating_sub(size);
        tracing::info!(
            hash = %envelope.meta.hash,
            name = %envelope.meta.name,
            size = envelope.meta.size,
            "data package deleted"
        );
        Ok(envelope.meta)
    }

    /// List every stored package's metadata, sorted by `upload_time`
    /// descending (newest first).
    ///
    /// Sidecars that fail verification (a bad tag, or metadata for
    /// another package or another media type) are skipped and logged
    /// at warn — they are surfaced as a separate "needs admin
    /// attention" condition rather than failing the whole listing.
    pub async fn list(&self) -> Result<Vec<PackageMeta>> {
        let mut entries = fs::read_dir(&self.inner.base_dir)
            .await
            .map_err(|e| MissionsError::io(&self.inner.base_dir, e))?;

        let mut by_time: BTreeMap<(u64, String), PackageMeta> = BTreeMap::new();

        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|e| MissionsError::io(&self.inner.base_dir, e))?
        {
            let path = entry.path();
            let Some(stem) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(hash) = stem.strip_suffix(".meta.json") else {
                continue;
            };
            if !is_valid_hex_hash(hash) {
                continue;
            }
            match read_envelope(&path).await {
                Ok(env) => match verify_sidecar(&env, &self.inner.integrity_key, hash) {
                    Ok(()) => {
                        let _ =
                            by_time.insert((env.meta.upload_time, env.meta.hash.clone()), env.meta);
                    }
                    Err(e) => {
                        tracing::warn!(
                            hash = %hash,
                            error = %e,
                            "sidecar failed verification — skipping in listing"
                        );
                    }
                },
                Err(e) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "failed to read sidecar — skipping in listing"
                    );
                }
            }
        }

        // BTreeMap iterates ascending; collect into a Vec and reverse
        // for newest-first.
        let mut out: Vec<PackageMeta> = by_time.into_values().collect();
        out.reverse();
        Ok(out)
    }

    /// Sum of every currently-stored package body in bytes. Useful
    /// for a `/api/packages/usage` future endpoint or a Prometheus
    /// gauge wired from the admin layer.
    pub async fn current_total_bytes(&self) -> u64 {
        *self.inner.write_lock.lock().await
    }

    /// Clone of the configured [`StoreLimits`].
    pub fn limits(&self) -> &StoreLimits {
        &self.inner.limits
    }
}

/// Lowercase hex SHA-256 of `data`.
fn hex_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Validate that `s` is exactly 64 lowercase-hex characters.
fn is_valid_hex_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Build the canonical byte sequence that the HMAC tag covers.
///
/// Field order is fixed and MUST NOT change without a sidecar
/// version bump — a tag computed under one ordering will not verify
/// under another. The fields are joined with a `0x00` separator so
/// adjacent fields cannot be silently re-bracketed (e.g. moving a
/// byte from `name` into `creator_uid` would change the join points
/// and produce a different tag).
fn canonical_tag_input(meta: &PackageMeta) -> Vec<u8> {
    let sep = 0u8;
    let mut buf =
        Vec::with_capacity(meta.hash.len() + meta.name.len() + meta.creator_uid.len() + 32);
    buf.extend_from_slice(meta.hash.as_bytes());
    buf.push(sep);
    buf.extend_from_slice(meta.size.to_be_bytes().as_slice());
    buf.push(sep);
    buf.extend_from_slice(meta.name.as_bytes());
    buf.push(sep);
    buf.extend_from_slice(meta.creator_uid.as_bytes());
    buf.push(sep);
    buf.extend_from_slice(meta.upload_time.to_be_bytes().as_slice());
    buf
}

/// Decode a lowercase-hex string to bytes.
///
/// Stricter than [`hex::decode`], which also accepts uppercase: tags
/// are always written lowercase, so anything else is rejected rather
/// than silently normalised.
fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(MissionsError::Config("odd-length hex string".to_string()));
    }
    if let Some(b) = s.bytes().find(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(MissionsError::Config(format!(
            "invalid hex nibble: 0x{b:02x}"
        )));
    }
    hex::decode(s).map_err(|e| MissionsError::Config(format!("invalid hex: {e}")))
}

/// Build a [`SidecarEnvelope`] by computing the HMAC tag over the
/// canonical metadata blob.
fn build_envelope(meta: PackageMeta, key: &[u8]) -> Result<SidecarEnvelope> {
    let canonical = canonical_tag_input(&meta);
    let tag_bytes = rustgate_core::crypto::hmac_sha256_tag(key, &canonical)?;
    let tag = hex::encode(tag_bytes);
    Ok(SidecarEnvelope { meta, tag })
}

/// Verify the HMAC tag inside a [`SidecarEnvelope`] against its
/// metadata using constant-time comparison. Returns `Ok(())` on
/// match.
fn verify_envelope(envelope: &SidecarEnvelope, key: &[u8]) -> Result<()> {
    let tag_bytes = hex_decode(&envelope.tag)?;
    let canonical = canonical_tag_input(&envelope.meta);
    rustgate_core::crypto::hmac_sha256_verify(key, &canonical, &tag_bytes)?;
    Ok(())
}

/// Verify a sidecar read from `{hash}.meta.json`: its tag, that it
/// describes the package stored under `hash` (a valid sidecar copied
/// onto another package's name carries the other hash), and that it
/// names the only media type the store writes (the tag does not cover
/// `mime_type`).
fn verify_sidecar(envelope: &SidecarEnvelope, key: &[u8], hash: &str) -> Result<()> {
    verify_envelope(envelope, key)?;
    let reason = if envelope.meta.hash != hash {
        "metadata_mismatch"
    } else if envelope.meta.mime_type != ZIP_MIME_TYPE {
        "media_type_mismatch"
    } else {
        return Ok(());
    };
    Err(MissionsError::Tampered {
        hash: hash.to_string(),
        reason,
    })
}

/// Log and audit a download refused because the package failed an
/// integrity check, and return the error. Other errors (a missing
/// file, an I/O failure) pass through unaudited.
fn audit_refusal(hash: &str, err: MissionsError) -> MissionsError {
    let reason = match &err {
        MissionsError::Tampered { reason, .. } => *reason,
        MissionsError::Hmac(_) | MissionsError::Json(_) | MissionsError::Config(_) => {
            "tag_mismatch"
        }
        _ => return err,
    };
    tracing::error!(
        hash = %hash,
        reason,
        "package refused: its file or metadata was altered — possible tampering"
    );
    rustgate_core::audit::package_download_refused(hash, "", reason);
    err
}

/// Write `bytes` to `path` through a temporary file, `fsync` and a
/// rename, so a crash leaves the old file or the new one, never a
/// truncated one. Callers hold the store's write lock, so the
/// temporary name is never in use by another write in this process;
/// it is created exclusively so an existing file or link there is
/// never written through, and one left by a crash is removed first.
/// The write runs as a blocking task, which finishes even if the
/// caller is cancelled.
async fn write_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    let (owned, bytes) = (path.to_path_buf(), bytes.to_vec());
    tokio::task::spawn_blocking(move || write_atomically_blocking(&owned, &bytes))
        .await
        .map_err(|e| MissionsError::io(path, std::io::Error::other(e)))?
        .map_err(|e| MissionsError::io(path, e))
}

fn write_atomically_blocking(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    // A random name, created exclusively, so two replicas sharing the
    // directory never write through or delete each other's temporary
    // file: a fixed name let one upload remove the other's half-written
    // file and rename it into place. Leftovers are swept at startup.
    let mut nonce = [0u8; 8];
    aws_lc_rs::rand::fill(&mut nonce)
        .map_err(|_| std::io::Error::other("no randomness for a temporary file name"))?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", hex::encode(nonce)));
    let tmp = PathBuf::from(tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result?;
    // The rename is durable only once the directory is.
    #[cfg(unix)]
    {
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        // The new file is in place, so the write has happened: callers
        // count it as stored. A directory that cannot be flushed only
        // weakens durability across a power loss, so it is not an error.
        if let Err(e) = std::fs::File::open(dir).and_then(|dir| dir.sync_all()) {
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "could not flush the package directory after a write"
            );
        }
    }
    Ok(())
}

/// Read the package body at `path` if it is a regular file of `size`
/// bytes whose SHA-256 is `hash`; `None` if it is not.
fn read_body_blocking(path: &Path, size: u64, hash: &str) -> std::io::Result<Option<Vec<u8>>> {
    Ok(read_regular_file_of_size(path, size)?.filter(|data| hex_sha256(data) == hash))
}

/// Read `path` if it is a regular file of exactly `size` bytes; `None`
/// if it is a link, a FIFO or another special file, or another length.
///
/// The file is opened once, without following a link at the path and
/// without blocking on a FIFO, and its type and length are checked on
/// that handle; at most `size + 1` bytes are read. Checking the path and
/// then opening it again would let a file swapped in between hold a
/// blocking-pool thread on a FIFO, or be read whole into memory.
fn read_regular_file_of_size(path: &Path, size: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read;

    let Some(file) = open_no_follow_nonblocking(path)? else {
        return Ok(None);
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.len() != size {
        return Ok(None);
    }
    let mut data = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    let _ = file.take(size.saturating_add(1)).read_to_end(&mut data)?;
    Ok((data.len() as u64 == size).then_some(data))
}

/// Open `path` read-only without following a link at the path and without
/// blocking if it is a FIFO. `None` when the path is a link.
#[cfg(unix)]
fn open_no_follow_nonblocking(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    use rustix::fs::{Mode, OFlags};

    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(fd) => Ok(Some(std::fs::File::from(fd))),
        // Linux and the BSDs answer ELOOP for a link under O_NOFOLLOW;
        // some macOS versions answer EMLINK.
        Err(e) if e == rustix::io::Errno::LOOP || e == rustix::io::Errno::MLINK => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Elsewhere: check the path without following a link, then open it.
/// No FIFOs to block on, so only the link check matters.
#[cfg(not(unix))]
fn open_no_follow_nonblocking(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Ok(None);
    }
    std::fs::File::open(path).map(Some)
}

/// Whether the body stored at `path` is a regular file holding exactly
/// `data`, read as [`read_regular_file_of_size`] does.
async fn body_matches(path: &Path, data: &[u8]) -> bool {
    let (path, size) = (path.to_path_buf(), data.len() as u64);
    let stored = tokio::task::spawn_blocking(move || read_regular_file_of_size(&path, size)).await;
    matches!(stored, Ok(Ok(Some(stored))) if stored == data)
}

/// Age past which a temporary file in the package directory is left over
/// from an interrupted write and removed at startup. No write takes this
/// long, so a write in progress in another replica is never removed.
const STALE_TEMP_AGE: Duration = Duration::from_secs(60 * 60);

/// Remove temporary files ([`write_atomically`]) older than
/// [`STALE_TEMP_AGE`] from `dir`. A write removes its own temporary file
/// when it fails, but not when the process dies. Best effort.
async fn remove_stale_temp_files(dir: &Path) {
    let Ok(mut entries) = fs::read_dir(dir).await else {
        return;
    };
    let mut removed = 0usize;
    while let Ok(Some(entry)) = entries.next_entry().await {
        let path = entry.path();
        let is_temp = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(is_temp_file_name);
        if !is_temp {
            continue;
        }
        let stale = entry
            .metadata()
            .await
            .ok()
            .filter(std::fs::Metadata::is_file)
            .and_then(|meta| meta.modified().ok())
            .and_then(|modified| SystemTime::now().duration_since(modified).ok())
            .is_some_and(|age| age > STALE_TEMP_AGE);
        if stale && fs::remove_file(&path).await.is_ok() {
            removed += 1;
        }
    }
    if removed > 0 {
        tracing::info!(
            removed,
            "removed temporary files left by interrupted package writes"
        );
    }
}

/// Whether `name` is a temporary file from [`write_atomically`]: a
/// 64-character hex hash, a `.`, and a `.tmp` ending.
fn is_temp_file_name(name: &str) -> bool {
    name.ends_with(".tmp")
        && name
            .get(..64)
            .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
        && name.as_bytes().get(64) == Some(&b'.')
}

/// Read and JSON-parse a sidecar file.
async fn read_envelope(path: &Path) -> Result<SidecarEnvelope> {
    let bytes = fs::read(path)
        .await
        .map_err(|e| MissionsError::io(path, e))?;
    let env: SidecarEnvelope = serde_json::from_slice(&bytes)?;
    Ok(env)
}

/// Walk the base directory at construction time and sum every
/// verified sidecar's `size`. Sidecars with HMAC mismatches or
/// JSON-parse failures are skipped (the running total is
/// conservative, never inflated). Triggered once per store
/// instance.
async fn compute_initial_total(base_dir: &Path, key: &[u8]) -> Result<u64> {
    let mut total: u64 = 0;
    let mut entries = match fs::read_dir(base_dir).await {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(MissionsError::io(base_dir, e)),
    };
    while let Some(entry) = entries
        .next_entry()
        .await
        .map_err(|e| MissionsError::io(base_dir, e))?
    {
        let path = entry.path();
        let Some(stem) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(hash) = stem.strip_suffix(".meta.json") else {
            continue;
        };
        if !is_valid_hex_hash(hash) {
            continue;
        }
        if let Ok(env) = read_envelope(&path).await
            && verify_sidecar(&env, key, hash).is_ok()
        {
            total = total.saturating_add(env.meta.size);
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::unwrap_used)]

    use super::*;

    fn temp_dir() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    fn sample_key() -> Vec<u8> {
        b"a-shared-secret-of-non-zero-length-32b!".to_vec()
    }

    #[tokio::test]
    async fn upload_then_download_round_trip() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();

        let body = b"PK\x03\x04hello-zip-body";
        let meta = store
            .upload(body, "sample.zip", "operator-1")
            .await
            .unwrap();
        assert_eq!(meta.size, body.len() as u64);
        assert_eq!(meta.creator_uid, "operator-1");
        assert_eq!(meta.mime_type, ZIP_MIME_TYPE);

        let (got_meta, got_body) = store.download(&meta.hash).await.unwrap();
        assert_eq!(got_meta, meta);
        assert_eq!(got_body, body);
    }

    #[tokio::test]
    async fn duplicate_upload_is_idempotent() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let body = b"deadbeef-zip";
        let first = store.upload(body, "a.zip", "op-1").await.unwrap();
        let second = store.upload(body, "renamed.zip", "op-2").await.unwrap();
        assert_eq!(first, second, "second upload must return existing meta");
        assert_eq!(second.name, "a.zip");
    }

    #[tokio::test]
    async fn rejects_empty_upload() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let err = store.upload(b"", "a.zip", "op").await.unwrap_err();
        assert!(matches!(err, MissionsError::EmptyUpload));
    }

    #[tokio::test]
    async fn rejects_oversize_package() {
        let dir = temp_dir();
        let limits = StoreLimits::default().with_max_package_bytes(8);
        let store = PackageStore::new(dir.path().into(), sample_key(), limits)
            .await
            .unwrap();
        let err = store
            .upload(b"this-is-too-long", "a.zip", "op")
            .await
            .unwrap_err();
        match err {
            MissionsError::PackageTooLarge { actual, limit } => {
                assert_eq!(actual, 16);
                assert_eq!(limit, 8);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn rejects_total_capacity_exceeded() {
        let dir = temp_dir();
        let limits = StoreLimits::default()
            .with_max_total_bytes(20)
            .with_max_package_bytes(20);
        let store = PackageStore::new(dir.path().into(), sample_key(), limits)
            .await
            .unwrap();
        let _ = store
            .upload(b"first-1234567890", "a.zip", "op")
            .await
            .unwrap();
        // First upload was 16 bytes, leaving 4 free. Second is 8.
        let err = store.upload(b"second--", "b.zip", "op").await.unwrap_err();
        match err {
            MissionsError::CapacityExceeded {
                actual,
                current,
                limit,
            } => {
                assert_eq!(actual, 8);
                assert_eq!(current, 16);
                assert_eq!(limit, 20);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn rejects_invalid_hash() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let err = store.download("not-a-hash").await.unwrap_err();
        assert!(matches!(err, MissionsError::InvalidHash));
        let err = store.metadata("not-a-hash").await.unwrap_err();
        assert!(matches!(err, MissionsError::InvalidHash));
        let err = store.delete("not-a-hash").await.unwrap_err();
        assert!(matches!(err, MissionsError::InvalidHash));
    }

    #[tokio::test]
    async fn missing_hash_returns_not_found() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let phantom = "0000000000000000000000000000000000000000000000000000000000000000";
        let err = store.download(phantom).await.unwrap_err();
        assert!(matches!(err, MissionsError::NotFound { .. }));
    }

    #[tokio::test]
    async fn delete_removes_files_and_decrements_total() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let body = b"deletable-body";
        let meta = store.upload(body, "a.zip", "op").await.unwrap();
        assert_eq!(store.current_total_bytes().await, body.len() as u64);

        let removed = store.delete(&meta.hash).await.unwrap();
        assert_eq!(removed, meta);
        assert_eq!(store.current_total_bytes().await, 0);

        let err = store.download(&meta.hash).await.unwrap_err();
        assert!(matches!(err, MissionsError::NotFound { .. }));
    }

    #[tokio::test]
    async fn list_returns_newest_first() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let _a = store.upload(b"alpha", "a.zip", "op").await.unwrap();
        // Sleep one second so upload_time differs.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let b = store.upload(b"bravo", "b.zip", "op").await.unwrap();

        let listed = store.list().await.unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].hash, b.hash, "newest first");
    }

    #[tokio::test]
    async fn tampered_sidecar_fails_download() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let body = b"trust-anchored-body";
        let meta = store.upload(body, "a.zip", "operator-A").await.unwrap();

        // Tamper: rewrite the sidecar's `name` field without updating
        // the HMAC tag. The download path must reject.
        let path = dir.path().join(format!("{}.meta.json", meta.hash));
        let raw = std::fs::read_to_string(&path).unwrap();
        let mut parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        parsed["meta"]["name"] = serde_json::Value::String("evil.zip".to_string());
        std::fs::write(&path, serde_json::to_vec(&parsed).unwrap()).unwrap();

        let err = store.download(&meta.hash).await.unwrap_err();
        assert!(matches!(err, MissionsError::Hmac(_)));
    }

    /// Rewrite one field of the sidecar stored under `hash`, keeping its tag.
    fn edit_sidecar(dir: &Path, hash: &str, field: &str, value: &str) {
        let path = dir.join(format!("{hash}.meta.json"));
        let mut parsed: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        parsed["meta"][field] = serde_json::Value::String(value.to_string());
        std::fs::write(&path, serde_json::to_vec(&parsed).unwrap()).unwrap();
    }

    fn tamper_reason(err: &MissionsError) -> &'static str {
        match err {
            MissionsError::Tampered { reason, .. } => reason,
            other => panic!("expected Tampered, got {other:?}"),
        }
    }

    /// The tag does not cover `mime_type`, which is served as the
    /// download's `Content-Type`; a sidecar naming another type must not
    /// be served, listed or counted.
    #[tokio::test]
    async fn rewritten_media_type_is_refused() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let meta = store
            .upload(b"PK\x03\x04body", "a.zip", "op")
            .await
            .unwrap();
        edit_sidecar(dir.path(), &meta.hash, "mime_type", "text/html");

        let err = store.download(&meta.hash).await.unwrap_err();
        assert_eq!(tamper_reason(&err), "media_type_mismatch");
        let err = store.metadata(&meta.hash).await.unwrap_err();
        assert_eq!(tamper_reason(&err), "media_type_mismatch");
        assert!(store.list().await.unwrap().is_empty());
        let reopened = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        assert_eq!(reopened.current_total_bytes().await, 0);
    }

    /// A valid sidecar copied onto another package's name verifies on its
    /// own, so it must also be checked against the hash it is stored under.
    #[tokio::test]
    async fn sidecar_copied_onto_another_package_is_refused() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let a = store
            .upload(b"PK\x03\x04first", "a.zip", "op")
            .await
            .unwrap();
        let b = store
            .upload(b"PK\x03\x04second", "b.zip", "op")
            .await
            .unwrap();
        let _ = std::fs::copy(
            dir.path().join(format!("{}.meta.json", a.hash)),
            dir.path().join(format!("{}.meta.json", b.hash)),
        )
        .unwrap();

        let err = store.download(&b.hash).await.unwrap_err();
        assert_eq!(tamper_reason(&err), "metadata_mismatch");
        let err = store.delete(&b.hash).await.unwrap_err();
        assert_eq!(tamper_reason(&err), "metadata_mismatch");
        let listed = store.list().await.unwrap();
        assert_eq!(listed, vec![a.clone()]);
        assert!(store.download(&a.hash).await.is_ok());
    }

    /// The tag covers the metadata, not the body; a body that no longer
    /// hashes to its name must not be served.
    #[tokio::test]
    async fn replaced_body_is_refused() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let meta = store
            .upload(b"PK\x03\x04original", "a.zip", "op")
            .await
            .unwrap();
        let body = dir.path().join(format!("{}.zip", meta.hash));

        // Same length, different bytes.
        std::fs::write(&body, b"PK\x03\x04replaced").unwrap();
        let err = store.download(&meta.hash).await.unwrap_err();
        assert_eq!(tamper_reason(&err), "content_mismatch");

        // Different length.
        std::fs::write(&body, b"PK\x03\x04").unwrap();
        let err = store.download(&meta.hash).await.unwrap_err();
        assert_eq!(tamper_reason(&err), "content_mismatch");
    }

    /// Uploading the same bytes again repairs a damaged body without
    /// counting the package twice, and keeps the original metadata.
    #[tokio::test]
    async fn re_upload_repairs_a_damaged_body() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let body = b"PK\x03\x04repairable";
        let meta = store.upload(body, "a.zip", "op").await.unwrap();
        let path = dir.path().join(format!("{}.zip", meta.hash));
        std::fs::write(&path, b"PK").unwrap();
        assert!(store.download(&meta.hash).await.is_err());

        let again = store.upload(body, "renamed.zip", "other").await.unwrap();
        assert_eq!(again, meta);
        assert_eq!(store.current_total_bytes().await, body.len() as u64);
        let (_, served) = store.download(&meta.hash).await.unwrap();
        assert_eq!(served, body);

        std::fs::remove_file(&path).unwrap();
        assert_eq!(store.upload(body, "a.zip", "op").await.unwrap(), meta);
        assert_eq!(store.current_total_bytes().await, body.len() as u64);
        assert!(store.download(&meta.hash).await.is_ok());
    }

    /// Writes go through a temporary file; none is left behind, and one
    /// an interrupted write left over an hour ago is swept at startup.
    #[tokio::test]
    async fn writes_leave_no_temporary_files() {
        let dir = temp_dir();
        let body = b"PK\x03\x04atomic";
        let hash = hex_sha256(body);
        let stale = dir.path().join(format!("{hash}.zip.0011223344556677.tmp"));
        std::fs::write(&stale, b"stale").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(SystemTime::now() - 2 * STALE_TEMP_AGE)
            .unwrap();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let _ = store.upload(body, "a.zip", "op").await.unwrap();
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
        assert_eq!(names.len(), 2, "{names:?}");
    }

    /// A temporary file younger than [`STALE_TEMP_AGE`] may be another
    /// replica's write in progress, so startup leaves it alone.
    #[tokio::test]
    async fn startup_keeps_a_recent_temporary_file() {
        let dir = temp_dir();
        let fresh = dir
            .path()
            .join(format!("{}.zip.8899aabbccddeeff.tmp", "a".repeat(64)));
        std::fs::write(&fresh, b"in progress").unwrap();
        let _store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        assert!(fresh.exists(), "a write in progress must not be removed");
    }

    /// A FIFO at a body's path is refused without blocking: the file is
    /// opened non-blocking and its type checked on the open handle.
    #[cfg(unix)]
    #[tokio::test]
    async fn read_refuses_a_fifo_without_blocking() {
        let dir = temp_dir();
        let fifo = dir.path().join("body.zip");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed");
        let read = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || read_regular_file_of_size(&fifo, 0)),
        )
        .await
        .expect("reading a FIFO must not block")
        .unwrap()
        .unwrap();
        assert!(read.is_none());
    }

    /// A sidecar that could not be written leaves the package uncounted,
    /// so a failed upload does not use up capacity.
    #[tokio::test]
    async fn failed_sidecar_write_is_not_counted() {
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let body = b"PK\x03\x04no-sidecar";
        let meta_path = dir.path().join(format!("{}.meta.json", hex_sha256(body)));
        // A directory where the sidecar goes makes its rename fail.
        std::fs::create_dir(&meta_path).unwrap();
        assert!(store.upload(body, "a.zip", "op").await.is_err());
        assert_eq!(store.current_total_bytes().await, 0);

        std::fs::remove_dir(&meta_path).unwrap();
        let _ = store.upload(body, "a.zip", "op").await.unwrap();
        assert_eq!(store.current_total_bytes().await, body.len() as u64);
    }

    /// An upload cancelled while its sidecar is being written (the client
    /// went away) still counts the package the write stores.
    #[tokio::test]
    async fn cancelled_upload_still_counts_its_package() {
        use std::future::Future;

        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let mut expected = 0u64;
        // The upload may complete in the poll that sees its sidecar land,
        // leaving nothing to cancel; try fresh bodies until one is
        // dropped with its sidecar written.
        for attempt in 0..20u32 {
            let body = format!("PK\x03\x04cancelled-{attempt}").into_bytes();
            expected += body.len() as u64;
            let meta_path = dir.path().join(format!("{}.meta.json", hex_sha256(&body)));
            let mut upload = Box::pin(store.upload(&body, "a.zip", "op"));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let mut finished = false;
            for _ in 0..2000 {
                if meta_path.exists() {
                    break;
                }
                if upload.as_mut().poll(&mut cx).is_ready() {
                    finished = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            assert!(meta_path.exists(), "the sidecar was never written");
            drop(upload);
            if finished {
                continue;
            }
            assert_eq!(store.current_total_bytes().await, expected);
            assert!(store.download(&hex_sha256(&body)).await.is_ok());
            return;
        }
        panic!("every upload finished before it could be cancelled");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn download_refuses_a_linked_body() {
        let dir = temp_dir();
        let elsewhere = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let body = b"PK\x03\x04linked";
        let meta = store.upload(body, "a.zip", "op").await.unwrap();
        let target = elsewhere.path().join("copy.zip");
        std::fs::write(&target, body).unwrap();
        let pkg_path = dir.path().join(format!("{}.zip", meta.hash));
        std::fs::remove_file(&pkg_path).unwrap();
        std::os::unix::fs::symlink(&target, &pkg_path).unwrap();

        match store.download(&meta.hash).await.unwrap_err() {
            MissionsError::Tampered { reason, .. } => assert_eq!(reason, "content_mismatch"),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// Uploading the same bytes again replaces a link at the body's path
    /// with the body itself, rather than trusting what the link points to.
    #[cfg(unix)]
    #[tokio::test]
    async fn reupload_replaces_a_linked_body() {
        let dir = temp_dir();
        let elsewhere = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let body = b"PK\x03\x04relinked";
        let meta = store.upload(body, "a.zip", "op").await.unwrap();
        let target = elsewhere.path().join("copy.zip");
        std::fs::write(&target, body).unwrap();
        let pkg_path = dir.path().join(format!("{}.zip", meta.hash));
        std::fs::remove_file(&pkg_path).unwrap();
        std::os::unix::fs::symlink(&target, &pkg_path).unwrap();

        let _ = store.upload(body, "a.zip", "op").await.unwrap();
        assert!(
            std::fs::symlink_metadata(&pkg_path)
                .unwrap()
                .file_type()
                .is_file()
        );
        assert_eq!(store.current_total_bytes().await, body.len() as u64);
        assert!(store.download(&meta.hash).await.is_ok());
    }

    /// Captures formatted tracing output for audit assertions.
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for Captured {
        type Writer = Captured;

        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    /// Every download refused for tampering emits
    /// `package.download_refused` with its reason; a missing package
    /// does not.
    #[tokio::test]
    async fn refused_downloads_are_audited() {
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .json()
                .with_writer(captured.clone())
                .finish(),
        );
        let dir = temp_dir();
        let store = PackageStore::new(dir.path().into(), sample_key(), StoreLimits::default())
            .await
            .unwrap();
        let a = store
            .upload(b"PK\x03\x04first", "a.zip", "op")
            .await
            .unwrap();
        let b = store
            .upload(b"PK\x03\x04second", "b.zip", "op")
            .await
            .unwrap();

        edit_sidecar(dir.path(), &a.hash, "name", "other.zip");
        assert!(store.download(&a.hash).await.is_err());
        edit_sidecar(dir.path(), &a.hash, "name", "a.zip");
        edit_sidecar(dir.path(), &a.hash, "mime_type", "text/html");
        assert!(store.download(&a.hash).await.is_err());
        edit_sidecar(dir.path(), &a.hash, "mime_type", ZIP_MIME_TYPE);
        std::fs::write(
            dir.path().join(format!("{}.zip", a.hash)),
            b"PK\x03\x04altered",
        )
        .unwrap();
        assert!(store.download(&a.hash).await.is_err());
        let _ = std::fs::copy(
            dir.path().join(format!("{}.meta.json", a.hash)),
            dir.path().join(format!("{}.meta.json", b.hash)),
        )
        .unwrap();
        assert!(store.download(&b.hash).await.is_err());
        assert!(store.download(&"0".repeat(64)).await.is_err());

        let output = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        let refusals: Vec<&str> = output
            .lines()
            .filter(|line| line.contains("package.download_refused"))
            .collect();
        assert_eq!(refusals.len(), 4, "{output}");
        assert!(refusals[0].contains("tag_mismatch"));
        assert!(refusals[1].contains("media_type_mismatch"));
        assert!(refusals[2].contains("content_mismatch"));
        assert!(refusals[3].contains("metadata_mismatch"));
    }

    #[tokio::test]
    async fn rejects_empty_integrity_key() {
        let dir = temp_dir();
        let err = PackageStore::new(dir.path().into(), Vec::new(), StoreLimits::default())
            .await
            .unwrap_err();
        match err {
            MissionsError::Config(msg) => assert!(msg.contains("integrity_key")),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn hex_round_trip() {
        let bytes = vec![0x00, 0x01, 0x10, 0xab, 0xff];
        let s = hex::encode(&bytes);
        assert_eq!(s, "000110abff");
        assert_eq!(hex_decode(&s).unwrap(), bytes);
    }

    /// Pins the persisted sidecar tag format: lowercase hex of the
    /// HMAC, no separators. Sidecars written by earlier builds must keep
    /// verifying, and the decoder stays strict about case.
    #[test]
    fn envelope_tag_is_persisted_as_lowercase_hex() {
        let meta = PackageMeta {
            hash: "0".repeat(64),
            name: "a.zip".to_string(),
            creator_uid: "uid-1".to_string(),
            mime_type: crate::ZIP_MIME_TYPE.to_string(),
            size: 42,
            upload_time: 1_700_000_000,
        };
        // The bytes the tag covers are pinned too: changing their layout
        // would make every stored sidecar fail to verify.
        assert_eq!(
            hex::encode(canonical_tag_input(&meta)),
            format!(
                "{}{}",
                "30".repeat(64),
                "00000000000000002a00612e7a6970007569642d3100000000006553f100"
            )
        );

        // A per-run key: the format is what is pinned, not one key's tag.
        let key = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_le_bytes()
            .to_vec();
        let env = build_envelope(meta, &key).unwrap();
        // Formatted here independently of the `hex` crate.
        let expected: String =
            rustgate_core::crypto::hmac_sha256_tag(&key, &canonical_tag_input(&env.meta))
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
        // The key is in the message so a failure can be reproduced.
        assert_eq!(env.tag, expected, "key {key:?}");
        assert_eq!(env.tag.len(), 64);
        verify_envelope(&env, &key).unwrap();

        let mut upper = env.clone();
        upper.tag = upper.tag.to_ascii_uppercase();
        assert!(matches!(
            verify_envelope(&upper, &key).unwrap_err(),
            MissionsError::Config(_)
        ));
    }

    #[test]
    fn hex_decode_rejects_odd_length() {
        assert!(matches!(
            hex_decode("abc").unwrap_err(),
            MissionsError::Config(_)
        ));
    }

    #[test]
    fn hex_decode_rejects_invalid_nibble() {
        assert!(matches!(
            hex_decode("zz").unwrap_err(),
            MissionsError::Config(_)
        ));
    }

    #[test]
    fn is_valid_hex_hash_checks_length_and_alphabet() {
        let good = "0".repeat(64);
        assert!(is_valid_hex_hash(&good));
        assert!(!is_valid_hex_hash(&"0".repeat(63)));
        assert!(!is_valid_hex_hash(&"0".repeat(65)));
        assert!(!is_valid_hex_hash(
            "ZZZ0000000000000000000000000000000000000000000000000000000000000"
        ));
    }
}

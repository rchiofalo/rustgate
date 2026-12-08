// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Data package storage and retrieval.
//!
//! Implements the Marti-compatible data package API for TAK client
//! file distribution. Packages are stored on disk as `{sha256}.zip`
//! with a JSON sidecar (`{sha256}.meta.json`) containing metadata.
//!
//! Optional signature verification rejects tampered or unsigned packages
//! when strict mode is enabled. The algorithm follows the signing CA's key:
//! ECDSA P-256 with SHA-256, ECDSA P-384 with SHA-384, RSA-PSS with SHA-256,
//! or pure ML-DSA-44, ML-DSA-65 or ML-DSA-87 (FIPS 204, empty context).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use aws_lc_rs::signature::{ParsedPublicKey, VerificationAlgorithm};
use rustgate_core::b64;
use rustgate_core::sanitize::sanitize_for_log;
use sha2::{Digest, Sha256};
use tokio::fs;

use crate::error::EnrollmentError;

/// Metadata for a stored data package.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PackageMeta {
    pub hash: String,
    pub name: String,
    pub creator_uid: String,
    pub mime_type: String,
    pub size: u64,
    pub upload_time: u64,
    /// Base64-encoded detached signature over the package bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Hex SHA-256 of the SubjectPublicKeyInfo of the CA that verified
    /// `signature` at upload. Absent on packages stored unverified, and on
    /// packages stored before the signer was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<String>,
}

/// On-disk data package store.
///
/// Packages are content-addressed by their SHA-256 hash:
/// - `{base_dir}/{sha256}.zip` — the raw file
/// - `{base_dir}/{sha256}.meta.json` — JSON metadata sidecar
///
/// When `signing_ca` is configured, uploaded packages may carry a detached
/// signature that is verified against the CA's public key. When
/// `strict_signatures` is also enabled, unsigned packages are rejected.
///
/// Signatures are verified again on download, against the CA that verified
/// them at upload. After a CA rotation, the previous CA can be kept as a
/// verify-only CA ([`Self::with_previous_signing_ca`]) so the packages it
/// signed are still served until they are uploaded again.
#[derive(Debug, Clone)]
pub struct DataPackageStore {
    base_dir: PathBuf,
    /// When true, uploads without a valid signature are rejected, and stored
    /// packages without one are neither served nor listed.
    strict_signatures: bool,
    /// The signing CA's key and verification algorithm.
    signing_ca: Option<SigningCa>,
    /// Previous signing CAs, kept after a rotation to verify the packages
    /// they signed on download. New uploads must be signed by `signing_ca`.
    previous_signing_cas: Vec<SigningCa>,
    /// Held while metadata is written, so recording a package's signer
    /// cannot put back metadata that an upload of the same package has just
    /// replaced. It covers this process only.
    meta_writes: Arc<tokio::sync::Mutex<()>>,
}

/// The signing CA's public key, parsed for the one algorithm that verifies
/// with it.
#[derive(Clone)]
pub(crate) struct SigningCa {
    /// Parsed when the CA is configured, for the algorithm chosen from the
    /// CA's key, so a signature is only ever checked under that algorithm.
    key: ParsedPublicKey,
    /// The algorithm's name, for logs and errors.
    name: &'static str,
    /// Hex SHA-256 of the CA's SubjectPublicKeyInfo, recorded with each
    /// package this CA verifies.
    fingerprint: String,
}

impl std::fmt::Debug for SigningCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningCa")
            .field("algorithm", &self.name)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// Maximum upload size (50 MiB). Prevents disk exhaustion from oversized uploads.
const MAX_UPLOAD_SIZE: usize = 50 * 1024 * 1024;

/// Age past which a temporary file in the package directory is left over
/// from an interrupted write and removed at startup. No write takes this
/// long, so a write in progress in another process sharing the directory is
/// never removed.
const STALE_TEMP_AGE: Duration = Duration::from_secs(60 * 60);

impl DataPackageStore {
    /// Create a new store rooted at `base_dir`. Creates the directory if it
    /// doesn't exist, and removes temporary files left in it by writes that
    /// were interrupted (a crash or a power loss) over an hour ago.
    pub async fn new(base_dir: PathBuf) -> Result<Self, EnrollmentError> {
        fs::create_dir_all(&base_dir).await?;
        remove_stale_temp_files(&base_dir).await;
        Ok(Self {
            base_dir,
            strict_signatures: false,
            signing_ca: None,
            previous_signing_cas: Vec::new(),
            meta_writes: Arc::default(),
        })
    }

    /// Enable strict signature enforcement: unsigned uploads are rejected, and
    /// stored packages with no signature, including ones uploaded before
    /// strict mode was enabled, are neither served nor listed. Strict mode
    /// needs a signing CA ([`Self::with_signing_ca`]); without one, nothing
    /// signed is accepted or served.
    #[must_use]
    pub fn with_strict_signatures(mut self, strict: bool) -> Self {
        self.strict_signatures = strict;
        self
    }

    /// Set the CA certificate (DER-encoded) used to verify package signatures.
    ///
    /// The verification algorithm is chosen from the certificate's key: ECDSA
    /// P-256 (SHA-256), ECDSA P-384 (SHA-384), RSA of 2048 to 8192 bits
    /// (RSA-PSS, SHA-256), or ML-DSA-44, ML-DSA-65 or ML-DSA-87.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::Config`] if the certificate does not parse,
    /// or its key is of any other type or cannot be read for its algorithm.
    pub fn with_signing_ca(mut self, ca_der: &[u8]) -> Result<Self, EnrollmentError> {
        let ca = SigningCa::from_certificate(ca_der)?;
        tracing::info!(
            algorithm = ca.name,
            fingerprint = %ca.fingerprint,
            "package signature verification CA configured"
        );
        self.signing_ca = Some(ca);
        Ok(self)
    }

    /// Add a previous signing CA (DER-encoded certificate) after a rotation.
    ///
    /// It verifies, on download, the packages it signed before the rotation;
    /// uploads are still verified against the CA set by
    /// [`Self::with_signing_ca`] only. Supported keys are as for that CA.
    ///
    /// # Errors
    ///
    /// As for [`Self::with_signing_ca`].
    pub fn with_previous_signing_ca(mut self, ca_der: &[u8]) -> Result<Self, EnrollmentError> {
        let ca = SigningCa::from_certificate(ca_der)?;
        tracing::info!(
            algorithm = ca.name,
            fingerprint = %ca.fingerprint,
            "previous package signature verification CA configured"
        );
        self.previous_signing_cas.push(ca);
        Ok(self)
    }

    /// Returns whether strict signature mode is active.
    pub fn strict_signatures(&self) -> bool {
        self.strict_signatures
    }

    /// Store a data package, optionally with a detached signature.
    ///
    /// When `signature_b64` is provided, the signature is verified against the
    /// CA public key before the package is stored. In strict mode, uploads
    /// without a signature are rejected.
    pub async fn upload(
        &self,
        data: &[u8],
        name: &str,
        creator_uid: &str,
    ) -> Result<PackageMeta, EnrollmentError> {
        self.upload_with_signature(data, name, creator_uid, None)
            .await
    }

    /// Store a data package with an optional base64-encoded detached signature.
    pub async fn upload_with_signature(
        &self,
        data: &[u8],
        name: &str,
        creator_uid: &str,
        signature_b64: Option<&str>,
    ) -> Result<PackageMeta, EnrollmentError> {
        if data.is_empty() {
            return Err(EnrollmentError::Config("empty upload".to_string()));
        }
        if data.len() > MAX_UPLOAD_SIZE {
            return Err(EnrollmentError::Config(format!(
                "upload exceeds {MAX_UPLOAD_SIZE} byte limit"
            )));
        }

        // Verify signature if provided, enforce strict mode
        let (verified_sig, signed_by) = match (
            signature_b64,
            &self.signing_ca,
            self.strict_signatures,
        ) {
            // Signature provided and CA configured — verify it
            (Some(sig_b64), Some(ca), _) => {
                let sig_bytes = b64::decode(sig_b64).map_err(|e| {
                    EnrollmentError::Config(format!("invalid base64 signature: {e}"))
                })?;

                ca.verify(data, &sig_bytes)?;
                tracing::debug!(name = %name, "package signature verified");
                (Some(sig_b64.to_string()), Some(ca.fingerprint.clone()))
            }
            // Strict mode with no CA to verify anything
            (Some(_), None, true) => {
                return Err(EnrollmentError::Config(
                    "no package signature CA is configured (strict mode enabled)".to_string(),
                ));
            }
            // Signature provided but no CA configured — store but skip verification
            (Some(sig_b64), None, false) => {
                tracing::debug!(name = %name, "signature provided but no CA configured, storing unverified");
                (Some(sig_b64.to_string()), None)
            }
            // No signature, strict mode — reject
            (None, _, true) => {
                return Err(EnrollmentError::Config(
                    "signature required (strict mode enabled)".to_string(),
                ));
            }
            // No signature, non-strict — allow
            (None, _, false) => (None, None),
        };

        let hash = hex_sha256(data);
        let pkg_path = self.package_path(&hash);
        let meta_path = self.meta_path(&hash);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let meta = PackageMeta {
            hash: hash.clone(),
            name: name.to_string(),
            creator_uid: creator_uid.to_string(),
            mime_type: "application/x-zip-compressed".to_string(),
            size: data.len() as u64,
            upload_time: now,
            signature: verified_sig,
            signed_by,
        };

        // Package first, then metadata, each replaced whole, so a download
        // of the same hash never reads a partly written file.
        write_atomically(&pkg_path, data).await?;
        {
            let _meta_write = self.meta_writes.lock().await;
            write_atomically(&meta_path, &serde_json::to_vec(&meta)?).await?;
        }

        tracing::info!(
            hash = %hash,
            name = %name,
            size = data.len(),
            signed = meta.signature.is_some(),
            "data package stored"
        );

        Ok(meta)
    }

    /// Read a data package by its SHA-256 hash. Returns `(metadata, bytes)`.
    ///
    /// A package is served only if it still matches the SHA-256 it is stored
    /// under and, when it carries a signature and a signing CA is configured,
    /// that signature verifies against the CA that verified it at upload. In
    /// strict mode it must carry one. A package refused for any of these
    /// reasons is logged and audited (`package.download_refused`).
    pub async fn download(&self, hash: &str) -> Result<(PackageMeta, Vec<u8>), EnrollmentError> {
        if !is_valid_hex_hash(hash) {
            return Err(EnrollmentError::Config("invalid hash format".to_string()));
        }

        let meta = self.read_meta(hash).await?;
        // What the metadata alone rules out, before reading the package.
        if let Some(refusal) = self.metadata_refusal(hash, &meta) {
            return Err(refusal.report(hash, &meta));
        }
        let data = fs::read(self.package_path(hash)).await?;

        // Hashing and verifying up to MAX_UPLOAD_SIZE bytes is CPU-bound:
        // keep it off the async workers.
        let cas = self.signing_cas();
        let owned_hash = hash.to_string();
        let (meta, data, verdict) = tokio::task::spawn_blocking(move || {
            let verdict = check_content(&owned_hash, &meta, &data, &cas);
            (meta, data, verdict)
        })
        .await
        .map_err(|e| EnrollmentError::Config(format!("package check failed: {e}")))?;
        match verdict {
            Ok(None) => {}
            Ok(Some(fingerprint)) => {
                if let Some(sig_b64) = &meta.signature {
                    self.record_signer(hash, sig_b64, &fingerprint).await;
                }
            }
            Err(refusal) => return Err(refusal.report(hash, &meta)),
        }

        Ok((meta, data))
    }

    /// Why the metadata alone rules out serving the package stored under
    /// `hash`, if it does. [`Self::search`] uses it too, so it lists what
    /// downloads serve; the content is only checked on download.
    fn metadata_refusal(&self, hash: &str, meta: &PackageMeta) -> Option<Refusal> {
        // Metadata is written under the hash it records: one stored under
        // another name was copied or edited.
        if !meta.hash.eq_ignore_ascii_case(hash) {
            return Some(Refusal::MetadataMismatch);
        }
        let has_ca = self.signing_ca.is_some() || !self.previous_signing_cas.is_empty();
        match (&meta.signature, &meta.signed_by) {
            // Upload never records a signer without its signature.
            (None, Some(_)) => Some(Refusal::SignatureRemoved),
            (None, None) => self.strict_signatures.then_some(Refusal::Unsigned),
            (Some(_), _) if !has_ca => self.strict_signatures.then_some(Refusal::NoSigningCa),
            (Some(signature), _) if b64::decode(signature).is_err() => {
                Some(Refusal::SignatureMalformed)
            }
            (Some(_), Some(fingerprint)) => (!self
                .signing_ca
                .iter()
                .chain(&self.previous_signing_cas)
                .any(|ca| &ca.fingerprint == fingerprint))
            .then_some(Refusal::SignerNotConfigured),
            (Some(_), None) => None,
        }
    }

    /// The current and previous signing CAs.
    fn signing_cas(&self) -> Vec<SigningCa> {
        self.signing_ca
            .iter()
            .chain(&self.previous_signing_cas)
            .cloned()
            .collect()
    }

    /// Record the signer of a package stored before signers were recorded,
    /// so later checks (and a later CA rotation) use it. Best effort: the
    /// package is served either way.
    async fn record_signer(&self, hash: &str, sig_b64: &str, fingerprint: &str) {
        let result: Result<(), EnrollmentError> = async {
            // Re-read under the lock, so a package uploaded again in the
            // meantime keeps its new metadata.
            let _meta_write = self.meta_writes.lock().await;
            let mut meta = self.read_meta(hash).await?;
            if meta.signed_by.is_some() || meta.signature.as_deref() != Some(sig_b64) {
                return Ok(());
            }
            meta.signed_by = Some(fingerprint.to_string());
            write_atomically(&self.meta_path(hash), &serde_json::to_vec(&meta)?).await
        }
        .await;
        if let Err(e) = result {
            tracing::debug!(hash = %hash, error = %e, "could not record a package's signer");
        }
    }

    /// Search packages by keyword (matches against name and creator_uid).
    ///
    /// Results leave out `signed_by`, which is kept for download checks, and
    /// leave out packages whose metadata alone rules out serving them (see
    /// [`Self::download`]). Search does not read packages, so one whose
    /// content changed, or whose signature does not verify, is still listed
    /// and is refused on download.
    pub async fn search(&self, keyword: &str) -> Result<Vec<PackageMeta>, EnrollmentError> {
        let keyword_lower = keyword.to_lowercase();
        let mut results = Vec::new();

        let mut entries = fs::read_dir(&self.base_dir).await?;

        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            // Sidecar files are named {hash}.meta.json
            let Some(hash) = stem.strip_suffix(".meta") else {
                continue;
            };

            if !is_valid_hex_hash(hash) {
                continue;
            }
            if let Ok(meta) = self.read_meta(hash).await
                && self.metadata_refusal(hash, &meta).is_none()
                && (meta.name.to_lowercase().contains(&keyword_lower)
                    || meta
                        .creator_uid
                        .to_ascii_lowercase()
                        .contains(&keyword_lower))
            {
                results.push(PackageMeta {
                    signed_by: None,
                    ..meta
                });
            }
        }

        Ok(results)
    }

    async fn read_meta(&self, hash: &str) -> Result<PackageMeta, EnrollmentError> {
        let data = fs::read(self.meta_path(hash)).await?;
        Ok(serde_json::from_slice(&data)?)
    }

    fn package_path(&self, hash: &str) -> PathBuf {
        self.base_dir.join(format!("{hash}.zip"))
    }

    fn meta_path(&self, hash: &str) -> PathBuf {
        self.base_dir.join(format!("{hash}.meta.json"))
    }
}

/// Why a data package is not served. Each is logged and audited as
/// `package.download_refused` with its [`Refusal::reason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The package no longer matches the SHA-256 it is stored under.
    ContentMismatch,
    /// The metadata records a different hash from the one it is stored
    /// under: it was copied from another package, or edited.
    MetadataMismatch,
    /// The stored signature is not valid base64.
    SignatureMalformed,
    /// The recorded signer is configured, but the signature does not verify.
    SignatureMismatch,
    /// The metadata records a signer but no signature: it was deleted.
    SignatureRemoved,
    /// The recorded signer is not a configured CA.
    SignerNotConfigured,
    /// No signer was recorded and no configured CA verifies the signature.
    SignerUnknown,
    /// Strict mode, and the package has no signature.
    Unsigned,
    /// Strict mode, and no signing CA is configured to verify signatures.
    NoSigningCa,
}

impl Refusal {
    /// The audit `reason`.
    fn reason(self) -> &'static str {
        match self {
            Self::ContentMismatch => "content_mismatch",
            Self::MetadataMismatch => "metadata_mismatch",
            Self::SignatureMalformed => "signature_malformed",
            Self::SignatureMismatch => "signature_mismatch",
            Self::SignatureRemoved => "signature_removed",
            Self::SignerNotConfigured => "signer_not_configured",
            Self::SignerUnknown => "signer_unknown",
            Self::Unsigned => "unsigned",
            Self::NoSigningCa => "no_signing_ca",
        }
    }

    /// Log and audit the refusal, and return the error for the caller.
    fn report(self, hash: &str, meta: &PackageMeta) -> EnrollmentError {
        let signed_by = meta.signed_by.as_deref().unwrap_or_default();
        match self {
            Self::SignerNotConfigured => tracing::warn!(
                hash = %hash,
                signed_by = %sanitize_for_log(signed_by),
                "package refused: the CA recorded as its signer is not configured. Keep that CA \
                 as a previous CA, or upload the package again signed by the current one; if no \
                 such CA was removed, the package metadata was altered"
            ),
            Self::Unsigned => tracing::warn!(
                hash = %hash,
                "package refused: it has no signature and strict signature mode serves signed \
                 packages only; upload it again with a signature"
            ),
            Self::NoSigningCa => tracing::warn!(
                hash = %hash,
                "package refused: strict signature mode is on but no package signature CA is \
                 configured to verify it"
            ),
            Self::SignerUnknown => tracing::error!(
                hash = %hash,
                "package refused: no configured CA verifies it. It predates signer recording, \
                 so it was either altered (possible tampering) or signed by a CA that is no \
                 longer configured"
            ),
            Self::SignatureMalformed => tracing::error!(
                hash = %hash,
                "package refused: its stored signature is not base64. Its metadata was altered \
                 (possible tampering), or it was uploaded with a malformed signature while no \
                 package signature CA was configured"
            ),
            Self::ContentMismatch
            | Self::MetadataMismatch
            | Self::SignatureMismatch
            | Self::SignatureRemoved => {
                tracing::error!(
                    hash = %hash,
                    reason = self.reason(),
                    "package refused: its file or metadata was altered — possible tampering"
                );
            }
        }
        rustgate_core::audit::package_download_refused(hash, signed_by, self.reason());
        EnrollmentError::Config(
            match self {
                Self::ContentMismatch => "package content does not match its hash",
                Self::MetadataMismatch => "package metadata does not match its hash",
                Self::SignatureMalformed => "stored package signature is not valid base64",
                Self::SignatureMismatch | Self::SignerUnknown => {
                    "package signature verification failed at download time"
                }
                Self::SignatureRemoved => "package signature was removed from its metadata",
                Self::SignerNotConfigured => {
                    "package was signed by a package signature CA that is no longer configured"
                }
                Self::Unsigned => "package has no signature (strict mode enabled)",
                Self::NoSigningCa => "no package signature CA is configured (strict mode enabled)",
            }
            .to_string(),
        )
    }
}

/// The checks that need a package's bytes: its content against its hash,
/// then its signature against the CA recorded at upload, or against every
/// configured CA for metadata from before signers were recorded. Returns the
/// fingerprint to record for such metadata once a CA verifies it.
fn check_content(
    hash: &str,
    meta: &PackageMeta,
    data: &[u8],
    cas: &[SigningCa],
) -> Result<Option<String>, Refusal> {
    // Packages are stored under the SHA-256 of their content, so a changed
    // file no longer matches its name, signed or not.
    if !hex_sha256(data).eq_ignore_ascii_case(hash) {
        return Err(Refusal::ContentMismatch);
    }
    let Some(sig_b64) = &meta.signature else {
        return Ok(None);
    };
    if cas.is_empty() {
        return Ok(None);
    }
    let sig = b64::decode(sig_b64).map_err(|_| Refusal::SignatureMalformed)?;
    match &meta.signed_by {
        Some(fingerprint) => {
            let ca = cas
                .iter()
                .find(|ca| &ca.fingerprint == fingerprint)
                .ok_or(Refusal::SignerNotConfigured)?;
            ca.verify(data, &sig)
                .map_err(|_| Refusal::SignatureMismatch)?;
            Ok(None)
        }
        None => cas
            .iter()
            .find(|ca| ca.verify(data, &sig).is_ok())
            .map(|ca| Some(ca.fingerprint.clone()))
            .ok_or(Refusal::SignerUnknown),
    }
}

/// Write `bytes` to `path` through a temporary file and a rename, so a
/// concurrent reader sees the old file or the new one, never a partial one.
/// The write runs as a blocking task, which finishes, and renames or removes
/// its temporary file, even if the caller is cancelled.
async fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), EnrollmentError> {
    let (path, bytes) = (path.to_path_buf(), bytes.to_vec());
    tokio::task::spawn_blocking(move || write_atomically_blocking(&path, &bytes))
        .await
        .map_err(|e| EnrollmentError::Config(format!("package write failed: {e}")))?
        .map_err(Into::into)
}

fn write_atomically_blocking(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    // A random name, created exclusively so an existing file or link there
    // is never written through: a process ID is not unique across
    // containers that share a package directory.
    let mut nonce = [0u8; 8];
    aws_lc_rs::rand::fill(&mut nonce)
        .map_err(|_| std::io::Error::other("no randomness for a temporary file name"))?;
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    let tmp = path.with_extension(format!("{extension}.{}.tmp", hex::encode(nonce)));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    // On disk before the rename: after a crash, a renamed but unwritten
    // package would be refused as changed.
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result?;
    // The rename is on disk only once the directory is: without this, a
    // power loss after an upload succeeds could lose the package or its
    // metadata.
    #[cfg(unix)]
    {
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Remove temporary files ([`write_atomically`]) older than
/// [`STALE_TEMP_AGE`] from `dir`. A write deletes its own temporary file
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

/// Whether `name` is a temporary file name from [`write_atomically`]:
/// `{sha256}.{extension}.tmp`, with a random part before `.tmp`.
fn is_temp_file_name(name: &str) -> bool {
    name.ends_with(".tmp")
        && name.get(..64).is_some_and(is_valid_hex_hash)
        && name.as_bytes().get(64) == Some(&b'.')
}

fn hex_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Validate that a hash string is a 64-character hex string (SHA-256).
fn is_valid_hex_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl SigningCa {
    /// The verification algorithm and parsed key for a CA certificate.
    fn from_certificate(cert_der: &[u8]) -> Result<Self, EnrollmentError> {
        use aws_lc_rs::signature::{
            ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, ML_DSA_44, ML_DSA_65, ML_DSA_87,
            RSA_PSS_2048_8192_SHA256,
        };

        let config = |msg: String| EnrollmentError::Config(msg);
        let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
            .map_err(|e| config(format!("failed to parse package signature CA: {e}")))?;
        let spki = cert.public_key();
        let key_oid = spki.algorithm.algorithm.to_id_string();
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|params| params.as_oid().ok())
            .map(|oid| oid.to_id_string());
        // ECDSA and RSA keys are read from the SubjectPublicKeyInfo, ML-DSA
        // keys from the raw key.
        let (algorithm, name, raw): (&'static dyn VerificationAlgorithm, _, _) =
            match (key_oid.as_str(), curve.as_deref()) {
                ("1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")) => {
                    (&ECDSA_P256_SHA256_ASN1, "ecdsa-p256-sha256", false)
                }
                ("1.2.840.10045.2.1", Some("1.3.132.0.34")) => {
                    (&ECDSA_P384_SHA384_ASN1, "ecdsa-p384-sha384", false)
                }
                // rsaEncryption, or an RSASSA-PSS key.
                ("1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10", _) => {
                    let bits = rsa_modulus_bits(&spki.subject_public_key.data);
                    if !bits.is_some_and(|bits| (2048..=8192).contains(&bits)) {
                        return Err(config(format!(
                            "package signature CA RSA key is {} bits; RSA-PSS verification \
                             needs 2048 to 8192",
                            bits.unwrap_or(0)
                        )));
                    }
                    (&RSA_PSS_2048_8192_SHA256, "rsa-pss-sha256", false)
                }
                (
                    "2.16.840.1.101.3.4.3.17"
                    | "2.16.840.1.101.3.4.3.18"
                    | "2.16.840.1.101.3.4.3.19",
                    _,
                ) if spki.algorithm.parameters.is_some() => {
                    return Err(config(format!(
                        "package signature CA ML-DSA key `{key_oid}` has AlgorithmIdentifier \
                         parameters, which RFC 9881 requires to be absent"
                    )));
                }
                ("2.16.840.1.101.3.4.3.17", _) => (&ML_DSA_44, "ml-dsa-44", true),
                ("2.16.840.1.101.3.4.3.18", _) => (&ML_DSA_65, "ml-dsa-65", true),
                ("2.16.840.1.101.3.4.3.19", _) => (&ML_DSA_87, "ml-dsa-87", true),
                _ => {
                    return Err(config(format!(
                        "package signature CA key algorithm `{key_oid}`{} is not supported; use \
                         ECDSA P-256 or P-384, RSA, or ML-DSA",
                        curve.map(|c| format!(" (curve `{c}`)")).unwrap_or_default()
                    )));
                }
            };
        let bytes: &[u8] = if raw {
            &spki.subject_public_key.data
        } else {
            spki.raw
        };
        let key = ParsedPublicKey::new(algorithm, bytes).map_err(|e| {
            config(format!(
                "package signature CA key is not a valid {name} key: {e}"
            ))
        })?;
        Ok(Self {
            key,
            name,
            fingerprint: hex_sha256(spki.raw),
        })
    }

    /// Verify a detached signature over `data`.
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), EnrollmentError> {
        self.key.verify_sig(data, signature).map_err(|_| {
            EnrollmentError::Config(format!("signature verification failed ({})", self.name))
        })
    }
}

/// The modulus size in bits of a DER `RSAPublicKey`.
fn rsa_modulus_bits(rsa_public_key: &[u8]) -> Option<usize> {
    use x509_parser::prelude::FromDer as _;

    let (_, key) = x509_parser::public_key::RSAPublicKey::from_der(rsa_public_key).ok()?;
    let start = key.modulus.iter().position(|byte| *byte != 0)?;
    let modulus = key.modulus.get(start..)?;
    let leading = modulus
        .first()
        .map_or(0, |byte| byte.leading_zeros() as usize);
    Some(modulus.len() * 8 - leading)
}

/// Extract a multipart boundary from the Content-Type header.
pub fn extract_boundary(content_type: &str) -> Option<&str> {
    content_type.split(';').find_map(|part| {
        let trimmed = part.trim();
        trimmed
            .strip_prefix("boundary=")
            .map(|b| b.trim_matches('"'))
    })
}

/// Find the first byte offset of `needle` within `haystack`.
///
/// A non-allocating substring search over raw bytes. Returns the
/// starting index, or `None` when `needle` does not occur. An empty
/// `needle` matches at offset 0 (mirroring `str::find`).
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Yield the byte ranges between successive `delimiter` occurrences in
/// `body`, mirroring `str::split` over raw bytes.
///
/// Each yielded `(start, end)` pair is the half-open range of a segment
/// in `body`. Offsets are tracked directly as the scan advances, keeping
/// the overall walk O(n).
fn split_parts<'a>(body: &'a [u8], delimiter: &'a [u8]) -> impl Iterator<Item = (usize, usize)> {
    let mut cursor = 0usize;
    let mut done = false;
    std::iter::from_fn(move || {
        if done {
            return None;
        }
        match body
            .get(cursor..)
            .and_then(|rest| find_bytes(rest, delimiter))
        {
            Some(rel) => {
                let start = cursor;
                let end = cursor + rel;
                cursor = end + delimiter.len();
                Some((start, end))
            }
            None => {
                done = true;
                Some((cursor.min(body.len()), body.len()))
            }
        }
    })
}

/// Extract a named field value from a simple multipart body.
///
/// This is a minimal parser that handles the TAK client's multipart upload
/// format. It finds the part with the given field name and returns its value.
///
/// The body is scanned as raw bytes — only each part's header block (up to
/// the `\r\n\r\n` separator) is decoded as UTF-8 to match the field name. The
/// content range is returned verbatim, so a binary part (e.g. a ZIP body) is
/// no longer rejected by a whole-body UTF-8 decode (#1498).
pub fn extract_multipart_field<'a>(
    body: &'a [u8],
    boundary: &str,
    field: &str,
) -> Option<&'a [u8]> {
    let boundary_marker = format!("--{boundary}");
    let disposition_needle = format!("name=\"{field}\"");

    for (start, end) in split_parts(body, boundary_marker.as_bytes()) {
        let part = body.get(start..end)?;
        // Locate the header/content boundary first; decode ONLY the header
        // block as UTF-8 so binary content never gates the match.
        let Some(sep) = find_bytes(part, b"\r\n\r\n") else {
            continue;
        };
        let header = std::str::from_utf8(part.get(..sep)?).ok()?;
        if !header.contains(&disposition_needle) {
            continue;
        }
        let content_start = start + sep + 4;
        let mut content_end = end;
        // Trim the trailing `\r\n` (and a `\r\n--` if the boundary marker
        // abutted the content) without UTF-8-decoding the payload.
        if body.get(content_end.saturating_sub(2)..content_end) == Some(b"--") {
            content_end = content_end.saturating_sub(2);
        }
        if body.get(content_end.saturating_sub(2)..content_end) == Some(b"\r\n") {
            content_end = content_end.saturating_sub(2);
        }
        return body.get(content_start..content_end.max(content_start));
    }
    None
}

/// Extract the filename from a multipart part's Content-Disposition header.
///
/// Only each part's header block is decoded as UTF-8, so a binary content
/// payload does not block the scan (#1498).
pub fn extract_multipart_filename(body: &[u8], boundary: &str) -> Option<String> {
    let boundary_marker = format!("--{boundary}");
    for (start, end) in split_parts(body, boundary_marker.as_bytes()) {
        let part = body.get(start..end)?;
        // Decode only the header block (up to `\r\n\r\n`, or the whole part
        // when no content separator is present) as UTF-8.
        let header_end = find_bytes(part, b"\r\n\r\n").unwrap_or(part.len());
        let Ok(header) = std::str::from_utf8(part.get(..header_end)?) else {
            continue;
        };
        if let Some(pos) = header.find("filename=\"") {
            let value_start = pos + "filename=\"".len();
            let rest = header.get(value_start..)?;
            let end = rest.find('"')?;
            let name = rest.get(..end)?;
            // Reject control characters in the filename. It becomes the
            // package display name and is later interpolated into a
            // `Content-Disposition` response header on download, so a CR / LF /
            // NUL would allow header / response splitting. Drop such a filename
            // (the caller falls back to a generated name) rather than store an
            // injection vector. Ported from the missions copy (#1608) during
            // the binary-body rewrite (#1498).
            if name.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
                return None;
            }
            return Some(name.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::unwrap_used)]

    use super::*;

    /// Generate an ECDSA P-256 key pair, return (public key, key pair) for testing.
    fn test_ecdsa_keypair() -> (Vec<u8>, aws_lc_rs::signature::EcdsaKeyPair) {
        use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair};

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("keygen");
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
                .expect("parse pkcs8");
        let spki = key_pair.public_key().as_ref().to_vec();
        (spki, key_pair)
    }

    /// A P-256 signing CA over a raw public key, without a certificate.
    fn p256_signing_ca(public_key: Vec<u8>) -> SigningCa {
        SigningCa {
            fingerprint: hex_sha256(&public_key),
            key: ParsedPublicKey::new(&aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1, public_key)
                .expect("P-256 key"),
            name: "ecdsa-p256-sha256",
        }
    }

    /// Sign data with the test key pair and return base64.
    fn sign_data(key_pair: &aws_lc_rs::signature::EcdsaKeyPair, data: &[u8]) -> String {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let sig = key_pair.sign(&rng, data).expect("sign");
        b64::encode(sig.as_ref())
    }

    #[test]
    fn test_hex_sha256() {
        let hash = hex_sha256(b"hello");
        assert_eq!(hash.len(), 64);
        assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
        // Known SHA-256 of "hello"
        assert_eq!(
            hash,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn test_valid_hex_hash() {
        let good = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(is_valid_hex_hash(good));
        assert!(!is_valid_hex_hash("tooshort"));
        assert!(!is_valid_hex_hash(
            "zzzz4dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        ));
        assert!(!is_valid_hex_hash(""));
    }

    #[test]
    fn test_extract_boundary() {
        assert_eq!(
            extract_boundary("multipart/form-data; boundary=----WebKitFormBoundary123"),
            Some("----WebKitFormBoundary123")
        );
        assert_eq!(
            extract_boundary("multipart/form-data; boundary=\"abc\""),
            Some("abc")
        );
        assert_eq!(extract_boundary("application/json"), None);
    }

    #[tokio::test]
    async fn test_upload_and_download() {
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test");

        let data = b"PK\x03\x04fake zip content";
        let meta = store
            .upload(data, "test.zip", "user-1")
            .await
            .expect("test");

        assert_eq!(meta.name, "test.zip");
        assert_eq!(meta.creator_uid, "user-1");
        assert_eq!(meta.size, data.len() as u64);
        assert_eq!(meta.hash.len(), 64);

        let (dl_meta, dl_data) = store.download(&meta.hash).await.expect("test");
        assert_eq!(dl_data, data);
        assert_eq!(dl_meta.name, "test.zip");
    }

    #[tokio::test]
    async fn test_upload_empty_rejected() {
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test");

        let result = store.upload(b"", "empty.zip", "user-1").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_download_invalid_hash() {
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test");

        let result = store.download("not-a-hash").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_download_missing() {
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test");

        let hash = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let result = store.download(hash).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_search() {
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test");

        let _ = store
            .upload(b"pkg1-data", "mission-alpha.zip", "team-lead")
            .await
            .expect("test");
        let _ = store
            .upload(b"pkg2-data", "mission-bravo.zip", "operator")
            .await
            .expect("test");
        let _ = store
            .upload(b"pkg3-data", "overlay.kml", "team-lead")
            .await
            .expect("test");

        let results = store.search("mission").await.expect("test");
        assert_eq!(results.len(), 2);

        let results = store.search("team-lead").await.expect("test");
        assert_eq!(results.len(), 2);

        let results = store.search("overlay").await.expect("test");
        assert_eq!(results.len(), 1);

        let results = store.search("nonexistent").await.expect("test");
        assert!(results.is_empty());
    }

    #[test]
    fn test_extract_multipart_filename() {
        let body = b"--boundary\r\nContent-Disposition: form-data; name=\"assetfile\"; filename=\"test.zip\"\r\nContent-Type: application/zip\r\n\r\ndata\r\n--boundary--";
        assert_eq!(
            extract_multipart_filename(body, "boundary"),
            Some("test.zip".to_string())
        );
    }

    #[test]
    fn test_extract_multipart_field_basic() {
        let body =
            b"--boundary\r\nContent-Disposition: form-data; name=\"callsign\"\r\n\r\nALPHA-1\r\n--boundary--";
        let result = extract_multipart_field(body, "boundary", "callsign");
        assert_eq!(result, Some(b"ALPHA-1".as_slice()));
    }

    #[test]
    fn test_extract_multipart_field_empty_body() {
        let result = extract_multipart_field(b"", "boundary", "callsign");
        assert_eq!(result, None);
    }

    #[test]
    fn test_extract_multipart_field_missing_field() {
        let body =
            b"--boundary\r\nContent-Disposition: form-data; name=\"callsign\"\r\n\r\nALPHA-1\r\n--boundary--";
        let result = extract_multipart_field(body, "boundary", "uid");
        assert_eq!(result, None);
    }

    #[test]
    fn test_extract_multipart_field_no_content_delimiter() {
        // Part header with no \r\n\r\n separator before content
        let body = b"--boundary\r\nContent-Disposition: form-data; name=\"callsign\"\r\nALPHA-1\r\n--boundary--";
        let result = extract_multipart_field(body, "boundary", "callsign");
        assert_eq!(result, None);
    }

    #[test]
    fn test_extract_multipart_field_multiple_fields() {
        let body = b"--boundary\r\n\
            Content-Disposition: form-data; name=\"callsign\"\r\n\r\n\
            ALPHA-1\r\n\
            --boundary\r\n\
            Content-Disposition: form-data; name=\"uid\"\r\n\r\n\
            device-abc-123\r\n\
            --boundary\r\n\
            Content-Disposition: form-data; name=\"group\"\r\n\r\n\
            Team Red\r\n\
            --boundary--";

        let callsign = extract_multipart_field(body, "boundary", "callsign");
        assert_eq!(callsign, Some(b"ALPHA-1".as_slice()));

        let uid = extract_multipart_field(body, "boundary", "uid");
        assert_eq!(uid, Some(b"device-abc-123".as_slice()));

        let group = extract_multipart_field(body, "boundary", "group");
        assert_eq!(group, Some(b"Team Red".as_slice()));
    }

    #[test]
    fn test_extract_multipart_filename_missing_quote() {
        // filename value has opening quote but no closing quote
        let body = b"--boundary\r\nContent-Disposition: form-data; name=\"assetfile\"; filename=\"test.zip\r\nContent-Type: application/zip\r\n\r\ndata\r\n--boundary--";
        assert_eq!(extract_multipart_filename(body, "boundary"), None);
    }

    #[test]
    fn test_extract_multipart_filename_no_filename() {
        // Content-Disposition has name but no filename= attribute
        let body = b"--boundary\r\nContent-Disposition: form-data; name=\"callsign\"\r\n\r\nALPHA-1\r\n--boundary--";
        assert_eq!(extract_multipart_filename(body, "boundary"), None);
    }

    #[test]
    fn test_extract_multipart_field_accepts_binary_zip_body() {
        // A real ZIP body is binary (the local-file-header magic `PK\x03\x04`
        // plus non-UTF-8 bytes such as 0xFF/0xFE). The previous whole-body
        // UTF-8 decode rejected every genuine upload (#1498); the byte scan
        // must return the raw content verbatim and still read the header.
        let mut body = Vec::new();
        body.extend_from_slice(
            b"--boundary\r\nContent-Disposition: form-data; name=\"assetfile\"; filename=\"pkg.zip\"\r\nContent-Type: application/zip\r\n\r\n",
        );
        let zip_bytes: &[u8] =
            b"PK\x03\x04\x14\x00\x00\x00\x08\x00\xff\xfe\xfd\xfc\x00\x01\x02\x03";
        body.extend_from_slice(zip_bytes);
        body.extend_from_slice(b"\r\n--boundary--");

        // The body is not valid UTF-8, proving the scan never decodes content.
        assert!(std::str::from_utf8(&body).is_err());

        let got = extract_multipart_field(&body, "boundary", "assetfile");
        assert_eq!(got, Some(zip_bytes));

        // The header block still decodes, so the filename is recovered too.
        assert_eq!(
            extract_multipart_filename(&body, "boundary"),
            Some("pkg.zip".to_string())
        );
    }

    #[test]
    fn test_extract_multipart_filename_rejects_control_characters() {
        // A filename containing CR / LF / NUL must not be returned: it becomes
        // the package display name and is later interpolated into a
        // `Content-Disposition` response header on download, so the bytes would
        // allow header / response splitting (#1608, ported during #1498).
        let make = |fname: &str| {
            format!(
                "--boundary\r\nContent-Disposition: form-data; name=\"assetfile\"; filename=\"{fname}\"\r\nContent-Type: application/zip\r\n\r\ndata\r\n--boundary--"
            )
        };
        // A clean filename still round-trips.
        assert_eq!(
            extract_multipart_filename(make("clean.zip").as_bytes(), "boundary").as_deref(),
            Some("clean.zip")
        );
        // CR/LF/NUL filenames are dropped (None → caller uses a generated name).
        assert!(
            extract_multipart_filename(make("a\rb").as_bytes(), "boundary").is_none(),
            "CR in filename must be rejected"
        );
        assert!(
            extract_multipart_filename(make("a\nb").as_bytes(), "boundary").is_none(),
            "LF in filename must be rejected"
        );
        assert!(
            extract_multipart_filename(make("a\0b").as_bytes(), "boundary").is_none(),
            "NUL in filename must be rejected"
        );
    }

    // ── Signature verification tests ──────────────────────────────────

    #[tokio::test]
    async fn test_upload_with_valid_signature() {
        let (spki, key_pair) = test_ecdsa_keypair();
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test");
        // Manually set the signing CA with raw SPKI bytes (no X.509 wrapper in tests)
        let store = DataPackageStore {
            signing_ca: Some(p256_signing_ca(spki)),
            ..store
        };

        let data = b"PK\x03\x04signed package content";
        let sig_b64 = sign_data(&key_pair, data);

        let meta = store
            .upload_with_signature(data, "signed.zip", "user-1", Some(&sig_b64))
            .await
            .expect("upload should succeed with valid signature");

        assert_eq!(meta.signature.as_deref(), Some(sig_b64.as_str()));
    }

    #[tokio::test]
    async fn test_upload_without_signature_nonstrict() {
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test");

        let data = b"PK\x03\x04unsigned package";
        let meta = store
            .upload_with_signature(data, "unsigned.zip", "user-1", None)
            .await
            .expect("upload should succeed without signature in non-strict mode");

        assert!(meta.signature.is_none());
    }

    #[tokio::test]
    async fn test_upload_without_signature_strict_rejected() {
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test")
            .with_strict_signatures(true);

        let data = b"PK\x03\x04unsigned strict package";
        let result = store
            .upload_with_signature(data, "unsigned.zip", "user-1", None)
            .await;

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("signature required"),
            "expected signature required error, got: {err}"
        );
    }

    #[tokio::test]
    async fn test_upload_invalid_signature_rejected() {
        let (spki, _key_pair) = test_ecdsa_keypair();
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test");
        let store = DataPackageStore {
            signing_ca: Some(p256_signing_ca(spki)),
            ..store
        };

        let data = b"PK\x03\x04some content";
        // Use a bogus signature
        let bad_sig = b64::encode(b"not-a-real-signature");

        let result = store
            .upload_with_signature(data, "bad.zip", "user-1", Some(&bad_sig))
            .await;

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("verification failed"),
            "expected verification failed error, got: {err}"
        );
    }

    #[tokio::test]
    async fn test_backward_compat_old_metadata_loads() {
        // Simulate an old metadata file without the signature field
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test");

        let data = b"PK\x03\x04legacy content";
        // Upload normally (no signature)
        let meta = store
            .upload(data, "legacy.zip", "user-old")
            .await
            .expect("test");

        // Manually rewrite the meta file without the signature field
        let old_json = serde_json::json!({
            "hash": meta.hash,
            "name": "legacy.zip",
            "creator_uid": "user-old",
            "mime_type": "application/x-zip-compressed",
            "size": data.len(),
            "upload_time": meta.upload_time
        });
        let meta_path = dir.path().join(format!("{}.meta.json", meta.hash));
        tokio::fs::write(&meta_path, old_json.to_string().as_bytes())
            .await
            .expect("test");

        // Download should succeed and signature should be None
        let (dl_meta, _dl_data) = store.download(&meta.hash).await.expect("test");
        assert!(dl_meta.signature.is_none());
        assert_eq!(dl_meta.name, "legacy.zip");
    }

    #[tokio::test]
    async fn test_download_returns_signature_in_meta() {
        let (spki, key_pair) = test_ecdsa_keypair();
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test");
        let store = DataPackageStore {
            signing_ca: Some(p256_signing_ca(spki)),
            ..store
        };

        let data = b"PK\x03\x04signed download test";
        let sig_b64 = sign_data(&key_pair, data);

        let meta = store
            .upload_with_signature(data, "dl-signed.zip", "user-1", Some(&sig_b64))
            .await
            .expect("test");

        let (dl_meta, _dl_data) = store.download(&meta.hash).await.expect("test");
        assert_eq!(dl_meta.signature.as_deref(), Some(sig_b64.as_str()));
    }

    #[test]
    fn test_verify_signature_ecdsa() {
        let (spki, key_pair) = test_ecdsa_keypair();
        let data = b"test message for verification";
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let sig = key_pair.sign(&rng, data).expect("sign");

        let ca = p256_signing_ca(spki);
        // Should succeed
        ca.verify(data, sig.as_ref())
            .expect("verification should succeed");

        // Tampered data should fail
        let result = ca.verify(b"tampered data", sig.as_ref());
        assert!(result.is_err());
    }

    /// End to end through `--package-signature-ca`'s path: a real CA
    /// certificate, its SPKI extracted by `with_signing_ca`, and a package
    /// signed with the CA key. P-384 is what the setup guides now generate.
    #[tokio::test]
    async fn upload_verifies_signatures_from_p256_and_p384_signing_cas() {
        use aws_lc_rs::signature::{
            ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
        };

        let cases = [
            (
                &rcgen::PKCS_ECDSA_P256_SHA256,
                &ECDSA_P256_SHA256_ASN1_SIGNING,
            ),
            (
                &rcgen::PKCS_ECDSA_P384_SHA384,
                &ECDSA_P384_SHA384_ASN1_SIGNING,
            ),
        ];
        for (rcgen_alg, signing_alg) in cases {
            let ca_key = rcgen::KeyPair::generate_for(rcgen_alg).expect("keygen");
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca_cert = params.self_signed(&ca_key).expect("self-sign");

            let dir = tempfile::tempdir().expect("tempdir");
            let store = DataPackageStore::new(dir.path().to_path_buf())
                .await
                .expect("store")
                .with_strict_signatures(true)
                .with_signing_ca(ca_cert.der())
                .expect("signing CA");

            let signer = EcdsaKeyPair::from_pkcs8(signing_alg, &ca_key.serialize_der())
                .expect("CA key as aws-lc-rs signer");
            let data = b"package contents";
            let rng = aws_lc_rs::rand::SystemRandom::new();
            let sig = b64::encode(signer.sign(&rng, data).expect("sign").as_ref());

            let meta = store
                .upload_with_signature(data, "signed.zip", "uid-1", Some(&sig))
                .await
                .unwrap_or_else(|e| panic!("{rcgen_alg:?}: valid signature rejected: {e}"));
            assert_eq!(meta.signature.as_deref(), Some(sig.as_str()));
            assert!(
                store
                    .upload_with_signature(b"tampered", "bad.zip", "uid-1", Some(&sig))
                    .await
                    .is_err(),
                "{rcgen_alg:?}: signature over different data must be rejected"
            );
        }
    }

    #[test]
    fn test_upload_nonstrict_default() {
        let store_future =
            DataPackageStore::new(tempfile::tempdir().expect("test").path().to_path_buf());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test");
        let store = rt.block_on(store_future).expect("test");
        assert!(!store.strict_signatures());
    }

    /// A CA certificate and its key, for rotation tests.
    fn rotation_ca(alg: &'static rcgen::SignatureAlgorithm) -> (Vec<u8>, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate_for(alg).expect("keygen");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let der = params.self_signed(&key).expect("self-sign").der().to_vec();
        (der, key)
    }

    fn sign_with(key: &rcgen::KeyPair, data: &[u8]) -> String {
        use rcgen::SigningKey as _;
        b64::encode(key.sign(data).expect("sign"))
    }

    async fn store_with(dir: &std::path::Path, ca: &[u8], previous: &[&[u8]]) -> DataPackageStore {
        let mut store = DataPackageStore::new(dir.to_path_buf())
            .await
            .expect("store")
            .with_strict_signatures(true)
            .with_signing_ca(ca)
            .expect("signing CA");
        for der in previous {
            store = store.with_previous_signing_ca(der).expect("previous CA");
        }
        store
    }

    /// After the signing CA is rotated (here from P-384 to ML-DSA-87), the
    /// packages the old CA signed are still served while it is kept as a
    /// previous CA. Without it, the download is refused as signed by a CA
    /// no longer configured, not as tampering, and uploading the package
    /// again under the new CA serves it again (#1846).
    #[tokio::test]
    async fn packages_survive_a_signing_ca_rotation() {
        let (old_ca, old_key) = rotation_ca(&rcgen::PKCS_ECDSA_P384_SHA384);
        let (new_ca, new_key) = rotation_ca(&rcgen::PKCS_ML_DSA_87);
        let dir = tempfile::tempdir().expect("tempdir");
        let data = b"PK\x03\x04package signed before the rotation";

        let meta = store_with(dir.path(), &old_ca, &[])
            .await
            .upload_with_signature(data, "old.zip", "uid-1", Some(&sign_with(&old_key, data)))
            .await
            .expect("upload under the old CA");
        let old_fingerprint = SigningCa::from_certificate(&old_ca)
            .expect("old CA")
            .fingerprint;
        assert_eq!(meta.signed_by.as_deref(), Some(old_fingerprint.as_str()));

        let rotated = store_with(dir.path(), &new_ca, &[&old_ca]).await;
        let (_, served) = rotated
            .download(&meta.hash)
            .await
            .expect("served through the previous CA");
        assert_eq!(served, data);
        assert!(
            rotated
                .upload_with_signature(
                    b"new",
                    "new.zip",
                    "uid-1",
                    Some(&sign_with(&old_key, b"new"))
                )
                .await
                .is_err(),
            "a new upload must be signed by the current CA"
        );

        let dropped = store_with(dir.path(), &new_ca, &[]).await;
        let err = dropped
            .download(&meta.hash)
            .await
            .expect_err("the old CA is no longer configured");
        assert!(err.to_string().contains("no longer configured"), "{err}");

        let _ = dropped
            .upload_with_signature(data, "old.zip", "uid-1", Some(&sign_with(&new_key, data)))
            .await
            .expect("upload again under the new CA");
        assert!(dropped.download(&meta.hash).await.is_ok());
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

    /// Every refused download emits `package.download_refused` with its
    /// reason.
    #[tokio::test]
    async fn refused_downloads_are_audited() {
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .json()
                .with_writer(captured.clone())
                .finish(),
        );
        let (old_ca, old_key) = rotation_ca(&rcgen::PKCS_ECDSA_P384_SHA384);
        let (new_ca, _) = rotation_ca(&rcgen::PKCS_ML_DSA_87);
        let dir = tempfile::tempdir().expect("tempdir");
        let data = b"PK\x03\x04audited";
        let store = store_with(dir.path(), &old_ca, &[]).await;
        let meta = store
            .upload_with_signature(data, "a.zip", "uid-1", Some(&sign_with(&old_key, data)))
            .await
            .expect("upload");

        assert!(
            store_with(dir.path(), &new_ca, &[])
                .await
                .download(&meta.hash)
                .await
                .is_err()
        );
        let mut swapped = meta.clone();
        swapped.signature = Some(sign_with(&old_key, b"other data"));
        std::fs::write(
            store.meta_path(&meta.hash),
            serde_json::to_vec(&swapped).expect("meta json"),
        )
        .expect("swap signature");
        assert!(store.download(&meta.hash).await.is_err());
        std::fs::write(store.package_path(&meta.hash), b"PK\x03\x04altered").expect("tamper");
        assert!(store.download(&meta.hash).await.is_err());
        let mut renamed = meta.clone();
        renamed.hash = "0".repeat(64);
        std::fs::write(
            store.meta_path(&meta.hash),
            serde_json::to_vec(&renamed).expect("meta json"),
        )
        .expect("rename metadata");
        assert!(store.download(&meta.hash).await.is_err());

        let output = String::from_utf8(captured.0.lock().unwrap().clone()).expect("utf-8");
        let refusals: Vec<&str> = output
            .lines()
            .filter(|line| line.contains("package.download_refused"))
            .collect();
        assert_eq!(refusals.len(), 4, "{output}");
        assert!(refusals[0].contains("signer_not_configured"));
        assert!(refusals[1].contains("signature_mismatch"));
        assert!(refusals[2].contains("content_mismatch"));
        assert!(refusals[3].contains("metadata_mismatch"));
    }

    /// In strict mode, a package whose metadata lost its signature is neither
    /// served nor listed (#1848). Without strict mode, unsigned packages are
    /// served by design.
    #[tokio::test]
    async fn strict_mode_serves_signed_packages_only() {
        let (ca, key) = rotation_ca(&rcgen::PKCS_ECDSA_P384_SHA384);
        let dir = tempfile::tempdir().expect("tempdir");
        let strict = store_with(dir.path(), &ca, &[]).await;
        let data = b"PK\x03\x04strict package";
        let mut meta = strict
            .upload_with_signature(data, "strict.zip", "uid-1", Some(&sign_with(&key, data)))
            .await
            .expect("upload");
        meta.signature = None;
        meta.signed_by = None;
        std::fs::write(
            strict.meta_path(&meta.hash),
            serde_json::to_vec(&meta).expect("meta json"),
        )
        .expect("strip signature");

        let err = strict
            .download(&meta.hash)
            .await
            .expect_err("unsigned in strict mode");
        assert!(err.to_string().contains("no signature"), "{err}");
        assert!(strict.search("strict").await.expect("search").is_empty());

        let lenient = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("store")
            .with_signing_ca(&ca)
            .expect("signing CA");
        assert!(lenient.download(&meta.hash).await.is_ok());
        assert_eq!(lenient.search("strict").await.expect("search").len(), 1);
    }

    /// Metadata a download can tell was altered is refused, and left out of
    /// search, without strict mode: a signer with no signature (the
    /// signature was deleted) or, with a CA configured, a signature that is
    /// not base64.
    #[tokio::test]
    async fn altered_metadata_is_refused_in_every_mode() {
        let (ca, key) = rotation_ca(&rcgen::PKCS_ECDSA_P384_SHA384);
        let dir = tempfile::tempdir().expect("tempdir");
        let lenient = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("store")
            .with_signing_ca(&ca)
            .expect("signing CA");
        let data = b"PK\x03\x04altered metadata";
        let mut meta = lenient
            .upload_with_signature(data, "meta.zip", "uid-1", Some(&sign_with(&key, data)))
            .await
            .expect("upload");
        let rewrite = |meta: &PackageMeta| {
            std::fs::write(
                lenient.meta_path(&meta.hash),
                serde_json::to_vec(meta).expect("meta json"),
            )
            .expect("rewrite meta");
        };

        meta.signature = None;
        rewrite(&meta);
        let err = lenient
            .download(&meta.hash)
            .await
            .expect_err("signature removed");
        assert!(err.to_string().contains("removed"), "{err}");
        assert!(lenient.search("meta").await.expect("search").is_empty());

        meta.signature = Some("!!!".to_string());
        rewrite(&meta);
        let err = lenient
            .download(&meta.hash)
            .await
            .expect_err("signature not base64");
        assert!(err.to_string().contains("not valid base64"), "{err}");
        assert!(lenient.search("meta").await.expect("search").is_empty());
    }

    /// Metadata is accepted only under the hash it records: copied over
    /// another package's metadata, it is refused on download, and search
    /// lists it once, under its own hash.
    #[tokio::test]
    async fn metadata_is_accepted_only_under_its_own_hash() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("store");
        let meta = store
            .upload(b"PK\x03\x04listed once", "once.zip", "uid-1")
            .await
            .expect("upload");
        let other = store
            .upload(b"PK\x03\x04another package", "other.zip", "uid-2")
            .await
            .expect("upload");
        let copy = std::fs::read(store.meta_path(&meta.hash)).expect("read meta");
        std::fs::write(store.meta_path(&other.hash), &copy).expect("copy over another");
        let err = store
            .download(&other.hash)
            .await
            .expect_err("metadata of another package");
        assert!(err.to_string().contains("metadata does not match"), "{err}");
        assert!(store.download(&meta.hash).await.is_ok());

        std::fs::write(store.meta_path(&"0".repeat(64)), &copy).expect("copy under a hash");
        let mut named: PackageMeta = serde_json::from_slice(&copy).expect("meta json");
        named.hash = "copy".to_string();
        std::fs::write(
            dir.path().join("copy.meta.json"),
            serde_json::to_vec(&named).expect("meta json"),
        )
        .expect("copy under a name");
        let found = store.search("once").await.expect("search");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].hash, meta.hash);
    }

    /// Strict mode with no signing CA accepts and serves nothing signed,
    /// since nothing can be verified.
    #[tokio::test]
    async fn strict_mode_without_a_ca_serves_nothing_signed() {
        let (ca, key) = rotation_ca(&rcgen::PKCS_ECDSA_P384_SHA384);
        let dir = tempfile::tempdir().expect("tempdir");
        let data = b"PK\x03\x04no ca";
        let meta = store_with(dir.path(), &ca, &[])
            .await
            .upload_with_signature(data, "noca.zip", "uid-1", Some(&sign_with(&key, data)))
            .await
            .expect("upload");
        let no_ca = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("store")
            .with_strict_signatures(true);
        assert!(
            no_ca
                .upload_with_signature(b"x", "x.zip", "uid-1", Some(&sign_with(&key, b"x")))
                .await
                .is_err()
        );
        let err = no_ca
            .download(&meta.hash)
            .await
            .expect_err("nothing can be verified");
        assert!(err.to_string().contains("no package signature CA"), "{err}");
        assert!(no_ca.search("noca").await.expect("search").is_empty());
    }

    /// Search leaves out a package whose recorded signer is not configured,
    /// which a download would refuse.
    #[tokio::test]
    async fn search_leaves_out_packages_from_a_removed_ca() {
        let (old_ca, old_key) = rotation_ca(&rcgen::PKCS_ECDSA_P384_SHA384);
        let (new_ca, _) = rotation_ca(&rcgen::PKCS_ML_DSA_87);
        let dir = tempfile::tempdir().expect("tempdir");
        let data = b"PK\x03\x04listed";
        let _ = store_with(dir.path(), &old_ca, &[])
            .await
            .upload_with_signature(
                data,
                "listed.zip",
                "uid-1",
                Some(&sign_with(&old_key, data)),
            )
            .await
            .expect("upload");
        let rotated = store_with(dir.path(), &new_ca, &[&old_ca]).await;
        assert_eq!(rotated.search("listed").await.expect("search").len(), 1);
        let dropped = store_with(dir.path(), &new_ca, &[]).await;
        assert!(dropped.search("listed").await.expect("search").is_empty());
    }

    /// Uploads leave no temporary files behind.
    #[tokio::test]
    async fn uploads_leave_no_temporary_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("store");
        let _ = store
            .upload(b"PK\x03\x04atomic", "a.zip", "uid-1")
            .await
            .expect("upload");
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(
            names
                .iter()
                .all(|n| n.ends_with(".zip") || n.ends_with(".meta.json"))
        );
    }

    /// Opening a store removes temporary files that interrupted writes left
    /// over an hour ago, and nothing else: not a recent one, which may be a
    /// write in progress in another process, nor files it did not write.
    #[tokio::test]
    async fn stale_temporary_files_are_removed_at_startup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hash = "a".repeat(64);
        let two_hours_ago = SystemTime::now() - Duration::from_secs(2 * 60 * 60);
        let create = |name: &str, stale: bool| {
            let path = dir.path().join(name);
            std::fs::write(&path, b"x").expect("create");
            if stale {
                std::fs::File::options()
                    .write(true)
                    .open(&path)
                    .and_then(|file| file.set_modified(two_hours_ago))
                    .expect("age");
            }
        };
        create(&format!("{hash}.zip.0011223344556677.tmp"), true);
        create(&format!("{hash}.meta.json.tmp"), true);
        create(&format!("{hash}.zip.8899aabbccddeeff.tmp"), false);
        create("notes.tmp", true);
        create(&format!("{hash}.zip"), true);

        let _store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("store");
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                format!("{hash}.zip"),
                format!("{hash}.zip.8899aabbccddeeff.tmp"),
                "notes.tmp".to_string(),
            ]
        );
    }

    /// An upload replaces a link planted at a package's path instead of
    /// writing through it to the file it points at.
    #[cfg(unix)]
    #[tokio::test]
    async fn uploads_do_not_write_through_a_planted_link() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("tempdir");
        let target = outside.path().join("target");
        std::fs::write(&target, b"untouched").expect("target");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("store");
        let data = b"PK\x03\x04linked";
        let path = store.package_path(&hex_sha256(data));
        std::os::unix::fs::symlink(&target, &path).expect("plant link");

        let _ = store.upload(data, "l.zip", "uid-1").await.expect("upload");
        assert_eq!(std::fs::read(&target).expect("target"), b"untouched");
        assert!(
            !std::fs::symlink_metadata(&path)
                .expect("package")
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read(&path).expect("package"), data);
    }

    /// A changed package is refused in every mode, signed or not, because
    /// it no longer matches the hash it is stored under.
    #[tokio::test]
    async fn changed_content_is_refused_in_every_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("store");
        let meta = store
            .upload(b"PK\x03\x04unsigned package", "u.zip", "uid-1")
            .await
            .expect("unsigned upload");
        std::fs::write(store.package_path(&meta.hash), b"PK\x03\x04altered").expect("tamper");
        let err = store
            .download(&meta.hash)
            .await
            .expect_err("changed content");
        assert!(err.to_string().contains("does not match its hash"), "{err}");
    }

    /// Search results leave out the recorded signer.
    #[tokio::test]
    async fn search_results_leave_out_the_signer() {
        let (ca, key) = rotation_ca(&rcgen::PKCS_ECDSA_P384_SHA384);
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store_with(dir.path(), &ca, &[]).await;
        let data = b"PK\x03\x04searchable";
        let meta = store
            .upload_with_signature(data, "findme.zip", "uid-1", Some(&sign_with(&key, data)))
            .await
            .expect("upload");
        assert!(meta.signed_by.is_some());
        let found = store.search("findme").await.expect("search");
        assert_eq!(found.len(), 1);
        assert!(found[0].signature.is_some());
        assert!(found[0].signed_by.is_none());
    }

    /// Tampering is still reported as tampering when the signer is a
    /// previous CA.
    #[tokio::test]
    async fn tampering_is_caught_under_a_previous_ca() {
        let (old_ca, old_key) = rotation_ca(&rcgen::PKCS_ECDSA_P256_SHA256);
        let (new_ca, _) = rotation_ca(&rcgen::PKCS_ML_DSA_65);
        let dir = tempfile::tempdir().expect("tempdir");
        let data = b"PK\x03\x04package";
        let store = store_with(dir.path(), &old_ca, &[]).await;
        let mut meta = store
            .upload_with_signature(data, "p.zip", "uid-1", Some(&sign_with(&old_key, data)))
            .await
            .expect("upload");
        // A signature by the same CA over other data, so only the signature
        // check can catch it.
        meta.signature = Some(sign_with(&old_key, b"other data"));
        std::fs::write(
            store.meta_path(&meta.hash),
            serde_json::to_vec(&meta).expect("meta json"),
        )
        .expect("tamper");

        let err = store_with(dir.path(), &new_ca, &[&old_ca])
            .await
            .download(&meta.hash)
            .await
            .expect_err("tampered package");
        assert!(err.to_string().contains("verification failed"), "{err}");
    }

    /// Metadata stored before the signer was recorded is checked against
    /// every configured CA, so it survives a rotation too.
    #[tokio::test]
    async fn metadata_without_a_signer_verifies_against_any_configured_ca() {
        let (old_ca, old_key) = rotation_ca(&rcgen::PKCS_ECDSA_P384_SHA384);
        let (new_ca, _) = rotation_ca(&rcgen::PKCS_ML_DSA_87);
        let dir = tempfile::tempdir().expect("tempdir");
        let data = b"PK\x03\x04legacy package";
        let store = store_with(dir.path(), &old_ca, &[]).await;
        let mut meta = store
            .upload_with_signature(data, "l.zip", "uid-1", Some(&sign_with(&old_key, data)))
            .await
            .expect("upload");
        meta.signed_by = None;
        std::fs::write(
            store.meta_path(&meta.hash),
            serde_json::to_vec(&meta).expect("meta json"),
        )
        .expect("rewrite meta");

        let err = store_with(dir.path(), &new_ca, &[])
            .await
            .download(&meta.hash)
            .await
            .expect_err("no configured CA signed it");
        assert!(err.to_string().contains("verification failed"), "{err}");

        // Verified through the previous CA, the package gets its signer
        // recorded, so once that CA is removed it is refused as signed by a
        // CA no longer configured rather than as possibly tampered.
        assert!(
            store_with(dir.path(), &new_ca, &[&old_ca])
                .await
                .download(&meta.hash)
                .await
                .is_ok()
        );
        let recorded = store.read_meta(&meta.hash).await.expect("meta");
        let old_fingerprint = SigningCa::from_certificate(&old_ca)
            .expect("old CA")
            .fingerprint;
        assert_eq!(
            recorded.signed_by.as_deref(),
            Some(old_fingerprint.as_str())
        );
        let err = store_with(dir.path(), &new_ca, &[])
            .await
            .download(&meta.hash)
            .await
            .expect_err("the old CA is no longer configured");
        assert!(err.to_string().contains("no longer configured"), "{err}");
    }

    /// The algorithm comes from the CA's key; a key of any other type is
    /// refused when the CA is configured, not at every upload.
    #[test]
    fn signing_ca_algorithm_follows_its_key() {
        let ca_cert = |alg: &'static rcgen::SignatureAlgorithm| {
            let key = rcgen::KeyPair::generate_for(alg).expect("keygen");
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.self_signed(&key).expect("self-sign").der().to_vec()
        };
        for (alg, name) in [
            (&rcgen::PKCS_ECDSA_P256_SHA256, "ecdsa-p256-sha256"),
            (&rcgen::PKCS_ECDSA_P384_SHA384, "ecdsa-p384-sha384"),
            (&rcgen::PKCS_RSA_SHA256, "rsa-pss-sha256"),
            (&rcgen::PKCS_ML_DSA_44, "ml-dsa-44"),
            (&rcgen::PKCS_ML_DSA_65, "ml-dsa-65"),
            (&rcgen::PKCS_ML_DSA_87, "ml-dsa-87"),
        ] {
            let ca = SigningCa::from_certificate(&ca_cert(alg)).expect("supported CA key");
            assert_eq!(ca.name, name);
        }
        let err = SigningCa::from_certificate(&ca_cert(&rcgen::PKCS_ED25519))
            .expect_err("an Ed25519 CA key is not supported");
        assert!(err.to_string().contains("1.3.101.112"), "{err}");
        // RSA-PSS verification needs at least 2048 bits, checked at load.
        let err = SigningCa::from_certificate(include_bytes!(
            "../tests/fixtures/package-ca-rsa-1024.der"
        ))
        .expect_err("a 1024-bit RSA CA key");
        assert!(err.to_string().contains("1024 bits"), "{err}");
    }

    /// An RSA signing CA verifies RSA-PSS (SHA-256) signatures, whether its
    /// key is rsaEncryption or an RSASSA-PSS key (made by OpenSSL with
    /// `genpkey -algorithm RSA-PSS`, the package signed with
    /// `dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32`).
    #[tokio::test]
    async fn rsa_signing_cas_verify_pss_signatures() {
        use aws_lc_rs::signature::{RSA_PSS_SHA256, RsaKeyPair};

        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).expect("keygen");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = params.self_signed(&ca_key).expect("self-sign");
        let signer = RsaKeyPair::from_pkcs8(&ca_key.serialize_der()).expect("CA key");
        let data = b"PK\x03\x04rsa signed package";
        let mut sig = vec![0u8; signer.public_modulus_len()];
        signer
            .sign(
                &RSA_PSS_SHA256,
                &aws_lc_rs::rand::SystemRandom::new(),
                data,
                &mut sig,
            )
            .expect("sign");

        let dir = tempfile::tempdir().expect("tempdir");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("store")
            .with_strict_signatures(true)
            .with_signing_ca(ca_cert.der())
            .expect("RSA signing CA");
        let sig = b64::encode(&sig);
        assert!(
            store
                .upload_with_signature(data, "rsa.zip", "uid-1", Some(&sig))
                .await
                .is_ok()
        );
        assert!(
            store
                .upload_with_signature(b"tampered", "bad.zip", "uid-1", Some(&sig))
                .await
                .is_err()
        );

        let pss_ca =
            SigningCa::from_certificate(include_bytes!("../tests/fixtures/package-ca-rsa-pss.der"))
                .expect("RSASSA-PSS CA key");
        let pss_sig = include_bytes!("../tests/fixtures/package-rsa-pss.sig");
        assert!(pss_ca.verify(b"PK package", pss_sig).is_ok());
        assert!(pss_ca.verify(b"PK tampered", pss_sig).is_err());
    }

    /// A package signed by an ML-DSA CA's key verifies, and a tampered
    /// package or a signature from another key does not, on upload and on
    /// download.
    #[tokio::test]
    async fn ml_dsa_signing_ca_verifies_packages() {
        use aws_lc_rs::signature::{
            ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
        };

        for (rcgen_alg, signing_alg) in [
            (&rcgen::PKCS_ML_DSA_87, &ML_DSA_87_SIGNING),
            (&rcgen::PKCS_ML_DSA_65, &ML_DSA_65_SIGNING),
            (&rcgen::PKCS_ML_DSA_44, &ML_DSA_44_SIGNING),
        ] {
            let ca_key = rcgen::KeyPair::generate_for(rcgen_alg).expect("keygen");
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca_cert = params.self_signed(&ca_key).expect("self-sign");
            let dir = tempfile::tempdir().expect("tempdir");
            let store = DataPackageStore::new(dir.path().to_path_buf())
                .await
                .expect("store")
                .with_strict_signatures(true)
                .with_signing_ca(ca_cert.der())
                .expect("ML-DSA signing CA");

            let sign = |key: &PqdsaKeyPair, data: &[u8]| {
                let mut sig = vec![0u8; signing_alg.signature_len()];
                let len = key.sign(data, &mut sig).expect("sign");
                sig.truncate(len);
                b64::encode(&sig)
            };
            let signer =
                PqdsaKeyPair::from_pkcs8(signing_alg, &ca_key.serialize_der()).expect("CA key");
            let other = PqdsaKeyPair::generate(signing_alg).expect("other key");
            let data = b"PK\x03\x04ml-dsa signed package";
            let sig = sign(&signer, data);

            let meta = store
                .upload_with_signature(data, "signed.zip", "uid-1", Some(&sig))
                .await
                .unwrap_or_else(|e| panic!("{rcgen_alg:?}: valid signature rejected: {e}"));
            let (_, downloaded) = store.download(&meta.hash).await.expect("download");
            assert_eq!(downloaded, data);
            assert!(
                store
                    .upload_with_signature(b"tampered", "bad.zip", "uid-1", Some(&sig))
                    .await
                    .is_err(),
                "{rcgen_alg:?}: a tampered package must be rejected"
            );
            assert!(
                store
                    .upload_with_signature(data, "other.zip", "uid-1", Some(&sign(&other, data)))
                    .await
                    .is_err(),
                "{rcgen_alg:?}: a signature from another key must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn test_download_reverifies_signature() {
        let (spki, key_pair) = test_ecdsa_keypair();
        let dir = tempfile::tempdir().expect("test");
        let store = DataPackageStore::new(dir.path().to_path_buf())
            .await
            .expect("test");
        let store = DataPackageStore {
            signing_ca: Some(p256_signing_ca(spki.clone())),
            ..store
        };

        let data = b"PK\x03\x04signed content for reverify";
        let sig_b64 = sign_data(&key_pair, data);

        let meta = store
            .upload_with_signature(data, "reverify.zip", "user-1", Some(&sig_b64))
            .await
            .expect("upload should succeed");

        // Normal download should succeed
        let (_, dl_data) = store
            .download(&meta.hash)
            .await
            .expect("download should succeed");
        assert_eq!(dl_data, data);

        // Swap in a signature by the same key over other data: the content
        // still matches its hash, so only the signature check can catch it.
        let mut tampered = meta.clone();
        tampered.signature = Some(sign_data(&key_pair, b"other content"));
        std::fs::write(
            store.meta_path(&meta.hash),
            serde_json::to_vec(&tampered).expect("meta json"),
        )
        .expect("swap signature");
        let err = store
            .download(&meta.hash)
            .await
            .expect_err("download of a package with a swapped signature");
        assert!(err.to_string().contains("verification failed"), "{err}");
    }
}

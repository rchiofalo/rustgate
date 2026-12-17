// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Complete key listings for a JetStream KV bucket.
//!
//! async-nats `Store::keys()` reads a `LastPerSubject` consumer and stops
//! at the first message the server stamps `pending == 0`. When a key is
//! re-put while that consumer runs, nats-server can stamp that zero too
//! early (nats-server#8912), so the scan ends before the re-put key and
//! silently omits it (#1924). Nothing here uses that scan.
//!
//! [`all_keys`] reads the stream's own per-subject state instead
//! (`STREAM.INFO` with a subjects filter). That count belongs to the
//! stream, not to a consumer, and a re-put key keeps its subject the whole
//! time, so it is always listed.

use std::collections::BTreeSet;

use async_nats::jetstream::kv::Store;
use futures::TryStreamExt;

use crate::error::{FederationError, Result};

/// Every key that currently has a message in `kv`'s stream.
///
/// This includes keys whose latest entry is a delete or purge marker, so
/// callers that want only live keys must check each entry's operation.
/// Subjects are fetched in pages of up to the server's subject-detail limit
/// (100,000), and a key created while pages are being fetched may or may
/// not be listed. Keys that exist for the whole call are always listed.
///
/// # Errors
///
/// Returns a storage error if the stream info request fails.
pub(crate) async fn all_keys(kv: &Store) -> Result<BTreeSet<String>> {
    let filter = format!("{}>", kv.prefix);
    let mut subjects = kv.stream.info_with_subjects(&filter).await.map_err(|e| {
        FederationError::storage(format!("failed to list keys in KV bucket {}: {e}", kv.name))
    })?;
    let mut keys = BTreeSet::new();
    while let Some((subject, _count)) = subjects.try_next().await.map_err(|e| {
        FederationError::storage(format!("failed to list keys in KV bucket {}: {e}", kv.name))
    })? {
        if let Some(key) = subject.strip_prefix(kv.prefix.as_str()) {
            let _ = keys.insert(key.to_owned());
        }
    }
    Ok(keys)
}

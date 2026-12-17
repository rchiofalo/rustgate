// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! JWKS `kid` rotation-window state machine (closes #952).
//!
//! The JWKS URL fetcher in [`crate::jwks_client`] (shipped via the
//! second sub-item of #952) periodically refreshes the verifier
//! registry on the live [`crate::jwt::JwtAuthority`]. Pre-this-module,
//! the diff was applied directly: each refresh atomically replaced the
//! external verifier set with whatever the upstream JWKS currently
//! advertised. That is correct fail-closed behaviour, but it is
//! brittle on either edge of a key rotation:
//!
//! - **Pending → Active flip is too eager.** A typo'd JWKS push that
//!   adds a `kid` and then rolls back within seconds would briefly
//!   register a verifier the operator never intended to trust.
//! - **Active → removed flip is too abrupt.** A JWT minted by a peer
//!   10 ms before our refresh dropped its `kid` from the registry
//!   would fail verification, even though the issuing peer is
//!   perfectly healthy.
//!
//! The state machine in this module sits between the JWKS refresh
//! task and the [`crate::jwt::JwtAuthority`] verifier slot, smoothing
//! both edges:
//!
//! ```text
//!    ┌─────────┐  refresh sees kid    ┌─────────┐  refresh stops seeing kid  ┌──────────┐
//!    │ Pending │─────────────────────▶│ Active  │───────────────────────────▶│ Retiring │
//!    └─────────┘                      └─────────┘                            └──────────┘
//!                                                                                  │
//!                                                        retiring_window elapsed   │
//!                                                                                  ▼
//!                                                                           ┌──────────┐
//!                                                                           │ Retired  │
//!                                                                           └──────────┘
//!                                                                       (verifier removed)
//! ```
//!
//! * **Pending** — observed in JWKS for the first time. Not yet
//!   trusted; held until the next refresh confirms the kid persists
//!   (and at least `pending_window` of wall time has elapsed).
//!   Defends against transient typo'd pushes that get rolled back.
//! * **Active** — promoted to Active. JWTs with this `kid` verify
//!   normally.
//! * **Retiring** — dropped from upstream JWKS, but still honoured
//!   by the local verifier registry for `retiring_window` so JWTs
//!   minted just before the upstream removal continue to verify. A
//!   reappearance in upstream JWKS flips the kid straight back to
//!   Active without going through Pending (the operator never
//!   intended to remove it).
//! * **Retired** — grace window elapsed; verifier removed from the
//!   registry. JWTs with this `kid` reject as
//!   [`crate::jwt::JwtError::UnknownKid`].
//!
//! ## Keys, not just kid names
//!
//! The window vets the key, not only the `kid` it is published under.
//! When the JWKS keeps a known `kid` but advertises a different key
//! under it, the new key passes the same check as a new kid (advertised
//! again after at least `pending_window`) before it is trusted. Until
//! then the key trusted before stays installed; a changed key under a
//! kid that is still Pending restarts its window. Keys are compared by
//! a SHA-256 fingerprint, so no second copy of key material is held.
//!
//! Only trusted keys are ever installed. A kid the state machine does
//! not track was never vetted and is left out, and the retained cache
//! the refresh task installs from on a failed refresh holds exactly the
//! last installed set, so a key that was pruned while Pending cannot be
//! installed from it during an outage.
//!
//! The state machine is a deterministic function of (in-JWKS
//! observations seen, time). Tests use `tokio::time::pause` /
//! `advance` to drive transitions in virtual time.
//!
//! ## Audit emission
//!
//! When the post-verification hook on [`crate::jwt::JwtAuthority`]
//! reports a `kid` that resolved to a Retiring entry, the state
//! machine emits [`rustgate_core::audit::jwt_using_retiring_kid`]
//! with the elapsed seconds since demotion so SIEM dashboards can
//! count peers that have not yet rotated.
//!
//! ## Out of scope
//!
//! - Cross-server kid synchronisation: each rustgate server tracks
//!   its own JWKS state. Operators that need multi-server consensus
//!   today rely on a single shared upstream JWKS endpoint.
//! - HMAC HS256 rotation: the JWKS path admits HS256 only behind
//!   the `allow_hs256` opt-in (see [`crate::jwks_client::JwksConfig`]),
//!   and the rotation-window state machine treats those entries the
//!   same as the asymmetric ones.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use parking_lot::Mutex as PlMutex;
use rustgate_core::audit;
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use tracing::debug;

use crate::jwt::{ExternalVerifier, JwtAuthority, OnKidUsed};

/// Lifecycle state of a JWKS-sourced `kid` as it flows through the
/// rotation-window state machine.
///
/// The four states are deterministic functions of (in-JWKS
/// observations seen, time). State transitions are driven by
/// [`RotationStateMachine::observe_refresh`]; the post-verification
/// hook only reads state and never mutates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationState {
    /// Discovered in the upstream JWKS for the first time. Not yet
    /// trusted by the verifier — held until the next refresh confirms
    /// the kid persists AND `pending_window` of wall time has
    /// elapsed since first observation. Defends against typo'd JWKS
    /// pushes that get rolled back within seconds.
    Pending,
    /// Trusted; JWTs with this kid verify normally. Promoted from
    /// Pending after the persistence + window check, or restored from
    /// Retiring when a kid reappears in the upstream JWKS.
    Active,
    /// Dropped from the upstream JWKS, but still honoured by the
    /// local verifier registry for `retiring_window` so JWTs minted
    /// just before the upstream removal continue to verify. The
    /// post-verification hook fires
    /// [`audit::jwt_using_retiring_kid`] for any token routed here.
    Retiring,
    /// Grace window elapsed; verifier has been removed from the
    /// registry. JWTs with this kid reject as `UnknownKid`. The
    /// state-machine entry is dropped after the verifier-removal
    /// step so a re-appearance in the upstream JWKS treats the kid
    /// as wholly new (Pending again).
    Retired,
}

/// SHA-256 fingerprint of a verifier's key material, tagged with its
/// algorithm.
///
/// Lets the state machine tell a key that changed under an unchanged
/// `kid` from the key it already vetted, without holding a second copy
/// of the key bytes (secret ones, for HS256). Never logged.
type KeyFingerprint = [u8; 32];

/// Fingerprint `verifier` for [`KidEntry::key`].
fn key_fingerprint(verifier: &ExternalVerifier) -> KeyFingerprint {
    let (tag, material): (u8, &[u8]) = match verifier {
        ExternalVerifier::Hs256(secret) => (0, secret.as_slice()),
        ExternalVerifier::Es256(sec1) => (1, sec1.as_slice()),
        ExternalVerifier::EdDsa(raw) => (2, raw.as_slice()),
    };
    let mut hasher = Sha256::new();
    hasher.update([tag]);
    hasher.update(material);
    hasher.finalize().into()
}

/// The newly seen key, when it differs from the key the entry vetted.
///
/// A side with no fingerprint (an observation made through
/// [`RotationStateMachine::observe_refresh`], which carries no key
/// material) never counts as a change, so the kid-only API keeps its
/// behaviour.
fn changed_key(
    vetted: Option<KeyFingerprint>,
    seen: Option<KeyFingerprint>,
) -> Option<KeyFingerprint> {
    match (vetted, seen) {
        (Some(vetted), Some(seen)) if vetted != seen => Some(seen),
        _ => None,
    }
}

/// Per-`kid` bookkeeping for the rotation-window state machine.
///
/// `state` is the lifecycle position; the other fields are scratch
/// space the transition logic uses and do not cross out of the module
/// boundary.
#[derive(Debug, Clone, Copy)]
struct KidEntry {
    state: RotationState,
    /// When the kid was first observed in this state. Used by the
    /// Pending → Active promotion check (must satisfy
    /// `now - first_seen >= pending_window`).
    first_seen: Instant,
    /// When the kid was demoted from Active to Retiring. Used by the
    /// Retiring → Retired check and by the audit-emission hook to
    /// compute `retiring_for_seconds`.
    retiring_started_at: Option<Instant>,
    /// The key this entry vetted: the key being held while Pending, or
    /// the key trusted while Active or Retiring. `None` when the kid was
    /// only ever observed by name.
    key: Option<KeyFingerprint>,
    /// A different key advertised under this kid while it was Active or
    /// Retiring, and when it was first seen. It replaces `key` only
    /// after the same persistence + `pending_window` check a new kid
    /// passes; until then the key trusted before stays installed.
    replacement: Option<(KeyFingerprint, Instant)>,
}

impl KidEntry {
    /// An entry entering `state` at `now`, vetting or trusting `key`.
    fn fresh(state: RotationState, now: Instant, key: Option<KeyFingerprint>) -> Self {
        Self {
            state,
            first_seen: now,
            retiring_started_at: None,
            key,
            replacement: None,
        }
    }
}

/// JWKS rotation-window state machine.
///
/// Tracks per-`kid` lifecycle state across refreshes and mediates
/// installation into [`JwtAuthority`]. Construct one alongside the
/// JWKS client; drive transitions with [`Self::observe_refresh`].
///
/// Hot path:
/// - [`Self::observe_refresh`] is called once per refresh tick from
///   the JWKS background task. Internally takes a `parking_lot::Mutex`
///   (no `.await` boundary, no poison panic, no `.unwrap`).
/// - [`Self::notify_kid_used`] is called from the post-verification
///   hook and is a single map lookup behind the same mutex. Slow if
///   the registry is enormous; but the registry is bounded by the
///   upstream JWKS size.
pub struct RotationStateMachine {
    /// Per-kid lifecycle entries. Bounded by the upstream JWKS plus
    /// any kids currently in Retiring grace.
    entries: PlMutex<HashMap<String, KidEntry>>,
    /// Wall-time floor on the Pending → Active promotion window.
    pending_window: Duration,
    /// Grace window for Retiring → Retired demotion.
    retiring_window: Duration,
    /// Diagnostic origin URL for the audit emissions. Sanitized at
    /// the audit boundary by [`audit::jwt_using_retiring_kid`].
    url: String,
}

impl std::fmt::Debug for RotationStateMachine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotationStateMachine")
            .field("pending_window", &self.pending_window)
            .field("retiring_window", &self.retiring_window)
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl RotationStateMachine {
    /// Build a fresh, empty state machine. `pending_window` is the
    /// minimum wall-time floor for Pending → Active promotion;
    /// `retiring_window` is the grace window for Retiring → Retired.
    /// `url` is the JWKS endpoint URL captured for audit emissions.
    pub fn new(
        pending_window: Duration,
        retiring_window: Duration,
        url: impl Into<String>,
    ) -> Self {
        Self {
            entries: PlMutex::new(HashMap::new()),
            pending_window,
            retiring_window,
            url: url.into(),
        }
    }

    /// Drive the state machine forward with the set of `kid`s
    /// observed in this refresh's JWKS response. Returns the diff
    /// against the previous tick — the caller uses
    /// [`Self::filter_for_install`] to materialise the verifier set
    /// the [`JwtAuthority`] should publish, and may consume the
    /// transitions for additional auditing.
    ///
    /// This form sees kid names only, so it cannot notice a key that
    /// changed under a known kid; the JWKS refresh task uses
    /// [`Self::observe_refresh_verifiers`].
    ///
    /// State transitions are computed against the supplied `now`
    /// instant so callers using `tokio::time::pause` get
    /// deterministic behaviour.
    pub fn observe_refresh(&self, observed: &HashSet<String>, now: Instant) -> RefreshTransitions {
        let keyed: HashMap<String, Option<KeyFingerprint>> =
            observed.iter().map(|kid| (kid.clone(), None)).collect();
        self.observe(&keyed, now)
    }

    /// Drive the state machine forward with this refresh's verifiers,
    /// keyed by `kid`, comparing each key against the key the state
    /// machine vetted for that kid.
    ///
    /// A different key under a known kid is not trusted on sight: it
    /// must be advertised again after at least `pending_window`, the
    /// same check a new kid passes. Until then the key trusted before
    /// stays installed (see [`Self::filter_for_install`]), and
    /// [`RefreshTransitions::key_changed`] / [`RefreshTransitions::key_replaced`]
    /// report the change.
    pub fn observe_refresh_verifiers(
        &self,
        observed: &HashMap<String, ExternalVerifier>,
        now: Instant,
    ) -> RefreshTransitions {
        let keyed: HashMap<String, Option<KeyFingerprint>> = observed
            .iter()
            .map(|(kid, verifier)| (kid.clone(), Some(key_fingerprint(verifier))))
            .collect();
        self.observe(&keyed, now)
    }

    /// Shared transition logic for [`Self::observe_refresh`] and
    /// [`Self::observe_refresh_verifiers`].
    fn observe(
        &self,
        observed: &HashMap<String, Option<KeyFingerprint>>,
        now: Instant,
    ) -> RefreshTransitions {
        let mut state = self.entries.lock();
        let mut t = RefreshTransitions::default();

        // First pass: existing entries.
        let known_kids: Vec<String> = state.keys().cloned().collect();
        for kid in known_kids {
            let Some(entry) = state.get(&kid).copied() else {
                continue;
            };
            let next = match (entry.state, observed.get(&kid).copied()) {
                (RotationState::Pending, Some(key)) => {
                    if let Some(new_key) = changed_key(entry.key, key) {
                        // A different key under a kid that is still being
                        // vetted. Only the new key has been seen, and only
                        // once: its window starts now.
                        t.key_changed.push(kid.clone());
                        Some(KidEntry::fresh(RotationState::Pending, now, Some(new_key)))
                    } else if now.saturating_duration_since(entry.first_seen) >= self.pending_window
                    {
                        // Pending → Active when at least `pending_window` of
                        // wall time has elapsed since first observed AND
                        // the kid is still observed in this tick. The
                        // wall-time floor defends against a typo'd push
                        // that gets rolled back within a refresh cycle —
                        // both refreshes can happen inside the window if
                        // the operator triggers a manual reload.
                        t.promoted.push(kid.clone());
                        Some(KidEntry::fresh(
                            RotationState::Active,
                            now,
                            entry.key.or(key),
                        ))
                    } else {
                        // Stay Pending — second consecutive observation is
                        // necessary but not sufficient.
                        Some(KidEntry {
                            key: entry.key.or(key),
                            ..entry
                        })
                    }
                }
                (RotationState::Pending, None) => {
                    // Pending kid disappeared before promotion. Drop it
                    // entirely — the operator's typo'd JWKS push was
                    // rolled back, and we should not trust this kid even
                    // if it returns later (a future re-appearance will be
                    // a wholly fresh Pending).
                    t.pending_pruned.push(kid.clone());
                    None
                }
                (RotationState::Active, Some(key)) => match changed_key(entry.key, key) {
                    // Stay Active, but refresh `first_seen` so a
                    // subsequent demote → re-promote sequence measures
                    // from the most recent confirmation rather than the
                    // original Pending discovery. A replacement key that
                    // stopped being advertised is abandoned.
                    None => Some(KidEntry {
                        first_seen: now,
                        key: entry.key.or(key),
                        replacement: None,
                        ..entry
                    }),
                    Some(new_key) if self.replacement_vetted(&entry, new_key, now) => {
                        t.key_replaced.push(kid.clone());
                        Some(KidEntry::fresh(RotationState::Active, now, Some(new_key)))
                    }
                    // The trusted key stays installed while the new one
                    // is vetted.
                    Some(new_key) => Some(KidEntry {
                        first_seen: now,
                        replacement: Some(
                            self.track_replacement(&entry, new_key, now, &kid, &mut t),
                        ),
                        ..entry
                    }),
                },
                (RotationState::Active, None) => {
                    // Active → Retiring. Record `retiring_started_at` so
                    // the audit-emission hook can compute the elapsed
                    // grace duration and the Retiring → Retired check has
                    // a deterministic anchor. The trusted key is kept: it
                    // is the one served during the grace window.
                    t.demoted.push(kid.clone());
                    Some(KidEntry {
                        state: RotationState::Retiring,
                        first_seen: now,
                        retiring_started_at: Some(now),
                        key: entry.key,
                        replacement: None,
                    })
                }
                (RotationState::Retiring, Some(key)) => match changed_key(entry.key, key) {
                    // Retiring → Active: the trusted key reappeared.
                    // Defends against momentary upstream JWKS hiccups
                    // (network blip during a refresh, a 5xx that arrives
                    // between two healthy responses). Skip the Pending
                    // stage — the key was already trusted before, and the
                    // operator never intended to remove it.
                    None => {
                        t.promoted.push(kid.clone());
                        Some(KidEntry::fresh(
                            RotationState::Active,
                            now,
                            entry.key.or(key),
                        ))
                    }
                    Some(new_key) if self.replacement_vetted(&entry, new_key, now) => {
                        t.promoted.push(kid.clone());
                        t.key_replaced.push(kid.clone());
                        Some(KidEntry::fresh(RotationState::Active, now, Some(new_key)))
                    }
                    // The kid came back with a key that was never
                    // trusted. The old key keeps its grace window and
                    // the new one is vetted alongside it.
                    Some(new_key) => {
                        let entry = KidEntry {
                            replacement: Some(
                                self.track_replacement(&entry, new_key, now, &kid, &mut t),
                            ),
                            ..entry
                        };
                        Some(self.retire_if_grace_elapsed(entry, now, &kid, &mut t))
                    }
                },
                (RotationState::Retiring, None) => {
                    // Retiring → Retired when the grace window has
                    // elapsed since demotion; the verifier is dropped
                    // from the install set on the next
                    // `filter_for_install` call. Otherwise stay Retiring
                    // with the verifier still installed.
                    let entry = KidEntry {
                        replacement: None,
                        ..entry
                    };
                    Some(self.retire_if_grace_elapsed(entry, now, &kid, &mut t))
                }
                (RotationState::Retired, Some(key)) => {
                    // Retired kid reappeared upstream. Treat as a wholly
                    // fresh kid — back through Pending. Operators who
                    // removed and then re-added a kid intentionally hit
                    // the same fail-safe window as a brand-new kid, which
                    // is the right posture: a Retired entry is a
                    // deliberate termination signal, not a "use again
                    // immediately" cache.
                    Some(KidEntry::fresh(RotationState::Pending, now, key))
                }
                // Drop the Retired entry from tracking entirely so the
                // bookkeeping doesn't grow without bound across a long
                // uptime window.
                (RotationState::Retired, None) => None,
            };
            match next {
                Some(entry) => {
                    let _ = state.insert(kid, entry);
                }
                None => {
                    let _ = state.remove(&kid);
                }
            }
        }

        // Second pass: kids in the observation set but not yet tracked.
        // A `pending_window` of zero opts out of the smoothing — newly
        // observed kids go straight to Active. Operators who set zero
        // are explicitly trading the typo'd-rollback defence for
        // instant trust, e.g. in test scaffolding or in the rare
        // single-shot bootstrap where there is nothing to roll back
        // from.
        for (kid, key) in observed {
            if !state.contains_key(kid) {
                let initial_state = if self.pending_window.is_zero() {
                    t.promoted.push(kid.clone());
                    RotationState::Active
                } else {
                    RotationState::Pending
                };
                let _ = state.insert(kid.clone(), KidEntry::fresh(initial_state, now, *key));
            }
        }

        debug!(
            url = %self.url,
            promoted = t.promoted.len(),
            demoted = t.demoted.len(),
            retired = t.retired.len(),
            pending_pruned = t.pending_pruned.len(),
            key_changed = t.key_changed.len(),
            key_replaced = t.key_replaced.len(),
            "jwks rotation observe_refresh"
        );

        t
    }

    /// Whether `new_key` has passed the pending check as a replacement
    /// for the key `entry` trusts: seen before, and first seen at least
    /// `pending_window` ago. A zero window opts out, as it does for new
    /// kids.
    fn replacement_vetted(&self, entry: &KidEntry, new_key: KeyFingerprint, now: Instant) -> bool {
        self.pending_window.is_zero()
            || entry.replacement.is_some_and(|(key, since)| {
                key == new_key && now.saturating_duration_since(since) >= self.pending_window
            })
    }

    /// The replacement to record for `new_key`: the existing one when it
    /// is the same key, so its window keeps running, otherwise a new one
    /// starting now (reported in [`RefreshTransitions::key_changed`]).
    fn track_replacement(
        &self,
        entry: &KidEntry,
        new_key: KeyFingerprint,
        now: Instant,
        kid: &str,
        t: &mut RefreshTransitions,
    ) -> (KeyFingerprint, Instant) {
        match entry.replacement {
            Some((key, since)) if key == new_key => (key, since),
            _ => {
                t.key_changed.push(kid.to_owned());
                (new_key, now)
            }
        }
    }

    /// `entry` moved to Retired when its grace window has elapsed by
    /// `now` (reported in [`RefreshTransitions::retired`]), otherwise
    /// unchanged.
    fn retire_if_grace_elapsed(
        &self,
        entry: KidEntry,
        now: Instant,
        kid: &str,
        t: &mut RefreshTransitions,
    ) -> KidEntry {
        let started = entry.retiring_started_at.unwrap_or(entry.first_seen);
        if now.saturating_duration_since(started) >= self.retiring_window {
            t.retired.push(kid.to_owned());
            KidEntry {
                state: RotationState::Retired,
                ..entry
            }
        } else {
            entry
        }
    }

    /// Compute the verifier subset that should be installed into
    /// [`JwtAuthority::install_external_verifiers`] given the supplied
    /// `next` map (the parsed JWKS response, keyed by kid).
    ///
    /// Only a key the state machine trusts is installed:
    ///
    /// - An Active kid is installed from `next` when `next` carries the
    ///   key it vetted.
    /// - Retiring kids, and Active kids whose `next` entry carries a key
    ///   still being vetted, are installed from `retained` (the caller's
    ///   copy of the set it last installed) with the key they were
    ///   trusted with — a Retiring kid is by definition no longer in the
    ///   upstream JWKS.
    /// - Pending, Retired and untracked kids are never installed. An
    ///   untracked kid was never vetted; it shows up on the
    ///   refresh-failure path, whose `next` is the retained cache, and
    ///   from a caller that skipped [`Self::observe_refresh`].
    pub fn filter_for_install(
        &self,
        next: HashMap<String, ExternalVerifier>,
        retained: &HashMap<String, ExternalVerifier>,
    ) -> HashMap<String, ExternalVerifier> {
        let state = self.entries.lock();
        let trusted = |entry: &KidEntry, verifier: &ExternalVerifier| {
            changed_key(entry.key, Some(key_fingerprint(verifier))).is_none()
        };
        let mut install = HashMap::new();
        for (kid, verifier) in next {
            if let Some(entry) = state.get(&kid)
                && entry.state == RotationState::Active
                && trusted(entry, &verifier)
            {
                let _ = install.insert(kid, verifier);
            }
        }
        for (kid, entry) in state.iter() {
            if matches!(entry.state, RotationState::Active | RotationState::Retiring)
                && !install.contains_key(kid)
                && let Some(verifier) = retained.get(kid)
                && trusted(entry, verifier)
            {
                let _ = install.insert(kid.clone(), verifier.clone());
            }
        }
        install
    }

    /// Advance only the time-based Retiring → Retired transitions, without a
    /// fresh JWKS observation. Used on the refresh-failure path so a kid that
    /// has outlived its grace window is retired even while the JWKS endpoint
    /// is unreachable — otherwise a rotated-out (possibly compromised) kid
    /// would stay installed for the whole outage (#1627). Mirrors the
    /// Retiring → Retired arm of [`Self::observe_refresh`] but touches no
    /// other state. Returns the kids demoted to Retired by this call.
    pub fn advance_grace(&self, now: Instant) -> Vec<String> {
        let mut state = self.entries.lock();
        let mut retired = Vec::new();
        let known: Vec<String> = state.keys().cloned().collect();
        for kid in known {
            let Some(entry) = state.get(&kid).copied() else {
                continue;
            };
            if entry.state == RotationState::Retiring {
                let mut t = RefreshTransitions::default();
                let entry = self.retire_if_grace_elapsed(entry, now, &kid, &mut t);
                let _ = state.insert(kid, entry);
                retired.append(&mut t.retired);
            }
        }
        retired
    }

    /// Look up the lifecycle state of a `kid`. Returns `None` for an
    /// unknown kid (never observed, or already evicted from the
    /// Retired tail). Used by tests to assert on transitions.
    pub fn state_of(&self, kid: &str) -> Option<RotationState> {
        let state = self.entries.lock();
        state.get(kid).map(|e| e.state)
    }

    /// Snapshot the tracked kids (debugging / introspection).
    pub fn snapshot(&self) -> Vec<(String, RotationState)> {
        let state = self.entries.lock();
        state.iter().map(|(k, v)| (k.clone(), v.state)).collect()
    }

    /// Notify the state machine that a JWT has just verified against
    /// `kid`. When the kid is in [`RotationState::Retiring`], emit
    /// [`audit::jwt_using_retiring_kid`] with the wall-time elapsed
    /// since the Active → Retiring demotion.
    ///
    /// `now` is supplied by the caller so tests using
    /// `tokio::time::pause` get deterministic behaviour. Non-Retiring
    /// kids and unknown kids are no-ops on the audit channel.
    pub fn notify_kid_used(&self, kid: &str, now: Instant) {
        if kid.is_empty() {
            return;
        }
        let state = self.entries.lock();
        if let Some(entry) = state.get(kid)
            && matches!(entry.state, RotationState::Retiring)
        {
            let started = entry.retiring_started_at.unwrap_or(entry.first_seen);
            let elapsed = now.saturating_duration_since(started).as_secs();
            // Drop the lock before emitting so an audit subscriber that
            // re-enters the state machine cannot deadlock.
            drop(state);
            audit::jwt_using_retiring_kid(kid, elapsed);
        }
    }

    /// Build an [`OnKidUsed`] callback that wires this state machine
    /// into a [`JwtAuthority`] via [`JwtAuthority::set_on_kid_used`].
    /// The closure captures an `Arc<Self>` so the authority can
    /// outlive the constructing scope.
    pub fn into_kid_used_callback(self: Arc<Self>) -> OnKidUsed {
        Arc::new(move |kid: &str| {
            self.notify_kid_used(kid, Instant::now());
        })
    }
}

/// Per-tick diff returned by [`RotationStateMachine::observe_refresh`].
///
/// Each `Vec` lists the kids that crossed a state boundary in this
/// tick. Empty by default; populated only for the matching transitions.
#[derive(Debug, Default, Clone)]
pub struct RefreshTransitions {
    /// Kids that transitioned to [`RotationState::Active`] (either
    /// promoted from Pending after the window check, or restored from
    /// Retiring on a re-appearance).
    pub promoted: Vec<String>,
    /// Kids that transitioned from Active to [`RotationState::Retiring`].
    pub demoted: Vec<String>,
    /// Kids that transitioned from Retiring to [`RotationState::Retired`]
    /// (grace window elapsed). The verifier should be removed from
    /// the JWKS install set.
    pub retired: Vec<String>,
    /// Pending kids dropped before promotion (typo'd JWKS push that
    /// was rolled back). No verifier was ever installed.
    pub pending_pruned: Vec<String>,
    /// Known kids that started advertising a different key this tick.
    /// The new key is not trusted yet; the key trusted before (if any)
    /// stays installed while the new one is vetted.
    pub key_changed: Vec<String>,
    /// Kids whose new key passed the pending check this tick and is now
    /// the trusted key for that kid.
    pub key_replaced: Vec<String>,
}

impl RefreshTransitions {
    /// Convenience: true when nothing changed this tick.
    pub fn is_empty(&self) -> bool {
        self.promoted.is_empty()
            && self.demoted.is_empty()
            && self.retired.is_empty()
            && self.pending_pruned.is_empty()
            && self.key_changed.is_empty()
            && self.key_replaced.is_empty()
    }
}

/// Install a [`RotationStateMachine`] as the kid-used hook on a
/// [`JwtAuthority`]. After this call, every successful
/// [`JwtAuthority::validate`] fires the state machine's
/// `notify_kid_used`, which emits the retiring-kid audit event when
/// applicable.
pub fn install_on_authority(machine: Arc<RotationStateMachine>, authority: &JwtAuthority) {
    let cb = machine.into_kid_used_callback();
    authority.set_on_kid_used(Some(cb));
}

/// Top-level scratch space the JWKS refresh task uses to remember the
/// verifier set it last installed, so Retiring kids can keep verifying
/// after they drop from the upstream JWKS and an Active kid keeps its
/// trusted key while a changed one is vetted. The refresh task replaces
/// the whole cache with each install set ([`Self::replace_all`]), so it
/// never holds a key that was not trusted. The mutex is poison-tolerant via
/// [`std::sync::Mutex::lock`] + `into_inner` per the workspace
/// convention.
#[derive(Debug, Default)]
pub struct RetainedVerifiers {
    inner: Mutex<HashMap<String, ExternalVerifier>>,
}

impl RetainedVerifiers {
    /// Construct an empty retained-verifier cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Update the cache with the freshly-fetched verifier set,
    /// adding entries for newly-observed kids and dropping entries
    /// for kids the state machine has Retired.
    pub fn upsert(&self, fresh: &HashMap<String, ExternalVerifier>) {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poison) => poison.into_inner(),
        };
        for (kid, verifier) in fresh {
            let _ = guard.insert(kid.clone(), verifier.clone());
        }
    }

    /// Replace the whole cache with `installed`, the verifier set just
    /// installed. Keys that were never trusted (Pending kids, keys still
    /// being vetted) and keys dropped from the install set leave the
    /// cache, so a later install computed from it — such as the one on
    /// the refresh-failure path — cannot bring them back.
    pub fn replace_all(&self, installed: &HashMap<String, ExternalVerifier>) {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poison) => poison.into_inner(),
        };
        guard.clone_from(installed);
    }

    /// Drop a kid from the cache. Called when the state machine
    /// transitions a kid to Retired so the cache does not grow
    /// without bound.
    pub fn forget(&self, kid: &str) {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poison) => poison.into_inner(),
        };
        let _ = guard.remove(kid);
    }

    /// Snapshot of the retained verifier map, used by
    /// [`RotationStateMachine::filter_for_install`].
    pub fn snapshot(&self) -> HashMap<String, ExternalVerifier> {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poison) => poison.into_inner(),
        };
        guard.clone()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::unwrap_used)]

    use std::collections::HashSet;

    use super::*;

    fn observed(kids: &[&str]) -> HashSet<String> {
        kids.iter().map(|s| s.to_string()).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn pending_then_active_after_two_consecutive_refreshes() {
        // First refresh sees the kid → Pending.
        // Advance past pending_window.
        // Second refresh still sees the kid → Active.
        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let now1 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-new"]), now1);
        assert_eq!(m.state_of("k-new"), Some(RotationState::Pending));

        tokio::time::advance(Duration::from_secs(61)).await;
        let now2 = Instant::now();
        let t = m.observe_refresh(&observed(&["k-new"]), now2);
        assert_eq!(m.state_of("k-new"), Some(RotationState::Active));
        assert_eq!(t.promoted, vec!["k-new".to_string()]);
    }

    #[tokio::test(start_paused = true)]
    async fn pending_disappears_before_promotion() {
        // First refresh sees the kid → Pending. Before second refresh
        // the kid drops from upstream. Pending entry must be pruned
        // entirely (never registered as Active).
        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let now1 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-typo"]), now1);
        assert_eq!(m.state_of("k-typo"), Some(RotationState::Pending));

        tokio::time::advance(Duration::from_secs(61)).await;
        let now2 = Instant::now();
        let t = m.observe_refresh(&observed(&[]), now2);
        assert_eq!(
            m.state_of("k-typo"),
            None,
            "Pending kid that disappears must be pruned, not promoted"
        );
        assert_eq!(t.pending_pruned, vec!["k-typo".to_string()]);
        assert!(t.promoted.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn active_to_retiring_when_dropped_from_upstream() {
        // Promote a kid to Active, then drop it → state must be Retiring.
        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let now1 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-rotating"]), now1);
        tokio::time::advance(Duration::from_secs(61)).await;
        let now2 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-rotating"]), now2);
        assert_eq!(m.state_of("k-rotating"), Some(RotationState::Active));

        // Now drop from upstream.
        tokio::time::advance(Duration::from_secs(60)).await;
        let now3 = Instant::now();
        let t = m.observe_refresh(&observed(&[]), now3);
        assert_eq!(m.state_of("k-rotating"), Some(RotationState::Retiring));
        assert_eq!(t.demoted, vec!["k-rotating".to_string()]);
    }

    #[tokio::test(start_paused = true)]
    async fn advance_grace_retires_kid_past_window_without_observation() {
        // #1627: during a JWKS outage `observe_refresh` is never called, yet a
        // kid past its retiring grace window must still be demoted to Retired
        // so a rotated-out key stops verifying. `advance_grace` does this on
        // the failure path with no fresh observation.
        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let _ = m.observe_refresh(&observed(&["k-down"]), Instant::now());
        tokio::time::advance(Duration::from_secs(61)).await;
        let _ = m.observe_refresh(&observed(&["k-down"]), Instant::now());
        tokio::time::advance(Duration::from_secs(60)).await;
        let _ = m.observe_refresh(&observed(&[]), Instant::now());
        assert_eq!(m.state_of("k-down"), Some(RotationState::Retiring));

        // Before the grace window elapses, advance_grace is a no-op.
        tokio::time::advance(Duration::from_secs(299)).await;
        assert!(m.advance_grace(Instant::now()).is_empty());
        assert_eq!(m.state_of("k-down"), Some(RotationState::Retiring));

        // Past the window — retired WITHOUT any observe_refresh call.
        tokio::time::advance(Duration::from_secs(2)).await;
        let retired = m.advance_grace(Instant::now());
        assert_eq!(retired, vec!["k-down".to_string()]);
        assert_eq!(m.state_of("k-down"), Some(RotationState::Retired));
    }

    #[tokio::test(start_paused = true)]
    async fn retiring_still_verifies_jwts_during_grace() {
        // Drive a kid into Retiring; assert filter_for_install retains
        // the verifier from the cache for the grace window.
        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let retained = RetainedVerifiers::new();
        let v = ExternalVerifier::EdDsa(vec![0u8; 32]);
        let mut fresh = HashMap::new();
        let _ = fresh.insert("k-grace".to_string(), v.clone());
        retained.upsert(&fresh);

        let now1 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-grace"]), now1);
        tokio::time::advance(Duration::from_secs(61)).await;
        let now2 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-grace"]), now2);
        assert_eq!(m.state_of("k-grace"), Some(RotationState::Active));

        // Drop from upstream.
        tokio::time::advance(Duration::from_secs(60)).await;
        let now3 = Instant::now();
        let _ = m.observe_refresh(&observed(&[]), now3);
        assert_eq!(m.state_of("k-grace"), Some(RotationState::Retiring));

        // Filter must include the retained verifier so an in-flight
        // JWT can still verify against it.
        let install = m.filter_for_install(HashMap::new(), &retained.snapshot());
        assert!(
            install.contains_key("k-grace"),
            "Retiring kid must remain installed during grace"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn retiring_to_retired_after_grace_window() {
        // Drive a kid into Retiring; advance past retiring_window;
        // observe again without the kid → Retired.
        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let now1 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-fade"]), now1);
        tokio::time::advance(Duration::from_secs(61)).await;
        let now2 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-fade"]), now2);
        // Drop and demote.
        tokio::time::advance(Duration::from_secs(60)).await;
        let now3 = Instant::now();
        let _ = m.observe_refresh(&observed(&[]), now3);
        assert_eq!(m.state_of("k-fade"), Some(RotationState::Retiring));

        // Advance past the grace window.
        tokio::time::advance(Duration::from_secs(301)).await;
        let now4 = Instant::now();
        let t = m.observe_refresh(&observed(&[]), now4);
        assert_eq!(m.state_of("k-fade"), Some(RotationState::Retired));
        assert_eq!(t.retired, vec!["k-fade".to_string()]);

        // Filter must NOT install the verifier any longer.
        let retained = RetainedVerifiers::new();
        let mut fresh = HashMap::new();
        let _ = fresh.insert("k-fade".to_string(), ExternalVerifier::EdDsa(vec![0u8; 32]));
        retained.upsert(&fresh);
        let install = m.filter_for_install(HashMap::new(), &retained.snapshot());
        assert!(
            !install.contains_key("k-fade"),
            "Retired kid must be excluded from install set"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn retiring_returns_to_active_if_kid_reappears_in_jwks() {
        // Defends against momentary upstream JWKS hiccups: a Retiring
        // kid that reappears flips back to Active without going
        // through Pending.
        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let now1 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-flap"]), now1);
        tokio::time::advance(Duration::from_secs(61)).await;
        let now2 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-flap"]), now2);
        assert_eq!(m.state_of("k-flap"), Some(RotationState::Active));

        // Drop briefly.
        tokio::time::advance(Duration::from_secs(60)).await;
        let now3 = Instant::now();
        let _ = m.observe_refresh(&observed(&[]), now3);
        assert_eq!(m.state_of("k-flap"), Some(RotationState::Retiring));

        // Reappear during the grace window.
        tokio::time::advance(Duration::from_secs(30)).await;
        let now4 = Instant::now();
        let t = m.observe_refresh(&observed(&["k-flap"]), now4);
        assert_eq!(
            m.state_of("k-flap"),
            Some(RotationState::Active),
            "Retiring kid must skip Pending on reappearance"
        );
        assert!(t.promoted.contains(&"k-flap".to_string()));
    }

    #[tokio::test(start_paused = true)]
    async fn audit_jwt_using_retiring_kid_fires_with_retiring_seconds_field() {
        // Drive a kid into Retiring; capture audit output; call
        // notify_kid_used at a known offset; assert the elapsed
        // seconds are present and correct.
        use std::io::Write;
        use std::sync::{Arc as StdArc, Mutex as StdMutex};

        use tracing_subscriber::Layer;
        use tracing_subscriber::filter::Targets;
        use tracing_subscriber::fmt::MakeWriter;
        use tracing_subscriber::layer::SubscriberExt;

        #[derive(Clone, Default)]
        struct SharedBuf(StdArc<StdMutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for SharedBuf {
            type Writer = SharedBuf;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let buf = SharedBuf::default();
        let layer = tracing_subscriber::fmt::layer()
            .json()
            .with_writer(buf.clone())
            .with_filter(Targets::new().with_target("audit", tracing::Level::INFO));
        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);

        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let now1 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-aud"]), now1);
        tokio::time::advance(Duration::from_secs(61)).await;
        let now2 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-aud"]), now2);
        tokio::time::advance(Duration::from_secs(60)).await;
        let demote_at = Instant::now();
        let _ = m.observe_refresh(&observed(&[]), demote_at);
        assert_eq!(m.state_of("k-aud"), Some(RotationState::Retiring));

        // Call notify_kid_used 42s after the demotion.
        tokio::time::advance(Duration::from_secs(42)).await;
        let used_at = Instant::now();
        m.notify_kid_used("k-aud", used_at);

        let snapshot = buf.0.lock().unwrap().clone();
        let log = String::from_utf8_lossy(&snapshot);
        assert!(
            log.contains(r#""event_type":"jwt.using_retiring_kid""#),
            "expected event_type in log: {log}"
        );
        assert!(
            log.contains(r#""kid":"k-aud""#),
            "expected kid in log: {log}"
        );
        assert!(
            log.contains(r#""retiring_for_seconds":42"#),
            "expected retiring_for_seconds=42 in log: {log}"
        );
    }

    // Defensive: kids that are Pending must NOT install (they are not
    // yet trusted), even if they appear in the freshly-fetched map.
    #[tokio::test(start_paused = true)]
    async fn filter_excludes_pending_kids() {
        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let now1 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-new"]), now1);
        assert_eq!(m.state_of("k-new"), Some(RotationState::Pending));

        let mut fresh = HashMap::new();
        let _ = fresh.insert("k-new".to_string(), ExternalVerifier::EdDsa(vec![0u8; 32]));
        let install = m.filter_for_install(fresh, &HashMap::new());
        assert!(
            !install.contains_key("k-new"),
            "Pending kid must NOT be installed yet"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_transitions_is_empty_for_steady_state() {
        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let now1 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-steady"]), now1);
        tokio::time::advance(Duration::from_secs(61)).await;
        let now2 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-steady"]), now2);
        // Now Active. A subsequent refresh that still sees it should
        // produce no transitions.
        tokio::time::advance(Duration::from_secs(60)).await;
        let now3 = Instant::now();
        let t = m.observe_refresh(&observed(&["k-steady"]), now3);
        assert!(t.is_empty(), "steady state must produce no transitions");
    }

    #[tokio::test(start_paused = true)]
    async fn notify_kid_used_is_silent_for_active_kid() {
        // The audit event must fire ONLY for Retiring kids.
        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let now1 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-active"]), now1);
        tokio::time::advance(Duration::from_secs(61)).await;
        let now2 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-active"]), now2);
        assert_eq!(m.state_of("k-active"), Some(RotationState::Active));

        // No panic, no emit. The smoke test captures the audit emit
        // path; here we just verify no state churn / panic.
        m.notify_kid_used("k-active", Instant::now());
        m.notify_kid_used("k-unknown", Instant::now());
        m.notify_kid_used("", Instant::now());
    }

    #[tokio::test(start_paused = true)]
    async fn pending_window_floor_blocks_too_fast_promotion() {
        // Two refreshes close together (under pending_window) MUST NOT
        // promote — the wall-time floor is the defence against a
        // typo'd push that gets manually reloaded inside the window.
        let m = RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        );
        let now1 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-fast"]), now1);
        tokio::time::advance(Duration::from_secs(10)).await;
        let now2 = Instant::now();
        let _ = m.observe_refresh(&observed(&["k-fast"]), now2);
        assert_eq!(
            m.state_of("k-fast"),
            Some(RotationState::Pending),
            "must stay Pending until pending_window elapses"
        );
    }

    #[test]
    fn retained_verifiers_round_trip() {
        let cache = RetainedVerifiers::new();
        let mut fresh = HashMap::new();
        let _ = fresh.insert("k-a".to_string(), ExternalVerifier::EdDsa(vec![0u8; 32]));
        cache.upsert(&fresh);
        assert!(cache.snapshot().contains_key("k-a"));
        cache.forget("k-a");
        assert!(!cache.snapshot().contains_key("k-a"));
    }

    /// An EdDSA verifier whose 32 key bytes are all `byte`, so tests can
    /// tell key versions apart.
    fn key(byte: u8) -> ExternalVerifier {
        ExternalVerifier::EdDsa(vec![byte; 32])
    }

    fn verifiers(entries: &[(&str, u8)]) -> HashMap<String, ExternalVerifier> {
        entries
            .iter()
            .map(|(kid, byte)| (kid.to_string(), key(*byte)))
            .collect()
    }

    /// The key byte installed for `kid`, if any.
    fn installed_byte(install: &HashMap<String, ExternalVerifier>, kid: &str) -> Option<u8> {
        match install.get(kid) {
            Some(ExternalVerifier::EdDsa(raw)) => raw.first().copied(),
            Some(other) => panic!("unexpected verifier {other:?}"),
            None => None,
        }
    }

    fn machine() -> RotationStateMachine {
        RotationStateMachine::new(
            Duration::from_secs(60),
            Duration::from_secs(300),
            "https://idp.test/jwks.json",
        )
    }

    /// One refresh as the JWKS client runs it: observe, filter, then
    /// keep exactly the installed set in the retained cache.
    fn refresh(
        m: &RotationStateMachine,
        retained: &RetainedVerifiers,
        next: HashMap<String, ExternalVerifier>,
    ) -> (RefreshTransitions, HashMap<String, ExternalVerifier>) {
        let t = m.observe_refresh_verifiers(&next, Instant::now());
        let install = m.filter_for_install(next, &retained.snapshot());
        retained.replace_all(&install);
        (t, install)
    }

    #[test]
    fn filter_never_installs_an_untracked_kid() {
        let m = machine();
        let install = m.filter_for_install(verifiers(&[("k-unknown", 1)]), &HashMap::new());
        assert!(install.is_empty(), "an untracked kid was never vetted");
    }

    #[tokio::test(start_paused = true)]
    async fn pending_kid_pruned_then_outage_installs_nothing_untrusted() {
        // The failure-path install is computed from the retained cache.
        // A kid that was pruned while Pending must not come back from it.
        let m = machine();
        let retained = RetainedVerifiers::new();
        let _ = refresh(&m, &retained, verifiers(&[("k-b", 1)]));
        tokio::time::advance(Duration::from_secs(61)).await;
        let (_, install) = refresh(&m, &retained, verifiers(&[("k-a", 1), ("k-b", 1)]));
        assert_eq!(installed_byte(&install, "k-b"), Some(1));
        assert_eq!(installed_byte(&install, "k-a"), None);
        // Both disappear: k-a is pruned, k-b starts retiring.
        let (t, _) = refresh(&m, &retained, HashMap::new());
        assert_eq!(t.pending_pruned, vec!["k-a".to_string()]);
        assert!(!retained.snapshot().contains_key("k-a"));

        // Outage: k-b's grace elapses without a successful refresh.
        tokio::time::advance(Duration::from_secs(301)).await;
        let retired = m.advance_grace(Instant::now());
        assert_eq!(retired, vec!["k-b".to_string()]);
        for kid in &retired {
            retained.forget(kid);
        }
        let snapshot = retained.snapshot();
        let install = m.filter_for_install(snapshot.clone(), &snapshot);
        assert!(install.is_empty(), "nothing trusted is left: {install:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn changed_key_on_pending_kid_restarts_the_window() {
        let m = machine();
        let retained = RetainedVerifiers::new();
        let _ = refresh(&m, &retained, verifiers(&[("k-a", 1)]));
        tokio::time::advance(Duration::from_secs(61)).await;
        // A different key under the kid: only seen once, so not promoted.
        let (t, install) = refresh(&m, &retained, verifiers(&[("k-a", 2)]));
        assert_eq!(t.key_changed, vec!["k-a".to_string()]);
        assert!(t.promoted.is_empty());
        assert!(install.is_empty());
        assert_eq!(m.state_of("k-a"), Some(RotationState::Pending));
        // The new key persists past the window: now it is trusted.
        tokio::time::advance(Duration::from_secs(61)).await;
        let (t, install) = refresh(&m, &retained, verifiers(&[("k-a", 2)]));
        assert_eq!(t.promoted, vec!["k-a".to_string()]);
        assert_eq!(installed_byte(&install, "k-a"), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn active_kid_keeps_its_key_until_a_new_key_is_vetted() {
        let m = machine();
        let retained = RetainedVerifiers::new();
        let _ = refresh(&m, &retained, verifiers(&[("k-a", 1)]));
        tokio::time::advance(Duration::from_secs(61)).await;
        let (_, install) = refresh(&m, &retained, verifiers(&[("k-a", 1)]));
        assert_eq!(installed_byte(&install, "k-a"), Some(1));

        // The JWKS swaps the key under the same kid. The trusted key
        // stays installed; the new one is not trusted on sight.
        tokio::time::advance(Duration::from_secs(10)).await;
        let (t, install) = refresh(&m, &retained, verifiers(&[("k-a", 2)]));
        assert_eq!(t.key_changed, vec!["k-a".to_string()]);
        assert!(t.key_replaced.is_empty());
        assert_eq!(installed_byte(&install, "k-a"), Some(1));
        assert_eq!(m.state_of("k-a"), Some(RotationState::Active));

        // Seen again inside the window: still the old key.
        tokio::time::advance(Duration::from_secs(30)).await;
        let (t, install) = refresh(&m, &retained, verifiers(&[("k-a", 2)]));
        assert!(t.is_empty(), "no new transition inside the window: {t:?}");
        assert_eq!(installed_byte(&install, "k-a"), Some(1));

        // Past the window: the new key replaces the old one.
        tokio::time::advance(Duration::from_secs(31)).await;
        let (t, install) = refresh(&m, &retained, verifiers(&[("k-a", 2)]));
        assert_eq!(t.key_replaced, vec!["k-a".to_string()]);
        assert_eq!(installed_byte(&install, "k-a"), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn rolled_back_key_change_is_never_trusted() {
        let m = machine();
        let retained = RetainedVerifiers::new();
        let _ = refresh(&m, &retained, verifiers(&[("k-a", 1)]));
        tokio::time::advance(Duration::from_secs(61)).await;
        let _ = refresh(&m, &retained, verifiers(&[("k-a", 1)]));

        // A brief swap, rolled back before the window elapses.
        let _ = refresh(&m, &retained, verifiers(&[("k-a", 2)]));
        tokio::time::advance(Duration::from_secs(61)).await;
        let (t, install) = refresh(&m, &retained, verifiers(&[("k-a", 1)]));
        assert!(t.key_replaced.is_empty());
        assert_eq!(installed_byte(&install, "k-a"), Some(1));

        // Swapping again later starts a fresh window.
        tokio::time::advance(Duration::from_secs(61)).await;
        let (t, install) = refresh(&m, &retained, verifiers(&[("k-a", 2)]));
        assert_eq!(t.key_changed, vec!["k-a".to_string()]);
        assert!(t.key_replaced.is_empty());
        assert_eq!(installed_byte(&install, "k-a"), Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn retiring_kid_back_with_a_different_key_is_vetted_not_restored() {
        let m = machine();
        let retained = RetainedVerifiers::new();
        let _ = refresh(&m, &retained, verifiers(&[("k-a", 1)]));
        tokio::time::advance(Duration::from_secs(61)).await;
        let _ = refresh(&m, &retained, verifiers(&[("k-a", 1)]));
        let _ = refresh(&m, &retained, HashMap::new());
        assert_eq!(m.state_of("k-a"), Some(RotationState::Retiring));

        // Back, but with a key that was never trusted: the old key keeps
        // its grace window and the new one is not installed.
        tokio::time::advance(Duration::from_secs(10)).await;
        let (t, install) = refresh(&m, &retained, verifiers(&[("k-a", 2)]));
        assert!(t.promoted.is_empty());
        assert_eq!(t.key_changed, vec!["k-a".to_string()]);
        assert_eq!(m.state_of("k-a"), Some(RotationState::Retiring));
        assert_eq!(installed_byte(&install, "k-a"), Some(1));

        // The new key persists past the pending window: trusted.
        tokio::time::advance(Duration::from_secs(61)).await;
        let (t, install) = refresh(&m, &retained, verifiers(&[("k-a", 2)]));
        assert_eq!(t.key_replaced, vec!["k-a".to_string()]);
        assert_eq!(m.state_of("k-a"), Some(RotationState::Active));
        assert_eq!(installed_byte(&install, "k-a"), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn retiring_kid_with_unvetted_key_still_retires_on_time() {
        let m = machine();
        let retained = RetainedVerifiers::new();
        let _ = refresh(&m, &retained, verifiers(&[("k-a", 1)]));
        tokio::time::advance(Duration::from_secs(61)).await;
        let _ = refresh(&m, &retained, verifiers(&[("k-a", 1)]));
        let _ = refresh(&m, &retained, HashMap::new());

        // The grace window ends while a different key is still being
        // vetted (it was first seen just before the deadline).
        tokio::time::advance(Duration::from_secs(299)).await;
        let _ = refresh(&m, &retained, verifiers(&[("k-a", 2)]));
        tokio::time::advance(Duration::from_secs(2)).await;
        let (t, install) = refresh(&m, &retained, verifiers(&[("k-a", 2)]));
        assert_eq!(t.retired, vec!["k-a".to_string()]);
        assert!(install.is_empty(), "neither key may be installed");
    }

    #[tokio::test(start_paused = true)]
    async fn kid_only_observations_ignore_key_material() {
        // `observe_refresh` sees names only, so it never reports a key
        // change and keeps its earlier behaviour.
        let m = machine();
        let _ = m.observe_refresh(&observed(&["k-a"]), Instant::now());
        tokio::time::advance(Duration::from_secs(61)).await;
        let t = m.observe_refresh(&observed(&["k-a"]), Instant::now());
        assert_eq!(t.promoted, vec!["k-a".to_string()]);
        let install = m.filter_for_install(verifiers(&[("k-a", 7)]), &HashMap::new());
        assert_eq!(installed_byte(&install, "k-a"), Some(7));
    }

    #[test]
    fn replace_all_drops_everything_not_installed() {
        let cache = RetainedVerifiers::new();
        cache.upsert(&verifiers(&[("k-a", 1), ("k-b", 1)]));
        cache.replace_all(&verifiers(&[("k-b", 2)]));
        let snapshot = cache.snapshot();
        assert!(!snapshot.contains_key("k-a"));
        assert_eq!(installed_byte(&snapshot, "k-b"), Some(2));
    }
}

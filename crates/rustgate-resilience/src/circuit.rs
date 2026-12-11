// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Per-target circuit breaker.
//!
//! Implements a three-state circuit breaker (Closed → Open → HalfOpen)
//! modeled after resilience4j and Polly, with probe limiting and a
//! configurable success threshold for recovery. Transport-agnostic:
//! consumers decide how to handle rejected requests (drop, dead-letter,
//! fall back to a secondary endpoint, etc.).
//!
//! State transitions:
//! - **Closed → Open**: after `threshold` consecutive failures.
//! - **Open → HalfOpen**: after `cooldown` duration elapses.
//! - **HalfOpen → Closed**: after `success_threshold` consecutive probe
//!   successes (default 2 — avoids flapping on a single lucky request).
//! - **HalfOpen → Open**: on any probe failure (resets cooldown timer).
//!
//! Half-Open probe limiting: at most `max_half_open_probes` concurrent
//! probes are allowed. Additional requests are rejected while probes are
//! in flight, preventing thundering-herd against a recovering endpoint.

use std::fmt;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::Instant;

/// Circuit breaker states represented as atomic values.
pub const STATE_CLOSED: u8 = 0;
pub const STATE_OPEN: u8 = 1;
pub const STATE_HALF_OPEN: u8 = 2;

rustgate_core::on_callback!(
    /// Callback fired on every state transition.
    ///
    /// Receives `(old_state, new_state)` using the `STATE_*` numeric
    /// constants (0=Closed, 1=Open, 2=HalfOpen). Invoked synchronously from
    /// inside the transition code path, so implementations MUST NOT block
    /// on locks held by the caller of `record_success` / `record_failure`
    /// / `allow_request`. Dispatch heavy work via `tokio::spawn` or the
    /// workspace's `spawn_background` helper inside the callback body.
    ///
    /// The primary use case is letting downstream crates react to
    /// `Open → HalfOpen` (target recovered, kick off a DLQ drain) without
    /// polling. Other transitions may be observed for metrics or audit.
    pub OnStateChange,
    u8,
    u8
);

// The state and both HalfOpen counters share one atomic word so that a
// transition and the counter reset it implies happen in a single atomic
// step. With separate atomics, the thread that moved Open → HalfOpen
// reset the probe counter *after* publishing the new state, which
// erased slots already claimed by racing requests and admitted more
// probes than the limit.
//
// Layout: bits 0-1 state, bits 2-32 probes taken in the current
// HalfOpen window, bits 33-63 successes in that window.
//
// While Open, bits 2-32 instead hold the window's generation (see
// `next_open_word`) and bits 33-63 are zero. Without it every Open
// window would be the same word, so a request that checked one window's
// cooldown could still win its compare-exchange after the circuit had
// gone HalfOpen and reopened, skipping the new window's cooldown.
const STATE_BITS: u32 = 2;
const COUNT_BITS: u32 = 31;
const STATE_MASK: u64 = (1 << STATE_BITS) - 1;
const PROBES_SHIFT: u32 = STATE_BITS;
const SUCCESSES_SHIFT: u32 = STATE_BITS + COUNT_BITS;
const COUNT_MAX: u32 = (1 << COUNT_BITS) - 1;
const COUNT_MASK: u64 = COUNT_MAX as u64;

/// Pack a state and its HalfOpen counters into one word.
const fn pack(state: u8, probes: u32, successes: u32) -> u64 {
    (state as u64 & STATE_MASK)
        | ((probes as u64 & COUNT_MASK) << PROBES_SHIFT)
        | ((successes as u64 & COUNT_MASK) << SUCCESSES_SHIFT)
}

/// The state (`STATE_*`) held in a packed word.
const fn unpack_state(word: u64) -> u8 {
    (word & STATE_MASK) as u8
}

/// Probes taken in the current HalfOpen window (the generation while
/// Open).
const fn unpack_probes(word: u64) -> u32 {
    ((word >> PROBES_SHIFT) & COUNT_MASK) as u32
}

/// Successes recorded in the current HalfOpen window.
const fn unpack_successes(word: u64) -> u32 {
    ((word >> SUCCESSES_SHIFT) & COUNT_MASK) as u32
}

/// Per-target circuit breaker.
///
/// The state and the HalfOpen probe and success counters live in one
/// atomic word, so the hot path (`allow_request`) requires no locking
/// and every transition resets the counters in the same compare-exchange
/// that publishes the new state. A new Open window is published and
/// then timestamped inside one `opened_at` critical section, and the
/// cooldown check reads the timestamp under the same lock, so a thread
/// that observes an Open window reads that window's timestamp (or a
/// later one), never an earlier one, and the cooldown is counted from a
/// moment at or after the window became visible. Each Open window
/// carries its own generation, so a cooldown check made against one
/// window cannot move a later window to HalfOpen.
pub struct CircuitBreaker {
    /// State plus HalfOpen probe and success counters, or the Open
    /// window's generation; see `pack`. All zero while Closed.
    cell: AtomicU64,
    /// Source of Open window generations; see `next_open_word`.
    open_generation: AtomicU32,
    consecutive_failures: AtomicU32,
    threshold: u32,
    cooldown: Duration,
    /// Timestamp when the circuit transitioned to Open.
    /// Only meaningful when the state is Open. The lock is also held
    /// while a new Open window is published; see `publish_open`.
    opened_at: std::sync::Mutex<Option<Instant>>,
    /// Maximum probes allowed in HalfOpen before blocking further requests.
    max_half_open_probes: u32,
    /// Successful probes needed to transition HalfOpen → Closed.
    success_threshold: u32,
    /// Optional callback fired on every state transition.
    ///
    /// Set once at construction time via
    /// [`CircuitBreaker::with_on_state_change`]. Lock-free read
    /// (`OnceLock::get`) on every transition; None when no callback is
    /// configured (no per-transition cost beyond the pointer check).
    on_state_change: OnceLock<OnStateChange>,
}

// Manual `Debug` because the `on_state_change` field holds a
// `dyn Fn` trait object, which does not implement `Debug`. The
// callback is intentionally omitted from the output — a boolean
// "configured" flag is shown instead. Atomic counters are loaded
// with `Relaxed` since `Debug` is only used for diagnostics and
// never participates in synchronization.
impl fmt::Debug for CircuitBreaker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cell = self.cell.load(Ordering::Relaxed);
        // The counter bits hold the window generation while Open, so
        // report counters only for a HalfOpen window.
        let (probes, successes) = if unpack_state(cell) == STATE_HALF_OPEN {
            (unpack_probes(cell), unpack_successes(cell))
        } else {
            (0, 0)
        };
        f.debug_struct("CircuitBreaker")
            .field("state", &unpack_state(cell))
            .field(
                "consecutive_failures",
                &self.consecutive_failures.load(Ordering::Relaxed),
            )
            .field("threshold", &self.threshold)
            .field("cooldown", &self.cooldown)
            .field("half_open_probes", &probes)
            .field("max_half_open_probes", &self.max_half_open_probes)
            .field("half_open_successes", &successes)
            .field("success_threshold", &self.success_threshold)
            .field("on_state_change", &self.on_state_change.get().is_some())
            .finish_non_exhaustive()
    }
}

impl CircuitBreaker {
    /// Create a new circuit breaker.
    ///
    /// - `threshold`: consecutive failures before tripping Closed → Open.
    /// - `cooldown`: duration to wait in Open before probing.
    /// - `max_half_open_probes`: max concurrent probes in HalfOpen (default 3).
    /// - `success_threshold`: consecutive successes to close from HalfOpen (default 2).
    ///
    /// A `max_half_open_probes` of 0 is treated as 1: the request that
    /// moves the circuit to HalfOpen is always a probe, and a circuit
    /// that could never probe would never recover.
    pub fn new(
        threshold: u32,
        cooldown: Duration,
        max_half_open_probes: u32,
        success_threshold: u32,
    ) -> Self {
        Self {
            cell: AtomicU64::new(pack(STATE_CLOSED, 0, 0)),
            open_generation: AtomicU32::new(0),
            consecutive_failures: AtomicU32::new(0),
            threshold,
            cooldown,
            opened_at: std::sync::Mutex::new(None),
            // The counters hold 31 bits; limits above that are
            // indistinguishable from "unlimited" in practice.
            max_half_open_probes: max_half_open_probes.clamp(1, COUNT_MAX),
            success_threshold: success_threshold.min(COUNT_MAX),
            on_state_change: OnceLock::new(),
        }
    }

    /// Attach an on-state-change callback (builder).
    ///
    /// Set-once — subsequent calls are ignored silently, matching
    /// `OnceLock` semantics. The callback is invoked on every
    /// transition with `(old_state, new_state)` using the `STATE_*`
    /// numeric constants.
    ///
    /// This exists so downstream crates (the HTTP DLQ auto-drain in
    /// rustgate-http, federation reconnect logic, metrics gauges) can
    /// react to recovery transitions without polling. The callback
    /// runs on the thread that performed the transition, so keep the
    /// body short — dispatch heavy work via `tokio::spawn` from
    /// inside the callback body.
    #[must_use]
    pub fn with_on_state_change(self, cb: OnStateChange) -> Self {
        let _ = self.on_state_change.set(cb);
        self
    }

    /// Fire the on-state-change callback if one is configured.
    /// No-op when the callback is `None`, so the non-observability path
    /// is a single `OnceLock::get` pointer check.
    fn notify_state_change(&self, old: u8, new: u8) {
        if let Some(cb) = self.on_state_change.get() {
            cb(old, new);
        }
    }

    /// Returns `true` if the request should be allowed through.
    ///
    /// - **Closed**: always allows.
    /// - **Open**: checks if cooldown has elapsed; if so, transitions to
    ///   HalfOpen and allows one probe request.
    /// - **HalfOpen**: allows up to `max_half_open_probes` concurrent probes,
    ///   then rejects further requests until a probe completes.
    pub fn allow_request(&self) -> bool {
        let mut cell = self.cell.load(Ordering::Acquire);
        loop {
            let next = match unpack_state(cell) {
                STATE_CLOSED => return true,
                STATE_OPEN => {
                    if !self.cooldown_elapsed() {
                        return false;
                    }
                    // Open a fresh HalfOpen window with this request
                    // already holding its first probe slot. Because the
                    // reset and the slot are part of the same word that
                    // publishes HalfOpen, no racing request can claim a
                    // slot in this window before the reset, and the
                    // transitioning request counts against the limit
                    // like any other probe.
                    pack(STATE_HALF_OPEN, 1, 0)
                }
                STATE_HALF_OPEN => {
                    let probes = unpack_probes(cell);
                    if probes >= self.max_half_open_probes {
                        return false;
                    }
                    pack(STATE_HALF_OPEN, probes + 1, unpack_successes(cell))
                }
                _ => return false,
            };
            match self
                .cell
                .compare_exchange_weak(cell, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(prev) => {
                    if unpack_state(prev) == STATE_OPEN {
                        self.consecutive_failures.store(0, Ordering::Release);
                        // Fire observer — this is the load-bearing
                        // transition the DLQ auto-drain hook watches for.
                        // Only the compare-exchange winner gets here, so it
                        // fires once per window. The callback must be short;
                        // heavy work is spawned from inside.
                        self.notify_state_change(STATE_OPEN, STATE_HALF_OPEN);
                    }
                    return true;
                }
                // Lost a race (or a spurious failure): re-evaluate against
                // whatever state the circuit is in now.
                Err(current) => cell = current,
            }
        }
    }

    /// Record a successful request.
    ///
    /// In Closed state, resets the failure counter. In HalfOpen state,
    /// increments the success counter and closes the circuit once the
    /// `success_threshold` is reached.
    ///
    /// Returns `true` if the circuit recovered (HalfOpen → Closed).
    pub fn record_success(&self) -> bool {
        self.consecutive_failures.store(0, Ordering::Release);

        let mut cell = self.cell.load(Ordering::Acquire);
        loop {
            // A success reported while Open (a request admitted before
            // the circuit tripped) has nothing to count: the next
            // HalfOpen window starts from zero regardless.
            if unpack_state(cell) != STATE_HALF_OPEN {
                return false;
            }
            let count = unpack_successes(cell).saturating_add(1).min(COUNT_MAX);
            let closing = count >= self.success_threshold;
            let next = if closing {
                pack(STATE_CLOSED, 0, 0)
            } else {
                pack(STATE_HALF_OPEN, unpack_probes(cell), count)
            };
            match self
                .cell
                .compare_exchange_weak(cell, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    if closing {
                        tracing::info!("circuit breaker recovered to closed");
                        self.notify_state_change(STATE_HALF_OPEN, STATE_CLOSED);
                    }
                    return closing;
                }
                Err(current) => cell = current,
            }
        }
    }

    /// Record a failed request. May trip the circuit to Open.
    ///
    /// In HalfOpen state, any failure immediately re-opens the circuit
    /// (the probe failed). In Closed state, the circuit trips after
    /// `threshold` consecutive failures. In Open state (a request
    /// admitted before the circuit tripped fails late), the failure is
    /// counted like one in Closed state, and once the count is at or
    /// above `threshold` it starts a new Open window: the circuit stays
    /// Open and the cooldown restarts from this failure.
    ///
    /// Returns `true` if the circuit tripped (Closed/HalfOpen → Open)
    /// and also when the failure restarted the cooldown of a circuit
    /// that was already Open. Observers are notified only in the first
    /// case, since Open → Open is not a state transition.
    pub fn record_failure(&self) -> bool {
        let mut cell = self.cell.load(Ordering::Acquire);
        while unpack_state(cell) == STATE_HALF_OPEN {
            // HalfOpen probe failed — immediately re-open.
            match self.publish_open(Some(cell)) {
                Ok(_) => {
                    tracing::warn!("circuit breaker tripped to open");
                    self.notify_state_change(STATE_HALF_OPEN, STATE_OPEN);
                    return true;
                }
                // Another probe took a slot or reported a result first.
                // If the circuit is still HalfOpen, retry; otherwise count
                // this failure against the state it is in now.
                Err(current) => cell = current,
            }
        }

        let prev = self.consecutive_failures.fetch_add(1, Ordering::AcqRel);
        let new_count = prev + 1;

        if new_count >= self.threshold {
            self.trip();
            return true;
        }
        false
    }

    /// Current state as a numeric value.
    ///
    /// `0 = closed`, `1 = open`, `2 = half-open` — matches the
    /// `STATE_CLOSED` / `STATE_OPEN` / `STATE_HALF_OPEN` constants.
    /// Always available so downstream crates that translate to a
    /// crate-local state enum (e.g. federation `PeerStatus`) can read
    /// the numeric value without the `metrics` feature flag.
    pub fn state_value(&self) -> u8 {
        unpack_state(self.cell.load(Ordering::Acquire))
    }

    /// Returns `true` if the circuit is currently closed (healthy).
    pub fn is_closed(&self) -> bool {
        self.state_value() == STATE_CLOSED
    }

    /// Transition to Open state from any state, recording the current
    /// timestamp and clearing the HalfOpen counters. From Open it starts
    /// a new Open window (restarting the cooldown) without notifying.
    fn trip(&self) {
        // With no expected word the publish is a swap and cannot fail;
        // both arms carry the word it replaced.
        let (Ok(prev) | Err(prev)) = self.publish_open(None);
        let prev = unpack_state(prev);
        if prev != STATE_OPEN {
            tracing::warn!("circuit breaker tripped to open");
            self.notify_state_change(prev, STATE_OPEN);
        }
    }

    /// Publish a new Open window and timestamp it, in one `opened_at`
    /// critical section.
    ///
    /// With `expected`, the window is published only if the cell still
    /// holds that word (`Err` carries the word found instead, and the
    /// timestamp is left alone); with `None` it replaces whatever is
    /// there. `Ok` carries the word that was replaced.
    ///
    /// `cooldown_elapsed` reads the timestamp under the same lock, so a
    /// request that has seen this window waits for its timestamp rather
    /// than reading the previous window's long-elapsed one. The clock is
    /// read after the window is visible: if this thread stalls anywhere
    /// in here, the cooldown starts late, never early. A timestamp taken
    /// before a stalled publish would instead let the next request find
    /// the cooldown already spent. Callers notify observers after this
    /// returns, never under the lock.
    fn publish_open(&self, expected: Option<u64>) -> Result<u64, u64> {
        let open = self.next_open_word();
        // Nothing in the critical sections can panic, so the lock cannot
        // really be poisoned; if it ever is, the timestamp is still a
        // plain value that the next publish overwrites.
        let mut opened_at = self
            .opened_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A strong exchange: a spurious failure here would send the
        // caller round its loop to take the lock again for nothing.
        let prev = match expected {
            Some(current) => {
                self.cell
                    .compare_exchange(current, open, Ordering::AcqRel, Ordering::Acquire)?
            }
            None => self.cell.swap(open, Ordering::AcqRel),
        };
        *opened_at = Some(Instant::now());
        Ok(prev)
    }

    /// The word for a new Open window, tagged with a fresh generation.
    ///
    /// `allow_request` checks the cooldown and then compare-exchanges the
    /// exact Open word it loaded, so the exchange fails if the circuit
    /// reopened in between. Every call takes a generation, whether or
    /// not its word is ever published: each trip, each re-trip of a
    /// circuit that is already Open, and each failed attempt to reopen
    /// a HalfOpen circuit. The generation wraps after 2^31 calls, so a
    /// request would have to stall between its cooldown check and its
    /// compare-exchange across a whole multiple of 2^31 of them (not 2^31
    /// visible reopenings) to be fooled. `Relaxed` is enough: only the uniqueness
    /// of each value matters, and the word is published by the `AcqRel`
    /// swap or compare-exchange that follows.
    fn next_open_word(&self) -> u64 {
        let generation = self
            .open_generation
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        pack(STATE_OPEN, generation, 0)
    }

    /// Whether the Open window's cooldown has elapsed.
    fn cooldown_elapsed(&self) -> bool {
        let opened_at = *self
            .opened_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        opened_at.is_some_and(|t| t.elapsed() >= self.cooldown)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::unwrap_used, unused_results)]

    use std::sync::Arc;

    use super::*;

    /// Helper: standard breaker with success_threshold=1 for simple tests.
    fn breaker(threshold: u32, cooldown_ms: u64) -> CircuitBreaker {
        CircuitBreaker::new(threshold, Duration::from_millis(cooldown_ms), 3, 1)
    }

    /// Helper: breaker with configurable half-open parameters.
    fn breaker_full(
        threshold: u32,
        cooldown_ms: u64,
        max_probes: u32,
        success_threshold: u32,
    ) -> CircuitBreaker {
        CircuitBreaker::new(
            threshold,
            Duration::from_millis(cooldown_ms),
            max_probes,
            success_threshold,
        )
    }

    #[test]
    fn starts_closed() {
        let cb = breaker(3, 1000);
        assert!(cb.is_closed());
        assert_eq!(cb.state_value(), STATE_CLOSED);
        assert!(cb.allow_request());
    }

    #[test]
    fn stays_closed_below_threshold() {
        let cb = breaker(3, 1000);
        cb.record_failure();
        cb.record_failure();
        // 2 failures, threshold is 3 — still closed
        assert!(cb.is_closed());
        assert!(cb.allow_request());
    }

    #[test]
    fn trips_at_threshold() {
        let cb = breaker(3, 1000);
        cb.record_failure();
        cb.record_failure();
        cb.record_failure();
        assert!(!cb.is_closed());
        assert_eq!(cb.state_value(), STATE_OPEN);
        assert!(!cb.allow_request());
    }

    #[test]
    fn success_resets_failure_count() {
        let cb = breaker(3, 1000);
        cb.record_failure();
        cb.record_failure();
        cb.record_success();
        // Failure count reset — need 3 more to trip
        cb.record_failure();
        assert!(cb.is_closed());
    }

    #[test]
    fn open_blocks_requests() {
        let cb = breaker(1, 60_000); // long cooldown
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);
        assert!(!cb.allow_request());
    }

    #[tokio::test]
    async fn transitions_to_half_open_after_cooldown() {
        let cb = breaker(1, 10); // 10ms cooldown
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);

        // Wait for cooldown
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Should transition to half-open and allow one request
        assert!(cb.allow_request());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
    }

    #[tokio::test]
    async fn half_open_success_closes_circuit() {
        let cb = breaker(1, 10); // success_threshold=1
        cb.record_failure();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Probe request
        assert!(cb.allow_request());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);

        // Probe succeeds — threshold is 1, so closes immediately
        cb.record_success();
        assert!(cb.is_closed());
        assert_eq!(cb.state_value(), STATE_CLOSED);
    }

    #[tokio::test]
    async fn half_open_failure_reopens_circuit() {
        let cb = breaker(1, 10);
        cb.record_failure();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Probe request
        assert!(cb.allow_request());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);

        // Probe fails — back to open
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);
        assert!(!cb.allow_request());
    }

    #[test]
    fn threshold_of_one_trips_immediately() {
        let cb = breaker(1, 1000);
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);
    }

    #[test]
    fn intermittent_failures_do_not_trip() {
        let cb = breaker(3, 1000);
        // fail, succeed, fail, succeed — never hits 3 consecutive
        cb.record_failure();
        cb.record_success();
        cb.record_failure();
        cb.record_success();
        cb.record_failure();
        cb.record_success();
        assert!(cb.is_closed());
    }

    #[test]
    fn multiple_successes_keep_closed() {
        let cb = breaker(3, 1000);
        for _ in 0..10 {
            cb.record_success();
        }
        assert!(cb.is_closed());
    }

    #[tokio::test]
    async fn cooldown_not_elapsed_stays_open() {
        let cb = breaker(1, 60_000); // 60s cooldown
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);

        // Cooldown hasn't elapsed — should stay open
        assert!(!cb.allow_request());
        assert_eq!(cb.state_value(), STATE_OPEN);
    }

    #[tokio::test]
    async fn full_cycle_closed_open_halfopen_closed() {
        let cb = breaker(2, 10);

        // Start closed
        assert!(cb.is_closed());
        assert!(cb.allow_request());

        // Trip to open
        cb.record_failure();
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);

        // Wait for cooldown
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Transition to half-open
        assert!(cb.allow_request());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);

        // Probe success → closed (success_threshold=1)
        cb.record_success();
        assert!(cb.is_closed());
        assert_eq!(cb.state_value(), STATE_CLOSED);
    }

    #[tokio::test]
    async fn full_cycle_with_probe_failure() {
        let cb = breaker(2, 10);

        // Trip to open
        cb.record_failure();
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);

        // Wait for cooldown
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Transition to half-open
        assert!(cb.allow_request());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);

        // Probe fails → back to open
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);

        // Wait for cooldown again
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Second probe → half-open
        assert!(cb.allow_request());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);

        // This time it succeeds → closed
        cb.record_success();
        assert!(cb.is_closed());
    }

    // -----------------------------------------------------------------------
    // Half-Open probe limiting
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn half_open_limits_probe_count() {
        // max_half_open_probes=2, so only 2 concurrent probes allowed
        let cb = breaker_full(1, 10, 2, 1);
        cb.record_failure();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // First request triggers Open → HalfOpen (counts as probe 1)
        assert!(cb.allow_request());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);

        // Second probe allowed (2 <= max 2)
        assert!(cb.allow_request());

        // Third probe rejected — at limit
        assert!(!cb.allow_request());
    }

    #[tokio::test]
    async fn half_open_probe_limit_resets_on_trip() {
        let cb = breaker_full(1, 10, 2, 1);
        cb.record_failure();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Enter half-open, use up probes
        assert!(cb.allow_request()); // probe 1 (the Open → HalfOpen request)
        assert!(cb.allow_request()); // probe 2
        assert!(!cb.allow_request()); // rejected

        // Probe fails → re-opens, resets counters
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);

        tokio::time::sleep(Duration::from_millis(20)).await;

        // Fresh half-open window — probes available again
        assert!(cb.allow_request()); // probe 1
        assert!(cb.allow_request()); // probe 2
        assert!(!cb.allow_request()); // rejected again
    }

    // -----------------------------------------------------------------------
    // Success threshold
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn half_open_requires_multiple_successes() {
        // success_threshold=3: need 3 consecutive successes to close
        let cb = breaker_full(1, 10, 5, 3);
        cb.record_failure();
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert!(cb.allow_request()); // triggers half-open
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);

        // First two successes keep circuit half-open
        cb.record_success();
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
        cb.record_success();
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);

        // Third success meets threshold → closes
        cb.record_success();
        assert!(cb.is_closed());
    }

    #[tokio::test]
    async fn half_open_failure_resets_success_count() {
        // success_threshold=2
        let cb = breaker_full(1, 10, 5, 2);
        cb.record_failure();
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert!(cb.allow_request()); // half-open
        cb.record_success(); // 1 of 2
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);

        // Failure resets everything back to open
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);

        tokio::time::sleep(Duration::from_millis(20)).await;

        // New half-open window — success count starts from 0 again
        assert!(cb.allow_request());
        cb.record_success(); // 1 of 2
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
        cb.record_success(); // 2 of 2 → closed
        assert!(cb.is_closed());
    }

    #[tokio::test]
    async fn success_threshold_of_one_behaves_like_original() {
        // success_threshold=1 matches the pre-improvement behavior
        let cb = breaker_full(1, 10, 3, 1);
        cb.record_failure();
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert!(cb.allow_request());
        cb.record_success();
        assert!(cb.is_closed());
    }

    // -----------------------------------------------------------------------
    // on_state_change callback
    // -----------------------------------------------------------------------

    use std::sync::Mutex;

    /// Shared type alias for the callback-under-test's transition log.
    /// Declared here (rather than inline on `capture_transitions`) to
    /// keep `clippy::type_complexity` happy without an `#[allow]`.
    type TransitionLog = Arc<Mutex<Vec<(u8, u8)>>>;

    /// Helper — collect (old, new) transition pairs into a Vec for
    /// assertion. Uses a parking_lot-style std Mutex because the
    /// callback fires from both sync and tokio contexts in the tests.
    fn capture_transitions() -> (OnStateChange, TransitionLog) {
        let log: TransitionLog = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&log);
        let cb: OnStateChange = Arc::new(move |old, new| {
            log_clone.lock().unwrap().push((old, new));
        });
        (cb, log)
    }

    #[test]
    fn on_state_change_fires_on_closed_to_open() {
        let (cb_fn, log) = capture_transitions();
        let cb = breaker(1, 60_000).with_on_state_change(cb_fn);
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);
        let got = log.lock().unwrap().clone();
        assert_eq!(got, vec![(STATE_CLOSED, STATE_OPEN)]);
    }

    #[tokio::test]
    async fn on_state_change_fires_on_open_to_half_open() {
        let (cb_fn, log) = capture_transitions();
        let cb = breaker(1, 10).with_on_state_change(cb_fn);
        cb.record_failure();
        // Drain the Closed → Open event so the test assertion
        // targets only the recovery transition.
        log.lock().unwrap().clear();

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(cb.allow_request());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);

        let got = log.lock().unwrap().clone();
        assert_eq!(got, vec![(STATE_OPEN, STATE_HALF_OPEN)]);
    }

    #[tokio::test]
    async fn on_state_change_fires_on_half_open_to_closed() {
        let (cb_fn, log) = capture_transitions();
        let cb = breaker(1, 10).with_on_state_change(cb_fn);
        cb.record_failure();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(cb.allow_request()); // → HalfOpen
        log.lock().unwrap().clear();

        cb.record_success(); // success_threshold=1 → Closed
        assert!(cb.is_closed());
        let got = log.lock().unwrap().clone();
        assert_eq!(got, vec![(STATE_HALF_OPEN, STATE_CLOSED)]);
    }

    #[tokio::test]
    async fn on_state_change_fires_on_half_open_to_open() {
        let (cb_fn, log) = capture_transitions();
        let cb = breaker(1, 10).with_on_state_change(cb_fn);
        cb.record_failure();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(cb.allow_request()); // → HalfOpen
        log.lock().unwrap().clear();

        cb.record_failure(); // HalfOpen probe fails → Open
        assert_eq!(cb.state_value(), STATE_OPEN);
        let got = log.lock().unwrap().clone();
        assert_eq!(got, vec![(STATE_HALF_OPEN, STATE_OPEN)]);
    }

    #[tokio::test]
    async fn on_state_change_captures_full_recovery_cycle() {
        // Pins the event order a DLQ-drain observer sees across a
        // realistic outage + recovery: Closed → Open → HalfOpen →
        // Closed. The Open → HalfOpen event is the one that triggers
        // the drain, and the surrounding events are what operators
        // correlate in audit logs.
        let (cb_fn, log) = capture_transitions();
        let cb = breaker_full(1, 10, 3, 1).with_on_state_change(cb_fn);
        cb.record_failure();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(cb.allow_request());
        cb.record_success();

        let got = log.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![
                (STATE_CLOSED, STATE_OPEN),
                (STATE_OPEN, STATE_HALF_OPEN),
                (STATE_HALF_OPEN, STATE_CLOSED),
            ]
        );
    }

    #[test]
    fn on_state_change_is_none_by_default_and_costs_nothing() {
        // Without `with_on_state_change`, the callback is None and
        // state transitions still work. This is the zero-cost path.
        let cb = breaker(1, 1000);
        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);
        // If notify_state_change panicked on a None callback, this
        // would have unwound before we got here.
    }

    #[test]
    fn with_on_state_change_is_set_once_silently() {
        // OnceLock semantics: second call is a no-op, not a panic.
        // Mirrors how the HTTP publisher wires the drain hook during
        // construction and may double-call if a builder path is
        // refactored without realising.
        let (first_cb, first_log) = capture_transitions();
        let (second_cb, second_log) = capture_transitions();
        let cb = breaker(1, 60_000)
            .with_on_state_change(first_cb)
            .with_on_state_change(second_cb);

        cb.record_failure();
        assert_eq!(cb.state_value(), STATE_OPEN);

        // Only the first callback received the event; the second
        // was silently dropped.
        assert_eq!(first_log.lock().unwrap().len(), 1);
        assert_eq!(second_log.lock().unwrap().len(), 0);
    }

    #[test]
    fn on_state_change_does_not_fire_on_identical_state_writes() {
        // The callback fires only when the state actually changes:
        // `record_success` notifies only from the compare-exchange that
        // moves HalfOpen → Closed, and `trip()` only when the word it
        // replaced was not already Open. Pin this so a future refactor
        // that hoists the callback out of those guards does not spam
        // observers with false transitions.
        let (cb_fn, log) = capture_transitions();
        let cb = breaker(1, 60_000).with_on_state_change(cb_fn);

        // Two successes in the Closed state — no transition, callback
        // must not fire.
        cb.record_success();
        cb.record_success();
        assert!(cb.is_closed());
        assert_eq!(log.lock().unwrap().len(), 0);

        // A failure that lands while the circuit is already Open starts
        // a new Open window and reports `true`, but Open → Open is not
        // a transition.
        assert!(cb.record_failure());
        assert_eq!(*log.lock().unwrap(), vec![(STATE_CLOSED, STATE_OPEN)]);
        assert!(cb.record_failure(), "an Open → Open re-trip returns true");
        assert_eq!(cb.state_value(), STATE_OPEN);
        assert_eq!(*log.lock().unwrap(), vec![(STATE_CLOSED, STATE_OPEN)]);
    }

    // -----------------------------------------------------------------------
    // HalfOpen window accounting
    // -----------------------------------------------------------------------

    #[test]
    fn transition_request_holds_a_probe_slot_before_observers_run() {
        // The Open → HalfOpen observer runs after the transition, and
        // requests it makes must find the transitioning request's slot
        // already taken, so only `max - 1` more are admitted. This pins
        // what the observer sees once the transition is complete; it
        // does not exercise the race between publishing HalfOpen and
        // resetting the counters (the old code also passes it). That race
        // is covered by `observer_fires_once_per_transition_under_contention`
        // and the integration stress test.
        let cb = Arc::new(breaker_full(1, 0, 3, 2));
        let weak: Arc<OnceLock<std::sync::Weak<CircuitBreaker>>> = Arc::new(OnceLock::new());
        let admitted_in_observer = Arc::new(AtomicU32::new(0));
        let observer: OnStateChange = {
            let weak = Arc::clone(&weak);
            let admitted = Arc::clone(&admitted_in_observer);
            Arc::new(move |old, new| {
                if (old, new) != (STATE_OPEN, STATE_HALF_OPEN) {
                    return;
                }
                let cb = weak.get().and_then(std::sync::Weak::upgrade).unwrap();
                for _ in 0..10 {
                    if cb.allow_request() {
                        admitted.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        };
        let cb = Arc::new(Arc::into_inner(cb).unwrap().with_on_state_change(observer));
        weak.set(Arc::downgrade(&cb)).unwrap();

        cb.record_failure();
        assert!(cb.allow_request(), "the transitioning request is a probe");
        assert_eq!(admitted_in_observer.load(Ordering::SeqCst), 2);
        assert!(!cb.allow_request(), "window is full");
    }

    #[test]
    fn zero_probe_limit_still_admits_the_transition_probe() {
        // A limit of 0 would leave the circuit HalfOpen with no way to
        // probe, so it is treated as 1 (the old behavior: the
        // transitioning request was always admitted).
        let cb = breaker_full(1, 0, 0, 1);
        cb.record_failure();
        assert!(cb.allow_request());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
        assert!(!cb.allow_request());
        assert!(cb.record_success());
        assert!(cb.is_closed());
    }

    #[test]
    fn late_result_counts_only_if_the_circuit_is_half_open_when_it_lands() {
        // A probe's result applies to whatever window is current when it
        // lands. While the circuit is Open it counts toward no HalfOpen
        // window. Results carry no window identity, so one that lands
        // during a later HalfOpen window counts there.
        let cb = breaker_full(1, 0, 3, 2);
        cb.record_failure();
        assert!(cb.allow_request()); // probe A
        assert!(cb.allow_request()); // probe B
        assert!(cb.allow_request()); // probe C
        assert!(cb.record_failure()); // B fails → Open
        assert!(!cb.record_success()); // A lands while Open: not counted

        assert!(cb.allow_request()); // next window, probe D
        assert!(!cb.record_success(), "D is the first counted success");
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
        // C, admitted in the earlier window, lands now and counts here.
        assert!(cb.record_success());
        assert!(cb.is_closed());
    }

    #[test]
    fn close_and_trip_clear_window_counters() {
        let cb = breaker_full(1, 0, 2, 1);
        cb.record_failure();
        assert!(cb.allow_request());
        assert!(cb.allow_request());
        assert!(cb.record_success()); // → Closed
        let dbg = format!("{cb:?}");
        assert!(dbg.contains("half_open_probes: 0"), "{dbg}");
        assert!(dbg.contains("half_open_successes: 0"), "{dbg}");

        cb.record_failure(); // → Open
        assert!(cb.allow_request());
        assert!(cb.allow_request());
        assert!(cb.record_failure()); // → Open again
        let dbg = format!("{cb:?}");
        assert!(dbg.contains("half_open_probes: 0"), "{dbg}");
    }

    #[test]
    fn observer_fires_once_per_transition_under_contention() {
        // Many threads race through Open → HalfOpen; the DLQ drain hook
        // must see exactly one Open → HalfOpen event per window.
        let (cb_fn, log) = capture_transitions();
        let cb = Arc::new(breaker_full(1, 0, 4, 2).with_on_state_change(cb_fn));
        for _ in 0..50 {
            cb.record_failure();
            let barrier = Arc::new(std::sync::Barrier::new(16));
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    let cb = Arc::clone(&cb);
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        cb.allow_request()
                    })
                })
                .collect();
            let admitted = handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|ok| *ok)
                .count();
            assert_eq!(admitted, 4);
        }
        let got = log.lock().unwrap().clone();
        let to_half_open = got
            .iter()
            .filter(|t| **t == (STATE_OPEN, STATE_HALF_OPEN))
            .count();
        assert_eq!(to_half_open, 50, "{got:?}");
    }

    /// The three ways into a new Open window: a trip from Closed, a
    /// failed probe in HalfOpen, and a late failure that re-trips a
    /// circuit that is already Open.
    #[derive(Clone, Copy, Debug)]
    enum IntoOpen {
        FromClosed,
        FromHalfOpen,
        Retrip,
    }

    const INTO_OPEN: [IntoOpen; 3] = [
        IntoOpen::FromClosed,
        IntoOpen::FromHalfOpen,
        IntoOpen::Retrip,
    ];

    /// A zero-cooldown breaker one `record_failure` away from `path`.
    fn poised(path: IntoOpen) -> Arc<CircuitBreaker> {
        let cb = Arc::new(breaker_full(1, 0, 3, 2));
        match path {
            IntoOpen::FromClosed => assert_eq!(cb.state_value(), STATE_CLOSED),
            IntoOpen::FromHalfOpen => {
                assert!(cb.record_failure());
                assert!(cb.allow_request());
                assert_eq!(cb.state_value(), STATE_HALF_OPEN);
            }
            IntoOpen::Retrip => {
                assert!(cb.record_failure());
                assert_eq!(cb.state_value(), STATE_OPEN);
            }
        }
        cb
    }

    #[test]
    fn every_path_into_open_publishes_a_distinct_open_word() {
        // `allow_request` compare-exchanges the exact Open word whose
        // cooldown it checked, so two Open windows must never share a
        // word, whichever path opened them.
        let cb = breaker_full(1, 0, 3, 2);
        let mut words = Vec::new();
        let mut open_word = |cb: &CircuitBreaker| {
            let word = cb.cell.load(Ordering::SeqCst);
            assert_eq!(unpack_state(word), STATE_OPEN);
            assert_eq!(unpack_successes(word), 0);
            assert!(
                !words.contains(&word),
                "Open word {word:#x} repeats one of {words:x?}"
            );
            words.push(word);
        };

        assert!(cb.record_failure()); // Closed → Open
        open_word(&cb);
        assert!(cb.record_failure()); // Open → Open re-trip
        open_word(&cb);
        assert!(cb.allow_request()); // → HalfOpen
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
        assert!(cb.record_failure()); // HalfOpen → Open
        open_word(&cb);
        assert!(cb.record_failure()); // Open → Open re-trip, again
        open_word(&cb);
        assert!(cb.allow_request());
        assert!(!cb.record_success());
        assert!(cb.record_success()); // → Closed
        assert!(cb.is_closed());
        assert!(cb.record_failure()); // Closed → Open, a later cycle
        open_word(&cb);
    }

    #[test]
    fn open_is_never_visible_before_its_timestamp() {
        // Every path into a new Open window publishes the window and
        // writes its timestamp inside one `opened_at` critical section;
        // otherwise a request that sees the window can read the previous
        // window's (elapsed) timestamp and skip the cooldown. Holding the
        // lock here blocks the tripping thread before it publishes, so
        // the cell must not change until the lock is released.
        for path in INTO_OPEN {
            let cb = poised(path);
            let before = cb.cell.load(Ordering::SeqCst);
            let generation = cb.open_generation.load(Ordering::SeqCst);
            let guard = cb.opened_at.lock().unwrap();
            let tripper = {
                let cb = Arc::clone(&cb);
                std::thread::spawn(move || cb.record_failure())
            };
            // The tripper takes its generation just before it needs the
            // lock. Without this wait the check below could finish before
            // the thread is even scheduled, and prove nothing.
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while cb.open_generation.load(Ordering::SeqCst) == generation {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the tripping thread never reached the publish ({path:?})"
                );
                std::thread::yield_now();
            }
            let deadline = std::time::Instant::now() + Duration::from_millis(50);
            while std::time::Instant::now() < deadline {
                assert_eq!(
                    cb.cell.load(Ordering::SeqCst),
                    before,
                    "a new Open window was published before its timestamp ({path:?})"
                );
                std::thread::yield_now();
            }
            drop(guard);
            assert!(tripper.join().unwrap());
            let after = cb.cell.load(Ordering::SeqCst);
            assert_eq!(unpack_state(after), STATE_OPEN);
            assert_ne!(after, before, "{path:?}");
        }
    }

    #[test]
    fn open_windows_are_published_only_under_the_timestamp_lock() {
        // The cooldown is counted from the timestamp, so the timestamp
        // must not be older than the moment the window became visible: a
        // thread that stamped, stalled for a cooldown and only then
        // published would hand the next request an already-spent
        // cooldown. The publish therefore happens inside the `opened_at`
        // critical section. Here every write to the cell is such a
        // publish (late failures re-tripping an Open circuit), so the
        // cell must never change while this thread holds the lock.
        const TRIPPERS: usize = 4;
        let cb = Arc::new(breaker_full(1, 60_000, 3, 2));
        assert!(cb.record_failure());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let trippers: Vec<_> = (0..TRIPPERS)
            .map(|_| {
                let cb = Arc::clone(&cb);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        assert!(cb.record_failure());
                    }
                })
            })
            .collect();

        let mut moved_under_lock = 0usize;
        let mut windows_seen = 0usize;
        let mut last = cb.cell.load(Ordering::SeqCst);
        let deadline = std::time::Instant::now() + Duration::from_millis(300);
        while std::time::Instant::now() < deadline {
            let guard = cb.opened_at.lock().unwrap();
            let held = cb.cell.load(Ordering::SeqCst);
            for _ in 0..200 {
                std::hint::spin_loop();
                if cb.cell.load(Ordering::SeqCst) != held {
                    moved_under_lock += 1;
                    break;
                }
            }
            drop(guard);
            if held != last {
                windows_seen += 1;
                last = held;
            }
            std::thread::yield_now();
        }
        stop.store(true, Ordering::SeqCst);
        for tripper in trippers {
            tripper.join().unwrap();
        }
        assert!(windows_seen > 0, "the trippers never published a window");
        assert_eq!(
            moved_under_lock, 0,
            "an Open window was published outside the timestamp lock \
             ({windows_seen} windows seen)"
        );
    }

    #[test]
    fn stale_cooldown_check_cannot_skip_a_reopened_windows_cooldown() {
        // Each round opens the circuit with its cooldown already elapsed
        // (backdated), so exactly one Open → HalfOpen transition is owed.
        // Every admitted racer fails, which reopens the circuit with a
        // fresh timestamp and a cooldown far longer than the round. A
        // racer that checked the elapsed cooldown before the reopen must
        // not then move the new window to HalfOpen, so a second
        // transition in the same round is a skipped cooldown, and a
        // round with none means the owed transition was lost.
        const RACERS: usize = 16;
        const ROUNDS: usize = 2000;
        let cooldown = Duration::from_secs(5);

        let to_half_open = Arc::new(AtomicU32::new(0));
        let observer: OnStateChange = {
            let count = Arc::clone(&to_half_open);
            Arc::new(move |old, new| {
                if (old, new) == (STATE_OPEN, STATE_HALF_OPEN) {
                    count.fetch_add(1, Ordering::SeqCst);
                }
            })
        };
        let cb =
            Arc::new(CircuitBreaker::new(1, cooldown, COUNT_MAX, 2).with_on_state_change(observer));
        let start = Arc::new(std::sync::Barrier::new(RACERS + 1));
        let done = Arc::new(std::sync::Barrier::new(RACERS + 1));
        let racers: Vec<_> = (0..RACERS)
            .map(|_| {
                let cb = Arc::clone(&cb);
                let start = Arc::clone(&start);
                let done = Arc::clone(&done);
                std::thread::spawn(move || {
                    for _ in 0..ROUNDS {
                        start.wait();
                        if cb.allow_request() {
                            cb.record_failure();
                        }
                        done.wait();
                    }
                })
            })
            .collect();

        // Tallied and asserted after the racers are joined, so a failure
        // reports how often it happens instead of leaving them parked on
        // a barrier.
        let mut skipped = 0usize;
        let mut missed = 0usize;
        for _ in 0..ROUNDS {
            cb.record_failure();
            assert_eq!(cb.state_value(), STATE_OPEN);
            *cb.opened_at.lock().unwrap() = Some(
                Instant::now()
                    .checked_sub(cooldown * 2)
                    .expect("monotonic clock has run longer than the backdate"),
            );
            to_half_open.store(0, Ordering::SeqCst);
            start.wait();
            done.wait();
            match to_half_open.load(Ordering::SeqCst) {
                0 => missed += 1,
                1 => {}
                _ => skipped += 1,
            }
        }
        for racer in racers {
            racer.join().unwrap();
        }
        assert_eq!(
            (skipped, missed),
            (0, 0),
            "of {ROUNDS} rounds, {skipped} skipped a cooldown (more than one \
             Open → HalfOpen) and {missed} never left Open; each owes exactly one"
        );
    }
}

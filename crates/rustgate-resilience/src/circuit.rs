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
//! # Half-Open probe limiting
//!
//! At most `max_half_open_probes` probes are in flight at once.
//! Additional requests are rejected while every slot is taken, preventing
//! a thundering herd against a recovering endpoint.
//!
//! A request admitted in HalfOpen holds a probe slot until its result
//! reaches the breaker. The way to admit one is
//! [`CircuitBreaker::try_acquire`], which returns a [`ProbePermit`]:
//! - [`ProbePermit::success`] counts the success and frees the slot (or
//!   closes the circuit), so a `success_threshold` above
//!   `max_half_open_probes` is reachable: the probes run in turn.
//! - [`ProbePermit::failure`] reopens the circuit.
//! - [`ProbePermit::release`] frees the slot when the request ended with
//!   no verdict on the endpoint's health (cancelled, never sent, or an
//!   answer that counts as neither success nor failure). Dropping an
//!   unreported permit does the same, so an early return or a cancelled
//!   future cannot leave a slot taken.
//!
//! A permit's result applies only to the HalfOpen episode that admitted
//! it, and frees a slot only in the window that admitted it; see
//! [`ProbePermit`].
//!
//! The bool API, [`CircuitBreaker::allow_request`] with
//! [`CircuitBreaker::record_success`], [`CircuitBreaker::record_failure`]
//! and [`CircuitBreaker::release_probe`], admits and counts the same way
//! but leaves reporting to the caller and carries no window identity
//! (see "What the limit counts" below). Use it for results with no
//! admission behind them.
//!
//! [`CircuitBreaker::would_allow`] answers "would a request be admitted
//! now?" without taking a slot. Use it for availability checks; a caller
//! that calls `allow_request` only to look takes a slot it never returns.
//!
//! # A HalfOpen circuit cannot get stuck
//!
//! Slots that are never handed back (a bool-API caller that drops its
//! request without reporting, or a permit held by a request that never
//! finishes) are written off when the probe window expires: if
//! every slot is taken and a full `cooldown` has passed since the window
//! started, the next request starts a fresh window and is admitted as
//! its first probe. The circuit stays HalfOpen, observers are not
//! notified, and the successes recorded so far are kept (no failure has
//! been seen since the circuit went HalfOpen, or it would be Open). The
//! written-off probes' results still count when they arrive (a slow
//! endpoint can still close or reopen the circuit), but their permits
//! free no slot in the restarted window. So callers that never report
//! can delay recovery by one cooldown per window, never forever. With a
//! zero cooldown a full window expires at once, so the probe limit does
//! not bind.
//!
//! That bound is for slots abandoned now and then. A caller that, on
//! every request, calls `allow_request` once to look and again to send
//! takes each fresh window's first slot with its look; with a limit of
//! one, every send is then refused and the circuit never closes. Look
//! with [`CircuitBreaker::would_allow`] instead.
//!
//! # What the limit counts
//!
//! For permits the limit is exact: a permit frees a slot only in the
//! window that admitted it, so a probe that outlives its window cannot
//! free the slot a newer probe holds. Its success or failure still
//! counts, for as long as its HalfOpen episode lasts; after the episode
//! has ended it changes nothing. Probes written off by an expired window
//! may still be running, so in the worst case `max_half_open_probes` new
//! probes start per cooldown.
//!
//! Results through the bool API carry no window identity. A success,
//! failure or release applies to whatever state the circuit is in when
//! it lands, so one that belongs to a request admitted earlier (while
//! the circuit was Closed, in a HalfOpen window that has since reopened,
//! or in a window that has expired) counts in the current HalfOpen
//! window and can free a slot there that its own request never held.
//!
//! A window's age runs from when it started, not from its last result.
//! So when the HalfOpen phase outlasts a cooldown (a `success_threshold`
//! well above the limit, with slow probes), a full window can be
//! restarted while its probes are still running and about to report.
//! Their permits free no slot in the new window, but they are still in
//! flight beside its probes. Through the bool API their results also
//! free slots in the new window, so more probes than the limit can be
//! admitted until the circuit closes.

use std::fmt;
use std::sync::OnceLock;
use std::time::Duration;

use crate::sync::{AtomicU32, AtomicU64, Instant, Mutex, MutexGuard, Ordering};

/// Circuit breaker states represented as atomic values.
pub const STATE_CLOSED: u8 = 0;
pub const STATE_OPEN: u8 = 1;
pub const STATE_HALF_OPEN: u8 = 2;

rustgate_core::on_callback!(
    /// Callback fired on every state transition.
    ///
    /// Receives `(old_state, new_state)` using the `STATE_*` numeric
    /// constants (0=Closed, 1=Open, 2=HalfOpen). Invoked synchronously from
    /// inside a breaker call, and not always the call that made the
    /// transition (see below), so implementations MUST NOT block on locks
    /// held by any caller of `record_success` / `record_failure` /
    /// `allow_request` on this breaker. Dispatch heavy work via `tokio::spawn` or the
    /// workspace's `spawn_background` helper inside the callback body.
    ///
    /// Transitions are reported one at a time, in the order they
    /// happened: each one starts in the state the previous one ended in.
    /// A transition made while another thread is reporting is queued and
    /// reported by that thread after the earlier ones, so the callback
    /// may run on a different thread from the one that made the
    /// transition, and may run after the call that made it has
    /// returned. It runs with no breaker lock held, so it may call back
    /// into the breaker.
    ///
    /// A callback that panics loses its own report. Reports other
    /// threads queued while it ran are not lost, but they wait until the
    /// next transition is reported.
    ///
    /// The primary use case is letting downstream crates react to
    /// `Open → HalfOpen` (target recovered, kick off a DLQ drain) without
    /// polling. Other transitions may be observed for metrics or audit.
    pub OnStateChange,
    u8,
    u8
);

// The state, both HalfOpen counters and the identity of the current
// window share one atomic word, so that a transition and the counter
// reset it implies happen in a single atomic step. With separate
// atomics, the thread that moved Open → HalfOpen reset the probe counter
// *after* publishing the new state, which erased slots already claimed
// by racing requests and admitted more probes than the limit.
//
// Layout: bits 0-1 state, bits 2-13 probe slots held in the current
// HalfOpen window, bits 14-25 successes since the circuit went HalfOpen,
// bits 26-35 the HalfOpen window's number within its episode, bits 36-63
// the epoch. All zero while Closed; while Open only the epoch is set.
//
// The epoch changes only when the circuit opens: each Open window (a
// trip, a re-trip, a failed probe) takes a fresh one from
// `next_epoch`, and the HalfOpen episode that follows keeps it until the
// circuit closes or reopens. The window number starts at zero when the
// episode starts and goes up by one each time a full window expires and
// is restarted. They do separate jobs:
// - Without the epoch every Open window would be the same word, so a
//   request that checked one window's cooldown could still win its
//   compare-exchange after the circuit had gone HalfOpen and reopened,
//   skipping the new window's cooldown.
// - A [`ProbePermit`] remembers both. Its success or failure counts
//   whenever its epoch is current, however long the request ran: a probe
//   that outlives its window still settles the episode, so a slow
//   endpoint can close or reopen the circuit. Its slot, though, belongs
//   to its window: a success or release frees a slot only in that
//   window, so a written-off probe cannot free the slot a newer probe
//   holds, and the in-flight limit stays exact for permits. The one
//   exception is the window number wrapping (10 bits): a permit still
//   held 1024 restarts later (1024 cooldowns, 8.5 hours at the 30 s
//   default) names the current window again, so each such permit frees a
//   slot it does not hold, up to `max_half_open_probes` extra probes.
//
// The bool API (`allow_request`, `record_*`, `release_probe`) ignores
// both: it compare-exchanges whole words, so it takes, frees and counts
// in whichever window holds the word at the exchange.
const STATE_BITS: u32 = 2;
const COUNT_BITS: u32 = 12;
const WINDOW_BITS: u32 = 10;
const STATE_MASK: u64 = (1 << STATE_BITS) - 1;
const PROBES_SHIFT: u32 = STATE_BITS;
const SUCCESSES_SHIFT: u32 = PROBES_SHIFT + COUNT_BITS;
const WINDOW_SHIFT: u32 = SUCCESSES_SHIFT + COUNT_BITS;
const EPOCH_SHIFT: u32 = WINDOW_SHIFT + WINDOW_BITS;
const COUNT_MAX: u32 = (1 << COUNT_BITS) - 1;
const COUNT_MASK: u64 = COUNT_MAX as u64;
const WINDOW_MASK: u32 = (1 << WINDOW_BITS) - 1;
/// Epochs are 28 bits and wrap.
const EPOCH_MASK: u32 = (1 << (64 - EPOCH_SHIFT)) - 1;

/// The word of a Closed circuit.
const CLOSED_WORD: u64 = 0;

/// Pack a state, its epoch and window number, and its HalfOpen counters
/// into one word.
const fn pack(state: u8, epoch: u32, window: u32, probes: u32, successes: u32) -> u64 {
    (state as u64 & STATE_MASK)
        | ((probes as u64 & COUNT_MASK) << PROBES_SHIFT)
        | ((successes as u64 & COUNT_MASK) << SUCCESSES_SHIFT)
        | (((window & WINDOW_MASK) as u64) << WINDOW_SHIFT)
        | (((epoch & EPOCH_MASK) as u64) << EPOCH_SHIFT)
}

/// The state (`STATE_*`) held in a packed word.
const fn unpack_state(word: u64) -> u8 {
    (word & STATE_MASK) as u8
}

/// Probe slots held in the current HalfOpen window.
const fn unpack_probes(word: u64) -> u32 {
    ((word >> PROBES_SHIFT) & COUNT_MASK) as u32
}

/// Successes recorded since the circuit went HalfOpen.
const fn unpack_successes(word: u64) -> u32 {
    ((word >> SUCCESSES_SHIFT) & COUNT_MASK) as u32
}

/// The current HalfOpen window's number within its episode.
const fn unpack_window(word: u64) -> u32 {
    ((word >> WINDOW_SHIFT) as u32) & WINDOW_MASK
}

/// Epoch of the current Open window or HalfOpen episode.
const fn unpack_epoch(word: u64) -> u32 {
    (word >> EPOCH_SHIFT) as u32
}

/// The same HalfOpen word with its counters replaced.
const fn with_counts(word: u64, probes: u32, successes: u32) -> u64 {
    pack(
        STATE_HALF_OPEN,
        unpack_epoch(word),
        unpack_window(word),
        probes,
        successes,
    )
}

/// The same HalfOpen word with its probe count replaced.
const fn with_probes(word: u64, probes: u32) -> u64 {
    with_counts(word, probes, unpack_successes(word))
}

/// What a result may touch: everything (the bool API), or only the
/// episode and window a [`ProbePermit`] was admitted in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// A bool-API result: whatever window is current.
    Any,
    /// A permit admitted in HalfOpen episode `epoch`, window `window`.
    Permit { epoch: u32, window: u32 },
}

impl Scope {
    /// Whether a result in this scope counts against `cell`: the circuit
    /// is HalfOpen and, for a permit, still in the permit's episode.
    fn counts_in(self, cell: u64) -> bool {
        unpack_state(cell) == STATE_HALF_OPEN
            && match self {
                Self::Any => true,
                Self::Permit { epoch, .. } => unpack_epoch(cell) == epoch,
            }
    }

    /// Whether a result in this scope owns a slot in `cell`'s window,
    /// so its end frees one: for a permit, only in its own window.
    fn holds_slot_in(self, cell: u64) -> bool {
        self.counts_in(cell)
            && match self {
                Self::Any => true,
                Self::Permit { window, .. } => unpack_window(cell) == window,
            }
    }
}

/// Per-target circuit breaker.
///
/// The state and the HalfOpen probe and success counters live in one
/// atomic word, so the common paths of `allow_request` (a Closed
/// circuit, or a HalfOpen one with a free probe slot), `record_success`
/// and `release_probe` take no lock, and every transition resets the
/// counters in the same compare-exchange that publishes the new state.
///
/// Every window that is timed, an Open window or a HalfOpen probe
/// window, is published and then timestamped inside one
/// `window_started_at` critical section, and every check of a window's
/// age reads the timestamp under the same lock. A thread that observes
/// a window therefore reads that window's timestamp (or a later one),
/// never an earlier one, and the age is counted from a moment at or
/// after the window became visible. Each Open window also carries its
/// own epoch, so a cooldown check made against one window cannot move a
/// later window to HalfOpen.
pub struct CircuitBreaker {
    /// State, HalfOpen probe and success counters, and the epoch and
    /// window number of the current Open window or HalfOpen episode; see
    /// `pack`. All zero while Closed.
    cell: AtomicU64,
    /// Source of epochs; see `next_epoch`.
    epochs: AtomicU32,
    consecutive_failures: AtomicU32,
    threshold: u32,
    cooldown: Duration,
    /// When the current Open window or HalfOpen probe window started.
    /// Meaningless while Closed. The lock is also held while a new
    /// window is published; see `publish_open` and `start_probe_window`.
    window_started_at: Mutex<Option<Instant>>,
    /// Maximum probes in flight in HalfOpen before further requests are
    /// rejected.
    max_half_open_probes: u32,
    /// Successful probes needed to transition HalfOpen → Closed.
    success_threshold: u32,
    /// Optional callback fired on every state transition.
    ///
    /// Set once at construction time via
    /// [`CircuitBreaker::with_on_state_change`].
    on_state_change: OnceLock<OnStateChange>,
    /// Sequence number of the next state transition. Taken while the
    /// `window_started_at` lock is held, by the thread that made the
    /// transition, so the numbers follow the order the transitions
    /// happened in.
    next_transition: AtomicU64,
    /// Transitions waiting to be reported to `on_state_change`, so that
    /// observers see them in order; see `notify_state_change`.
    notifications: Mutex<Notifications>,
}

/// Transitions waiting to be reported to observers, in sequence order.
#[derive(Default)]
struct Notifications {
    /// Sequence number of the next transition to report.
    next: u64,
    /// Transitions that happened, keyed by sequence number, not yet
    /// reported because an earlier one has not been.
    pending: std::collections::BTreeMap<u64, (u8, u8)>,
    /// Whether a thread is reporting transitions right now.
    delivering: bool,
}

/// Clears `Notifications::delivering` if an observer panics while
/// `notify_state_change` is delivering. The queue lock is not held while
/// observers run, so taking it here cannot deadlock.
///
/// A transition can also be reported while the thread is already
/// unwinding, from a `Drop` impl that records a failed request. Then
/// `std::thread::panicking()` is true on the normal return too, when
/// the queue lock is still held and another thread may already be
/// delivering, so the guard acts only on a panic that started after it
/// was created.
struct DeliveringGuard<'a> {
    breaker: &'a CircuitBreaker,
    already_panicking: bool,
}

impl<'a> DeliveringGuard<'a> {
    /// Guard a delivery, noting whether the thread is already unwinding.
    fn new(breaker: &'a CircuitBreaker) -> Self {
        Self {
            breaker,
            already_panicking: std::thread::panicking(),
        }
    }
}

impl Drop for DeliveringGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() && !self.already_panicking {
            self.breaker.lock_notifications().delivering = false;
        }
    }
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
        // The counters are zero while Open; report them only for a
        // HalfOpen window.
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
    /// that could never probe would never recover. `success_threshold`
    /// may exceed `max_half_open_probes`: each success frees its slot
    /// for the next probe.
    ///
    /// `cooldown` is also how long a full HalfOpen probe window lasts
    /// before unreported probes are written off; see the module docs.
    pub fn new(
        threshold: u32,
        cooldown: Duration,
        max_half_open_probes: u32,
        success_threshold: u32,
    ) -> Self {
        Self {
            cell: AtomicU64::new(CLOSED_WORD),
            epochs: AtomicU32::new(0),
            consecutive_failures: AtomicU32::new(0),
            threshold,
            cooldown,
            window_started_at: Mutex::new(None),
            // The counters hold 12 bits; a limit above 4,095 probes in
            // flight or successes to close is not a limit in practice.
            max_half_open_probes: max_half_open_probes.clamp(1, COUNT_MAX),
            success_threshold: success_threshold.min(COUNT_MAX),
            on_state_change: OnceLock::new(),
            next_transition: AtomicU64::new(0),
            notifications: Mutex::new(Notifications::default()),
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
    /// react to recovery transitions without polling. Transitions are
    /// reported in the order they happened, so the callback may run
    /// on another thread that is reporting an earlier transition, and
    /// after the call that made the transition has returned; see
    /// `notify_state_change`. Keep the body short — dispatch heavy
    /// work via `tokio::spawn` from inside the callback body.
    #[must_use]
    pub fn with_on_state_change(self, cb: OnStateChange) -> Self {
        let _ = self.on_state_change.set(cb);
        self
    }

    /// Take the sequence number for a transition. Call it with the
    /// `window_started_at` lock held, right after the transition is
    /// published, and pass the number to `notify_state_change`.
    fn take_transition(&self) -> u64 {
        self.next_transition.fetch_add(1, Ordering::Relaxed)
    }

    /// Report transition `seq` (`old` → `new`) to the on-state-change
    /// callback, after every earlier transition.
    ///
    /// Transitions happen under the `window_started_at` lock, but
    /// observers run after it is released, so two transitions made in
    /// quick succession by different threads could otherwise reach the
    /// observer in the wrong order: an Open → HalfOpen report arriving
    /// after the HalfOpen → Closed that followed it would leave a gauge
    /// reading half-open on a closed circuit. Each transition is queued
    /// under its sequence number, and whichever thread finds no report in
    /// progress delivers queued transitions in order until it reaches
    /// one that is not queued yet; the thread that made that one
    /// delivers it and the rest when it gets here. The callback runs
    /// without any lock held, so an observer may call back into the
    /// breaker.
    fn notify_state_change(&self, seq: u64, old: u8, new: u8) {
        let mut queue = self.lock_notifications();
        let _ = queue.pending.insert(seq, (old, new));
        if queue.delivering {
            return;
        }
        queue.delivering = true;
        // Clears `delivering` if a callback panics, so a panicking
        // observer loses its own report but does not stop later ones.
        // Reports queued by other threads while it ran stay queued until
        // the next transition delivers them.
        let _unwinding = DeliveringGuard::new(self);
        loop {
            let expected = queue.next;
            let Some((old, new)) = queue.pending.remove(&expected) else {
                // Cleared under the same lock as the check, so a report
                // queued after it finds no delivery in progress and
                // delivers itself.
                queue.delivering = false;
                return;
            };
            queue.next = expected.wrapping_add(1);
            drop(queue);
            if let Some(cb) = self.on_state_change.get() {
                cb(old, new);
            }
            queue = self.lock_notifications();
        }
    }

    /// Lock the notification queue. Nothing panics while it is held, so
    /// poisoning would only come from a panicking observer, which runs
    /// unlocked; recover the queue either way.
    fn lock_notifications(&self) -> MutexGuard<'_, Notifications> {
        self.notifications
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns `true` if the request should be allowed through.
    ///
    /// - **Closed**: always allows.
    /// - **Open**: checks if cooldown has elapsed; if so, transitions to
    ///   HalfOpen and allows this request as the first probe.
    /// - **HalfOpen**: allows the request as a probe while fewer than
    ///   `max_half_open_probes` are in flight, and rejects further
    ///   requests until a slot is free. If every slot is still taken a
    ///   full cooldown after the probe window started, the probes that
    ///   hold them are written off: the request starts a fresh window
    ///   and is allowed as its first probe (see the module docs).
    ///
    /// A request allowed while the circuit is HalfOpen holds a probe
    /// slot. Its caller must end it with exactly one of
    /// [`record_success`](Self::record_success),
    /// [`record_failure`](Self::record_failure) or
    /// [`release_probe`](Self::release_probe); a slot that is never
    /// handed back stays taken until the window expires. A request
    /// allowed while Closed ends with the same calls, but these results
    /// carry no window identity: if the circuit has gone HalfOpen by
    /// then, its success or release frees a slot it never held (see "What
    /// the limit counts" in the module docs). To ask without taking a slot,
    /// use [`would_allow`](Self::would_allow).
    ///
    /// Prefer [`try_acquire`](Self::try_acquire): its permit reports at
    /// most once, releases itself when dropped, and counts only in its
    /// own episode.
    pub fn allow_request(&self) -> bool {
        self.admit().is_some()
    }

    /// Admit one request and return a [`ProbePermit`] for it, or `None`
    /// if the circuit refuses it. Admits exactly as
    /// [`allow_request`](Self::allow_request) does.
    ///
    /// The permit is how the request's result reaches the breaker:
    /// [`ProbePermit::success`] or [`ProbePermit::failure`] for a
    /// verdict on the endpoint's health, [`ProbePermit::release`] for an
    /// end with no verdict. Each consumes the permit, so a request
    /// reports at most once, and dropping the permit unreported (an
    /// early return, `?`, a cancelled future, a panic) releases it, so a
    /// probe slot is never left taken by a caller that forgot.
    ///
    /// A permit's result applies only to the episode that admitted it;
    /// see [`ProbePermit`]. Prefer this to the bool API wherever the
    /// admission and the result are in one scope.
    pub fn try_acquire(&self) -> Option<ProbePermit<'_>> {
        self.admit().map(|admitted| ProbePermit {
            breaker: self,
            admitted,
            reported: false,
        })
    }

    /// The admission behind `allow_request` and `try_acquire`.
    fn admit(&self) -> Option<Admitted> {
        let mut cell = self.cell.load(Ordering::Acquire);
        loop {
            match unpack_state(cell) {
                STATE_CLOSED => return Some(Admitted::Closed),
                STATE_HALF_OPEN if unpack_probes(cell) < self.max_half_open_probes => {
                    // A slot is free: take it. The exchange is against
                    // the whole word, epoch and window included, so the
                    // slot is taken in exactly the window this word
                    // belongs to, and the permit names that window.
                    let next = with_probes(cell, unpack_probes(cell) + 1);
                    match self.cell.compare_exchange_weak(
                        cell,
                        next,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            return Some(Admitted::Probe {
                                epoch: unpack_epoch(cell),
                                window: unpack_window(cell),
                            });
                        }
                        // Lost a race (or a spurious failure): re-evaluate
                        // against whatever state the circuit is in now.
                        Err(current) => cell = current,
                    }
                }
                // Open, or HalfOpen with every slot taken: only a new
                // probe window can admit this request.
                STATE_OPEN | STATE_HALF_OPEN => match self.start_probe_window(cell) {
                    Ok(started) => {
                        return started.map(|(epoch, window)| Admitted::Probe { epoch, window });
                    }
                    Err(current) => cell = current,
                },
                _ => return None,
            }
        }
    }

    /// Returns `true` if [`allow_request`](Self::allow_request) would
    /// allow a request right now, without admitting one.
    ///
    /// - **Closed**: `true`.
    /// - **Open**: `true` once the cooldown has elapsed.
    /// - **HalfOpen**: `true` if a probe slot is free, or if the window
    ///   is full but a cooldown old (the next request restarts it).
    ///
    /// Never changes the breaker: no slot is taken, no transition is
    /// made and no observer is notified. Use it for availability checks
    /// (peer selection, health endpoints) and call `allow_request` only
    /// for a request that will actually be sent and reported. The answer
    /// is a snapshot: another request may take the slot first, so
    /// `allow_request` can still refuse.
    pub fn would_allow(&self) -> bool {
        let cell = self.cell.load(Ordering::Acquire);
        match unpack_state(cell) {
            STATE_CLOSED => true,
            STATE_HALF_OPEN if unpack_probes(cell) < self.max_half_open_probes => true,
            STATE_OPEN | STATE_HALF_OPEN => {
                Self::cooldown_elapsed(*self.lock_window_start(), self.cooldown)
            }
            _ => false,
        }
    }

    /// Record a successful request.
    ///
    /// In Closed state, resets the failure counter. In HalfOpen state,
    /// increments the success counter and closes the circuit once the
    /// `success_threshold` is reached; a success that does not close the
    /// circuit frees one probe slot, so the next probe can be admitted.
    /// In Open state the success is not counted.
    ///
    /// Returns `true` if the circuit recovered (HalfOpen → Closed).
    pub fn record_success(&self) -> bool {
        self.consecutive_failures.store(0, Ordering::Release);
        self.count_probe_success(Scope::Any)
    }

    /// Count a success if the circuit is HalfOpen (in the permit's
    /// episode, for a permit). A success that does not close the
    /// circuit frees the slot its request holds, if it still holds one.
    /// Returns `true` if it closed the circuit.
    fn count_probe_success(&self, scope: Scope) -> bool {
        let mut cell = self.cell.load(Ordering::Acquire);
        loop {
            // A success reported while Open (a request admitted before
            // the circuit tripped) has nothing to count: the next
            // HalfOpen window starts from zero regardless. A permit's
            // success counts only in its own episode.
            if !scope.counts_in(cell) {
                return false;
            }
            let count = unpack_successes(cell).saturating_add(1).min(COUNT_MAX);
            let closing = count >= self.success_threshold;
            let next = if closing {
                CLOSED_WORD
            } else {
                // The probe is over: hand its slot back. A permit from a
                // window that has since been restarted holds no slot in
                // this one (it was written off), so it frees none.
                // Saturating, because a bool-API success from a request
                // admitted before this window may find none taken.
                let probes = if scope.holds_slot_in(cell) {
                    unpack_probes(cell).saturating_sub(1)
                } else {
                    unpack_probes(cell)
                };
                with_counts(cell, probes, count)
            };
            if !closing {
                match self.cell.compare_exchange_weak(
                    cell,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return false,
                    Err(current) => cell = current,
                }
                continue;
            }
            // Closing is a transition, so like every other one it is
            // published under the window lock, which numbers it for
            // `notify_state_change`.
            let closed = {
                let _window = self.lock_window_start();
                self.cell
                    .compare_exchange(cell, next, Ordering::AcqRel, Ordering::Acquire)
                    .map(|_| {
                        // The Closed period that starts here counts
                        // failures from zero, whichever path reported
                        // this success. Only on success: a failed
                        // exchange must not erase a count it does not
                        // own.
                        self.consecutive_failures.store(0, Ordering::Release);
                        self.take_transition()
                    })
            };
            match closed {
                Ok(seq) => {
                    // Report before logging: a sequence number that is
                    // taken but never reported (a panicking tracing
                    // layer) would hold back every later report.
                    self.notify_state_change(seq, STATE_HALF_OPEN, STATE_CLOSED);
                    tracing::info!("circuit breaker recovered to closed");
                    return true;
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
        if self.reopen_probe_window(Scope::Any) {
            return true;
        }

        let prev = self.consecutive_failures.fetch_add(1, Ordering::AcqRel);
        let new_count = prev + 1;

        if new_count >= self.threshold {
            self.trip();
            return true;
        }
        false
    }

    /// Report that an allowed request ended with no verdict on the
    /// endpoint's health: neither a success nor a failure.
    ///
    /// For example the request was cancelled or never sent, or the
    /// answer says nothing about whether the endpoint is healthy (an
    /// HTTP 4xx, say). In HalfOpen state this frees one probe slot, never
    /// taking the count below zero, and leaves the success count alone;
    /// in Closed and Open states it does nothing. It never changes the
    /// state and never notifies observers.
    ///
    /// Call it once, instead of `record_success` / `record_failure`, for
    /// a request that `allow_request` admitted. Like every result, a
    /// release carries no window identity: one from a request admitted
    /// before the current HalfOpen window frees a slot in the current
    /// one (see the module docs).
    pub fn release_probe(&self) {
        self.free_probe_slot(Scope::Any);
    }

    /// Reopen the circuit because a probe failed, if it is HalfOpen (in
    /// the permit's episode, for a permit). Returns `true` if this call
    /// reopened it; `false` if the circuit was not in that episode, in
    /// which case nothing changed.
    fn reopen_probe_window(&self, scope: Scope) -> bool {
        let mut cell = self.cell.load(Ordering::Acquire);
        while scope.counts_in(cell) {
            // HalfOpen probe failed — immediately re-open.
            match self.publish_open(Some(cell)) {
                Ok((_, seq)) => {
                    if let Some(seq) = seq {
                        self.notify_state_change(seq, STATE_HALF_OPEN, STATE_OPEN);
                    }
                    tracing::warn!("circuit breaker tripped to open");
                    return true;
                }
                // Another probe took a slot or reported a result first.
                // If the circuit is still in the episode, retry.
                Err(current) => cell = current,
            }
        }
        false
    }

    /// Free one probe slot in the current HalfOpen window (for a
    /// permit, only in its own window), never taking the count below
    /// zero.
    fn free_probe_slot(&self, scope: Scope) {
        let mut cell = self.cell.load(Ordering::Acquire);
        loop {
            let probes = unpack_probes(cell);
            if !scope.holds_slot_in(cell) || probes == 0 {
                return;
            }
            let next = with_probes(cell, probes - 1);
            match self
                .cell
                .compare_exchange_weak(cell, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(current) => cell = current,
            }
        }
    }

    /// A success for a permit admitted while the circuit was Closed. It
    /// resets the failure count if the circuit is still Closed, and is
    /// ignored otherwise: it says nothing about a probe window it did
    /// not belong to.
    fn closed_success(&self) {
        if unpack_state(self.cell.load(Ordering::Acquire)) == STATE_CLOSED {
            self.consecutive_failures.store(0, Ordering::Release);
        }
    }

    /// A failure for a permit admitted while the circuit was Closed.
    /// Counted only if the circuit is still Closed; it trips the circuit
    /// at `threshold`, and only from Closed, so it never restarts an
    /// Open window's cooldown or reopens a probe window. Returns `true`
    /// if it tripped the circuit.
    fn closed_failure(&self) -> bool {
        if unpack_state(self.cell.load(Ordering::Acquire)) != STATE_CLOSED {
            return false;
        }
        let count = self
            .consecutive_failures
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        if count < self.threshold {
            return false;
        }
        match self.publish_open(Some(CLOSED_WORD)) {
            Ok((_, seq)) => {
                if let Some(seq) = seq {
                    self.notify_state_change(seq, STATE_CLOSED, STATE_OPEN);
                }
                tracing::warn!("circuit breaker tripped to open");
                true
            }
            // Another failure tripped it first, or it is no longer
            // Closed: this one has nothing left to do.
            Err(_) => false,
        }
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
        // With no expected word the publish is a swap and cannot fail.
        let (prev, seq) = self.publish_open(None).unwrap_or_else(|prev| (prev, None));
        if let Some(seq) = seq {
            self.notify_state_change(seq, unpack_state(prev), STATE_OPEN);
            tracing::warn!("circuit breaker tripped to open");
        }
    }

    /// Start a HalfOpen probe window from `cell`, an Open word or a
    /// HalfOpen word with every slot taken, if a cooldown has passed
    /// since the window it describes started.
    ///
    /// `Ok(Some((epoch, window)))`: the window started, and the caller
    /// holds its first probe slot. `Ok(None)`: the current window is not
    /// a cooldown old yet. `Err(current)`: the cell no longer holds
    /// `cell`; the caller re-evaluates against `current`.
    ///
    /// From Open this is the Open → HalfOpen transition. From a full
    /// HalfOpen window it is a restart: the probes holding the slots
    /// are written off and the window's clock starts again, but the
    /// state does not change, so nobody is notified, and the successes
    /// recorded so far are kept.
    ///
    /// Everything that depends on the window's age happens in one
    /// `window_started_at` critical section: the cell is re-read, the
    /// age is checked, the new window is published and then timestamped.
    /// Every window start takes the same lock, so while it is held the
    /// timestamp is that of the window the cell shows, so a full window
    /// that closed, reopened and filled up again cannot be mistaken for
    /// the one whose age was checked (the epoch and window number in the
    /// word rule that out as well). Re-reading the cell first also means
    /// a request is refused only when the window it loaded is still
    /// current and still too young, never because a racing request has
    /// just started the next one.
    fn start_probe_window(&self, cell: u64) -> Result<Option<(u32, u32)>, u64> {
        let from_open = unpack_state(cell) == STATE_OPEN;
        // A fresh window with this request already holding its first
        // probe slot. Because the reset and the slot are part of the
        // same word that publishes the window, no racing request can
        // claim a slot in it before the reset, and the request that
        // starts the window counts against the limit like any other
        // probe.
        //
        // The episode keeps the Open window's epoch, which no earlier
        // episode had. A restart stays in the episode (the results of
        // the probes it writes off still count) but takes the next
        // window number, so their slots are not freed in the new window.
        let epoch = unpack_epoch(cell);
        let (window, successes) = if from_open {
            (0, 0)
        } else {
            (
                unpack_window(cell).wrapping_add(1) & WINDOW_MASK,
                unpack_successes(cell),
            )
        };
        let next = pack(STATE_HALF_OPEN, epoch, window, 1, successes);
        let seq = {
            let mut started_at = self.lock_window_start();
            let current = self.cell.load(Ordering::Acquire);
            if current != cell {
                return Err(current);
            }
            if !Self::cooldown_elapsed(*started_at, self.cooldown) {
                return Ok(None);
            }
            // Only a free slot (a success or release that landed since
            // the re-read) can make this fail; an Open word cannot
            // change while the lock is held.
            let _ = self
                .cell
                .compare_exchange(cell, next, Ordering::AcqRel, Ordering::Acquire)?;
            // After the publish, like `publish_open`: a stall in here
            // makes the window last longer, never shorter.
            *started_at = Some(Instant::now());
            from_open.then(|| {
                // Under the lock: every later Closed period starts with
                // a transition that takes it, so this reset cannot land
                // in one and erase failures counted there.
                self.consecutive_failures.store(0, Ordering::Release);
                self.take_transition()
            })
        };
        if let Some(seq) = seq {
            // Fire observer — this is the load-bearing transition the
            // DLQ auto-drain hook watches for. Only the compare-exchange
            // winner gets here, so it fires once per Open → HalfOpen
            // transition, after the lock is released. The callback must
            // be short; heavy work is spawned from inside.
            self.notify_state_change(seq, STATE_OPEN, STATE_HALF_OPEN);
        }
        Ok(Some((epoch, window)))
    }

    /// Publish a new Open window and timestamp it, in one
    /// `window_started_at` critical section.
    ///
    /// With `expected`, the window is published only if the cell still
    /// holds that word (`Err` carries the word found instead, and the
    /// timestamp is left alone); with `None` it replaces whatever is
    /// there. `Ok` carries the word that was replaced and, when that word
    /// was not Open (so this is a transition), its sequence number for
    /// `notify_state_change`.
    ///
    /// Every check of a window's age reads the timestamp under the same
    /// lock, so a request that has seen this window waits for its
    /// timestamp rather than reading the previous window's long-elapsed
    /// one. The clock is read after the window is visible: if this
    /// thread stalls anywhere in here, the cooldown starts late, never
    /// early. A timestamp taken before a stalled publish would instead
    /// let the next request find the cooldown already spent. Callers
    /// notify observers after this returns, never under the lock.
    fn publish_open(&self, expected: Option<u64>) -> Result<(u64, Option<u64>), u64> {
        let open = self.next_open_word();
        let mut started_at = self.lock_window_start();
        // A strong exchange: a spurious failure here would send the
        // caller round its loop to take the lock again for nothing.
        let prev = match expected {
            Some(current) => {
                self.cell
                    .compare_exchange(current, open, Ordering::AcqRel, Ordering::Acquire)?
            }
            None => self.cell.swap(open, Ordering::AcqRel),
        };
        *started_at = Some(Instant::now());
        let seq = (unpack_state(prev) != STATE_OPEN).then(|| self.take_transition());
        Ok((prev, seq))
    }

    /// The word for a new Open window, tagged with a fresh epoch.
    fn next_open_word(&self) -> u64 {
        pack(STATE_OPEN, self.next_epoch(), 0, 0, 0)
    }

    /// A fresh epoch for a new Open window and the HalfOpen episode that
    /// follows it.
    ///
    /// `start_probe_window` compare-exchanges the exact Open word that
    /// `allow_request` loaded, so the exchange fails if the circuit
    /// reopened in between, and a [`ProbePermit`] counts only in the
    /// episode whose epoch it holds. Every call takes an epoch, whether
    /// or not its word is ever published: each trip, each re-trip of a
    /// circuit that is already Open and each attempt to reopen a
    /// HalfOpen circuit. Epochs are 28 bits and wrap after 2^28 calls,
    /// so a stalled request or a long-held permit would have to straddle
    /// a whole multiple of 2^28 of them (not 2^28 visible windows) to
    /// take one episode for another; even then a cooldown check reads
    /// the current window's age under the lock. `Relaxed` is enough:
    /// only the uniqueness of each value matters, and the word is
    /// published by the `AcqRel` swap or compare-exchange that follows.
    fn next_epoch(&self) -> u32 {
        self.epochs.fetch_add(1, Ordering::Relaxed).wrapping_add(1) & EPOCH_MASK
    }

    /// Lock the window-start timestamp.
    ///
    /// Nothing in the critical sections can panic, so the lock cannot
    /// really be poisoned; if it ever is, the timestamp is still a plain
    /// value that the next window start overwrites.
    fn lock_window_start(&self) -> MutexGuard<'_, Option<Instant>> {
        self.window_started_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a window that started at `started_at` is a cooldown old.
    fn cooldown_elapsed(started_at: Option<Instant>, cooldown: Duration) -> bool {
        started_at.is_some_and(|t| t.elapsed() >= cooldown)
    }
}

/// What admitted a [`ProbePermit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admitted {
    /// The circuit was Closed. No probe slot is held.
    Closed,
    /// The circuit was HalfOpen: the permit belongs to the episode with
    /// this epoch, and holds a probe slot in the window with this number
    /// (until that window is restarted).
    Probe { epoch: u32, window: u32 },
}

/// One request admitted by [`CircuitBreaker::try_acquire`], and the duty
/// to tell the breaker how it ended.
///
/// End it with [`success`](Self::success) or [`failure`](Self::failure)
/// for a verdict on the endpoint's health, or with
/// [`release`](Self::release) when the request ended without one (it
/// was never sent, or the answer says nothing about health, like an
/// HTTP 4xx). Each consumes the permit, so a request reports at most
/// once. Dropping the permit any other way (an early return, `?`, a
/// cancelled or aborted future, a panic) releases it.
///
/// # A result applies only to the episode that admitted it
///
/// - A permit taken while the circuit is **HalfOpen** belongs to that
///   HalfOpen episode (from the moment the circuit went HalfOpen until it
///   closes or reopens) and holds a probe slot in the probe window that
///   admitted it. Its success or failure counts for as long as the
///   episode lasts, however long the request ran: a probe that outlives
///   its window (the window was restarted and its slots written off)
///   still closes or reopens the circuit. Its slot, though, is freed
///   only in its own window: a written-off probe's success or release
///   frees nothing in the restarted window, so it cannot let an extra
///   probe in. Once the episode has ended, the result changes nothing.
/// - A permit taken while the circuit is **Closed** holds no slot. Its
///   result applies only while the circuit is Closed: a success resets
///   the failure count, and a failure counts towards `threshold` and
///   trips the circuit when it is reached. Once the circuit has tripped,
///   the request's result is ignored: it cannot restart an Open
///   window's cooldown, count as a probe's success, or reopen a probe
///   window. A Closed period carries no epoch, so a request that
///   outlives a whole trip and recovery can still count in the next
///   one.
///
/// So on a breaker used only through permits, the number of probes in
/// flight never exceeds `max_half_open_probes`, except that probes
/// written off by an expired window may still be running.
///
/// # Mixing with the bool API
///
/// [`allow_request`](CircuitBreaker::allow_request),
/// [`record_success`](CircuitBreaker::record_success),
/// [`record_failure`](CircuitBreaker::record_failure) and
/// [`release_probe`](CircuitBreaker::release_probe) carry no window
/// identity and apply to whatever window is current. They can be used on
/// the same breaker, for a result with no admission behind it (a request
/// sent whatever the circuit state), but such a result can free or count
/// in a slot that a permit holds, so the limit is exact only for
/// permits.
#[must_use = "a permit must end in a success, a failure or a release; dropping it releases"]
pub struct ProbePermit<'a> {
    breaker: &'a CircuitBreaker,
    admitted: Admitted,
    /// Set by `success`, `failure` and `release`; `Drop` releases the
    /// slot if it is still clear.
    reported: bool,
}

impl ProbePermit<'_> {
    /// Whether the circuit was HalfOpen when this permit was taken, so
    /// that it holds a probe slot (until its window ends).
    pub fn is_probe(&self) -> bool {
        matches!(self.admitted, Admitted::Probe { .. })
    }

    /// The endpoint answered with a success. Returns `true` if this
    /// closed the circuit (HalfOpen → Closed).
    pub fn success(mut self) -> bool {
        self.reported = true;
        match self.admitted {
            Admitted::Closed => {
                self.breaker.closed_success();
                false
            }
            Admitted::Probe { epoch, window } => self
                .breaker
                .count_probe_success(Scope::Permit { epoch, window }),
        }
    }

    /// The request failed in a way that counts against the endpoint's
    /// health. Returns `true` if this tripped the circuit (Closed →
    /// Open, or a failed probe reopening it).
    pub fn failure(mut self) -> bool {
        self.reported = true;
        match self.admitted {
            Admitted::Closed => self.breaker.closed_failure(),
            Admitted::Probe { epoch, window } => self
                .breaker
                .reopen_probe_window(Scope::Permit { epoch, window }),
        }
    }

    /// The request ended with no verdict on the endpoint's health: hand
    /// the probe slot back (if the permit holds one and its window is
    /// still current) without counting a success or a failure. Dropping
    /// the permit does the same; this spells it out.
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for ProbePermit<'_> {
    /// Release the probe slot if no result was reported.
    fn drop(&mut self) {
        if !self.reported
            && let Admitted::Probe { epoch, window } = self.admitted
        {
            self.breaker
                .free_probe_slot(Scope::Permit { epoch, window });
        }
    }
}

impl fmt::Debug for ProbePermit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProbePermit")
            .field("admitted", &self.admitted)
            .field("reported", &self.reported)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[cfg(loom)]
mod loom_tests;

// Loom's types work only inside `loom::model`, so builds that use them leave
// the other tests out.
#[cfg(test)]
#[cfg(not(loom))]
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

    /// A cooldown no test outlasts by accident, so a HalfOpen window
    /// never expires unless the test ages it, yet short enough that
    /// backdating by twice as much works on a machine that has only just
    /// booted.
    const LONG_COOLDOWN_MS: u64 = 5_000;

    /// Move the start of the current Open or HalfOpen window into the
    /// past, as if more than a cooldown had gone by. For tests that
    /// race real threads; single-threaded tests pause tokio's clock and
    /// advance it instead.
    fn age_window(cb: &CircuitBreaker) {
        let aged = Instant::now()
            .checked_sub(cb.cooldown * 2)
            .expect("monotonic clock has run longer than the backdate");
        *cb.window_started_at.lock().unwrap() = Some(aged);
    }

    /// Trip `cb` (threshold 1) and move it to HalfOpen with one probe
    /// slot taken by the request that made the transition.
    fn half_open(cb: &CircuitBreaker) {
        assert!(cb.record_failure());
        assert_eq!(cb.state_value(), STATE_OPEN);
        age_window(cb);
        assert!(cb.allow_request());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
    }

    /// The packed word, for "nothing changed" assertions.
    fn word(cb: &CircuitBreaker) -> u64 {
        cb.cell.load(Ordering::SeqCst)
    }

    /// Probe slots held in the current HalfOpen window.
    fn probes(cb: &CircuitBreaker) -> u32 {
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
        unpack_probes(word(cb))
    }

    /// Successes recorded since the circuit went HalfOpen.
    fn successes(cb: &CircuitBreaker) -> u32 {
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
        unpack_successes(word(cb))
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

    // The clock is paused in the tests below that expect a full HalfOpen
    // window to refuse a request: the window expires one cooldown after
    // it starts, and only `sleep` moves a paused clock, so a slow machine
    // cannot expire the window between two assertions.
    #[tokio::test(start_paused = true)]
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

    #[tokio::test(start_paused = true)]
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

    /// A breaker whose observer can call back into the breaker itself.
    fn breaker_with_observer(
        threshold: u32,
        success_threshold: u32,
        observer: impl Fn(&CircuitBreaker, u8, u8) + Send + Sync + 'static,
    ) -> Arc<CircuitBreaker> {
        let slot: Arc<OnceLock<std::sync::Weak<CircuitBreaker>>> = Arc::new(OnceLock::new());
        let for_cb = Arc::clone(&slot);
        let cb = Arc::new(
            breaker_full(threshold, 0, 1, success_threshold).with_on_state_change(Arc::new(
                move |old, new| {
                    if let Some(breaker) = for_cb.get().and_then(std::sync::Weak::upgrade) {
                        observer(&breaker, old, new);
                    }
                },
            )),
        );
        slot.set(Arc::downgrade(&cb)).unwrap();
        cb
    }

    /// Observers see transitions in the order they happened, even when
    /// the thread that made a later transition reaches the observer
    /// first. Here the Open → HalfOpen observer has another thread close
    /// the circuit before it records anything, the way a preempted thread
    /// would let a faster one report first.
    #[test]
    fn observers_see_transitions_in_order() {
        let log: TransitionLog = Arc::new(Mutex::new(Vec::new()));
        let for_observer = Arc::clone(&log);
        let cb = breaker_with_observer(1, 1, move |breaker, old, new| {
            if (old, new) == (STATE_OPEN, STATE_HALF_OPEN) {
                std::thread::scope(|scope| {
                    scope.spawn(|| assert!(breaker.record_success()));
                });
            }
            for_observer.lock().unwrap().push((old, new));
        });

        assert!(cb.record_failure());
        assert!(cb.allow_request());

        assert_eq!(
            *log.lock().unwrap(),
            vec![
                (STATE_CLOSED, STATE_OPEN),
                (STATE_OPEN, STATE_HALF_OPEN),
                (STATE_HALF_OPEN, STATE_CLOSED),
            ]
        );
        assert!(cb.is_closed());
    }

    /// A transition reported while the thread is already unwinding, from
    /// a `Drop` impl that counts a panicked request as a failure, is
    /// delivered and returns. The guard that clears `delivering` after a
    /// panicking observer used to see `panicking()` on this normal return
    /// too and take the queue lock it was still holding, which hung the
    /// thread.
    #[test]
    fn transition_reported_while_unwinding_does_not_hang() {
        struct FailOnDrop(Arc<CircuitBreaker>);
        impl Drop for FailOnDrop {
            fn drop(&mut self) {
                assert!(self.0.record_failure());
            }
        }

        let (observer, log) = capture_transitions();
        let cb = Arc::new(breaker(1, 0).with_on_state_change(observer));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let for_thread = Arc::clone(&cb);
        std::thread::spawn(move || {
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = FailOnDrop(for_thread);
                panic!("request failed");
            }));
            done_tx.send(unwound.is_err()).unwrap();
        });
        let unwound = done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("reporting a transition while unwinding hung");
        assert!(unwound);
        assert_eq!(*log.lock().unwrap(), vec![(STATE_CLOSED, STATE_OPEN)]);

        // Delivery was left idle, so the next transition is reported too.
        assert!(cb.allow_request());
        assert_eq!(
            *log.lock().unwrap(),
            vec![(STATE_CLOSED, STATE_OPEN), (STATE_OPEN, STATE_HALF_OPEN)]
        );
    }

    /// A log layer that panics on the transition's log line costs at most
    /// that line: the transition has already been reported, so the next
    /// one is reported too. Logging first used to leave the sequence
    /// number taken but never reported, holding back every later report.
    #[test]
    fn a_panicking_log_layer_does_not_hold_back_later_reports() {
        use tracing::span::{Attributes, Id, Record};

        struct PanicOnEvent;
        impl tracing::Subscriber for PanicOnEvent {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, _: &Record<'_>) {}
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn event(&self, _: &tracing::Event<'_>) {
                panic!("log layer failed");
            }
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
        }

        /// Run `f` with a log layer that panics, and check that it did.
        fn under_panicking_log(f: impl FnOnce()) {
            let logged = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tracing::subscriber::with_default(PanicOnEvent, f);
            }));
            assert!(logged.is_err(), "the log layer should have panicked");
        }

        let (observer, log) = capture_transitions();
        let cb = breaker(1, 0).with_on_state_change(observer);

        // Every path that logs a transition: a permit's failure trips a
        // Closed circuit and reopens a HalfOpen one, a permit's success
        // closes it, and the bool API's failure trips it.
        let closed = cb.try_acquire().expect("closed admits");
        under_panicking_log(|| assert!(closed.failure()));
        let probe = cb.try_acquire().expect("cooldown elapsed");
        under_panicking_log(|| assert!(probe.failure()));
        let probe = cb.try_acquire().expect("cooldown elapsed");
        under_panicking_log(|| assert!(probe.success()));
        under_panicking_log(|| assert!(cb.record_failure()));
        assert!(cb.allow_request());

        assert_eq!(
            *log.lock().unwrap(),
            vec![
                (STATE_CLOSED, STATE_OPEN),
                (STATE_OPEN, STATE_HALF_OPEN),
                (STATE_HALF_OPEN, STATE_OPEN),
                (STATE_OPEN, STATE_HALF_OPEN),
                (STATE_HALF_OPEN, STATE_CLOSED),
                (STATE_CLOSED, STATE_OPEN),
                (STATE_OPEN, STATE_HALF_OPEN),
            ]
        );
    }

    /// Under contention every reported transition starts where the
    /// previous one ended, and the last one ends in the breaker's state.
    #[test]
    fn transitions_reported_under_contention_form_a_chain() {
        for round in 0..50u64 {
            let (observer, log) = capture_transitions();
            let cb = Arc::new(breaker_full(2, 0, 2, 2).with_on_state_change(observer));
            std::thread::scope(|scope| {
                for t in 0..4u64 {
                    let cb = Arc::clone(&cb);
                    scope.spawn(move || {
                        let mut x = round.wrapping_mul(0x9E37_79B9) ^ (t + 1);
                        for _ in 0..500 {
                            x ^= x << 13;
                            x ^= x >> 7;
                            x ^= x << 17;
                            match x % 3 {
                                0 => {
                                    let _ = cb.allow_request();
                                }
                                1 => {
                                    let _ = cb.record_success();
                                }
                                _ => {
                                    let _ = cb.record_failure();
                                }
                            }
                        }
                    });
                }
            });
            let log = log.lock().unwrap();
            let mut state = STATE_CLOSED;
            for (i, &(old, new)) in log.iter().enumerate() {
                assert_eq!(old, state, "round {round}: transition {i} of {log:?}");
                state = new;
            }
            assert_eq!(state, cb.state_value(), "round {round}: {log:?}");
        }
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
        let cb = Arc::new(breaker_full(1, LONG_COOLDOWN_MS, 3, 2));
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
        age_window(&cb);
        assert!(cb.allow_request(), "the transitioning request is a probe");
        assert_eq!(admitted_in_observer.load(Ordering::SeqCst), 2);
        assert!(!cb.allow_request(), "window is full");
    }

    #[test]
    fn zero_probe_limit_still_admits_the_transition_probe() {
        // A limit of 0 would leave the circuit HalfOpen with no way to
        // probe, so it is treated as 1 (the old behavior: the
        // transitioning request was always admitted).
        let cb = breaker_full(1, LONG_COOLDOWN_MS, 0, 1);
        half_open(&cb);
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
        let cb = Arc::new(breaker_full(1, LONG_COOLDOWN_MS, 4, 2).with_on_state_change(cb_fn));
        for _ in 0..50 {
            cb.record_failure();
            age_window(&cb);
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
        // writes its timestamp inside one `window_started_at` critical section;
        // otherwise a request that sees the window can read the previous
        // window's (elapsed) timestamp and skip the cooldown. Holding the
        // lock here blocks the tripping thread before it publishes, so
        // the cell must not change until the lock is released.
        for path in INTO_OPEN {
            let cb = poised(path);
            let before = cb.cell.load(Ordering::SeqCst);
            let generation = cb.epochs.load(Ordering::SeqCst);
            let guard = cb.window_started_at.lock().unwrap();
            let tripper = {
                let cb = Arc::clone(&cb);
                std::thread::spawn(move || cb.record_failure())
            };
            // The tripper takes its generation just before it needs the
            // lock. Without this wait the check below could finish before
            // the thread is even scheduled, and prove nothing.
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while cb.epochs.load(Ordering::SeqCst) == generation {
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
        // cooldown. The publish therefore happens inside the
        // `window_started_at` critical section. Here every write to the cell is such a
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
            let guard = cb.window_started_at.lock().unwrap();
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
            age_window(&cb);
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

    // -----------------------------------------------------------------------
    // A HalfOpen circuit cannot get stuck: probe slots are freed by
    // results, released, or written off when the window expires (#1886)
    // -----------------------------------------------------------------------

    /// A breaker (threshold 1) tripped and moved to HalfOpen on a paused
    /// clock, with one probe slot taken by the transitioning request.
    async fn half_open_paused(
        cooldown_ms: u64,
        max_probes: u32,
        success_threshold: u32,
    ) -> CircuitBreaker {
        let cb = breaker_full(1, cooldown_ms, max_probes, success_threshold);
        assert!(cb.record_failure());
        tokio::time::advance(Duration::from_millis(cooldown_ms)).await;
        assert!(cb.allow_request());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
        cb
    }

    #[tokio::test(start_paused = true)]
    async fn a_probe_success_frees_its_slot() {
        let cb = half_open_paused(100, 2, 10).await;
        assert!(cb.allow_request());
        assert!(!cb.allow_request(), "both slots are taken");

        assert!(!cb.record_success());
        assert_eq!((probes(&cb), successes(&cb)), (1, 1));
        assert!(cb.allow_request(), "the success freed a slot");
        assert!(!cb.allow_request(), "and only one");
    }

    #[tokio::test(start_paused = true)]
    async fn success_threshold_above_the_probe_limit_is_reachable() {
        // One probe at a time, three successes needed: before a success
        // freed its slot, the first probe held the only slot for good and
        // the threshold could never be met.
        let cb = half_open_paused(100, 1, 3).await;
        assert!(!cb.record_success());
        assert!(cb.allow_request(), "second probe");
        assert!(!cb.record_success());
        assert!(cb.allow_request(), "third probe");
        assert!(cb.record_success(), "third success closes the circuit");
        assert!(cb.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_success_with_no_slot_taken_does_not_underflow() {
        // A success from a request admitted before this window holds no
        // slot here. It still counts, and the slot count stays at zero.
        let cb = half_open_paused(100, 2, 5).await;
        assert!(!cb.record_success());
        assert_eq!((probes(&cb), successes(&cb)), (0, 1));
        assert!(!cb.record_success());
        assert_eq!((probes(&cb), successes(&cb)), (0, 2));
        assert!(cb.allow_request());
        assert_eq!(probes(&cb), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn release_probe_frees_one_slot_without_counting_a_success() {
        let cb = half_open_paused(100, 2, 2).await;
        assert!(cb.allow_request());
        assert!(!cb.allow_request(), "both slots are taken");

        cb.release_probe();
        assert_eq!((probes(&cb), successes(&cb)), (1, 0));
        assert!(cb.allow_request(), "the release freed a slot");
        assert!(!cb.allow_request(), "and only one");

        // More releases than slots: the count stops at zero.
        for _ in 0..5 {
            cb.release_probe();
        }
        assert_eq!((probes(&cb), successes(&cb)), (0, 0));

        // A release leaves recorded successes alone.
        assert!(!cb.record_success());
        cb.release_probe();
        assert_eq!((probes(&cb), successes(&cb)), (0, 1));
    }

    #[test]
    fn release_probe_does_nothing_outside_half_open() {
        let (cb_fn, log) = capture_transitions();
        let cb = breaker_full(2, LONG_COOLDOWN_MS, 3, 2).with_on_state_change(cb_fn);

        // Closed, with one failure on the count.
        assert!(!cb.record_failure());
        let before = (word(&cb), cb.consecutive_failures.load(Ordering::SeqCst));
        cb.release_probe();
        assert_eq!(
            (word(&cb), cb.consecutive_failures.load(Ordering::SeqCst)),
            before
        );
        assert!(cb.is_closed());

        // Open: the probe bits hold the window's generation, which a
        // release must not touch.
        assert!(cb.record_failure());
        let before = (word(&cb), *cb.window_started_at.lock().unwrap());
        for _ in 0..3 {
            cb.release_probe();
        }
        assert_eq!((word(&cb), *cb.window_started_at.lock().unwrap()), before);
        assert_eq!(cb.state_value(), STATE_OPEN);
        assert!(!cb.allow_request());
        assert_eq!(*log.lock().unwrap(), vec![(STATE_CLOSED, STATE_OPEN)]);
    }

    #[test]
    fn would_allow_predicts_allow_request_and_never_changes_the_breaker() {
        type Setup = fn(&CircuitBreaker);
        let cases: [(&str, Setup, bool); 7] = [
            ("closed", |_| {}, true),
            (
                "open, cooling down",
                |cb| assert!(cb.record_failure()),
                false,
            ),
            (
                "open, cooldown elapsed",
                |cb| {
                    assert!(cb.record_failure());
                    age_window(cb);
                },
                true,
            ),
            ("half-open, a slot free", half_open, true),
            (
                "half-open, full, window young",
                |cb| {
                    half_open(cb);
                    assert!(cb.allow_request());
                },
                false,
            ),
            (
                "half-open, full, window a cooldown old",
                |cb| {
                    half_open(cb);
                    assert!(cb.allow_request());
                    age_window(cb);
                },
                true,
            ),
            (
                "half-open, a slot freed by a success",
                |cb| {
                    half_open(cb);
                    assert!(cb.allow_request());
                    assert!(!cb.record_success());
                },
                true,
            ),
        ];
        for (name, setup, expected) in cases {
            let (cb_fn, log) = capture_transitions();
            let cb = breaker_full(1, LONG_COOLDOWN_MS, 2, 3).with_on_state_change(cb_fn);
            setup(&cb);
            let snapshot = |cb: &CircuitBreaker| {
                (
                    word(cb),
                    cb.consecutive_failures.load(Ordering::SeqCst),
                    cb.epochs.load(Ordering::SeqCst),
                    *cb.window_started_at.lock().unwrap(),
                    log.lock().unwrap().len(),
                )
            };
            let before = snapshot(&cb);
            for _ in 0..10_000 {
                assert_eq!(cb.would_allow(), expected, "{name}");
            }
            assert_eq!(
                snapshot(&cb),
                before,
                "would_allow changed the breaker: {name}"
            );
            // And the peek told the truth: nothing has changed since, so
            // `allow_request` must agree with it.
            assert_eq!(cb.allow_request(), expected, "{name}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_window_expires_one_cooldown_after_it_started() {
        let (cb_fn, log) = capture_transitions();
        let cb = breaker_full(1, 100, 2, 3).with_on_state_change(cb_fn);
        assert!(cb.record_failure());
        tokio::time::advance(Duration::from_millis(100)).await;
        // The probe window's clock starts here, at the transition, not
        // when the circuit opened.
        assert!(cb.allow_request());

        tokio::time::advance(Duration::from_millis(60)).await;
        assert!(cb.allow_request());
        assert!(!cb.record_success(), "one probe reports");
        assert!(cb.allow_request(), "and its slot is taken again");
        assert_eq!((probes(&cb), successes(&cb)), (2, 1));

        // 99 ms into the window: full, and not yet a cooldown old.
        tokio::time::advance(Duration::from_millis(39)).await;
        assert!(!cb.would_allow());
        assert!(!cb.allow_request());
        assert_eq!((probes(&cb), successes(&cb)), (2, 1));

        // 100 ms: the two probes that never reported are written off.
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(cb.would_allow());
        assert!(cb.allow_request(), "the request restarts the window");
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
        assert_eq!(
            (probes(&cb), successes(&cb)),
            (1, 1),
            "one slot held by the restarting request; the success is kept"
        );
        assert_eq!(
            *log.lock().unwrap(),
            vec![(STATE_CLOSED, STATE_OPEN), (STATE_OPEN, STATE_HALF_OPEN)],
            "a restart is not a state transition"
        );

        // The new window has its own clock and its own limit.
        assert!(cb.allow_request());
        assert!(!cb.allow_request());
        tokio::time::advance(Duration::from_millis(99)).await;
        assert!(!cb.allow_request());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(cb.allow_request(), "second restart");
        assert_eq!((probes(&cb), successes(&cb)), (1, 1));

        // The success kept across both restarts still counts.
        assert!(!cb.record_success());
        assert!(cb.record_success(), "third success closes the circuit");
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                (STATE_CLOSED, STATE_OPEN),
                (STATE_OPEN, STATE_HALF_OPEN),
                (STATE_HALF_OPEN, STATE_CLOSED),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_window_with_a_free_slot_is_not_restarted() {
        // Age alone does not restart a window: while a slot is free a
        // request simply takes it, and the probes in flight stay counted.
        let cb = half_open_paused(100, 3, 5).await;
        assert!(cb.allow_request());
        tokio::time::advance(Duration::from_secs(10)).await;
        let started = *cb.window_started_at.lock().unwrap();

        assert!(cb.allow_request());
        assert_eq!(probes(&cb), 3);
        assert_eq!(*cb.window_started_at.lock().unwrap(), started);

        // Now it is full as well as old: the next request restarts it.
        assert!(cb.allow_request());
        assert_eq!(probes(&cb), 1);
        assert_ne!(*cb.window_started_at.lock().unwrap(), started);
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_result_frees_a_slot_in_the_window_where_it_lands() {
        // The limit's fine print: results carry no window identity, so a
        // release (or success) from a probe that an expired window wrote
        // off frees a slot in the current window, which then has more
        // probes in flight than the limit.
        let cb = half_open_paused(100, 2, 5).await; // probe A
        assert!(cb.allow_request()); // probe B
        tokio::time::advance(Duration::from_millis(100)).await;
        assert!(cb.allow_request()); // probe C restarts the window
        assert!(cb.allow_request()); // probe D
        assert!(!cb.allow_request(), "C and D fill the new window");

        cb.release_probe(); // A ends, one window late
        assert!(
            cb.allow_request(),
            "A's release freed one of C and D's slots"
        );
        assert!(!cb.allow_request());
    }

    #[test]
    fn in_flight_probes_stay_within_the_limit_when_results_free_slots() {
        // Workers hammer a HalfOpen breaker; each admitted probe counts
        // itself in, counts itself out, and only then hands its slot back
        // (one round in 32 a success, the others a release). The
        // breaker's count is then never below the number of probes
        // really in flight, so that number must never exceed the limit.
        // At most 16 x 5,000 / 32 = 2,500 successes, below the threshold
        // of 4,095, so the circuit stays HalfOpen throughout.
        const WORKERS: usize = 16;
        const ROUNDS: usize = 5_000;
        const MAX_PROBES: u32 = 3;

        let cb = Arc::new(CircuitBreaker::new(
            1,
            Duration::from_millis(LONG_COOLDOWN_MS),
            MAX_PROBES,
            COUNT_MAX,
        ));
        half_open(&cb);
        cb.release_probe(); // the slot `half_open` took
        assert_eq!(probes(&cb), 0);

        let in_flight = Arc::new(AtomicU32::new(0));
        let peak = Arc::new(AtomicU32::new(0));
        let admitted = Arc::new(AtomicU32::new(0));
        let succeeded = Arc::new(AtomicU32::new(0));
        let start = Arc::new(std::sync::Barrier::new(WORKERS));
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                let cb = Arc::clone(&cb);
                let in_flight = Arc::clone(&in_flight);
                let peak = Arc::clone(&peak);
                let admitted = Arc::clone(&admitted);
                let succeeded = Arc::clone(&succeeded);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    for round in 0..ROUNDS {
                        if !cb.allow_request() {
                            continue;
                        }
                        let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        admitted.fetch_add(1, Ordering::SeqCst);
                        std::thread::yield_now();
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                        if round % 32 == 0 {
                            succeeded.fetch_add(1, Ordering::SeqCst);
                            assert!(!cb.record_success());
                        } else {
                            cb.release_probe();
                        }
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }

        let peak = peak.load(Ordering::SeqCst);
        let admitted = admitted.load(Ordering::SeqCst);
        assert!(
            peak <= MAX_PROBES,
            "{peak} probes in flight at once, limit {MAX_PROBES}"
        );
        assert!(
            admitted > MAX_PROBES * 100,
            "only {admitted} probes admitted: slots are not being handed back"
        );
        assert_eq!(probes(&cb), 0, "every slot was handed back");
        assert_eq!(successes(&cb), succeeded.load(Ordering::SeqCst));
    }

    /// Race `racers` threads through `allow_request` once per round,
    /// `rounds` times. `prepare` runs before each round with every racer
    /// parked; `check` runs after it with the number admitted and
    /// returns whether the round was right. Returns the rounds that
    /// were not, so a regression reports how often it happens.
    fn race_admissions(
        cb: &Arc<CircuitBreaker>,
        racers: usize,
        rounds: usize,
        prepare: impl Fn(&CircuitBreaker),
        check: impl Fn(&CircuitBreaker, u32) -> bool,
    ) -> Vec<(usize, u32)> {
        let start = Arc::new(std::sync::Barrier::new(racers + 1));
        let done = Arc::new(std::sync::Barrier::new(racers + 1));
        let admitted = Arc::new(AtomicU32::new(0));
        let threads: Vec<_> = (0..racers)
            .map(|_| {
                let cb = Arc::clone(cb);
                let start = Arc::clone(&start);
                let done = Arc::clone(&done);
                let admitted = Arc::clone(&admitted);
                std::thread::spawn(move || {
                    for _ in 0..rounds {
                        start.wait();
                        if cb.allow_request() {
                            admitted.fetch_add(1, Ordering::SeqCst);
                        }
                        done.wait();
                    }
                })
            })
            .collect();
        let mut wrong = Vec::new();
        for round in 0..rounds {
            prepare(cb);
            admitted.store(0, Ordering::SeqCst);
            start.wait();
            done.wait();
            let count = admitted.load(Ordering::SeqCst);
            if !check(cb, count) {
                wrong.push((round, count));
            }
        }
        for thread in threads {
            thread.join().unwrap();
        }
        wrong
    }

    #[test]
    fn half_open_transition_admits_exactly_the_probe_limit_under_contention() {
        // Every round re-opens the breaker with its cooldown already
        // spent and releases all racers at once, so the request that
        // wins the Open → HalfOpen transition and the requests that see
        // HalfOpen a moment later overlap as often as the scheduler
        // allows. Exactly `max_half_open_probes` must be admitted, and a
        // request after the race must be refused: the window is full
        // and young.
        const MAX_PROBES: u32 = 4;
        let cb = Arc::new(breaker_full(1, LONG_COOLDOWN_MS, MAX_PROBES, 2));
        let wrong = race_admissions(
            &cb,
            32,
            500,
            |cb| {
                // A failure trips the breaker from any state.
                assert!(cb.record_failure());
                age_window(cb);
            },
            |cb, admitted| admitted == MAX_PROBES && !cb.allow_request(),
        );
        assert!(
            wrong.is_empty(),
            "{} of 500 windows did not admit exactly {MAX_PROBES} probes (round, admitted): {wrong:?}",
            wrong.len()
        );
    }

    #[test]
    fn an_expired_window_restarts_once_under_contention() {
        // Every round starts from a full window that is a cooldown old.
        // One racer restarts it and holds the first slot of the new
        // window; the rest take the remaining slots. A second restart in
        // the same round would admit more than the limit, and a racer
        // that judged the brand-new window by its age instead of taking
        // a free slot would admit fewer.
        const MAX_PROBES: u32 = 4;
        let (cb_fn, log) = capture_transitions();
        let cb =
            Arc::new(breaker_full(1, LONG_COOLDOWN_MS, MAX_PROBES, 2).with_on_state_change(cb_fn));
        half_open(&cb);
        for _ in 1..MAX_PROBES {
            assert!(cb.allow_request());
        }
        assert_eq!(probes(&cb), MAX_PROBES);
        let wrong = race_admissions(&cb, 32, 500, age_window, |cb, admitted| {
            admitted == MAX_PROBES && probes(cb) == MAX_PROBES && !cb.allow_request()
        });
        assert!(
            wrong.is_empty(),
            "{} of 500 expired windows did not admit exactly {MAX_PROBES} probes (round, admitted): {wrong:?}",
            wrong.len()
        );
        assert_eq!(
            *log.lock().unwrap(),
            vec![(STATE_CLOSED, STATE_OPEN), (STATE_OPEN, STATE_HALF_OPEN)],
            "restarts notified observers"
        );
    }

    #[test]
    fn losing_the_race_to_start_a_window_is_not_a_refusal() {
        // As many racers as probe slots, so every one of them must be
        // admitted. The racers that lose the race to start the window
        // (the Open → HalfOpen transition, then the restart of an expired
        // window) have loaded a word that is no longer current; they must
        // go on to take a free slot in the new window, not judge that
        // brand-new window by its age and give up.
        const RACERS: u32 = 8;
        const ROUNDS: usize = 2_000;
        let cb = Arc::new(breaker_full(1, LONG_COOLDOWN_MS, RACERS, 2));

        let refused = race_admissions(
            &cb,
            RACERS as usize,
            ROUNDS,
            |cb| {
                assert!(cb.record_failure());
                age_window(cb);
            },
            |_, admitted| admitted == RACERS,
        );
        assert!(
            refused.is_empty(),
            "{} of {ROUNDS} Open → HalfOpen races refused a request with a slot free \
             (round, admitted): {refused:?}",
            refused.len()
        );

        // The last round left the window full: age it and race again.
        assert_eq!(probes(&cb), RACERS);
        let refused = race_admissions(&cb, RACERS as usize, ROUNDS, age_window, |_, admitted| {
            admitted == RACERS
        });
        assert!(
            refused.is_empty(),
            "{} of {ROUNDS} window restarts refused a request with a slot free \
             (round, admitted): {refused:?}",
            refused.len()
        );
    }

    // ── ProbePermit ──────────────────────────────────────────────────

    /// Trip `cb` (threshold 1), age the Open window and take the permit
    /// that moves it to HalfOpen.
    fn half_open_permit(cb: &CircuitBreaker) -> ProbePermit<'_> {
        assert!(cb.record_failure());
        age_window(cb);
        let permit = cb.try_acquire().expect("cooldown elapsed");
        assert!(permit.is_probe());
        assert_eq!(cb.state_value(), STATE_HALF_OPEN);
        permit
    }

    #[test]
    fn a_dropped_permit_hands_its_slot_back() {
        let cb = breaker_full(1, LONG_COOLDOWN_MS, 1, 2);
        let permit = half_open_permit(&cb);
        assert!(cb.try_acquire().is_none(), "the only slot is held");
        drop(permit);
        assert_eq!(probes(&cb), 0);
        let again = cb.try_acquire().expect("the slot is free again");
        again.release();
        assert_eq!(probes(&cb), 0);
        assert_eq!(successes(&cb), 0, "a release counts nothing");
    }

    #[test]
    fn a_permit_dropped_in_an_unwinding_task_hands_its_slot_back() {
        let cb = Arc::new(breaker_full(1, LONG_COOLDOWN_MS, 1, 2));
        drop(half_open_permit(&cb));
        let worker = {
            let cb = Arc::clone(&cb);
            std::thread::spawn(move || {
                let _permit = cb.try_acquire().expect("slot free");
                panic!("the request handler panics while holding the permit");
            })
        };
        assert!(worker.join().is_err());
        assert_eq!(probes(&cb), 0);
    }

    #[test]
    fn permit_successes_close_the_circuit() {
        let cb = breaker_full(1, LONG_COOLDOWN_MS, 1, 2);
        let first = half_open_permit(&cb);
        assert!(!first.success());
        assert_eq!((probes(&cb), successes(&cb)), (0, 1));
        let second = cb.try_acquire().expect("the success freed the slot");
        assert!(second.success());
        assert!(cb.is_closed());
        let closed = cb.try_acquire().expect("closed admits");
        assert!(!closed.is_probe());
    }

    #[test]
    fn a_permit_failure_reopens_its_own_window() {
        let (observer, log) = capture_transitions();
        let cb = breaker_full(1, LONG_COOLDOWN_MS, 2, 2).with_on_state_change(observer);
        let permit = half_open_permit(&cb);
        assert!(permit.failure());
        assert_eq!(cb.state_value(), STATE_OPEN);
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                (STATE_CLOSED, STATE_OPEN),
                (STATE_OPEN, STATE_HALF_OPEN),
                (STATE_HALF_OPEN, STATE_OPEN)
            ]
        );
    }

    /// Restart the full window `stale` holds a slot in (it is a
    /// cooldown old) and return the permit of the new window's probe.
    fn restart_window<'a>(cb: &'a CircuitBreaker, stale: &ProbePermit<'_>) -> ProbePermit<'a> {
        age_window(cb);
        let fresh = cb.try_acquire().expect("full window a cooldown old");
        let (
            Admitted::Probe { epoch, window },
            Admitted::Probe {
                epoch: e2,
                window: w2,
            },
        ) = (stale.admitted, fresh.admitted)
        else {
            panic!("both are probes");
        };
        assert_eq!(epoch, e2, "a restart stays in the episode");
        assert_ne!(window, w2, "a restarted window has a number of its own");
        fresh
    }

    #[test]
    fn a_written_off_permit_frees_no_slot_in_the_restarted_window() {
        // The only slot is held by `stale`; once the window is a
        // cooldown old the next request restarts it and `fresh` holds
        // the new window's slot. Ending `stale` without a verdict must
        // leave that slot taken: it was written off with the old window.
        for end in ["drop", "release"] {
            let cb = breaker_full(1, LONG_COOLDOWN_MS, 1, 2);
            let stale = half_open_permit(&cb);
            let fresh = restart_window(&cb, &stale);
            let before = word(&cb);
            if end == "drop" {
                drop(stale);
            } else {
                stale.release();
            }
            assert_eq!(word(&cb), before, "{end}: the new window changed");
            assert!(cb.try_acquire().is_none(), "{end}: `fresh` holds the slot");
            drop(fresh);
            assert_eq!(probes(&cb), 0, "{end}");
        }
    }

    #[test]
    fn a_written_off_permit_success_counts_but_frees_no_slot() {
        let cb = breaker_full(1, LONG_COOLDOWN_MS, 1, 3);
        let stale = half_open_permit(&cb);
        let fresh = restart_window(&cb, &stale);
        assert!(!stale.success());
        assert_eq!(successes(&cb), 1, "the episode counts the success");
        assert_eq!(probes(&cb), 1, "the slot `fresh` holds is not freed");
        assert!(cb.try_acquire().is_none());
        assert!(!fresh.success());
        assert_eq!((probes(&cb), successes(&cb)), (0, 2));
    }

    #[test]
    fn a_written_off_permit_failure_reopens_the_circuit() {
        let (observer, log) = capture_transitions();
        let cb = breaker_full(1, LONG_COOLDOWN_MS, 1, 1).with_on_state_change(observer);
        let stale = half_open_permit(&cb);
        let fresh = restart_window(&cb, &stale);
        assert!(stale.failure(), "a failed probe of the episode reopens it");
        assert_eq!(cb.state_value(), STATE_OPEN);
        let open = word(&cb);
        assert!(!fresh.success(), "the episode is over");
        assert_eq!(word(&cb), open);
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                (STATE_CLOSED, STATE_OPEN),
                (STATE_OPEN, STATE_HALF_OPEN),
                (STATE_HALF_OPEN, STATE_OPEN)
            ]
        );
    }

    // Probes that outlive the cooldown under steady traffic: every
    // window fills and is restarted before its probe answers. Their
    // results must still settle the episode, or the circuit would stay
    // HalfOpen for as long as the traffic lasts.

    /// Trip a threshold-1 breaker and let the cooldown pass on tokio's
    /// paused clock.
    async fn tripped_and_cooled(cb: &CircuitBreaker, cooldown: Duration) {
        assert!(cb.record_failure());
        tokio::time::advance(cooldown + Duration::from_millis(1)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn slow_successful_probes_close_the_circuit() {
        let cooldown = Duration::from_secs(5);
        let cb = CircuitBreaker::new(1, cooldown, 1, 2);
        tripped_and_cooled(&cb, cooldown).await;
        let mut probe = cb.try_acquire().unwrap();
        let mut closed = false;
        for _ in 0..2 {
            // Each request takes 6 s; the next arrives at 5.5 s and
            // restarts the full window.
            tokio::time::advance(Duration::from_millis(5_500)).await;
            let next = cb
                .try_acquire()
                .expect("full window a cooldown old restarts");
            tokio::time::advance(Duration::from_millis(500)).await;
            closed = probe.success();
            probe = next;
        }
        assert!(closed, "the second slow success closes the circuit");
        assert_eq!(cb.state_value(), STATE_CLOSED);
        assert!(
            !probe.success(),
            "a probe of the ended episode changes nothing"
        );
        assert_eq!(cb.state_value(), STATE_CLOSED);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_failing_probes_reopen_the_circuit() {
        let cooldown = Duration::from_secs(5);
        let cb = CircuitBreaker::new(1, cooldown, 1, 1);
        tripped_and_cooled(&cb, cooldown).await;
        let probe = cb.try_acquire().unwrap();
        tokio::time::advance(Duration::from_millis(5_500)).await;
        let next = cb.try_acquire().expect("restart");
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(
            probe.failure(),
            "the slow probe's failure reopens the circuit"
        );
        assert_eq!(cb.state_value(), STATE_OPEN);
        drop(next);
        assert_eq!(cb.state_value(), STATE_OPEN);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_successful_probes_close_with_the_bool_api_too() {
        let cooldown = Duration::from_secs(5);
        let cb = CircuitBreaker::new(1, cooldown, 1, 1);
        tripped_and_cooled(&cb, cooldown).await;
        assert!(cb.allow_request());
        tokio::time::advance(Duration::from_millis(5_500)).await;
        assert!(cb.allow_request());
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(cb.record_success());
        assert_eq!(cb.state_value(), STATE_CLOSED);
    }

    #[tokio::test(start_paused = true)]
    async fn zero_cooldown_concurrent_traffic_still_settles_the_episode() {
        // With no cooldown every request finds the full window expired
        // and restarts it, so every probe is written off before it
        // answers. The first answer must still count.
        let cb = CircuitBreaker::new(1, Duration::ZERO, 1, 1);
        assert!(cb.record_failure());
        let probe = cb.try_acquire().unwrap();
        let next = cb.try_acquire().expect("zero cooldown restarts at once");
        assert!(probe.success(), "the first answer closes the circuit");
        assert_eq!(cb.state_value(), STATE_CLOSED);
        drop(next);
        assert!(cb.is_closed());
    }

    #[test]
    fn a_permit_from_a_reopened_window_cannot_touch_the_next_one() {
        let cb = breaker_full(1, LONG_COOLDOWN_MS, 2, 2);
        let stale = half_open_permit(&cb);
        let failing = cb.try_acquire().expect("second slot");
        assert!(failing.failure());
        assert_eq!(cb.state_value(), STATE_OPEN);
        age_window(&cb);
        let probe = cb.try_acquire().expect("next window");
        let held = cb.try_acquire().expect("its second slot");
        let before = word(&cb);
        drop(stale);
        assert_eq!(word(&cb), before);
        assert!(cb.try_acquire().is_none(), "both slots still held");
        drop((probe, held));
        assert_eq!(probes(&cb), 0);
    }

    #[test]
    fn a_permit_taken_while_closed_is_ignored_once_the_circuit_trips() {
        let (observer, log) = capture_transitions();
        let cb = breaker_full(1, LONG_COOLDOWN_MS, 1, 1).with_on_state_change(observer);
        let tripping = cb.try_acquire().expect("closed");
        let late_failure = cb.try_acquire().expect("closed");
        let late_success = cb.try_acquire().expect("closed");
        assert!(!tripping.is_probe());
        assert!(tripping.failure(), "threshold 1 trips");
        let open = word(&cb);
        let opened_at = *cb.window_started_at.lock().unwrap();

        // The bool API would restart the cooldown here; a permit from
        // before the trip does not, and does not count either.
        let failures = cb.consecutive_failures.load(Ordering::SeqCst);
        assert!(!late_failure.failure());
        assert_eq!(word(&cb), open);
        assert_eq!(*cb.window_started_at.lock().unwrap(), opened_at);
        assert_eq!(cb.consecutive_failures.load(Ordering::SeqCst), failures);

        age_window(&cb);
        let probe = cb.try_acquire().expect("cooldown elapsed");
        let half_open = word(&cb);
        assert!(!late_success.success(), "not a probe of this window");
        assert_eq!(word(&cb), half_open, "no success counted, no slot freed");
        assert!(probe.success());
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                (STATE_CLOSED, STATE_OPEN),
                (STATE_OPEN, STATE_HALF_OPEN),
                (STATE_HALF_OPEN, STATE_CLOSED)
            ]
        );
    }

    #[test]
    fn a_closed_permit_that_loses_the_race_to_a_trip_does_not_retrip() {
        // The permit's failure finds the circuit Closed and reaches the
        // threshold, but another trip publishes first. Holding the
        // window lock parks the failing thread just before its publish;
        // the trip is made in its place (as `publish_open` would) while
        // the lock is held. The parked failure must then find the
        // circuit no longer Closed and leave the new Open window alone.
        let cb = Arc::new(breaker_full(1, LONG_COOLDOWN_MS, 1, 1));
        let generation = cb.epochs.load(Ordering::SeqCst);
        let lock = cb.window_started_at.lock().unwrap();
        let failing = {
            let cb = Arc::clone(&cb);
            std::thread::spawn(move || cb.try_acquire().unwrap().failure())
        };
        // The failing thread takes a generation just before the lock.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while cb.epochs.load(Ordering::SeqCst) == generation {
            assert!(
                std::time::Instant::now() < deadline,
                "never reached the publish"
            );
            std::thread::yield_now();
        }
        let open = pack(STATE_OPEN, generation.wrapping_add(100), 0, 0, 0);
        cb.cell.store(open, Ordering::SeqCst);
        drop(lock);
        assert!(!failing.join().unwrap(), "the circuit was already Open");
        assert_eq!(word(&cb), open, "the Open window was replaced");
    }

    #[test]
    fn permits_taken_while_closed_trip_the_circuit_once() {
        let (observer, log) = capture_transitions();
        let cb = breaker_full(2, LONG_COOLDOWN_MS, 1, 1).with_on_state_change(observer);
        let permits: Vec<_> = (0..4).map(|_| cb.try_acquire().unwrap()).collect();
        let tripped: Vec<bool> = permits.into_iter().map(ProbePermit::failure).collect();
        assert_eq!(tripped, [false, true, false, false]);
        assert_eq!(*log.lock().unwrap(), vec![(STATE_CLOSED, STATE_OPEN)]);
    }

    #[test]
    fn a_closed_permit_success_resets_the_failure_count() {
        let cb = breaker_full(2, LONG_COOLDOWN_MS, 1, 1);
        assert!(!cb.try_acquire().unwrap().failure());
        assert!(!cb.try_acquire().unwrap().success());
        assert!(!cb.try_acquire().unwrap().failure(), "count restarted");
        assert!(cb.is_closed());
        assert!(cb.try_acquire().unwrap().failure());
        assert_eq!(cb.state_value(), STATE_OPEN);
    }

    #[test]
    fn permits_never_exceed_the_probe_limit_under_concurrency() {
        // Threads take permits, hold them briefly and end them every
        // way; none of them ages the window, so every permit belongs to
        // the window it reports in and the number of permits held must
        // never exceed the limit.
        const MAX: u32 = 3;
        let cb = Arc::new(breaker_full(1, LONG_COOLDOWN_MS, MAX, COUNT_MAX));
        drop(half_open_permit(&cb));
        let held = Arc::new(AtomicU32::new(0));
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let (cb, held) = (Arc::clone(&cb), Arc::clone(&held));
                std::thread::spawn(move || {
                    // At most 8 x 1,200 / 3 = 3,200 successes, below the
                    // threshold of 4,095.
                    for i in 0..1_200u32 {
                        let Some(permit) = cb.try_acquire() else {
                            continue;
                        };
                        let now = held.fetch_add(1, Ordering::SeqCst) + 1;
                        assert!(now <= MAX, "{now} permits held, limit {MAX}");
                        std::thread::yield_now();
                        held.fetch_sub(1, Ordering::SeqCst);
                        match (t + i) % 3 {
                            0 => drop(permit),
                            1 => permit.release(),
                            _ => assert!(!permit.success()),
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(probes(&cb), 0);
    }
}

// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! The atomics, locks and clock that code checked with Loom uses.
//!
//! These are the ones of `std` and tokio, except in unit tests built with
//! `--cfg loom`, which get Loom's: Loom runs a test under every interleaving
//! of its threads, and sees only what goes through its own types.

#[cfg(not(all(test, loom)))]
pub(crate) use std::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicU32, AtomicU64, Ordering},
};

#[cfg(all(test, loom))]
pub(crate) use loom::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicU32, AtomicU64, Ordering},
};
#[cfg(not(all(test, loom)))]
pub(crate) use tokio::time::Instant;

#[cfg(all(test, loom))]
pub(crate) use self::clock::{Instant, advance};

#[cfg(all(test, loom))]
mod clock {
    use std::time::Duration;

    use super::{AtomicU64, Ordering};

    // Starts again at zero in every execution of a model.
    loom::lazy_static! {
        static ref NANOS: AtomicU64 = AtomicU64::new(0);
    }

    /// A clock that moves only when a model calls [`advance`].
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Instant(u64);

    impl Instant {
        pub(crate) fn now() -> Self {
            // A read-modify-write sees the latest value, which a load need
            // not, so the clock never runs backwards. `Relaxed`, so that
            // reading it does not order the threads that do and hide an
            // ordering missing from the code under test.
            Self(NANOS.fetch_add(0, Ordering::Relaxed))
        }

        pub(crate) fn elapsed(self) -> Duration {
            Duration::from_nanos(Self::now().0 - self.0)
        }
    }

    /// Let `time` pass.
    pub(crate) fn advance(time: Duration) {
        let nanos = u64::try_from(time.as_nanos()).expect("a short time");
        let _ = NANOS.fetch_add(nanos, Ordering::Relaxed);
    }
}

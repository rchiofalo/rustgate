// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! The breaker's races, run under every interleaving of their threads.
//!
//! See "Concurrency models (Loom)" in CONTRIBUTING.md for how to run them.
//! The clock stands still unless a model advances it.

#![allow(clippy::panic, clippy::unwrap_used)]

use loom::sync::Arc;

use super::*;
use crate::sync::advance;

const COOLDOWN: Duration = Duration::from_secs(1);

/// An Open breaker (failure threshold 1) whose cooldown has passed.
fn cooled_down(max_probes: u32, success_threshold: u32) -> CircuitBreaker {
    let cb = CircuitBreaker::new(1, COOLDOWN, max_probes, success_threshold);
    assert!(cb.record_failure());
    advance(COOLDOWN);
    cb
}

/// Admit a request that has not ended yet: its permit is taken apart, because
/// it borrows the breaker and so cannot move to another thread.
fn begin(cb: &CircuitBreaker) -> Option<Admitted> {
    cb.try_acquire().map(|permit| {
        let admitted = permit.admitted;
        std::mem::forget(permit);
        admitted
    })
}

/// The permit of a request from [`begin`], to end it with.
fn permit(breaker: &CircuitBreaker, admitted: Admitted) -> ProbePermit<'_> {
    ProbePermit {
        breaker,
        admitted,
        reported: false,
    }
}

type Body<T> = Box<dyn FnOnce(&CircuitBreaker) -> T>;

/// Run each of `bodies` in a thread of its own and return their results.
fn race<T: 'static>(cb: &Arc<CircuitBreaker>, bodies: Vec<Body<T>>) -> Vec<T> {
    let threads: Vec<_> = bodies
        .into_iter()
        .map(|body| {
            let cb = Arc::clone(cb);
            loom::thread::spawn(move || body(&cb))
        })
        .collect();
    threads.into_iter().map(|t| t.join().unwrap()).collect()
}

fn count(results: &[bool]) -> usize {
    results.iter().filter(|result| **result).count()
}

/// How many of the unfinished requests `begun` hold a slot in the current
/// probe window.
fn holders(cb: &CircuitBreaker, begun: &[Option<Admitted>]) -> usize {
    let word = cb.cell.load(Ordering::Acquire);
    begun
        .iter()
        .flatten()
        .filter(|admitted| match **admitted {
            Admitted::Closed => false,
            Admitted::Probe { epoch, window } => {
                Scope::Permit { epoch, window }.holds_slot_in(word)
            }
        })
        .count()
}

fn slots_taken(cb: &CircuitBreaker) -> usize {
    unpack_probes(cb.cell.load(Ordering::Acquire)) as usize
}

/// Requests racing to move an Open circuit to HalfOpen and to fill the probe
/// window are admitted up to the limit, and not beyond it.
#[test]
fn admissions_fill_the_window_exactly() {
    let model = |limit: u32| {
        move || {
            let cb = Arc::new(cooled_down(limit, 1));
            // One request more than there are slots.
            let bodies = (0..=limit).map(|_| Box::new(begin) as Body<_>).collect();
            let begun = race(&cb, bodies);
            assert_eq!(begun.iter().flatten().count(), limit as usize);
            assert_eq!(cb.state_value(), STATE_HALF_OPEN);
            assert_eq!(slots_taken(&cb), limit as usize);
        }
    };
    loom::model(model(1));
    // Three threads have too many interleavings to run them all. This leaves
    // out those where a thread is interrupted more than three times in all.
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(model(2));
}

/// A probe that ends while its expired window is being replaced frees a slot
/// in its own window or none, so the limit holds in the new window too.
#[test]
fn a_probe_that_outlives_its_window_frees_no_slot_in_the_next() {
    for succeeds in [false, true] {
        loom::model(move || {
            let cb = Arc::new(cooled_down(1, 2));
            let old = begin(&cb).unwrap();
            advance(COOLDOWN);
            let begun = race(
                &cb,
                vec![
                    Box::new(move |cb| {
                        let old = permit(cb, old);
                        if succeeds {
                            assert!(!old.success());
                        } else {
                            old.release();
                        }
                        None
                    }),
                    Box::new(begin),
                ],
            );
            assert_eq!(holders(&cb, &begun), 1);
            assert_eq!(slots_taken(&cb), 1);
        });
    }
}

/// After a probe fails nobody is admitted until a whole new cooldown has
/// passed, not even a request that saw the last one elapse.
#[test]
fn a_reopened_circuit_waits_for_its_own_cooldown() {
    loom::model(|| {
        let cb = Arc::new(cooled_down(1, 1));
        let fail = |cb: &CircuitBreaker| cb.try_acquire().is_some_and(ProbePermit::failure);
        let failed = race(&cb, vec![Box::new(fail), Box::new(fail)]);
        assert_eq!(count(&failed), 1);
        assert_eq!(cb.state_value(), STATE_OPEN);
        assert!(!cb.would_allow());
        advance(COOLDOWN);
        assert!(cb.would_allow());
    });
}

/// A circuit that reopens when its probe window is about to expire gives
/// nobody the time the probe window had: whoever is admitted got in before it
/// reopened.
#[test]
fn a_reopened_circuit_does_not_inherit_the_window_before() {
    loom::model(|| {
        let cb = Arc::new(cooled_down(1, 1));
        let probe = begin(&cb).unwrap();
        advance(COOLDOWN / 2);
        let begun = race(
            &cb,
            vec![
                Box::new(move |cb| {
                    assert!(permit(cb, probe).failure());
                    None
                }),
                Box::new(|_| {
                    advance(COOLDOWN / 2);
                    None
                }),
                Box::new(begin),
            ],
        );
        assert_eq!(cb.state_value(), STATE_OPEN);
        let epoch = |admitted| match admitted {
            Admitted::Closed => panic!("the circuit was never closed"),
            Admitted::Probe { epoch, .. } => epoch,
        };
        for admitted in begun.into_iter().flatten() {
            assert_eq!(epoch(admitted), epoch(probe));
        }
    });
}

/// Two probes deliver the last two successes needed: both count, and one of
/// them closes the circuit.
#[test]
fn concurrent_successes_close_the_circuit_once() {
    loom::model(|| {
        let cb = Arc::new(cooled_down(2, 2));
        let succeed = |cb: &CircuitBreaker| cb.try_acquire().unwrap().success();
        let closed = race(&cb, vec![Box::new(succeed), Box::new(succeed)]);
        assert_eq!(count(&closed), 1);
        assert_eq!(cb.cell.load(Ordering::Acquire), CLOSED_WORD);
        assert_eq!(cb.consecutive_failures.load(Ordering::Acquire), 0);
    });
}

/// Of a success and a failure that would each end the HalfOpen episode, the
/// first does and the other changes nothing.
#[test]
fn a_success_and_a_failure_do_not_both_end_an_episode() {
    loom::model(|| {
        let cb = Arc::new(cooled_down(2, 1));
        let (first, second) = (begin(&cb).unwrap(), begin(&cb).unwrap());
        let ended = race(
            &cb,
            vec![
                Box::new(move |cb| permit(cb, first).success()),
                Box::new(move |cb| permit(cb, second).failure()),
            ],
        );
        assert_eq!(count(&ended), 1);
        let expected = if ended[0] { STATE_CLOSED } else { STATE_OPEN };
        assert_eq!(cb.state_value(), expected);
    });
}

/// A probe that ends after its episode did changes nothing in the next one,
/// even when that one starts at the same moment.
#[test]
fn a_probe_of_an_ended_episode_changes_nothing_in_the_next() {
    loom::model(|| {
        let cb = Arc::new(cooled_down(2, 1));
        let (first, second) = (begin(&cb).unwrap(), begin(&cb).unwrap());
        let begun = race(
            &cb,
            vec![
                Box::new(move |cb| {
                    if !permit(cb, first).failure() {
                        // The other probe closed the circuit first.
                        return None;
                    }
                    advance(COOLDOWN);
                    begin(cb)
                }),
                Box::new(move |cb| {
                    let _ = permit(cb, second).success();
                    None
                }),
            ],
        );
        if begun[0].is_some() {
            assert_eq!(cb.state_value(), STATE_HALF_OPEN);
            assert_eq!(holders(&cb, &begun), 1);
            assert_eq!(slots_taken(&cb), 1);
        } else {
            assert_eq!(cb.state_value(), STATE_CLOSED);
        }
    });
}

/// Failures of requests admitted while Closed are all counted, and one of
/// them trips the circuit.
#[test]
fn concurrent_failures_trip_the_circuit_once() {
    for threshold in [1, 2] {
        loom::model(move || {
            let cb = Arc::new(CircuitBreaker::new(threshold, COOLDOWN, 1, 1));
            let fail = |cb: &CircuitBreaker| permit(cb, Admitted::Closed).failure();
            let tripped = race(&cb, vec![Box::new(fail), Box::new(fail)]);
            assert_eq!(count(&tripped), 1);
            assert_eq!(cb.state_value(), STATE_OPEN);
        });
    }
}

/// Observers see every transition once, in the order they happened, whichever
/// threads made them, and none is left unreported when the last call returns.
#[test]
fn observers_see_transitions_in_order() {
    loom::model(|| {
        // Loom's lock, so that another thread may run just before an observer
        // does.
        let seen = std::sync::Arc::new(crate::sync::Mutex::new(Vec::new()));
        let log = std::sync::Arc::clone(&seen);
        // Without a cooldown the circuit changes state at every request.
        let cb = Arc::new(
            CircuitBreaker::new(1, Duration::ZERO, 1, 1).with_on_state_change(std::sync::Arc::new(
                move |old, new| log.lock().unwrap().push((old, new)),
            )),
        );
        let _ = race(
            &cb,
            vec![
                Box::new(|cb| cb.try_acquire().is_some_and(ProbePermit::failure)),
                Box::new(|cb| cb.try_acquire().is_some_and(ProbePermit::failure)),
            ],
        );

        let seen = seen.lock().unwrap().clone();
        let mut state = STATE_CLOSED;
        for &(old, new) in &seen {
            assert_eq!(old, state, "out of order: {seen:?}");
            state = new;
        }
        assert_eq!(state, cb.state_value(), "missing: {seen:?}");
    });
}

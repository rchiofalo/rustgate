// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Regression tests for #1888: every request the circuit breaker admits
//! must report how it ended.
//!
//! A request admitted while a target is half-open holds a probe slot.
//! The publisher used to return without reporting on several paths (a
//! terminal 4xx, an oversized or unserializable message, a message
//! buffered into a batch), so the slots stayed taken and the target
//! dead-lettered everything as `circuit_open` although the endpoint was
//! healthy.
//!
//! Since #1886 a full probe window expires one cooldown after it
//! started, which would hide such a leak from a test that waits long
//! enough. These tests therefore use a cooldown of several seconds and
//! require recovery within a fraction of it ([`PROMPT`]), counted from
//! the moment the first cooldown ends: a leaked slot cannot be written
//! off in that time.

#![allow(clippy::panic, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use rustgate_core::identity::Identity;
use rustgate_core::message::{Destination, MessageType, Metadata, RoutableMessage};
use rustgate_http::HttpPublisher;
use rustgate_http::config::{HttpConfig, RetryConfig, TargetConfig};
use wiremock::matchers::{method, path as wpath};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// Circuit cooldown. Long enough that the expiry of a half-open probe
/// window (one cooldown after the window starts) cannot rescue a test.
const COOLDOWN_SECS: u64 = 4;
const COOLDOWN: Duration = Duration::from_secs(COOLDOWN_SECS);

/// How long recovery may take, counted from the end of the cooldown.
/// The requests involved take milliseconds; a leaked probe slot costs
/// the rest of the cooldown.
const PROMPT: Duration = Duration::from_millis(1500);

/// `max-payload-bytes` for the oversize test.
const PAYLOAD_LIMIT: usize = 256;

fn msg_with_payload(cn: &str, payload: Vec<u8>) -> RoutableMessage {
    RoutableMessage {
        source: Identity {
            cn: cn.into(),
            fingerprint: Default::default(),
            groups: BTreeSet::from(["alpha".to_string()]),
            tenant: None,
            spiffe_id: None,
            attributes: Arc::new(Default::default()),
        },
        destination: Destination::Broadcast,
        payload: Bytes::from(payload),
        metadata: Metadata::new(SystemTime::now(), "tcp".to_string(), MessageType::Position),
        entity: None,
    }
}

fn msg(cn: &str) -> RoutableMessage {
    msg_with_payload(cn, b"<event uid='half-open-test'/>".to_vec())
}

/// Answers the n-th request with the n-th scripted status, and every
/// request after the script with 200.
struct Script {
    statuses: Vec<u16>,
    served: AtomicUsize,
}

impl Respond for Script {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        let n = self.served.fetch_add(1, Ordering::SeqCst);
        ResponseTemplate::new(self.statuses.get(n).copied().unwrap_or(200))
    }
}

/// A publisher with one target pointed at a scripted endpoint.
///
/// The dispatch worker handles one message at a time, so messages
/// published in a burst reach the breaker strictly in order and each
/// one's outcome is recorded before the next is admitted.
struct Harness {
    server: MockServer,
    publisher: HttpPublisher,
    /// When the cooldown ended and recovery could begin.
    recovery_started: Instant,
}

impl Harness {
    /// `script` is the status of each request in order (200 afterwards).
    /// The target trips on its first terminal failure; `configure`
    /// adjusts the rest (`None` probe limits are the shipped defaults:
    /// 3 probes, 2 successes).
    async fn start(script: &[u16], configure: impl FnOnce(&mut TargetConfig)) -> Self {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(wpath("/webhook"))
            .respond_with(Script {
                statuses: script.to_vec(),
                served: AtomicUsize::new(0),
            })
            .mount(&server)
            .await;

        let mut target = TargetConfig {
            name: "probed".to_string(),
            url: format!("{}/webhook", server.uri()),
            method: None,
            auth: None,
            tls: None,
            timeout_secs: Some(5),
            format: None,
            filter: None,
            retry: Some(RetryConfig {
                max_attempts: Some(1),
                backoff_base_secs: Some(0),
                circuit_breaker_threshold: Some(1),
                circuit_breaker_cooldown_secs: Some(COOLDOWN_SECS),
                half_open_max_probes: None,
                half_open_success_threshold: None,
            }),
            enabled: None,
            headers: None,
            max_payload_bytes: None,
            rate_limit_per_sec: None,
            capture_response_body: None,
            max_response_body_bytes: None,
            batch_enabled: None,
            batch_max_messages: None,
            batch_max_bytes: None,
            batch_format: None,
        };
        configure(&mut target);

        let publisher = HttpPublisher::new(HttpConfig {
            instance_id: Some("half-open-test".to_string()),
            targets: vec![target],
            dlq_dir: None,
            dlq_key_file: None,
            dlq_max_bytes: None,
            dlq_max_target_bytes: None,
            allow_private_urls: true, // wiremock binds to 127.0.0.1
        })
        .unwrap();

        Self {
            server,
            publisher,
            recovery_started: Instant::now(),
        }
    }

    /// Publish `messages` messages that end in the scripted failure
    /// (`requests` HTTP requests in all), check the circuit opened, and
    /// wait out the cooldown. On return the next admitted request moves
    /// the target to half-open.
    async fn trip(&mut self, messages: usize, requests: usize) {
        for i in 0..messages {
            self.publisher.publish(&msg(&format!("trip-{i}")));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.request_count().await < requests || self.publisher.is_healthy() {
            assert!(Instant::now() < deadline, "the scripted failure trips it");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(self.request_count().await, requests);
        tokio::time::sleep(COOLDOWN + Duration::from_millis(100)).await;
        self.recovery_started = Instant::now();
    }

    fn publish(&self, cn: &str) {
        self.publisher.publish(&msg(cn));
    }

    async fn bodies(&self) -> Vec<String> {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| String::from_utf8_lossy(&r.body).into_owned())
            .collect()
    }

    async fn request_count(&self) -> usize {
        self.server.received_requests().await.unwrap().len()
    }

    /// Whether `ready` became true within [`PROMPT`] of the cooldown
    /// ending, i.e. long before a probe window could expire.
    async fn promptly(&self, mut ready: impl AsyncFnMut(&Self) -> bool) -> bool {
        let deadline = self.recovery_started + PROMPT;
        loop {
            if ready(self).await {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Require `requests` requests in all and a closed circuit, promptly.
    async fn assert_recovered(&self, requests: usize, what: &str) {
        let recovered = self
            .promptly(async |h| h.request_count().await >= requests && h.publisher.is_healthy())
            .await;
        assert!(
            recovered,
            "{what}: want {requests} requests and a closed circuit within {PROMPT:?}, \
             got {} requests, healthy={}",
            self.request_count().await,
            self.publisher.is_healthy(),
        );
        assert_eq!(self.request_count().await, requests, "{what}");
    }

    /// Whether some request body carried the message from `cn`.
    async fn was_sent(&self, cn: &str) -> bool {
        let needle = format!("\"{cn}\"");
        self.bodies().await.iter().any(|b| b.contains(&needle))
    }
}

fn limits(target: &mut TargetConfig, probes: u32, successes: u32) {
    let retry = target.retry.as_mut().unwrap();
    retry.half_open_max_probes = Some(probes);
    retry.half_open_success_threshold = Some(successes);
}

/// The reproducer from #1888, inverted. Shipped defaults (3 probes, 2
/// successes): two probes get a 4xx and one succeeds. The endpoint is
/// healthy from then on and everything after is delivered at once.
///
/// This was stuck for good before #1886. Since then a successful probe
/// frees its slot, so two leaked slots out of three no longer wedge the
/// target and this test alone would not notice a 4xx that keeps its
/// slot; the next test fills the window and does.
#[tokio::test]
async fn default_limits_recover_after_two_4xx_probes() {
    let mut h = Harness::start(&[500, 400, 401, 200], |_| {}).await;
    h.trip(1, 1).await;

    for cn in ["probe-0", "probe-1", "probe-2"] {
        h.publish(cn);
    }
    for i in 0..20 {
        h.publish(&format!("after-{i}"));
    }

    h.assert_recovered(1 + 3 + 20, "400/401/200 probes").await;
    for i in 0..20 {
        assert!(
            h.was_sent(&format!("after-{i}")).await,
            "after-{i} delivered"
        );
    }
}

/// Shipped defaults, and as many 4xx probes as there are probe slots.
/// Had each 4xx kept its slot, the window would be full and the healthy
/// endpoint unreachable for the rest of the cooldown.
#[tokio::test]
async fn default_limits_recover_after_a_full_window_of_4xx_probes() {
    let mut h = Harness::start(&[500, 400, 401, 403], |_| {}).await;
    h.trip(1, 1).await;

    for cn in ["probe-0", "probe-1", "probe-2"] {
        h.publish(cn);
    }
    for i in 0..10 {
        h.publish(&format!("after-{i}"));
    }

    h.assert_recovered(1 + 3 + 10, "400/401/403 probes").await;
    for i in 0..10 {
        assert!(
            h.was_sent(&format!("after-{i}")).await,
            "after-{i} delivered"
        );
    }
}

/// One probe slot, and the probe gets a 404: the very next message is
/// admitted and closes the circuit.
#[tokio::test]
async fn single_probe_404_admits_the_next_message_at_once() {
    let mut h = Harness::start(&[500, 404], |t| limits(t, 1, 1)).await;
    h.trip(1, 1).await;

    h.publish("probe");
    h.publish("next");

    h.assert_recovered(1 + 2, "404 probe").await;
    assert!(h.was_sent("next").await);
}

/// Every probe gets a 4xx. Documented behaviour: the target stays
/// half-open (no success closes it, no failure reopens it) and keeps
/// sending, so no message is shed as `circuit_open`; the first success
/// that comes along counts and the circuit closes.
#[tokio::test]
async fn all_4xx_traffic_keeps_flowing_and_the_target_stays_half_open() {
    const DENIED: usize = 8;
    for (probes, successes) in [(1, 1), (3, 2)] {
        let mut script = vec![500];
        script.extend([403; DENIED]);
        let mut h = Harness::start(&script, |t| limits(t, probes, successes)).await;
        h.trip(1, 1).await;

        for i in 0..DENIED {
            h.publish(&format!("denied-{i}"));
        }
        // The tripping request, then every denied message.
        let all_sent = h.promptly(async |h| h.request_count().await > DENIED).await;
        assert!(
            all_sent,
            "{probes} probes: every 4xx message reaches the endpoint, got {} of {DENIED}",
            h.request_count().await - 1
        );
        assert!(
            !h.publisher.is_healthy(),
            "{probes} probes: a 4xx is not a success, the target stays half-open"
        );

        // The endpoint starts accepting: recovery needs only the
        // configured number of successes, immediately.
        for i in 0..successes {
            h.publish(&format!("accepted-{i}"));
        }
        let requests = 1 + DENIED + usize::try_from(successes).unwrap();
        h.assert_recovered(requests, "first successes after all-4xx")
            .await;
    }
}

/// Oversized messages are dropped before the breaker admits them, both
/// as the first message after the cooldown and inside a half-open
/// window, so they take no probe slot. With one slot and two successes
/// needed, a single leaked slot would block the second probe.
#[tokio::test]
async fn oversized_messages_in_half_open_take_no_probe_slot() {
    let mut h = Harness::start(&[500], |t| {
        limits(t, 1, 2);
        t.max_payload_bytes = Some(PAYLOAD_LIMIT);
    })
    .await;
    h.trip(1, 1).await;

    let oversized = |cn: &str| msg_with_payload(cn, vec![b'x'; PAYLOAD_LIMIT + 1]);
    h.publisher.publish(&oversized("big-0"));
    h.publish("probe-0");
    h.publisher.publish(&oversized("big-1"));
    h.publish("probe-1");

    h.assert_recovered(1 + 2, "oversized messages around the probes")
        .await;
    assert!(h.was_sent("probe-0").await && h.was_sent("probe-1").await);
    assert!(!h.was_sent("big-0").await && !h.was_sent("big-1").await);
}

/// Batching: a message buffered without a flush holds no probe slot, and
/// the flush request is the probe. With a batch larger than the probe
/// limit the old code admitted `limit` messages, kept their slots, shed
/// the rest and never filled a batch.
#[tokio::test]
async fn batching_in_half_open_flushes_and_recovers() {
    const BATCH: usize = 5;
    // (3, 2) are the shipped defaults; one slot is the strictest case.
    for (probes, successes) in [(3, 2), (1, 2)] {
        let mut h = Harness::start(&[500], |t| {
            limits(t, probes, successes);
            t.batch_enabled = Some(true);
            t.batch_max_messages = Some(BATCH);
        })
        .await;
        // The first full batch is one request, answered 500.
        h.trip(BATCH, 1).await;

        // Two batches: two probes, two successes.
        for i in 0..2 * BATCH {
            h.publish(&format!("batched-{i}"));
        }

        h.assert_recovered(1 + 2, "two batch flushes").await;
        for i in 0..2 * BATCH {
            assert!(
                h.was_sent(&format!("batched-{i}")).await,
                "{probes} probes: batched-{i} delivered"
            );
        }
    }
}

/// A request that is retried reports one outcome for its one admission:
/// the retried attempts report nothing and the final 200 counts once.
/// With one slot and two successes needed, the second message can only
/// close the circuit if the first freed its slot exactly once and was
/// counted exactly once.
#[tokio::test]
async fn a_retried_probe_reports_one_outcome() {
    // Three attempts fail the first message; the probe is answered
    // 503, 503, 200; the second probe 200.
    let mut h = Harness::start(&[500, 500, 500, 503, 503, 200], |t| {
        limits(t, 1, 2);
        t.retry.as_mut().unwrap().max_attempts = Some(3);
    })
    .await;
    h.trip(1, 3).await;

    h.publish("retried");
    assert!(
        h.promptly(async |h| h.request_count().await >= 3 + 3).await,
        "the probe is retried to success"
    );
    // Give the worker time to record the outcome of the final attempt.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !h.publisher.is_healthy(),
        "one admission, one success: not yet the two needed"
    );

    h.publish("second");
    h.assert_recovered(3 + 3 + 1, "second probe").await;
}

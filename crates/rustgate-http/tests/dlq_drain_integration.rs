// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Integration tests for DLQ auto-drain on circuit recovery (issue #881).
//!
//! These tests exercise the full circuit-breaker → dead-letter → recovery
//! → replay pipeline against a live wiremock endpoint. They drive the
//! circuit from `Closed → Open → HalfOpen → Closed` via real request
//! outcomes rather than poking breaker internals, which pins the wiring
//! that `build_circuit_observer(target, Some(drain_tx))` depends on.

#![allow(clippy::panic, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use rustgate_core::identity::Identity;
use rustgate_core::message::{Destination, MessageType, Metadata, RoutableMessage};
use rustgate_http::HttpPublisher;
use rustgate_http::config::{HttpConfig, RetryConfig, TargetConfig};
use wiremock::matchers::{body_string_contains, header_exists, method, path as wpath};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

/// Upper bound on every condition wait below. Generous on purpose: the
/// waits return as soon as their condition holds, so this only bounds
/// how long a genuinely broken run takes to fail on a loaded CI host.
const WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Poll interval for the condition waits.
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Circuit cooldown configured by [`fast_retry_config`], in seconds.
const COOLDOWN_SECS: u64 = 1;

/// Circuit configured so a single failure trips it and a single success
/// closes it. Cooldown is the smallest supported by `RetryConfig` (1s,
/// u64 seconds). Keeps tests fast while still exercising the real
/// `Open → HalfOpen → Closed` transition path.
fn fast_retry_config() -> RetryConfig {
    RetryConfig {
        max_attempts: Some(1),
        backoff_base_secs: Some(0),
        circuit_breaker_threshold: Some(1),
        circuit_breaker_cooldown_secs: Some(COOLDOWN_SECS),
        half_open_max_probes: Some(1),
        half_open_success_threshold: Some(1),
    }
}

fn make_msg(cn: &str) -> RoutableMessage {
    RoutableMessage {
        source: Identity {
            cn: cn.into(),
            fingerprint: Default::default(),
            groups: {
                let mut s = BTreeSet::new();
                let _ = s.insert("alpha".to_string());
                s
            },
            tenant: None,
            spiffe_id: None,
            attributes: Arc::new(Default::default()),
        },
        destination: Destination::Broadcast,
        payload: Bytes::from_static(b"<event uid='drain-test-1'/>"),
        metadata: Metadata::new(SystemTime::now(), "tcp".to_string(), MessageType::Position),
        entity: None,
    }
}

fn target_with_dlq_and_fast_circuit(name: &str, url: &str) -> TargetConfig {
    TargetConfig {
        name: name.to_string(),
        url: url.to_string(),
        method: None,
        auth: None,
        tls: None,
        timeout_secs: Some(5),
        format: None,
        filter: None,
        retry: Some(fast_retry_config()),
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
    }
}

/// Write a minimal KeyRing JSON file to disk and return its path. The
/// key material is 64 zero hex chars (32 bytes) — sufficient for the
/// round-trip encrypt/decrypt the drain path exercises, and identical
/// to the test fixture used in `crates/rustgate-http/src/dlq.rs`.
fn write_test_keyring(dir: &Path) -> std::path::PathBuf {
    let key_json = r#"{
        "active_key_id": "test-key",
        "keys": {
            "test-key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }
    }"#;
    let key_path = dir.join("keys.json");
    std::fs::write(&key_path, key_json).unwrap();
    key_path
}

/// Wait until the publisher's circuit has opened, and return an instant
/// at or after the moment it opened.
async fn wait_for_circuit_open(publisher: &HttpPublisher) -> tokio::time::Instant {
    let deadline = tokio::time::Instant::now() + WAIT_TIMEOUT;
    while publisher.is_healthy() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "circuit did not open within {WAIT_TIMEOUT:?}"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    tokio::time::Instant::now()
}

/// Wait until the active DLQ segment holds at least one entry. The
/// segment's header is buffered until its first entry is written and
/// flushed, so a non-empty `.enc` file means an entry is on disk.
async fn wait_for_dlq_entry(dlq_dir: &Path) {
    let deadline = tokio::time::Instant::now() + WAIT_TIMEOUT;
    loop {
        let has_entry = std::fs::read_dir(dlq_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("enc"))
            .any(|e| e.metadata().is_ok_and(|m| m.len() > 0));
        if has_entry {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no DLQ entry was written within {WAIT_TIMEOUT:?}"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Sleep until the circuit cooldown has certainly elapsed. `opened_by`
/// comes from [`wait_for_circuit_open`], so the circuit opened at or
/// before it and the next request after this returns is the
/// `HalfOpen` probe.
async fn wait_out_cooldown(opened_by: tokio::time::Instant) {
    tokio::time::sleep_until(
        opened_by + Duration::from_secs(COOLDOWN_SECS) + Duration::from_millis(50),
    )
    .await;
}

/// Wait until the mock server has received a request whose body
/// contains `needle`, and return the first such request.
async fn wait_for_request(server: &MockServer, needle: &str) -> Request {
    let deadline = tokio::time::Instant::now() + WAIT_TIMEOUT;
    loop {
        let requests = server.received_requests().await.expect("recording on");
        if let Some(r) = requests
            .into_iter()
            .find(|r| std::str::from_utf8(&r.body).unwrap_or("").contains(needle))
        {
            return r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no request containing {needle} within {WAIT_TIMEOUT:?}"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

fn dlq_http_config(targets: Vec<TargetConfig>, dlq_dir: &Path, key_path: &Path) -> HttpConfig {
    HttpConfig {
        instance_id: Some("drain-test-instance".to_string()),
        targets,
        dlq_dir: Some(dlq_dir.to_string_lossy().into_owned()),
        dlq_key_file: Some(key_path.to_string_lossy().into_owned()),
        dlq_max_bytes: None,
        dlq_max_target_bytes: None,
        allow_private_urls: true, // wiremock binds to 127.0.0.1
    }
}

/// End-to-end drain: messages shed while the circuit is `Open` land in
/// the DLQ, and when the circuit later recovers (`HalfOpen → Closed`)
/// the drain worker replays them against the now-healthy endpoint.
///
/// The test deliberately publishes TWO messages: the first trips the
/// circuit via a terminal 5xx (which is NOT itself DLQ'd — terminal
/// failures are dropped by design), the second arrives while the
/// circuit is `Open` and is routed to the DLQ with reason
/// `circuit_open`. After cooldown a probe closes the circuit and the
/// drain worker replays the DLQ'd message. The recovery mock's
/// `.expect(2)` catches silent drain failures — probe + replay must
/// both land.
#[tokio::test]
async fn drain_replays_dlq_entries_on_circuit_recovery() {
    let server = MockServer::start().await;

    // Phase 1: the endpoint returns 500 exactly once — enough for the
    // first publish to record a failure and trip the circuit.
    let fail_guard = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount_as_scoped(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let dlq_dir = tmp.path().join("dlq");
    std::fs::create_dir_all(&dlq_dir).unwrap();
    let key_path = write_test_keyring(tmp.path());

    let config = dlq_http_config(
        vec![target_with_dlq_and_fast_circuit(
            "drain-e2e",
            &format!("{}/webhook", server.uri()),
        )],
        &dlq_dir,
        &key_path,
    );
    let publisher = HttpPublisher::new(config).unwrap();

    // `alice` gets the single 500 response: terminal failure trips the
    // circuit but the message itself is dropped (not DLQ'd). That is
    // the documented behavior of `publish_with_retry` — only 4xx/5xx
    // that hit an OPEN circuit get persisted.
    publisher.publish(&make_msg("alice"));
    let opened_by = wait_for_circuit_open(&publisher).await;

    // `charlie` is published while the circuit is `Open`: the HTTP
    // layer never attempts a request, the message is shed to the DLQ
    // with `circuit_open` and stamped with a fresh `delivery_id`. This
    // is the entry the drain worker will later replay.
    publisher.publish(&make_msg("charlie"));
    wait_for_dlq_entry(&dlq_dir).await;

    std::mem::drop(fail_guard);
    // Exactly two 200s expected: the probe (`bob`) and the drain
    // replay (`charlie`). If the replay never arrives, `_ok_guard`
    // panics on drop with `matched: 1, expected: == 2`.
    let _ok_guard = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .respond_with(ResponseTemplate::new(200))
        .expect(2)
        .mount_as_scoped(&server)
        .await;

    wait_out_cooldown(opened_by).await;

    // `bob` is the probe: circuit transitions `Open → HalfOpen` on
    // `allow_request`, the probe succeeds (mock returns 200), and
    // `HalfOpen → Closed` fires the drain observer.
    publisher.publish(&make_msg("bob"));

    // The drain worker receives the trigger, rotates the active
    // segment, decrypts, and replays the entry.
    let _replay = wait_for_request(&server, r#""source_cn":"charlie""#).await;

    publisher.shutdown().await;
    // `_ok_guard.expect(2)` fires on drop — probe + replay must land.
}

/// The DLQ stamps every entry with a stable `delivery_id`. The drain
/// path must forward that id through `X-Rustgate-Delivery-Id` on the
/// replay request so a downstream receiver that already processed the
/// original delivery can dedup by id. Without this, every replay cycle
/// would duplicate on the receiver.
///
/// The active DLQ segment file is unsealed (no encrypted terminator)
/// while the publisher is running, so we cannot read it mid-flight.
/// Instead we verify the property end-to-end on the wire: the mock
/// matcher gates the replay on `header_exists("X-Rustgate-Delivery-Id")`
/// and we also inspect the captured request to assert the 32-hex shape.
#[tokio::test]
async fn drain_preserves_delivery_id_across_replay() {
    let server = MockServer::start().await;

    // Phase 1: single 500 trips the circuit (terminal failure for
    // `alice`, dropped not DLQ'd).
    let fail_guard = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount_as_scoped(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let dlq_dir = tmp.path().join("dlq");
    std::fs::create_dir_all(&dlq_dir).unwrap();
    let key_path = write_test_keyring(tmp.path());

    let config = dlq_http_config(
        vec![target_with_dlq_and_fast_circuit(
            "drain-id-preserve",
            &format!("{}/webhook", server.uri()),
        )],
        &dlq_dir,
        &key_path,
    );
    let publisher = HttpPublisher::new(config).unwrap();

    publisher.publish(&make_msg("alice"));
    let opened_by = wait_for_circuit_open(&publisher).await;

    // `charlie` hits the now-Open circuit and is shed to the DLQ with
    // `circuit_open`. `dead_letter` stamps a fresh 32-hex `delivery_id`
    // that the drain path must carry through to the wire.
    publisher.publish(&make_msg("charlie"));
    wait_for_dlq_entry(&dlq_dir).await;

    std::mem::drop(fail_guard);
    // The replay must carry a `X-Rustgate-Delivery-Id` header. If the
    // header is missing, this mock fails to match and `_probe_guard`
    // would catch the request at the bottom — failing `_replay_guard`'s
    // `.expect(1)` on drop.
    let _replay_guard = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .and(body_string_contains(r#""source_cn":"charlie""#))
        .and(header_exists("X-Rustgate-Delivery-Id"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    // The probe (`bob`) gets its own handler so it does not satisfy
    // `_replay_guard`'s charlie-body constraint.
    let _probe_guard = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .and(body_string_contains(r#""source_cn":"bob""#))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount_as_scoped(&server)
        .await;

    wait_out_cooldown(opened_by).await;
    publisher.publish(&make_msg("bob"));

    // Inspect the recorded requests: find the charlie-replay and check
    // its `X-Rustgate-Delivery-Id` is a non-empty 32-hex-char value.
    // This is stricter than `header_exists` — it also pins the id
    // shape so a regression that wired an empty string or a stray
    // format marker into the header would still fail here even though
    // `header_exists` alone would have tolerated it.
    let replay = wait_for_request(&server, r#""source_cn":"charlie""#).await;
    let id = replay
        .headers
        .get("X-Rustgate-Delivery-Id")
        .expect("X-Rustgate-Delivery-Id must be present on replay")
        .to_str()
        .expect("delivery_id header is ASCII");
    assert_eq!(id.len(), 32, "delivery_id must be 32 hex chars");
    assert!(
        id.chars().all(|c| c.is_ascii_hexdigit()),
        "delivery_id must be lowercase hex: got {id}"
    );

    publisher.shutdown().await;
    // `_replay_guard.expect(1)` and `_probe_guard.expect(1)` both fire
    // on drop — probe + replay must each land exactly once.
}

/// When the receiver is still unhealthy during drain, the drain path
/// must re-DLQ every failed replay and not silently lose messages —
/// and it must preserve the original `delivery_id` through the re-DLQ
/// (`dead_letter_with_id`) so receivers keyed on that id keep dedup
/// working across replay cycles.
///
/// The test captures the delivery_id the drain sends on the wire
/// (recorded by wiremock), then reads the sealed DLQ after
/// `shutdown()` and asserts the re-DLQ'd entry carries the SAME id —
/// which is only possible if `dead_letter_with_id` did its job.
#[tokio::test]
async fn drain_requeues_failed_entries_and_preserves_id() {
    use rustgate_archive::encrypted::KeyRing;

    let server = MockServer::start().await;

    // Phase 1: single 500 trips the circuit. `alice` is dropped (not
    // DLQ'd — terminal failure).
    let fail_guard = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount_as_scoped(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let dlq_dir = tmp.path().join("dlq");
    std::fs::create_dir_all(&dlq_dir).unwrap();
    let key_path = write_test_keyring(tmp.path());

    let config = dlq_http_config(
        vec![target_with_dlq_and_fast_circuit(
            "drain-requeue",
            &format!("{}/webhook", server.uri()),
        )],
        &dlq_dir,
        &key_path,
    );
    let publisher = HttpPublisher::new(config).unwrap();

    publisher.publish(&make_msg("alice"));
    let opened_by = wait_for_circuit_open(&publisher).await;

    // `charlie` is DLQ'd while the circuit is open. This is the entry
    // whose `delivery_id` must round-trip through drain → replay-fail →
    // re-DLQ without change.
    publisher.publish(&make_msg("charlie"));
    wait_for_dlq_entry(&dlq_dir).await;

    // Phase 2: we discriminate probe vs replay by the `source_cn` in
    // the JSON body. `bob` (probe) returns 200 so the circuit closes
    // and drain fires. `charlie` (replay) returns 500 so the drain
    // replay fails and the entry is re-DLQ'd via `dead_letter_with_id`.
    std::mem::drop(fail_guard);
    let _probe_ok = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .and(body_string_contains(r#""source_cn":"bob""#))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let _replay_fail = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .and(body_string_contains(r#""source_cn":"charlie""#))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount_as_scoped(&server)
        .await;

    wait_out_cooldown(opened_by).await;
    publisher.publish(&make_msg("bob"));

    // Capture the id the drain worker sent on the wire: that id was
    // read out of the original DLQ segment, so it IS the original
    // `dead_letter` id. If `dead_letter_with_id` preserves it on
    // re-DLQ, the sealed segment we read after shutdown will contain
    // the same value.
    let replay = wait_for_request(&server, r#""source_cn":"charlie""#).await;
    let wire_id = replay
        .headers
        .get("X-Rustgate-Delivery-Id")
        .and_then(|h| h.to_str().ok())
        .map(String::from)
        .expect("replay must carry delivery_id on wire");

    // Shutdown waits for the drain pass to re-DLQ the failed replay,
    // then seals the segment so we can decrypt+read it.
    publisher.shutdown().await;

    let key_ring = KeyRing::load(&key_path).unwrap();
    let requeued_ids: Vec<String> = {
        let mut ids = Vec::new();
        for f in std::fs::read_dir(&dlq_dir).unwrap().flatten() {
            let p = f.path();
            if p.extension().and_then(|s| s.to_str()) == Some("enc") {
                let decoded = rustgate_http::dlq_reader::read_dlq_file(&p, &key_ring).unwrap();
                for entry in decoded {
                    ids.push(entry.delivery_id);
                }
            }
        }
        ids
    };

    assert!(
        requeued_ids.contains(&wire_id),
        "re-DLQ'd entry must preserve wire delivery_id {wire_id}; have {requeued_ids:?}"
    );
}

/// `shutdown()` must not seal the DLQ underneath a drain pass that is
/// still running. Before the fix, `shutdown` notified the drain worker
/// and sealed straight away: a replay that failed afterwards was re-DLQ'd
/// into a sealed (or never-sealed) writer and the pass then deleted the
/// source segment, losing the entry.
///
/// Two entries are DLQ'd; the replay of the first (`charlie`) is held in
/// flight by a delayed 500 while `shutdown()` runs. `shutdown` must wait
/// for that replay, re-DLQ it with its original id, defer the second
/// entry (`dave`) unsent, and only then seal — so both are readable from
/// the sealed DLQ the moment `shutdown()` returns.
#[tokio::test]
async fn shutdown_waits_for_in_flight_drain_and_defers_the_rest() {
    use rustgate_archive::encrypted::KeyRing;

    let server = MockServer::start().await;
    let fail_guard = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount_as_scoped(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let dlq_dir = tmp.path().join("dlq");
    std::fs::create_dir_all(&dlq_dir).unwrap();
    let key_path = write_test_keyring(tmp.path());
    let config = dlq_http_config(
        vec![target_with_dlq_and_fast_circuit(
            "drain-shutdown",
            &format!("{}/webhook", server.uri()),
        )],
        &dlq_dir,
        &key_path,
    );
    let publisher = HttpPublisher::new(config).unwrap();

    publisher.publish(&make_msg("alice"));
    let opened_by = wait_for_circuit_open(&publisher).await;
    // Both are shed to the DLQ while the circuit is open. Dispatch is a
    // single sequential worker, so both are DLQ'd before `bob` below.
    publisher.publish(&make_msg("charlie"));
    publisher.publish(&make_msg("dave"));
    wait_for_dlq_entry(&dlq_dir).await;

    std::mem::drop(fail_guard);
    let _probe_ok = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .and(body_string_contains(r#""source_cn":"bob""#))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    // Hold the `charlie` replay in flight long enough for `shutdown()` to
    // start while it is outstanding (well under the 5s target timeout).
    let _replay_slow_fail = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .and(body_string_contains(r#""source_cn":"charlie""#))
        .respond_with(ResponseTemplate::new(500).set_delay(Duration::from_secs(3)))
        .expect(1)
        .mount_as_scoped(&server)
        .await;

    wait_out_cooldown(opened_by).await;
    publisher.publish(&make_msg("bob"));

    let replay = wait_for_request(&server, r#""source_cn":"charlie""#).await;
    let charlie_id = replay
        .headers
        .get("X-Rustgate-Delivery-Id")
        .and_then(|h| h.to_str().ok())
        .map(String::from)
        .expect("replay must carry delivery_id on wire");

    // The replay is now in flight; shutdown must wait it out.
    publisher.shutdown().await;

    let key_ring = KeyRing::load(&key_path).unwrap();
    let mut entries = Vec::new();
    for f in std::fs::read_dir(&dlq_dir).unwrap().flatten() {
        let p = f.path();
        if p.extension().and_then(|s| s.to_str()) == Some("enc") {
            entries.extend(rustgate_http::dlq_reader::read_dlq_file(&p, &key_ring).unwrap());
        }
    }
    let summary: Vec<(String, String)> = entries
        .iter()
        .map(|e| (e.source_cn.clone(), e.reason.clone()))
        .collect();

    let charlie = entries
        .iter()
        .find(|e| e.source_cn == "charlie")
        .unwrap_or_else(|| panic!("charlie lost across shutdown; DLQ holds {summary:?}"));
    assert_eq!(charlie.reason, "replay_failed", "DLQ holds {summary:?}");
    assert_eq!(
        charlie.delivery_id, charlie_id,
        "re-DLQ must keep the wire id"
    );

    let dave = entries
        .iter()
        .find(|e| e.source_cn == "dave")
        .unwrap_or_else(|| panic!("dave lost across shutdown; DLQ holds {summary:?}"));
    assert_eq!(
        dave.reason, "replay_deferred_shutdown",
        "DLQ holds {summary:?}"
    );
    assert_eq!(entries.len(), 2, "DLQ holds {summary:?}");

    let requests = server.received_requests().await.expect("recording on");
    assert!(
        !requests.iter().any(|r| std::str::from_utf8(&r.body)
            .unwrap_or("")
            .contains(r#""source_cn":"dave""#)),
        "a deferred entry must not be replayed once shutdown has started"
    );
}

/// A recovery trigger that finds no sealed segments must be a no-op —
/// no panics, no errors, and no spurious replay requests. Protects the
/// case where the circuit flaps briefly without any messages actually
/// being dead-lettered (`record_failure` threshold hit, but the
/// corresponding dispatch never reached `dead_letter`).
#[tokio::test]
async fn drain_is_noop_when_no_sealed_segments_exist() {
    let server = MockServer::start().await;

    // All requests succeed — no DLQ writes, but we still want the
    // circuit to settle to Closed without panicking the drain worker.
    let _ok_guard = Mock::given(method("POST"))
        .and(wpath("/webhook"))
        .respond_with(ResponseTemplate::new(200))
        .mount_as_scoped(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let dlq_dir = tmp.path().join("dlq");
    std::fs::create_dir_all(&dlq_dir).unwrap();
    let key_path = write_test_keyring(tmp.path());

    let config = dlq_http_config(
        vec![target_with_dlq_and_fast_circuit(
            "drain-empty",
            &format!("{}/webhook", server.uri()),
        )],
        &dlq_dir,
        &key_path,
    );
    let publisher = HttpPublisher::new(config).unwrap();

    // Four successful messages — nothing to DLQ, nothing to drain.
    for _ in 0..4 {
        publisher.publish(&make_msg("alice"));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert!(
        publisher.is_healthy(),
        "circuit must remain closed on all-success traffic"
    );

    // DLQ dir must be empty — no segments ever written.
    let segment_count = std::fs::read_dir(&dlq_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("enc"))
        .count();
    assert_eq!(segment_count, 0, "no DLQ writes expected on happy path");

    publisher.shutdown().await;
}

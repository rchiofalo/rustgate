// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! HA subsystem integration tests.
//!
//! These tests require a real `nats-server` binary with JetStream support
//! in `$PATH`. If `nats-server` is not found, all tests are skipped gracefully.
//! Feature-gated on `ha` to match the crate feature.

#![cfg(feature = "ha")]
#![allow(clippy::panic, clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_nats::jetstream::kv::Store;
use rustgate_core::PeerId;
use rustgate_federation::ha::claims::ClaimManager;
use rustgate_federation::ha::registry::{ConnectionInfo, ConnectionRegistry, Direction, PodInfo};
use rustgate_federation::store::FederateStore;
use rustgate_federation::store::kv::KvStore;
use rustgate_test_utils::require_nats;

/// F-113: helper that constructs a typed [`PeerId`] for HA tests so the
/// integration suite can keep its compact `"peer-N"` string-literal
/// style while the underlying API now requires the typed wrapper.
fn pid(s: &str) -> PeerId {
    PeerId::new(s)
}

/// Upper bound on the registry condition waits below. They return as
/// soon as the condition holds; this only bounds how long a genuinely
/// broken run takes to fail.
const LIST_TIMEOUT: Duration = Duration::from_secs(30);

/// Poll `list_connections` until `done` accepts the listing, bounded by
/// [`LIST_TIMEOUT`], and return that listing.
///
/// These waits date from when `list_connections` scanned with async-nats
/// `Store::keys()`, which omitted any key re-put during the scan (#1924);
/// the registry's refresh loop re-puts every registration, so a listing
/// could come back short. It now lists keys from the stream state and
/// `list_connections_includes_a_registration_re_put_during_the_listing`
/// pins that. Waiting for the listing to converge stays as a guard: it
/// costs nothing when the first scan is already right.
async fn wait_for_listing(
    cr: &ConnectionRegistry,
    what: &str,
    done: impl Fn(&[ConnectionInfo]) -> bool,
) -> Vec<ConnectionInfo> {
    let deadline = tokio::time::Instant::now() + LIST_TIMEOUT;
    loop {
        let conns = cr.list_connections().await.expect("list connections");
        if done(&conns) {
            return conns;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: not reached within {LIST_TIMEOUT:?}; last listing {:?}",
            conns
                .iter()
                .map(|c| format!("{}.{}", c.pod_id, c.peer_id.as_str()))
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Scans in a row that must show the expected set before a wait accepts
/// it. With the old `Store::keys()` scan, a short listing could hide a key
/// that should be gone (#1924); three matching scans in a row, 50 ms
/// apart, could not. Kept as a guard alongside [`wait_for_listing`].
const CONFIRMING_SCANS: usize = 3;

/// Wait until `list_connections` shows exactly the `pod.peer` keys in
/// `expected` on [`CONFIRMING_SCANS`] consecutive scans, bounded by
/// [`LIST_TIMEOUT`], and return the last listing.
async fn wait_for_connections(cr: &ConnectionRegistry, expected: &[&str]) -> Vec<ConnectionInfo> {
    let mut want: Vec<String> = expected.iter().map(|k| (*k).to_string()).collect();
    want.sort();
    let deadline = tokio::time::Instant::now() + LIST_TIMEOUT;
    let mut streak = 0;
    loop {
        let conns = cr.list_connections().await.expect("list connections");
        let mut got: Vec<String> = conns
            .iter()
            .map(|c| format!("{}.{}", c.pod_id, c.peer_id.as_str()))
            .collect();
        got.sort();
        if got == want {
            streak += 1;
            if streak == CONFIRMING_SCANS {
                return conns;
            }
        } else {
            streak = 0;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected exactly {want:?} on {CONFIRMING_SCANS} consecutive scans within \
             {LIST_TIMEOUT:?}; last listing {got:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait until `list_pods`' per-pod connection counts match `expected`
/// (`(pod id, connections)`) on [`CONFIRMING_SCANS`] consecutive scans.
/// `list_pods` aggregates one `list_connections` scan, so it shares that
/// guard.
async fn wait_for_pods(cr: &ConnectionRegistry, expected: &[(&str, usize)]) -> Vec<PodInfo> {
    let mut want: Vec<(String, usize)> = expected
        .iter()
        .map(|(p, n)| ((*p).to_string(), *n))
        .collect();
    want.sort();
    let deadline = tokio::time::Instant::now() + LIST_TIMEOUT;
    let mut streak = 0;
    loop {
        let pods = cr.list_pods().await.expect("list pods");
        let mut got: Vec<(String, usize)> =
            pods.iter().map(|p| (p.id.clone(), p.connections)).collect();
        got.sort();
        if got == want {
            streak += 1;
            if streak == CONFIRMING_SCANS {
                return pods;
            }
        } else {
            streak = 0;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "pods: expected {want:?} on {CONFIRMING_SCANS} consecutive scans within \
             {LIST_TIMEOUT:?}; last listing {got:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ── Claim Manager tests ─────────────────────────────────────────

#[tokio::test]
async fn claim_gates_peer_connection() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cm_a = ClaimManager::new(js.clone(), "pod-a".into())
        .await
        .expect("create cm_a");
    cm_a.start().await;

    let cm_b = ClaimManager::new(js, "pod-b".into())
        .await
        .expect("create cm_b");
    cm_b.start().await;

    // Pod A claims peer-1 first — returns fencing token
    let token = cm_a.try_claim(&pid("peer-1")).await;
    assert!(token.is_some(), "pod-a should claim peer-1");
    assert!(token.unwrap() > 0, "fencing token should be positive");
    assert!(
        cm_a.is_owner(&pid("peer-1")).await,
        "pod-a should own peer-1"
    );

    // Pod B should fail to claim the same peer
    assert!(
        cm_b.try_claim(&pid("peer-1")).await.is_none(),
        "pod-b should NOT claim peer-1 (already claimed by pod-a)"
    );
    assert!(
        !cm_b.is_owner(&pid("peer-1")).await,
        "pod-b should NOT own peer-1"
    );

    cm_a.stop().await;
    cm_b.stop().await;
}

#[tokio::test]
async fn claim_release_allows_reclaim() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cm_a = ClaimManager::new(js.clone(), "pod-a".into())
        .await
        .expect("create cm_a");
    cm_a.start().await;

    let cm_b = ClaimManager::new(js, "pod-b".into())
        .await
        .expect("create cm_b");
    cm_b.start().await;

    // Pod A claims and releases
    assert!(cm_a.try_claim(&pid("peer-1")).await.is_some());
    cm_a.release(&pid("peer-1")).await.expect("release");
    assert!(!cm_a.is_owner(&pid("peer-1")).await);

    // Pod B should now be able to claim it
    assert!(
        cm_b.try_claim(&pid("peer-1")).await.is_some(),
        "pod-b should claim peer-1 after release"
    );
    assert!(cm_b.is_owner(&pid("peer-1")).await);

    cm_a.stop().await;
    cm_b.stop().await;
}

#[tokio::test]
async fn shutdown_releases_all_claims() {
    let nats = require_nats!();
    let js_a = nats.jetstream().await;
    let js_b = nats.jetstream().await;

    let cm_a = ClaimManager::new(js_a, "pod-a".into())
        .await
        .expect("create cm_a");
    cm_a.start().await;

    // Pod A claims 3 peers
    assert!(cm_a.try_claim(&pid("peer-1")).await.is_some());
    assert!(cm_a.try_claim(&pid("peer-2")).await.is_some());
    assert!(cm_a.try_claim(&pid("peer-3")).await.is_some());
    assert_eq!(cm_a.claimed_peers().await.len(), 3);

    // Stop releases all claims
    cm_a.stop().await;

    // New claim manager should be able to claim all 3
    let cm_b = ClaimManager::new(js_b, "pod-b".into())
        .await
        .expect("create cm_b");
    cm_b.start().await;

    assert!(
        cm_b.try_claim(&pid("peer-1")).await.is_some(),
        "peer-1 should be available after pod-a stop"
    );
    assert!(
        cm_b.try_claim(&pid("peer-2")).await.is_some(),
        "peer-2 should be available after pod-a stop"
    );
    assert!(
        cm_b.try_claim(&pid("peer-3")).await.is_some(),
        "peer-3 should be available after pod-a stop"
    );

    cm_b.stop().await;
}

#[tokio::test]
async fn two_pods_partition_peers() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cm_a = ClaimManager::new(js.clone(), "pod-a".into())
        .await
        .expect("create cm_a");
    cm_a.start().await;

    let cm_b = ClaimManager::new(js, "pod-b".into())
        .await
        .expect("create cm_b");
    cm_b.start().await;

    // Deterministic: pod-a claims odd, pod-b claims even.
    // F-113: callers pre-construct typed `PeerId`s so the claim API
    // gets a `&PeerId` from the typed collection.
    let peers: Vec<PeerId> = (1..=6).map(|i| PeerId::new(format!("peer-{i}"))).collect();

    for (i, peer) in peers.iter().enumerate() {
        if i % 2 == 0 {
            assert!(
                cm_a.try_claim(peer).await.is_some(),
                "pod-a should claim {peer}"
            );
        } else {
            assert!(
                cm_b.try_claim(peer).await.is_some(),
                "pod-b should claim {peer}"
            );
        }
    }

    // Verify partitioning: each peer is claimed by exactly one pod
    let a_peers = cm_a.claimed_peers().await;
    let b_peers = cm_b.claimed_peers().await;

    assert_eq!(a_peers.len(), 3, "pod-a should own 3 peers");
    assert_eq!(b_peers.len(), 3, "pod-b should own 3 peers");

    // No overlap
    for p in &a_peers {
        assert!(!b_peers.contains(p), "peer {p} should not be in both pods");
    }

    // Total = 6
    assert_eq!(a_peers.len() + b_peers.len(), 6);

    cm_a.stop().await;
    cm_b.stop().await;
}

#[tokio::test]
async fn adoption_callback_fires_on_release() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    // Pod A claims peer-1
    let cm_a = ClaimManager::new(js.clone(), "pod-a".into())
        .await
        .expect("create cm_a");
    cm_a.start().await;
    assert!(cm_a.try_claim(&pid("peer-1")).await.is_some());

    // Pod B watches for available peers via callback.
    // F-113: callback delivers a typed `PeerId` now.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<PeerId>();
    let mut cm_b = ClaimManager::new(js, "pod-b".into())
        .await
        .expect("create cm_b");
    cm_b.set_callbacks(
        Arc::new(move |peer_id| {
            let _ = tx.send(peer_id);
        }),
        Arc::new(|_peer_id, _stale_token| {}),
    );
    cm_b.start().await;

    // Give the watcher time to initialize
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Pod A releases peer-1 — should trigger pod B's on_peer_available callback
    cm_a.release(&pid("peer-1")).await.expect("release peer-1");

    // Wait for the callback (with timeout)
    let available_peer = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timeout waiting for adoption callback")
        .expect("channel closed");

    assert_eq!(available_peer, pid("peer-1"));

    cm_a.stop().await;
    cm_b.stop().await;
}

// ── Post-start refresh renewal (issue #1494) ────────────────────
//
// Regression guard for #1494: `start()` used to hand the refresh loop a
// cloned SNAPSHOT of the claims/registrations map, so anything added after
// `start()` (the normal case — `try_claim`/`register` run in the per-peer
// connection loop, always after `start()`) never had its TTL renewed and
// silently expired → split-brain. The fix shares a single
// `Arc<Mutex<HashMap>>` between `self` and the background task. Both tests
// claim/register a peer AFTER `start()`, then assert the background loop
// acted on that dynamically-added entry: the claim test waits one refresh
// cycle and asserts the fencing token advanced; the registry test waits
// past the KV TTL and asserts the entry survived (an un-refreshed entry
// would have expired). Either signal is only possible if the loop sees the
// dynamic entry.

/// One refresh interval (10s) plus a margin, in wall-clock time.
const ONE_REFRESH_CYCLE: Duration = Duration::from_secs(13);

/// Longer than the 30s KV TTL, so an *un*-refreshed entry has certainly
/// expired by the time we re-check. Used by the registry test, whose
/// public surface (`list_connections`) cannot observe a revision bump —
/// only presence/absence — so we rely on TTL expiry as the discriminator.
const PAST_TTL_WINDOW: Duration = Duration::from_secs(33);

#[tokio::test]
async fn claim_added_after_start_is_refreshed() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cm = ClaimManager::new(js, "pod-a".into())
        .await
        .expect("create cm");
    // Refresh loop starts with an EMPTY claim set — the pre-fix snapshot
    // would stay empty forever.
    cm.start().await;

    // Claim happens AFTER start(), like the real per-peer connection loop.
    let initial = cm
        .try_claim(&pid("peer-1"))
        .await
        .expect("pod-a should claim peer-1");
    assert!(initial > 0, "fencing token should be positive");

    // Let one refresh cycle run. The refresh loop re-puts the claim via
    // `kv.update`, which returns a strictly higher revision and stores it.
    tokio::time::sleep(ONE_REFRESH_CYCLE).await;

    // Still owned and still visible — TTL was renewed, not expired.
    assert!(
        cm.is_owner(&pid("peer-1")).await,
        "peer-1 must still be owned after one refresh cycle (TTL renewed)"
    );
    assert!(
        cm.claimed_peers().await.contains(&"peer-1".to_string()),
        "peer-1 must be visible to claimed_peers() after refresh"
    );

    // The fencing token must have advanced: proof the background loop
    // actually touched the dynamically-added claim (pre-fix: unchanged,
    // because the loop never saw it).
    let refreshed = cm
        .fencing_token(&pid("peer-1"))
        .await
        .expect("peer-1 must still have a fencing token");
    assert!(
        refreshed > initial,
        "fencing token must advance across a refresh cycle \
         (initial={initial}, after={refreshed}) — the refresh loop must \
         see claims added after start()"
    );

    cm.stop().await;
}

#[tokio::test]
async fn registration_added_after_start_is_refreshed() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cr = ConnectionRegistry::new(js, "pod-a".into())
        .await
        .expect("create registry");
    // Refresh loop starts with an EMPTY registration set — the pre-fix
    // snapshot would stay empty forever.
    cr.start().await;

    // Register AFTER start(), like the real connection path.
    cr.register(&pid("peer-1"), Direction::Outbound, Some(1))
        .await
        .expect("register peer-1");

    // Present immediately.
    let _ = wait_for_listing(&cr, "peer-1 present right after register", |conns| {
        conns.iter().any(|c| c.peer_id.as_str() == "peer-1")
    })
    .await;

    // Wait past the 30s KV TTL. Without refresh (pre-fix), the entry has
    // long since expired and `list_connections` returns empty for peer-1.
    // With the shared-Arc fix, the background loop keeps re-putting it every
    // 10s, so it survives.
    tokio::time::sleep(PAST_TTL_WINDOW).await;

    // An expired entry never comes back unless the refresh loop re-puts
    // it, so waiting for it still fails if #1494 regresses.
    let _ = wait_for_listing(
        &cr,
        "peer-1 registration must survive past the KV TTL — the refresh \
         loop must see registrations added after start() (issue #1494)",
        |conns| conns.iter().any(|c| c.peer_id.as_str() == "peer-1"),
    )
    .await;

    cr.stop().await;
}

// ── Connection Registry tests ───────────────────────────────────

#[tokio::test]
async fn registry_tracks_connections() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cr = ConnectionRegistry::new(js, "pod-a".into())
        .await
        .expect("create registry");
    cr.start().await;

    // Register connections
    cr.register(&pid("peer-1"), Direction::Outbound, Some(1))
        .await
        .expect("register peer-1");
    cr.register(&pid("peer-2"), Direction::Outbound, Some(2))
        .await
        .expect("register peer-2");
    cr.register(&pid("peer-3"), Direction::Inbound, None)
        .await
        .expect("register peer-3");

    // List connections
    let conns = wait_for_connections(&cr, &["pod-a.peer-1", "pod-a.peer-2", "pod-a.peer-3"]).await;

    let outbound_count = conns
        .iter()
        .filter(|c| c.direction == Direction::Outbound)
        .count();
    let inbound_count = conns
        .iter()
        .filter(|c| c.direction == Direction::Inbound)
        .count();
    assert_eq!(outbound_count, 2);
    assert_eq!(inbound_count, 1);

    // List pods
    let pods = wait_for_pods(&cr, &[("pod-a", 3)]).await;
    assert_eq!(pods.len(), 1);
    assert_eq!(pods[0].id, "pod-a");
    assert_eq!(pods[0].connections, 3);

    // Unregister one
    cr.unregister(&pid("peer-2"))
        .await
        .expect("unregister peer-2");
    let conns = wait_for_connections(&cr, &["pod-a.peer-1", "pod-a.peer-3"]).await;
    assert!(
        conns.iter().all(|c| c.peer_id.as_str() != "peer-2"),
        "peer-2 must be gone after unregister"
    );

    cr.stop().await;
}

#[tokio::test]
async fn registry_multi_pod() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cr_a = ConnectionRegistry::new(js.clone(), "pod-a".into())
        .await
        .expect("create registry_a");
    cr_a.start().await;

    let cr_b = ConnectionRegistry::new(js, "pod-b".into())
        .await
        .expect("create registry_b");
    cr_b.start().await;

    cr_a.register(&pid("peer-1"), Direction::Outbound, Some(1))
        .await
        .expect("register");
    cr_a.register(&pid("peer-2"), Direction::Outbound, Some(2))
        .await
        .expect("register");
    cr_b.register(&pid("peer-3"), Direction::Outbound, Some(3))
        .await
        .expect("register");

    // Both pods should see all connections
    let all = ["pod-a.peer-1", "pod-a.peer-2", "pod-b.peer-3"];
    let _ = wait_for_connections(&cr_a, &all).await;
    let _ = wait_for_connections(&cr_b, &all).await;

    // Pod listing
    let pods = wait_for_pods(&cr_a, &[("pod-a", 2), ("pod-b", 1)]).await;
    assert_eq!(pods.len(), 2);

    let pod_a = pods.iter().find(|p| p.id == "pod-a").expect("find pod-a");
    let pod_b = pods.iter().find(|p| p.id == "pod-b").expect("find pod-b");
    assert_eq!(pod_a.connections, 2);
    assert_eq!(pod_b.connections, 1);

    cr_a.stop().await;
    cr_b.stop().await;
}

// ── Combined Claim + Registry workflow ──────────────────────────

#[tokio::test]
async fn claim_and_register_workflow() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    // Simulate what FederationManager.start() does
    let cm = ClaimManager::new(js.clone(), "pod-a".into())
        .await
        .expect("create cm");
    let cr = ConnectionRegistry::new(js, "pod-a".into())
        .await
        .expect("create cr");
    cm.start().await;
    cr.start().await;

    // Claim + register (like the peer connection loop)
    let token_1 = cm.try_claim(&pid("peer-1")).await;
    assert!(token_1.is_some());
    cr.register(&pid("peer-1"), Direction::Outbound, token_1)
        .await
        .expect("register");

    let token_2 = cm.try_claim(&pid("peer-2")).await;
    assert!(token_2.is_some());
    cr.register(&pid("peer-2"), Direction::Outbound, token_2)
        .await
        .expect("register");

    // Verify state
    assert_eq!(cm.claimed_peers().await.len(), 2);
    let _ = wait_for_connections(&cr, &["pod-a.peer-1", "pod-a.peer-2"]).await;

    // Simulate disconnect_peer: unregister + release
    cr.unregister(&pid("peer-1")).await.expect("unregister");
    cm.release(&pid("peer-1")).await.expect("release");

    assert_eq!(cm.claimed_peers().await.len(), 1);
    let _ = wait_for_connections(&cr, &["pod-a.peer-2"]).await;

    // Simulate shutdown: stop both
    cm.stop().await;
    cr.stop().await;
}

// ── Fencing Token tests ────────────────────────────────────────

#[tokio::test]
async fn fencing_token_returned_on_claim() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cm = ClaimManager::new(js, "pod-a".into())
        .await
        .expect("create cm");
    cm.start().await;

    let token = cm.try_claim(&pid("peer-1")).await;
    assert!(token.is_some(), "try_claim should return a fencing token");
    assert!(token.unwrap() > 0, "fencing token should be positive");

    // fencing_token() should return the same value
    let stored = cm.fencing_token(&pid("peer-1")).await;
    assert_eq!(stored, token);

    cm.stop().await;
}

#[tokio::test]
async fn fencing_token_none_for_unclaimed() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cm = ClaimManager::new(js, "pod-a".into())
        .await
        .expect("create cm");
    cm.start().await;

    assert_eq!(
        cm.fencing_token(&pid("unknown-peer")).await,
        None,
        "unclaimed peer should have no fencing token"
    );

    cm.stop().await;
}

#[tokio::test]
async fn is_token_valid_for_current_claim() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cm = ClaimManager::new(js, "pod-a".into())
        .await
        .expect("create cm");
    cm.start().await;

    let token = cm.try_claim(&pid("peer-1")).await.unwrap();
    assert!(
        cm.is_token_valid(&pid("peer-1"), token).await,
        "current token should be valid"
    );

    cm.stop().await;
}

#[tokio::test]
async fn is_token_valid_false_after_release() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cm = ClaimManager::new(js, "pod-a".into())
        .await
        .expect("create cm");
    cm.start().await;

    let token = cm.try_claim(&pid("peer-1")).await.unwrap();
    cm.release(&pid("peer-1")).await.expect("release");

    assert!(
        !cm.is_token_valid(&pid("peer-1"), token).await,
        "released claim token should be invalid"
    );

    cm.stop().await;
}

#[tokio::test]
async fn fencing_token_increases_across_reclaim() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cm = ClaimManager::new(js, "pod-a".into())
        .await
        .expect("create cm");
    cm.start().await;

    let token_1 = cm.try_claim(&pid("peer-1")).await.unwrap();
    cm.release(&pid("peer-1")).await.expect("release");

    // Re-claim should get a higher fencing token
    let token_2 = cm.try_claim(&pid("peer-1")).await.unwrap();
    assert!(
        token_2 > token_1,
        "new fencing token ({token_2}) should be greater than old ({token_1})"
    );

    cm.stop().await;
}

#[tokio::test]
async fn registry_stores_fencing_token() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cr = ConnectionRegistry::new(js, "pod-a".into())
        .await
        .expect("create registry");
    cr.start().await;

    cr.register(&pid("peer-1"), Direction::Outbound, Some(42))
        .await
        .expect("register with token");

    let conns = wait_for_connections(&cr, &["pod-a.peer-1"]).await;
    assert_eq!(conns[0].fencing_token, Some(42));

    // Inbound connection without fencing token
    cr.register(&pid("peer-2"), Direction::Inbound, None)
        .await
        .expect("register inbound");

    let conns = wait_for_connections(&cr, &["pod-a.peer-1", "pod-a.peer-2"]).await;
    let inbound = conns
        .iter()
        .find(|c| c.peer_id.as_str() == "peer-2")
        .unwrap();
    assert_eq!(inbound.fencing_token, None);

    cr.stop().await;
}

// ── Listings while a key is re-put (#1924) ──────────────────────

/// Listings or loads per test below. `Store::keys()` dropped the re-put
/// key from about 1 scan in 40 here (#1924), so going back to it fails
/// these tests on almost every run.
const CHURN_ROUNDS: usize = 300;

/// Re-put `key` with its current value, back to back, until `stop` is set.
fn churn(kv: Store, key: &'static str, stop: Arc<AtomicBool>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while !stop.load(Ordering::Relaxed) {
            if let Ok(Some(value)) = kv.get(key).await {
                let _ = kv.put(key, value).await;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
}

#[tokio::test]
async fn list_connections_includes_a_registration_re_put_during_the_listing() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    let cr = ConnectionRegistry::new(js.clone(), "pod-a".into())
        .await
        .expect("create registry");
    for peer in ["peer-1", "peer-2", "peer-3"] {
        cr.register(&pid(peer), Direction::Outbound, None)
            .await
            .expect("register");
    }

    // The refresh loop re-puts every registration; this does the same to
    // one of them, continuously, so every listing overlaps a re-put.
    let kv = js
        .get_key_value("federation-connections")
        .await
        .expect("open connections bucket");
    let stop = Arc::new(AtomicBool::new(false));
    let churner = churn(kv, "pod-a.peer-1", Arc::clone(&stop));

    let mut short = Vec::new();
    for round in 0..CHURN_ROUNDS {
        let conns = cr.list_connections().await.expect("list connections");
        if conns.len() != 3 {
            short.push((round, conns.len()));
        }
    }
    stop.store(true, Ordering::Relaxed);
    churner.await.expect("churn task");

    assert!(
        short.is_empty(),
        "{} of {CHURN_ROUNDS} listings missed a registration (round, count): {short:?}",
        short.len()
    );
}

#[tokio::test]
async fn kv_store_init_loads_a_federate_re_put_during_the_load() {
    let nats = require_nats!();
    let js = nats.jetstream().await;

    // Creates the bucket.
    let _bucket_owner = KvStore::new(js.clone()).await.expect("create store");
    let kv = js
        .get_key_value("federation-peers")
        .await
        .expect("open federates bucket");
    for id in ["f1", "f2", "f3"] {
        let value = format!(
            r#"{{"id":"{id}","address":"{id}.example:8089","groups":[],"enabled":true,"is_outbound":true}}"#
        );
        let _ = kv.put(id, value.into()).await.expect("seed federate");
    }

    let stop = Arc::new(AtomicBool::new(false));
    let churner = churn(kv, "f1", Arc::clone(&stop));

    let mut short = Vec::new();
    for round in 0..CHURN_ROUNDS {
        let mut store = KvStore::new(js.clone()).await.expect("create store");
        store.init().await.expect("init");
        // Checked as soon as `init` returns: a load that missed `f1` only
        // catches up on a later write, which is what #1924 is about.
        let mut ids: Vec<String> = store.list().into_iter().map(|f| f.id).collect();
        store.stop();
        ids.sort();
        if ids != ["f1", "f2", "f3"] {
            short.push((round, ids));
        }
    }
    stop.store(true, Ordering::Relaxed);
    churner.await.expect("churn task");

    assert!(
        short.is_empty(),
        "{} of {CHURN_ROUNDS} loads missed a federate (round, loaded): {short:?}",
        short.len()
    );
}

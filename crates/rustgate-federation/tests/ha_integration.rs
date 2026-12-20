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
use rustgate_federation::config::{FederationConfig, PeerConfig};
use rustgate_federation::ha::claims::{CLAIM_TIMEOUT, ClaimManager};
use rustgate_federation::ha::registry::{ConnectionInfo, ConnectionRegistry, Direction, PodInfo};
use rustgate_federation::ha::takeover::Takeover;
use rustgate_federation::manager::FederationManager;
use rustgate_federation::store::FederateStore;
use rustgate_federation::store::kv::KvStore;
use rustgate_test_utils::certs::TestCa;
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

// ── Peer reload and claim ownership (#1947) ─────────────────────────

/// The pod holding `peer`'s claim according to the KV bucket.
async fn claim_owner(kv: &Store, peer: &str) -> Option<String> {
    let entry = kv.entry(peer).await.expect("read claim")?;
    (entry.operation == async_nats::jetstream::kv::Operation::Put)
        .then(|| String::from_utf8_lossy(&entry.value).into_owned())
}

fn ha_peer(id: &str, port: u16) -> PeerConfig {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "address": format!("127.0.0.1:{port}"),
        "groups": ["Alpha"],
        "enabled": true,
        "is_outbound": true,
        "trust_cert_cn": null,
        "protocol_version": 1,
    }))
    .expect("peer config")
}

/// A started manager for `pod-a` with one outbound peer, `peer-1`, that
/// nothing answers for. Keep the directory alive.
async fn pod_a_manager(nats_url: &str) -> (FederationManager, tempfile::TempDir) {
    pod_manager(nats_url, "pod-a").await
}

/// [`pod_a_manager`] with another pod id.
async fn pod_manager(nats_url: &str, pod_id: &str) -> (FederationManager, tempfile::TempDir) {
    let ca = TestCa::new("HA Reload CA");
    let cert = ca.issue_client_cert("federation-client", &["Alpha"]);
    let tmp = tempfile::tempdir().expect("tempdir");
    let cert_file = tmp.path().join("cert.pem");
    let key_file = tmp.path().join("key.pem");
    let ca_file = tmp.path().join("ca.pem");
    std::fs::write(&cert_file, &cert.cert_pem).expect("write cert");
    std::fs::write(&key_file, &cert.key_pem).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
            .expect("key mode");
    }
    std::fs::write(&ca_file, &ca.cert_pem).expect("write ca");
    let mut manager = FederationManager::new(FederationConfig {
        federate_id: "pod-a".into(),
        v1_enabled: false,
        v2_enabled: false,
        peers: vec![ha_peer("peer-1", 9)],
        cert_file,
        key_file,
        ca_file,
        pod_id: Some(pod_id.into()),
        ha_nats_url: Some(nats_url.into()),
        ..FederationConfig::default()
    });
    manager
        .start(Arc::new(|_cn, _data, _trace| {}))
        .await
        .expect("start");
    (manager, tmp)
}

/// Releasing a claim another pod has since taken leaves that pod's claim
/// alone. The claim-lost handler disconnects the peer, which releases it.
#[tokio::test]
async fn release_leaves_another_pods_claim_alone() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let cm_a = ClaimManager::new(js.clone(), "pod-a".into())
        .await
        .expect("create cm_a");
    let cm_b = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("create cm_b");
    let kv = js.get_key_value("federation-claims").await.expect("bucket");

    assert!(cm_a.try_claim(&pid("peer-1")).await.is_some());
    // Pod A's claim expires and pod B takes it; pod A has not noticed.
    kv.delete("peer-1").await.expect("expire");
    assert!(cm_b.try_claim(&pid("peer-1")).await.is_some());

    cm_a.release(&pid("peer-1")).await.expect("release");
    assert!(!cm_a.is_owner(&pid("peer-1")).await);
    assert_eq!(claim_owner(&kv, "peer-1").await.as_deref(), Some("pod-b"));

    // Nor does stopping take it.
    assert!(cm_a.try_claim(&pid("peer-2")).await.is_some());
    kv.delete("peer-2").await.expect("expire");
    assert!(cm_b.try_claim(&pid("peer-2")).await.is_some());
    cm_a.stop().await;
    assert_eq!(claim_owner(&kv, "peer-2").await.as_deref(), Some("pod-b"));
    cm_b.stop().await;
}

/// Replacing a peer never gives its claim up, so no other pod can adopt it
/// while this one reconnects.
#[tokio::test]
async fn replacing_a_peer_keeps_its_claim() {
    use futures::StreamExt;

    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (mut manager, _tmp) = pod_a_manager(nats.url()).await;
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    assert_eq!(claim_owner(&kv, "peer-1").await.as_deref(), Some("pod-a"));
    let mut changes = kv.watch("peer-1").await.expect("watch");

    let diff = manager.swap_peers(vec![ha_peer("peer-1", 10)]).await;
    assert_eq!(diff.added.len(), 1, "{diff:?}");
    assert!(manager.peer_status("peer-1").is_some(), "reconnecting");

    // A marker written after the swap bounds the check: every change the
    // swap made to the claim arrives before it.
    let _ = kv.put("peer-1", "marker".into()).await.expect("marker");
    loop {
        let entry = tokio::time::timeout(LIST_TIMEOUT, changes.next())
            .await
            .expect("marker never arrived")
            .expect("watch ended")
            .expect("watch entry");
        assert_eq!(
            entry.operation,
            async_nats::jetstream::kv::Operation::Put,
            "the claim was given up during the replacement"
        );
        if entry.value == "marker" {
            break;
        }
    }
    manager.shutdown().await;
}

/// On reload a pod connects only to peers it can claim: a peer another pod
/// holds is left to that pod, and a new one is claimed before connecting.
#[tokio::test]
async fn reload_connects_only_to_peers_this_pod_can_claim() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let cm_b = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("create cm_b");
    cm_b.start().await;
    assert!(cm_b.try_claim(&pid("peer-1")).await.is_some());
    assert!(cm_b.try_claim(&pid("peer-3")).await.is_some());
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    assert!(manager.peer_status("peer-1").is_none(), "held by pod-b");
    let manager = run_idle_takeover(manager);
    let peers = || {
        vec![
            ha_peer("peer-1", 10),
            ha_peer("peer-3", 12),
            ha_peer("peer-2", 11),
        ]
    };

    let diff = manager.write().await.swap_peers(peers()).await;
    assert!(diff.failed.is_empty(), "{diff:?}");
    wait_for_client(&manager, "peer-2", true).await;
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    for name in ["peer-1", "peer-3"] {
        assert!(
            manager.read().await.peer_status(name).is_none(),
            "connected to a peer pod-b holds"
        );
        assert_eq!(claim_owner(&kv, name).await.as_deref(), Some("pod-b"));
    }
    assert_eq!(claim_owner(&kv, "peer-2").await.as_deref(), Some("pod-a"));

    // The stored config is the new one, for when this pod adopts the peer.
    assert!(
        manager
            .read()
            .await
            .config()
            .peers
            .iter()
            .any(|p| p.address == "127.0.0.1:10")
    );

    // Removing the peer here does not take pod-b's claim either.
    let _ = manager.write().await.swap_peers(Vec::new()).await;
    wait_for_owner(&kv, "peer-2", None).await;
    assert_eq!(claim_owner(&kv, "peer-1").await.as_deref(), Some("pod-b"));

    manager.write().await.shutdown().await;
    cm_b.stop().await;
}

/// A reload does not take over a peer that merely has no claim: whoever held
/// it may still be connected, and adoption waits for that.
#[tokio::test]
async fn reload_leaves_an_unclaimed_peer_to_settle() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let crashed = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("create pod-b");
    assert!(crashed.try_claim(&pid("peer-1")).await.is_some());
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_idle_takeover(manager);
    expire_claim(&js, "peer-1").await;

    // Changed, with a new peer to tell when the reload has been handled.
    let _ = manager
        .write()
        .await
        .swap_peers(vec![ha_peer("peer-1", 10), ha_peer("peer-2", 11)])
        .await;
    wait_for_client(&manager, "peer-2", true).await;
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    assert!(manager.read().await.peer_status("peer-1").is_none());
    assert_eq!(claim_owner(&kv, "peer-1").await, None);
    manager.write().await.shutdown().await;
}

/// A peer that cannot be connected to is reported and never claimed: giving
/// the claim up again would set every pod adopting it, and blocking on it.
#[tokio::test]
async fn a_peer_that_cannot_be_connected_to_is_never_claimed() {
    use futures::StreamExt;

    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_takeover(manager, Duration::ZERO);
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    let mut changes = kv.watch_all().await.expect("watch");

    let mut bad_address = ha_peer("bad-address", 12);
    bad_address.address = "not an address".into();
    let mut bad_version = ha_peer("bad-version", 13);
    bad_version.protocol_version = 99;
    let bad_id = ha_peer("bad:id", 14);
    let empty_part = ha_peer("a..b", 15);
    let diff = manager
        .write()
        .await
        .swap_peers(vec![
            ha_peer("peer-1", 9),
            bad_address,
            bad_version,
            bad_id,
            empty_part,
        ])
        .await;
    let failed: Vec<&str> = diff.failed.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(
        failed,
        ["bad-address", "bad-version", "bad:id", "a..b"],
        "{diff:?}"
    );
    for (_, error) in &diff.failed[2..] {
        assert!(error.contains("cannot be claimed"), "{error}");
    }
    // Nor do the sweeps claim them.
    tokio::time::sleep(SWEEP * 4).await;

    // None of their keys was ever written, even to be deleted again.
    let _ = kv.put("marker", "x".into()).await.expect("marker");
    loop {
        let entry = tokio::time::timeout(LIST_TIMEOUT, changes.next())
            .await
            .expect("marker never arrived")
            .expect("watch ended")
            .expect("watch entry");
        if entry.key == "marker" {
            break;
        }
        assert_eq!(entry.key, "peer-1", "claimed a peer it cannot connect to");
    }
    manager.write().await.shutdown().await;
}

/// A reload that adds, removes, disables and replaces peers does not wait
/// for a NATS server that is connected but does not answer: it holds the
/// manager's lock, which stops forwarding. The takeover task that does the
/// waiting leaves the lock free.
#[cfg(unix)]
#[tokio::test]
async fn a_reload_does_not_wait_for_an_unresponsive_claim_store() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_idle_takeover(manager);
    let peers: Vec<_> = (1u16..=4)
        .map(|n| ha_peer(&format!("peer-{n}"), n))
        .collect();
    let _ = manager.write().await.swap_peers(peers).await;
    for n in 1..=4 {
        wait_for_client(&manager, &format!("peer-{n}"), true).await;
    }
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    assert_eq!(claim_owner(&kv, "peer-4").await.as_deref(), Some("pod-a"));
    nats.pause();

    // 1 is replaced, 2 disabled, 3 and 4 removed, 5 and 6 added.
    let mut disabled = ha_peer("peer-2", 2);
    disabled.enabled = false;
    let started = std::time::Instant::now();
    let diff = manager
        .write()
        .await
        .swap_peers(vec![
            ha_peer("peer-1", 10),
            disabled,
            ha_peer("peer-5", 5),
            ha_peer("peer-6", 6),
        ])
        .await;
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(1), "reload took {elapsed:?}");
    assert!(diff.failed.is_empty(), "{diff:?}");
    assert_eq!(diff.removed.len(), 2, "{diff:?}");
    {
        let guard = manager.read().await;
        assert!(guard.peer_status("peer-1").is_some(), "already held");
        for n in 2..=6 {
            assert!(guard.peer_status(format!("peer-{n}")).is_none(), "{n}");
        }
    }

    let until = std::time::Instant::now() + CLAIM_TIMEOUT * 2;
    let mut longest = Duration::ZERO;
    while std::time::Instant::now() < until {
        let asked = std::time::Instant::now();
        drop(manager.write().await);
        longest = longest.max(asked.elapsed());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(longest < Duration::from_secs(1), "waited {longest:?}");
}

/// A peer a reload removes or disables is given up, in the claims and in the
/// registry, and one enabled again is connected without settling.
#[tokio::test]
async fn a_reload_releases_removed_peers_and_claims_them_again() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_idle_takeover(manager);
    let both = || vec![ha_peer("peer-1", 9), ha_peer("peer-2", 10)];
    let _ = manager.write().await.swap_peers(both()).await;
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    let registry = ConnectionRegistry::new(js, "pod-c".into())
        .await
        .expect("registry");
    let _ = wait_for_connections(&registry, &["pod-a.peer-1", "pod-a.peer-2"]).await;

    let mut disabled = ha_peer("peer-1", 9);
    disabled.enabled = false;
    let _ = manager.write().await.swap_peers(vec![disabled]).await;
    for name in ["peer-1", "peer-2"] {
        assert!(manager.read().await.peer_status(name).is_none());
        wait_for_owner(&kv, name, None).await;
    }
    let _ = wait_for_connections(&registry, &[]).await;

    let _ = manager.write().await.swap_peers(both()).await;
    for name in ["peer-1", "peer-2"] {
        wait_for_client(&manager, name, true).await;
        assert_eq!(claim_owner(&kv, name).await.as_deref(), Some("pod-a"));
    }

    // Removed and added before the takeover task can look.
    let mut guard = manager.write().await;
    let _ = guard.swap_peers(vec![ha_peer("peer-1", 9)]).await;
    let _ = guard.swap_peers(both()).await;
    drop(guard);
    wait_for_client(&manager, "peer-2", true).await;
    assert_eq!(claim_owner(&kv, "peer-2").await.as_deref(), Some("pod-a"));
    let _ = wait_for_connections(&registry, &["pod-a.peer-1", "pod-a.peer-2"]).await;
    manager.write().await.shutdown().await;
}

/// Releasing a claim while NATS is disconnected fails at once: the caller
/// holds the manager's lock.
#[tokio::test]
async fn release_does_not_wait_while_nats_is_disconnected() {
    let nats = require_nats!();
    let client = async_nats::connect(nats.url()).await.expect("connect");
    let js = async_nats::jetstream::new(client.clone());
    let cm = ClaimManager::new(js, "pod-a".into())
        .await
        .expect("claim manager")
        .with_client(client.clone());
    assert!(cm.claim(&pid("peer-1")).await.expect("claim").is_some());
    drop(nats);
    while client.connection_state() == async_nats::connection::State::Connected {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let released = tokio::time::timeout(Duration::from_secs(1), cm.release(&pid("peer-1")))
        .await
        .expect("waited for NATS");
    assert!(released.is_err());
    assert!(!cm.is_owner(&pid("peer-1")).await, "would be refreshed");
}

// ── Takeover (#1949) ────────────────────────────────────────────────

/// Time between sweeps in the takeover tests.
const SWEEP: Duration = Duration::from_millis(300);

type SharedManager = Arc<tokio::sync::RwLock<FederationManager>>;

/// Run `manager`'s takeover task, waiting `settle` before connecting.
fn run_takeover(mut manager: FederationManager, settle: Duration) -> SharedManager {
    let takeover = Takeover::for_manager(&mut manager)
        .expect("started in HA mode")
        .with_timing(SWEEP, settle);
    let manager = Arc::new(tokio::sync::RwLock::new(manager));
    drop(tokio::spawn(takeover.run(Arc::clone(&manager))));
    manager
}

/// Run `manager`'s takeover task so that it acts only on reloads and events:
/// the one sweep, at once, finds nothing unclaimed twice, and a peer that has
/// to settle does not connect before the test ends.
fn run_idle_takeover(mut manager: FederationManager) -> SharedManager {
    let never = Duration::from_secs(3600);
    let takeover = Takeover::for_manager(&mut manager)
        .expect("started in HA mode")
        .with_timing(never, never);
    let manager = Arc::new(tokio::sync::RwLock::new(manager));
    drop(tokio::spawn(takeover.run(Arc::clone(&manager))));
    manager
}

/// Make `peer`'s claim vanish as an expired one does: the message is gone
/// from the stream and no marker is left that a watch would see.
async fn expire_claim(js: &async_nats::jetstream::Context, peer: &str) {
    let stream = js
        .get_stream("KV_federation-claims")
        .await
        .expect("claims stream");
    let purged = stream
        .purge()
        .filter(format!("$KV.federation-claims.{peer}"))
        .await
        .expect("purge");
    assert_eq!(purged.purged, 1, "{peer} had no claim");
}

/// Wait until `manager` is or is not running a client for `peer`.
async fn wait_for_client(manager: &SharedManager, peer: &str, connected: bool) {
    tokio::time::timeout(LIST_TIMEOUT, async {
        while manager.read().await.peer_status(peer).is_some() != connected {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{peer}: connected={connected} not reached"));
}

async fn wait_for_owner(kv: &Store, peer: &str, owner: Option<&str>) {
    tokio::time::timeout(LIST_TIMEOUT, async {
        while claim_owner(kv, peer).await.as_deref() != owner {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{peer}: owner {owner:?} not reached"));
}

/// A pod that crashed leaves claims that expire without an event. Another
/// pod takes its peers over, and forwarding goes on while it waits to
/// connect.
#[tokio::test]
async fn a_crashed_pods_peer_is_taken_over_without_stopping_forwarding() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    // Never started, so it refreshes nothing, like a pod that is gone.
    let crashed = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("create pod-b");
    assert!(crashed.try_claim(&pid("peer-1")).await.is_some());
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_takeover(manager, Duration::from_secs(2));
    let kv = js.get_key_value("federation-claims").await.expect("bucket");

    // While the claim lasts the peer is left alone.
    tokio::time::sleep(SWEEP * 4).await;
    assert_eq!(claim_owner(&kv, "peer-1").await.as_deref(), Some("pod-b"));

    expire_claim(&js, "peer-1").await;
    wait_for_owner(&kv, "peer-1", Some("pod-a")).await;
    // Settling: not connected yet, and the lock forwarding needs is free.
    let guard = tokio::time::timeout(Duration::from_millis(500), manager.write())
        .await
        .expect("takeover holds the manager's lock while it waits");
    assert!(guard.peer_status("peer-1").is_none(), "did not wait");
    drop(guard);

    wait_for_client(&manager, "peer-1", true).await;
    let registry = ConnectionRegistry::new(js, "pod-c".into())
        .await
        .expect("registry");
    let _ = wait_for_connections(&registry, &["pod-a.peer-1"]).await;
    manager.write().await.shutdown().await;
}

/// A pod that is connected but whose claim expired, as after a NATS outage,
/// gets the time of one sweep to take it back.
#[tokio::test]
async fn a_claim_taken_back_within_a_sweep_is_left_alone() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let healthy = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("create pod-b");
    assert!(healthy.try_claim(&pid("peer-1")).await.is_some());
    let (mut manager, _tmp) = pod_a_manager(nats.url()).await;
    let sweep = Duration::from_secs(3);
    let takeover = Takeover::for_manager(&mut manager)
        .expect("started in HA mode")
        .with_timing(sweep, Duration::ZERO);
    let manager = Arc::new(tokio::sync::RwLock::new(manager));
    let kv = js.get_key_value("federation-claims").await.expect("bucket");

    // Expired when the first sweep looks, back before the second.
    expire_claim(&js, "peer-1").await;
    drop(tokio::spawn(takeover.run(Arc::clone(&manager))));
    tokio::time::sleep(sweep / 2).await;
    assert_eq!(claim_owner(&kv, "peer-1").await, None, "taken at once");
    assert!(
        healthy
            .claim(&pid("peer-1"))
            .await
            .expect("claim")
            .is_some()
    );

    tokio::time::sleep(sweep * 3 / 2).await;
    assert_eq!(claim_owner(&kv, "peer-1").await.as_deref(), Some("pod-b"));
    assert!(manager.read().await.peer_status("peer-1").is_none());
    manager.write().await.shutdown().await;
}

/// A released claim is picked up from its event, without waiting for sweeps,
/// and the task ends when the manager shuts down.
#[tokio::test]
async fn a_released_peer_is_taken_over_on_the_event() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let leaving = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("create pod-b");
    assert!(leaving.try_claim(&pid("peer-1")).await.is_some());
    let (mut manager, _tmp) = pod_a_manager(nats.url()).await;
    let takeover = Takeover::for_manager(&mut manager)
        .expect("started in HA mode")
        .with_timing(Duration::from_secs(3600), Duration::ZERO);
    let manager = Arc::new(tokio::sync::RwLock::new(manager));
    let task = tokio::spawn(takeover.run(Arc::clone(&manager)));

    // The claim watch starts in the background and sees only later releases,
    // so release until one is seen.
    tokio::time::timeout(LIST_TIMEOUT, async {
        while manager.read().await.peer_status("peer-1").is_none() {
            let _ = leaving.try_claim(&pid("peer-1")).await;
            leaving.release(&pid("peer-1")).await.expect("release");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("not taken over");

    manager.write().await.shutdown().await;
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("still running after shutdown")
        .expect("takeover task");
}

/// A stopped claim manager has released its claims and takes no new ones.
#[tokio::test]
async fn a_stopped_claim_manager_claims_nothing() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let cm = ClaimManager::new(js.clone(), "pod-a".into())
        .await
        .expect("claim manager");
    cm.stop().await;
    assert!(cm.claim(&pid("peer-1")).await.is_err());
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    assert_eq!(claim_owner(&kv, "peer-1").await, None);
}

/// NATS going silent while takeovers settle does not stop forwarding: the
/// peers are connected without waiting for it under the manager's lock.
#[tokio::test]
async fn nats_going_silent_while_settling_does_not_stop_forwarding() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let crashed = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("create pod-b");
    let names = ["peer-2", "peer-3", "peer-4"];
    for name in names {
        assert!(crashed.try_claim(&pid(name)).await.is_some());
    }
    let manager = run_takeover(manager, Duration::from_secs(3));
    let mut peers = vec![ha_peer("peer-1", 9)];
    peers.extend((2..5).map(|n| ha_peer(&format!("peer-{n}"), n)));
    let _ = manager.write().await.swap_peers(peers).await;
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    for name in names {
        expire_claim(&js, name).await;
    }
    for name in names {
        wait_for_owner(&kv, name, Some("pod-a")).await;
    }

    nats.pause();
    let mut longest = Duration::ZERO;
    tokio::time::timeout(LIST_TIMEOUT, async {
        loop {
            let asked = std::time::Instant::now();
            let guard = manager.read().await;
            longest = longest.max(asked.elapsed());
            if names.iter().all(|name| guard.peer_status(name).is_some()) {
                return;
            }
            drop(guard);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("peers not connected");
    assert!(longest < Duration::from_secs(1), "waited {longest:?}");
}

/// With the claim store unreachable, a reload keeps the peers this pod holds.
/// The takeover task connects the new ones once the store is back, without
/// another reload, and leaves out those that can never be connected to.
#[tokio::test]
async fn peers_added_during_a_claim_store_outage_are_connected_after_it() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_takeover(manager, Duration::ZERO);
    let _ = js
        .delete_key_value("federation-claims")
        .await
        .expect("delete bucket");

    let diff = manager
        .write()
        .await
        .swap_peers(vec![
            ha_peer("peer-1", 10),
            ha_peer("peer-2", 11),
            ha_peer("peer-3", 12),
            // Not valid claim keys.
            ha_peer("bad:id", 13),
            ha_peer("a..b", 15),
        ])
        .await;
    assert_eq!(diff.failed.len(), 2, "{diff:?}");
    assert!(manager.read().await.peer_status("peer-1").is_some());
    // One is made unusable and one changed before the store is back.
    let mut unusable = ha_peer("peer-2", 11);
    unusable.address = "not an address".into();
    let _ = manager
        .write()
        .await
        .swap_peers(vec![
            ha_peer("peer-1", 10),
            unusable,
            ha_peer("peer-3", 14),
            ha_peer("bad:id", 13),
            ha_peer("a..b", 15),
        ])
        .await;

    let _ = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("recreate bucket");
    wait_for_client(&manager, "peer-3", true).await;
    tokio::time::sleep(SWEEP * 3).await;
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    assert_eq!(claim_owner(&kv, "peer-2").await, None);
    assert!(manager.read().await.peer_status("bad:id").is_none());
    let registry = ConnectionRegistry::new(js, "pod-c".into())
        .await
        .expect("registry");
    let _ = wait_for_connections(&registry, &["pod-a.peer-1", "pod-a.peer-3"]).await;
    manager.write().await.shutdown().await;
}

/// A peer disabled while its takeover is settling is not connected to, and
/// its claim is given up.
#[tokio::test]
async fn a_peer_disabled_while_settling_is_released() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let crashed = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("create pod-b");
    assert!(crashed.try_claim(&pid("peer-1")).await.is_some());
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_takeover(manager, Duration::from_secs(1));
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    expire_claim(&js, "peer-1").await;
    wait_for_owner(&kv, "peer-1", Some("pod-a")).await;

    let mut disabled = ha_peer("peer-1", 9);
    disabled.enabled = false;
    let _ = manager.write().await.swap_peers(vec![disabled]).await;
    wait_for_owner(&kv, "peer-1", None).await;
    assert!(manager.read().await.peer_status("peer-1").is_none());
    manager.write().await.shutdown().await;
}

/// A peer disabled and enabled again while its takeover is settling still
/// waits for the rest of the settling time, and is then registered.
#[tokio::test]
async fn a_peer_enabled_again_while_settling_is_still_taken_over() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let crashed = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("create pod-b");
    assert!(crashed.try_claim(&pid("peer-1")).await.is_some());
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_takeover(manager, Duration::from_secs(3));
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    expire_claim(&js, "peer-1").await;
    wait_for_owner(&kv, "peer-1", Some("pod-a")).await;

    let mut disabled = ha_peer("peer-1", 9);
    disabled.enabled = false;
    let mut guard = manager.write().await;
    let _ = guard.swap_peers(vec![disabled]).await;
    let _ = guard.swap_peers(vec![ha_peer("peer-1", 9)]).await;
    assert!(guard.peer_status("peer-1").is_none(), "did not settle");
    drop(guard);

    wait_for_client(&manager, "peer-1", true).await;
    let registry = ConnectionRegistry::new(js, "pod-c".into())
        .await
        .expect("registry");
    let _ = wait_for_connections(&registry, &["pod-a.peer-1"]).await;
    manager.write().await.shutdown().await;
}

/// Disabling a peer whose takeover is settling, even for longer than the
/// takeover task needs to notice, does not cut the settling short.
#[tokio::test]
async fn disabling_a_settling_peer_for_a_moment_does_not_skip_the_wait() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let crashed = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("create pod-b");
    assert!(crashed.try_claim(&pid("peer-1")).await.is_some());
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_takeover(manager, Duration::from_secs(3600));
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    expire_claim(&js, "peer-1").await;
    wait_for_owner(&kv, "peer-1", Some("pod-a")).await;

    let mut disabled = ha_peer("peer-1", 9);
    disabled.enabled = false;
    let _ = manager.write().await.swap_peers(vec![disabled]).await;
    tokio::time::sleep(SWEEP * 3).await;
    // The second peer tells when the reload has been handled.
    let _ = manager
        .write()
        .await
        .swap_peers(vec![ha_peer("peer-1", 9), ha_peer("peer-2", 10)])
        .await;
    wait_for_client(&manager, "peer-2", true).await;
    tokio::time::sleep(SWEEP * 3).await;
    assert!(manager.read().await.peer_status("peer-1").is_none());
    manager.write().await.shutdown().await;
}

/// The claims of peers removed while the claim store is unreachable are
/// given up after it is back, not refreshed for good.
#[tokio::test]
async fn peers_removed_during_a_claim_store_outage_are_released_after_it() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_takeover(manager, Duration::ZERO);
    let names = ["peer-1", "peer-2", "peer-3"];
    let _ = manager
        .write()
        .await
        .swap_peers(names.iter().map(|name| ha_peer(name, 9)).collect())
        .await;
    for name in names {
        wait_for_client(&manager, name, true).await;
    }
    let _ = js
        .delete_key_value("federation-claims")
        .await
        .expect("delete bucket");
    let _ = manager.write().await.swap_peers(Vec::new()).await;
    // Time for the takeover task to try, and fail.
    tokio::time::sleep(SWEEP).await;

    let _ = ClaimManager::new(js.clone(), "pod-b".into())
        .await
        .expect("recreate bucket");
    // Longer than a refresh interval: a claim still held would be back, and
    // stay.
    tokio::time::sleep(Duration::from_secs(12)).await;
    // NATS before 2.12 does not answer requests for a bucket that is gone.
    // The first release then takes so long to fail that a refresh may have
    // brought its claim back, which is left to expire.
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    tokio::time::timeout(Duration::from_secs(40), async {
        for name in names {
            while claim_owner(&kv, name).await.is_some() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    })
    .await
    .expect("claims kept");
    manager.write().await.shutdown().await;
}

/// A registration that cannot be deleted does not hold up the rest of a
/// reload. Here the pod id is not valid in a NATS key, which claims do not
/// need it to be.
#[tokio::test]
async fn a_reload_goes_on_when_a_registration_cannot_be_deleted() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (manager, _tmp) = pod_manager(nats.url(), "Site A").await;
    let manager = run_idle_takeover(manager);
    let peers = |ids: [&str; 2]| ids.iter().map(|id| ha_peer(id, 9)).collect();
    let _ = manager
        .write()
        .await
        .swap_peers(peers(["peer-1", "peer-2"]))
        .await;
    wait_for_client(&manager, "peer-2", true).await;

    let _ = manager
        .write()
        .await
        .swap_peers(peers(["peer-3", "peer-4"]))
        .await;
    for name in ["peer-3", "peer-4"] {
        wait_for_client(&manager, name, true).await;
    }
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    for name in ["peer-1", "peer-2"] {
        assert_eq!(claim_owner(&kv, name).await, None, "{name}");
    }
    manager.write().await.shutdown().await;
}

/// The event of this pod's own release of a peer, arriving while a reload
/// enables the peer again, does not make it settle: no other pod was
/// connected to it.
#[tokio::test]
async fn a_pods_own_release_does_not_make_a_peer_settle() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_idle_takeover(manager);
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    let mut disabled = ha_peer("peer-1", 9);
    disabled.enabled = false;
    // The event comes up to 5 seconds after the release. One that comes
    // before the lock is taken tests nothing, hence the rounds.
    for _ in 0..3 {
        let _ = manager
            .write()
            .await
            .swap_peers(vec![disabled.clone()])
            .await;
        wait_for_owner(&kv, "peer-1", None).await;
        let mut guard = manager.write().await;
        tokio::time::sleep(Duration::from_millis(5500)).await;
        let _ = guard.swap_peers(vec![ha_peer("peer-1", 9)]).await;
        drop(guard);
        wait_for_client(&manager, "peer-1", true).await;
    }
    manager.write().await.shutdown().await;
}

/// Losing more claims at once than an event queue would hold, while a reload
/// has the manager's lock, disconnects every one of the peers.
#[tokio::test]
async fn many_claims_lost_during_a_reload_are_all_noticed() {
    const PEERS: u16 = 300;
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (mut manager, _tmp) = pod_a_manager(nats.url()).await;
    let takeover = Takeover::for_manager(&mut manager)
        .expect("started in HA mode")
        .with_timing(Duration::from_secs(3600), Duration::ZERO);
    let name = |n: u16| format!("peer-{n}");
    let peers: Vec<PeerConfig> = (1..=PEERS).map(|n| ha_peer(&name(n), 9)).collect();
    let diff = manager.swap_peers(peers).await;
    assert!(diff.failed.is_empty(), "{diff:?}");
    let manager = Arc::new(tokio::sync::RwLock::new(manager));
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    drop(tokio::spawn(takeover.run(Arc::clone(&manager))));
    for n in 1..=PEERS {
        wait_for_client(&manager, &name(n), true).await;
    }

    let guard = manager.write().await;
    for n in 1..=PEERS {
        let _ = kv.put(name(n), "pod-b".into()).await.expect("take claim");
    }
    // Longer than a refresh interval, so every loss is noticed meanwhile.
    tokio::time::sleep(Duration::from_secs(12)).await;
    drop(guard);

    for n in 1..=PEERS {
        wait_for_client(&manager, &name(n), false).await;
    }
    manager.write().await.shutdown().await;
}

/// A peer whose claim was lost, and which a reload changes before the takeover
/// task can disconnect it, is connected only once it is claimed again.
#[tokio::test]
async fn a_peer_changed_after_its_claim_was_lost_is_claimed_again() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (mut manager, _tmp) = pod_a_manager(nats.url()).await;
    let takeover = Takeover::for_manager(&mut manager)
        .expect("started in HA mode")
        .with_timing(Duration::from_secs(3600), Duration::ZERO);
    let manager = Arc::new(tokio::sync::RwLock::new(manager));
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    drop(tokio::spawn(takeover.run(Arc::clone(&manager))));
    // Let the first sweep, which is immediate, pass.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut guard = manager.write().await;
    let _ = kv.put("peer-1", "pod-b".into()).await.expect("take claim");
    // Longer than a refresh interval: the loss is noticed, and the task is
    // waiting for the lock.
    tokio::time::sleep(Duration::from_secs(12)).await;
    let _ = guard.swap_peers(vec![ha_peer("peer-1", 10)]).await;
    assert!(guard.peer_status("peer-1").is_none(), "not this pod's");
    kv.delete("peer-1").await.expect("release");
    drop(guard);
    wait_for_client(&manager, "peer-1", true).await;

    // The loss noticed before does not disconnect it again.
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(manager.read().await.peer_status("peer-1").is_some());
        assert_eq!(claim_owner(&kv, "peer-1").await.as_deref(), Some("pod-a"));
    }
    manager.write().await.shutdown().await;
}

/// A peer id that can never be claimed is told apart from an outage, so it
/// does not hold up the peers after it.
#[tokio::test]
async fn an_unclaimable_peer_id_is_not_an_outage() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_idle_takeover(manager);
    let diff = manager
        .write()
        .await
        .swap_peers(vec![
            ha_peer("peer-1", 9),
            ha_peer("a..b", 10),
            ha_peer("bad:id", 11),
            ha_peer("peer-2", 12),
        ])
        .await;
    let failed: Vec<&str> = diff.failed.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(failed, ["a..b", "bad:id"], "{diff:?}");
    for (_, error) in &diff.failed {
        assert!(error.contains("cannot be claimed"), "{error}");
    }
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    wait_for_owner(&kv, "peer-2", Some("pod-a")).await;
    manager.write().await.shutdown().await;
}

/// A pod whose claim another pod has taken disconnects from the peer.
#[tokio::test]
async fn a_pod_that_lost_its_claim_disconnects() {
    let nats = require_nats!();
    let js = nats.jetstream().await;
    let (manager, _tmp) = pod_a_manager(nats.url()).await;
    let manager = run_takeover(manager, Duration::ZERO);
    let kv = js.get_key_value("federation-claims").await.expect("bucket");
    assert_eq!(claim_owner(&kv, "peer-1").await.as_deref(), Some("pod-a"));

    let _ = kv.put("peer-1", "pod-b".into()).await.expect("take claim");
    // Noticed at the next refresh, within 10 seconds.
    wait_for_client(&manager, "peer-1", false).await;
    assert_eq!(claim_owner(&kv, "peer-1").await.as_deref(), Some("pod-b"));
    manager.write().await.shutdown().await;
}

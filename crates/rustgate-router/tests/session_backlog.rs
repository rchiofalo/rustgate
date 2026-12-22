// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::panic, clippy::unwrap_used)]
//! What a session receives before live traffic: its store-and-forward
//! queue and the cached positions, as returned by
//! `Router::session_backlog`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use rustgate_authz::{Action, AuthzContext, DecisionOutcome, PolicyEngine, Resource, Subject};
use rustgate_core::classification::ClassificationMarking;
use rustgate_core::identity::{AttrValue, Identity};
use rustgate_core::message::{Destination, MessageType, Metadata, RoutableMessage};
use rustgate_router::{
    ClientQueue, RoutedMessage, Router, SessionBacklog, SessionHandle, SessionOutbox,
};
use tempfile::TempDir;
use tokio::sync::mpsc;

fn tls_identity(cn: &str, groups: &[&str]) -> Identity {
    Identity::new(
        cn.to_string(),
        format!("{cn}-fp"),
        groups.iter().map(|g| g.to_string()).collect(),
    )
    .unwrap()
}

/// The target of a CoT `<dest callsign>` message: a bare callsign with no
/// certificate behind it.
fn callsign(cn: &str) -> Identity {
    Identity::plaintext(cn.to_string(), BTreeSet::new()).unwrap()
}

fn message(source: &Identity, destination: Destination, payload: String) -> RoutableMessage {
    RoutableMessage {
        source: source.clone(),
        destination,
        payload: Bytes::from(payload),
        metadata: Metadata::new(SystemTime::now(), "cot".to_string(), MessageType::Chat),
        entity: None,
    }
}

type Channels = (mpsc::Receiver<RoutedMessage>, mpsc::Receiver<RoutedMessage>);

/// A session for `identity` with the production channel sizes and the
/// default ten-drop breaker.
fn session(identity: Identity) -> (SessionHandle, Channels) {
    let (ptx, prx) = mpsc::channel(rustgate_router::PRIORITY_CHANNEL_CAPACITY);
    let (ntx, nrx) = mpsc::channel(rustgate_router::NORMAL_CHANNEL_CAPACITY);
    (SessionHandle::new(Arc::new(identity), ptx, ntx), (prx, nrx))
}

async fn wait_for_depth(queue: &ClientQueue, cn: &str, depth: u64) {
    for _ in 0..500 {
        if queue.stats(cn).depth == depth {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "queue for {cn} has {} messages, expected {depth}",
        queue.stats(cn).depth
    );
}

fn payloads(backlog: &SessionBacklog) -> Vec<String> {
    backlog
        .messages()
        .map(|m| String::from_utf8(m.payload.to_vec()).unwrap())
        .collect()
}

fn open_queue(dir: &TempDir) -> Arc<ClientQueue> {
    Arc::new(ClientQueue::open_with_wipe(dir.path(), 16 << 20).unwrap())
}

/// More queued messages than a session channel holds all come back, in
/// order, and none of them goes through the channels.
#[tokio::test]
async fn returns_a_queue_longer_than_the_session_channels() {
    let dir = TempDir::new().unwrap();
    let queue = open_queue(&dir);
    let router = Router::new().with_client_queue(Arc::clone(&queue));
    let alice = tls_identity("alice", &["team"]);

    for i in 0..100 {
        router
            .route(message(
                &alice,
                Destination::Direct(callsign("bob")),
                format!("m{i}"),
            ))
            .await;
    }
    wait_for_depth(&queue, "bob", 100).await;

    let (handle, (mut prx, mut nrx)) = session(tls_identity("bob", &["team"]));
    assert!(router.register(handle.clone()).await);
    let backlog = router.session_backlog(&handle).await;

    let expected: Vec<String> = (0..100).map(|i| format!("m{i}")).collect();
    assert_eq!(payloads(&backlog), expected);
    assert!(prx.try_recv().is_err() && nrx.try_recv().is_err());
    assert!(handle.is_alive());
    assert_eq!(queue.stats("bob").depth, 0);
}

/// Replaying more cached positions than the priority channel holds must
/// not trip the slow-consumer breaker on a session that has not started
/// writing yet.
#[tokio::test]
async fn replays_more_positions_than_the_channel_holds() {
    let router = Router::new();
    for i in 0..100 {
        let reporter = tls_identity(&format!("unit-{i}"), &["team"]);
        let mut position = message(&reporter, Destination::Broadcast, format!("p{i}"));
        position.metadata.message_type = MessageType::Position;
        router.route(position).await;
    }
    assert_eq!(router.cache().len(), 100);

    let (handle, (mut prx, _nrx)) = session(tls_identity("bob", &["team"]));
    assert!(router.register(handle.clone()).await);
    let backlog = router.session_backlog(&handle).await;

    assert_eq!(backlog.len(), 100);
    assert!(handle.is_alive(), "replay tripped the session's breaker");
    assert!(prx.try_recv().is_err());
}

/// Queued messages go out before replayed positions.
#[tokio::test]
async fn queued_messages_come_before_positions() {
    let dir = TempDir::new().unwrap();
    let queue = open_queue(&dir);
    let router = Router::new().with_client_queue(Arc::clone(&queue));
    let alice = tls_identity("alice", &["team"]);

    let mut position = message(&alice, Destination::Broadcast, "position".into());
    position.metadata.message_type = MessageType::Position;
    router.route(position).await;
    router
        .route(message(
            &alice,
            Destination::Direct(callsign("bob")),
            "queued".into(),
        ))
        .await;
    wait_for_depth(&queue, "bob", 1).await;

    let (handle, _channels) = session(tls_identity("bob", &["team"]));
    assert!(router.register(handle.clone()).await);
    assert_eq!(
        payloads(&router.session_backlog(&handle).await),
        ["queued", "position"]
    );
}

/// A session only receives queued messages sent from its own tenant; the
/// rest stay queued for the session they were meant for.
#[tokio::test]
async fn leaves_other_tenants_messages_queued() {
    let dir = TempDir::new().unwrap();
    let queue = open_queue(&dir);
    let router = Router::new().with_client_queue(Arc::clone(&queue));
    let from_acme = tls_identity("alice", &["team"]).with_tenant("acme");
    let from_globex = tls_identity("mallory", &["team"]).with_tenant("globex");

    router
        .route(message(
            &from_acme,
            Destination::Direct(callsign("bob")),
            "acme".into(),
        ))
        .await;
    router
        .route(message(
            &from_globex,
            Destination::Direct(callsign("bob")),
            "globex".into(),
        ))
        .await;
    wait_for_depth(&queue, "bob", 2).await;

    let (handle, _channels) = session(tls_identity("bob", &["team"]).with_tenant("acme"));
    assert!(router.register(handle.clone()).await);
    let backlog = router.session_backlog(&handle).await;
    assert_eq!(payloads(&backlog), ["acme"]);
    assert_eq!(queue.stats("bob").depth, 1);
}

/// Allows a send only from a subject carrying `org=acme`, and refuses to
/// deliver any marked message.
struct AttributeAndMarkingPolicy;

impl PolicyEngine for AttributeAndMarkingPolicy {
    fn evaluate(&self, s: &Subject<'_>, r: &Resource<'_>, a: Action) -> DecisionOutcome {
        self.evaluate_with_context(s, r, a, &AuthzContext::default())
    }

    fn evaluate_with_context(
        &self,
        subject: &Subject<'_>,
        _resource: &Resource<'_>,
        action: Action,
        context: &AuthzContext,
    ) -> DecisionOutcome {
        let allowed = match action {
            Action::Send => subject.attributes.get("org") == Some(&AttrValue::Str("acme".into())),
            Action::Receive => context.classification.is_none(),
            _ => true,
        };
        if allowed {
            DecisionOutcome::allow()
        } else {
            DecisionOutcome::deny()
        }
    }

    fn policy_id(&self) -> &str {
        "attribute-and-marking"
    }
}

fn acme_sender() -> Identity {
    let mut attrs = BTreeMap::new();
    let _ = attrs.insert("org".to_string(), AttrValue::Str("acme".into()));
    tls_identity("alice", &["team"]).with_attributes(attrs)
}

/// The policy check on drain sees the sender's attributes, so a message
/// allowed when it was sent is still allowed when it is delivered.
#[tokio::test]
async fn drain_checks_the_senders_attributes() {
    let dir = TempDir::new().unwrap();
    let queue = open_queue(&dir);
    let router = Router::new()
        .with_client_queue(Arc::clone(&queue))
        .with_authz(Arc::new(AttributeAndMarkingPolicy));

    router
        .route(message(
            &acme_sender(),
            Destination::Direct(callsign("bob")),
            "hello".into(),
        ))
        .await;
    wait_for_depth(&queue, "bob", 1).await;

    let (handle, _channels) = session(tls_identity("bob", &["team"]));
    assert!(router.register(handle.clone()).await);
    assert_eq!(payloads(&router.session_backlog(&handle).await), ["hello"]);
}

/// The policy check on drain sees the message's marking, so a marked
/// message the recipient may not receive is not delivered.
#[tokio::test]
async fn drain_checks_the_messages_marking() {
    let dir = TempDir::new().unwrap();
    let queue = open_queue(&dir);
    let router = Router::new()
        .with_client_queue(Arc::clone(&queue))
        .with_authz(Arc::new(AttributeAndMarkingPolicy));

    let mut marked = message(
        &acme_sender(),
        Destination::Direct(callsign("bob")),
        "marked".into(),
    );
    let marking: ClassificationMarking = "//SECRET//NOFORN".parse().unwrap();
    marked.metadata = marked.metadata.with_classification(marking);
    router.route(marked).await;
    wait_for_depth(&queue, "bob", 1).await;

    let (handle, _channels) = session(tls_identity("bob", &["team"]));
    assert!(router.register(handle.clone()).await);
    assert!(router.session_backlog(&handle).await.is_empty());
}

/// A session that a newer connection has replaced does not drain the
/// queue; the replacement gets it.
#[tokio::test]
async fn replaced_session_does_not_drain() {
    let dir = TempDir::new().unwrap();
    let queue = open_queue(&dir);
    let router = Router::new().with_client_queue(Arc::clone(&queue));
    router
        .route(message(
            &tls_identity("alice", &["team"]),
            Destination::Direct(callsign("bob")),
            "queued".into(),
        ))
        .await;
    wait_for_depth(&queue, "bob", 1).await;

    let (old, _old_channels) = session(tls_identity("bob", &["team"]));
    assert!(router.register(old.clone()).await);
    let (new, _new_channels) = session(tls_identity("bob", &["team"]));
    assert!(router.register(new.clone()).await);

    assert!(router.session_backlog(&old).await.is_empty());
    assert_eq!(queue.stats("bob").depth, 1);
    assert_eq!(payloads(&router.session_backlog(&new).await), ["queued"]);
}

/// Live messages routed while a long backlog is written wait in the
/// outbox instead of filling the channels, so they neither trip the
/// breaker nor fall back to the queue, and they follow the backlog.
#[tokio::test]
async fn live_messages_during_the_backlog_are_kept_in_order() {
    let dir = TempDir::new().unwrap();
    let queue = open_queue(&dir);
    let router = Router::new().with_client_queue(Arc::clone(&queue));
    let alice = tls_identity("alice", &["team"]);
    for i in 0..100 {
        router
            .route(message(
                &alice,
                Destination::Direct(callsign("bob")),
                format!("queued {i}"),
            ))
            .await;
    }
    wait_for_depth(&queue, "bob", 100).await;

    let (handle, (prx, nrx)) = session(tls_identity("bob", &["team"]));
    assert!(router.register(handle.clone()).await);
    let mut outbox = SessionOutbox::new(router.session_backlog(&handle).await, prx, nrx);

    let mut written = Vec::new();
    let mut live = 0;
    while written.len() < 300 {
        let next = outbox.next().await.unwrap();
        written.push(String::from_utf8(next.message().payload.to_vec()).unwrap());
        // Two live messages for every backlog message written: 200 in
        // all, far more than the 64-slot channels hold.
        while live < 200 && live < 2 * written.len() {
            router
                .route(message(
                    &alice,
                    Destination::Direct(callsign("bob")),
                    format!("live {live}"),
                ))
                .await;
            live += 1;
        }
    }

    let expected: Vec<String> = (0..100)
        .map(|i| format!("queued {i}"))
        .chain((0..200).map(|i| format!("live {i}")))
        .collect();
    assert_eq!(written, expected);
    assert!(handle.is_alive());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        queue.stats("bob").depth,
        0,
        "live messages went to the queue"
    );
}

/// Once the session is disconnected, the rest of its backlog is not
/// written.
#[tokio::test]
async fn disconnect_stops_the_backlog() {
    let dir = TempDir::new().unwrap();
    let queue = open_queue(&dir);
    let router = Router::new().with_client_queue(Arc::clone(&queue));
    for i in 0..10 {
        router
            .route(message(
                &tls_identity("alice", &["team"]),
                Destination::Direct(callsign("bob")),
                format!("m{i}"),
            ))
            .await;
    }
    wait_for_depth(&queue, "bob", 10).await;

    let (handle, (prx, nrx)) = session(tls_identity("bob", &["team"]));
    assert!(router.register(handle.clone()).await);
    let mut outbox = SessionOutbox::new(router.session_backlog(&handle).await, prx, nrx);
    let first = outbox.next().await.unwrap();
    assert_eq!(first.message().payload.as_ref(), b"m0");

    assert!(router.disconnect_client("bob").await);
    drop(handle);
    assert!(outbox.next().await.is_none());
}

/// A disconnect is noticed even when the live buffer is already full.
#[tokio::test]
async fn disconnect_stops_the_backlog_with_a_full_live_buffer() {
    let dir = TempDir::new().unwrap();
    let queue = open_queue(&dir);
    let router = Router::new().with_client_queue(Arc::clone(&queue));
    let alice = tls_identity("alice", &["team"]);
    for i in 0..10 {
        router
            .route(message(
                &alice,
                Destination::Direct(callsign("bob")),
                format!("queued {i}"),
            ))
            .await;
    }
    wait_for_depth(&queue, "bob", 10).await;

    let (handle, (prx, nrx)) = session(tls_identity("bob", &["team"]));
    assert!(router.register(handle.clone()).await);
    let mut outbox = SessionOutbox::new(router.session_backlog(&handle).await, prx, nrx);

    // Fill the buffer and the normal channel behind it.
    let fill =
        rustgate_router::LIVE_BUFFER_DURING_BACKLOG + rustgate_router::NORMAL_CHANNEL_CAPACITY;
    let mut sent = 0;
    let mut written = Vec::new();
    while sent < fill {
        let next = outbox.next().await.unwrap();
        written.push(String::from_utf8(next.message().payload.to_vec()).unwrap());
        for _ in 0..rustgate_router::NORMAL_CHANNEL_CAPACITY {
            if sent == fill {
                break;
            }
            router
                .route(message(
                    &alice,
                    Destination::Direct(callsign("bob")),
                    format!("live {sent}"),
                ))
                .await;
            sent += 1;
        }
    }
    assert!(
        written.len() < 10,
        "the backlog finished before the buffer filled"
    );

    assert!(router.disconnect_client("bob").await);
    drop(handle);
    while let Some(next) = outbox.next().await {
        let payload = String::from_utf8(next.message().payload.to_vec()).unwrap();
        assert!(
            payload.starts_with("live"),
            "backlog written after disconnect: {payload}"
        );
    }
}

/// A session whose breaker tripped before it drained (for example during
/// protocol negotiation) leaves the queue alone.
#[tokio::test]
async fn tripped_session_does_not_drain() {
    let dir = TempDir::new().unwrap();
    let queue = open_queue(&dir);
    let router = Router::new().with_client_queue(Arc::clone(&queue));
    router
        .route(message(
            &tls_identity("alice", &["team"]),
            Destination::Direct(callsign("bob")),
            "queued".into(),
        ))
        .await;
    wait_for_depth(&queue, "bob", 1).await;

    let (ptx, _prx) = mpsc::channel(1);
    let (ntx, _nrx) = mpsc::channel(1);
    let handle =
        SessionHandle::with_drop_threshold(Arc::new(tls_identity("bob", &["team"])), ptx, ntx, 1);
    assert!(router.register(handle.clone()).await);
    let filler = message(
        &tls_identity("carol", &["team"]),
        Destination::Broadcast,
        "x".into(),
    );
    assert!(handle.try_send(Arc::new(filler.clone())));
    assert!(!handle.try_send(Arc::new(filler)));
    assert!(!handle.is_alive());

    assert!(router.session_backlog(&handle).await.is_empty());
    assert_eq!(queue.stats("bob").depth, 1);
}

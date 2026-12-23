// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(unused_results)]
#![allow(clippy::panic, clippy::unwrap_used)]
//! A group message the sender may not send to is dropped before any
//! delivery: no local session, no egress copy for NATS, federation or
//! HTTP, and no entry in the position replay cache.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use rustgate_core::identity::Identity;
use rustgate_core::message::{Destination, MessageType, Metadata, RoutableMessage};
use rustgate_router::{GroupAcl, GroupAclPolicy, RoutedMessage, Router, SessionHandle};
use tokio::sync::mpsc;

const POSITION: &[u8] = br#"<event uid="u1" type="a-f-G-U-C" start="2024-01-01T00:00:00Z" stale="2024-01-01T00:05:00Z"><point lat="38.8977" lon="-77.0365" hae="125.4"/></event>"#;

fn identity(cn: &str, groups: &[&str]) -> Identity {
    Identity::new(
        cn.to_string(),
        format!("{cn}-fp"),
        groups
            .iter()
            .map(|g| g.to_string())
            .collect::<BTreeSet<_>>(),
    )
    .unwrap()
}

fn position(source: &Identity, destination: Destination) -> RoutableMessage {
    RoutableMessage {
        source: source.clone(),
        destination,
        payload: Bytes::from_static(POSITION),
        metadata: Metadata::new(SystemTime::now(), "tcp".to_string(), MessageType::Position),
        entity: None,
    }
}

struct Session {
    handle: SessionHandle,
    priority: mpsc::Receiver<RoutedMessage>,
    normal: mpsc::Receiver<RoutedMessage>,
}

impl Session {
    fn received(&mut self) -> usize {
        let mut n = 0;
        while self.priority.try_recv().is_ok() || self.normal.try_recv().is_ok() {
            n += 1;
        }
        n
    }
}

async fn connect(router: &Router, identity: Identity) -> Session {
    let (ptx, priority) = mpsc::channel(16);
    let (ntx, normal) = mpsc::channel(16);
    let handle = SessionHandle::new(Arc::new(identity), ptx, ntx);
    router.register(handle.clone()).await;
    Session {
        handle,
        priority,
        normal,
    }
}

fn acl(group: &str, senders: &[&str], receivers: &[&str]) -> GroupAclPolicy {
    let set = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<HashSet<_>>();
    GroupAclPolicy::new(HashMap::from([(
        group.to_string(),
        GroupAcl::new(set(senders), set(receivers)),
    )]))
}

#[tokio::test]
async fn member_group_message_is_delivered_and_forwarded() {
    let router = Router::new();
    let alice = identity("alice", &["alpha"]);
    let mut bob = connect(&router, identity("bob", &["alpha"])).await;

    let egress = router
        .route_for_egress(position(&alice, Destination::Group("alpha".into())))
        .await;

    assert!(egress.is_some());
    assert_eq!(bob.received(), 1);
}

#[tokio::test]
async fn non_member_group_message_is_not_forwarded() {
    let router = Router::new();
    let alice = identity("alice", &["alpha"]);
    let mut bob = connect(&router, identity("bob", &["bravo"])).await;

    let egress = router
        .route_for_egress(position(&alice, Destination::Group("bravo".into())))
        .await;

    assert!(
        egress.is_none(),
        "a refused group message must not reach egress sinks"
    );
    assert_eq!(bob.received(), 0);
}

#[tokio::test]
async fn acl_send_deny_is_not_forwarded() {
    let router = Router::with_acl(acl("alpha", &["bob"], &["alice", "bob"]));
    let alice = identity("alice", &["alpha"]);
    let mut bob = connect(&router, identity("bob", &["alpha"])).await;

    let egress = router
        .route_for_egress(position(&alice, Destination::Group("alpha".into())))
        .await;

    assert!(
        egress.is_none(),
        "an ACL send deny must not reach egress sinks"
    );
    assert_eq!(bob.received(), 0);
}

#[tokio::test]
async fn multicast_keeps_only_groups_the_sender_may_send_to() {
    let router = Router::new();
    let alice = identity("alice", &["alpha"]);
    let mut bob = connect(&router, identity("bob", &["alpha"])).await;
    let mut carol = connect(&router, identity("carol", &["bravo"])).await;

    let egress = router
        .route_for_egress(position(
            &alice,
            Destination::Multicast(vec!["alpha".into(), "bravo".into()]),
        ))
        .await
        .expect("alpha is still a valid destination");

    match &egress.destination {
        Destination::Multicast(groups) => assert_eq!(groups, &vec![Arc::<str>::from("alpha")]),
        other => panic!("expected multicast, got {other:?}"),
    }
    assert_eq!(bob.received(), 1);
    assert_eq!(carol.received(), 0);
}

#[tokio::test]
async fn multicast_to_no_sendable_group_is_dropped() {
    let router = Router::new();
    let alice = identity("alice", &["alpha"]);
    let mut carol = connect(&router, identity("carol", &["bravo", "charlie"])).await;

    let egress = router
        .route_for_egress(position(
            &alice,
            Destination::Multicast(vec!["bravo".into(), "charlie".into()]),
        ))
        .await;

    assert!(egress.is_none());
    assert_eq!(carol.received(), 0);
}

#[tokio::test]
async fn refused_position_is_not_replayed() {
    let router = Router::new();
    let alice = identity("alice", &["alpha"]);

    router
        .route(position(&alice, Destination::Group("bravo".into())))
        .await;

    // Dave shares a group with alice, so a cached position from her
    // would be replayed to him.
    let mut dave = connect(&router, identity("dave", &["alpha"])).await;
    router.replay_positions(&dave.handle);
    assert_eq!(dave.received(), 0);

    // Control: an allowed position is replayed.
    router
        .route(position(&alice, Destination::Group("alpha".into())))
        .await;
    let _ = dave.received();
    let mut erin = connect(&router, identity("erin", &["alpha"])).await;
    router.replay_positions(&erin.handle);
    assert_eq!(erin.received(), 1);
}

#[test]
fn message_builder_takes_the_team_tag_only_when_enabled() {
    const TAGGED: &[u8] = br#"<event uid="u2" type="a-f-G-U-C" start="2024-01-01T00:00:00Z" stale="2024-01-01T00:05:00Z"><point lat="1" lon="2" hae="0"/><detail><__group name="Cyan"/></detail></event>"#;
    // A certificate with no OU, as enrollment issues.
    let enrolled = identity("alice", &[]);

    let off = Router::new()
        .message_builder()
        .build(&enrolled, Bytes::from_static(TAGGED), "tcp");
    assert!(off.source.groups.is_empty());

    let on = Router::new()
        .with_team_tag_groups(true)
        .message_builder()
        .build(&enrolled, Bytes::from_static(TAGGED), "tcp");
    assert!(on.source.groups.contains("Cyan"));
}

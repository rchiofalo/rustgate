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

#[test]
fn group_replay_follows_the_current_send_rules() {
    let alice = identity("alice", &["alpha"]);
    let bob = identity("bob", &["alpha"]);
    let stored = position(&alice, Destination::Group("alpha".into()));

    assert!(
        Router::new()
            .replay_group_message(&stored, "alpha", &bob)
            .is_some()
    );
    // Alice may no longer send to alpha.
    let router = Router::with_acl(acl("alpha", &["carol"], &["alice", "bob"]));
    assert!(
        router
            .replay_group_message(&stored, "alpha", &bob)
            .is_none()
    );
    // A message stored for a group its sender is not in.
    assert!(
        Router::new()
            .replay_group_message(&stored, "bravo", &identity("carol", &["bravo"]))
            .is_none()
    );
}

#[test]
fn group_replay_needs_a_recipient_in_the_group() {
    let alice = identity("alice", &["alpha"]);
    let stored = position(&alice, Destination::Group("alpha".into()));

    assert!(
        Router::new()
            .replay_group_message(&stored, "alpha", &identity("dave", &["bravo"]))
            .is_none()
    );
}

#[test]
fn group_send_allowed_follows_the_send_side_rules() {
    let alice = identity("alice", &["alpha"]);
    let msg = position(&alice, Destination::Group("alpha".into()));

    assert!(Router::new().group_send_allowed(&msg, "alpha"));
    assert!(!Router::new().group_send_allowed(&msg, "bravo"));
    assert!(
        !Router::with_acl(acl("alpha", &["bob"], &["alice"])).group_send_allowed(&msg, "alpha")
    );
    assert!(
        !Router::new()
            .with_require_classification_marking(true)
            .group_send_allowed(&msg, "alpha")
    );
}

/// Denies Send to `deny_send_cn` and attaches `obligations` to every Send.
struct SendPolicy {
    deny_send_cn: &'static str,
    obligations: Vec<rustgate_authz::Obligation>,
}

impl rustgate_authz::PolicyEngine for SendPolicy {
    fn evaluate(
        &self,
        s: &rustgate_authz::Subject<'_>,
        _r: &rustgate_authz::Resource<'_>,
        a: rustgate_authz::Action,
    ) -> rustgate_authz::DecisionOutcome {
        let send = a == rustgate_authz::Action::Send;
        rustgate_authz::DecisionOutcome {
            decision: if send && s.cn == self.deny_send_cn {
                rustgate_authz::Decision::Deny
            } else {
                rustgate_authz::Decision::Allow
            },
            rule_id: None,
            obligations: if send {
                self.obligations.clone()
            } else {
                Vec::new()
            },
        }
    }
    fn policy_id(&self) -> &str {
        "send-policy"
    }
}

#[test]
fn group_send_allowed_runs_the_send_pep() {
    let router = Router::new().with_authz(Arc::new(SendPolicy {
        deny_send_cn: "alice",
        obligations: Vec::new(),
    }));
    let alice = identity("alice", &["alpha"]);
    let bob = identity("bob", &["alpha"]);

    assert!(!router.group_send_allowed(
        &position(&alice, Destination::Group("alpha".into())),
        "alpha"
    ));
    assert!(
        router.group_send_allowed(&position(&bob, Destination::Group("alpha".into())), "alpha")
    );
}

#[test]
fn group_send_allowed_refuses_a_message_its_send_obligations_withhold() {
    let router = Router::new().with_authz(Arc::new(SendPolicy {
        deny_send_cn: "nobody",
        obligations: vec![rustgate_authz::Obligation::MaskCommand],
    }));
    let alice = identity("alice", &["alpha"]);
    // A MAVLink v1 SET_MODE frame (MSG_ID 11), which MaskCommand withholds.
    let mut command = position(&alice, Destination::Group("alpha".into()));
    command.payload = Bytes::from_static(&[0xFE, 6, 0, 7, 1, 11, 0, 0, 0, 0, 0, 0, 0, 0]);
    command.metadata = Metadata::new(
        SystemTime::now(),
        rustgate_core::message::SOURCE_MAVLINK.to_string(),
        MessageType::Mavlink,
    );

    assert!(!router.group_send_allowed(&command, "alpha"));
    // A position passes the same policy.
    assert!(router.group_send_allowed(
        &position(&alice, Destination::Group("alpha".into())),
        "alpha"
    ));
}

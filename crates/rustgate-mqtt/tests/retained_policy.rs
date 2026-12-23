// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::panic, clippy::unwrap_used, unused_results)]

//! Retained messages go through the same group, ACL and policy checks as
//! live delivery: a PUBLISH the router refuses is not retained, and a
//! replay runs the checks again for each subscriber.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rustgate_authz::{
    Action, Decision, DecisionOutcome, Obligation, PolicyEngine, Resource, Subject,
};
use rustgate_core::egress::EgressGuardVerdict;
use rustgate_core::message::RoutableMessage;
use rustgate_mqtt::{MqttListener, MqttServer, MqttServerConfig, WildcardPolicy};
use rustgate_router::{DedupCache, GroupAcl, GroupAclPolicy, Router};
use rustgate_test_utils::certs::{TestCa, TestCert};
use rustgate_test_utils::tls::build_client_tls_config;
use rustgate_tls::TlsConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore};

type Stream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

const POSITION: &[u8] = br#"<event uid="u1" type="a-f-G-U-C" start="2024-01-01T00:00:00Z" stale="2024-01-01T00:05:00Z"><point lat="38.8977" lon="-77.0365" hae="125.4"/></event>"#;

struct TestServer {
    addr: std::net::SocketAddr,
    shutdown: Arc<Notify>,
    router: Arc<Router>,
}

impl TestServer {
    fn new(ca: &TestCa, router: Router) -> Self {
        let router = Arc::new(router);
        let server_cert = ca.issue_server_cert("localhost", &["localhost"]);
        let tls = TlsConfig::from_pem(&server_cert.cert_pem, &server_cert.key_pem, &ca.cert_pem)
            .expect("tls config");
        let listener = MqttListener::bind("127.0.0.1:0".parse().unwrap(), &tls).expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let shutdown = Arc::new(Notify::new());
        let config = MqttServerConfig {
            listener,
            router: Arc::clone(&router),
            connection_limit: Arc::new(Semaphore::new(100)),
            shutdown: Arc::clone(&shutdown),
            topic_prefix: None,
            max_packet_size: 1024 * 1024,
            receive_max: MqttServerConfig::DEFAULT_RECEIVE_MAX,
            topic_alias_max: MqttServerConfig::DEFAULT_TOPIC_ALIAS_MAX,
            max_session_expiry_secs: MqttServerConfig::DEFAULT_MAX_SESSION_EXPIRY_SECS,
            max_retained_sessions: MqttServerConfig::DEFAULT_MAX_RETAINED_SESSIONS,
            min_keep_alive_secs: MqttServerConfig::DEFAULT_MIN_KEEP_ALIVE_SECS,
            server_keep_alive_secs: MqttServerConfig::DEFAULT_SERVER_KEEP_ALIVE_SECS,
            response_channel_capacity: MqttServerConfig::DEFAULT_RESPONSE_CHANNEL_CAPACITY,
            wildcard_policy: WildcardPolicy::default(),
            on_accept: None,
            on_reject: None,
            session_hooks: None,
            forwarding_hooks: None,
        };
        drop(tokio::spawn(MqttServer::run(config)));
        Self {
            addr,
            shutdown,
            router,
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.notify_one();
    }
}

async fn write(stream: &mut Stream, packet: &mqttbytes::v5::Packet) {
    let mut buf = BytesMut::new();
    match packet {
        mqttbytes::v5::Packet::Connect(p) => p.write(&mut buf).unwrap(),
        mqttbytes::v5::Packet::Publish(p) => p.write(&mut buf).unwrap(),
        mqttbytes::v5::Packet::Subscribe(p) => p.write(&mut buf).unwrap(),
        _ => panic!("unsupported packet type for write"),
    };
    stream.write_all(&buf).await.expect("write packet");
    stream.flush().await.expect("flush");
}

async fn read(stream: &mut Stream, buf: &mut BytesMut) -> mqttbytes::v5::Packet {
    loop {
        match mqttbytes::v5::read(buf, 1024 * 1024) {
            Ok(packet) => return packet,
            Err(mqttbytes::Error::InsufficientBytes(_)) => {}
            Err(e) => panic!("parse error: {e:?}"),
        }
        let n = stream.read_buf(buf).await.expect("read");
        assert!(n > 0, "unexpected EOF");
    }
}

async fn connect(
    server: &TestServer,
    ca: &TestCa,
    cert: &TestCert,
    id: &str,
) -> (Stream, BytesMut) {
    let tls = build_client_tls_config(&cert.cert_pem, &cert.key_pem, &ca.cert_pem);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let tcp = tokio::net::TcpStream::connect(server.addr)
        .await
        .expect("tcp connect");
    let mut stream = connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .expect("tls connect");
    let mut buf = BytesMut::new();
    write(
        &mut stream,
        &mqttbytes::v5::Packet::Connect(mqttbytes::v5::Connect::new(id)),
    )
    .await;
    match read(&mut stream, &mut buf).await {
        mqttbytes::v5::Packet::ConnAck(_) => {}
        other => panic!("expected CONNACK, got {other:?}"),
    }
    (stream, buf)
}

/// Publish a retained QoS 1 message and wait for its PUBACK, so the
/// retain store has been updated (or not) before returning.
async fn publish_retained(
    server: &TestServer,
    ca: &TestCa,
    cert: &TestCert,
    topic: &str,
    payload: &[u8],
) {
    let (mut stream, mut buf) = connect(server, ca, cert, "publisher").await;
    let mut publish = mqttbytes::v5::Publish::new(topic, mqttbytes::QoS::AtLeastOnce, payload);
    publish.pkid = 1;
    publish.retain = true;
    write(&mut stream, &mqttbytes::v5::Packet::Publish(publish)).await;
    match read(&mut stream, &mut buf).await {
        mqttbytes::v5::Packet::PubAck(_) => {}
        other => panic!("expected PUBACK, got {other:?}"),
    }
}

/// Subscribe and return the retained payload replayed after SUBACK, if any.
async fn retained_for(
    server: &TestServer,
    ca: &TestCa,
    cert: &TestCert,
    topic: &str,
) -> Option<Bytes> {
    let (mut stream, mut buf) = connect(server, ca, cert, "subscriber").await;
    write(
        &mut stream,
        &mqttbytes::v5::Packet::Subscribe(mqttbytes::v5::Subscribe::new(
            topic,
            mqttbytes::QoS::AtMostOnce,
        )),
    )
    .await;
    match read(&mut stream, &mut buf).await {
        mqttbytes::v5::Packet::SubAck(ack) => assert!(
            matches!(
                ack.return_codes.as_slice(),
                [mqttbytes::v5::SubscribeReasonCode::QoS0]
            ),
            "the subscription itself must be accepted: {ack:?}"
        ),
        other => panic!("expected SUBACK, got {other:?}"),
    }
    match tokio::time::timeout(Duration::from_millis(500), read(&mut stream, &mut buf)).await {
        Ok(mqttbytes::v5::Packet::Publish(p)) => {
            assert!(p.retain);
            Some(p.payload)
        }
        Ok(other) => panic!("expected a retained PUBLISH or nothing, got {other:?}"),
        Err(_) => None,
    }
}

fn acl(group: &str, senders: &[&str], receivers: &[&str]) -> GroupAclPolicy {
    let set = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<HashSet<_>>();
    GroupAclPolicy::new(HashMap::from([(
        group.to_string(),
        GroupAcl::new(set(senders), set(receivers)),
    )]))
}

/// Allows everything except receiving by `deny_receive_cn`, and attaches
/// `MaskPoint` to every Send.
struct Policy {
    deny_receive_cn: &'static str,
}

impl PolicyEngine for Policy {
    fn evaluate(&self, s: &Subject<'_>, _r: &Resource<'_>, a: Action) -> DecisionOutcome {
        let (decision, obligations) = match a {
            Action::Send => (Decision::Allow, vec![Obligation::MaskPoint]),
            Action::Receive if s.cn == self.deny_receive_cn => (Decision::Deny, Vec::new()),
            _ => (Decision::Allow, Vec::new()),
        };
        DecisionOutcome {
            decision,
            rule_id: None,
            obligations,
        }
    }
    fn policy_id(&self) -> &str {
        "retained-test"
    }
}

#[tokio::test]
async fn a_publish_the_acl_refuses_is_not_retained() {
    let ca = TestCa::new("MQTT Test CA");
    let alice = ca.issue_client_cert("alice", &["alpha"]);
    let carol = ca.issue_client_cert("carol", &["alpha"]);
    let server = TestServer::new(
        &ca,
        Router::with_acl(acl("alpha", &["bob"], &["alice", "carol"])),
    );

    publish_retained(&server, &ca, &alice, "alpha", b"from-alice").await;
    // Lift the ACL before anyone subscribes: if the refused publish had
    // been stored, replay would now let it through.
    server.router.swap_acl(None);

    assert_eq!(retained_for(&server, &ca, &carol, "alpha").await, None);
}

#[tokio::test]
async fn a_refused_empty_publish_does_not_clear_the_retained_message() {
    let ca = TestCa::new("MQTT Test CA");
    let alice = ca.issue_client_cert("alice", &["alpha"]);
    let mallory = ca.issue_client_cert("mallory", &["alpha"]);
    let carol = ca.issue_client_cert("carol", &["alpha"]);
    let server = TestServer::new(
        &ca,
        Router::with_acl(acl("alpha", &["alice"], &["alice", "mallory", "carol"])),
    );

    publish_retained(&server, &ca, &alice, "alpha", b"v1").await;
    publish_retained(&server, &ca, &mallory, "alpha", b"").await;

    assert_eq!(
        retained_for(&server, &ca, &carol, "alpha").await.as_deref(),
        Some(&b"v1"[..])
    );
}

#[tokio::test]
async fn an_allowed_empty_publish_still_clears_the_retained_message() {
    let ca = TestCa::new("MQTT Test CA");
    let alice = ca.issue_client_cert("alice", &["alpha"]);
    let carol = ca.issue_client_cert("carol", &["alpha"]);
    let server = TestServer::new(&ca, Router::new());

    publish_retained(&server, &ca, &alice, "alpha", b"v1").await;
    publish_retained(&server, &ca, &alice, "alpha", b"").await;

    assert_eq!(retained_for(&server, &ca, &carol, "alpha").await, None);
}

#[tokio::test]
async fn replay_skips_a_subscriber_the_acl_does_not_let_receive() {
    let ca = TestCa::new("MQTT Test CA");
    let alice = ca.issue_client_cert("alice", &["alpha"]);
    let bob = ca.issue_client_cert("bob", &["alpha"]);
    let carol = ca.issue_client_cert("carol", &["alpha"]);
    let server = TestServer::new(
        &ca,
        Router::with_acl(acl("alpha", &["alice"], &["alice", "carol"])),
    );

    publish_retained(&server, &ca, &alice, "alpha", b"v1").await;

    assert_eq!(retained_for(&server, &ca, &bob, "alpha").await, None);
    assert_eq!(
        retained_for(&server, &ca, &carol, "alpha").await.as_deref(),
        Some(&b"v1"[..])
    );
}

#[tokio::test]
async fn replay_runs_the_receive_pep_and_applies_send_masking() {
    let ca = TestCa::new("MQTT Test CA");
    let alice = ca.issue_client_cert("alice", &["alpha"]);
    let bob = ca.issue_client_cert("bob", &["alpha"]);
    let carol = ca.issue_client_cert("carol", &["alpha"]);
    let router = Router::new().with_authz(Arc::new(Policy {
        deny_receive_cn: "bob",
    }));
    let server = TestServer::new(&ca, router);

    publish_retained(&server, &ca, &alice, "alpha", POSITION).await;

    assert_eq!(retained_for(&server, &ca, &bob, "alpha").await, None);
    let replayed = retained_for(&server, &ca, &carol, "alpha")
        .await
        .expect("carol may receive");
    let text = std::str::from_utf8(&replayed).unwrap();
    assert!(
        !text.contains("38.8977") && !text.contains("-77.0365"),
        "replay must apply the Send masking: {text}"
    );
}

/// The store keeps the message as sent, and replay applies the policy in
/// force at SUBSCRIBE, as position replay does.
#[tokio::test]
async fn replay_applies_the_policy_in_force_at_subscribe() {
    let ca = TestCa::new("MQTT Test CA");
    let alice = ca.issue_client_cert("alice", &["alpha"]);
    let carol = ca.issue_client_cert("carol", &["alpha"]);
    let router = Router::new().with_authz(Arc::new(Policy {
        deny_receive_cn: "nobody",
    }));
    let server = TestServer::new(&ca, router);

    publish_retained(&server, &ca, &alice, "alpha", POSITION).await;
    server.router.swap_authz(Arc::new(AllowAll));

    assert_eq!(
        retained_for(&server, &ca, &carol, "alpha").await.as_deref(),
        Some(POSITION)
    );
}

struct AllowAll;

impl PolicyEngine for AllowAll {
    fn evaluate(&self, _s: &Subject<'_>, _r: &Resource<'_>, _a: Action) -> DecisionOutcome {
        DecisionOutcome {
            decision: Decision::Allow,
            rule_id: None,
            obligations: Vec::new(),
        }
    }
    fn policy_id(&self) -> &str {
        "allow-all"
    }
}

/// Dedup decides what is delivered now. Its key has no topic, so it must
/// not stop the same payload, or a clear, from being retained on another
/// topic.
#[tokio::test]
async fn dedup_does_not_stop_retaining_on_another_topic() {
    let ca = TestCa::new("MQTT Test CA");
    let alice = ca.issue_client_cert("alice", &["alpha", "bravo"]);
    let carol = ca.issue_client_cert("carol", &["alpha", "bravo"]);
    let router = Router::new();
    router.set_dedup(Some(DedupCache::new(Duration::from_secs(60), 1000)));
    let server = TestServer::new(&ca, router);

    publish_retained(&server, &ca, &alice, "alpha", b"online").await;
    publish_retained(&server, &ca, &alice, "bravo", b"online").await;
    let (hits, _) = server.router.dedup_stats().expect("dedup is on");
    assert!(
        hits > 0,
        "the second publish must be a dedup hit for this test to mean anything"
    );
    assert_eq!(
        retained_for(&server, &ca, &carol, "bravo").await.as_deref(),
        Some(&b"online"[..])
    );

    publish_retained(&server, &ca, &alice, "alpha", b"").await;
    publish_retained(&server, &ca, &alice, "bravo", b"").await;
    assert_eq!(retained_for(&server, &ca, &carol, "bravo").await, None);
}

/// The egress guard gates external sinks. Retained replay is local
/// delivery, which the guard does not gate.
#[tokio::test]
async fn the_egress_guard_does_not_stop_retaining() {
    let ca = TestCa::new("MQTT Test CA");
    let alice = ca.issue_client_cert("alice", &["alpha"]);
    let carol = ca.issue_client_cert("carol", &["alpha"]);
    let router = Router::new();
    router.set_on_egress_guard(Some(Arc::new(|_: &RoutableMessage| {
        EgressGuardVerdict::Deny {
            reason: "missing_marking",
        }
    })));
    let server = TestServer::new(&ca, router);

    publish_retained(&server, &ca, &alice, "alpha", b"v1").await;
    assert_eq!(
        retained_for(&server, &ca, &carol, "alpha").await.as_deref(),
        Some(&b"v1"[..])
    );
    publish_retained(&server, &ca, &alice, "alpha", b"").await;
    assert_eq!(retained_for(&server, &ca, &carol, "alpha").await, None);
}

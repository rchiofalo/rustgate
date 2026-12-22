# Audit Events Reference

This is the canonical catalogue of every audit event rustgate emits.
**115 event types across 36 domains**. Most are registered in
`crates/rustgate-core/src/audit.rs` and emitted via the `audit!` macro
to the `audit` tracing target at `INFO` level. The rest — the ACL,
configuration-reload and mission-package events — are logged straight
to the `audit` target with an `event_type` field, some at `WARN`; the
sections for them say which.

For Prometheus metrics, see [metrics-reference.md](metrics-reference.md).
For trace spans, see [observability.md](observability.md).

## How audit events work

- **Compile-time**: audit emission is always on. There is no feature
  flag; the audit log is a security-baseline guarantee.
- **Routing**: events are emitted as `tracing::info!` records with
  `target: "audit"`. Configure a separate
  `tracing_subscriber::filter::Targets` layer to route them to a
  dedicated sink (file, syslog, structured-log collector).
- **Boundary sanitization**: every user-controlled `&str` parameter is
  sanitized inside the audit module before it reaches the tracing
  macro. Control characters (newlines, CRs, ANSI CSI escapes) are
  replaced with `U+FFFD`. Callers may sanitize too (the operation is
  idempotent) but they don't have to — the trust boundary lives inside
  the audit module so a new caller that forgets cannot produce a
  forgeable audit line.
- **Hash chaining**: when audit-chain mode is enabled
  (`HashChainWriter` wraps the audit sink) each record carries a
  `sha256` field and a `prev` link to the previous record's hash.
  Tampering breaks the chain; `verify_audit_log()` walks the file and
  fails on the first discontinuity. See `rustgate-core::audit_chain`.
- **Common fields**: every event includes `event_type`, `action`, and
  (almost always) `result` — alongside event-specific structured
  fields. `result` values are conventional: `success`, `failure`,
  `rejected`, `dropped`, `triggered`, ... — pick a consistent label
  vocabulary per dashboard.

### Common fields

| Field | Type | Purpose |
|---|---|---|
| `timestamp` | RFC3339 string | Injected by the tracing subscriber; not duplicated per event. |
| `event_type` | string | The dotted identifier listed in the tables below — primary partition key. |
| `action` | string | The verb being recorded (`connect`, `disconnect`, `sign`, `reload`, `rotate`, ...). |
| `result` | string | Outcome (`success`, `failure`, `rejected`, `dropped`, `triggered`, `recovered`, ...). |
| `sha256` | hex string | Per-record SHA-256 hash. Present only when `HashChainWriter` is in use. |
| `prev` | hex string | Previous record's `sha256`. Present only with chaining; `GENESIS_PREV` for the first record. |

### Sample record

```json
{
  "timestamp": "2026-05-19T22:14:03.918273Z",
  "level": "INFO",
  "target": "audit",
  "event_type": "client.connected",
  "cn": "user-alice",
  "peer": "10.0.5.12:54231",
  "fingerprint": "sha256-…",
  "session_id": 1742,
  "action": "connect",
  "result": "success"
}
```

## Table of contents

1. [`client` — TLS client lifecycle](#client--tls-client-lifecycle) (7)
2. [`tls` — handshake failures](#tls--handshake-failures) (2)
3. [`crypto` — crypto policy](#crypto--crypto-policy) (1)
4. [`cert` — server certificate rotation](#cert--server-certificate-rotation) (2)
5. [`crl` — CRL reload outcomes](#crl--crl-reload-outcomes) (5)
6. [`enrollment` — CSR signing / EST](#enrollment--csr-signing--est) (6)
7. [`federation` — peer connectivity](#federation--peer-connectivity) (12)
8. [`authz` — policy enforcement & reload](#authz--policy-enforcement--reload) (7)
9. [`egress` — outbound obligation actuation](#egress--outbound-obligation-actuation) (1)
10. [`classification` — CAPCO marking checks](#classification--capco-marking-checks) (2)
11. [`message` — chain-of-custody delivery & drop](#message--chain-of-custody-delivery--drop) (2)
12. [`mesh` — multi-hop routing](#mesh--multi-hop-routing) (7)
13. [`http` — egress publishers & DLQ](#http--egress-publishers--dlq) (8)
14. [`mqtt` — MQTT broker events](#mqtt--mqtt-broker-events) (1)
15. [`nats` — NATS bridge](#nats--nats-bridge) (1)
16. [`udp_multicast` — UDP multicast bridge](#udp_multicast--udp-multicast-bridge) (2)
17. [`mavlink` — MAVLink framing](#mavlink--mavlink-framing) (7)
18. [`guard` — cross-domain boundary](#guard--cross-domain-boundary) (3)
19. [`store_forward` — offline queue](#store_forward--offline-queue) (4)
20. [`position_replay` — replay rate limits](#position_replay--replay-rate-limits) (1)
21. [`security` & `quota` — rate limits & tenant throughput](#security--quota--rate-limits--tenant-throughput) (3)
22. [`tenant` — label-cardinality protection](#tenant--label-cardinality-protection) (1)
23. [`jwks` — JWKS rotation](#jwks--jwks-rotation) (5)
24. [`jwt` — token verification](#jwt--token-verification) (1)
25. [`spiffe` — SPIFFE X.509-SVID refresh](#spiffe--spiffe-x509-svid-refresh) (1)
26. [`hw_identity` — hardware identity backends](#hw_identity--hardware-identity-backends) (3)
27. [`verifier` — TLS verifier rebuild](#verifier--tls-verifier-rebuild) (1)
28. [`archive` — encrypted archive key rotation](#archive--encrypted-archive-key-rotation) (2)
29. [`audit` — hash-chain integrity](#audit--hash-chain-integrity) (3)
30. [`acl` — group ACL changes](#acl--group-acl-changes) (4)
31. [`config` — reloads and startup warnings](#config--reloads-and-startup-warnings) (2)
32. [`missions` & `marti` — mission packages](#missions--marti--mission-packages) (2)
33. [`admin` & `mgmt` — operator control plane](#admin--mgmt--operator-control-plane) (2)
34. [`server` — process lifecycle](#server--process-lifecycle) (1)
35. [`air_gap` — air-gap mode rejections](#air_gap--air-gap-mode-rejections) (1)
36. [`siem` — SIEM forwarder](#siem--siem-forwarder) (2)

---

## `client` — TLS client lifecycle

Records every TLS client session boundary. `client.connected` /
`client.disconnected` bracket every clean session; `client.rejected`
and `client.tls_error` capture failures at the listener boundary;
`client.negotiation` reports the post-handshake protocol selection;
`client.force_disconnected` records operator-initiated kicks via the
management API.

| Event | Fields | Purpose |
|---|---|---|
| `client.connected` | `cn`, `peer`, `fingerprint`, `session_id`, `action="connect"`, `result="success"` | Successful client session admitted. |
| `client.disconnected` | `cn`, `session_id`, `action="disconnect"`, `result="success"` | Clean client disconnect. |
| `client.rejected` | `peer`, `reason`, `action="connect"`, `result="rejected"` | Connection rejected at the listener (connection-limit semaphore saturated). |
| `client.tls_error` | `peer`, `error`, `action="tls_handshake"`, `result="failure"` | TLS accept error — may carry attacker-supplied bytes (sanitized). |
| `client.negotiation` | `cn`, `protocol`, `action="negotiate"`, `result="success"\|"failure"` | Post-handshake protocol negotiation outcome (TAK proto, XML, ...). |
| `client.force_disconnected` | `cn`, `by_operator`, `sessions_closed`, `action`, `result` | Operator forced one or more sessions to close via `POST /api/v1/clients/{cn}/disconnect` (#902). |
| `session.evicted` | `cn`, `session_id`, `reason="revoked"\|"expired"`, `action="disconnect"`, `result="success"` | The revocation sweep (`--revocation-sweep-interval`) disconnected an established session whose certificate was revoked or expired after the handshake (ADR 0025). |

## `tls` — handshake failures

A finer-grained companion to `client.tls_error` with a `stage` label
identifying where in the handshake the failure occurred.

| Event | Fields | Purpose |
|---|---|---|
| `tls.handshake_failed` | `peer`, `reason`, `stage`, `action`, `result` | TLS handshake failure with `stage = "accept"\|"verify"\|"identity_extract"`. |
| `tls.classical_fallback` | `surface`, `peer`, `kx_group`, `peer_key`, `suppressed`, `action="tls_handshake"`, `result="classical"` | Under the `pq-preferred` crypto profile, a handshake on `surface` (`tls`, `websocket`, `mqtt`, `federation`, `enrollment`, `siem`) used a classical key exchange or a classical peer certificate key (ADR 0039). Recorded at most once an hour per surface, peer address, `kx_group` and `peer_key`; `suppressed` counts the repeats since the previous record of that kind. Watch these reach zero before moving to `pq-only`. |

## `crypto` — crypto policy

| Event | Fields | Purpose |
|---|---|---|
| `crypto.policy_applied` | `profile`, `kx_groups`, `tls_versions`, `cipher_suites`, `signature_algorithms`, `action="configure"`, `result="success"` | The crypto policy in force, recorded once at startup (ADR 0039). |

## `cert` — server certificate rotation

Surfaces every server-certificate rotation attempt so an operator can
correlate a rotation with the downstream connection-failure rate.

| Event | Fields | Purpose |
|---|---|---|
| `cert.rotated` | `cert_path`, `new_serial`, `action`, `result` | Successful server certificate rotation. |
| `cert.rotation_failed` | `cert_path`, `error`, `action`, `result` | Failed server certificate rotation attempt. |

## `crl` — CRL reload outcomes

Every SIGHUP-driven or startup CRL reload, plus failure attribution
for stale-CRL alerting.

| Event | Fields | Purpose |
|---|---|---|
| `crl.reloaded` | `count`, `source`, `action`, `result` | Successful CRL reload. `count` is revoked-serial count. |
| `crl.reload_failed` | `source`, `error`, `action`, `result` | Failed CRL reload — investigate against the `rustgate_crl_age_seconds` gauge. |
| `crl.fail_closed_engaged` | `grace_secs`, `action="deny_all_client_certs"`, `result="engaged"` | With `--crl-fail-closed`, every loaded CRL went stale past the grace window, so all client-certificate handshakes are now rejected until a fresh CRL loads (ADR 0025). |
| `crl.fail_closed_cleared` | `action="deny_all_client_certs"`, `result="cleared"` | A fresh CRL loaded and the fail-closed gate released; client-certificate handshakes resume. |
| `revocation.sweep_clock_skew` | `drift_secs`, `action="skip_expiry_check"`, `result="warning"` | The revocation sweep skipped certificate-expiry eviction for one sweep because the wall clock stepped relative to monotonic time. Revocation checks still ran. |

## `enrollment` — CSR signing / EST

Records every CSR signing, certificate issuance, and revocation
through the EST (RFC 7030) / PKCS#12 enrollment endpoints.

| Event | Fields | Purpose |
|---|---|---|
| `enrollment.signed` | `username`, `client_uid`, `action`, `result` | CSR signed successfully. |
| `enrollment.sign_failed` | `username`, `client_uid`, `error`, `action`, `result` | CSR signing failed. |
| `package.download_refused` | `hash`, `signed_by`, `reason`, `action="download"`, `result="refused"` | A data package (enrollment data package or mission package) was not served. `reason`: `content_mismatch` (it no longer matches the SHA-256 it is stored under; for a mission package, also a body that is not a regular file of the recorded size), `metadata_mismatch` (its metadata records a different hash: copied from another package, or edited), `tag_mismatch` (mission packages only: the metadata's integrity tag does not verify, or the metadata does not parse), `media_type_mismatch` (mission packages only: the metadata names a media type the store never writes), `signature_malformed` (the stored signature is not valid base64), `signature_mismatch` (the recorded signer is configured but the signature does not match), `signature_removed` (the metadata records a signer but no signature), `signer_not_configured` (the recorded signer is not a configured package CA: it was removed, or the metadata changed), `signer_unknown` (stored before signers were recorded, and no configured CA verifies it), `unsigned` (strict signature mode, and the package has no signature), or `no_signing_ca` (strict signature mode with no package CA configured). |
| `enrollment.auth_failed` | `peer`, `action`, `result` | Enrollment endpoint authentication failed. |
| `enrollment.certificate_issued` | `username`, `client_uid`, `serial`, `action`, `result` | Certificate issued and ready for distribution. |
| `enrollment.certificate_revoked` | `serial`, `reason`, `revoked_by`, `action`, `result` | Certificate explicitly revoked via the management API. |

## `federation` — peer connectivity

Federation peer lifecycle, circuit-breaker state transitions, and
gRPC-level event handling. `federation.event_received` /
`federation.event_rejected` track every V2 unary RPC; the
`federation.group_claim_rejected` event guards against peers claiming
group memberships they should not have.

| Event | Fields | Purpose |
|---|---|---|
| `federation.connected` | `peer_id`, `peer_cn`, `direction`, `action`, `result` | Peer connection established. |
| `federation.disconnected` | `peer_id`, `reason`, `action` | Peer disconnected. |
| `federation.connect_failed` | `peer_id`, `error`, `action`, `result` | Outbound peer connection attempt failed. |
| `federation.peer_rejected` | `remote_addr`, `reason`, `action`, `result` | Peer rejected at the mTLS boundary (CN extraction failed). |
| `federation.circuit_tripped` | `peer_id`, `total_trips`, `action`, `result` | Per-peer circuit breaker opened. `total_trips` is the lifetime trip count. |
| `federation.circuit_recovered` | `peer_id`, `action`, `result` | Per-peer circuit breaker closed after probe period. |
| `federation.config_changed` | `actor`, `peer_id`, `action`, `result` | Operator modified federation config at runtime. |
| `federation.event_received` | `rpc`, `peer_cn`, `action`, `result` | Inbound V2 unary RPC accepted (`SendOneEvent`, ...). |
| `federation.event_rejected` | `rpc`, `peer_cn`, `reason`, `action`, `result` | Inbound V2 unary RPC rejected — security signal. |
| `federation.group_claim_rejected` | `peer_cn`, `origin_cn`, `claimed_count`, `claimed_groups`, `action`, `result` | Peer claimed `federate_groups` memberships it was not authorised to forward. |
| `federation.traceparent_invalid` | `peer`, `reason`, `action`, `result` | Malformed W3C `traceparent` header on an inbound gRPC RPC. |
| `federation.discovered_peer_unpinned` | `peer_id`, `address`, `action="pin_skipped"`, `result="unpinned"` | A peer found by discovery has no trusted CN while strict CN matching is on, so it is validated by chain only. Attach a CN through backend metadata ([ADR 0029](https://github.com/rchiofalo/rustgate/blob/main/docs/adr/0029-discovered-peer-cn-pinning.md)). |

See the [federation-reconnect runbook](runbooks/federation-reconnect.md).

## `authz` — policy enforcement & reload

The router PEP emits a `authz.denied` for every denied send/receive
decision and an `authz.classified_delivery` for every successful
delivery carrying a `TagClassified` obligation. The reload triplet
(`reload_success`, `reload_failed`, `reload_rollback`) is the canonical
"policy change happened" audit trail.

| Event | Fields | Purpose |
|---|---|---|
| `authz.denied` | `subject_cn`, `subject_fingerprint`, `action`, `resource_kind`, `resource_id`, `rule_id`, `policy_id`, `result` | PEP denied a send or receive operation. |
| `authz.classified_delivery` | `subject_cn`, `recipient_cn`, `action`, `resource_kind`, `resource_id`, `rule_id`, `policy_id`, `result` | Per-recipient delivery of a message carrying a classification obligation. |
| `authz.obligation_failed` | `subject_cn`, `obligation`, `reason`, `recovery`, `source_protocol`, `destination_kind`, `policy_id`, `action`, `result` | Obligation actuation failed (e.g. `mask_point_xml_parse_error`), or withheld a MAVLink frame it cannot clean (`mavlink_withheld`, `mask_command_refused`, with `recovery = "dropped"`; ADR 0040). |
| `authz.obligation_unknown` | `subject_cn`, `obligation`, `reason`, `source_protocol`, `destination_kind`, `policy_id`, `action`, `result` | Unknown `Obligation` variant — forward-compat signal. |
| `authz.reload_success` | `path`, `policy_id`, `rule_count`, `action`, `result` | Authz policy reloaded successfully. |
| `authz.reload_failed` | `path`, `stage`, `error`, `action`, `result` | Authz reload failed; `stage = "read"\|"parse"\|"compile"\|"startup"`. |
| `authz.reload_rollback` | `reason`, `previous_policy_id`, `action`, `result` | Failed reload rolled back to the previous policy. **Page on this.** |

See the [authz runbook](runbooks/authz.md).

## `egress` — outbound obligation actuation

Single event per obligation per sink per egress fan-out. Tracks
data-plane modifications (mask, tag, redact) that crossed the wire.

| Event | Fields | Purpose |
|---|---|---|
| `egress.obligation.applied` | `sink`, `obligation_type`, `recipient_class`, `action`, `result` | One obligation applied to the outbound envelope sent to one sink. |

## `classification` — CAPCO marking checks

Cross-domain classification enforcement. `classification.denied` fires
when a recipient's clearance does not dominate a message's marking;
`classification.missing` fires when an inbound message under
`--require-classification-marking` carried no CAPCO marking at all.

| Event | Fields | Purpose |
|---|---|---|
| `classification.denied` | `source`, `dest`, `uid`, `marking`, `group`, `action`, `result` | Egress denied — recipient clearance does not dominate the message marking. |
| `classification.missing` | `source`, `uid`, `protocol`, `action`, `result` | Inbound message rejected — no CAPCO marking under strict mode. |

## `message` — chain-of-custody delivery & drop

Per-recipient receipts (issue #854). Volume can be high — these are
the audit log's biggest contributor under load. Disable selectively
in tracing subscriber config if storage is constrained.

| Event | Fields | Purpose |
|---|---|---|
| `message.delivered` | `source`, `dest`, `uid`, `msg_type`, `group`, `entity_kind`, `trace_id`, `action`, `result` | Per-recipient delivery confirmed. |
| `message.dropped` | `source`, `dest`, `uid`, `reason`, `action`, `result` | Per-recipient delivery dropped. |

## `mesh` — multi-hop routing

DSR-style multi-hop routing in the federation mesh. Each mesh hop
emits exactly one event so the full provenance chain is reconstructable
from the audit log.

| Event | Fields | Purpose |
|---|---|---|
| `mesh.route_added` | `destination`, `next_hop`, `metric`, `action`, `result` | New mesh route learned. |
| `mesh.route_removed` | `destination`, `reason`, `action`, `result` | Route withdrawn (neighbor disappeared, peer removed, stale prune). |
| `mesh.route_updated` | `destination`, `next_hop`, `old_metric`, `new_metric`, `action`, `result` | Existing route updated to a better next hop or metric. |
| `mesh.forwarded` | `destination`, `next_hop`, `hops`, `action`, `result` | Successful mesh forward. |
| `mesh.loop_detected` | `destination`, `hops`, `action`, `result` | Message dropped — our peer ID was already in the provenance chain. |
| `mesh.ttl_expired` | `destination`, `hops`, `max_hops`, `action`, `result` | Message dropped — hop count exceeded configured maximum. |
| `mesh.no_route_to_destination` | `destination`, `action`, `result` | No mesh route to destination — message dropped. |

## `http` — egress publishers & DLQ

HTTP webhook egress: per-target circuit-breaker state machine,
rate-limit shedding, and the dead-letter queue lifecycle. The DLQ
`drain_started` / `drain_completed` pair are the audit-trail
companions to `rustgate_http_dlq_replayed_total`.

| Event | Fields | Purpose |
|---|---|---|
| `http.publish_failed` | `target`, `status`, `error`, `action`, `result` | HTTP publish failed for a target. |
| `http.circuit_tripped` | `target`, `action`, `result` | Circuit breaker opened for a target. |
| `http.circuit_recovered` | `target`, `action`, `result` | Circuit breaker closed after probe success. |
| `http.circuit_probing` | `target`, `action`, `result` | Circuit transitioned to half-open and is probing. |
| `http.rate_limited` | `target`, `source_cn`, `action`, `result` | Message shed by the per-target rate limiter. |
| `http.dlq_failed` | `target`, `error`, `action`, `result` | DLQ write failed. |
| `http.dlq_drain_started` | `target`, `segments`, `action`, `result` | Auto-drain pass began after circuit recovery. |
| `http.dlq_drain_completed` | `target`, `replayed`, `failed`, `deferred`, `action`, `result` | Auto-drain pass finished. `deferred` counts entries re-dead-lettered unsent because shutdown began mid-pass. |

## `mqtt` — MQTT broker events

Single audit event for the most operationally significant MQTT
event: a will message firing on ungraceful disconnect.

| Event | Fields | Purpose |
|---|---|---|
| `mqtt.will_published` | `cn`, `topic`, `group`, `retain`, `action`, `result` | LWT published on behalf of an ungracefully disconnected client. |

## `nats` — NATS bridge

The NATS subscriber's poison-message DLQ entry — fires on a
message that exceeded retry attempts and was permanently parked.

| Event | Fields | Purpose |
|---|---|---|
| `nats.poison_dlq` | `subject`, `msg_id`, `reason`, `attempts`, `action`, `result` | Message routed to the poison-message DLQ. |

## `udp_multicast` — UDP multicast bridge

Multicast ingress / egress lifecycle. `udp_multicast.publish` fires
per outbound multicast — high volume under SA broadcast workloads.

| Event | Fields | Purpose |
|---|---|---|
| `udp_multicast.joined` | `group`, `interface`, `action`, `result` | Multicast group joined on a configured interface. |
| `udp_multicast.publish` | `group`, `uid`, `action`, `result` | Per-message multicast publish (one event per outbound). |

## `mavlink` — MAVLink framing

MAVLink v2 frames. `mavlink.unsigned_rejected` is the security signal
(unsigned frames on a codec requiring signatures);
`mavlink.heartbeat_received` is the operational signal (vehicle
identity, autopilot, frame metadata).

| Event | Fields | Purpose |
|---|---|---|
| `mavlink.unsigned_rejected` | `peer`, `reason`, `action`, `result` | Unsigned MAVLink v2 frame rejected by a signature-requiring codec. |
| `mavlink.signature_rejected` | `peer`, `reason`, `action="mavlink_verify"`, `result="rejected"` | MAVLink v2 frame whose signature failed verification (wrong key, unknown link, malformed, or unsigned where signing is required). |
| `mavlink.replay_rejected` | `peer`, `link_id`, `timestamp`, `last_accepted`, `reason="replayed_timestamp"`, `action="mavlink_verify"`, `result="rejected"` | Signed frame whose timestamp did not advance past the last accepted one for its `(system_id, component_id, link_id)` stream (replay defence). |
| `mavlink.v1_admitted` | `cn`, `peer`, `action="mavlink_ingress"`, `result="degraded"` | Unsigned MAVLink v1 frame admitted under the shared fallback CN. Only reachable with `--mavlink-allow-v1`; records the degraded identity posture. |
| `mavlink.credential_dropped` | `cn`, `peer`, `msg_id`, `msg_name`, `action="mavlink_ingress"`, `result="dropped"` | Frame dropped because its message type carries a credential in plain text (`CHANGE_OPERATOR_CONTROL`, `AUTH_KEY`, `SETUP_SIGNING`). Emitted after signature verification for v2 (so `cn` is the sending link's identity) and before admission for v1. `WIFI_CONFIG_AP`, `CELLULAR_CONFIG` and `AIRLINK_AUTH` are on the same list but are rejected earlier by the decoder today, so they produce no event. After a `SETUP_SIGNING` event, rotate the link's signing key: it crossed the wire in clear text. |
| `mavlink.v1_rejected` | `peer`, `reason="v1_not_allowed"`, `action="frame_decode"`, `result="rejected"` | MAVLink v1 frame rejected because v1 is not allowed. Distinguishes a legacy-protocol sender from an unsigned v2 one (`mavlink.unsigned_rejected`). |
| `mavlink.heartbeat_received` | `system_id`, `component_id`, `autopilot`, `vehicle_type`, `action`, `result` | MAVLink HEARTBEAT decoded — useful for vehicle inventory. |

## `guard` — cross-domain boundary

Cross-domain inspection guard (`rustgate-guard`). The guard writes its
own tamper-evident `boundary.evaluate` record to a **dedicated**
hash-chained log on every evaluation; these events mirror activation,
the *deny* outcome and chain resets into the main audit stream so a SIEM watching the
operational log sees boundary gating without tailing the separate guard
chain.

| Event | Fields | Purpose |
|---|---|---|
| `guard.activated` | `sink`, `direction`, `mandatory_marking`, `action="guard_activate"`, `result="active"` | A cross-domain guard was wired onto an egress leg at startup. |
| `guard.chain_reset` | `path`, `reason`, `prior_max_seq`, `action="guard_chain_reset"`, `result="chain_break"` | Only with the `audit-chain-fail-open` opt-out: the guard could not read its prior chain tip and restarted the hash chain from genesis, carrying the sequence number forward from `prior_max_seq` ([ADR 0024](https://github.com/rchiofalo/rustgate/blob/main/docs/adr/0024-guard-fail-closed.md)). |
| `guard.rejected` | `cn`, `sink`, `direction`, `reason`, `action="guard_evaluate"`, `result="rejected"` | A message was dropped at the boundary (`reason = rate_limit \| missing_marking \| unauthorized_classification \| audit_error`). |

## `store_forward` — offline queue

Per-CN durable offline queue lifecycle. `store_forward.drained` (issue
#729) is the dwell-time observability event — fires once per
reconnect with mean/min/max dwell statistics.

| Event | Fields | Purpose |
|---|---|---|
| `store_forward.dropped` | `cn`, `reason`, `action`, `result` | Message dropped from the queue (writer channel overflow). |
| `store_forward.key_rotated` | `path`, `depth`, `reason`, `action`, `result` | Operator-initiated wipe of the queue on startup. |
| `store_forward.drain_panic` | `session`, `error`, `action`, `result` | `spawn_blocking` drain task panicked or was cancelled. |
| `store_forward.drained` | `cn`, `count`, `dwell_seconds_mean`, `dwell_seconds_min`, `dwell_seconds_max`, `expired_count`, `tampered_count`, `action`, `result` | Successful drain on reconnect with dwell statistics. |

## `position_replay` — replay rate limits

Per-CN position-replay rate limiter (issue #724). Fires when a
reconnecting client requests more replays than its budget allows.

| Event | Fields | Purpose |
|---|---|---|
| `position_replay.rate_limited` | `session`, `attempted`, `allowed`, `action`, `result` | Replay request shed by the per-CN rate limiter. |

## `security` & `quota` — rate limits & tenant throughput

The `security.rate_limited` event is the generic per-IP rate-limit
signal; `quota.tenant_throughput_exceeded` fires when the
per-tenant aggregate-throughput token bucket is exhausted (issue #883);
`quota.tenant_queued_bytes_exceeded` fires when a tenant's
instantaneous in-flight footprint would exceed its configured
`max_queued_bytes` cap at the router egress path (issue #1514). The two
quota events are distinct mechanisms — `throughput` is a bytes/sec rate
cap, `queued_bytes` is an instantaneous in-flight cap that only releases
as recipient channels drain.

| Event | Fields | Purpose |
|---|---|---|
| `security.rate_limited` | `peer`, `endpoint`, `limit`, `action`, `result` | Per-IP rate limit triggered. `endpoint` names the limiter, e.g. `tls_handshake` for a connection the mTLS listener closed under `--max-handshakes-per-ip`. |
| `quota.tenant_throughput_exceeded` | `tenant`, `uid`, `requested`, `available`, `action`, `result` | Per-tenant aggregate throughput exhausted. |
| `quota.tenant_queued_bytes_exceeded` | `tenant`, `uid`, `requested`, `reserved_cap`, `action`, `result` | Per-tenant instantaneous queued-byte cap exceeded at router egress. |

## `tenant` — label-cardinality protection

Closes issue #859. Fires when the per-tenant Prometheus label-set
cardinality cap is exceeded — a strong signal of misconfiguration or
tenant-ID injection attempts.

| Event | Fields | Purpose |
|---|---|---|
| `tenant.isolation_label_overflow` | `metric`, `distinct_tenants`, `action`, `result` | Label cardinality cap exceeded for a per-tenant metric family. |

## `jwks` — JWKS rotation

JSON Web Key Set rotation lifecycle for federation JWT verification.
Every `kid` addition, removal and key replacement is recorded for forensic
reconstruction of "what key signed this JWT at this time".

| Event | Fields | Purpose |
|---|---|---|
| `jwks.refresh_success` | `url`, `key_count`, `action`, `result` | Successful JWKS HTTP fetch. |
| `jwks.refresh_failed` | `url`, `reason`, `action`, `result` | JWKS HTTP fetch failed. |
| `jwks.key_added` | `url`, `kid`, `alg`, `action`, `result` | New `kid` registered with the JWT verifier. |
| `jwks.key_removed` | `url`, `kid`, `action`, `result` | Previously known `kid` no longer advertised — removed from verifier. |
| `jwks.key_replaced` | `url`, `kid`, `action`, `result` | Known `kid` now trusted with a different key, after the new key passed the pending window. |

## `jwt` — token verification

Single observability event: JWT verified against a `kid` currently in
the **Retiring** rotation-state, with a countdown to full retirement.

| Event | Fields | Purpose |
|---|---|---|
| `jwt.using_retiring_kid` | `kid`, `retiring_for_seconds`, `action`, `result` | JWT verified with a soon-to-retire key — schedule client rotation. |

## `spiffe` — SPIFFE X.509-SVID refresh

Workload API SVID lifecycle. Both success and failure share the same
`event_type = "spiffe.svid_refresh"`; the `result` field discriminates.

| Event | Fields | Purpose |
|---|---|---|
| `spiffe.svid_refresh` (success) | `spiffe_id`, `trust_domain`, `expiry_unix`, `action`, `result="success"` | Successful X.509-SVID refresh. |
| `spiffe.svid_refresh` (failure) | `error`, `action`, `result="failure"` | Failed X.509-SVID refresh attempt. |

## `hw_identity` — hardware identity backends

Hardware-rooted identity backends (TPM, PKCS#11 HSM, etc.).
`unavailable` fires when the backend was queried mid-handshake and
reported it could not sign right now; `sign_failed` fires when the
backend claimed availability but the signing call itself failed.

| Event | Fields | Purpose |
|---|---|---|
| `hw_identity.loaded` | `backend`, `action`, `result` | Backend initialized at startup. |
| `hw_identity.unavailable` | `backend`, `reason`, `action`, `result` | Backend reported unavailable at sign time. |
| `hw_identity.sign_failed` | `backend`, `reason`, `action`, `result` | Backend claimed availability but signing failed. |

## `verifier` — TLS verifier rebuild

The TLS root verifier is rebuilt on every CRL reload (since the
verifier holds the CRL). This event captures the rebuild failures
that would otherwise leave the listener running with stale trust.

| Event | Fields | Purpose |
|---|---|---|
| `verifier.rebuild_failed` | `error`, `action`, `result` | Verifier rebuild after trust-store change failed. |

## `archive` — encrypted archive key rotation

Closes #870. Fires at startup when the encrypted-archive `KeyRing`'s
active key is within its configured rotation window — operator
must rotate before the key expires or new archives will fail.

| Event | Fields | Purpose |
|---|---|---|
| `archive.key_rotation_due` | `kid`, `days_remaining`, `action`, `result` | Active archive key approaches rotation cliff. |
| `archive.rotation_completed` | `bytes_after`, `files_deleted`, `action`, `result` | A retention rotation pass purged ≥1 archive segment (F-69); absence is alertable if rotation stalls. |

## `audit` — hash-chain integrity

The audit subsystem audits itself. `audit.chain_discontinuity` is
emitted when startup finds that the record named by the persisted anchor
is no longer in the log — the strongest possible "your audit log may have
been tampered with" signal. The anchor is written at each clean shutdown;
records after it (the shutdown records themselves, or a later run that
crashed before writing its own anchor) are expected and pass the check.

| Event | Fields | Purpose |
|---|---|---|
| `audit.chain_discontinuity` | `audit_path`, `anchor_tip`, `live_tip`, `reason`, `action`, `result` | **Page on this.** The record the on-disk anchor names is no longer in the audit log. |
| `audit.chain_anchor_persisted` | `audit_path`, `tip`, `action`, `result` | Graceful shutdown persisted the chain anchor. |
| `audit.chain_anchor_persist_failed` | `audit_path`, `error`, `action`, `result` | Anchor persistence failed at shutdown — investigate disk / permissions. |

See the [audit-chain-corruption runbook](runbooks/audit-chain-corruption.md).

## `acl` — group ACL changes

Changes to the group ACL file (`--group-acl-file`), through the ACL REST
API or the file watcher. Logged directly to the `audit` target rather
than through `audit!`; the API events carry no `action` or `result`.

| Event | Fields | Purpose |
|---|---|---|
| `acl.api_upsert` | `group` | `PUT /api/acl/groups/{group}` created or replaced a group, and the new policy is installed and written back to the file. |
| `acl.api_delete` | `group` | `DELETE /api/acl/groups/{group}` removed a group, and the new policy is installed and written back to the file. |
| `acl.reload_success` | `path`, `groups` | The file watcher saw the ACL file change and installed it (`groups` = group count). |
| `acl.reload_failed` | `path`, `error` | The file watcher could not reload the ACL file, or its reload task panicked; the previous policy stays in force. Logged at `WARN`. |

## `config` — reloads and startup warnings

`config.reload` covers every runtime reload — on `SIGHUP`, on a timer, or
from a discovery backend — with `component` saying what was reloaded and
`result` how it went (`success`, `failure`, or `warning`). Failures are
logged at `WARN` and leave the previous configuration in force.
`config.secure_default_warmup` names, once at startup, each insecure
default the next release will change.

| Event | Fields | Purpose |
|---|---|---|
| `config.reload` | `component`, `result`, plus `error` on failure and per-component fields | A reload finished. `component` is `cert` (`rotated`), `acl` (`swapped`), `crl` (`path`, `crl_count`, `crl_max_age_seconds`; a stale CRL gives `result = "warning"` with `reason = "expired"` and `stale_count`), `federation_peers` (`path`, `added`, `removed`, `unchanged`, `failed`, or `swapped` on `SIGHUP`) or `federation_peer_discovery` (`backend`, `discovered`, `added`, `removed`, `unchanged`, `failed`). |
| `config.secure_default_warmup` | `flip`, `opt_out`, plus the limits for `finite-rate-limit-defaults` | Logged at `WARN` at startup for each default that a later release will make stricter (ADR 0036) and that this configuration would trip: `flip` names the change (`no-policy-deny`, `metrics-require-auth` or `finite-rate-limit-defaults`) and `opt_out` the flag that keeps today's behaviour and silences it. |

## `missions` & `marti` — mission packages

Mission (data) package changes made through the admin API. Logged
directly to the `audit` target; neither carries `action` or `result`.

| Event | Fields | Purpose |
|---|---|---|
| `marti.sync_upload` | `hash`, `name`, `size` | A package was uploaded through the Marti-compatible Enterprise Sync endpoint. |
| `missions.package_deleted` | `hash`, `name` | `DELETE` on the missions REST API removed a package. |

## `admin` & `mgmt` — operator control plane

Operator-driven actions go through the management API. Every read
emits `mgmt.api_accessed`; every drain emits `admin.drain_triggered`;
every force-disconnect emits `client.force_disconnected` (above).

| Event | Fields | Purpose |
|---|---|---|
| `admin.drain_triggered` | `source`, `action`, `result` | Operator triggered graceful drain (`source = "api"\|"signal"`). |
| `mgmt.api_accessed` | `endpoint`, `identity`, `action`, `result` | Read endpoint successfully served — feeds operator-action forensic trails. |

## `server` — process lifecycle

Single startup event. Pair with `audit.chain_anchor_persisted` for a
complete startup-to-shutdown audit-record envelope per process.

| Event | Fields | Purpose |
|---|---|---|
| `server.started` | `bind`, `version`, `timestamp`, `action`, `result` | Process accepted its first listener bind. |

## `air_gap` — air-gap mode rejections

Fires when an operator configuration would have caused rustgate to
contact an external endpoint while in air-gap mode (e.g. HTTP target
URL, OTEL exporter, OCSP responder, JWKS URL). The configuration is
rejected; this event tells the operator why.

| Event | Fields | Purpose |
|---|---|---|
| `air_gap.violation` | `subsystem`, `endpoint`, `reason`, `action`, `result` | Configuration rejected because air-gap mode bans an external endpoint. |

## `siem` — SIEM forwarder

The forwarder enabled by `--siem-endpoint` (see
[configuration](configuration.md#siem-forwarding)). These events go to the
`--audit-log` file as usual and are also forwarded once the connection is
back.

| Event | Fields | Purpose |
|---|---|---|
| `siem.connected` | `endpoint`, `action="connect"`, `result="success"` | The forwarder connected to its collector. |
| `siem.disconnected` | `endpoint`, `error`, `action="connect"`, `result="failure"` | The forwarder lost its collector connection. Events emitted until it reconnects queue up to `--siem-queue-size`; the rest are dropped and counted in `rustgate_siem_events_dropped_total`. |

---

## Recommended audit alerts

| Alert | Expression | Severity |
|---|---|---|
| Audit chain tampered | any `audit.chain_discontinuity` | **page** |
| Authz policy reload rolled back | any `authz.reload_rollback` | **page** |
| Server certificate rotation failed | any `cert.rotation_failed` | **page** |
| Verifier rebuild failed | any `verifier.rebuild_failed` | **page** |
| HTTP circuit stuck open >5 min | `http.circuit_tripped` without matching `http.circuit_recovered` | page |
| Federation group claim rejected | any `federation.group_claim_rejected` | warn |
| MAVLink unsigned-frame rejection rate | rate of `mavlink.unsigned_rejected` > 1 / 5 min | warn |
| Classification denial spike | rate of `classification.denied` > 10 / 5 min | warn |
| Mesh loop detected (sustained) | rate of `mesh.loop_detected` > 0.1 / 1 min | warn |
| Archive key rotation overdue | `archive.key_rotation_due` with `days_remaining < 7` | warn |
| JWT relying on retiring kid | rate of `jwt.using_retiring_kid` > 0 / 1 h | warn |
| Air-gap violation attempted | any `air_gap.violation` | page |

---

## Keeping this catalogue in sync

This page is written by hand, and `cargo xtask check` (run by CI) keeps
it honest. It fails when:

- an audit event in the code (outside tests) has no row here, or a row
  names an event nothing emits. An audit event is the first argument of
  an `audit!` call, or the `event_type = ".."` of a `tracing` macro that
  also says `target: "audit"`;
- the totals in the introduction are not the number of event types and
  of sections that list events;
- a table-of-contents count differs from the number of events its
  section lists, or a section has no entry.

When you add an audit event, add its row to the right section and
update the counts in the same PR. Run `cargo xtask check` to see what
is missing.

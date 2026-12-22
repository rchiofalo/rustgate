// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Structured audit logging for security and compliance monitoring.
//!
//! Emits JSON-structured audit events via tracing at the `INFO` level
//! with a `target` of `"audit"`. This allows filtering audit events
//! from operational logs using tracing-subscriber layer filters.
//!
//! # Sanitization at the boundary
//!
//! Every audit-emission helper in this module sanitizes its
//! user-controlled `&str` parameters with [`crate::sanitize::sanitize_for_log`]
//! before the underlying `audit!` macro emits the structured tracing
//! record. This is a defense-in-depth posture: callers MAY still
//! sanitize on their side (the operation is idempotent — replaying it
//! over an already-sanitized string is a no-op), but they no longer
//! NEED to. A new caller that forgets cannot produce a forgeable audit
//! line, because the trust boundary lives inside this module.
//!
//! Sanitization replaces newlines, carriage returns, ANSI CSI escape
//! sequences, and other control characters with the Unicode replacement
//! character (`U+FFFD`). The output is a single Unicode codepoint per
//! replaced byte and round-trips cleanly through serde-json
//! serialization, so the audit-record wire format is unchanged for any
//! input that was already free of control characters — and for inputs
//! that contain control characters, the wire-format change is exactly
//! the intended log-forging mitigation.
//!
//! Numeric, boolean, and typed fields (e.g. [`crate::PeerId`],
//! [`std::net::SocketAddr`]) bypass sanitization because their `Display`
//! and `Debug` impls cannot produce attacker-controlled control bytes.

use std::net::SocketAddr;
use std::time::SystemTime;

use crate::PeerId;
use crate::sanitize::sanitize_for_log;

/// Emit an audit event via structured tracing.
///
/// All audit events share a common shape: timestamp, event type, actor,
/// action, result, and optional metadata. They are emitted at INFO level
/// with target `"audit"` so they can be routed to a separate log sink.
macro_rules! audit {
    ($event_type:expr, $($field:tt)*) => {
        tracing::info!(
            target: "audit",
            event_type = $event_type,
            $($field)*
        );
    };
}

/// Internal helper: sanitize a user-controlled string for safe inclusion
/// in an audit record. Thin wrapper over [`sanitize_for_log`] kept
/// inlined to make per-call-site intent explicit at the audit-emission
/// boundary — every `s(x)` site in this module is a "user-controlled
/// string crossing the audit trust boundary" annotation.
#[inline]
fn s(value: &str) -> String {
    sanitize_for_log(value)
}

/// Sanitize each entry of a borrowed string slice for inclusion in a
/// `?val`-formatted audit field. The returned `Vec<String>` is owned so
/// the caller can pass `?sanitized` to the audit macro without lifetime
/// gymnastics.
#[inline]
fn s_slice(values: &[String]) -> Vec<String> {
    values.iter().map(|v| sanitize_for_log(v)).collect()
}

/// Record a client connection event.
///
/// Sanitization: `cn` and `fingerprint` are sanitized at the audit
/// boundary; callers do not need to wrap them.
pub fn client_connected(cn: &str, peer: SocketAddr, fingerprint: &str, session_id: u64) {
    let cn = s(cn);
    let fingerprint = s(fingerprint);
    audit!(
        "client.connected",
        cn = %cn,
        peer = %peer,
        fingerprint = %fingerprint,
        session_id = session_id,
        action = "connect",
        result = "success"
    );
}

/// Record a client disconnection event.
///
/// Sanitization: `cn` is sanitized at the audit boundary.
pub fn client_disconnected(cn: &str, session_id: u64) {
    let cn = s(cn);
    audit!(
        "client.disconnected",
        cn = %cn,
        session_id = session_id,
        action = "disconnect",
        result = "success"
    );
}

/// Record a connection rejection (limit reached).
///
/// Sanitization: `reason` is sanitized at the audit boundary.
pub fn connection_rejected(peer: SocketAddr, reason: &str) {
    let reason = s(reason);
    audit!(
        "client.rejected",
        peer = %peer,
        action = "connect",
        result = "rejected",
        reason = %reason
    );
}

/// Record a TLS accept error.
///
/// Sanitization: `error` is sanitized at the audit boundary; the error
/// message may include attacker-supplied bytes from the certificate
/// subject or extension parsing.
pub fn tls_accept_error(peer: SocketAddr, error: &str) {
    let error = s(error);
    audit!(
        "client.tls_error",
        peer = %peer,
        action = "tls_handshake",
        result = "failure",
        error = %error
    );
}

/// Record a rejected MAVLink v2 frame whose signature failed verification
/// (wrong key, unknown link, malformed, or unsigned where signing is
/// required).
///
/// Sanitization: `reason` is sanitized at the audit boundary because it
/// is built from a `SigningError` whose `Display` may embed wire-derived
/// values.
pub fn mavlink_signature_rejected(peer: SocketAddr, reason: &str) {
    let reason = s(reason);
    audit!(
        "mavlink.signature_rejected",
        peer = %peer,
        action = "mavlink_verify",
        result = "rejected",
        reason = %reason
    );
}

/// Record a rejected MAVLink v2 frame whose signing timestamp did not
/// advance past the last accepted value for its
/// `(system_id, component_id, link_id)` stream (replay defence).
pub fn mavlink_replay_rejected(peer: SocketAddr, link_id: u8, timestamp: u64, last: u64) {
    audit!(
        "mavlink.replay_rejected",
        peer = %peer,
        link_id = link_id,
        timestamp = timestamp,
        last_accepted = last,
        action = "mavlink_verify",
        result = "rejected",
        reason = "replayed_timestamp"
    );
}

/// Record a MAVLink v1 frame admitted under the shared fallback CN.
///
/// v1 has no native signing, so this path is only reachable when an
/// operator has explicitly opted in (`--mavlink-allow-v1` plus a
/// configured fallback CN). The event documents the degraded identity
/// posture in the audit trail.
///
/// Sanitization: `cn` is sanitized at the audit boundary.
pub fn mavlink_v1_admitted(cn: &str, peer: SocketAddr) {
    let cn = s(cn);
    audit!(
        "mavlink.v1_admitted",
        cn = %cn,
        peer = %peer,
        action = "mavlink_ingress",
        result = "degraded"
    );
}

/// Record a MAVLink frame dropped because its message type carries a
/// credential in plain text (a signing key, password, passkey or PIN).
///
/// The frame passed framing and signature checks. It is dropped so the
/// secret is never routed to the listener's destination, which is every
/// client when no MAVLink group is configured.
///
/// A SETUP_SIGNING frame means the link's signing key crossed the wire
/// in clear text: rotate that key.
///
/// Sanitization: `cn` and `msg_name` are sanitized at the audit boundary.
pub fn mavlink_credential_dropped(cn: &str, peer: SocketAddr, msg_id: u32, msg_name: &str) {
    let cn = s(cn);
    let msg_name = s(msg_name);
    audit!(
        "mavlink.credential_dropped",
        cn = %cn,
        peer = %peer,
        msg_id = msg_id,
        msg_name = %msg_name,
        action = "mavlink_ingress",
        result = "dropped"
    );
}

/// Record activation of a cross-domain guard on an egress boundary.
///
/// Emitted once at startup per configured guard so the audit trail shows
/// which boundary legs are gated and with what posture. `direction` is
/// the guard's configured deployment direction (`low_to_high` /
/// `high_to_low` / `bidirectional`); `sink` names the egress leg the
/// guard sits on (e.g. `federation`); `mandatory_marking` records whether
/// unmarked traffic is rejected.
///
/// Sanitization: `sink` and `direction` are static, low-cardinality tags
/// supplied by the server wiring, not attacker input — no sanitization
/// needed, but they pass through `s()` for uniformity.
pub fn guard_activated(sink: &str, direction: &str, mandatory_marking: bool) {
    let sink = s(sink);
    let direction = s(direction);
    audit!(
        "guard.activated",
        sink = %sink,
        direction = %direction,
        mandatory_marking = mandatory_marking,
        action = "guard_activate",
        result = "active"
    );
}

/// Record a sanctioned restart of the cross-domain guard's tamper-evident
/// audit hash-chain after an unreadable on-disk tip.
///
/// Emitted only on the explicit `audit-chain-fail-open` opt-out path
/// (ADR 0024, revision 3): the guard could not read its prior chain tip
/// but the operator has opted to keep serving. The prev-hash link
/// restarts from genesis while the sequence number **carries forward**
/// from the best-known prior maximum, so a SIEM sees exactly one
/// hash-seam and no seq collision. The corresponding
/// `boundary.chain_break` continuity record is also written into the
/// dedicated guard chain itself; this event mirrors the reset into the
/// operational audit stream so a SIEM tailing the main log observes the
/// discontinuity without tailing the guard chain.
///
/// `path` is the guard audit-log path; `reason` is the sanitized
/// underlying read-error string; `prior_max_seq` is the last sequence
/// number recovered from the unreadable log (`0` when none could be
/// recovered).
///
/// Sanitization: `path` and `reason` are sanitized at the audit boundary
/// (the path is operator-supplied and the reason wraps an I/O error
/// string).
pub fn guard_chain_reset(path: &str, reason: &str, prior_max_seq: u64) {
    let path = s(path);
    let reason = s(reason);
    audit!(
        "guard.chain_reset",
        path = %path,
        reason = %reason,
        prior_max_seq = prior_max_seq,
        action = "guard_chain_reset",
        result = "chain_break"
    );
}

/// Record a message dropped at a cross-domain guard boundary.
///
/// The guard crate writes its own tamper-evident `boundary.evaluate`
/// record on every evaluation; this server-side event mirrors the *deny*
/// outcome into the main audit stream so a SIEM watching the operational
/// log sees boundary rejections without having to tail the dedicated
/// guard chain. `reason` is the stable token from the guard's error
/// (`rate_limit` / `missing_marking` / `unauthorized_classification` /
/// `audit_error`); `sink` is the egress leg; `direction` the attempted
/// crossing.
///
/// Sanitization: `subject_cn` is sanitized at the audit boundary (it
/// derives from a client-supplied certificate CN). `sink`, `direction`,
/// and `reason` are server-supplied tags, sanitized for uniformity.
pub fn guard_rejected(subject_cn: &str, sink: &str, direction: &str, reason: &str) {
    let subject_cn = s(subject_cn);
    let sink = s(sink);
    let direction = s(direction);
    let reason = s(reason);
    audit!(
        "guard.rejected",
        cn = %subject_cn,
        sink = %sink,
        direction = %direction,
        action = "guard_evaluate",
        result = "rejected",
        reason = %reason
    );
}

/// Record a protocol negotiation outcome.
///
/// Sanitization: `cn` and `protocol` are sanitized at the audit boundary.
pub fn negotiation_result(cn: &str, protocol: &str, success: bool) {
    let cn = s(cn);
    let protocol = s(protocol);
    audit!(
        "client.negotiation",
        cn = %cn,
        protocol = %protocol,
        action = "negotiate",
        result = if success { "success" } else { "failure" }
    );
}

/// Record a federation peer connection event.
///
/// Sanitization: `peer_cn` and `direction` are sanitized at the audit
/// boundary. `peer_id` is a typed [`PeerId`] and bypasses sanitization.
pub fn federation_peer_connected(peer_id: &PeerId, peer_cn: &str, direction: &str) {
    let peer_cn = s(peer_cn);
    let direction = s(direction);
    audit!(
        "federation.connected",
        peer_id = %peer_id,
        peer_cn = %peer_cn,
        direction = %direction,
        action = "connect",
        result = "success"
    );
}

/// Record a federation peer disconnection event.
///
/// Sanitization: `reason` is sanitized at the audit boundary.
pub fn federation_peer_disconnected(peer_id: &PeerId, reason: &str) {
    let reason = s(reason);
    audit!(
        "federation.disconnected",
        peer_id = %peer_id,
        action = "disconnect",
        reason = %reason
    );
}

/// Record a federation circuit breaker trip.
///
/// `total_trips` is the cumulative lifetime trip count for this peer,
/// not the number of trips since the last recovery.
pub fn federation_circuit_tripped(peer_id: &PeerId, total_trips: u64) {
    audit!(
        "federation.circuit_tripped",
        peer_id = %peer_id,
        total_trips = total_trips,
        action = "circuit_breaker",
        result = "open"
    );
}

/// Record a federation circuit breaker recovery.
pub fn federation_circuit_recovered(peer_id: &PeerId) {
    audit!(
        "federation.circuit_recovered",
        peer_id = %peer_id,
        action = "circuit_breaker",
        result = "closed"
    );
}

/// Record a federation connection failure.
///
/// Sanitization: `error` is sanitized at the audit boundary; failure
/// strings often include peer-supplied data (TLS error chains, parsed
/// certificate subjects, etc.).
pub fn federation_connect_failed(peer_id: &PeerId, error: &str) {
    let error = s(error);
    audit!(
        "federation.connect_failed",
        peer_id = %peer_id,
        action = "connect",
        result = "failure",
        error = %error
    );
}

/// Record a federation peer rejection at the mTLS boundary when the
/// client certificate CN cannot be extracted.
///
/// Emitted when a federation RPC arrives without a parseable client
/// certificate CN — historically the server fell back to identifying
/// the peer by remote IP, which silently matched IP-keyed
/// `peer_groups` entries regardless of whether the TLS identity was
/// valid. Callers must reject the RPC after emitting this event; the
/// forensic trail links the refused remote address to the rejection
/// reason (missing cert, malformed DER, empty CN after sanitization).
///
/// Sanitization: both `remote_addr` and `reason` are sanitized at the
/// audit boundary.
pub fn federation_peer_rejected(remote_addr: &str, reason: &str) {
    let remote_addr = s(remote_addr);
    let reason = s(reason);
    audit!(
        "federation.peer_rejected",
        remote_addr = %remote_addr,
        reason = %reason,
        action = "reject",
        result = "failure"
    );
}

/// Record that a discovery-sourced peer was left certificate-CN-unpinned
/// despite `require_peer_cn_match` being enabled (SEC-1).
///
/// Emitted once per pin-resolution when a peer synthesized by a discovery
/// backend (Consul, etcd, DNS-SD) carries no operator-supplied
/// `trust_cert_cn` while strict CN matching is on. The discovered peer id
/// is attacker-influenced service metadata, so it is deliberately **not**
/// used to derive a certificate-CN pin — the connection falls back to
/// chain-only validation. This audit event surfaces the residual trust gap
/// so operators can attach a trusted CN via backend metadata
/// (`rustgate-trust-cn` service meta, `trust-cn=` on an etcd bare value, or
/// a `trust_cn=` TXT record). See
/// `docs/adr/0029-discovered-peer-cn-pinning.md`.
///
/// Sanitization: `peer_id` is a typed [`PeerId`] and bypasses sanitization;
/// `address` is sanitized at the audit boundary.
pub fn federation_discovered_peer_unpinned(peer_id: &PeerId, address: &str) {
    let address = s(address);
    audit!(
        "federation.discovered_peer_unpinned",
        peer_id = %peer_id,
        address = %address,
        action = "pin_skipped",
        result = "unpinned"
    );
}

/// Record a rejection of wire-claimed federation group memberships.
///
/// Emitted when a federation peer forwards an event whose
/// `federate_groups` field claims origin-CN group memberships that the
/// receiving server does not independently verify. The receiving server
/// drops the wire-claimed groups and either (a) substitutes its own
/// locally-known groups for the origin CN or (b) assigns the empty set
/// (deny-by-default). See `FederationConfig::trust_peer_groups` for the
/// opt-in escape hatch.
///
/// A Byzantine peer with a valid mTLS client certificate can otherwise
/// forge arbitrary group memberships for any origin CN, effectively
/// elevating that origin's privileges across the federation boundary.
/// The audit event captures the peer CN (authenticated via mTLS),
/// the origin CN the peer claimed to speak for, and the claimed
/// group set — giving operators a forensic trail of peers attempting
/// to assert cross-origin group claims.
///
/// Sanitization: `peer_cn`, `origin_cn`, and every entry of
/// `claimed_groups` are sanitized at the audit boundary; an attacker
/// cannot inject newlines or CSI escapes into the audit record by
/// crafting a hostile group name on the wire.
pub fn federation_group_claim_rejected(peer_cn: &str, origin_cn: &str, claimed_groups: &[String]) {
    let peer_cn = s(peer_cn);
    let origin_cn = s(origin_cn);
    let claimed_groups_sanitized = s_slice(claimed_groups);
    audit!(
        "federation.group_claim_rejected",
        peer_cn = %peer_cn,
        origin_cn = %origin_cn,
        claimed_count = claimed_groups.len(),
        claimed_groups = ?claimed_groups_sanitized,
        action = "drop_claims",
        result = "success"
    );
}

/// Record receipt of a federated event delivered via a unary RPC.
///
/// Emitted by V2 federation RPC handlers (e.g. `SendOneEvent`) after an
/// inbound event has cleared mTLS peer-id extraction, hop-count
/// validation, and group-allowlist enforcement, and the event has been
/// dispatched to the local routing pipeline. The forensic trail lets
/// operators correlate ingress per peer with egress dispatch decisions
/// downstream.
///
/// `rpc` is the canonical RPC name (e.g. `"send_one_event"`); `peer_cn`
/// is the mTLS-authenticated peer CN. Field cardinality matches the
/// `rpc` label on the `rustgate_federation_messages_in_by_rpc_total`
/// counter so log/metric joins line up cleanly.
///
/// Sanitization: both `rpc` and `peer_cn` are sanitized at the audit
/// boundary.
pub fn federation_event_received(rpc: &str, peer_cn: &str) {
    let rpc = s(rpc);
    let peer_cn = s(peer_cn);
    audit!(
        "federation.event_received",
        rpc = %rpc,
        peer_cn = %peer_cn,
        action = "receive",
        result = "success"
    );
}

/// Record rejection of a federated event during unary RPC handling.
///
/// Emitted when a V2 federation RPC handler rejects an inbound event for
/// reasons that originate from the event payload itself rather than the
/// mTLS handshake — hop-count exceeded, hop-count negative, or the
/// peer's claimed groups not appearing in the configured allowlist.
/// Mismatches at the mTLS layer are captured by
/// [`federation_peer_rejected`]; this event covers the post-auth
/// pre-dispatch policy gate.
///
/// `rpc` is the canonical RPC name; `peer_cn` is the mTLS-authenticated
/// peer CN; `reason` is a short stable token (`"hop_limit"`,
/// `"unauthorized_group"`, `"peer_not_in_allowlist"`).
///
/// Sanitization: `rpc`, `peer_cn`, and `reason` are sanitized at the
/// audit boundary.
pub fn federation_event_rejected(rpc: &str, peer_cn: &str, reason: &str) {
    let rpc = s(rpc);
    let peer_cn = s(peer_cn);
    let reason = s(reason);
    audit!(
        "federation.event_rejected",
        rpc = %rpc,
        peer_cn = %peer_cn,
        reason = %reason,
        action = "receive",
        result = "rejected"
    );
}

/// Record an enrollment CSR signing event.
///
/// Sanitization: `username` and `client_uid` are sanitized at the audit
/// boundary.
pub fn enrollment_signed(username: &str, client_uid: &str) {
    let username = s(username);
    let client_uid = s(client_uid);
    audit!(
        "enrollment.signed",
        username = %username,
        client_uid = %client_uid,
        action = "sign_csr",
        result = "success"
    );
}

/// Record an enrollment CSR signing failure.
///
/// Sanitization: `username`, `client_uid`, and `error` are sanitized at
/// the audit boundary.
pub fn enrollment_sign_failed(username: &str, client_uid: &str, error: &str) {
    let username = s(username);
    let client_uid = s(client_uid);
    let error = s(error);
    audit!(
        "enrollment.sign_failed",
        username = %username,
        client_uid = %client_uid,
        action = "sign_csr",
        result = "failure",
        error = %error
    );
}

/// Record a data package the enrollment server or the mission package
/// store refused to serve.
///
/// `reason` is one of:
/// - `content_mismatch`: the package no longer matches the SHA-256 it is
///   stored under.
/// - `metadata_mismatch`: the metadata records a different hash from the
///   one it is stored under (copied from another package, or edited).
/// - `tag_mismatch`: mission packages only; the metadata's integrity tag
///   does not verify, or the metadata does not parse.
/// - `media_type_mismatch`: mission packages only; the metadata names a
///   media type the store never writes.
/// - `signature_malformed`: the stored signature is not valid base64.
/// - `signature_mismatch`: the CA recorded as its signer is configured but
///   the signature does not match.
/// - `signature_removed`: the metadata records a signer but no signature.
/// - `signer_not_configured`: the recorded signer is not a configured CA
///   (the CA was removed, or the metadata changed).
/// - `signer_unknown`: no signer was recorded and no configured CA
///   verifies it.
/// - `unsigned`: strict signature mode, and the package has no signature.
/// - `no_signing_ca`: strict signature mode, and no package signature CA is
///   configured.
///
/// Sanitization: `hash` and `signed_by` are sanitized at the audit boundary.
pub fn package_download_refused(hash: &str, signed_by: &str, reason: &str) {
    let hash = s(hash);
    let signed_by = s(signed_by);
    audit!(
        "package.download_refused",
        hash = %hash,
        signed_by = %signed_by,
        reason = reason,
        action = "download",
        result = "refused"
    );
}

/// Record an enrollment authentication failure.
///
/// Sanitization: `peer` is sanitized at the audit boundary.
pub fn enrollment_auth_failed(peer: &str) {
    let peer = s(peer);
    audit!(
        "enrollment.auth_failed",
        peer = %peer,
        action = "authenticate",
        result = "failure"
    );
}

/// Record a federation API configuration change.
///
/// Sanitization: `actor` and `action` are sanitized at the audit
/// boundary.
// justification: staged for the federation config API (issue #778 follow-up)
// which lands in a separate PR; exporting it now lets callers wire the audit
// emission without a second round-trip through this crate when the feature
// flips on.
#[allow(dead_code)]
pub fn federation_config_changed(actor: &str, action: &str, peer_id: &PeerId) {
    let actor = s(actor);
    let action = s(action);
    audit!(
        "federation.config_changed",
        actor = %actor,
        peer_id = %peer_id,
        action = %action,
        result = "success"
    );
}

/// Record a CRL reload success.
///
/// Sanitization: `source` is sanitized at the audit boundary.
pub fn crl_reload_success(count: usize, source: &str) {
    let source = s(source);
    audit!(
        "crl.reloaded",
        count = count,
        source = %source,
        action = "reload",
        result = "success"
    );
}

/// Record a CRL reload failure.
///
/// Sanitization: `source` and `error` are sanitized at the audit
/// boundary.
pub fn crl_reload_failed(source: &str, error: &str) {
    let source = s(source);
    let error = s(error);
    audit!(
        "crl.reload_failed",
        source = %source,
        action = "reload",
        result = "failure",
        error = %error
    );
}

/// Record that an established session was evicted by the revocation sweep
/// (ADR 0025, piece 3). `reason` is `"revoked"` (certificate listed on a
/// loaded CRL) or `"expired"` (certificate `notAfter` has passed).
pub fn session_evicted(cn: &str, session_id: u64, reason: &str) {
    let cn = s(cn);
    let reason = s(reason);
    audit!(
        "session.evicted",
        cn = %cn,
        session_id = session_id,
        reason = %reason,
        action = "disconnect",
        result = "success"
    );
}

/// Record that the revocation sweep skipped its expiry check because the
/// wall clock moved inconsistently with monotonic time (a clock step), which
/// could otherwise mass-evict valid sessions. Revocation checks still ran.
pub fn revocation_sweep_clock_skew(drift_secs: i64) {
    audit!(
        "revocation.sweep_clock_skew",
        drift_secs = drift_secs,
        action = "skip_expiry_check",
        result = "warning"
    );
}

/// Record an enrollment certificate issued event.
///
/// Sanitization: `username`, `client_uid`, and `serial` are sanitized at
/// the audit boundary.
pub fn enrollment_certificate_issued(username: &str, client_uid: &str, serial: &str) {
    let username = s(username);
    let client_uid = s(client_uid);
    let serial = s(serial);
    audit!(
        "enrollment.certificate_issued",
        username = %username,
        client_uid = %client_uid,
        serial = %serial,
        action = "issue_certificate",
        result = "success"
    );
}

/// Record a certificate revocation event.
///
/// Sanitization: `serial`, `reason`, and `revoked_by` are sanitized at
/// the audit boundary.
pub fn enrollment_certificate_revoked(serial: &str, reason: &str, revoked_by: &str) {
    let serial = s(serial);
    let reason = s(reason);
    let revoked_by = s(revoked_by);
    audit!(
        "enrollment.certificate_revoked",
        serial = %serial,
        reason = %reason,
        revoked_by = %revoked_by,
        action = "revoke_certificate",
        result = "success"
    );
}

/// Record a rate limit triggered event.
///
/// Sanitization: `peer` and `endpoint` are sanitized at the audit
/// boundary.
pub fn rate_limit_triggered(peer: &str, endpoint: &str, limit: usize) {
    let peer = s(peer);
    let endpoint = s(endpoint);
    audit!(
        "security.rate_limited",
        peer = %peer,
        endpoint = %endpoint,
        limit = limit,
        action = "rate_limit",
        result = "rejected"
    );
}

/// Record a TLS handshake failure with detailed reason.
///
/// Sanitization: `peer`, `reason`, and `stage` are sanitized at the
/// audit boundary.
pub fn tls_handshake_failed(peer: &str, reason: &str, stage: &str) {
    let peer = s(peer);
    let reason = s(reason);
    let stage = s(stage);
    audit!(
        "tls.handshake_failed",
        peer = %peer,
        reason = %reason,
        stage = %stage,
        action = "tls_handshake",
        result = "failure"
    );
}

/// Record the crypto policy in force (#1834), once at startup.
///
/// The fields are names rustls and the policy produce, not user input.
pub fn crypto_policy_applied(
    profile: &str,
    kx_groups: &str,
    tls_versions: &str,
    cipher_suites: &str,
    signature_algorithms: &str,
) {
    audit!(
        "crypto.policy_applied",
        profile = %profile,
        kx_groups = %kx_groups,
        tls_versions = %tls_versions,
        cipher_suites = %cipher_suites,
        signature_algorithms = %signature_algorithms,
        action = "configure",
        result = "success"
    );
}

/// Record a TLS handshake that fell back to classical cryptography under the
/// `pq-preferred` crypto profile (#1834): a classical key exchange, a
/// classical peer certificate key, or both. Operators watch these fall to
/// zero before moving to `pq-only`.
///
/// `surface` names the listener or client (e.g. `"tls"`, `"websocket"`,
/// `"federation"`); `kx_group` and `peer_key` are rustls and policy names,
/// `"none"` when absent. Repeats of the same kind from the same peer
/// address are rate-limited by the caller; `suppressed` counts those not
/// recorded since the previous record of this kind.
pub fn tls_classical_fallback(
    surface: &str,
    peer: SocketAddr,
    kx_group: &str,
    peer_key: &str,
    suppressed: u64,
) {
    audit!(
        "tls.classical_fallback",
        surface = %surface,
        peer = %peer,
        kx_group = %kx_group,
        peer_key = %peer_key,
        suppressed = suppressed,
        action = "tls_handshake",
        result = "classical"
    );
}

/// Record a successful server certificate rotation.
///
/// Sanitization: `cert_path` and `new_serial` are sanitized at the
/// audit boundary.
pub fn cert_rotation_success(cert_path: &str, new_serial: &str) {
    let cert_path = s(cert_path);
    let new_serial = s(new_serial);
    audit!(
        "cert.rotated",
        cert_path = %cert_path,
        new_serial = %new_serial,
        action = "rotate",
        result = "success"
    );
}

/// Record a failed server certificate rotation attempt.
///
/// Sanitization: `cert_path` and `error` are sanitized at the audit
/// boundary.
pub fn cert_rotation_failed(cert_path: &str, error: &str) {
    let cert_path = s(cert_path);
    let error = s(error);
    audit!(
        "cert.rotation_failed",
        cert_path = %cert_path,
        error = %error,
        action = "rotate",
        result = "failure"
    );
}

/// Record a successful SPIFFE X.509-SVID refresh from the Workload API.
///
/// Sanitization: `spiffe_id` and `trust_domain` are sanitized at the
/// audit boundary.
pub fn spiffe_svid_refresh_success(spiffe_id: &str, trust_domain: &str, expiry_unix: i64) {
    let spiffe_id = s(spiffe_id);
    let trust_domain = s(trust_domain);
    audit!(
        "spiffe.svid_refresh",
        spiffe_id = %spiffe_id,
        trust_domain = %trust_domain,
        expiry_unix = expiry_unix,
        action = "refresh",
        result = "success"
    );
}

/// Record a failed SPIFFE X.509-SVID refresh attempt.
///
/// Sanitization: `error` is sanitized at the audit boundary.
pub fn spiffe_svid_refresh_failure(error: &str) {
    let error = s(error);
    audit!(
        "spiffe.svid_refresh",
        error = %error,
        action = "refresh",
        result = "failure"
    );
}

/// Record an authz deny decision.
///
/// Emitted by the router's policy enforcement point whenever an installed
/// [`PolicyEngine`](https://docs.rs/rustgate-authz) returns a Deny verdict,
/// including when the default effect denies an unmatched request.
///
/// Sanitization: `subject_cn`, `subject_fingerprint`, `action`,
/// `resource_kind`, `resource_id`, `rule_id` (if present), and
/// `policy_id` are sanitized at the audit boundary.
// justification: seven args mirror the deny-record schema required by the
// compliance tooling downstream (subject CN + fingerprint, action, resource
// kind + id, optional rule id, policy id). A struct literal here would add
// construction noise to every call site in the router's hot PEP path without
// changing what ends up on the wire.
#[allow(clippy::too_many_arguments)]
pub fn authz_denied(
    subject_cn: &str,
    subject_fingerprint: &str,
    action: &str,
    resource_kind: &str,
    resource_id: &str,
    rule_id: Option<&str>,
    policy_id: &str,
) {
    let subject_cn = s(subject_cn);
    let subject_fingerprint = s(subject_fingerprint);
    let action = s(action);
    let resource_kind = s(resource_kind);
    let resource_id = s(resource_id);
    let rule_id = rule_id.map(s).unwrap_or_default();
    let policy_id = s(policy_id);
    audit!(
        "authz.denied",
        subject_cn = %subject_cn,
        subject_fingerprint = %subject_fingerprint,
        action = %action,
        resource_kind = %resource_kind,
        resource_id = %resource_id,
        rule_id = %rule_id,
        policy_id = %policy_id,
        result = "deny"
    );
}

/// Record delivery of a message carrying a `TagClassified` obligation.
///
/// Emitted once per recipient by the router's policy enforcement point
/// when the authz engine returns an allow decision whose obligation list
/// contains the `TagClassified` obligation
/// (see `rustgate_authz::Obligation`).
///
/// The event captures enough provenance to reconstruct which subject
/// sent which classified artefact to which recipient under which policy
/// rule — the downstream hash-chained audit log turns those records into
/// a tamper-evident delivery trail. This is the mechanism by which
/// `TagClassified` graduates from a policy hint to an operator-visible
/// compliance artefact without modifying the wire payload.
///
/// # Identity fields
///
/// Unlike `access`-targeted logs (which hash CNs for PII safety on
/// routine traffic), this audit event records the plaintext `subject_cn`
/// and `recipient_cn` **by design**. Classified-delivery audit is the
/// forensic trail that ties a specific user to a specific classified
/// artefact at a specific time —
/// the record is useless without clear-text identity attribution. This
/// asymmetry is intentional: the audit sink is expected to carry the same
/// or stricter access controls as the classified traffic itself, so a
/// reviewer who can already read the audit trail is already cleared for
/// the CNs it names.
///
/// # Operator requirements
///
/// Because this record contains plaintext CNs of recipients of
/// classified artefacts, operators MUST route the `"audit"` tracing
/// target to a sink whose access controls are at least as strict as the
/// classification of the traffic being tagged. The record also MUST NOT
/// be forwarded to general-purpose log aggregation (Loki, Elasticsearch,
/// CloudWatch, etc.) unless those systems are already cleared for the
/// same material. Concretely:
///
/// - Prefer a dedicated hash-chained audit file
///   (`rustgate_archive::audit_chain::HashChainWriter`) on an encrypted
///   volume over a shared syslog/journald stream.
/// - If using a SIEM, confirm its ingest channel and retention store
///   both satisfy the handling caveat that applies to the classified
///   artefact. A `TagClassified` obligation on a SECRET broadcast
///   routed to an UNCLASSIFIED SIEM is a cross-domain leak of the
///   subject-recipient relationship even though the payload body itself
///   was `MaskPayload`-emptied.
/// - Never stream this record to stdout in an environment where the
///   container log driver forwards to an unaccredited collector.
///
/// The fingerprint field deliberately is NOT included: fingerprints are
/// low-cardinality identifiers that reappear across many benign audit
/// records; exposing them here would provide no additional forensic
/// value but would broaden the correlation surface in the event the
/// audit sink is compromised.
///
/// Sanitization: every `&str` parameter is sanitized at the audit
/// boundary. The plaintext-CN policy above governs disclosure
/// (audit-sink access controls) and is distinct from log-injection
/// hardening — both apply.
pub fn authz_classified_delivery(
    subject_cn: &str,
    recipient_cn: &str,
    action: &str,
    resource_kind: &str,
    resource_id: &str,
    rule_id: Option<&str>,
    policy_id: &str,
) {
    let subject_cn = s(subject_cn);
    let recipient_cn = s(recipient_cn);
    let action = s(action);
    let resource_kind = s(resource_kind);
    let resource_id = s(resource_id);
    let rule_id = rule_id.map(s).unwrap_or_default();
    let policy_id = s(policy_id);
    audit!(
        "authz.classified_delivery",
        subject_cn = %subject_cn,
        recipient_cn = %recipient_cn,
        action = %action,
        resource_kind = %resource_kind,
        resource_id = %resource_id,
        rule_id = %rule_id,
        policy_id = %policy_id,
        result = "tagged"
    );
}

// ── Obligation `reason` vocabulary (issue #775) ─────────────────────
//
// SIEM dashboards group authz-obligation failures on a stable `reason`
// token rather than on the underlying error's `Display` form. Building
// dashboards on `Display` is a footgun: `quick_xml::Error` (the
// `MaskError::Xml` source) renders payload-derived tag names, the
// prose drifts across releases, and a SIEM rule keyed on a sentence
// fragment quietly stops firing on the next dependency upgrade. The
// constants below pin the exact string each call-site emits so a
// rename is a deliberate breaking change rather than an accidental
// re-bucketing of every alerted-on event.
//
// Same shape as the `recovery` token vocabulary established by
// issue #742 (see [`MASK_RECOVERY_DROPPED`] et al). Keep new variants
// in sync with the table at the head of this section AND with the
// CHANGELOG entry for the issue that introduced them.

/// Stable `reason` token emitted by [`authz_obligation_failed`] when
/// `MaskPoint` is attached to a payload whose first non-whitespace byte
/// is not `<`. The CoT masker cannot apply to non-XML bytes; the
/// dispatcher passes the payload through unmodified and emits this
/// token alongside the [`MASK_RECOVERY_FORWARDED_BINARY`] /
/// [`MASK_RECOVERY_FORWARDED_UNMASKED`] / [`MASK_RECOVERY_FORWARDED_UNKNOWN`] /
/// [`MASK_RECOVERY_FORWARDED_PARTIAL`]
/// `recovery` token that further refines the bucket by `source_protocol`.
pub const OBLIGATION_REASON_MASK_POINT_NON_XML: &str = "mask_point_non_xml";

/// Stable `reason` token emitted by [`authz_obligation_failed`] when
/// `MaskPoint` is attached to an XML-intent payload that fails to parse
/// as XML (corresponds to `MaskError::Xml`, derived from
/// [`rustgate_cot::mask::MaskError::kind`] returning `"xml_parse_error"`).
/// The dispatcher fail-closes the payload — it is erased rather than
/// forwarded unmasked — so a crafted sender that aborts the document
/// after the `<point>` element was already copied to the writer cannot
/// leak coordinates via pass-through recovery.
///
/// [`rustgate_cot::mask::MaskError::kind`]: https://docs.rs/rustgate-cot
pub const OBLIGATION_REASON_MASK_POINT_XML_ERROR: &str = "mask_point_xml_error";

/// Stable `reason` token emitted by [`authz_obligation_failed`] when
/// the in-memory writer that hosts the masked output returns an I/O
/// error (corresponds to `MaskError::Io`, derived from
/// [`rustgate_cot::mask::MaskError::kind`] returning `"io_error"`). The
/// underlying writer is a `Vec<u8>`, so this path is unreachable under
/// normal operation; the token exists for forward-compat with future
/// streaming writers and for the parity between the `MaskError`
/// discriminants and the audit vocabulary.
///
/// [`rustgate_cot::mask::MaskError::kind`]: https://docs.rs/rustgate-cot
pub const OBLIGATION_REASON_MASK_POINT_IO_ERROR: &str = "mask_point_io_error";

/// Stable `reason` token emitted by [`authz_obligation_failed`] when a
/// `<point>` element exceeds [`rustgate_cot::mask::MAX_POINT_ATTRIBUTES`]
/// (corresponds to `MaskError::AttrBudgetExceeded`, derived from
/// [`rustgate_cot::mask::MaskError::kind`] returning
/// `"attr_budget_exceeded"`). The masker rejects the payload rather
/// than amplifying per-recipient masking cost on a broadcast; the
/// dispatcher fail-closes (payload erased, message type coerced).
///
/// [`rustgate_cot::mask::MaskError::kind`]: https://docs.rs/rustgate-cot
/// [`rustgate_cot::mask::MAX_POINT_ATTRIBUTES`]: https://docs.rs/rustgate-cot
pub const OBLIGATION_REASON_MASK_POINT_ATTR_BUDGET_EXCEEDED: &str =
    "mask_point_attr_budget_exceeded";

/// Stable `reason` token emitted by [`authz_obligation_unknown`] for
/// every encountered unknown obligation variant. The audit field is
/// constant rather than per-variant because the `obligation` field
/// already carries the `{:?}` rendering; the `reason` field exists so
/// SIEM rules can group all unknown-variant events under a single
/// alerting key independent of which specific variant fired.
pub const OBLIGATION_REASON_UNKNOWN_VARIANT: &str = "unknown_variant";

/// Stable `reason` token emitted by [`authz_obligation_failed`] when a
/// cross-domain inspection obligation (`StripPii`, `DegradePosition`,
/// `InjectMarking` — refs #857) lands on a payload whose first
/// non-whitespace byte is not `<`. The CDI helpers are best-effort CoT
/// controls; non-XML payloads pass through unmodified and SIEM
/// dashboards group the resulting forensic event under a single token
/// rather than on a per-obligation suffix.
pub const OBLIGATION_REASON_CDI_NON_XML: &str = "cdi_non_xml";

/// Stable `reason` token emitted by [`authz_obligation_failed`] when a
/// CDI obligation (refs #857) lands on an XML-intent payload that the
/// masker cannot parse. The dispatcher fail-closes the payload — same
/// security posture as `OBLIGATION_REASON_MASK_POINT_XML_ERROR` — so a
/// crafted sender that aborts a document mid-parse cannot leak
/// pre-redaction bytes via pass-through recovery.
pub const OBLIGATION_REASON_CDI_XML_ERROR: &str = "cdi_xml_error";

/// Stable `reason` token emitted by [`authz_obligation_failed`] when a
/// position or identity obligation (`MaskPoint`, `DegradePosition`,
/// `StripPii`) withholds a MAVLink frame it cannot clean: the message may
/// carry a position or an identity, or is unclassified (ADR 0040). The
/// `recovery` is `dropped`: the recipient does not receive the frame.
pub const OBLIGATION_REASON_MAVLINK_WITHHELD: &str = "mavlink_withheld";

/// Stable `reason` token emitted by [`authz_obligation_failed`] when
/// `MaskCommand` withholds a MAVLink command or vehicle-input frame
/// (ADR 0020 §7, ADR 0040). The `recovery` is `dropped`.
pub const OBLIGATION_REASON_MASK_COMMAND_REFUSED: &str = "mask_command_refused";

/// Map a [`rustgate_cot::mask::MaskError::kind`] discriminant to the
/// corresponding `reason` token used by [`authz_obligation_failed`].
///
/// `MaskError::kind()` returns one of three `&'static str` discriminants
/// (`"xml_parse_error"`, `"io_error"`, `"attr_budget_exceeded"`); this
/// helper performs the static `kind ⇒ reason` mapping at the
/// audit-emission boundary so callers do not need to hard-code the
/// translation. An unrecognised discriminant — possible only if a
/// future `MaskError` variant lands without a companion update here —
/// falls back to [`OBLIGATION_REASON_MASK_POINT_XML_ERROR`] (the
/// highest-severity bucket) so a stale build cannot accidentally drop
/// to a non-XML token and under-report the failure class.
///
/// [`rustgate_cot::mask::MaskError::kind`]: https://docs.rs/rustgate-cot
pub fn obligation_reason_for_mask_error_kind(kind: &str) -> &'static str {
    match kind {
        "xml_parse_error" => OBLIGATION_REASON_MASK_POINT_XML_ERROR,
        "io_error" => OBLIGATION_REASON_MASK_POINT_IO_ERROR,
        "attr_budget_exceeded" => OBLIGATION_REASON_MASK_POINT_ATTR_BUDGET_EXCEEDED,
        // Future MaskError variant — fail to the highest-severity
        // bucket rather than introducing a silent third token.
        _ => OBLIGATION_REASON_MASK_POINT_XML_ERROR,
    }
}

/// Stable `recovery` token emitted by [`authz_obligation_failed`] for
/// `MaskPoint` on a payload whose `source_protocol` is in the known-binary
/// list (e.g. MAVLink, TAK protobuf, ASTERIX). The masker is a CoT-XML
/// control; binary framings cannot host a `<point>` element, so
/// pass-through is correct by design and an analyst grepping the audit
/// trail for "MaskPoint was bypassed" should be able to distinguish this
/// from a parser-level bypass.
pub const MASK_RECOVERY_FORWARDED_BINARY: &str = "forwarded_binary";

/// Stable `recovery` token emitted by [`authz_obligation_failed`] for
/// `MaskPoint` on a payload whose `source_protocol` claims XML/CoT but
/// the parser failed (or the first non-whitespace byte is not `<`).
/// "We tried but couldn't parse XML" — position MAY be in the bytes and
/// the masker bypassed inspection. This is the higher-severity bucket
/// for SIEM alerting.
pub const MASK_RECOVERY_FORWARDED_UNMASKED: &str = "forwarded_unmasked";

/// Stable `recovery` token emitted by [`authz_obligation_failed`] for
/// `MaskPoint` on a payload whose `source_protocol` is not in the
/// recognised set. Operator visibility for misconfigured upstreams that
/// stamp arbitrary identifiers on `Metadata::source_protocol` — the
/// router cannot tell whether the bytes might host a position field
/// without reparsing, so it falls into a separate forensic bucket from
/// the known-binary and known-XML cases.
pub const MASK_RECOVERY_FORWARDED_UNKNOWN: &str = "forwarded_unknown";

/// Stable `recovery` token emitted by [`authz_obligation_failed`] when
/// the dispatcher fail-closed an XML-intent payload that tripped the
/// masker (parse error or attribute-budget exceeded) — the payload was
/// erased rather than forwarded unmasked.
pub const MASK_RECOVERY_DROPPED: &str = "dropped";

/// Stable `recovery` token emitted alongside a successful masking
/// emission whose configured `MaskDetailLevel` is more permissive than
/// the strictest available level — i.e. the masker stripped the
/// `<point>` (and possibly `<contact callsign>` / `<__group>` /
/// `<takv>` / custom lat/lon-named attributes) at the operator-selected
/// detail level, but lower-tier secondary position-bearing fields were
/// deliberately retained.
///
/// Refs #882 (point masking detail leakage). The token exists so SIEM
/// dashboards can see that a `MaskPoint`-equivalent obligation was
/// applied AND distinguish "Coarse" emissions from "Strict" emissions
/// without re-deriving the level from per-payload introspection. An
/// operator running a Medium- or Strict-level deployment that observes
/// a `forwarded_partial` token confirms the masker is firing at the
/// configured tier; the absence of the token under a Medium/Strict
/// configuration is the load-bearing signal that the level is not
/// being honoured on the data plane.
///
/// Coarse (default) emissions do NOT carry this token because the
/// pre-#882 vocabulary did not surface a "mask succeeded" audit event
/// at all — Coarse-level masking is the legacy behaviour and stays
/// silent on the audit channel to avoid flipping the dashboard
/// cardinality on an upgrade where the operator did not opt into a
/// stricter level.
pub const MASK_RECOVERY_FORWARDED_PARTIAL: &str = "forwarded_partial";

/// Bucket the `source_protocol` field of an inbound `RoutableMessage`
/// into the recovery-token vocabulary used by [`authz_obligation_failed`]
/// for the `MaskPoint` non-XML-intent path.
///
/// Returns one of:
///
/// - [`MASK_RECOVERY_FORWARDED_BINARY`] when `source_protocol` is a
///   known binary framing (`mavlink`, `tak-protobuf`, `tak_protobuf`,
///   `asterix`). The hyphenated and underscored TAK protobuf spellings
///   are both accepted because [`crate::codec::Codec::protocol_id`]
///   returns `"tak-protobuf"` while older call-sites and config keys
///   spelled it `"tak_protobuf"`.
/// - [`MASK_RECOVERY_FORWARDED_UNMASKED`] when `source_protocol` claims
///   XML or CoT (`cot`, `xml`) but the payload could not be parsed
///   (matching the pre-issue-#742 behaviour).
/// - [`MASK_RECOVERY_FORWARDED_UNKNOWN`] for anything else — a
///   misconfigured upstream, a transport whose identifier this build
///   does not recognise, or the empty string.
///
/// Match is ASCII case-insensitive: an upstream that uppercases or
/// title-cases the protocol identifier still bucketed correctly.
pub fn classify_mask_recovery_for(source_protocol: &str) -> &'static str {
    let known_binary = ["mavlink", "tak-protobuf", "tak_protobuf", "asterix"];
    if known_binary
        .iter()
        .any(|k| source_protocol.eq_ignore_ascii_case(k))
    {
        return MASK_RECOVERY_FORWARDED_BINARY;
    }
    let known_xml = ["cot", "xml"];
    if known_xml
        .iter()
        .any(|k| source_protocol.eq_ignore_ascii_case(k))
    {
        return MASK_RECOVERY_FORWARDED_UNMASKED;
    }
    MASK_RECOVERY_FORWARDED_UNKNOWN
}

/// Record a failure to actuate an authz obligation.
///
/// Emitted by the router's obligation dispatcher when an obligation with
/// data-plane side effects cannot be applied (for example, `MaskPoint` on
/// a payload that parses as XML but trips the masker's attribute budget,
/// or returns a parse error partway through). The dispatcher chooses the
/// caller-appropriate recovery (fail-closed for XML-intent payloads,
/// pass-through for non-XML) but always emits this record so operators
/// can see the policy hint was not honoured.
///
/// `obligation` is the unqualified variant name (e.g. `"MaskPoint"`).
///
/// `reason` is the SIEM-grouping token drawn from the documented
/// vocabulary at the head of the obligation-reason section:
///
/// - [`OBLIGATION_REASON_MASK_POINT_NON_XML`] (`"mask_point_non_xml"`)
///   — payload's first non-whitespace byte is not `<` so the masker
///   cannot apply.
/// - [`OBLIGATION_REASON_MASK_POINT_XML_ERROR`] (`"mask_point_xml_error"`)
///   — XML-intent payload trips `quick_xml`'s parser; fail-closed.
/// - [`OBLIGATION_REASON_MASK_POINT_IO_ERROR`] (`"mask_point_io_error"`)
///   — writer I/O error during masking; reserved for forward-compat.
/// - [`OBLIGATION_REASON_MASK_POINT_ATTR_BUDGET_EXCEEDED`]
///   (`"mask_point_attr_budget_exceeded"`) — `<point>` exceeded the
///   attribute count budget; fail-closed.
///
/// Issue #775 introduced this static-label discipline so SIEM
/// dashboards group on a stable token rather than the underlying
/// error's `Display` form (which can echo payload-derived tag names
/// from `quick_xml::Error` and drift across releases). Use
/// [`obligation_reason_for_mask_error_kind`] at the call site to
/// translate a [`rustgate_cot::mask::MaskError::kind`] discriminant
/// into the matching `reason` token.
///
/// `recovery` is one of the four stable tokens that further refine the
/// failure bucket — orthogonal to `reason`, since two emissions can
/// share a `reason` while differing on `recovery`:
///
/// - [`MASK_RECOVERY_DROPPED`] (`"dropped"`) — XML-intent payload was
///   erased after a parse failure; fail-closed.
/// - [`MASK_RECOVERY_FORWARDED_BINARY`] (`"forwarded_binary"`) —
///   `source_protocol` is a known binary framing (MAVLink, TAK
///   protobuf, ASTERIX); position masking is N/A by design.
/// - [`MASK_RECOVERY_FORWARDED_UNMASKED`] (`"forwarded_unmasked"`) —
///   `source_protocol` claims XML/CoT but parsing failed; the payload
///   MAY have contained a position the masker missed.
/// - [`MASK_RECOVERY_FORWARDED_UNKNOWN`] (`"forwarded_unknown"`) —
///   `source_protocol` is not in the recognised set; operator
///   visibility for misconfigured upstreams.
/// - [`MASK_RECOVERY_FORWARDED_PARTIAL`] (`"forwarded_partial"`) —
///   masking applied at an operator-configured `MaskDetailLevel` more
///   permissive than the strictest available level (refs #882). The
///   `<point>` was zeroed and any secondary position-bearing fields
///   covered by the configured level were redacted, but lower-tier
///   fields (e.g. `<takv>` under `Medium`) were deliberately retained
///   per operator threat model.
///
/// SIEM rules grep for these literal tokens — changing the strings
/// without coordinating with the deployed dashboard set is a breaking
/// change. Use [`classify_mask_recovery_for`] to bucket a given
/// `source_protocol` into the binary / unmasked / unknown trio for the
/// non-XML pass-through path.
///
/// `destination_kind` is a stable tag produced by
/// [`crate::message::Destination::kind_str`] so SIEM rules can
/// distinguish a failure on a unicast direct send from one on a
/// fan-out broadcast without inspecting the payload.
///
/// `policy_id` is the stable identifier of the authz engine that produced
/// the obligation (closes #772). SIEM correlation across rolling policy
/// reloads needs this for forensic clarity: a `MaskPoint` failure under
/// policy `vN` looks identical on the wire to one under `vN+1`, but the
/// remediation may differ when the policy file itself was the regression.
/// Empty-string call sites (callers without engine context) render the
/// field as the empty string — same convention as
/// [`authz_reload_rollback`]'s absent-`previous_policy_id` path.
///
/// Sanitization: every `&str` parameter is sanitized at the audit
/// boundary. In production the `reason` and `recovery` fields are
/// always drawn from the documented constant vocabularies, so the
/// sanitization step is a no-op for those — but it keeps the audit
/// boundary uniform and protects against a future caller that forgets
/// the constraint.
///
/// [`rustgate_cot::mask::MaskError::kind`]: https://docs.rs/rustgate-cot
// justification: seven args mirror the obligation-failed schema required
// by SIEM correlation tooling (subject CN, obligation, reason, recovery,
// source_protocol, destination_kind, policy_id). Bundling into a struct
// would add construction noise to every call site in the obligation hot
// path without changing what ends up on the wire.
#[allow(clippy::too_many_arguments)]
pub fn authz_obligation_failed(
    subject_cn: &str,
    obligation: &str,
    reason: &str,
    recovery: &str,
    source_protocol: &str,
    destination_kind: &str,
    policy_id: &str,
) {
    let subject_cn = s(subject_cn);
    let obligation = s(obligation);
    let reason = s(reason);
    let recovery = s(recovery);
    let source_protocol = s(source_protocol);
    let destination_kind = s(destination_kind);
    let policy_id = s(policy_id);
    audit!(
        "authz.obligation_failed",
        subject_cn = %subject_cn,
        obligation = %obligation,
        reason = %reason,
        recovery = %recovery,
        source_protocol = %source_protocol,
        destination_kind = %destination_kind,
        policy_id = %policy_id,
        action = "actuate_obligation",
        result = "failure"
    );
}

/// Record encountering an unknown [`Obligation`] variant at the PEP.
///
/// `rustgate_authz::Obligation` is `#[non_exhaustive]` — a future authz
/// upgrade may add variants before the transport crate catches up. The
/// dispatcher forwards messages unmodified in that case (no silent drop)
/// but emits this audit event so operators running a stale build against
/// a newer authz engine can detect the skew. The event fires at most
/// once per (obligation, subject) tuple per router instance in practice
/// because unknown variants can only appear if the policy mentions them.
///
/// The structured audit record carries a stable `reason` field set to
/// [`OBLIGATION_REASON_UNKNOWN_VARIANT`]. The token is constant rather
/// than per-variant because the `obligation` field already carries the
/// `{:?}` rendering of the variant; the `reason` field exists so SIEM
/// rules can group every unknown-variant event under a single alerting
/// key independent of which specific variant fired (issue #775).
///
/// `destination_kind` mirrors the field on
/// [`authz_obligation_failed`] so a SIEM can pivot between the two
/// events without custom mapping.
///
/// `policy_id` is the stable identifier of the authz engine that returned
/// the unknown variant (closes #772). SIEM correlation across rolling
/// policy reloads pins which engine version introduced the unrecognised
/// obligation — the audit-flood guard added in #769 already keys its
/// per-`(policy_id, variant)` rate limiter on this same identifier, so
/// surfacing it on the audit emission lets operators correlate the
/// suppressed-emission rate (via the `rustgate_authz_obligation_unknown_total`
/// counter) with the specific policy version that introduced the skew.
/// Empty-string call sites (callers without engine context) render the
/// field as the empty string — same convention as
/// [`authz_obligation_failed`].
///
/// Sanitization: every `&str` parameter is sanitized at the audit
/// boundary.
///
/// [`Obligation`]: https://docs.rs/rustgate-authz
pub fn authz_obligation_unknown(
    subject_cn: &str,
    obligation: &str,
    source_protocol: &str,
    destination_kind: &str,
    policy_id: &str,
) {
    let subject_cn = s(subject_cn);
    let obligation = s(obligation);
    let source_protocol = s(source_protocol);
    let destination_kind = s(destination_kind);
    let policy_id = s(policy_id);
    // `reason` is fixed: every `authz.obligation_unknown` emission
    // surfaces the same unknown-variant case — the `obligation` field
    // already differentiates which specific variant fired. Pinning the
    // token here keeps the SIEM grouping key out of the call site, so
    // a regression that forgot to pass it cannot silently change the
    // dashboard bucket.
    audit!(
        "authz.obligation_unknown",
        subject_cn = %subject_cn,
        obligation = %obligation,
        reason = OBLIGATION_REASON_UNKNOWN_VARIANT,
        source_protocol = %source_protocol,
        destination_kind = %destination_kind,
        policy_id = %policy_id,
        action = "actuate_obligation",
        result = "skipped"
    );
}

/// Record a successful authz policy reload.
///
/// Sanitization: `path` and `policy_id` are sanitized at the audit
/// boundary.
pub fn authz_reload_success(path: &str, policy_id: &str, rule_count: usize) {
    let path = s(path);
    let policy_id = s(policy_id);
    audit!(
        "authz.reload_success",
        path = %path,
        policy_id = %policy_id,
        rule_count = rule_count,
        action = "reload",
        result = "success"
    );
}

/// Record a failed authz policy reload. `stage` identifies which phase
/// failed: `"read"`, `"parse"`, `"compile"`, or `"startup"`.
///
/// Sanitization: `path`, `stage`, and `error` are sanitized at the
/// audit boundary.
pub fn authz_reload_failed(path: &str, stage: &str, error: &str) {
    let path = s(path);
    let stage = s(stage);
    let error = s(error);
    audit!(
        "authz.reload_failed",
        path = %path,
        stage = %stage,
        error = %error,
        action = "reload",
        result = "failure"
    );
}

/// Record that a failed config hot-reload rolled back to the previously
/// installed policy.
///
/// Emitted alongside [`authz_reload_failed`] (and the equivalent reload-
/// failure helpers for other subsystems) at every call site where the
/// new on-disk policy was rejected during validate/parse/compile and the
/// in-memory engine therefore stays at its previous version. Pre-this-
/// event, operators only learned about the rollback by correlating
/// tracing logs; the explicit rollback record now gives SIEMs a single
/// structured event to alert on.
///
/// `reason` is a short operator-facing description ("parse error",
/// "rule cap exceeded", "task panicked", etc.) and is paired with the
/// failure reason already carried by the preceding `*_reload_failed`
/// emission. `previous_policy_id` is the id of the policy that remains
/// in effect — operators page on a rollback they did not initiate, and
/// the stable policy id lets them confirm which policy version is still
/// serving traffic without scraping the next reload-success event.
///
/// Sanitization: `reason` and the optional `previous_policy_id` are
/// sanitized at the audit boundary; callers do not need to wrap them.
///
/// The `previous_policy_id` field is rendered as the empty string when
/// no previous policy was installed (e.g. the very first reload after
/// startup failed), matching the convention adopted by
/// [`authz_classified_delivery`] and [`authz_denied`] for absent rule
/// identifiers.
pub fn authz_reload_rollback(reason: &str, previous_policy_id: Option<&str>) {
    let reason = s(reason);
    let previous_policy_id = previous_policy_id.map(s).unwrap_or_default();
    audit!(
        "authz.reload_rollback",
        reason = %reason,
        previous_policy_id = %previous_policy_id,
        action = "rollback",
        result = "success"
    );
}

/// Record a hash-chained audit-log discontinuity detected at startup.
///
/// Emitted when the persisted anchor tip in `<audit_path>.anchor` does not
/// match the live tip recovered from the audit log itself. `action` values:
///
/// - `"refuse_start"` — the server refused to start because
///   `--audit-allow-chain-break` was not set.
/// - `"continue"` — the operator explicitly opted in via
///   `--audit-allow-chain-break`; the new chain extends from `live_tip`
///   but the break is recorded for forensics.
///
/// The first record written after a `"continue"` decision is the only audit
/// entry where the anchor tip is *known* to disagree with the audit log's
/// chain state, so SIEM rules that alert on this event should also check
/// for the anchor-update record that follows on the next clean shutdown.
///
/// Sanitization: every `&str` parameter is sanitized at the audit
/// boundary.
pub fn chain_discontinuity(
    audit_path: &str,
    anchor_tip: &str,
    live_tip: &str,
    action: &str,
    reason: &str,
) {
    let audit_path = s(audit_path);
    let anchor_tip = s(anchor_tip);
    let live_tip = s(live_tip);
    let action = s(action);
    let reason = s(reason);
    audit!(
        "audit.chain_discontinuity",
        audit_path = %audit_path,
        anchor_tip = %anchor_tip,
        live_tip = %live_tip,
        reason = %reason,
        action = %action,
        result = "detected"
    );
}

/// Record that the audit-chain anchor was persisted at graceful shutdown.
///
/// Surfaces every clean shutdown through the audit trail so a missing record
/// between restarts is itself a signal worth investigating — a crash or kill
/// produces no anchor_persisted entry, whereas a clean shutdown produces
/// exactly one.
///
/// Sanitization: `audit_path` and `tip` are sanitized at the audit
/// boundary.
pub fn chain_anchor_persisted(audit_path: &str, tip: &str) {
    let audit_path = s(audit_path);
    let tip = s(tip);
    audit!(
        "audit.chain_anchor_persisted",
        audit_path = %audit_path,
        tip = %tip,
        action = "persist_anchor",
        result = "success"
    );
}

/// Record that persisting the audit-chain anchor at shutdown failed.
///
/// The error text is emitted verbatim so operators can distinguish disk-full,
/// permission-denied, and read-only-filesystem failures without chasing the
/// correlated ERROR-level tracing record. On the next startup a missing
/// anchor presents as `ChainContinuity::NoAnchor` which is benign, so the
/// audit chain itself is not broken by this failure — but the operator
/// loses the tamper-detection signal for the window it took to retry.
///
/// Sanitization: `audit_path` and `error` are sanitized at the audit
/// boundary. Control characters and CSI escapes in OS error messages
/// (e.g. a path with embedded newlines) are neutralised; the body of the
/// rendered error otherwise passes through verbatim.
///
pub fn chain_anchor_persist_failed(audit_path: &str, error: &str) {
    let audit_path = s(audit_path);
    let error = s(error);
    audit!(
        "audit.chain_anchor_persist_failed",
        audit_path = %audit_path,
        error = %error,
        action = "persist_anchor",
        result = "failure"
    );
}

/// Record server startup.
///
/// Sanitization: `bind` and `version` are sanitized at the audit
/// boundary.
pub fn server_started(bind: &str, version: &str) {
    let bind = s(bind);
    let version = s(version);
    let timestamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    audit!(
        "server.started",
        bind = %bind,
        version = %version,
        timestamp = timestamp,
        action = "start",
        result = "success"
    );
}

// ── Egress envelope obligation events ──────────────────────────────

/// Record one data-plane obligation actuation that was applied while
/// rendering the post-Send-PEP envelope used for an egress fan-out
/// (NATS, federation, HTTP, MQTT, multicast egress copy).
///
/// Fires once per `(envelope, obligation)` pair — i.e. an envelope
/// rendered from a multicast whose union carries `MaskPoint` and
/// `TagClassified` produces two events for that single envelope, not
/// one per recipient. Closes the per-recipient obligation duplication
/// gap that #746 calls out: today's local-fanout path runs the masking
/// path N times for an N-recipient multicast; the egress path renders
/// it exactly once and the audit cadence reflects that.
///
/// `sink` is the sink class label (`"multicast"`, `"nats"`,
/// `"federation"`, `"http"`, `"mqtt"`, `"local"`); `obligation_type`
/// is the small fixed-vocabulary obligation label
/// (`"mask_point"`, `"mask_payload"`, `"tag_classified"`,
/// `"audit_extended"`, plus the cross-domain inspection labels from
/// refs #857 — `"strip_pii"`, `"degrade_position"`, `"inject_marking"`
/// — and the catch-all `"unknown"`); `recipient_class` is a
/// human-readable rendering of the `RecipientClass` variant
/// (e.g. `"multicast:[alpha,bravo]"`, `"nats:my.subject"`).
///
/// Sanitization: every `&str` parameter is sanitized at the audit
/// boundary so a maliciously-crafted group name or NATS subject cannot
/// forge surrounding fields.
pub fn egress_obligation_applied(sink: &str, obligation_type: &str, recipient_class: &str) {
    let sink = s(sink);
    let obligation_type = s(obligation_type);
    let recipient_class = s(recipient_class);
    audit!(
        "egress.obligation.applied",
        sink = %sink,
        obligation_type = %obligation_type,
        recipient_class = %recipient_class,
        action = "apply_obligation",
        result = "success"
    );
}

// ── HTTP egress audit events ───────────────────────────────────────

/// Record an HTTP publish failure for a target.
///
/// Sanitization: `target` and `error` are sanitized at the audit
/// boundary; `error` may include remote-server response bytes.
pub fn http_publish_failed(target: &str, status: u16, error: &str) {
    let target = s(target);
    let error = s(error);
    audit!(
        "http.publish_failed",
        target = %target,
        status = status,
        error = %error,
        action = "publish",
        result = "failure"
    );
}

/// Record a circuit breaker tripping for an HTTP target.
///
/// Sanitization: `target` is sanitized at the audit boundary.
pub fn http_circuit_tripped(target: &str) {
    let target = s(target);
    audit!(
        "http.circuit_tripped",
        target = %target,
        action = "circuit_breaker",
        result = "tripped"
    );
}

/// Record a circuit breaker recovering for an HTTP target.
///
/// Sanitization: `target` is sanitized at the audit boundary.
pub fn http_circuit_recovered(target: &str) {
    let target = s(target);
    audit!(
        "http.circuit_recovered",
        target = %target,
        action = "circuit_breaker",
        result = "recovered"
    );
}

/// Record a circuit breaker entering the Half-Open probe window.
///
/// Fires at the moment the breaker transitions from Open to Half-Open
/// — cooldown has elapsed and the next request will be released as a
/// probe. This is the trigger point for DLQ auto-drain: any messages
/// dead-lettered while the circuit was open are now eligible for
/// replay once the probe succeeds.
///
/// Sanitization: `target` is sanitized at the audit boundary.
pub fn http_circuit_probing(target: &str) {
    let target = s(target);
    audit!(
        "http.circuit_probing",
        target = %target,
        action = "circuit_breaker",
        result = "probing"
    );
}

/// Record a failed TLS verifier rebuild after trust store change.
///
/// Sanitization: `error` is sanitized at the audit boundary.
pub fn verifier_rebuild_failed(error: &str) {
    let error = s(error);
    audit!(
        "verifier.rebuild_failed",
        error = %error,
        action = "rebuild_verifier",
        result = "failed"
    );
}

/// Record the (opt-in) CRL fail-closed gate engaging.
///
/// Emitted when every parsed CRL has gone stale past the configured grace
/// window and `--crl-fail-closed` is set: all subsequent client-certificate
/// handshakes are rejected until a fresh CRL is published. This is a
/// deliberate availability-for-security trade — record it prominently so the
/// forensic trail explains a fleet-wide handshake-rejection event (#1496).
pub fn crl_fail_closed_engaged(grace_secs: u64) {
    audit!(
        "crl.fail_closed_engaged",
        grace_secs = grace_secs,
        action = "deny_all_client_certs",
        result = "engaged"
    );
}

/// Record the (opt-in) CRL fail-closed gate clearing.
///
/// Emitted when a fresh, non-stale CRL generation is observed and the gate is
/// released, so client-certificate handshakes resume (#1496).
pub fn crl_fail_closed_cleared() {
    audit!(
        "crl.fail_closed_cleared",
        action = "deny_all_client_certs",
        result = "cleared"
    );
}

/// Record a store-forward message drop due to writer channel overflow.
///
/// Sanitization: `cn` and `reason` are sanitized at the audit boundary.
pub fn store_forward_dropped(cn: &str, reason: &str) {
    let cn = s(cn);
    let reason = s(reason);
    audit!(
        "store_forward.dropped",
        cn = %cn,
        reason = %reason,
        action = "enqueue",
        result = "dropped"
    );
}

/// Record an explicit operator-initiated wipe of the store-forward queue
/// on startup. `depth` is the count of queue entries discarded by the
/// wipe. Emitted once per `ClientQueue::open_with_wipe` invocation — the
/// counterpart to the fail-closed behavior that refuses to start when
/// stored entries exist without a persistent HMAC key. This event
/// provides the audit trail the store-forward contract requires when
/// previously-queued messages are deliberately dropped rather than
/// delivered.
///
/// Sanitization: `path` and `reason` are sanitized at the audit
/// boundary.
pub fn store_forward_key_rotated(path: &str, depth: u64, reason: &str) {
    let path = s(path);
    let reason = s(reason);
    audit!(
        "store_forward.key_rotated",
        path = %path,
        depth = depth,
        reason = %reason,
        action = "wipe_queue",
        result = "rotated"
    );
}

/// Record a panic or cancellation of the `spawn_blocking` task that drains
/// a client's offline store-forward queue on reconnect. `session_hash` is
/// the PII-safe `hash_cn` of the client identity. The join error is
/// logged as free-form text because `JoinError` does not carry structured
/// fields beyond panic/cancel classification.
///
/// Emitted in addition to an operator-facing `warn!` so SIEMs receive a
/// durable signal that a specific client's queued messages were silently
/// dropped — a panicking redb backend would otherwise surface only in
/// ephemeral logs.
///
/// Sanitization: `session_hash` and `error` are sanitized at the audit
/// boundary.
pub fn store_forward_drain_panic(session_hash: &str, error: &str) {
    let session_hash = s(session_hash);
    let error = s(error);
    audit!(
        "store_forward.drain_panic",
        session = %session_hash,
        error = %error,
        action = "drain_queue",
        result = "panic"
    );
}

/// Record a successful store-forward drain of one or more messages on
/// client reconnect. Issue #729 — the dwell-time observability event.
///
/// `cn` is the destination (reconnecting) client's CN. `count` is the
/// number of messages successfully decoded and returned to the router
/// for re-delivery. `dwell_seconds_*` summarize how long those messages
/// sat in the offline queue, computed as `drain_time - queued_at_ms`
/// where `queued_at_ms` is the timestamp captured at admission (NOT
/// `received_at_ms`, which would conflate live-routing time with
/// queue-resident time on messages that rode multiple transports
/// before falling back to store-forward). `expired_count` and
/// `tampered_count` cover entries discarded during the same drain so
/// the audit record reflects the full work the drain performed.
///
/// Emitted in addition to the per-message dwell observation fed into
/// the `rustgate_store_forward_dwell_seconds` Prometheus histogram —
/// the histogram supports operator dashboards (P50/P95/P99 trends),
/// while the audit event supports SIEM correlation against a specific
/// reconnect.
///
/// Sanitization: `cn` is sanitized at the audit boundary.
pub fn store_forward_drained(
    cn: &str,
    count: u64,
    dwell_seconds_mean: f64,
    dwell_seconds_min: f64,
    dwell_seconds_max: f64,
    expired_count: u64,
    tampered_count: u64,
) {
    let cn = s(cn);
    audit!(
        "store_forward.drained",
        cn = %cn,
        count = count,
        dwell_seconds_mean = dwell_seconds_mean,
        dwell_seconds_min = dwell_seconds_min,
        dwell_seconds_max = dwell_seconds_max,
        expired_count = expired_count,
        tampered_count = tampered_count,
        action = "drain_queue",
        result = "delivered"
    );
}

/// Record a position-replay request that was shed by the per-CN replay
/// rate limiter (issue #724). `session_hash` is the PII-safe
/// [`crate::masking::hash_cn`] rendering of the reconnecting client's
/// CN. `attempted` is the number of cached positions that would have
/// been considered for replay had the request been admitted; `allowed`
/// is the number actually replayed (zero when the bucket was empty,
/// non-zero when a partial replay was permitted before exhaustion).
///
/// Emitted when the router's position replay on connect is refused, so a
/// SIEM can see clients that are flap-looping and driving the authz engine via
/// uncapped reconnect-driven re-evaluation. The bucket key is the CN —
/// per-CN isolation means one noisy client cannot starve replay for
/// others.
pub fn position_replay_rate_limited(session_hash: &str, attempted: u32, allowed: u32) {
    audit!(
        "position_replay.rate_limited",
        session = %session_hash,
        attempted = attempted,
        allowed = allowed,
        action = "rate_limit",
        result = "shed"
    );
}

/// Record a message being shed by per-target rate limiting.
///
/// Sanitization: `target` and `source_cn` are sanitized at the audit
/// boundary.
pub fn http_rate_limited(target: &str, source_cn: &str) {
    let target = s(target);
    let source_cn = s(source_cn);
    audit!(
        "http.rate_limited",
        target = %target,
        source_cn = %source_cn,
        action = "rate_limit",
        result = "shed"
    );
}

/// Record a message being dropped because the per-tenant aggregate
/// throughput token bucket was exhausted (issue #883, sub-item 4).
///
/// The per-session token bucket caps each individual session; this
/// audit event fires when the *tenant-level* bucket — which sums
/// across every active session for that tenant — rejected the request.
/// `requested` is the number of tokens (bytes) the message asked for;
/// `available` is the number of tokens the bucket had at evaluation
/// time. Together they let an operator see how far over the cap the
/// burst was without re-deriving the rate from
/// `security_rate_limited` event timing.
///
/// Sanitization: `tenant` and `msg_uid` are sanitized at the audit
/// boundary so a noisy CoT `uid="…"` carrying control characters
/// cannot forge log lines.
pub fn tenant_throughput_exceeded(tenant: &str, msg_uid: &str, requested: u64, available: u64) {
    let tenant = s(tenant);
    let msg_uid = s(msg_uid);
    audit!(
        "quota.tenant_throughput_exceeded",
        tenant = %tenant,
        uid = %msg_uid,
        requested = requested,
        available = available,
        action = "send",
        result = "rejected"
    );
}

/// Record a message being dropped because the per-tenant instantaneous
/// queued-byte reservation was exhausted (issue #1514).
///
/// Distinct from [`tenant_throughput_exceeded`]: that event guards a
/// bytes/second *rate* bucket, whereas this one guards the aggregate
/// *queued-byte* footprint held in-flight across every active session
/// for the tenant. A noisy tenant that hits its `max_queued_bytes` cap
/// is shed here so it cannot consume the whole global backpressure
/// budget and starve quiet tenants.
///
/// `requested` is the payload size the message asked to reserve;
/// `reserved_cap` is the tenant's configured `max_queued_bytes` ceiling
/// at evaluation time. Together they show an operator how far over the
/// cap the tenant's in-flight footprint was.
///
/// Sanitization: `tenant` and `msg_uid` are sanitized at the audit
/// boundary so a noisy CoT `uid="…"` carrying control characters
/// cannot forge log lines.
pub fn tenant_queued_bytes_exceeded(
    tenant: &str,
    msg_uid: &str,
    requested: usize,
    reserved_cap: u64,
) {
    let tenant = s(tenant);
    let msg_uid = s(msg_uid);
    audit!(
        "quota.tenant_queued_bytes_exceeded",
        tenant = %tenant,
        uid = %msg_uid,
        requested = requested,
        reserved_cap = reserved_cap,
        action = "send",
        result = "rejected"
    );
}

/// Record a dead-letter queue write failure.
///
/// Sanitization: `target` and `error` are sanitized at the audit
/// boundary.
pub fn http_dlq_failed(target: &str, error: &str) {
    let target = s(target);
    let error = s(error);
    audit!(
        "http.dlq_failed",
        target = %target,
        error = %error,
        action = "dead_letter",
        result = "failure"
    );
}

/// Record the start of an auto-drain pass after a target's circuit
/// recovered. `segment_count` is the number of sealed DLQ segments the
/// worker is about to replay — zero is a legal value (no backlog).
/// Paired with [`http_dlq_drain_completed`] once the worker finishes
/// walking every segment; the two events bracket the drain window so
/// operators can see elapsed time and per-segment success rate in the
/// SIEM trail. `#881`.
///
/// Sanitization: `target` is sanitized at the audit boundary.
pub fn http_dlq_drain_started(target: &str, segment_count: usize) {
    let target = s(target);
    audit!(
        "http.dlq_drain_started",
        target = %target,
        segments = segment_count,
        action = "dlq_drain",
        result = "started"
    );
}

/// Record completion of an auto-drain pass. `replayed` is the number
/// of entries that reached the target with a 2xx status; `failed` is
/// the number that either re-entered the DLQ (re-persisted under a
/// fresh segment) or were silently dropped as malformed. `deferred` is
/// the number re-persisted unsent because the publisher began shutting
/// down mid-pass. `#881`, `#1922`.
///
/// `replayed + failed + deferred` is the total entry count read from
/// the drained segments, so operators can reconcile this against the
/// per-entry `rustgate_http_dlq_replayed_total{result}` counter rate
/// without depending on a subtraction. Segments a shutdown left unread
/// are not counted; they stay on disk for the next pass.
///
/// Sanitization: `target` is sanitized at the audit boundary.
pub fn http_dlq_drain_completed(target: &str, replayed: u64, failed: u64, deferred: u64) {
    let target = s(target);
    audit!(
        "http.dlq_drain_completed",
        target = %target,
        replayed = replayed,
        failed = failed,
        deferred = deferred,
        action = "dlq_drain",
        result = "completed"
    );
}

// ── MAVLink framing audit events ────────────────────────────────────

/// Record a MAVLink v2 frame rejected because its `INCOMPAT & SIGNED`
/// bit was clear on a codec configured to require signatures.
///
/// Emitted by the session layer that drives the MAVLink frame codec in
/// `rustgate-mavlink` (arriving in a follow-up PR with the listener).
/// Operators route this event to their SIEM to detect firmware
/// downgrade attempts and misconfigured fleet members that skipped the
/// signing rollout.
///
/// Kept as a plain-text reference rather than a rustdoc intra-doc link
/// because `rustgate-core` deliberately does not depend on
/// `rustgate-mavlink` (the dependency direction is the other way).
///
/// `peer` is the socket address of the link that produced the frame;
/// omit or pass `"unknown"` when the transport cannot supply one
/// (e.g. a UDP datagram whose source we deliberately ignore).
///
/// Sanitization: `peer` is sanitized at the audit boundary.
pub fn mavlink_unsigned_rejected(peer: &str) {
    let peer = s(peer);
    audit!(
        "mavlink.unsigned_rejected",
        peer = %peer,
        action = "frame_decode",
        result = "rejected",
        reason = "unsigned_v2"
    );
}

/// Record a MAVLink v1 frame rejected because the codec was configured
/// to disallow the pre-signing wire format.
///
/// Paired with [`mavlink_unsigned_rejected`] so a SIEM can distinguish
/// "sender failed to sign v2" from "sender is speaking the unsigned
/// legacy protocol" — the operational responses differ (firmware fix
/// vs. dataplane opt-in). Both events fire at most once per frame, not
/// once per packet, so a hostile link cannot amplify them into a log
/// DoS: rejection discards the magic byte and the session layer will
/// close the link after a small number of errors.
///
/// Sanitization: `peer` is sanitized at the audit boundary.
pub fn mavlink_v1_rejected(peer: &str) {
    let peer = s(peer);
    audit!(
        "mavlink.v1_rejected",
        peer = %peer,
        action = "frame_decode",
        result = "rejected",
        reason = "v1_not_allowed"
    );
}

/// Record a MAVLink HEARTBEAT (`MSG_ID = 0`) frame received and decoded
/// at the framing layer.
///
/// Emitted by the MAVLink frame decoder in `rustgate-mavlink` whenever a
/// v1 or v2 frame is recognised as a HEARTBEAT and its payload is large
/// enough to surface the autopilot/vehicle-type fields. A typical drone
/// fleet emits HEARTBEATs at 1 Hz, so this event is the wire-level
/// presence ping a SIEM can correlate against "aircraft fell off the
/// network" higher-level signals — distinguishing a real network
/// partition from a payload outage where the aircraft is silent at the
/// MAVLink layer despite a healthy TCP/UDP link.
///
/// `system_id` and `component_id` come from the v1/v2 header (offset 3
/// and 4 in v1, offset 5 and 6 in v2). `autopilot` and `vehicle_type`
/// come from the HEARTBEAT payload (offsets 5 and 4 respectively, after
/// MAVLink's field-size-descending wire reordering — `custom_mode` is
/// the leading u32). The autopilot enum surfaces ArduPilot vs PX4 vs
/// Vector vs other vendors at SIEM correlation time without having to
/// keep a dialect parser online.
///
/// Kept as a plain-text reference rather than a rustdoc intra-doc link
/// because `rustgate-core` deliberately does not depend on
/// `rustgate-mavlink` (the dependency direction is the other way).
pub fn mavlink_heartbeat_received(
    system_id: u8,
    component_id: u8,
    autopilot: u8,
    vehicle_type: u8,
) {
    audit!(
        "mavlink.heartbeat_received",
        system_id = system_id,
        component_id = component_id,
        autopilot = autopilot,
        vehicle_type = vehicle_type,
        action = "frame_decode",
        result = "received"
    );
}

/// Record an MQTT will message published on behalf of a disconnecting
/// client whose connection ended ungracefully (TLS error, keep-alive
/// timeout, write-loop early exit, abrupt TCP close — anything that is
/// NOT a clean DISCONNECT). Fires AFTER the `Will { topic, group }`
/// payload has been routed via `Router::route_for_egress`, regardless
/// of whether the router accepted or dropped the message — the audit
/// records the broker's decision to fire the will, not the eventual
/// delivery outcome.
///
/// Wired by `publish_will_message` in `rustgate_mqtt` so a SIEM can
/// correlate ungraceful disconnects with the will-publish that
/// followed them. The pairing matters operationally because a will
/// publish can carry presence-loss semantics (a tactical client
/// dropping off the network) that downstream subscribers act on; the
/// SIEM trail records exactly when the broker took that action and on
/// which group, regardless of who eventually saw the message.
///
/// `cn` is the disconnecting client's CN (hashed via `hash_cn` at the
/// call site for PII safety).
///
/// Sanitization: `cn`, `topic`, and `group` are sanitized at the audit
/// boundary; the call site MAY pre-sanitize but is no longer required
/// to. The pre-existing call-site `sanitize_for_log` invocations remain
/// safe because [`sanitize_for_log`] is idempotent — running it twice
/// produces the same string as running it once.
pub fn mqtt_will_published(cn: &str, topic: &str, group: &str, retain: bool) {
    let cn = s(cn);
    let topic = s(topic);
    let group = s(group);
    audit!(
        "mqtt.will_published",
        cn = %cn,
        topic = %topic,
        group = %group,
        retain = retain,
        action = "will_publish",
        result = "fired"
    );
}

/// Record that a NATS-bridged message was dispatched to the poison-message
/// dead-letter queue (DLQ).
///
/// Emitted by `rustgate_nats::NatsSubscriber` whenever a JetStream message
/// fires one of the four local-drop paths (`oversized`, `unparseable`,
/// `unknown-position`, `invalid-identity`) that would otherwise let the
/// pull consumer redeliver the same poison payload indefinitely. The
/// audit fires regardless of whether the optional DLQ subject is wired
/// — the security record is the audit trail; the DLQ subject is the
/// forensic-payload sink.
///
/// `subject` is the original live-stream subject the poison message
/// arrived on (e.g. `"points.ALPHA"`). `msg_id` is the JetStream stream
/// sequence rendered as a decimal string when available, or the literal
/// `"unknown"` when `msg.info()` failed (the audit must still fire so
/// SIEM alerting on `nats.poison_dlq` is not gated by JetStream
/// availability). `reason` is the short slug from the four drop paths.
/// `attempts` is the JetStream delivery attempt count for this stream
/// sequence — the value of `info.delivered` at the moment the
/// subscriber gave up. A persistently-failing message reaches this
/// emission once per attempt, so SIEM rules can rate-limit on the
/// `(subject, msg_id)` pair if the alerting source is the audit log
/// rather than the DLQ subject itself.
///
/// **Sub-item 3 of #883.** Closes the poison-message redelivery gap
/// called out in the issue: pre-this-event the subscriber silently
/// ACKed the four drop paths with no audit record, so a SIEM operator
/// had no way to distinguish "consumer is healthy" from "consumer is
/// burning a poison message every redelivery interval". The new event
/// gives operators a structured signal that survives even when the
/// optional DLQ subject is unset.
///
/// Sanitization: every `&str` field crosses the audit boundary via
/// [`sanitize_for_log`] so an attacker who can publish to the live
/// stream cannot forge a log line through the original subject or a
/// downstream-controlled reason slug. `attempts` is a numeric field
/// and bypasses sanitization.
pub fn nats_poison_message_dlq(subject: &str, msg_id: &str, reason: &str, attempts: u32) {
    let subject = s(subject);
    let msg_id = s(msg_id);
    let reason = s(reason);
    audit!(
        "nats.poison_dlq",
        subject = %subject,
        msg_id = %msg_id,
        reason = %reason,
        attempts = attempts,
        action = "dead_letter",
        result = "moved"
    );
}

/// Record that an encrypted-archive `rustgate_archive::encrypted::KeyRing` was loaded
/// with an active key whose configured `not_after` is within the rotation
/// window — the operator must rotate before the key expires or new-write
/// admission will fail closed.
///
/// Emitted once per `KeyRing::from_bytes` call when the active key has a
/// `key_expirations` entry whose remaining time is `<= 14 days`. Because
/// every server start (and SIGHUP-driven hot reload, where applicable)
/// re-emits the event, dashboards and SIEM rules see a steady reminder
/// until the operator rotates — analogous to the `cert_rotation_*` family
/// for mTLS certificates.
///
/// Rationale for emitting at load rather than on first use: encrypted
/// archives are typically opened lazily (the audit log archive is opened
/// on the first chain-write, the store-and-forward queue on the first
/// drained message). A load-time emission gives operators a deterministic
/// signal at startup that they will need to rotate, even before any
/// archive write happens.
///
/// `kid` is the active key id; `days_remaining` is `(not_after - now) /
/// 86_400`, rounded down. A key whose `not_after` is already in the past
/// is reported with `days_remaining = 0` — but in that case the actual
/// admission gate (`rustgate_archive::encrypted::KeyRing::active_key_expired_at`)
/// will refuse new writes with `rustgate_archive::encrypted::EncryptError::ActiveKeyExpired`
/// regardless of whether anyone listens for this audit event.
///
/// Sanitization: `kid` is sanitized at the audit boundary.
pub fn archive_key_rotation_due(kid: &str, days_remaining: i64) {
    let kid = s(kid);
    audit!(
        "archive.key_rotation_due",
        kid = %kid,
        days_remaining = days_remaining,
        action = "rotate_key",
        result = "due"
    );
}

/// Record a completed archive-rotation pass that purged at least one
/// segment (F-69).
///
/// Emitted by `rustgate_archive::archive_rotation` after a rotation pass
/// deletes expired or over-cap archive segments. A pass that deletes
/// nothing is normal operational flow and stays on the `tracing` path;
/// this event marks the security-relevant state transition — archived
/// data was removed under the retention policy — so the compliance trail
/// can prove retention enforcement actually ran, and a SIEM can alert on
/// the *absence* of the heartbeat if rotation silently stalls.
///
/// `bytes_after` is the on-disk archive size after the pass;
/// `files_deleted` is the number of segments purged.
pub fn archive_rotation_completed(bytes_after: u64, files_deleted: u64) {
    audit!(
        "archive.rotation_completed",
        bytes_after = bytes_after,
        files_deleted = files_deleted,
        action = "rotate_archive",
        result = "completed"
    );
}

// ── Admin / lifecycle audit events ──────────────────────────────────

/// Record an operator-initiated graceful drain.
///
/// Emitted by the management API when `POST /api/drain` fires the
/// shared shutdown `Notify`, and reserved for any future surface
/// (e.g. a SIGUSR2 handler) that triggers the same drain path. The
/// `source` field discriminates the origin so SIEM and dashboards can
/// attribute API-initiated drains separately from SIGTERM-initiated
/// ones — pre-this-event the only signal was the SubsystemHandle log
/// line, which collapsed both surfaces into one indistinguishable
/// stream during a Kubernetes rolling upgrade.
///
/// `source` is a short token like `"api"` for the management endpoint
/// or `"signal"` for a SIGTERM-equivalent path; SIEM rules key on this
/// to gate alerting (an unexpected `"api"` drain at 03:00 is suspicious
/// in a way a `"signal"` drain during a planned canary rollout is not).
///
/// Sanitization: `source` is sanitized at the audit boundary. Closes
/// `#791`.
pub fn admin_drain_triggered(source: &str) {
    let source = s(source);
    audit!(
        "admin.drain_triggered",
        source = %source,
        action = "drain",
        result = "initiated"
    );
}

/// Record a successful management REST API access.
///
/// Emitted by the `/api/v1/*` read endpoints (refs #902) once
/// authentication succeeds and the response payload is computed.
/// `endpoint` is the operator-facing path (`"/api/v1/crl"`,
/// `"/api/v1/dedup/stats"`); `identity` is the caller's authenticated
/// principal — currently the literal `"bearer"` because the metrics
/// HTTP server fronting the management API uses bearer-token auth, not
/// mTLS, so there is no client CN to record. The field is retained as a
/// parameter so a future mTLS-fronted variant can populate it without a
/// breaking change to the audit shape.
///
/// Fires only on the success path; bearer-token failures are accounted
/// in the standard 401 response and do NOT emit this event (callers
/// can distinguish "operator hit the endpoint" from "someone tried to
/// brute-force it" by absence-vs-presence in the audit trail).
///
/// Sanitization: both `endpoint` and `identity` are sanitized at the
/// audit boundary via [`sanitize_for_log`]. Refs #902.
pub fn mgmt_api_accessed(endpoint: &str, identity: &str) {
    let endpoint = s(endpoint);
    let identity = s(identity);
    audit!(
        "mgmt.api_accessed",
        endpoint = %endpoint,
        identity = %identity,
        action = "access",
        result = "success"
    );
}

/// Record an operator-driven force-disconnect of an active client.
///
/// Emitted when `POST /api/v1/clients/{cn}/disconnect` (refs #902) closes
/// one or more session writer channels for the targeted CN. `cn` is the
/// disconnect target (echoed from the URL path), `by_operator` identifies
/// the principal who issued the API call (currently the literal
/// `"bearer"` because the metrics HTTP server fronting the management
/// API uses bearer-token auth, not mTLS, so there is no caller CN to
/// record), and `sessions_closed` is the number of session handles whose
/// outbound channels were signalled to drain. The event fires regardless
/// of `sessions_closed` value — a `0` count is a normal, not-exceptional
/// state for this endpoint and is part of the forensic trail (operator
/// scripted a batch disconnect with stale CN list).
///
/// Pairs with [`client_disconnected`] for full lifecycle coverage: the
/// session task itself emits `client.disconnected` on its exit path
/// (driven by the writer-channel drop forced here), so a SIEM can join
/// the operator action with the eventual session teardown via the `cn`
/// field.
///
/// Sanitization: `cn` and `by_operator` are sanitized at the audit
/// boundary via [`sanitize_for_log`]. Refs #902.
pub fn client_force_disconnected(cn: &str, by_operator: &str, sessions_closed: u64) {
    let cn = s(cn);
    let by_operator = s(by_operator);
    audit!(
        "client.force_disconnected",
        cn = %cn,
        by_operator = %by_operator,
        sessions_closed = sessions_closed,
        action = "force_disconnect",
        result = "success"
    );
}

// ── Hardware-rooted identity lifecycle (refs #856) ──────────────────

/// Record a successful initialization of a hardware-rooted identity
/// backend. Fires once per
/// `rustgate_transport::hw_identity::HardwareIdentity` provider that
/// the server wires into the TLS listener — typically at startup, but
/// also after a hot-reload that swaps the active backend. `backend` is
/// a small fixed-vocabulary slug identifying the implementation
/// (`"pkcs11-stub"` for the reference software-backed stub; future
/// drivers will add `"pkcs11"`, `"tpm2"`, `"yubikey"`).
///
/// The event documents that the server's identity key now lives behind
/// a hardware module; SIEM rules can alert on the absence of this
/// event in deployments that mandate hardware-rooted identity.
///
/// Sanitization: `backend` is sanitized at the audit boundary even
/// though every in-tree caller passes a static slug — a future
/// configuration-driven driver name could be operator-supplied, and
/// the boundary discipline is uniform across the audit module.
/// Refs #856.
pub fn hw_identity_loaded(backend: &str) {
    let backend = s(backend);
    audit!(
        "hw_identity.loaded",
        backend = %backend,
        action = "load",
        result = "success"
    );
}

/// Record a hardware-identity backend reporting unavailable at the
/// moment a TLS handshake (or other identity-consuming operation)
/// requested a signature. Fires when
/// `HardwareIdentity::is_available`
/// returns `false` — for example, a token has been unplugged, a PIN
/// has not been entered, or the workload-API socket has dropped.
///
/// This is the fail-closed audit boundary: when the backend is
/// unavailable, the listener refuses to complete the handshake and
/// emits this record so a SIEM can alert on the gap rather than
/// silently fall back to a software key. `backend` is the slug from
/// [`hw_identity_loaded`]; `reason` is a free-form operator-readable
/// string explaining why the backend is unavailable.
///
/// Sanitization: `backend` and `reason` are sanitized at the audit
/// boundary. Refs #856.
pub fn hw_identity_unavailable(backend: &str, reason: &str) {
    let backend = s(backend);
    let reason = s(reason);
    audit!(
        "hw_identity.unavailable",
        backend = %backend,
        reason = %reason,
        action = "sign",
        result = "rejected"
    );
}

/// Record a hardware-identity signing failure. Fires when the backend
/// was nominally available (`is_available` returned `true`) but the
/// underlying sign operation returned an error — e.g. the token
/// rejected the request, the PIN was wrong, or the driver returned an
/// I/O error. Distinct from [`hw_identity_unavailable`] so SIEM rules
/// can distinguish "token not present" from "token present but
/// rejected the operation".
///
/// `backend` is the slug from [`hw_identity_loaded`]; `reason` is a
/// free-form operator-readable string describing the failure.
///
/// Sanitization: `backend` and `reason` are sanitized at the audit
/// boundary. Refs #856.
pub fn hw_identity_sign_failed(backend: &str, reason: &str) {
    let backend = s(backend);
    let reason = s(reason);
    audit!(
        "hw_identity.sign_failed",
        backend = %backend,
        reason = %reason,
        action = "sign",
        result = "failure"
    );
}

// ── JWKS refresh lifecycle (refs #952) ──────────────────────────────

/// Record a successful JWKS refresh from a remote endpoint.
///
/// Emitted by the federation JWKS client after every successful HTTP
/// fetch of `<url>/.well-known/jwks.json` (or the operator-configured
/// path) where the response parses cleanly into a key set. `key_count`
/// is the number of asymmetric public keys advertised in the response
/// after filtering — HS256 entries that the client refused to load
/// because `allow_hs256: false` are NOT counted, by design.
///
/// Pairs with [`jwks_refresh_failed`] for full lifecycle coverage of
/// the refresh loop. SIEM rules can alert on a sustained absence of
/// `jwks.refresh_success` events for a given URL even when the failure
/// stream is silent (network partition).
///
/// Sanitization: `url` is sanitized at the audit boundary.
pub fn jwks_refresh_success(url: &str, key_count: usize) {
    let url = s(url);
    audit!(
        "jwks.refresh_success",
        url = %url,
        key_count = key_count,
        action = "refresh",
        result = "success"
    );
}

/// Record a failed JWKS refresh from a remote endpoint.
///
/// Emitted by the federation JWKS client when an HTTP fetch fails
/// (network error, DNS failure, TLS handshake error), the server returns
/// a non-2xx status, or the response body cannot be parsed as a JWKS
/// document. The cached keyset is preserved on failure (fail-closed
/// posture per #952), so `jwks.refresh_failed` is a degradation signal
/// rather than an availability one — verifiers continue to validate
/// tokens against the last good snapshot.
///
/// Sanitization: `url` and `reason` are sanitized at the audit
/// boundary.
pub fn jwks_refresh_failed(url: &str, reason: &str) {
    let url = s(url);
    let reason = s(reason);
    audit!(
        "jwks.refresh_failed",
        url = %url,
        reason = %reason,
        action = "refresh",
        result = "failure"
    );
}

/// Record a key being added to the active JWKS verifier registry.
///
/// Emitted once per `kid` newly observed in a JWKS response and
/// successfully registered with the `JwtAuthority` verifier set.
/// The companion [`jwks_key_removed`] event fires when a previously
/// registered `kid` disappears from the JWKS response and is dropped
/// from the verifier set.
///
/// `alg` is the JOSE algorithm string (`"ES256"`, `"EdDSA"`, or
/// `"HS256"` when `allow_hs256: true`).
///
/// Sanitization: `url`, `kid`, and `alg` are sanitized at the audit
/// boundary.
pub fn jwks_key_added(url: &str, kid: &str, alg: &str) {
    let url = s(url);
    let kid = s(kid);
    let alg = s(alg);
    audit!(
        "jwks.key_added",
        url = %url,
        kid = %kid,
        alg = %alg,
        action = "add_key",
        result = "success"
    );
}

/// Record a key being removed from the active JWKS verifier registry.
///
/// Emitted when a previously registered `kid` is no longer advertised
/// in the JWKS response and the federation JWKS client removes it from
/// the verifier set. After removal, JWTs carrying this `kid` will
/// fail verification with `JwtError::UnknownKid`.
///
/// Removal is gated on the JWKS response itself being valid — a 5xx
/// or network failure does NOT trigger key removal (fail-closed
/// posture per #952), so this event always corresponds to an
/// authoritative absence in the upstream key server.
///
/// Sanitization: `url` and `kid` are sanitized at the audit boundary.
pub fn jwks_key_removed(url: &str, kid: &str) {
    let url = s(url);
    let kid = s(kid);
    audit!(
        "jwks.key_removed",
        url = %url,
        kid = %kid,
        action = "remove_key",
        result = "success"
    );
}

/// Record a JWKS `kid` switching to a different trusted key.
///
/// Emitted by the federation JWKS client when the upstream JWKS keeps a
/// `kid` it already trusted but advertises a different key under it,
/// and the new key has passed the same pending window a new `kid` must
/// pass. From this event on, JWTs with this `kid` verify against the
/// new key only. A key change rolled back before the window elapses
/// never emits it.
///
/// Sanitization: `url` and `kid` are sanitized at the audit boundary.
pub fn jwks_key_replaced(url: &str, kid: &str) {
    let url = s(url);
    let kid = s(kid);
    audit!(
        "jwks.key_replaced",
        url = %url,
        kid = %kid,
        action = "replace_key",
        result = "success"
    );
}

/// Record a JWT that successfully verified against a `kid` whose
/// rotation-state has been demoted to **Retiring** by the JWKS rotation-
/// window state machine (closes #952).
///
/// A retiring `kid` is one the upstream JWKS no longer advertises but
/// which our local verifier registry still honours for the configured
/// grace window so that JWTs minted just before the upstream removal do
/// not transiently fail verification. SIEM operators key on this event
/// to spot peers that are still using a soon-to-be-removed key — every
/// emission is a hint that the issuing peer has not yet rotated, so a
/// dashboard summing `retiring_for_seconds` over a moving window
/// reveals which peers will start failing once `retiring_window`
/// elapses. Pairs with `jwks.key_added` / `jwks.key_removed` for the
/// full lifecycle picture.
///
/// `retiring_for_seconds` is the wall-time elapsed since the kid was
/// demoted from Active to Retiring. The field is numeric so SIEM rules
/// can do `retiring_for_seconds > <half-grace-window>` comparisons
/// without parsing.
///
/// Sanitization: `kid` is sanitized at the audit boundary per the
/// workspace audit-boundary discipline (#1197 / #1220) — an attacker-
/// controlled `kid` (e.g. a rogue peer minting a token with embedded
/// CR/LF in its `kid` header) cannot log-forge a fake retiring-key
/// record.
pub fn jwt_using_retiring_kid(kid: &str, retiring_for_seconds: u64) {
    let kid = s(kid);
    audit!(
        "jwt.using_retiring_kid",
        kid = %kid,
        retiring_for_seconds = retiring_for_seconds,
        action = "verify",
        result = "warning"
    );
}

/// Record a per-recipient delivery confirmation for chain-of-custody
/// audit trails (closes #854).
///
/// Emitted by the router after every successful per-recipient
/// `try_send` when the operator has explicitly opted in via the
/// `--audit-delivery` CLI flag. The event is high-volume in busy
/// deployments — a single broadcast to N subscribers produces N
/// records — so the wiring is gated and disabled by default.
///
/// `source_cn` is the sending client's CN; `dest_cn` is the recipient's
/// CN (raw, not hashed: per #1207 / #1221, audit fields use raw CNs for
/// forensic chain-of-custody, while access logs use `hash_cn` for
/// cardinality-bounded operational logs). `msg_uid` is the CoT
/// `uid="..."` attribute scraped from the payload; pass an empty string
/// when the payload is not CoT-shaped or no uid is present. `msg_type`
/// is the `Display` form of [`crate::message::MessageType`] (e.g.
/// `"position"`, `"chat"`, `"alert"`). `group` is the destination group
/// name on group / multicast fan-out, or a small fixed-vocabulary tag
/// (`"direct"`, `"broadcast"`) for non-group destinations so SIEM
/// correlation queries do not have to special-case the absent-group
/// shape.
///
/// `entity_kind` is the closed-vocabulary
/// [`crate::entity::EntityKind::as_str`] tag (e.g. `"aircraft"`,
/// `"ground"`, `"unknown"`) when the router was able to decode the
/// payload into an [`crate::entity::Entity`] via the registered
/// codec for `metadata.source_protocol`. Pass `None` for two cases:
/// the operator has not registered a codec for the protocol, OR the
/// codec rejected the payload as malformed. The field is rendered as
/// `entity_kind=Some("aircraft")` / `entity_kind=None` in the audit
/// record so SIEM rules can correlate kind to delivery without having
/// to re-parse the payload. Closes #847 — the umbrella Entity Model
/// Abstraction Layer extension to the chain-of-custody audit shape.
///
/// Sanitization: every `&str` field is sanitized at the audit boundary
/// per the workspace audit-boundary discipline (#1197 / #1220). Callers
/// MAY still wrap on their side — `sanitize_for_log` is idempotent —
/// but they no longer NEED to.
pub fn message_delivered(
    source_cn: &str,
    dest_cn: &str,
    msg_uid: &str,
    msg_type: &str,
    group: &str,
    entity_kind: Option<&str>,
    trace_id: Option<&str>,
) {
    let source_cn = s(source_cn);
    let dest_cn = s(dest_cn);
    let msg_uid = s(msg_uid);
    let msg_type = s(msg_type);
    let group = s(group);
    // `entity_kind` is `Option<&str>` so an absent codec / failed decode
    // renders as `None` rather than empty string. `trace_id` (PR-C of
    // #852) is the 32-char lowercase hex render of `TraceContext::
    // trace_id_hex` when the routed message carried a W3C trace context
    // inbound; `None` otherwise — used for cross-service SIEM joins.
    audit!(
        "message.delivered",
        source = %source_cn,
        dest = %dest_cn,
        uid = %msg_uid,
        msg_type = %msg_type,
        group = %group,
        entity_kind = ?entity_kind,
        trace_id = ?trace_id,
        action = "deliver",
        result = "success"
    );
}

/// Record a per-recipient delivery drop for chain-of-custody audit
/// trails (closes #854).
///
/// Emitted by the router after a per-recipient `try_send` fails (channel
/// full, channel closed, or no live session and no store-and-forward
/// queue) when the operator has explicitly opted in via the
/// `--audit-delivery` CLI flag. The companion to [`message_delivered`]:
/// SIEM correlation across the two events answers "did every classified
/// message intended for recipient X land on the wire, and if not, why?"
///
/// `reason` is one of the small fixed-vocabulary labels the router's
/// `OnDropped` callback already uses — `"backpressure"` (channel full
/// or closed), `"no_subscribers"` (recipient is offline and no
/// store-forward queue is configured), `"acl_denied"`, `"authz_denied"`,
/// `"obligation_failed"` — so dashboards and audit queries share a
/// vocabulary.
///
/// Sanitization: every `&str` field is sanitized at the audit boundary
/// per the workspace audit-boundary discipline (#1197 / #1220).
pub fn message_dropped(source_cn: &str, dest_cn: &str, msg_uid: &str, reason: &str) {
    let source_cn = s(source_cn);
    let dest_cn = s(dest_cn);
    let msg_uid = s(msg_uid);
    let reason = s(reason);
    audit!(
        "message.dropped",
        source = %source_cn,
        dest = %dest_cn,
        uid = %msg_uid,
        reason = %reason,
        action = "deliver",
        result = "dropped"
    );
}

/// Record that the UDP-multicast input listener joined a group.
///
/// Emitted by `rustgate_transport::udp_multicast` once per configured
/// `(group, port)` after `tokio::net::UdpSocket::join_multicast_v4`
/// succeeds. Operators can grep for this event to confirm the server is
/// participating in tactical-mesh SA traffic, and a SIEM rule can flag
/// an absence of the event at startup as a misconfiguration (the join
/// can fail silently if the kernel refuses the request — e.g. when the
/// configured interface lacks an IPv4 address). Closes #861.
///
/// `group` is the dotted-quad multicast address with port (e.g.
/// `"239.2.3.1:6969"`); `interface` is the bind interface as configured
/// by `--udp-multicast-interface` or the literal `"0.0.0.0"` for
/// "all interfaces". Both `&str` arguments are sanitized at the audit
/// boundary so an operator-supplied interface name cannot forge a log
/// line via embedded control characters.
pub fn udp_multicast_joined(group: &str, interface: &str) {
    let group = s(group);
    let interface = s(interface);
    audit!(
        "udp_multicast.joined",
        group = %group,
        interface = %interface,
        action = "join",
        result = "success"
    );
}

/// Record that a routed CoT message was re-published to the configured
/// UDP multicast group.
///
/// Emitted by `rustgate_transport::udp_multicast` once per outbound
/// datagram on the optional rebroadcast path
/// (`--udp-multicast-rebroadcast`). The audit gives operators a
/// per-message trail of egress decisions distinct from the inbound-
/// listener's `udp_multicast.joined` and from the per-message access
/// log: SIEM rules monitoring exfil over multicast can correlate the
/// `msg_uid` against the upstream `client.connected` event. Closes
/// #861.
///
/// `group` is the dotted-quad multicast address with port; `msg_uid`
/// is the CoT `uid="…"` attribute extracted from the payload (or empty
/// for non-CoT shaped payloads, which the rebroadcast path does not
/// emit but the field is sanitized anyway for defense in depth). Both
/// fields cross the audit boundary via [`sanitize_for_log`].
pub fn udp_multicast_publish(group: &str, msg_uid: &str) {
    let group = s(group);
    let msg_uid = s(msg_uid);
    audit!(
        "udp_multicast.publish",
        group = %group,
        uid = %msg_uid,
        action = "publish",
        result = "success"
    );
}

/// Record that a federation peer sent a malformed W3C `traceparent`
/// header on an inbound gRPC RPC.
///
/// Emitted by the V2 federation server when a remote peer attaches a
/// `traceparent` metadata entry that fails strict parsing (non-version
/// `00`, wrong length, non-hex, all-zero trace or span IDs, or a
/// `tracestate` companion exceeding 512 bytes per RFC). The RPC itself
/// still completes — propagation is best-effort and a malformed header
/// is treated as "no parent" rather than a transport error — but the
/// audit event captures the rejection so SIEM operators can flag peers
/// that are emitting non-conforming trace metadata. PR-B of issue #852.
///
/// `peer_cn` is the connecting peer's CN extracted from the mTLS
/// client certificate; `reason` is the `Display` form of the
/// `ParseTraceparentError` variant. Both fields cross the audit
/// boundary via [`sanitize_for_log`].
pub fn federation_traceparent_invalid(peer_cn: &str, reason: &str) {
    let peer_cn = s(peer_cn);
    let reason = s(reason);
    audit!(
        "federation.traceparent_invalid",
        peer = %peer_cn,
        reason = %reason,
        action = "trace_propagation",
        result = "rejected"
    );
}

/// Record an egress denial caused by a recipient's clearance failing
/// to dominate the message's classification marking.
///
/// Fires from the per-recipient receive-PEP path inside the router
/// when the source message carries a `Metadata.classification` and
/// the recipient's per-group policy denies release. Refs #849 item 4.
///
/// Sanitization: `source_cn`, `dest_cn`, `msg_uid`, `marking`, and
/// `group` are all sanitized at the audit boundary. Callers may pass
/// raw CN/UID strings without pre-sanitization.
pub fn classification_denied(
    source_cn: &str,
    dest_cn: &str,
    msg_uid: &str,
    marking: &str,
    group: &str,
) {
    let source = s(source_cn);
    let dest = s(dest_cn);
    let uid = s(msg_uid);
    let marking = s(marking);
    let group = s(group);
    audit!(
        "classification.denied",
        source = %source,
        dest = %dest,
        uid = %uid,
        marking = %marking,
        group = %group,
        action = "egress",
        result = "denied"
    );
}

/// Record an inbound rejection because the message lacked a CAPCO
/// classification marking under `--require-classification-marking`.
///
/// Fires from the listener-level enforcement path when an operator has
/// opted into mandatory marking but the inbound envelope's
/// `Metadata.classification` is `None`. Refs #849 item 4.
///
/// Sanitization: every string field is sanitized at the audit boundary.
pub fn missing_classification_marking(source_cn: &str, msg_uid: &str, source_protocol: &str) {
    let source = s(source_cn);
    let uid = s(msg_uid);
    let protocol = s(source_protocol);
    audit!(
        "classification.missing",
        source = %source,
        uid = %uid,
        protocol = %protocol,
        action = "ingress",
        result = "rejected"
    );
}

/// Record a mesh routing entry being added.
///
/// Emitted when a new route to a destination is learned via a neighbor's
/// route advertisement. `metric` is the distance-vector cost (hop count
/// from this node).
pub fn mesh_route_added(destination: &PeerId, next_hop: &PeerId, metric: u32) {
    audit!(
        "mesh.route_added",
        destination = %destination,
        next_hop = %next_hop,
        metric = metric,
        action = "route_update",
        result = "added"
    );
}

/// Record a mesh routing entry being removed.
///
/// Emitted when a route is withdrawn (neighbor disappears, peer removed,
/// or stale route is pruned).
///
/// Sanitization: `reason` is sanitized at the audit boundary.
pub fn mesh_route_removed(destination: &PeerId, reason: &str) {
    let reason = s(reason);
    audit!(
        "mesh.route_removed",
        destination = %destination,
        reason = %reason,
        action = "route_update",
        result = "removed"
    );
}

/// Record a mesh routing entry being updated to a better next hop or metric.
pub fn mesh_route_updated(
    destination: &PeerId,
    next_hop: &PeerId,
    old_metric: u32,
    new_metric: u32,
) {
    audit!(
        "mesh.route_updated",
        destination = %destination,
        next_hop = %next_hop,
        old_metric = old_metric,
        new_metric = new_metric,
        action = "route_update",
        result = "updated"
    );
}

/// Record a successful mesh forward to the next hop.
pub fn mesh_forwarded(destination: &PeerId, next_hop: &PeerId, hops: u32) {
    audit!(
        "mesh.forwarded",
        destination = %destination,
        next_hop = %next_hop,
        hops = hops,
        action = "forward",
        result = "success"
    );
}

/// Record a mesh loop detection event — message dropped because our peer
/// id was already present in the provenance chain.
pub fn mesh_loop_detected(destination: &PeerId, hops: u32) {
    audit!(
        "mesh.loop_detected",
        destination = %destination,
        hops = hops,
        action = "forward",
        result = "dropped"
    );
}

/// Record a mesh TTL exhaustion event — message dropped because hop
/// count exceeded the configured maximum.
pub fn mesh_ttl_expired(destination: &PeerId, hops: u32, max_hops: u32) {
    audit!(
        "mesh.ttl_expired",
        destination = %destination,
        hops = hops,
        max_hops = max_hops,
        action = "forward",
        result = "dropped"
    );
}

/// Record a mesh forwarding drop because no route exists to the destination.
pub fn mesh_no_route_to_destination(destination: &PeerId) {
    audit!(
        "mesh.no_route_to_destination",
        destination = %destination,
        action = "forward",
        result = "dropped"
    );
}

/// Record that the per-tenant Prometheus metric label cardinality cap
/// has been exceeded.
///
/// Closes #859. When more than [`crate::constants::MAX_TENANT_LABELS`]
/// distinct `tenant_id` strings have appeared on a `*_by_tenant`
/// metric in this process, every subsequent tenant collapses to the
/// reserved [`crate::constants::TENANT_OVERFLOW_LABEL`] bucket and a
/// single audit event is emitted naming the offending metric and the
/// total distinct-tenant count observed so far.
///
/// `metric` identifies the Prometheus metric name (e.g.
/// `"rustgate_router_fanout_by_tenant_total"`) and `distinct_tenants`
/// is the count at the moment the cap was first exceeded.
///
/// Sanitization: `metric` is sanitized at the audit boundary; the
/// counter is a numeric and bypasses sanitization.
pub fn tenant_isolation_label_overflow(metric: &str, distinct_tenants: usize) {
    let metric = s(metric);
    audit!(
        "tenant.isolation_label_overflow",
        metric = %metric,
        distinct_tenants = distinct_tenants,
        action = "metric_label_emit",
        result = "overflow_to_reserved_label"
    );
}

/// Record a configuration rejection caused by air-gap mode.
///
/// Emitted when an operator configures an external endpoint (HTTP
/// target URL, OTEL exporter, OCSP responder, peer-discovery endpoint)
/// whose host is not classified as private by
/// [`crate::air_gap::is_private_host`] while
/// [`crate::air_gap::AirGapConfig::enabled`] is set. The affected
/// subsystem refuses to start; the rest of the server is unaffected.
///
/// Sanitization: `subsystem`, `endpoint`, and `reason` are sanitized at
/// the audit boundary. `endpoint` is masked through
/// [`crate::masking::mask_credential`] in case the operator embedded
/// credentials in the URL — only the first two characters of the
/// pre-host scheme prefix survive, which is sufficient for forensic
/// correlation without leaking the bearer-style secret. (Plain
/// host:port endpoints with no credentials remain readable; the
/// masking is destructive only when the endpoint actually contained
/// credentials.)
pub fn air_gap_violation(subsystem: &str, endpoint: &str, reason: &str) {
    let subsystem = s(subsystem);
    let endpoint = s(endpoint);
    let reason = s(reason);
    audit!(
        "air_gap.violation",
        subsystem = %subsystem,
        endpoint = %endpoint,
        reason = %reason,
        action = "load_external_endpoint",
        result = "rejected"
    );
}

/// Record the SIEM forwarder connecting to its collector.
///
/// Sanitization: `endpoint` is sanitized at the audit boundary.
pub fn siem_connected(endpoint: &str) {
    let endpoint = s(endpoint);
    audit!(
        "siem.connected",
        endpoint = %endpoint,
        action = "connect",
        result = "success"
    );
}

/// Record the SIEM forwarder losing its collector connection. Audit
/// events emitted until it reconnects queue up to the configured limit
/// and are dropped beyond it.
///
/// Sanitization: `endpoint` and `error` are sanitized at the audit
/// boundary.
pub fn siem_disconnected(endpoint: &str, error: &str) {
    let endpoint = s(endpoint);
    let error = s(error);
    audit!(
        "siem.disconnected",
        endpoint = %endpoint,
        error = %error,
        action = "connect",
        result = "failure"
    );
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    fn v4_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 12345)
    }

    fn v6_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9443)
    }

    #[test]
    fn test_client_connected() {
        client_connected("alpha-cn", v4_addr(), "sha256:abc123def456", 1);
        client_connected("", v6_addr(), "", 42);
        client_connected("cn/with-special.chars", v4_addr(), &"f".repeat(128), 0);
    }

    #[test]
    fn test_client_disconnected() {
        client_disconnected("alpha-cn", 1);
        client_disconnected("", 42);
    }

    #[test]
    fn test_connection_rejected() {
        connection_rejected(v4_addr(), "connection limit reached");
        connection_rejected(v6_addr(), "");
    }

    #[test]
    fn test_tls_accept_error() {
        tls_accept_error(v4_addr(), "handshake timeout");
        tls_accept_error(v6_addr(), "certificate expired");
    }

    #[test]
    fn test_negotiation_success() {
        negotiation_result("bravo-cn", "protobuf", true);
    }

    #[test]
    fn test_negotiation_failure() {
        negotiation_result("bravo-cn", "xml", false);
        negotiation_result("", "unknown", false);
    }

    mod federation {
        use super::*;

        #[test]
        fn test_peer_connected() {
            federation_peer_connected(&PeerId::new("peer-1"), "peer-cn", "inbound");
            federation_peer_connected(&PeerId::new("peer-2"), "remote-server", "outbound");
        }

        #[test]
        fn test_peer_disconnected() {
            federation_peer_disconnected(&PeerId::new("peer-1"), "clean shutdown");
            federation_peer_disconnected(&PeerId::new("peer-1"), "");
        }

        #[test]
        fn test_connect_failed() {
            federation_connect_failed(&PeerId::new("peer-1"), "connection refused");
            federation_connect_failed(&PeerId::new("peer-2"), "tls: certificate verify failed");
        }

        #[test]
        fn test_circuit_tripped() {
            federation_circuit_tripped(&PeerId::new("peer-1"), 1);
            federation_circuit_tripped(&PeerId::new("peer-2"), 5);
        }

        #[test]
        fn test_circuit_recovered() {
            federation_circuit_recovered(&PeerId::new("peer-1"));
            federation_circuit_recovered(&PeerId::new("peer-2"));
        }

        #[test]
        fn test_config_changed() {
            federation_config_changed("api", "create", &PeerId::new("peer-1"));
            federation_config_changed("admin", "delete", &PeerId::new("peer-2"));
            federation_config_changed("api", "update", &PeerId::new("peer-3"));
        }

        #[test]
        fn test_traceparent_invalid() {
            // Smoke-test every documented call shape including the
            // boundary cases (empty CN; CR/LF in either field). The
            // audit boundary's `sanitize_for_log` pass guarantees no
            // raw newline survives into the JSON wire form even when
            // an attacker controls the upstream `traceparent` header
            // and the resulting parser error message.
            federation_traceparent_invalid("peer-1", "wrong field count");
            federation_traceparent_invalid("", "non-hex character");
            federation_traceparent_invalid("peer\r\nINJECT", "field has wrong length");
            federation_traceparent_invalid("peer-2", "tracestate exceeds 512-byte cap");
        }
    }

    mod mesh {
        use super::*;

        #[test]
        fn test_route_added() {
            mesh_route_added(&PeerId::new("dest-1"), &PeerId::new("hop-1"), 1);
            mesh_route_added(&PeerId::new("dest-2"), &PeerId::new("hop-2"), 5);
        }

        #[test]
        fn test_route_removed() {
            mesh_route_removed(&PeerId::new("dest-1"), "neighbor disconnected");
            mesh_route_removed(&PeerId::new("dest-2"), "");
        }

        #[test]
        fn test_route_updated() {
            mesh_route_updated(&PeerId::new("dest-1"), &PeerId::new("hop-1"), 5, 2);
        }

        #[test]
        fn test_forwarded() {
            mesh_forwarded(&PeerId::new("dest-1"), &PeerId::new("hop-1"), 2);
        }

        #[test]
        fn test_loop_detected() {
            mesh_loop_detected(&PeerId::new("dest-1"), 3);
        }

        #[test]
        fn test_ttl_expired() {
            mesh_ttl_expired(&PeerId::new("dest-1"), 8, 8);
        }

        #[test]
        fn test_no_route_to_destination() {
            mesh_no_route_to_destination(&PeerId::new("dest-1"));
        }
    }

    mod tenant {
        use super::*;

        #[test]
        fn test_tenant_isolation_label_overflow_smoke() {
            // Smoke-test the audit emission: covers the typical
            // overflow-on-257th-tenant case and confirms the metric
            // name field is sanitized at the boundary even if the
            // caller forgot to (newlines / control bytes get folded to
            // U+FFFD by `s()`).
            tenant_isolation_label_overflow("rustgate_router_fanout_by_tenant_total", 257);
            tenant_isolation_label_overflow(
                "metric_with\ncontrol\rchars",
                crate::constants::MAX_TENANT_LABELS + 1,
            );
        }
    }

    mod enrollment {
        use super::*;

        #[test]
        fn test_signed() {
            enrollment_signed("admin", "client-uid-123");
            enrollment_signed("user@example.com", "");
        }

        #[test]
        fn test_sign_failed() {
            enrollment_sign_failed("admin", "client-uid-123", "invalid CSR");
            enrollment_sign_failed("", "", "CA not initialized");
        }

        #[test]
        fn test_auth_failed() {
            enrollment_auth_failed("10.0.0.1:12345");
            enrollment_auth_failed("[::1]:443");
        }
    }

    #[test]
    fn test_server_started() {
        server_started("0.0.0.0:4433", "0.1.0");
        server_started("[::]:4433", "0.0.0");
    }

    mod crl {
        use super::*;

        #[test]
        fn test_reload_success() {
            crl_reload_success(3, "/etc/rustgate/crls/revoked.pem");
            crl_reload_success(0, "");
        }

        #[test]
        fn test_reload_failed() {
            crl_reload_failed("/etc/rustgate/crls/revoked.pem", "file not found");
            crl_reload_failed("", "permission denied");
        }

        #[test]
        fn test_fail_closed_engaged_and_cleared() {
            crl_fail_closed_engaged(0);
            crl_fail_closed_engaged(30);
            crl_fail_closed_cleared();
        }
    }

    mod authz_reload_rollback_helper {
        use super::*;

        #[test]
        fn test_authz_reload_rollback() {
            // Smoke: every supported call shape (with and without a
            // previous_policy_id) must render through the audit macro
            // without panicking, mirroring the discipline applied to the
            // sibling `authz_reload_failed` and `authz_reload_success`
            // helpers.
            authz_reload_rollback("parse error", Some("policy-2026-04-25-1"));
            authz_reload_rollback("rule cap exceeded", Some("policy-prev"));
            authz_reload_rollback("read error: file not found", None);
            authz_reload_rollback("", None);
        }
    }

    mod certificate_issued {
        use super::*;

        #[test]
        fn test_enrollment_certificate_issued() {
            enrollment_certificate_issued("admin", "client-uid-123", "A1B2...Y3Z4");
            enrollment_certificate_issued("user@example.com", "", "");
        }
    }

    mod rate_limit {
        use super::*;

        #[test]
        fn test_rate_limit_triggered() {
            rate_limit_triggered("10.0.0.***", "/Marti/api/tls/signClient", 10);
            rate_limit_triggered("[::1]:443", "/api/endpoint", 100);
        }

        #[test]
        fn test_position_replay_rate_limited() {
            // Smoke: a fully-shed replay (zero allowed) and a partial replay
            // (some tokens were available before exhaustion) must both render
            // through the audit macro without panicking. Issue #724.
            position_replay_rate_limited("deadbeefcafe1234", 256, 0);
            position_replay_rate_limited("aabbccddeeff0011", 1024, 17);
        }

        #[test]
        fn test_tenant_throughput_exceeded() {
            // Smoke: the tenant-level aggregate-throughput audit event
            // (issue #883 sub-item 4) renders cleanly across a span of
            // request sizes — a small CoT position update, a 16 MiB
            // file-share blob, and the boundary case where the bucket
            // had exactly zero tokens available.
            tenant_throughput_exceeded("Acme Corp", "TAK-1-1234", 1024, 0);
            tenant_throughput_exceeded("Globex", "FILE-XL-9999", 16 * 1024 * 1024, 512);
            // Adversarial input: a CoT uid carrying CR/LF must round-trip
            // through `s(...)` without forging the audit line.
            tenant_throughput_exceeded("Acme\nCorp", "TAK-\r\n-PWN", 100, 50);
        }
    }

    mod tls_handshake {
        use super::*;

        #[test]
        fn test_tls_handshake_failed() {
            tls_handshake_failed("10.0.0.***:4433", "certificate expired", "verification");
            tls_handshake_failed("192.168.1.***:9443", "timeout", "negotiation");
            tls_handshake_failed("[::1]:443", "unknown CA", "chain_validation");
        }
    }

    mod authz {
        use super::*;

        #[test]
        fn test_authz_classified_delivery() {
            authz_classified_delivery(
                "alice",
                "bob",
                "send",
                "group",
                "team-alpha",
                Some("rule-classified-1"),
                "policy-v1",
            );
            // No rule_id path: the audit helper must tolerate an absent
            // rule identifier (e.g. default-effect allow).
            authz_classified_delivery(
                "alice",
                "bob",
                "receive",
                "direct",
                "bob",
                None,
                "policy-v1",
            );
        }

        #[test]
        fn test_authz_obligation_failed() {
            authz_obligation_failed(
                "alice",
                "MaskPoint",
                OBLIGATION_REASON_MASK_POINT_ATTR_BUDGET_EXCEEDED,
                "dropped",
                "tcp",
                "broadcast",
                "policy-v1",
            );
            authz_obligation_failed(
                "alice",
                "MaskPoint",
                OBLIGATION_REASON_MASK_POINT_NON_XML,
                "forwarded_unmasked",
                "mqtt",
                "direct",
                "policy-v1",
            );
            // Empty `policy_id` is allowed for callers without engine
            // context — closes #772 path-of-least-resistance regression
            // pin so a refactor that introduces a new emission site
            // without engine context cannot silently break the audit
            // boundary's sanitization invariant.
            authz_obligation_failed(
                "alice",
                "MaskPoint",
                OBLIGATION_REASON_MASK_POINT_NON_XML,
                "forwarded_unmasked",
                "mqtt",
                "direct",
                "",
            );
        }

        #[test]
        fn test_authz_obligation_unknown() {
            authz_obligation_unknown("alice", "Quarantine", "tcp", "group", "policy-v1");
            // Empty-everything emission must not panic — this is the
            // pre-#769-rate-limiter "no engine context" callpath that
            // shipped before issue #769; keep covering it.
            authz_obligation_unknown("", "", "", "", "");
        }

        // Issue #775: SIEM dashboards group on the literal `reason`
        // tokens. Pin the strings AND the `MaskError::kind` ⇒ reason
        // mapping so a future refactor cannot silently re-bucket an
        // alerted-on event. Same shape as the
        // [`mask_recovery_tokens_are_stable_strings`] regression guard
        // for the `recovery` vocabulary.
        #[test]
        fn obligation_reason_tokens_are_stable_strings() {
            assert_eq!(OBLIGATION_REASON_MASK_POINT_NON_XML, "mask_point_non_xml");
            assert_eq!(
                OBLIGATION_REASON_MASK_POINT_XML_ERROR,
                "mask_point_xml_error"
            );
            assert_eq!(OBLIGATION_REASON_MASK_POINT_IO_ERROR, "mask_point_io_error");
            assert_eq!(
                OBLIGATION_REASON_MASK_POINT_ATTR_BUDGET_EXCEEDED,
                "mask_point_attr_budget_exceeded"
            );
            assert_eq!(OBLIGATION_REASON_UNKNOWN_VARIANT, "unknown_variant");
        }

        #[test]
        fn obligation_reason_for_mask_error_kind_maps_known_discriminants() {
            // `MaskError::kind()` returns one of three `&'static str`
            // discriminants. Each must round-trip through the helper
            // to the matching `reason` token; a regression that
            // forgot a variant would either fall through to the
            // fallback bucket (asserted in the next test) or — worse
            // — return the wrong token.
            assert_eq!(
                obligation_reason_for_mask_error_kind("xml_parse_error"),
                OBLIGATION_REASON_MASK_POINT_XML_ERROR
            );
            assert_eq!(
                obligation_reason_for_mask_error_kind("io_error"),
                OBLIGATION_REASON_MASK_POINT_IO_ERROR
            );
            assert_eq!(
                obligation_reason_for_mask_error_kind("attr_budget_exceeded"),
                OBLIGATION_REASON_MASK_POINT_ATTR_BUDGET_EXCEEDED
            );
        }

        #[test]
        fn obligation_reason_for_mask_error_kind_falls_back_to_xml_error() {
            // A future `MaskError` variant whose `kind()` discriminant
            // lands here without a companion update to the helper must
            // bucket into the highest-severity token, not silently
            // produce a third unknown reason. Operators are then alerted
            // on the unfamiliar emission via existing `mask_point_xml_error`
            // dashboards rather than missing the event entirely.
            assert_eq!(
                obligation_reason_for_mask_error_kind("future_variant"),
                OBLIGATION_REASON_MASK_POINT_XML_ERROR
            );
            assert_eq!(
                obligation_reason_for_mask_error_kind(""),
                OBLIGATION_REASON_MASK_POINT_XML_ERROR
            );
        }

        // The `recovery` token vocabulary emitted by
        // [`authz_obligation_failed`] for the `MaskPoint` non-XML-intent
        // path is contractual — SIEM dashboards filter on the literal
        // strings, so any rename is a breaking change. Pin the strings
        // and the bucket-decision rules here so a future refactor
        // cannot silently regress one of the three forensic cases.
        #[test]
        fn mask_recovery_tokens_are_stable_strings() {
            assert_eq!(MASK_RECOVERY_FORWARDED_BINARY, "forwarded_binary");
            assert_eq!(MASK_RECOVERY_FORWARDED_UNMASKED, "forwarded_unmasked");
            assert_eq!(MASK_RECOVERY_FORWARDED_UNKNOWN, "forwarded_unknown");
            assert_eq!(MASK_RECOVERY_DROPPED, "dropped");
            // refs #882: forwarded_partial is the 5th variant of the
            // recovery vocabulary. Pin the literal so a refactor that
            // renamed it (e.g. to "partial" or "forwarded_at_level")
            // would silently break SIEM dashboards keyed on the token.
            assert_eq!(MASK_RECOVERY_FORWARDED_PARTIAL, "forwarded_partial");
        }

        #[test]
        fn classify_mask_recovery_buckets_known_binary_protocols_as_forwarded_binary() {
            // MAVLink, TAK protobuf (both spellings — `tak-protobuf` is
            // what `Codec::protocol_id()` returns, `tak_protobuf` is
            // what older config keys used), and ASTERIX are all binary
            // framings that cannot host a CoT `<point>` element. The
            // classifier must route them all to the same bucket.
            assert_eq!(
                classify_mask_recovery_for("mavlink"),
                MASK_RECOVERY_FORWARDED_BINARY
            );
            assert_eq!(
                classify_mask_recovery_for("tak-protobuf"),
                MASK_RECOVERY_FORWARDED_BINARY
            );
            assert_eq!(
                classify_mask_recovery_for("tak_protobuf"),
                MASK_RECOVERY_FORWARDED_BINARY
            );
            assert_eq!(
                classify_mask_recovery_for("asterix"),
                MASK_RECOVERY_FORWARDED_BINARY
            );
        }

        #[test]
        fn classify_mask_recovery_buckets_xml_text_protocols_as_forwarded_unmasked() {
            // `cot` and `xml` are the two source_protocol identifiers
            // a payload-XML producer would stamp. A non-XML payload
            // arriving with one of these labels means the masker was
            // expected to apply but the bytes did not parse — the
            // pre-issue-#742 audit token is preserved here so existing
            // SIEM rules keyed on `forwarded_unmasked` keep firing on
            // exactly this case.
            assert_eq!(
                classify_mask_recovery_for("cot"),
                MASK_RECOVERY_FORWARDED_UNMASKED
            );
            assert_eq!(
                classify_mask_recovery_for("xml"),
                MASK_RECOVERY_FORWARDED_UNMASKED
            );
        }

        #[test]
        fn classify_mask_recovery_buckets_unrecognized_as_forwarded_unknown() {
            // Anything not in the recognised binary or XML lists — a
            // misconfigured upstream, a transport whose identifier this
            // build does not yet recognise, or the empty string —
            // surfaces in the operator-visibility "unknown" bucket so
            // the higher-severity unparseable-XML case stays
            // distinguishable.
            assert_eq!(
                classify_mask_recovery_for("unknown_proto_xyz"),
                MASK_RECOVERY_FORWARDED_UNKNOWN
            );
            assert_eq!(
                classify_mask_recovery_for(""),
                MASK_RECOVERY_FORWARDED_UNKNOWN
            );
            // `tcp` is a transport label, not a wire-format label, so
            // the classifier cannot tell whether the bytes were XML or
            // binary — the unknown bucket is the correct answer.
            assert_eq!(
                classify_mask_recovery_for("tcp"),
                MASK_RECOVERY_FORWARDED_UNKNOWN
            );
        }

        #[test]
        fn forwarded_partial_token_is_distinct_from_other_recovery_tokens() {
            // Refs #882: forwarded_partial is the 5th member of the
            // recovery vocabulary. SIEM dashboards filter on these
            // tokens directly, so two members colliding on a literal
            // would silently re-bucket every event keyed on the
            // collided pair. Pin uniqueness explicitly.
            let tokens = [
                MASK_RECOVERY_FORWARDED_BINARY,
                MASK_RECOVERY_FORWARDED_UNMASKED,
                MASK_RECOVERY_FORWARDED_UNKNOWN,
                MASK_RECOVERY_DROPPED,
                MASK_RECOVERY_FORWARDED_PARTIAL,
            ];
            for (i, a) in tokens.iter().enumerate() {
                for (j, b) in tokens.iter().enumerate() {
                    if i != j {
                        assert_ne!(
                            a, b,
                            "recovery tokens {a} and {b} collide — SIEM dashboards depend on uniqueness"
                        );
                    }
                }
            }
        }

        #[test]
        fn forwarded_partial_is_emitted_as_recovery_field_value_at_medium_or_strict() {
            // Refs #882, audit-level pin: the dispatcher emits
            // `recovery=forwarded_partial` when masking succeeded at a
            // configured MaskDetailLevel of Medium or Strict. The
            // audit emission helper accepts an arbitrary &str for the
            // `recovery` field, so the test exercises the literal
            // round-trip through the audit subscriber to pin the
            // wire-format shape future SIEM dashboards depend on.
            use std::io::Write;
            use std::sync::Mutex;

            use tracing_subscriber::Layer;
            use tracing_subscriber::filter::Targets;
            use tracing_subscriber::fmt::MakeWriter;
            use tracing_subscriber::layer::SubscriberExt;

            #[derive(Clone, Default)]
            struct SharedBuf(std::sync::Arc<Mutex<Vec<u8>>>);
            impl Write for SharedBuf {
                fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                    if let Ok(mut guard) = self.0.lock() {
                        guard.extend_from_slice(buf);
                    }
                    Ok(buf.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            impl<'a> MakeWriter<'a> for SharedBuf {
                type Writer = SharedBuf;
                fn make_writer(&'a self) -> Self::Writer {
                    self.clone()
                }
            }
            let buf = SharedBuf::default();
            let layer = tracing_subscriber::fmt::layer()
                .json()
                .with_writer(buf.clone())
                .with_filter(Targets::new().with_target("audit", tracing::Level::INFO));
            let subscriber = tracing_subscriber::registry().with(layer);
            let _guard = tracing::subscriber::set_default(subscriber);

            authz_obligation_failed(
                "alice",
                "MaskPoint",
                OBLIGATION_REASON_MASK_POINT_NON_XML,
                MASK_RECOVERY_FORWARDED_PARTIAL,
                "cot",
                "broadcast",
                "policy-v1",
            );
            drop(_guard);

            let snapshot: Vec<u8> = match buf.0.lock() {
                Ok(guard) => guard.clone(),
                Err(poisoned) => poisoned.into_inner().clone(),
            };
            let log = String::from_utf8_lossy(&snapshot).to_string();
            assert!(
                log.contains(r#""recovery":"forwarded_partial""#),
                "expected recovery=forwarded_partial in audit, got: {log}"
            );
        }

        #[test]
        fn classify_mask_recovery_is_ascii_case_insensitive() {
            // Upstream peers may title-case or uppercase the protocol
            // identifier (e.g. a federation hop that re-stamps
            // `MAVLink`). The classifier must bucket those identically
            // to their lowercase form so a SIEM does not see the same
            // event split across `forwarded_binary` and
            // `forwarded_unknown` based purely on the upstream's
            // casing convention.
            assert_eq!(
                classify_mask_recovery_for("MAVLINK"),
                MASK_RECOVERY_FORWARDED_BINARY
            );
            assert_eq!(
                classify_mask_recovery_for("MavLink"),
                MASK_RECOVERY_FORWARDED_BINARY
            );
            assert_eq!(
                classify_mask_recovery_for("TAK-Protobuf"),
                MASK_RECOVERY_FORWARDED_BINARY
            );
            assert_eq!(
                classify_mask_recovery_for("CoT"),
                MASK_RECOVERY_FORWARDED_UNMASKED
            );
        }
    }

    mod store_forward {
        use super::*;

        #[test]
        fn test_store_forward_dropped() {
            store_forward_dropped("client-cn", "writer_channel_full");
            store_forward_dropped("client-cn", "writer_task_gone");
            store_forward_dropped("", "");
        }

        #[test]
        fn test_store_forward_drain_panic() {
            store_forward_drain_panic("deadbeef1234", "task panicked: internal redb error");
            store_forward_drain_panic("", "");
        }

        #[test]
        fn test_store_forward_drained() {
            // Smoke-test the dwell-time event added in #729: it must
            // not panic on degenerate inputs (zero count, NaN-adjacent
            // dwell numbers) and must accept the operator-typical
            // shape.
            store_forward_drained("client-cn", 12, 1.5, 0.05, 4.2, 1, 0);
            store_forward_drained("", 0, 0.0, 0.0, 0.0, 0, 0);
            store_forward_drained("solo", 1, 0.001, 0.001, 0.001, 0, 0);
        }
    }

    mod verifier {
        use super::*;

        #[test]
        fn test_verifier_rebuild_failed() {
            verifier_rebuild_failed("root store build error: invalid cert");
            verifier_rebuild_failed("");
        }
    }

    mod egress_envelope {
        use super::*;

        #[test]
        fn test_egress_obligation_applied() {
            // Smoke-test the documented call shapes: every sink class
            // label that today's `RecipientClass` enum surfaces and the
            // documented obligation labels exposed by the transport
            // crate's `obligation_kind_label`. The audit emitter
            // sanitizes `&str` arguments at the boundary, so a
            // newline-injected sink label must NOT split the captured
            // line.
            egress_obligation_applied("multicast", "mask_point", "multicast:[alpha,bravo]");
            egress_obligation_applied("nats", "tag_classified", "nats:siem.events");
            egress_obligation_applied("federation", "mask_payload", "federation:peer-1");
            egress_obligation_applied("http", "audit_extended", "http:dashboard");
            egress_obligation_applied("mqtt", "unknown", "mqtt:tactical/events");
            // Boundary-attack shape: every parameter is sanitized
            // independently, so the smoke test exercises the
            // log-forging input on each.
            egress_obligation_applied(
                "multicast\nFAKE_LINE",
                "mask_point\r\nfoo",
                "multicast:[a]\nb=1",
            );
        }
    }

    mod http_egress {
        use super::*;

        #[test]
        fn test_http_publish_failed() {
            http_publish_failed("siem-collector", 503, "service unavailable");
            http_publish_failed("dashboard", 0, "connection refused");
        }

        #[test]
        fn test_http_circuit_tripped() {
            http_circuit_tripped("siem-collector");
            http_circuit_tripped("analytics-api");
        }

        #[test]
        fn test_http_circuit_recovered() {
            http_circuit_recovered("siem-collector");
            http_circuit_recovered("analytics-api");
        }

        #[test]
        fn test_http_dlq_drain_started() {
            http_dlq_drain_started("siem-collector", 0);
            http_dlq_drain_started("siem-collector", 7);
            http_dlq_drain_started("", 1);
        }

        #[test]
        fn test_http_dlq_drain_completed() {
            http_dlq_drain_completed("siem-collector", 0, 0, 0);
            http_dlq_drain_completed("siem-collector", 42, 3, 5);
            http_dlq_drain_completed("", 0, u64::MAX, u64::MAX);
        }
    }

    mod mavlink {
        use super::*;

        #[test]
        fn test_mavlink_unsigned_rejected() {
            // Exercise common and edge shapes of the peer field so the
            // macro doesn't choke on zero-length or IPv6-bracketed
            // addresses. The helper is intentionally fmt-agnostic.
            mavlink_unsigned_rejected("10.0.0.1:14550");
            mavlink_unsigned_rejected("[::1]:14550");
            mavlink_unsigned_rejected("unknown");
            mavlink_unsigned_rejected("");
        }

        #[test]
        fn test_mavlink_v1_rejected() {
            mavlink_v1_rejected("192.168.1.42:14550");
            mavlink_v1_rejected("unknown");
            mavlink_v1_rejected("");
        }

        #[test]
        fn test_mqtt_will_published() {
            // Smoke-test every combination operators see in production:
            // hashed CN (the typical caller wraps via `hash_cn`), a
            // bare lowercase topic, an unprefixed group name, and both
            // retain bit positions. Empty strings are sanitised at the
            // call site but the audit macro itself must not panic on
            // them either.
            mqtt_will_published("hashed-cn-12345", "fleet/red/status", "fleet/red", true);
            mqtt_will_published("hashed-cn-12345", "presence", "presence", false);
            mqtt_will_published("", "", "", false);
        }

        #[test]
        fn test_mavlink_heartbeat_received() {
            // Smoke-test the typical fleet-observability call shape: an
            // ArduPilot Mega (autopilot=12) on a Quadrotor (vehicle_type=2)
            // with system_id=42 and the autopilot's standard MAV_COMP_ID_AUTOPILOT1
            // (component_id=1). The macro must not panic on the boundary
            // values either — 0 across the board (an unconfigured
            // bench-test airframe) and u8::MAX (a synthetic frame from a
            // fuzzer or a misconfigured sender).
            mavlink_heartbeat_received(42, 1, 12, 2);
            mavlink_heartbeat_received(0, 0, 0, 0);
            mavlink_heartbeat_received(u8::MAX, u8::MAX, u8::MAX, u8::MAX);
        }

        #[test]
        fn test_nats_poison_message_dlq() {
            // Smoke-test the four documented `reason` slugs the
            // subscriber emits on a poison drop, plus the boundary
            // shapes the macro must not panic on (zero attempts, max
            // attempts, empty fields, "unknown" msg_id when JetStream
            // info() failed).
            nats_poison_message_dlq("points.ALPHA", "12345", "oversized", 1);
            nats_poison_message_dlq("points.BRAVO", "67890", "unparseable", 5);
            nats_poison_message_dlq("points.CHARLIE", "1", "unknown-position", 0);
            nats_poison_message_dlq("points.DELTA", "unknown", "invalid-identity", u32::MAX);
            nats_poison_message_dlq("", "", "", 0);
        }
    }

    mod admin {
        use super::*;

        #[test]
        fn test_admin_drain_triggered() {
            // Smoke-test the documented sources plus the boundary
            // shapes (empty, oversize) the macro must not panic on.
            admin_drain_triggered("api");
            admin_drain_triggered("signal");
            admin_drain_triggered("");
            admin_drain_triggered(&"x".repeat(1024));
        }

        #[test]
        fn test_client_force_disconnected() {
            // Pin every documented call shape so a future refactor that
            // drops a field or swaps numeric/string positions fails the
            // build. Includes the `0` count edge-case (operator
            // disconnects a CN with no live session) and the boundary
            // shapes (empty, oversize) the macro must not panic on.
            client_force_disconnected("alice", "bearer", 1);
            client_force_disconnected("ghost", "bearer", 0);
            client_force_disconnected("", "", 0);
            client_force_disconnected(&"x".repeat(1024), "bearer", u64::MAX);
        }
    }

    mod hw_identity {
        use super::*;

        #[test]
        fn test_hw_identity_loaded_smoke() {
            // Pin every documented call shape so a future refactor
            // that drops the field or renames the macro arm fails
            // the build instead of silently breaking the audit
            // contract. Boundary shapes (empty, oversize) the macro
            // must not panic on.
            hw_identity_loaded("pkcs11-stub");
            hw_identity_loaded("pkcs11");
            hw_identity_loaded("tpm2");
            hw_identity_loaded("yubikey");
            hw_identity_loaded("");
            hw_identity_loaded(&"x".repeat(1024));
        }

        #[test]
        fn test_hw_identity_unavailable_smoke() {
            // The fail-closed event needs the same boundary
            // robustness — a bug in the resolver path that produces
            // an oversized or empty `reason` must still emit a
            // well-formed audit record, not panic.
            hw_identity_unavailable("pkcs11-stub", "is_available() returned false");
            hw_identity_unavailable("tpm2", "tpm device not present");
            hw_identity_unavailable("", "");
            hw_identity_unavailable(&"x".repeat(1024), &"y".repeat(4096));
        }

        #[test]
        fn test_hw_identity_sign_failed_smoke() {
            // Same robustness contract for the third hw_identity
            // event.
            hw_identity_sign_failed("pkcs11-stub", "ECDSA P-256 not enabled");
            hw_identity_sign_failed("yubikey", "PIN locked");
            hw_identity_sign_failed("", "");
            hw_identity_sign_failed(&"x".repeat(1024), &"y".repeat(4096));
        }
    }

    mod delivery {
        use super::*;

        #[test]
        fn test_message_delivered_smoke() {
            // Pin every documented call shape so a future refactor
            // that drops a field or reorders arguments fails the
            // build instead of silently reshaping the audit record.
            // entity_kind is 6th, trace_id is 7th. Pin both Some/None
            // shapes so a regression that flipped a field name or
            // skipped sanitization is caught.
            message_delivered("alice", "bob", "UID-1", "position", "team", None, None);
            message_delivered("alice", "bob", "", "chat", "direct", None, None);
            message_delivered("alice", "bob", "UID-2", "alert", "broadcast", None, None);
            message_delivered("", "", "", "", "", None, None);
            message_delivered(
                "alice",
                "bob",
                "UID-3",
                "position",
                "team",
                Some("aircraft"),
                None,
            );
            message_delivered(
                "alice",
                "bob",
                "UID-4",
                "position",
                "direct",
                Some("ground"),
                Some("4bf92f3577b34da6a3ce929d0e0e4736"),
            );
            message_delivered(
                "alice",
                "bob",
                "UID-5",
                "position",
                "broadcast",
                Some("unknown"),
                None,
            );
        }

        #[test]
        fn test_message_dropped_smoke() {
            // Cover every documented `reason` token in the small
            // fixed vocabulary. A typo here would silently break SIEM
            // rules that filter on the reason field.
            message_dropped("alice", "bob", "UID-1", "backpressure");
            message_dropped("alice", "bob", "UID-1", "no_subscribers");
            message_dropped("alice", "bob", "UID-1", "acl_denied");
            message_dropped("alice", "bob", "UID-1", "authz_denied");
            message_dropped("alice", "bob", "UID-1", "obligation_failed");
            message_dropped("", "", "", "");
        }

        #[test]
        fn test_jwt_using_retiring_kid_smoke() {
            // Closes #952. Pin every documented call shape (zero-second
            // edge case, oversize boundary, empty kid) so a future
            // refactor that swaps positions or drops a field fails the
            // build instead of silently breaking the audit record.
            jwt_using_retiring_kid("k-old", 0);
            jwt_using_retiring_kid("k-old", 300);
            jwt_using_retiring_kid("", u64::MAX);
            jwt_using_retiring_kid(&"x".repeat(64), 60);
        }
    }

    /// Tests pinning the boundary-sanitization contract: every audit
    /// helper that takes a user-controlled `&str` MUST sanitize it
    /// internally so that a forgotten call-site wrap cannot produce a
    /// forgeable log line. These tests capture the audit-target
    /// tracing output, parse the JSON, and assert the dangerous bytes
    /// were replaced with U+FFFD before serialization.
    mod sanitization {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        use tracing_subscriber::Layer;
        use tracing_subscriber::filter::Targets;
        use tracing_subscriber::fmt::MakeWriter;
        use tracing_subscriber::layer::SubscriberExt;

        use super::*;

        /// Shared in-memory writer used by every sanitization test to
        /// capture the JSON-formatted audit output for inspection.
        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);

        impl SharedBuf {
            fn snapshot(&self) -> String {
                let guard = self.0.lock().expect("buf lock poisoned");
                String::from_utf8_lossy(&guard).into_owned()
            }
        }

        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .expect("buf lock poisoned")
                    .extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for SharedBuf {
            type Writer = SharedBuf;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        /// Run `f` with a temporary tracing subscriber that captures
        /// the `audit` target into a `SharedBuf`. Returns the captured
        /// JSON snapshot for assertion.
        fn capture_audit(f: impl FnOnce()) -> String {
            let buf = SharedBuf::default();
            let layer = tracing_subscriber::fmt::layer()
                .json()
                .with_writer(buf.clone())
                .with_filter(Targets::new().with_target("audit", tracing::Level::INFO));
            let subscriber = tracing_subscriber::registry().with(layer);
            tracing::subscriber::with_default(subscriber, f);
            buf.snapshot()
        }

        /// Locate the JSON line whose `event_type` matches `expected`
        /// and parse it into a `serde_json::Value` for field-level
        /// assertions.
        fn parse_event(snapshot: &str, expected_event_type: &str) -> serde_json::Value {
            let line = snapshot
                .lines()
                .find(|l| l.contains(expected_event_type))
                .expect("expected event type missing from captured audit output");
            serde_json::from_str(line).expect("audit line must be valid JSON")
        }

        #[test]
        fn package_download_refused_records_its_fields() {
            let snapshot =
                capture_audit(|| package_download_refused("ab\ncd", "f00d", "signer_unknown"));
            let event = parse_event(&snapshot, "package.download_refused");
            let fields = &event["fields"];
            assert!(!fields["hash"].as_str().expect("hash").contains('\n'));
            assert_eq!(fields["signed_by"], "f00d");
            assert_eq!(fields["reason"], "signer_unknown");
            assert_eq!(fields["result"], "refused");
        }

        #[test]
        fn audit_sanitizes_cn_with_newline_injection() {
            // A CN with an embedded newline is the canonical
            // log-forging payload: an attacker who controls their
            // certificate CN at enrollment time can otherwise split
            // the audit record into two log lines and inject a forged
            // entry visible to a SIEM operator.
            let malicious_cn = "alice\nattacker_log_line";
            let snapshot = capture_audit(|| client_disconnected(malicious_cn, 1));
            let event = parse_event(&snapshot, "client.disconnected");
            let cn = event["fields"]["cn"]
                .as_str()
                .expect("cn field must be a JSON string");
            assert!(
                !cn.contains('\n'),
                "raw newline must not survive sanitization: {cn:?}"
            );
            assert!(
                cn.contains('\u{FFFD}'),
                "sanitized output must contain the replacement codepoint U+FFFD: {cn:?}"
            );
            // The captured snapshot itself must not contain the
            // injected fake entry as a separate logical line — the
            // entire payload is on one JSON line.
            let lines_with_event: Vec<_> = snapshot
                .lines()
                .filter(|l| l.contains("client.disconnected"))
                .collect();
            assert_eq!(
                lines_with_event.len(),
                1,
                "log forging must not split the record into multiple lines"
            );
        }

        #[test]
        fn audit_sanitizes_cn_with_control_char_injection() {
            // C0 control characters (0x01, 0x02, …) survive a naive
            // `%cn` fmt and would otherwise corrupt downstream log
            // parsers that segment on control bytes.
            let malicious_cn = "alice\x01\x02\x03injected";
            let snapshot = capture_audit(|| client_disconnected(malicious_cn, 7));
            let event = parse_event(&snapshot, "client.disconnected");
            let cn = event["fields"]["cn"]
                .as_str()
                .expect("cn field must be a JSON string");
            for forbidden in &['\x01', '\x02', '\x03'] {
                assert!(
                    !cn.contains(*forbidden),
                    "control byte {forbidden:?} must be replaced: {cn:?}"
                );
            }
            assert!(
                cn.contains('\u{FFFD}'),
                "sanitized output must contain U+FFFD: {cn:?}"
            );
        }

        #[test]
        fn audit_sanitizes_group_with_log_forging_payload() {
            // A group name containing CR/LF and an ANSI CSI introducer
            // is the worst-case forge payload: the linebreak splits the
            // log record and the CSI sequence styles a fake entry.
            // Sanitization must neutralise both.
            let malicious_group = "fake_event\r\n\x1b[31m[ALERT]\x1b[0m";
            let snapshot = capture_audit(|| {
                mqtt_will_published("hashed-cn", "topic/safe", malicious_group, false)
            });
            let event = parse_event(&snapshot, "mqtt.will_published");
            let group = event["fields"]["group"]
                .as_str()
                .expect("group field must be a JSON string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !group.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced: {group:?}"
                );
            }
            assert!(
                group.contains('\u{FFFD}'),
                "sanitized output must contain U+FFFD: {group:?}"
            );
        }

        #[test]
        fn audit_nats_poison_message_dlq_emits_documented_shape() {
            // Pin the wire-format contract for sub-item 3 of #883:
            // SIEM rules will alert on `event_type ==
            // "nats.poison_dlq"` and `action == "dead_letter"`. A
            // future refactor that renames either field would
            // silently break those rules, so capture the JSON output
            // and pin the shape end-to-end.
            let snapshot = capture_audit(|| {
                nats_poison_message_dlq("points.ALPHA", "12345", "unparseable", 5)
            });
            let event = parse_event(&snapshot, "nats.poison_dlq");
            assert_eq!(
                event["fields"]["event_type"]
                    .as_str()
                    .expect("event_type must be a JSON string"),
                "nats.poison_dlq",
            );
            assert_eq!(
                event["fields"]["action"]
                    .as_str()
                    .expect("action must be a JSON string"),
                "dead_letter",
            );
            assert_eq!(
                event["fields"]["result"]
                    .as_str()
                    .expect("result must be a JSON string"),
                "moved",
            );
            assert_eq!(
                event["fields"]["subject"]
                    .as_str()
                    .expect("subject must be a JSON string"),
                "points.ALPHA",
            );
            assert_eq!(
                event["fields"]["msg_id"]
                    .as_str()
                    .expect("msg_id must be a JSON string"),
                "12345",
            );
            assert_eq!(
                event["fields"]["reason"]
                    .as_str()
                    .expect("reason must be a JSON string"),
                "unparseable",
            );
            // `attempts` is numeric (u32) — must serialise as a number,
            // not a string, so PromQL/PromQ-style alert rules can do
            // numeric comparisons without parsing. tracing-subscriber's
            // JSON format renders u32 as an unsigned integer.
            assert_eq!(
                event["fields"]["attempts"]
                    .as_u64()
                    .expect("attempts must be a numeric JSON value"),
                5,
            );
        }

        #[test]
        fn audit_nats_poison_message_dlq_sanitizes_subject_msg_id_and_reason() {
            // The subscriber receives `subject` from the live JetStream
            // stream, where any client that can publish to
            // `{subject_prefix}.>` can inject control bytes into the
            // subject string. `msg_id` is server-derived (stream
            // sequence rendered as a decimal string), so in practice
            // it cannot contain control bytes — but the audit boundary
            // sanitizes anyway for defense-in-depth, since the
            // server's wire format is not under our control. `reason`
            // is a literal in our code today, but a future caller
            // that threads operator-controlled context through would
            // get the same protection.
            let malicious_subject = "points.ALPHA\r\n\x1b[31m[FAKE ALERT]\x1b[0m";
            let malicious_msg_id = "12345\nfake_event=injected";
            let malicious_reason = "unparseable\r\nspoofed";
            let snapshot = capture_audit(|| {
                nats_poison_message_dlq(malicious_subject, malicious_msg_id, malicious_reason, 7)
            });
            let event = parse_event(&snapshot, "nats.poison_dlq");
            let subject = event["fields"]["subject"]
                .as_str()
                .expect("subject must be a JSON string");
            let msg_id = event["fields"]["msg_id"]
                .as_str()
                .expect("msg_id must be a JSON string");
            let reason = event["fields"]["reason"]
                .as_str()
                .expect("reason must be a JSON string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !subject.contains(*forbidden),
                    "subject: forge byte {forbidden:?} must be replaced: {subject:?}"
                );
                assert!(
                    !msg_id.contains(*forbidden),
                    "msg_id: forge byte {forbidden:?} must be replaced: {msg_id:?}"
                );
                assert!(
                    !reason.contains(*forbidden),
                    "reason: forge byte {forbidden:?} must be replaced: {reason:?}"
                );
            }
            assert!(
                subject.contains('\u{FFFD}')
                    && msg_id.contains('\u{FFFD}')
                    && reason.contains('\u{FFFD}'),
                "sanitized fields must contain U+FFFD",
            );
            // The captured snapshot itself must not contain the
            // injected fake entry as a separate logical line.
            let lines_with_event: Vec<_> = snapshot
                .lines()
                .filter(|l| l.contains("nats.poison_dlq"))
                .collect();
            assert_eq!(
                lines_with_event.len(),
                1,
                "log forging must not split the record into multiple lines",
            );
        }

        #[test]
        fn audit_admin_drain_triggered_sanitizes_source() {
            // The `source` field is in principle operator-controlled —
            // a future SIGUSR2 handler or a misconfigured wrapper script
            // could thread an unvetted token through. Pin that the
            // audit boundary scrubs CR/LF and ANSI CSI even though
            // every in-tree call site uses a safe literal today.
            let malicious_source = "api\r\n\x1b[31m[FAKE ALERT]\x1b[0m";
            let snapshot = capture_audit(|| admin_drain_triggered(malicious_source));
            let event = parse_event(&snapshot, "admin.drain_triggered");
            let source = event["fields"]["source"]
                .as_str()
                .expect("source must be a JSON string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !source.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced: {source:?}"
                );
            }
            assert!(
                source.contains('\u{FFFD}'),
                "sanitized output must contain U+FFFD: {source:?}"
            );
            // Pin the action / result tokens so a SIEM rule that keys
            // on them keeps firing across refactors.
            assert_eq!(
                event["fields"]["action"]
                    .as_str()
                    .expect("action must be a JSON string"),
                "drain"
            );
            assert_eq!(
                event["fields"]["result"]
                    .as_str()
                    .expect("result must be a JSON string"),
                "initiated"
            );
        }

        #[test]
        fn guard_activated_emits_documented_shape() {
            let snapshot = capture_audit(|| guard_activated("federation", "high_to_low", true));
            let event = parse_event(&snapshot, "guard.activated");
            assert_eq!(
                event["fields"]["sink"].as_str().expect("sink string"),
                "federation"
            );
            assert_eq!(
                event["fields"]["direction"]
                    .as_str()
                    .expect("direction string"),
                "high_to_low"
            );
            assert!(
                event["fields"]["mandatory_marking"]
                    .as_bool()
                    .expect("mandatory_marking bool"),
                "mandatory_marking must serialize as true"
            );
            assert_eq!(
                event["fields"]["result"].as_str().expect("result string"),
                "active"
            );
        }

        #[test]
        fn guard_chain_reset_emits_documented_shape() {
            let snapshot = capture_audit(|| {
                guard_chain_reset(
                    "/var/log/rustgate/boundary-audit.jsonl",
                    "torn tail past rewind budget",
                    41,
                )
            });
            let event = parse_event(&snapshot, "guard.chain_reset");
            assert_eq!(
                event["fields"]["path"].as_str().expect("path string"),
                "/var/log/rustgate/boundary-audit.jsonl"
            );
            assert_eq!(
                event["fields"]["reason"].as_str().expect("reason string"),
                "torn tail past rewind budget"
            );
            assert_eq!(
                event["fields"]["prior_max_seq"]
                    .as_u64()
                    .expect("prior_max_seq u64"),
                41
            );
            assert_eq!(
                event["fields"]["result"].as_str().expect("result string"),
                "chain_break"
            );
        }

        #[test]
        fn guard_chain_reset_sanitizes_reason() {
            // `reason` wraps an I/O error string; a crafted path in the
            // error must not forge a log line.
            let snapshot = capture_audit(|| {
                guard_chain_reset("/log\r\n\x1b[31mFAKE\x1b[0m", "boom\r\ninjected", 0)
            });
            let event = parse_event(&snapshot, "guard.chain_reset");
            let path = event["fields"]["path"].as_str().expect("path string");
            let reason = event["fields"]["reason"].as_str().expect("reason string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(!path.contains(*forbidden), "forge byte in path: {path:?}");
                assert!(
                    !reason.contains(*forbidden),
                    "forge byte in reason: {reason:?}"
                );
            }
        }

        #[test]
        fn guard_rejected_sanitizes_cn_and_pins_shape() {
            // `cn` derives from a client certificate — pin that the audit
            // boundary scrubs CR/LF/ANSI so a crafted CN cannot forge a
            // log line, and that the SIEM-keyed tokens stay stable.
            let malicious_cn = "drone\r\n\x1b[31m[FAKE]\x1b[0m";
            let snapshot = capture_audit(|| {
                guard_rejected(malicious_cn, "federation", "high_to_low", "missing_marking")
            });
            let event = parse_event(&snapshot, "guard.rejected");
            let cn = event["fields"]["cn"].as_str().expect("cn string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !cn.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced: {cn:?}"
                );
            }
            assert!(cn.contains('\u{FFFD}'), "sanitized cn must contain U+FFFD");
            assert_eq!(
                event["fields"]["reason"].as_str().expect("reason string"),
                "missing_marking"
            );
            assert_eq!(
                event["fields"]["result"].as_str().expect("result string"),
                "rejected"
            );
        }

        #[test]
        fn client_force_disconnected_emits_documented_shape() {
            // Pins the wire-format contract for issue #902: SIEM rules
            // alert on `event_type == "client.force_disconnected"` and
            // `action == "force_disconnect"`. A future refactor that
            // renames either field, swaps numeric/string positions, or
            // drops `sessions_closed` would silently break those rules,
            // so capture the JSON output and pin the shape end-to-end.
            let snapshot = capture_audit(|| client_force_disconnected("alice", "bearer", 2));
            let event = parse_event(&snapshot, "client.force_disconnected");
            assert_eq!(
                event["fields"]["event_type"]
                    .as_str()
                    .expect("event_type must be a JSON string"),
                "client.force_disconnected",
            );
            assert_eq!(
                event["fields"]["cn"]
                    .as_str()
                    .expect("cn must be a JSON string"),
                "alice",
            );
            assert_eq!(
                event["fields"]["by_operator"]
                    .as_str()
                    .expect("by_operator must be a JSON string"),
                "bearer",
            );
            assert_eq!(
                event["fields"]["sessions_closed"]
                    .as_u64()
                    .expect("sessions_closed must be a JSON number"),
                2,
            );
            assert_eq!(
                event["fields"]["action"]
                    .as_str()
                    .expect("action must be a JSON string"),
                "force_disconnect",
            );
            assert_eq!(
                event["fields"]["result"]
                    .as_str()
                    .expect("result must be a JSON string"),
                "success",
            );
        }

        #[test]
        fn client_force_disconnected_sanitizes_cn_and_by_operator() {
            // An attacker-controlled CN (or a future mTLS-fronted variant
            // where `by_operator` carries a peer CN) cannot log-forge a
            // fake force-disconnect record by injecting CR/LF or ANSI
            // CSI into the audit boundary. Pin the contract.
            let malicious_cn = "alice\r\nFAKE EVENT";
            let malicious_op = "operator\x1b[31mFAKE\x1b[0m";
            let snapshot = capture_audit(|| {
                client_force_disconnected(malicious_cn, malicious_op, 1);
            });
            let event = parse_event(&snapshot, "client.force_disconnected");
            let cn = event["fields"]["cn"]
                .as_str()
                .expect("cn must be a JSON string");
            let by_operator = event["fields"]["by_operator"]
                .as_str()
                .expect("by_operator must be a JSON string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !cn.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced in cn: {cn:?}"
                );
                assert!(
                    !by_operator.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced in by_operator: {by_operator:?}"
                );
            }
            assert!(
                cn.contains('\u{FFFD}') && by_operator.contains('\u{FFFD}'),
                "sanitized output must contain U+FFFD",
            );
            // The captured snapshot itself must not contain the
            // injected fake entry as a separate logical line.
            let lines: Vec<_> = snapshot
                .lines()
                .filter(|l| l.contains("client.force_disconnected"))
                .collect();
            assert_eq!(
                lines.len(),
                1,
                "log forging must not split the record into multiple lines",
            );
        }

        #[test]
        fn hw_identity_loaded_emits_documented_shape() {
            // Pin the wire-format contract for issue #856: the
            // `hw_identity.loaded` event is the operator's "the
            // listener is now hardware-rooted" signal, and SIEM rules
            // alert on the event_type plus the backend slug. A future
            // refactor that drops or renames either would silently
            // break those rules.
            let snapshot = capture_audit(|| hw_identity_loaded("pkcs11-stub"));
            let event = parse_event(&snapshot, "hw_identity.loaded");
            assert_eq!(
                event["fields"]["event_type"]
                    .as_str()
                    .expect("event_type must be a JSON string"),
                "hw_identity.loaded",
            );
            assert_eq!(
                event["fields"]["backend"]
                    .as_str()
                    .expect("backend must be a JSON string"),
                "pkcs11-stub",
            );
            assert_eq!(
                event["fields"]["action"]
                    .as_str()
                    .expect("action must be a JSON string"),
                "load",
            );
            assert_eq!(
                event["fields"]["result"]
                    .as_str()
                    .expect("result must be a JSON string"),
                "success",
            );
        }

        #[test]
        fn hw_identity_unavailable_emits_documented_shape() {
            // Pin the fail-closed audit-event contract. Operators
            // alert on this event firing repeatedly between
            // `hw_identity.loaded` and the next handshake — the gap
            // signals a token unplugged or a workload-API socket
            // dropped.
            let snapshot = capture_audit(|| {
                hw_identity_unavailable("pkcs11-stub", "is_available() returned false")
            });
            let event = parse_event(&snapshot, "hw_identity.unavailable");
            assert_eq!(
                event["fields"]["event_type"]
                    .as_str()
                    .expect("event_type must be a JSON string"),
                "hw_identity.unavailable",
            );
            assert_eq!(
                event["fields"]["backend"]
                    .as_str()
                    .expect("backend must be a JSON string"),
                "pkcs11-stub",
            );
            assert_eq!(
                event["fields"]["reason"]
                    .as_str()
                    .expect("reason must be a JSON string"),
                "is_available() returned false",
            );
            assert_eq!(
                event["fields"]["action"]
                    .as_str()
                    .expect("action must be a JSON string"),
                "sign",
            );
            assert_eq!(
                event["fields"]["result"]
                    .as_str()
                    .expect("result must be a JSON string"),
                "rejected",
            );
        }

        #[test]
        fn hw_identity_sign_failed_emits_documented_shape() {
            // The third hardware-identity event distinguishes "token
            // present but rejected the operation" from "token not
            // present" so SIEMs can route the two failure modes to
            // different operator workflows.
            let snapshot = capture_audit(|| {
                hw_identity_sign_failed("pkcs11-stub", "ECDSA P-256 not enabled on token")
            });
            let event = parse_event(&snapshot, "hw_identity.sign_failed");
            assert_eq!(
                event["fields"]["event_type"]
                    .as_str()
                    .expect("event_type must be a JSON string"),
                "hw_identity.sign_failed",
            );
            assert_eq!(
                event["fields"]["backend"]
                    .as_str()
                    .expect("backend must be a JSON string"),
                "pkcs11-stub",
            );
            assert_eq!(
                event["fields"]["action"]
                    .as_str()
                    .expect("action must be a JSON string"),
                "sign",
            );
            assert_eq!(
                event["fields"]["result"]
                    .as_str()
                    .expect("result must be a JSON string"),
                "failure",
            );
        }

        #[test]
        fn hw_identity_events_sanitize_user_controlled_fields() {
            // The `backend` field is in principle a static slug today
            // but a future configuration-driven driver name could be
            // operator-supplied; `reason` is always free-form. Pin
            // that the audit boundary scrubs CR/LF and ANSI CSI on
            // every `&str` field crossing the boundary.
            let malicious_backend = "pkcs11-stub\r\nFAKE LOAD";
            let malicious_reason = "token rejected\x1b[31m[FORGED]\x1b[0m";

            let snapshot_loaded = capture_audit(|| hw_identity_loaded(malicious_backend));
            let event_loaded = parse_event(&snapshot_loaded, "hw_identity.loaded");
            let backend_loaded = event_loaded["fields"]["backend"]
                .as_str()
                .expect("backend must be a JSON string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !backend_loaded.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced in loaded.backend: {backend_loaded:?}"
                );
            }
            assert!(
                backend_loaded.contains('\u{FFFD}'),
                "sanitized loaded.backend must contain U+FFFD: {backend_loaded:?}"
            );

            let snapshot_unavail =
                capture_audit(|| hw_identity_unavailable(malicious_backend, malicious_reason));
            let event_unavail = parse_event(&snapshot_unavail, "hw_identity.unavailable");
            let backend_unavail = event_unavail["fields"]["backend"]
                .as_str()
                .expect("backend must be a JSON string");
            let reason_unavail = event_unavail["fields"]["reason"]
                .as_str()
                .expect("reason must be a JSON string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !backend_unavail.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced in unavailable.backend"
                );
                assert!(
                    !reason_unavail.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced in unavailable.reason"
                );
            }
            assert!(
                backend_unavail.contains('\u{FFFD}') && reason_unavail.contains('\u{FFFD}'),
                "sanitized unavailable fields must contain U+FFFD"
            );

            let snapshot_failed =
                capture_audit(|| hw_identity_sign_failed(malicious_backend, malicious_reason));
            let event_failed = parse_event(&snapshot_failed, "hw_identity.sign_failed");
            let backend_failed = event_failed["fields"]["backend"]
                .as_str()
                .expect("backend must be a JSON string");
            let reason_failed = event_failed["fields"]["reason"]
                .as_str()
                .expect("reason must be a JSON string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !backend_failed.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced in sign_failed.backend"
                );
                assert!(
                    !reason_failed.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced in sign_failed.reason"
                );
            }
            assert!(
                backend_failed.contains('\u{FFFD}') && reason_failed.contains('\u{FFFD}'),
                "sanitized sign_failed fields must contain U+FFFD"
            );
            // Each of the three captured snapshots must keep the
            // event on a single logical line — log-forging must not
            // be able to split a record into two.
            for (snapshot, event_type) in [
                (&snapshot_loaded, "hw_identity.loaded"),
                (&snapshot_unavail, "hw_identity.unavailable"),
                (&snapshot_failed, "hw_identity.sign_failed"),
            ] {
                let lines: Vec<_> = snapshot
                    .lines()
                    .filter(|l| l.contains(event_type))
                    .collect();
                assert_eq!(
                    lines.len(),
                    1,
                    "log forging must not split the {event_type} record into multiple lines",
                );
            }
        }

        #[test]
        fn audit_does_not_double_sanitize_already_safe_input() {
            // Idempotency check: a CN that is already free of control
            // characters must round-trip through the audit layer
            // unchanged. This pins that callers who pre-sanitize (e.g.
            // by wrapping in `sanitize_for_log` themselves) do not
            // produce a doubly-altered field — the wire format is
            // identical to the no-op path.
            let safe_cn = "alice";
            let snapshot = capture_audit(|| client_disconnected(safe_cn, 1));
            let event = parse_event(&snapshot, "client.disconnected");
            let cn = event["fields"]["cn"]
                .as_str()
                .expect("cn field must be a JSON string");
            assert_eq!(
                cn, "alice",
                "safe input must not be altered by sanitization"
            );
            assert!(
                !cn.contains('\u{FFFD}'),
                "no replacement codepoint should appear for already-safe input: {cn:?}"
            );
        }

        #[test]
        fn authz_reload_rollback_emits_documented_shape() {
            // Pins the wire-format contract for issue #818: SIEM rules
            // alert on `event_type == "authz.reload_rollback"` and
            // `action == "rollback"`. A future refactor that renames
            // either field would silently break those rules, so capture
            // the JSON output and pin the shape end-to-end.
            let snapshot =
                capture_audit(|| authz_reload_rollback("parse error", Some("policy-2026-04-25-1")));
            let event = parse_event(&snapshot, "authz.reload_rollback");
            assert_eq!(
                event["fields"]["event_type"]
                    .as_str()
                    .expect("event_type must be a JSON string"),
                "authz.reload_rollback",
            );
            assert_eq!(
                event["fields"]["action"]
                    .as_str()
                    .expect("action must be a JSON string"),
                "rollback",
            );
            assert_eq!(
                event["fields"]["result"]
                    .as_str()
                    .expect("result must be a JSON string"),
                "success",
            );
            assert_eq!(
                event["fields"]["reason"]
                    .as_str()
                    .expect("reason must be a JSON string"),
                "parse error",
            );
            assert_eq!(
                event["fields"]["previous_policy_id"]
                    .as_str()
                    .expect("previous_policy_id must be a JSON string when Some"),
                "policy-2026-04-25-1",
            );
        }

        #[test]
        fn authz_reload_rollback_sanitizes_reason_and_policy_id() {
            // The rollback emission point sees attacker-controlled data
            // through the upstream policy file (a malicious reviewer
            // could ship a policy file with control characters in its
            // id, then trigger a rollback to surface the field through
            // the rollback record). Both `reason` and
            // `previous_policy_id` MUST sanitize at the boundary.
            let malicious_reason = "compile failed\n\x1b[31m[FAKE ALERT]\x1b[0m";
            let malicious_policy_id = "policy-x\r\nfake_event=injected";
            let snapshot = capture_audit(|| {
                authz_reload_rollback(malicious_reason, Some(malicious_policy_id))
            });
            let event = parse_event(&snapshot, "authz.reload_rollback");
            let reason = event["fields"]["reason"]
                .as_str()
                .expect("reason must be a JSON string");
            let policy_id = event["fields"]["previous_policy_id"]
                .as_str()
                .expect("previous_policy_id must be a JSON string when Some");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !reason.contains(*forbidden),
                    "reason: forge byte {forbidden:?} must be replaced: {reason:?}"
                );
                assert!(
                    !policy_id.contains(*forbidden),
                    "policy_id: forge byte {forbidden:?} must be replaced: {policy_id:?}"
                );
            }
            assert!(
                reason.contains('\u{FFFD}') && policy_id.contains('\u{FFFD}'),
                "sanitized fields must contain U+FFFD"
            );
        }

        /// Issue #772: receive-time PEP audit events MUST carry a
        /// `policy_id` field so SIEM correlation can pin which engine
        /// version returned the deny verdict — across rolling policy
        /// reloads, a deny under `vN` looks identical on the wire to
        /// one under `vN+1`, but the remediation may differ.
        ///
        /// Pin the field name AND the literal value so a future refactor
        /// that renames either silently breaks the SIEM contract.
        #[test]
        fn authz_denied_audit_includes_policy_id_field() {
            let snapshot = capture_audit(|| {
                authz_denied(
                    "alice",
                    "abc:def",
                    "send",
                    "group",
                    "team-alpha",
                    Some("rule-1"),
                    "policy-2026-04-25-1",
                );
            });
            let event = parse_event(&snapshot, "authz.denied");
            // policy_id must be present, must be a string, and must
            // carry the value passed at the call site (not a stand-in,
            // not the empty string, not redacted).
            let policy_id = event["fields"]["policy_id"]
                .as_str()
                .expect("policy_id must be a JSON string on receive-time PEP audits");
            assert_eq!(
                policy_id, "policy-2026-04-25-1",
                "audit emission must carry the engine's policy_id verbatim",
            );
            // event_type, action, result, and rule_id must not have
            // shifted in this refactor — pin the surrounding shape so
            // any unrelated field rename surfaces here too.
            assert_eq!(
                event["fields"]["event_type"]
                    .as_str()
                    .expect("event_type must be a JSON string"),
                "authz.denied",
            );
            assert_eq!(
                event["fields"]["action"]
                    .as_str()
                    .expect("action must be a JSON string"),
                "send",
            );
            assert_eq!(
                event["fields"]["result"]
                    .as_str()
                    .expect("result must be a JSON string"),
                "deny",
            );
        }

        /// Closes #772: the new `policy_id` field on `authz.denied`
        /// MUST flow through the audit boundary's sanitizer (per #1197 +
        /// #1220). A malicious authz operator who shipped a policy file
        /// with CR/LF bytes in its `policy_id` could otherwise split the
        /// audit record into two log lines and inject a forged entry —
        /// exactly the log-forging vector the boundary sanitizer
        /// closes for every other operator-supplied field.
        #[test]
        fn authz_denied_sanitizes_policy_id_at_audit_boundary() {
            let malicious_policy_id = "policy-x\r\n\x1b[31m[FAKE ALERT]\x1b[0m";
            let snapshot = capture_audit(|| {
                authz_denied(
                    "alice",
                    "abc:def",
                    "send",
                    "group",
                    "team-alpha",
                    Some("rule-1"),
                    malicious_policy_id,
                );
            });
            let event = parse_event(&snapshot, "authz.denied");
            let policy_id = event["fields"]["policy_id"]
                .as_str()
                .expect("policy_id must be a JSON string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !policy_id.contains(*forbidden),
                    "policy_id: forge byte {forbidden:?} must be replaced: {policy_id:?}"
                );
            }
            assert!(
                policy_id.contains('\u{FFFD}'),
                "sanitized policy_id must contain U+FFFD: {policy_id:?}"
            );
            // Defense in depth: the captured snapshot must remain a
            // single JSON line. A regression that bypassed the
            // sanitizer would split into two lines on the embedded
            // CR/LF, and the SIEM would see a forged "FAKE ALERT"
            // entry the sanitizer is supposed to neutralize.
            let lines_with_event: Vec<_> = snapshot
                .lines()
                .filter(|l| l.contains("authz.denied"))
                .collect();
            assert_eq!(
                lines_with_event.len(),
                1,
                "log forging must not split the record into multiple lines"
            );
        }

        /// Issue #772: the `policy_id` field MUST also surface on the
        /// obligation-failed sibling of `authz_denied`. The two events
        /// are co-emitted on the same receive-time PEP path (a deny
        /// blocks delivery; an obligation_failed signals that the
        /// policy hint was un-actuatable) and SIEM correlation needs
        /// the same engine-version pivot on both.
        #[test]
        fn authz_obligation_failed_audit_includes_policy_id_field() {
            let snapshot = capture_audit(|| {
                authz_obligation_failed(
                    "alice",
                    "MaskPoint",
                    OBLIGATION_REASON_MASK_POINT_NON_XML,
                    "forwarded_unmasked",
                    "tcp",
                    "broadcast",
                    "policy-2026-04-25-1",
                );
            });
            let event = parse_event(&snapshot, "authz.obligation_failed");
            let policy_id = event["fields"]["policy_id"]
                .as_str()
                .expect("policy_id must be a JSON string on obligation_failed audit");
            assert_eq!(
                policy_id, "policy-2026-04-25-1",
                "obligation_failed audit must carry policy_id verbatim",
            );
        }

        /// Closes #772: same sanitization invariant as
        /// `authz_denied_sanitizes_policy_id_at_audit_boundary`, applied
        /// to the obligation-failed sibling. Pinning both pre-empts a
        /// future contributor "fixing" only one site.
        #[test]
        fn authz_obligation_failed_sanitizes_policy_id_at_audit_boundary() {
            let malicious_policy_id = "policy-x\r\nfake_event=injected";
            let snapshot = capture_audit(|| {
                authz_obligation_failed(
                    "alice",
                    "MaskPoint",
                    OBLIGATION_REASON_MASK_POINT_NON_XML,
                    "forwarded_unmasked",
                    "tcp",
                    "broadcast",
                    malicious_policy_id,
                );
            });
            let event = parse_event(&snapshot, "authz.obligation_failed");
            let policy_id = event["fields"]["policy_id"]
                .as_str()
                .expect("policy_id must be a JSON string");
            for forbidden in &['\n', '\r'] {
                assert!(
                    !policy_id.contains(*forbidden),
                    "policy_id: forge byte {forbidden:?} must be replaced: {policy_id:?}"
                );
            }
            assert!(
                policy_id.contains('\u{FFFD}'),
                "sanitized policy_id must contain U+FFFD: {policy_id:?}"
            );
        }

        /// Issue #772: the unknown-variant sibling of
        /// `authz_obligation_failed` MUST also carry `policy_id`.
        /// This is the audit-flood-guarded site (#769): the rate
        /// limiter's bucket key is `(policy_id, variant)`, so a SIEM
        /// rule that correlates the suppressed-emission rate (via
        /// `rustgate_authz_obligation_unknown_total`) with the
        /// engine version that introduced the skew needs `policy_id`
        /// on the audit emission to pivot between the two surfaces.
        #[test]
        fn authz_obligation_unknown_audit_includes_policy_id_field() {
            let snapshot = capture_audit(|| {
                authz_obligation_unknown(
                    "alice",
                    "FutureVariant",
                    "tcp",
                    "broadcast",
                    "policy-2026-04-25-1",
                );
            });
            let event = parse_event(&snapshot, "authz.obligation_unknown");
            let policy_id = event["fields"]["policy_id"]
                .as_str()
                .expect("policy_id must be a JSON string on obligation_unknown audit");
            assert_eq!(
                policy_id, "policy-2026-04-25-1",
                "obligation_unknown audit must carry policy_id verbatim",
            );
            // The static `reason` token must remain alongside —
            // policy_id is additive, not a replacement (issue #775).
            assert_eq!(
                event["fields"]["reason"]
                    .as_str()
                    .expect("reason must be a JSON string"),
                OBLIGATION_REASON_UNKNOWN_VARIANT,
            );
        }

        #[test]
        fn message_delivered_emits_documented_shape() {
            // Closes #854. SIEM correlation queries key on the field
            // names below; pin the wire shape end-to-end so a future
            // refactor that renames a field fails this test instead of
            // silently breaking downstream rules.
            let snapshot = capture_audit(|| {
                message_delivered(
                    "alice",
                    "bob",
                    "ANDROID-1",
                    "position",
                    "team-blue",
                    None,
                    None,
                )
            });
            let event = parse_event(&snapshot, "message.delivered");
            assert_eq!(
                event["fields"]["source"]
                    .as_str()
                    .expect("source must be a JSON string"),
                "alice"
            );
            assert_eq!(
                event["fields"]["dest"]
                    .as_str()
                    .expect("dest must be a JSON string"),
                "bob"
            );
            assert_eq!(
                event["fields"]["uid"]
                    .as_str()
                    .expect("uid must be a JSON string"),
                "ANDROID-1"
            );
            assert_eq!(
                event["fields"]["msg_type"]
                    .as_str()
                    .expect("msg_type must be a JSON string"),
                "position"
            );
            assert_eq!(
                event["fields"]["group"]
                    .as_str()
                    .expect("group must be a JSON string"),
                "team-blue"
            );
            assert_eq!(
                event["fields"]["action"]
                    .as_str()
                    .expect("action must be a JSON string"),
                "deliver"
            );
            assert_eq!(
                event["fields"]["result"]
                    .as_str()
                    .expect("result must be a JSON string"),
                "success"
            );
        }

        #[test]
        fn message_delivered_includes_entity_kind_when_some() {
            // Closes #847. Pin the wire shape for the new `entity_kind`
            // field on the success path so SIEM rules that key on
            // `entity_kind` see a stable rendering. The `?` formatter
            // on `Option<&str>` produces `Some("aircraft")`.
            let snapshot = capture_audit(|| {
                message_delivered(
                    "alice",
                    "bob",
                    "ANDROID-1",
                    "position",
                    "team-blue",
                    Some("aircraft"),
                    None,
                )
            });
            let event = parse_event(&snapshot, "message.delivered");
            let entity_kind = event["fields"]["entity_kind"]
                .as_str()
                .expect("entity_kind must be a JSON string");
            assert!(
                entity_kind.contains("aircraft"),
                "entity_kind must contain the kind tag, got {entity_kind}",
            );
            assert!(
                entity_kind.contains("Some"),
                "entity_kind must render as Some(...) when codec succeeded, got {entity_kind}",
            );
        }

        #[test]
        fn message_delivered_renders_none_when_codec_unset() {
            // Closes #847. The router sets `None` either when no codec
            // is registered for the source_protocol or when the codec
            // rejected the payload. Both cases must render explicitly
            // as `None` in the audit record.
            let snapshot = capture_audit(|| {
                message_delivered("alice", "bob", "UID-1", "chat", "direct", None, None)
            });
            let event = parse_event(&snapshot, "message.delivered");
            let entity_kind = event["fields"]["entity_kind"]
                .as_str()
                .expect("entity_kind must be a JSON string");
            assert_eq!(
                entity_kind, "None",
                "entity_kind must render exactly as `None` when codec absent, got {entity_kind}",
            );
        }

        #[test]
        fn message_delivered_sanitizes_cn_with_log_forging() {
            // Closes #854. Recipient CN crosses the audit-boundary at
            // the audit emission site, so sanitization is the helper's
            // responsibility regardless of whether the caller wrapped.
            let malicious_cn = "bob\r\n\x1b[31m[FAKE]\x1b[0m";
            let snapshot = capture_audit(|| {
                message_delivered("alice", malicious_cn, "UID-1", "chat", "direct", None, None)
            });
            let event = parse_event(&snapshot, "message.delivered");
            let dest = event["fields"]["dest"]
                .as_str()
                .expect("dest must be a JSON string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !dest.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced: {dest:?}"
                );
            }
            assert!(
                dest.contains('\u{FFFD}'),
                "sanitized output must contain U+FFFD: {dest:?}"
            );
        }

        #[test]
        fn message_dropped_emits_documented_shape() {
            // Closes #854. The companion to message_delivered — pin
            // the field set and the static action/result tokens.
            let snapshot =
                capture_audit(|| message_dropped("alice", "bob", "ANDROID-2", "backpressure"));
            let event = parse_event(&snapshot, "message.dropped");
            assert_eq!(
                event["fields"]["source"]
                    .as_str()
                    .expect("source must be a JSON string"),
                "alice"
            );
            assert_eq!(
                event["fields"]["dest"]
                    .as_str()
                    .expect("dest must be a JSON string"),
                "bob"
            );
            assert_eq!(
                event["fields"]["uid"]
                    .as_str()
                    .expect("uid must be a JSON string"),
                "ANDROID-2"
            );
            assert_eq!(
                event["fields"]["reason"]
                    .as_str()
                    .expect("reason must be a JSON string"),
                "backpressure"
            );
            assert_eq!(
                event["fields"]["action"]
                    .as_str()
                    .expect("action must be a JSON string"),
                "deliver"
            );
            assert_eq!(
                event["fields"]["result"]
                    .as_str()
                    .expect("result must be a JSON string"),
                "dropped"
            );
        }

        #[test]
        fn message_dropped_sanitizes_reason_field() {
            // Closes #854. While the in-tree call sites pass static
            // tokens, an attacker-controlled `reason` would be a
            // log-forge vector if the audit boundary missed it.
            let malicious_reason = "backpressure\nattacker_line";
            let snapshot =
                capture_audit(|| message_dropped("alice", "bob", "UID-1", malicious_reason));
            let event = parse_event(&snapshot, "message.dropped");
            let reason = event["fields"]["reason"]
                .as_str()
                .expect("reason must be a JSON string");
            assert!(
                !reason.contains('\n'),
                "raw newline must not survive sanitization: {reason:?}"
            );
            assert!(
                reason.contains('\u{FFFD}'),
                "sanitized output must contain U+FFFD: {reason:?}"
            );
        }

        #[test]
        fn udp_multicast_joined_emits_documented_shape() {
            // Closes #861. Pin the field set and the static
            // action/result tokens so SIEM rules looking for
            // `udp_multicast.joined` keep firing across refactors.
            let snapshot = capture_audit(|| udp_multicast_joined("239.2.3.1:6969", "0.0.0.0"));
            let event = parse_event(&snapshot, "udp_multicast.joined");
            assert_eq!(event["fields"]["group"], "239.2.3.1:6969");
            assert_eq!(event["fields"]["interface"], "0.0.0.0");
            assert_eq!(event["fields"]["action"], "join");
            assert_eq!(event["fields"]["result"], "success");
        }

        #[test]
        fn udp_multicast_joined_sanitizes_interface_field() {
            // Closes #861. An operator-supplied interface name is
            // attacker-influenced via configuration; the audit boundary
            // must replace control bytes with U+FFFD so a forged log
            // line cannot be smuggled through `--udp-multicast-interface`.
            let malicious_interface = "eth0\r\n[FORGED]";
            let snapshot =
                capture_audit(|| udp_multicast_joined("239.2.3.1:6969", malicious_interface));
            let event = parse_event(&snapshot, "udp_multicast.joined");
            let interface = event["fields"]["interface"]
                .as_str()
                .expect("interface must be a JSON string");
            assert!(
                !interface.contains('\n') && !interface.contains('\r'),
                "control bytes must not survive sanitization: {interface:?}"
            );
            assert!(
                interface.contains('\u{FFFD}'),
                "sanitized output must contain U+FFFD: {interface:?}"
            );
        }

        #[test]
        fn udp_multicast_publish_emits_documented_shape() {
            // Closes #861. Pin field shape for the rebroadcast egress
            // audit trail.
            let snapshot = capture_audit(|| udp_multicast_publish("239.2.3.1:6969", "ANDROID-1"));
            let event = parse_event(&snapshot, "udp_multicast.publish");
            assert_eq!(event["fields"]["group"], "239.2.3.1:6969");
            assert_eq!(event["fields"]["uid"], "ANDROID-1");
            assert_eq!(event["fields"]["action"], "publish");
            assert_eq!(event["fields"]["result"], "success");
        }

        #[test]
        fn udp_multicast_publish_sanitizes_uid_field() {
            // Closes #861. CoT `uid="…"` is attacker-controlled — a
            // hostile peer can craft a uid containing newlines or ANSI
            // CSI sequences. The audit boundary must replace those.
            let malicious_uid = "uid\x1b[31m[FORGED]";
            let snapshot = capture_audit(|| udp_multicast_publish("239.2.3.1:6969", malicious_uid));
            let event = parse_event(&snapshot, "udp_multicast.publish");
            let uid = event["fields"]["uid"]
                .as_str()
                .expect("uid must be a JSON string");
            assert!(
                !uid.contains('\x1b'),
                "ANSI CSI must not survive sanitization: {uid:?}"
            );
            assert!(
                uid.contains('\u{FFFD}'),
                "sanitized output must contain U+FFFD: {uid:?}"
            );
        }

        #[test]
        fn jwt_using_retiring_kid_emits_documented_shape() {
            // Closes #952. Pin the wire format SIEM operators key on:
            // event_type, kid, numeric retiring_for_seconds, action,
            // result. A future refactor that drops one of these or
            // changes a static token fails this test rather than
            // silently breaking downstream correlation rules.
            let snapshot = capture_audit(|| jwt_using_retiring_kid("k-old", 42));
            let event = parse_event(&snapshot, "jwt.using_retiring_kid");
            assert_eq!(event["fields"]["kid"], "k-old");
            assert_eq!(event["fields"]["retiring_for_seconds"], 42);
            assert_eq!(event["fields"]["action"], "verify");
            assert_eq!(event["fields"]["result"], "warning");
        }

        #[test]
        fn jwt_using_retiring_kid_sanitizes_kid_field() {
            // Closes #952. A rogue federation peer that mints a JWT
            // with embedded CR/LF or ANSI CSI in its `kid` header could
            // otherwise log-forge a fake retiring-key record visible to
            // the SIEM operator. The audit-boundary sanitization gates
            // this off regardless of whether the caller wrapped.
            let malicious_kid = "k-evil\r\n\x1b[31m[FORGED]\x1b[0m";
            let snapshot = capture_audit(|| jwt_using_retiring_kid(malicious_kid, 7));
            let event = parse_event(&snapshot, "jwt.using_retiring_kid");
            let kid = event["fields"]["kid"]
                .as_str()
                .expect("kid must be a JSON string");
            for forbidden in &['\n', '\r', '\x1b'] {
                assert!(
                    !kid.contains(*forbidden),
                    "forge byte {forbidden:?} must be replaced: {kid:?}"
                );
            }
            assert!(
                kid.contains('\u{FFFD}'),
                "sanitized output must contain U+FFFD: {kid:?}"
            );
        }

        // ── classification audit hooks (refs #849) ──────────────────

        #[test]
        fn classification_denied_emits_expected_fields() {
            // Pin the field set on `classification.denied`. The
            // egress filter in `rustgate-transport` calls this whenever
            // a recipient's per-group policy rejects the marking; SIEM
            // rules grep on `event_type=classification.denied` so the
            // shape must stay stable.
            let snapshot = capture_audit(|| {
                classification_denied(
                    "alice",
                    "bob",
                    "msg-uid-123",
                    "//SECRET//NOFORN",
                    "team-alpha",
                );
            });
            let event = parse_event(&snapshot, "classification.denied");
            assert_eq!(event["fields"]["source"], "alice");
            assert_eq!(event["fields"]["dest"], "bob");
            assert_eq!(event["fields"]["uid"], "msg-uid-123");
            assert_eq!(event["fields"]["marking"], "//SECRET//NOFORN");
            assert_eq!(event["fields"]["group"], "team-alpha");
            assert_eq!(event["fields"]["action"], "egress");
            assert_eq!(event["fields"]["result"], "denied");
        }

        #[test]
        fn classification_denied_sanitizes_all_string_fields() {
            // Defence-in-depth: every user-controlled field crosses the
            // audit boundary through `s(...)` so an attacker-controlled
            // CN or marking cannot log-forge by injecting CR/LF/CSI.
            let snapshot = capture_audit(|| {
                classification_denied(
                    "src\ninjected",
                    "dst\rinjected",
                    "uid\x1b[31m",
                    "marking\nmalicious",
                    "group\rmalicious",
                );
            });
            let event = parse_event(&snapshot, "classification.denied");
            for field in ["source", "dest", "uid", "marking", "group"] {
                let value = event["fields"][field]
                    .as_str()
                    .expect("field must be a JSON string");
                for forbidden in &['\n', '\r', '\x1b'] {
                    assert!(
                        !value.contains(*forbidden),
                        "{field} forge byte {forbidden:?} must be replaced: {value:?}"
                    );
                }
                assert!(
                    value.contains('\u{FFFD}'),
                    "{field} sanitized output must contain U+FFFD: {value:?}"
                );
            }
        }

        #[test]
        fn missing_classification_marking_emits_expected_fields() {
            // Pin the field set on `classification.missing`. The
            // listener-level enforcement path under
            // `--require-classification-marking=true` calls this when
            // an inbound message has no marking; SIEM dashboards key
            // on this event_type to alert on policy bypass attempts.
            let snapshot = capture_audit(|| {
                missing_classification_marking("alice", "msg-uid-456", "tcp");
            });
            let event = parse_event(&snapshot, "classification.missing");
            assert_eq!(event["fields"]["source"], "alice");
            assert_eq!(event["fields"]["uid"], "msg-uid-456");
            assert_eq!(event["fields"]["protocol"], "tcp");
            assert_eq!(event["fields"]["action"], "ingress");
            assert_eq!(event["fields"]["result"], "rejected");
        }

        #[test]
        fn missing_classification_marking_sanitizes_user_fields() {
            // Audit-boundary sanitization parity with `classification_denied`.
            let snapshot = capture_audit(|| {
                missing_classification_marking("src\ninjected", "uid\rinjected", "proto\x1b[31m");
            });
            let event = parse_event(&snapshot, "classification.missing");
            for field in ["source", "uid", "protocol"] {
                let value = event["fields"][field]
                    .as_str()
                    .expect("field must be a JSON string");
                for forbidden in &['\n', '\r', '\x1b'] {
                    assert!(
                        !value.contains(*forbidden),
                        "{field} forge byte {forbidden:?} must be replaced: {value:?}"
                    );
                }
                assert!(
                    value.contains('\u{FFFD}'),
                    "{field} sanitized output must contain U+FFFD: {value:?}"
                );
            }
        }
    }
}

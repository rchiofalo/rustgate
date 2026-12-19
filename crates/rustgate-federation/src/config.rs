// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Federation configuration types and defaults.
//!
//! Defines [`FederationConfig`] (the top-level config struct) and
//! [`PeerConfig`] (per-peer connection settings including protocol version,
//! TLS paths, group filtering, and circuit breaker parameters).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;

use rustgate_core::PeerId;

/// Default V1 listen address: `0.0.0.0:9000`.
const DEFAULT_V1_ADDR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 9000));

/// Default V2 listen address: `0.0.0.0:9001`.
const DEFAULT_V2_ADDR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 9001));

/// Default maximum groups a single V2 federation peer can advertise.
pub const DEFAULT_MAX_GROUPS_PER_PEER: usize = 1_000;

/// Default maximum length of a V2 federation group name in bytes.
pub const DEFAULT_MAX_GROUP_NAME_LENGTH: usize = 256;

/// Federation protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// V1: Length-prefixed XML over mTLS (legacy federation protocol).
    V1,
    /// V2: gRPC over mTLS (standard TAK Server federation).
    V2,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::V1 => write!(f, "v1"),
            Protocol::V2 => write!(f, "v2"),
        }
    }
}

impl std::str::FromStr for Protocol {
    type Err = crate::FederationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "v1" => Ok(Protocol::V1),
            "v2" => Ok(Protocol::V2),
            other => Err(crate::FederationError::UnknownProtocol(other.to_string())),
        }
    }
}

/// Routing mode for a federation peer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    /// Messages sent only via per-peer NATS subscriptions (matrix routing).
    #[default]
    Matrix,
    /// Messages broadcast to all peers (default for backward compat).
    Broadcast,
}

/// gRPC compression codec applied to outbound federation traffic for a peer.
///
/// When set on a [`PeerConfig`], the V2 gRPC client advertises this codec via
/// `grpc-accept-encoding` and applies it to request payloads via
/// `grpc-encoding`. The receiving server always accepts both gzip and zstd,
/// so this only controls what *we* send to this peer — the setting has no
/// effect on the inbound direction.
///
/// Operators who prefer latency over bandwidth (LAN-only federation links,
/// CPU-constrained edge nodes) should leave this field unset, which is the
/// default and preserves pre-#905 behaviour (no compression on outbound
/// gRPC calls). WAN links carrying large-volume CoT event streams typically
/// benefit from `Gzip` (widely supported, moderate CPU) or `Zstd` (better
/// compression ratio, similar CPU) — the choice depends on the peer's
/// server version and its own CPU budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressionKind {
    /// gzip compression (RFC 1952). Widely supported, moderate CPU cost.
    Gzip,
    /// Zstandard compression (RFC 8478). Higher compression ratio than gzip
    /// at comparable CPU cost, but requires tonic 0.10+ on the peer.
    Zstd,
}

/// Tenant-scoped topology role for a federation peer.
///
/// The forward path uses this to decide whether a peer should be in the
/// candidate set for a given message. By default every peer is [`Active`]
/// — the legacy fan-out-to-all-peers behaviour. Setting `topology_role`
/// to [`Standby`] holds the peer back from the fan-out unless every
/// `Active` peer for the same tenant is currently unavailable, at which
/// point the standby is promoted automatically for the duration of the
/// outage.
///
/// `Standby` peers still maintain their gRPC connection and complete
/// the inbound handshake — promotion is a *forwarding-side* decision
/// only, so handover is one round-trip away from being effective rather
/// than blocked on a fresh TLS + JWT exchange.
///
/// See `topology` module docs for the full state-machine treatment and
/// the documented out-of-scope items (Hub/Spoke, time-windowed
/// activation policies, weighted active sets).
///
/// [`Active`]: TopologyRole::Active
/// [`Standby`]: TopologyRole::Standby
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default, Hash,
)]
#[serde(rename_all = "kebab-case")]
pub enum TopologyRole {
    /// Receives every forwarded message that passes the tenant + group
    /// filters. Default — preserves legacy semantics for deployments
    /// that don't opt in to topology configuration.
    #[default]
    Active,
    /// Held back from the fan-out while at least one
    /// [`TopologyRole::Active`] peer in the same tenant is available.
    /// Promoted to receive messages when every Active peer in scope
    /// is unavailable (disconnected, or circuit-open and not yet due a
    /// recovery probe; see `PeerHandle::would_be_available`).
    ///
    /// Standby is *not* a fully-passive backup — the gRPC client is
    /// still established and authenticated against the peer's TLS
    /// endpoint so a promotion is one message-send away from being
    /// effective.
    Standby,
}

impl TopologyRole {
    /// Stable lowercase tag for tracing fields and Prometheus labels.
    /// The vocabulary is closed: every variant maps to one of
    /// `"active"`, `"standby"`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Standby => "standby",
        }
    }
}

/// Top-level federation configuration.
#[derive(Debug, Clone)]
pub struct FederationConfig {
    /// Unique identifier for this federation server instance.
    pub federate_id: String,

    // --- V1 (legacy) listener ---
    /// Whether V1 federation (length-prefixed XML over mTLS) is enabled.
    pub v1_enabled: bool,
    /// Address to listen for inbound V1 federation peers.
    /// TAK Server default port: 9000. Federation Hub default: 9101.
    pub v1_listen_addr: SocketAddr,

    // --- V2 (gRPC) listener ---
    /// Whether V2 federation (gRPC over mTLS) is enabled.
    pub v2_enabled: bool,
    /// Address to listen for inbound V2 federation peers.
    /// TAK Server default port: 9001. Federation Hub default: 9102.
    pub v2_listen_addr: SocketAddr,

    /// List of outbound peers to connect to.
    pub peers: Vec<PeerConfig>,
    /// Interval between V1 CoT heartbeat messages (t-x-c-t).
    pub heartbeat_interval: Duration,
    /// Timeout before considering a peer dead (no heartbeat received).
    pub heartbeat_timeout: Duration,
    /// Interval between V2 gRPC health checks.
    /// TAK Server default: 3s. Must be faster than `client_timeout`.
    pub health_check_interval: Duration,
    /// V2 gRPC client inactivity timeout.
    /// TAK Server default: 15s. If no health check arrives within this
    /// window, the connection is considered dead.
    pub client_timeout: Duration,
    /// Maximum message size in bytes.
    /// Standard TAK federation default: 10 MB.
    pub max_message_size: usize,
    /// Base delay before reconnecting to a disconnected peer.
    pub reconnect_delay: Duration,
    /// Maximum number of reconnection attempts (-1 = unlimited).
    pub max_reconnects: i32,
    /// Maximum number of federation hops before dropping a message.
    /// TAK Server default: -1 (unlimited). We use 10 as a safer default.
    pub max_hops: u32,
    /// Default group for messages without explicit group assignment.
    pub default_group: String,
    /// Path for persistent federate store (JSON file).
    pub store_path: Option<PathBuf>,
    /// Whether to skip TLS hostname verification for federation peers.
    /// Useful when peers use descriptive certificate CNs instead of hostnames.
    pub skip_hostname_verify: bool,
    /// TLS certificate file for this server.
    pub cert_file: PathBuf,
    /// TLS private key file for this server.
    pub key_file: PathBuf,
    /// TLS CA certificate file for peer verification.
    pub ca_file: PathBuf,
    /// Directory containing additional trusted CA certificates for federation.
    ///
    /// When set, PEM/CRT files in this directory are loaded into a [`crate::trust_store::TrustStore`]
    /// and merged with the base `ca_file` for all TLS verification (inbound and
    /// outbound, V1 and V2). Certificates added to this directory take effect
    /// on the next server restart.
    pub trust_store_dir: Option<PathBuf>,
    /// Shared secret for JWT federation authentication.
    /// When set, enables JWT token issuance and validation for federation peers.
    /// mTLS remains required for transport security.
    pub jwt_secret: Option<Vec<u8>>,
    /// JWT token expiration in seconds (default: 3600).
    pub jwt_expiry_secs: u64,
    /// Number of consecutive send failures before tripping the circuit breaker
    /// for a peer. Once open, messages are skipped until the recovery timeout
    /// elapses and a probe succeeds. Default: 5.
    pub circuit_breaker_threshold: u32,
    /// Seconds to wait after a circuit breaker trips before allowing a probe
    /// message (half-open state). Default: 60.
    pub circuit_breaker_timeout: Duration,
    /// Maximum messages retained per peer in the replay buffer.
    /// On reconnection, buffered messages are replayed before resuming live stream.
    /// Set to 0 to disable replay buffering.
    pub replay_buffer_capacity: usize,
    /// Directory to persist the per-peer replay buffer to disk (redb).
    /// When set, buffered messages survive server restarts so a peer
    /// reconnecting after a restart can resume replay from the last
    /// persisted point. When `None`, replay buffers live in RAM only.
    pub replay_buffer_dir: Option<PathBuf>,
    /// Global byte cap for the persisted replay buffer. Only honored
    /// when `replay_buffer_dir` is set. When inserting a record would
    /// exceed this cap, the oldest persisted entries (across all peers)
    /// are evicted until the new entry fits.
    pub replay_max_bytes: u64,

    // --- High-Availability (HA) ---
    /// Pod identifier for HA mode. When set together with `ha_nats_url`,
    /// enables distributed peer ownership via NATS KV claims so that
    /// only one pod manages each outbound peer in a multi-pod deployment.
    pub pod_id: Option<String>,
    /// NATS URL for HA coordination (claim manager + connection registry).
    /// Requires the `ha` feature.
    pub ha_nats_url: Option<String>,

    /// The region this server belongs to, for latency-aware routing.
    /// When set, matrix-mode forwarding prefers peers in the same region.
    pub local_region: Option<String>,

    /// Maximum groups a single V2 federation peer can advertise.
    pub max_groups_per_peer: usize,

    /// Maximum length of a V2 federation group name in bytes.
    pub max_group_name_length: usize,

    /// Whether to trust the `federate_groups` field on inbound federated
    /// events as the authoritative group set for the originating client.
    ///
    /// **Default: `false` (deny-by-default).** A Byzantine peer with a
    /// valid mTLS client certificate can otherwise forge arbitrary group
    /// memberships for any origin CN — effectively elevating that
    /// origin's privileges across the federation boundary. See the
    /// threat model in `docs/federation.md`.
    ///
    /// When `false`, wire-claimed `federate_groups` are dropped and the
    /// receiving server treats the origin CN's group membership as
    /// empty (subject to local authz policy). Any claim that is dropped
    /// emits a [`rustgate_core::audit::federation_group_claim_rejected`]
    /// audit event for observability.
    ///
    /// When `true` (explicit opt-in), the receiving server accepts the
    /// wire-claimed groups verbatim. This is only appropriate when every
    /// federation peer is fully trusted to speak for every origin CN on
    /// its side of the federation — for example, a single-operator
    /// multi-region deployment where every peer shares the same ACL and
    /// identity-management authority. Setting this flag on a federation
    /// that spans multiple trust domains is insecure.
    pub trust_peer_groups: bool,
}

impl Default for FederationConfig {
    fn default() -> Self {
        Self {
            federate_id: String::from("rustgate-federation-1"),
            v1_enabled: true,
            v1_listen_addr: DEFAULT_V1_ADDR,
            v2_enabled: true,
            v2_listen_addr: DEFAULT_V2_ADDR,
            peers: Vec::new(),
            heartbeat_interval: Duration::from_secs(30),
            heartbeat_timeout: Duration::from_secs(90),
            health_check_interval: Duration::from_secs(5),
            client_timeout: Duration::from_secs(15),
            max_message_size: 10_485_760, // 10 MB — standard TAK federation default
            reconnect_delay: Duration::from_secs(30),
            max_reconnects: -1,
            max_hops: 10,
            default_group: String::from("__ANON__"),
            store_path: None,
            skip_hostname_verify: false,
            trust_store_dir: None,
            cert_file: PathBuf::from("server.pem"),
            key_file: PathBuf::from("server-key.pem"),
            ca_file: PathBuf::from("ca.pem"),
            jwt_secret: None,
            jwt_expiry_secs: 3600,
            circuit_breaker_threshold: 5,
            circuit_breaker_timeout: Duration::from_secs(60),
            replay_buffer_capacity: crate::replay_buffer::DEFAULT_REPLAY_CAPACITY,
            replay_buffer_dir: None,
            replay_max_bytes: crate::replay_persist::DEFAULT_REPLAY_MAX_BYTES,
            pod_id: None,
            ha_nats_url: None,
            local_region: None,
            max_groups_per_peer: DEFAULT_MAX_GROUPS_PER_PEER,
            max_group_name_length: DEFAULT_MAX_GROUP_NAME_LENGTH,
            trust_peer_groups: false,
        }
    }
}

/// Configuration for a single federation peer.
///
/// Uses `deny_unknown_fields` to reject peer config containing
/// unexpected properties — a typo like `"adress"` produces a clear
/// deserialization error instead of being silently ignored.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// Unique identifier for this peer.
    pub id: PeerId,
    /// Network address of the peer (host:port).
    pub address: String,
    /// Groups this peer participates in (bidirectional fallback).
    /// Used when neither `inbound_groups` nor `outbound_groups` is set.
    pub groups: Vec<String>,
    /// Groups accepted from this peer (inbound direction).
    /// Overrides `groups` for inbound filtering when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_groups: Option<Vec<String>>,
    /// Groups sent to this peer (outbound direction).
    /// Overrides `groups` for outbound filtering when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_groups: Option<Vec<String>>,
    /// Whether this peer connection is enabled.
    pub enabled: bool,
    /// Whether this is an outbound connection (we initiate) vs inbound (they connect to us).
    pub is_outbound: bool,
    /// Optional CN of the certificate to trust for this specific peer.
    pub trust_cert_cn: Option<String>,
    /// Routing mode for this peer.
    #[serde(default)]
    pub routing_mode: RoutingMode,
    /// Protocol version to use for outbound connections (1 or 2).
    /// Defaults to V2 (gRPC). V1 uses length-prefixed XML.
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u32,
    /// Optional JWT token for this peer's authentication.
    /// Used as an alternative to certificate-only auth when the
    /// federation server has JWT authentication enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_token: Option<String>,
    /// Geographic region of this peer (e.g., "us-east", "eu-west").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Reserved for future same-zone preference within same-region routing.
    /// Availability zone within the region (e.g., "az-1", "az-2").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// Routing priority — lower values are preferred. Default: 100.
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// Optional gRPC compression codec applied to outbound traffic sent to
    /// this peer. See [`CompressionKind`] for the trade-offs. `None` (the
    /// default) disables compression on the send side and preserves
    /// pre-#905 behaviour; inbound traffic from the peer is always
    /// decompressed transparently regardless of this setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<CompressionKind>,
    /// Tenants this peer is scoped to. The forward path only considers
    /// this peer for messages whose [`Metadata::tenant_id`] matches one
    /// of these IDs.
    ///
    /// Special values:
    /// - Empty (`[]`, the default) — legacy shared-fleet semantics: the
    ///   peer accepts every message regardless of tenant tag. Preserves
    ///   pre-tenant-topology behaviour for deployments that do not opt
    ///   in to per-tenant routing.
    /// - `["*"]` — explicit form of "accept every tenant", equivalent
    ///   to the empty default but useful when the operator wants the
    ///   intent to be visible in config.
    ///
    /// Non-shared values: a peer with `tenants = ["alpha"]` receives
    /// only messages tagged `tenant_id = Some("alpha")`. Untagged
    /// messages (`tenant_id = None`) reach only shared peers — a
    /// pinned peer never sees legacy untagged traffic.
    ///
    /// [`Metadata::tenant_id`]: rustgate_core::message::Metadata::tenant_id
    #[serde(default)]
    pub tenants: Vec<String>,
    /// Role this peer plays within its tenant's topology.
    ///
    /// Default is [`TopologyRole::Active`] (every peer in scope receives
    /// every forwarded message). [`TopologyRole::Standby`] holds the
    /// peer back from the fan-out unless every Active peer in the same
    /// tenant is currently unavailable, at which point Standbys are
    /// promoted automatically.
    // Serialize as snake_case to match its siblings and the documented
    // `topology_role` config key. The camelCase `topologyRole` remains a
    // read alias so any config dumped by an older build still loads.
    #[serde(default, alias = "topologyRole")]
    pub topology_role: TopologyRole,
    /// Provenance marker: `true` when this peer was synthesized by a
    /// discovery backend (Consul, etcd, DNS-SD) rather than authored by an
    /// operator in a static config file.
    ///
    /// **Not serialized** (`#[serde(skip)]`): it is not an operator-facing
    /// config knob and must never appear in a static config file. Static
    /// peers keep the default (`false`); the discovery backends set it to
    /// `true` on the peers they emit. Because the field is skipped, it does
    /// not interact with `deny_unknown_fields` — a config file that (wrongly)
    /// contains a `discovered` key is still rejected as an unknown field.
    ///
    /// The pin resolver (`resolve_pinned_peer_cn` in [`crate::manager`])
    /// consults this flag to close the SEC-1 discovered-peer trust gap: a
    /// discovered peer id is attacker-influenced service metadata, so it is
    /// never used as a certificate-CN pin. A discovered peer is only pinned
    /// when a backend supplies an explicit, operator-controlled
    /// [`trust_cert_cn`](PeerConfig::trust_cert_cn); otherwise it is left
    /// unpinned (chain-only) even when `require_peer_cn_match` is set. See
    /// `docs/adr/0029-discovered-peer-cn-pinning.md`.
    #[serde(skip)]
    pub discovered: bool,
}

impl PeerConfig {
    /// Groups used for inbound filtering (accepting messages from this peer).
    /// Returns `inbound_groups` if set, otherwise falls back to `groups`.
    pub fn effective_inbound_groups(&self) -> &[String] {
        self.inbound_groups.as_deref().unwrap_or(&self.groups)
    }

    /// Groups used for outbound filtering (sending messages to this peer).
    /// Returns `outbound_groups` if set, otherwise falls back to `groups`.
    pub fn effective_outbound_groups(&self) -> &[String] {
        self.outbound_groups.as_deref().unwrap_or(&self.groups)
    }

    /// Whether a message from `source_groups` may be sent to this peer
    /// under its outbound groups: always when either list is empty,
    /// otherwise only when they share a group.
    #[must_use]
    pub fn admits_source_groups(&self, source_groups: &[String]) -> bool {
        let outbound = self.effective_outbound_groups();
        source_groups.is_empty()
            || outbound.is_empty()
            || source_groups.iter().any(|g| outbound.contains(g))
    }

    /// Whether a message tagged `tenant_id` from `source_groups` may be
    /// sent to this peer: its tenant scope ([`PeerConfig::serves_tenant`])
    /// and its outbound groups ([`PeerConfig::admits_source_groups`]) both
    /// accept it. Live forwarding applies these two gates among others; the
    /// replay buffer applies exactly these, when buffering and again when
    /// replaying.
    #[must_use]
    pub fn admits_message(&self, tenant_id: Option<&str>, source_groups: &[String]) -> bool {
        self.serves_tenant(tenant_id) && self.admits_source_groups(source_groups)
    }

    /// Returns `true` when this peer's `tenants` scope accepts the
    /// supplied `tenant_id`.
    ///
    /// The matrix:
    ///
    /// | `peer.tenants`           | `tenant_id`          | Result |
    /// |--------------------------|----------------------|--------|
    /// | `[]` (default)           | any (`Some` / `None`) | accept |
    /// | `["*"]`                  | any                  | accept |
    /// | `["alpha", "bravo"]`     | `Some("alpha")`      | accept |
    /// | `["alpha", "bravo"]`     | `Some("charlie")`    | reject |
    /// | `["alpha"]`              | `None`               | reject |
    ///
    /// Untagged messages (`tenant_id = None`) reach only peers
    /// configured as shared (`[]` or `["*"]`). This preserves the
    /// pre-#859 backward-compat contract: a deployment that has never
    /// opted in to tenants sees every message everywhere, but a
    /// deployment that pins a peer to one tenant does NOT leak untagged
    /// traffic into that tenant's slice of the federation graph.
    #[must_use]
    pub fn serves_tenant(&self, tenant_id: Option<&str>) -> bool {
        if self.tenants.is_empty() || self.tenants.iter().any(|s| s == "*") {
            return true;
        }
        match tenant_id {
            Some(t) => self.tenants.iter().any(|s| s == t),
            None => false,
        }
    }
}

fn default_protocol_version() -> u32 {
    2
}

fn default_priority() -> u32 {
    100
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn protocol_display() {
        assert_eq!(Protocol::V1.to_string(), "v1");
        assert_eq!(Protocol::V2.to_string(), "v2");
    }

    #[test]
    fn protocol_parse() {
        assert_eq!("v1".parse::<Protocol>().expect("parse"), Protocol::V1);
        assert_eq!("V1".parse::<Protocol>().expect("parse"), Protocol::V1);
        assert_eq!("v2".parse::<Protocol>().expect("parse"), Protocol::V2);
        assert_eq!("V2".parse::<Protocol>().expect("parse"), Protocol::V2);
        assert!("v3".parse::<Protocol>().is_err());
    }

    #[test]
    fn default_config_values() {
        let cfg = FederationConfig::default();
        assert_eq!(cfg.heartbeat_interval, Duration::from_secs(30));
        assert_eq!(cfg.heartbeat_timeout, Duration::from_secs(90));
        assert_eq!(cfg.health_check_interval, Duration::from_secs(5));
        assert_eq!(cfg.client_timeout, Duration::from_secs(15));
        assert_eq!(cfg.max_message_size, 10_485_760);
        assert_eq!(cfg.reconnect_delay, Duration::from_secs(30));
        assert_eq!(cfg.max_reconnects, -1);
        assert_eq!(cfg.max_hops, 10);
        assert_eq!(cfg.default_group, "__ANON__");
        assert!(cfg.v1_enabled);
        assert!(cfg.v2_enabled);
        assert!(!cfg.skip_hostname_verify);
        assert!(cfg.trust_store_dir.is_none());
        assert!(cfg.pod_id.is_none());
        assert!(cfg.ha_nats_url.is_none());
    }

    #[test]
    fn routing_mode_serde() {
        let json = serde_json::to_string(&RoutingMode::Matrix).expect("serialize");
        assert_eq!(json, "\"matrix\"");

        let parsed: RoutingMode = serde_json::from_str("\"broadcast\"").expect("deserialize");
        assert_eq!(parsed, RoutingMode::Broadcast);
    }

    #[test]
    fn routing_mode_default() {
        assert_eq!(RoutingMode::default(), RoutingMode::Matrix);
    }

    #[test]
    fn peer_config_serde_round_trip() {
        let peer = PeerConfig {
            id: "peer-1".into(),
            address: "10.0.0.1:9001".into(),
            groups: vec!["Alpha".into(), "Bravo".into()],
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: true,
            trust_cert_cn: Some("peer-1-ca".into()),
            routing_mode: RoutingMode::Broadcast,
            protocol_version: 1,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        let json = serde_json::to_string(&peer).expect("serialize");
        let parsed: PeerConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.id, "peer-1");
        assert_eq!(parsed.groups.len(), 2);
        assert_eq!(parsed.routing_mode, RoutingMode::Broadcast);
        assert_eq!(parsed.protocol_version, 1);
    }

    #[test]
    fn topology_role_serializes_snake_case_and_accepts_camel_case_alias() {
        // Dumps must emit the documented snake_case `topology_role`
        // key (matching every sibling field), not the legacy
        // camelCase `topologyRole`.
        let peer = PeerConfig {
            id: "peer-1".into(),
            address: "10.0.0.1:9001".into(),
            groups: vec![],
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: true,
            trust_cert_cn: None,
            routing_mode: RoutingMode::Broadcast,
            protocol_version: 1,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: TopologyRole::Standby,
            discovered: false,
        };
        let json = serde_json::to_string(&peer).expect("serialize");
        assert!(
            json.contains("\"topology_role\""),
            "expected snake_case key in {json}"
        );
        assert!(
            !json.contains("topologyRole"),
            "camelCase key must not appear in {json}"
        );

        // The camelCase alias must still deserialize for backward
        // compatibility with configs dumped by older builds.
        let legacy = r#"{"id":"p","address":"1.2.3.4:9001","groups":[],"enabled":true,"is_outbound":false,"trust_cert_cn":null,"topologyRole":"standby"}"#;
        let parsed: PeerConfig = serde_json::from_str(legacy).expect("deserialize alias");
        assert_eq!(parsed.topology_role, TopologyRole::Standby);
    }

    #[test]
    fn peer_config_default_routing_mode() {
        let json = r#"{"id":"p","address":"1.2.3.4:9001","groups":[],"enabled":true,"is_outbound":false,"trust_cert_cn":null}"#;
        let parsed: PeerConfig = serde_json::from_str(json).expect("deserialize");
        assert_eq!(parsed.routing_mode, RoutingMode::Matrix);
    }

    #[test]
    fn protocol_parse_error_message_contains_input() {
        let err = "v3".parse::<Protocol>().expect_err("should fail for v3");
        assert!(err.to_string().contains("v3"));
    }

    #[test]
    fn protocol_parse_error_is_unknown_protocol_variant() {
        // The migration from anyhow → typed errors must surface the
        // specific [`FederationError::UnknownProtocol`] variant so
        // callers in the binary tier can pattern-match on it instead
        // of grepping the Display string. The lowercased input is
        // preserved verbatim in the variant payload (see `from_str`).
        let err = "v3".parse::<Protocol>().expect_err("should fail for v3");
        match err {
            crate::FederationError::UnknownProtocol(value) => {
                assert_eq!(value, "v3");
            }
            other => panic!("expected UnknownProtocol variant, got {other:?}"),
        }
    }

    #[test]
    fn protocol_parse_error_lowercases_input_in_variant_payload() {
        // FromStr lowercases its argument before matching, so the
        // typed variant must also carry the lowercased token —
        // otherwise a caller matching on `UnknownProtocol("V3")`
        // would silently miss the same input as `"v3"`.
        let err = "V3".parse::<Protocol>().expect_err("should fail for V3");
        match err {
            crate::FederationError::UnknownProtocol(value) => {
                assert_eq!(value, "v3", "FromStr stores the lowercased token");
            }
            other => panic!("expected UnknownProtocol variant, got {other:?}"),
        }
    }

    #[test]
    fn protocol_parse_empty_string_fails() {
        assert!("".parse::<Protocol>().is_err());
    }

    #[test]
    fn protocol_parse_mixed_case() {
        assert_eq!("V1".parse::<Protocol>().expect("parse"), Protocol::V1);
        assert_eq!("v2".parse::<Protocol>().expect("parse"), Protocol::V2);
    }

    #[test]
    fn protocol_equality() {
        assert_eq!(Protocol::V1, Protocol::V1);
        assert_eq!(Protocol::V2, Protocol::V2);
        assert_ne!(Protocol::V1, Protocol::V2);
    }

    #[test]
    fn protocol_clone() {
        let p = Protocol::V1;
        let p2 = p;
        assert_eq!(p, p2);
    }

    #[test]
    fn protocol_debug_format() {
        let debug = format!("{:?}", Protocol::V1);
        assert_eq!(debug, "V1");
    }

    #[test]
    fn routing_mode_serde_matrix() {
        let json = serde_json::to_string(&RoutingMode::Matrix).expect("serialize");
        let parsed: RoutingMode = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, RoutingMode::Matrix);
    }

    #[test]
    fn routing_mode_serde_invalid_value() {
        let result = serde_json::from_str::<RoutingMode>("\"invalid\"");
        assert!(result.is_err());
    }

    #[test]
    fn routing_mode_equality() {
        assert_eq!(RoutingMode::Matrix, RoutingMode::Matrix);
        assert_eq!(RoutingMode::Broadcast, RoutingMode::Broadcast);
        assert_ne!(RoutingMode::Matrix, RoutingMode::Broadcast);
    }

    #[test]
    fn default_config_federate_id() {
        let cfg = FederationConfig::default();
        assert_eq!(cfg.federate_id, "rustgate-federation-1");
    }

    #[test]
    fn default_config_listen_addrs() {
        let cfg = FederationConfig::default();
        assert_eq!(cfg.v1_listen_addr.port(), 9000);
        assert_eq!(cfg.v1_listen_addr.to_string(), "0.0.0.0:9000");
        assert_eq!(cfg.v2_listen_addr.port(), 9001);
        assert_eq!(cfg.v2_listen_addr.to_string(), "0.0.0.0:9001");
    }

    #[test]
    fn default_config_tls_paths() {
        let cfg = FederationConfig::default();
        assert_eq!(cfg.cert_file, PathBuf::from("server.pem"));
        assert_eq!(cfg.key_file, PathBuf::from("server-key.pem"));
        assert_eq!(cfg.ca_file, PathBuf::from("ca.pem"));
    }

    #[test]
    fn default_config_no_peers() {
        let cfg = FederationConfig::default();
        assert!(cfg.peers.is_empty());
    }

    #[test]
    fn default_config_no_store_path() {
        let cfg = FederationConfig::default();
        assert!(cfg.store_path.is_none());
    }

    #[test]
    fn peer_config_with_no_trust_cert() {
        let peer = PeerConfig {
            id: "peer-1".into(),
            address: "10.0.0.1:9001".into(),
            groups: vec![],
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: false,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        let json = serde_json::to_string(&peer).expect("serialize");
        let parsed: PeerConfig = serde_json::from_str(&json).expect("deserialize");
        assert!(parsed.trust_cert_cn.is_none());
    }

    #[test]
    fn peer_config_empty_groups() {
        let peer = PeerConfig {
            id: "peer-1".into(),
            address: "10.0.0.1:9001".into(),
            groups: vec![],
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: false,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        let json = serde_json::to_string(&peer).expect("serialize");
        let parsed: PeerConfig = serde_json::from_str(&json).expect("deserialize");
        assert!(parsed.groups.is_empty());
    }

    #[test]
    fn peer_config_disabled() {
        let peer = PeerConfig {
            id: "peer-1".into(),
            address: "10.0.0.1:9001".into(),
            groups: vec![],
            inbound_groups: None,
            outbound_groups: None,
            enabled: false,
            is_outbound: false,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        assert!(!peer.enabled);
    }

    #[test]
    fn peer_config_multiple_groups_preserved() {
        let groups = vec![
            "Alpha".to_string(),
            "Bravo".to_string(),
            "Charlie".to_string(),
            "Delta".to_string(),
        ];
        let peer = PeerConfig {
            id: "peer-1".into(),
            address: "10.0.0.1:9001".into(),
            groups: groups.clone(),
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: true,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        let json = serde_json::to_string(&peer).expect("serialize");
        let parsed: PeerConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.groups, groups);
    }

    #[test]
    fn peer_config_protocol_version_default() {
        let json = r#"{"id":"p","address":"1.2.3.4:9001","groups":[],"enabled":true,"is_outbound":false,"trust_cert_cn":null}"#;
        let parsed: PeerConfig = serde_json::from_str(json).expect("deserialize");
        assert_eq!(parsed.protocol_version, 2);
    }

    #[test]
    fn peer_config_protocol_version_v1() {
        let peer = PeerConfig {
            id: "legacy-peer".into(),
            address: "10.0.0.1:9000".into(),
            groups: vec!["Alpha".into()],
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: true,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 1,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        let json = serde_json::to_string(&peer).expect("serialize");
        let parsed: PeerConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.protocol_version, 1);
    }

    #[test]
    fn effective_groups_fallback_to_groups() {
        let peer = PeerConfig {
            id: "p".into(),
            address: "1.2.3.4:9001".into(),
            groups: vec!["Alpha".into(), "Bravo".into()],
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: true,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        assert_eq!(peer.effective_inbound_groups(), &["Alpha", "Bravo"]);
        assert_eq!(peer.effective_outbound_groups(), &["Alpha", "Bravo"]);
    }

    #[test]
    fn effective_groups_directional_override() {
        let peer = PeerConfig {
            id: "p".into(),
            address: "1.2.3.4:9001".into(),
            groups: vec!["Alpha".into()],
            inbound_groups: Some(vec!["Inbound1".into(), "Inbound2".into()]),
            outbound_groups: Some(vec!["Outbound1".into()]),
            enabled: true,
            is_outbound: true,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        assert_eq!(peer.effective_inbound_groups(), &["Inbound1", "Inbound2"]);
        assert_eq!(peer.effective_outbound_groups(), &["Outbound1"]);
    }

    #[test]
    fn effective_groups_partial_override() {
        let peer = PeerConfig {
            id: "p".into(),
            address: "1.2.3.4:9001".into(),
            groups: vec!["Alpha".into()],
            inbound_groups: Some(vec!["Inbound1".into()]),
            outbound_groups: None,
            enabled: true,
            is_outbound: true,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        assert_eq!(peer.effective_inbound_groups(), &["Inbound1"]);
        // outbound falls back to groups
        assert_eq!(peer.effective_outbound_groups(), &["Alpha"]);
    }

    #[test]
    fn directional_groups_serde_round_trip() {
        let peer = PeerConfig {
            id: "p".into(),
            address: "1.2.3.4:9001".into(),
            groups: vec!["Alpha".into()],
            inbound_groups: Some(vec!["In1".into()]),
            outbound_groups: Some(vec!["Out1".into(), "Out2".into()]),
            enabled: true,
            is_outbound: true,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        let json = serde_json::to_string(&peer).expect("serialize");
        assert!(json.contains("inbound_groups"));
        assert!(json.contains("outbound_groups"));

        let parsed: PeerConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.inbound_groups, Some(vec!["In1".into()]));
        assert_eq!(
            parsed.outbound_groups,
            Some(vec!["Out1".into(), "Out2".into()])
        );
    }

    #[test]
    fn directional_groups_omitted_in_json_when_none() {
        let peer = PeerConfig {
            id: "p".into(),
            address: "1.2.3.4:9001".into(),
            groups: vec!["Alpha".into()],
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: true,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        let json = serde_json::to_string(&peer).expect("serialize");
        assert!(!json.contains("inbound_groups"));
        assert!(!json.contains("outbound_groups"));
    }

    #[test]
    fn federation_config_clone() {
        let cfg = FederationConfig::default();
        let cfg2 = cfg.clone();
        assert_eq!(cfg2.federate_id, cfg.federate_id);
        assert_eq!(cfg2.v1_listen_addr, cfg.v1_listen_addr);
        assert_eq!(cfg2.v2_listen_addr, cfg.v2_listen_addr);
        assert_eq!(cfg2.v1_enabled, cfg.v1_enabled);
        assert_eq!(cfg2.v2_enabled, cfg.v2_enabled);
        assert_eq!(cfg2.max_hops, cfg.max_hops);
        assert_eq!(cfg2.max_message_size, cfg.max_message_size);
        assert_eq!(cfg2.health_check_interval, cfg.health_check_interval);
        assert_eq!(cfg2.client_timeout, cfg.client_timeout);
    }

    #[test]
    fn peer_config_rejects_unknown_field() {
        let json = r#"{"id":"p","address":"1.2.3.4:9001","groups":[],"enabled":true,"is_outbound":false,"trust_cert_cn":null,"bogus":42}"#;
        let result = serde_json::from_str::<PeerConfig>(json);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("unknown field"),
            "error should mention unknown field: {err}"
        );
    }

    #[test]
    fn peer_config_discovered_defaults_false_and_is_not_serialized() {
        // The `discovered` provenance marker is `#[serde(skip)]`: it must
        // never appear in serialized output and must default to `false` on
        // deserialize (static-peer default). Discovery backends set it in
        // code, not on the wire.
        let json = r#"{"id":"p","address":"1.2.3.4:9001","groups":[],"enabled":true,"is_outbound":false,"trust_cert_cn":null}"#;
        let parsed: PeerConfig = serde_json::from_str(json).expect("deserialize");
        assert!(
            !parsed.discovered,
            "static peers default to discovered=false"
        );

        let mut peer = parsed;
        peer.discovered = true;
        let dumped = serde_json::to_string(&peer).expect("serialize");
        assert!(
            !dumped.contains("discovered"),
            "discovered must be skipped in serialized output: {dumped}"
        );
    }

    #[test]
    fn peer_config_rejects_discovered_key_on_the_wire() {
        // Because the field is `#[serde(skip)]`, a config file that (wrongly)
        // sets `discovered` hits `deny_unknown_fields` and is rejected — the
        // marker is code-internal, not an operator knob.
        let json = r#"{"id":"p","address":"1.2.3.4:9001","groups":[],"enabled":true,"is_outbound":false,"trust_cert_cn":null,"discovered":true}"#;
        let result = serde_json::from_str::<PeerConfig>(json);
        assert!(
            result.is_err(),
            "a wire `discovered` key must be rejected as unknown"
        );
    }

    // ---------------------------------------------------------------
    // CompressionKind serde + PeerConfig integration (issue #905)
    // ---------------------------------------------------------------

    #[test]
    fn compression_kind_serializes_as_lowercase_gzip() {
        let json = serde_json::to_string(&CompressionKind::Gzip).expect("serialize");
        assert_eq!(json, "\"gzip\"");
    }

    #[test]
    fn compression_kind_serializes_as_lowercase_zstd() {
        let json = serde_json::to_string(&CompressionKind::Zstd).expect("serialize");
        assert_eq!(json, "\"zstd\"");
    }

    #[test]
    fn compression_kind_deserializes_from_lowercase_tokens() {
        let gz: CompressionKind = serde_json::from_str("\"gzip\"").expect("deserialize gzip");
        let zs: CompressionKind = serde_json::from_str("\"zstd\"").expect("deserialize zstd");
        assert_eq!(gz, CompressionKind::Gzip);
        assert_eq!(zs, CompressionKind::Zstd);
    }

    #[test]
    fn compression_kind_rejects_unknown_codec() {
        // A future refactor that silently fell back to `Gzip` on an
        // unrecognised token would mask an operator typo ("snappy",
        // "lz4", "brotli"); the rejection is the contract.
        let err = serde_json::from_str::<CompressionKind>("\"snappy\"").unwrap_err();
        assert!(
            err.to_string().contains("unknown variant"),
            "error should mention unknown variant: {err}"
        );
    }

    #[test]
    fn compression_kind_is_copy_and_equatable() {
        // Pins that a future `#[derive]` edit does not drop `Copy` — the
        // field is passed by value through three layers (PeerConfig →
        // V2ClientConfig → tonic codec mapping) so losing `Copy` would
        // force unnecessary clones everywhere.
        let a = CompressionKind::Gzip;
        let b = a; // would fail to compile if Copy were dropped
        assert_eq!(a, b);
        assert_ne!(CompressionKind::Gzip, CompressionKind::Zstd);
    }

    #[test]
    fn peer_config_compression_defaults_to_none_when_omitted() {
        // Backward-compat pin: pre-#905 config files have no
        // `compression` key and must still deserialize.
        let json = r#"{"id":"p","address":"1.2.3.4:9001","groups":[],"enabled":true,"is_outbound":false,"trust_cert_cn":null}"#;
        let parsed: PeerConfig = serde_json::from_str(json).expect("deserialize");
        assert!(parsed.compression.is_none());
    }

    #[test]
    fn peer_config_compression_is_skipped_when_none() {
        // Pin the `skip_serializing_if = "Option::is_none"` attribute:
        // config dumps for peers that have not opted into compression
        // must not emit a `"compression":null` field, keeping TOML/JSON
        // diffs identical to pre-#905 output.
        let peer = PeerConfig {
            id: "quiet".into(),
            address: "10.0.0.1:9001".into(),
            groups: vec![],
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: false,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        let json = serde_json::to_string(&peer).expect("serialize");
        assert!(
            !json.contains("compression"),
            "expected `compression` to be skipped when None, got: {json}"
        );
    }

    #[test]
    fn peer_config_with_compression_round_trips_through_json() {
        // End-to-end pin: set compression, serialize, deserialize,
        // confirm the codec choice survives wire round-trip.
        let peer = PeerConfig {
            id: "loud".into(),
            address: "10.0.0.2:9001".into(),
            groups: vec![],
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: true,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: Some(CompressionKind::Zstd),
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        let json = serde_json::to_string(&peer).expect("serialize");
        assert!(json.contains("\"zstd\""), "expected zstd token: {json}");
        let parsed: PeerConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.compression, Some(CompressionKind::Zstd));
    }

    #[test]
    fn peer_config_compression_gzip_round_trip() {
        let peer = PeerConfig {
            id: "gz".into(),
            address: "10.0.0.3:9001".into(),
            groups: vec![],
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: true,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 2,
            jwt_token: None,
            region: None,
            zone: None,
            priority: 100,
            compression: Some(CompressionKind::Gzip),
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        };
        let json = serde_json::to_string(&peer).expect("serialize");
        let parsed: PeerConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.compression, Some(CompressionKind::Gzip));
    }
}

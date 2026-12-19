// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Federation manager — orchestrates all federation peer connections.
//!
//! The manager owns the V1 and V2 inbound servers and outbound clients,
//! routing messages between federation peers and the local system
//! via callbacks. It does not directly depend on the Router or NATS;
//! integration with those systems happens at the wiring layer
//! (e.g., in `rustgate-server`).

use std::collections::HashMap;
// `HashSet` is only used by the v2-gated inbound group-allowlist projection
// (`allowed_peer_groups_from_peers`), so gating its import keeps non-v2 builds
// free of an unused-import warning (-Dwarnings) (#1508).
#[cfg(feature = "v2")]
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rustgate_core::masking::hash_cn;
use rustgate_core::message::Metadata;
use rustgate_core::secrets::{SecretFileOpts, read_secret_file};
use rustgate_core::{PeerId, audit};
use rustls::RootCertStore;
#[cfg(feature = "v2")]
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::config::FederationConfig;
use crate::connector::{OutboundConnector, PeerConnector};
use crate::dedup::MessageDedup;
use crate::error::{FederationError, Result};
use crate::peer::{PeerHandle, PeerStatus};
use crate::replay_buffer::{BufferedMessage, ReplayBuffer};
use crate::replay_persist::ReplayStore;
use crate::trust_store::TrustStore;
use crate::v1::{V1Client, V1Server};

rustgate_core::on_callback!(
    /// Callback invoked for each non-heartbeat message received from a federation peer.
    ///
    /// Arguments: `(peer_id_or_cn, raw_payload_bytes, trace_context)`.
    ///
    /// F-113: `peer_id_or_cn` is a typed [`PeerId`] (the V2 callback site
    /// already owns the typed value via `peer.id.clone()` on the client
    /// side and via `PeerId::new(cn)` on the server side; the V1 client
    /// side passes the same typed value through `OnMessage`). Downstream
    /// consumers in `rustgate-server` extract the inner string with
    /// `peer_id.as_str()` when they need to interface with the router's
    /// existing `&str` API surface.
    ///
    /// Closes #852 (PR-C): the third argument is the parsed inbound
    /// W3C [`rustgate_core::TraceContext`] from the gRPC `traceparent`
    /// metadata header. The receiving end persists it on
    /// `RoutableMessage::metadata.trace_context` so the upstream trace
    /// continues across local routing and onto any further federation
    /// egress. V1 federation peers do not carry W3C trace context (the
    /// V1 wire format predates this PR); V1's `OnMessage` site passes
    /// `None`.
    ///
    /// The caller is responsible for provenance checking, format conversion,
    /// and routing the message to local clients (e.g., via the Router).
    ///
    /// NOTE: Uses `Fn` (not `AsyncFn`) because `dyn AsyncFn` is not object-safe
    /// as of Rust 1.93. Async work is dispatched via `spawn_background()` inside
    /// the closure body. Revisit when `dyn AsyncFn` stabilizes for trait objects.
    pub OnInbound,
    PeerId,
    Bytes,
    Option<rustgate_core::TraceContext>
);

/// Capacity for HA peer adoption/loss event channels.
///
/// Bounds memory growth under rapid peer state changes while providing
/// enough headroom for normal churn. Events that exceed capacity are
/// dropped with a warning log.
#[cfg(feature = "ha")]
const HA_CHANNEL_CAPACITY: usize = 256;

/// Type alias for the shared replay buffers map.
type SharedReplayBuffers = Arc<Mutex<HashMap<PeerId, ReplayBuffer>>>;

/// Wraps either a V1 or V2 outbound federation client.
enum FederationClient {
    V1(V1Client),
    #[cfg(feature = "v2")]
    V2(crate::v2::client::V2Client),
}

impl std::fmt::Debug for FederationClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V1(_) => write!(f, "FederationClient::V1"),
            #[cfg(feature = "v2")]
            Self::V2(_) => write!(f, "FederationClient::V2"),
        }
    }
}

/// Orchestrates all federation peer connections.
///
/// Manages the V1/V2 inbound servers and outbound clients, providing:
/// - Lifecycle management (start/shutdown)
/// - Inbound message routing via callback
/// - Outbound message forwarding with group-aware filtering
/// - Peer status tracking and reporting
pub struct FederationManager {
    config: FederationConfig,
    connector: Option<OutboundConnector>,
    v1_server: Option<V1Server>,
    #[cfg(feature = "v2")]
    v2_server_handle: Option<JoinHandle<std::result::Result<(), tonic::transport::Error>>>,
    clients: HashMap<PeerId, Arc<FederationClient>>,
    peers: HashMap<PeerId, Arc<PeerHandle>>,
    /// Peers left unconnected because the HA claim store was unreachable
    /// when they were added. [`Self::swap_peers`] tries them again.
    unclaimed: std::collections::HashSet<PeerId>,
    running: bool,

    /// SEC-1: when set, every outbound peer without an explicit
    /// [`crate::config::PeerConfig::trust_cert_cn`] is pinned to its
    /// configured `id`; peers that *do* set `trust_cert_cn` are always
    /// pinned regardless. Off by default (only explicit `trust_cert_cn`
    /// pins are enforced). Wired from `--federation-require-peer-cn-match`
    /// via [`FederationManager::with_require_peer_cn_match`]. Enforcement
    /// currently covers V1 peers; V2 (gRPC) is a tracked follow-up.
    require_peer_cn_match: bool,

    // Connection materials stored during start() for reuse by adopt_peer()
    on_inbound: Option<OnInbound>,
    v1_dedup: Option<Arc<Mutex<MessageDedup>>>,
    #[cfg(feature = "v2")]
    v2_tls_config: Option<tonic::transport::ClientTlsConfig>,
    /// Merged CA PEM used for TLS (base CA + trust store).
    ca_pem: Option<String>,
    /// Live trust store for dynamic TLS refresh (kept alive for the
    /// `DynamicCertVerifier` closure and the REST API).
    trust_store: Option<Arc<TrustStore>>,
    /// Per-peer replay buffers for reconnection catch-up.
    replay_buffers: SharedReplayBuffers,
    /// Optional disk-backed store for replay buffers (issue #557).
    /// When set, every push/eviction/clear is mirrored so buffers
    /// survive server restarts.
    replay_store: Option<Arc<ReplayStore>>,

    // ── HA subsystem ─────────────────────────────────────────────────
    #[cfg(feature = "ha")]
    claim_manager: Option<crate::ha::claims::ClaimManager>,
    #[cfg(feature = "ha")]
    connection_registry: Option<crate::ha::registry::ConnectionRegistry>,
    #[cfg(feature = "ha")]
    ha_adopt_rx: Option<tokio::sync::mpsc::Receiver<PeerId>>,
    #[cfg(feature = "ha")]
    ha_lost_rx: Option<tokio::sync::mpsc::Receiver<PeerId>>,

    // ── Mesh routing (issue #855) ────────────────────────────────────
    /// Optional mesh router for multi-hop forwarding between peers.
    ///
    /// `None` (default) preserves the historical hub-and-spoke
    /// behavior; callers that opt into mesh routing install a router
    /// via [`FederationManager::install_mesh_router`] before `start()`.
    /// Direct-neighbor routes are installed/withdrawn when peers
    /// connect or disconnect; multi-hop forwarding decisions live on
    /// [`crate::mesh::MeshRouter::should_forward`].
    #[cfg(feature = "mesh-routing")]
    mesh: Option<Arc<crate::mesh::MeshRouter>>,
}

/// Aggregated status snapshot of the federation subsystem.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FederationStatus {
    /// Whether the federation manager is running.
    pub running: bool,
    /// Whether the V1 inbound server is active.
    pub v1_server_active: bool,
    /// Whether the V2 gRPC inbound server is active.
    pub v2_server_active: bool,
    /// Total number of configured peers.
    pub total_peers: usize,
    /// Number of currently connected peers.
    pub connected_peers: usize,
    /// Per-peer status snapshots.
    pub peers: Vec<PeerStatus>,
    /// Whether HA (distributed peer ownership) is enabled.
    pub ha_enabled: bool,
    /// Pod identifier (only set when HA is active).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_id: Option<String>,
}

impl std::fmt::Debug for FederationManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederationManager")
            .field("config", &self.config)
            .field("running", &self.running)
            .field("peers", &self.peers.len())
            .field("clients", &self.clients.len())
            .finish_non_exhaustive()
    }
}

/// Summary of changes applied by [`FederationManager::swap_peers`].
#[derive(Debug, Default, Clone)]
pub struct PeerSwapDiff {
    /// Peer IDs newly added.
    pub added: Vec<PeerId>,
    /// Peer IDs removed (and disconnected).
    pub removed: Vec<PeerId>,
    /// Peer IDs whose configuration was unchanged.
    pub unchanged: Vec<PeerId>,
    /// Peers that failed to start, paired with the error message that caused
    /// the failure. Surfacing the reason here lets callers (e.g. the hot
    /// reloader) emit per-peer diagnostics instead of only a count.
    pub failed: Vec<(PeerId, String)>,
    /// Some peers are unconnected because the HA claim store was unreachable
    /// when they were added. Making the same swap again tries them again.
    pub retry: bool,
}

/// Sort peers for routing preference: same-region first, then by
/// latency (ascending), then by priority (ascending).
///
/// Peers with zero latency (no RTT samples) sort after peers with data
/// to avoid routing to unmeasured peers when measured alternatives exist.
fn sort_peers_by_preference(
    peers: &mut [(PeerId, Arc<FederationClient>, Arc<PeerHandle>)],
    local_region: Option<&str>,
) {
    peers.sort_by(|a, b| crate::peer::compare_routing_preference(&a.2, &b.2, local_region));
}

/// Build the per-peer inbound group allowlist the V2 service enforces.
///
/// Maps each configured peer's id to the set of groups it is authorized to
/// claim on inbound events — its `inbound_groups` when set, otherwise its
/// `groups` (via [`crate::config::PeerConfig::effective_inbound_groups`]).
/// Wiring this into the service activates the inbound enforcement that ships
/// in the RPC paths but was previously never populated in production (#1508).
#[cfg(feature = "v2")]
fn allowed_peer_groups_from_peers(
    peers: &[crate::config::PeerConfig],
) -> HashMap<String, HashSet<String>> {
    peers
        .iter()
        .map(|p| {
            (
                p.id.to_string(),
                p.effective_inbound_groups().iter().cloned().collect(),
            )
        })
        .collect()
}

/// Structural equality of two peer configurations for hot-reload diffing.
///
/// Destructures so that a field added to [`PeerConfig`] does not compile
/// until someone decides whether a change to it replaces the peer: a field
/// left out here is silently ignored on reload.
///
/// [`PeerConfig`]: crate::config::PeerConfig
fn peers_equal(a: &crate::config::PeerConfig, b: &crate::config::PeerConfig) -> bool {
    let crate::config::PeerConfig {
        id,
        address,
        groups,
        inbound_groups,
        outbound_groups,
        enabled,
        is_outbound,
        trust_cert_cn,
        routing_mode,
        protocol_version,
        jwt_token,
        region,
        zone,
        priority,
        compression,
        tenants,
        topology_role,
        // Where the peer came from, not a setting: a peer moving between
        // static and discovered sourcing must not drop its connection.
        discovered: _,
    } = a;
    *id == b.id
        && *address == b.address
        && *groups == b.groups
        && *inbound_groups == b.inbound_groups
        && *outbound_groups == b.outbound_groups
        && *enabled == b.enabled
        && *is_outbound == b.is_outbound
        && *trust_cert_cn == b.trust_cert_cn
        && *routing_mode == b.routing_mode
        && *protocol_version == b.protocol_version
        && *jwt_token == b.jwt_token
        && *region == b.region
        && *zone == b.zone
        && *priority == b.priority
        && *compression == b.compression
        && *tenants == b.tenants
        && *topology_role == b.topology_role
}

fn unsupported_protocol(version: u32, peer_id: &PeerId) -> FederationError {
    FederationError::other(format!(
        "unsupported protocol version {version} for peer {peer_id}"
    ))
}

/// Parse the socket address an outbound peer is configured with.
fn parse_peer_address(peer: &crate::config::PeerConfig) -> Result<std::net::SocketAddr> {
    peer.address
        .parse()
        .map_err(|e| FederationError::InvalidPeerAddress {
            address: peer.address.clone(),
            source: e,
        })
}

/// Carry `prev`'s settings over to the discovered `peer` with the same id
/// wherever discovery left them unset.
///
/// Most discovery backends cannot express these settings, so a discovered
/// peer arrives with their defaults. Taking those at face value would clear
/// what an operator set: a pinned certificate CN, a tenant scope, a standby
/// role. Discovery can change one of these settings, but not return it to
/// its default.
fn keep_settings_discovery_left_unset(
    peer: &mut crate::config::PeerConfig,
    prev: &crate::config::PeerConfig,
) {
    if peer.tenants.is_empty() {
        peer.tenants.clone_from(&prev.tenants);
    }
    // A blank CN counts as unset, as in `resolve_pinned_peer_cn`.
    if peer
        .trust_cert_cn
        .as_deref()
        .is_none_or(|cn| cn.trim().is_empty())
    {
        peer.trust_cert_cn.clone_from(&prev.trust_cert_cn);
    }
    if peer.jwt_token.is_none() {
        peer.jwt_token.clone_from(&prev.jwt_token);
    }
    if peer.compression.is_none() {
        peer.compression = prev.compression;
    }
    if peer.topology_role == crate::config::TopologyRole::default() {
        peer.topology_role = prev.topology_role;
    }
    if peer.routing_mode == crate::config::RoutingMode::default() {
        peer.routing_mode = prev.routing_mode;
    }
}

/// Resolve the pinned certificate CN for an outbound peer (SEC-1).
///
/// Precedence:
/// 1. An explicit, non-empty [`crate::config::PeerConfig::trust_cert_cn`]
///    is **always** the pin (per-peer opt-in, honoured regardless of the
///    global flag). For discovered peers this is the operator-supplied CN
///    carried in backend metadata (Consul `rustgate-trust-cn`, etcd
///    `trust-cn=`, DNS-SD `trust_cn=`).
/// 2. Otherwise, when `require_match` is set **and the peer is static**
///    (operator-authored config), the peer is pinned to its configured
///    `id`. The id of a static peer is trusted operator input.
/// 3. Otherwise the peer is unpinned (`None`) — chain-only validation.
///
/// **SEC-1 discovered-peer gap.** A peer synthesized by a discovery backend
/// (`peer_config.discovered == true`) is *never* pinned to its `id`, even
/// under `require_match`: a discovered id is attacker-influenced service
/// metadata, and pinning to it would let whoever controls the discovery
/// backend nominate the CN the connection trusts. Such a peer is left
/// unpinned and a [`audit::federation_discovered_peer_unpinned`] event is
/// emitted so operators can attach a trusted CN via backend metadata. See
/// `docs/adr/0029-discovered-peer-cn-pinning.md`.
///
/// A blank `trust_cert_cn` (`Some("")`) is treated as unset and falls
/// through to the flag-driven default rather than pinning to the empty
/// string (which no certificate CN can legitimately match).
fn resolve_pinned_peer_cn(
    require_match: bool,
    peer_config: &crate::config::PeerConfig,
) -> Option<String> {
    let pin = pinned_peer_cn(require_match, peer_config);
    if pin.is_none() && require_match && peer_config.discovered {
        // SEC-1: refuse to derive a CN pin from an attacker-influenced
        // discovery id. Leave the peer unpinned (chain-only) and record
        // the residual gap for operators.
        warn!(
            peer_id = %peer_config.id,
            address = %peer_config.address,
            "discovered peer left CN-unpinned under require_peer_cn_match: \
             no trusted CN in discovery metadata; pinning to the discovery \
             id is refused (SEC-1). Attach a trusted CN via backend metadata."
        );
        audit::federation_discovered_peer_unpinned(&peer_config.id, &peer_config.address);
    }
    pin
}

/// The CN [`resolve_pinned_peer_cn`] pins a peer to, without reporting a
/// discovered peer that is left unpinned.
fn pinned_peer_cn(require_match: bool, peer_config: &crate::config::PeerConfig) -> Option<String> {
    match peer_config.trust_cert_cn.as_deref() {
        Some(cn) if !cn.trim().is_empty() => Some(cn.to_string()),
        _ if require_match && !peer_config.discovered => Some(peer_config.id.to_string()),
        _ => None,
    }
}

/// Whether `e` means the HA claim store could not be reached, as opposed to
/// something wrong with the peer.
fn is_claim_store_outage(e: &FederationError) -> bool {
    matches!(
        e,
        FederationError::Storage(_) | FederationError::Timeout { .. }
    )
}

impl FederationManager {
    /// Create a new federation manager from configuration.
    ///
    /// Does not start any connections — call `start()` to begin.
    pub fn new(config: FederationConfig) -> Self {
        Self {
            config,
            connector: None,
            v1_server: None,
            #[cfg(feature = "v2")]
            v2_server_handle: None,
            clients: HashMap::new(),
            peers: HashMap::new(),
            unclaimed: std::collections::HashSet::new(),
            running: false,
            require_peer_cn_match: false,
            on_inbound: None,
            v1_dedup: None,
            #[cfg(feature = "v2")]
            v2_tls_config: None,
            ca_pem: None,
            trust_store: None,
            replay_buffers: Arc::new(Mutex::new(HashMap::new())),
            replay_store: None,
            #[cfg(feature = "ha")]
            claim_manager: None,
            #[cfg(feature = "ha")]
            connection_registry: None,
            #[cfg(feature = "ha")]
            ha_adopt_rx: None,
            #[cfg(feature = "ha")]
            ha_lost_rx: None,
            #[cfg(feature = "mesh-routing")]
            mesh: None,
        }
    }

    /// Require every outbound peer's presented certificate CN to match a
    /// pinned identity (SEC-1).
    ///
    /// When `true`, a peer with no explicit
    /// [`crate::config::PeerConfig::trust_cert_cn`] is pinned to its
    /// configured `id`; a peer that *does* set `trust_cert_cn` is always
    /// pinned to that value regardless of this flag. When `false` (the
    /// default), only peers that set `trust_cert_cn` are pinned, preserving
    /// historical chain-only behaviour for everyone else.
    ///
    /// Enforcement covers both transports: **V1** via a post-handshake CN
    /// comparison (`v1/client.rs`), and **V2** (gRPC) via a CN-pinning rustls
    /// [`rustls::client::danger::ServerCertVerifier`] installed on the tonic
    /// channel (`connector::build_pinned_server_cert_verifier`), since tonic
    /// never surfaces the server leaf certificate to application code.
    #[must_use]
    pub fn with_require_peer_cn_match(mut self, require: bool) -> Self {
        self.require_peer_cn_match = require;
        self
    }

    /// Install a mesh router. Must be called before [`Self::start`] so
    /// that connect/disconnect events seen during startup are mirrored
    /// into the routing table.
    ///
    /// Replaces any previously-installed router; when `None`, the
    /// manager reverts to hub-and-spoke behavior.
    #[cfg(feature = "mesh-routing")]
    pub fn install_mesh_router(&mut self, router: Option<Arc<crate::mesh::MeshRouter>>) {
        self.mesh = router;
    }

    /// Borrow the installed mesh router, if any.
    #[cfg(feature = "mesh-routing")]
    pub fn mesh_router(&self) -> Option<Arc<crate::mesh::MeshRouter>> {
        self.mesh.as_ref().map(Arc::clone)
    }

    /// Internal helper: notify the mesh router that a peer became a
    /// direct neighbor. No-op when no router is installed.
    #[cfg(feature = "mesh-routing")]
    fn mesh_notify_neighbor_up(&self, peer_id: &PeerId) {
        if let Some(ref mesh) = self.mesh {
            mesh.add_direct_neighbor(peer_id);
        }
    }

    /// Internal helper: notify the mesh router that a peer is no longer
    /// reachable. No-op when no router is installed.
    #[cfg(feature = "mesh-routing")]
    fn mesh_notify_neighbor_down(&self, peer_id: &PeerId) {
        if let Some(ref mesh) = self.mesh {
            let _ = mesh.withdraw_neighbor(peer_id);
        }
    }

    /// Start the federation manager.
    ///
    /// Creates the TLS connector, starts the V1/V2 inbound servers (if enabled),
    /// and initiates outbound connections to all configured peers.
    ///
    /// The `on_inbound` callback is invoked for every non-heartbeat message
    /// received from any federation peer (both inbound and outbound connections).
    pub async fn start(&mut self, on_inbound: OnInbound) -> Result<()> {
        if self.running {
            return Err(FederationError::AlreadyRunning);
        }

        // Open the persistent replay store (issue #557) and rehydrate any
        // entries persisted from a previous run before we accept connections.
        //
        // Ordering matters: this MUST run before the V1/V2 federation
        // listeners bind below. If a peer reconnects between bind and
        // rehydrate, its `messages_since(seq)` query would race against
        // an empty in-memory buffer and the operator would see a
        // spurious "no replay available" gap on the very restart that
        // persistence is supposed to cover.
        if let Some(dir) = self.config.replay_buffer_dir.clone() {
            match ReplayStore::open(&dir, self.config.replay_max_bytes) {
                Ok(store) => {
                    let store = Arc::new(store);
                    self.replay_store = Some(Arc::clone(&store));
                    self.rehydrate_replay_buffers_from_store(&store);
                    info!(
                        dir = %dir.display(),
                        max_bytes = self.config.replay_max_bytes,
                        "federation replay buffer persistence enabled"
                    );
                }
                Err(e) => {
                    warn!(
                        dir = %dir.display(),
                        error = %e,
                        "failed to open federation replay store; persistence disabled"
                    );
                }
            }
        }

        // Read TLS certificate material. The private key is secret
        // material — route through the shared `read_secret_file` helper
        // for the unified perm/size/empty/UTF-8 discipline. The 16 KiB
        // cap covers RSA-4096 PKCS#8 PEM with comfortable headroom; the
        // 8 KiB token default is too tight for some private-key formats.
        let cert_pem = std::fs::read_to_string(&self.config.cert_file)
            .map_err(|e| FederationError::io("read cert file", e))?;
        let key_pem = read_secret_file(
            &self.config.key_file,
            &SecretFileOpts::with_max_bytes(16 * 1024),
        )
        .map_err(|e| FederationError::other(format!("read key file: {e}")))?;
        let ca_pem = std::fs::read_to_string(&self.config.ca_file)
            .map_err(|e| FederationError::io("read CA file", e))?;

        // Load trust store if configured. The trust store provides dynamic
        // CA management — certificates can be added/removed at runtime via
        // the REST API, and changes take effect on the next TLS handshake
        // without restarting.
        //
        // The merged PEM (base CA + current trust store certs) is still
        // built for V2/tonic which doesn't support dynamic verification,
        // and for outbound connectors. The inbound V1 server uses a
        // DynamicCertVerifier that queries the live trust store.
        let trust_store: Option<Arc<TrustStore>> =
            if let Some(ref dir) = self.config.trust_store_dir {
                let ts = TrustStore::load_from_directory(dir)?;
                let count = ts.count()?;
                if count == 0 {
                    info!(dir = %dir.display(), "trust store loaded (empty — using base CA only)");
                } else {
                    info!(
                        dir = %dir.display(),
                        base_ca = %self.config.ca_file.display(),
                        trust_store_certs = count,
                        "loaded trust store certificates"
                    );
                }
                Some(Arc::new(ts))
            } else {
                None
            };

        // The dynamic verifier and connector layer the live trust store
        // over this, so it must be the CA file alone: with boot-time trust
        // store certificates baked in, removing one would never take effect.
        let base_ca_pem = ca_pem.clone();

        // Build merged CA PEM for components that can't use dynamic verification
        // (V2/tonic, initial outbound connector, adopt_peer).
        let ca_pem = if let Some(ref ts) = trust_store {
            let mut merged = ca_pem;
            merged.push('\n');
            merged.push_str(&ts.certificates_pem()?);
            merged
        } else {
            ca_pem
        };

        // Let the API tell a caller when removing a CA from the store does
        // not stop it being trusted: it is also in the CA file, or V2, which
        // cannot reload, loaded it from the merged PEM above.
        if let Some(ref ts) = trust_store {
            #[cfg(feature = "v2")]
            let v2_pem = self.config.v2_enabled.then_some(ca_pem.as_bytes());
            #[cfg(not(feature = "v2"))]
            let v2_pem: Option<&[u8]> = None;
            ts.record_other_trust(base_ca_pem.as_bytes(), v2_pem);
        }

        self.trust_store = trust_store;

        // Create outbound connector (used by V1 clients).
        // When a trust store is configured, use a DynamicPeerConnector
        // that rebuilds its TLS config when CAs change.
        let connector: OutboundConnector = if let Some(ref ts) = self.trust_store {
            let ts_clone = Arc::clone(ts);
            let base_ca = base_ca_pem.clone().into_bytes();
            let provider = Arc::new(move || {
                let current_gen = ts_clone.generation();
                let store = ts_clone
                    .build_root_cert_store_with_base(&base_ca)
                    .unwrap_or_else(|e| {
                        warn!(
                            error = %e,
                            "failed to build root store with base CA, \
                             falling back to trust store CAs only — \
                             clients signed by the base CA may be rejected"
                        );
                        match ts_clone.build_root_cert_store() {
                            Ok(s) => s,
                            Err(e2) => {
                                error!(
                                    error = %e2,
                                    "trust store lock poisoned — returning empty root store, \
                                     CA verification is disabled"
                                );
                                RootCertStore::empty()
                            }
                        }
                    });
                (current_gen, store)
            });
            let dynamic = crate::connector::DynamicPeerConnector::new(
                &cert_pem,
                &key_pem,
                provider,
                self.config.skip_hostname_verify,
            )?;
            info!(
                "outbound federation using dynamic connector (trust store changes take effect on next connection)"
            );
            OutboundConnector::Dynamic(dynamic)
        } else {
            let static_connector = PeerConnector::from_pem(
                &cert_pem,
                &key_pem,
                &ca_pem,
                self.config.skip_hostname_verify,
            )?;
            OutboundConnector::Static(static_connector)
        };
        self.connector = Some(connector.clone());

        // Store connection materials for reuse by adopt_peer()
        self.on_inbound = Some(Arc::clone(&on_inbound));
        self.ca_pem = Some(ca_pem.clone());

        // Shared dedup cache for V1 loop detection.
        // V1 has no provenance metadata, so we detect loops by
        // remembering recently-seen (uid, time) pairs from CoT XML.
        let v1_dedup: Arc<Mutex<MessageDedup>> = Arc::new(Mutex::new(MessageDedup::new()));
        self.v1_dedup = Some(Arc::clone(&v1_dedup));

        // Start V1 inbound server if enabled
        if self.config.v1_enabled {
            let tls_config = rustgate_tls::TlsConfig::from_pem(&cert_pem, &key_pem, &ca_pem)?;

            let on_v1_server =
                Self::create_v1_dedup_callback(&v1_dedup, &on_inbound, "inbound server");

            // When a trust store is configured, use a DynamicCertVerifier
            // so that CA changes take effect on the next TLS handshake
            // without restarting the server.
            let server = if let Some(ref ts) = self.trust_store {
                let ts_clone = Arc::clone(ts);
                let base_ca = base_ca_pem.clone().into_bytes();
                let crls = tls_config.crls().to_vec();

                let dynamic_verifier = rustgate_tls::DynamicCertVerifier::new(
                    Box::new(move || {
                        let current_gen = ts_clone.generation();
                        let store = ts_clone
                            .build_root_cert_store_with_base(&base_ca)
                            .unwrap_or_else(|e| {
                                warn!(
                                    error = %e,
                                    "failed to build root store with base CA for inbound verifier, \
                                     falling back to trust store CAs only — \
                                     clients signed by the base CA may be rejected"
                                );
                                match ts_clone.build_root_cert_store() {
                                    Ok(s) => s,
                                    Err(e2) => {
                                        error!(
                                            error = %e2,
                                            "trust store lock poisoned — returning empty root store, \
                                             CA verification is disabled"
                                        );
                                        RootCertStore::empty()
                                    }
                                }
                            });
                        (current_gen, store)
                    }),
                    crls,
                )
                .map_err(|e| FederationError::other(format!("build dynamic cert verifier: {e}")))?;

                let server_config =
                    tls_config.build_server_config_with_verifier(dynamic_verifier)?;
                let listener = rustgate_tls::TlsListener::bind_with_server_config(
                    self.config.v1_listen_addr,
                    Arc::new(server_config),
                    rustgate_tls::DEFAULT_MAX_HANDSHAKES,
                )
                .await?;

                info!(
                    "V1 inbound using dynamic certificate verifier (trust store changes take effect on next handshake)"
                );
                V1Server::start_with_listener(
                    listener,
                    self.config.federate_id.clone(),
                    self.config.heartbeat_interval,
                    self.config.heartbeat_timeout,
                    on_v1_server,
                    Some(self.config.max_message_size),
                )?
            } else {
                V1Server::start(
                    self.config.v1_listen_addr,
                    &tls_config,
                    self.config.federate_id.clone(),
                    self.config.heartbeat_interval,
                    self.config.heartbeat_timeout,
                    on_v1_server,
                    Some(self.config.max_message_size),
                )
                .await?
            };

            self.v1_server = Some(server);
            info!(
                addr = %self.config.v1_listen_addr,
                "V1 federation server started"
            );
        }

        // Start V2 gRPC inbound server if enabled
        #[cfg(feature = "v2")]
        if self.config.v2_enabled {
            use tonic::transport::ServerTlsConfig;

            let server_cert = tonic::transport::Identity::from_pem(&cert_pem, &key_pem);
            let server_ca = tonic::transport::Certificate::from_pem(&ca_pem);

            let tls_config = ServerTlsConfig::new()
                .identity(server_cert)
                .client_ca_root(server_ca);

            let on_event = Self::create_v2_event_handler(
                &on_inbound,
                &self.config.federate_id,
                self.config.trust_peer_groups,
            );

            // Closes #758: thread the configured hop limit onto the
            // V2 inbound service. The wider `FederationConfig.max_hops`
            // is `u32` (V1 outbound metadata uses it directly), but
            // the V2 inbound limit is `u8` (range 1..=255). Saturate
            // at 255 to preserve the operator's intent — a value
            // above 255 means "effectively unlimited" in tactical
            // topology terms — and clamp 0 to 1 so a misconfigured
            // peers file degrades to "first-hop only" rather than
            // breaking federation entirely. The CLI flag separately
            // enforces 1..=255 at parse time, so this clamp only
            // fires for direct API callers.
            let inbound_max_hops: u8 = u8::try_from(self.config.max_hops).unwrap_or(u8::MAX).max(1);
            let service = crate::v2::server::FederationService::with_limits(
                self.config.federate_id.clone(),
                self.config
                    .peers
                    .iter()
                    .flat_map(|p| p.groups.clone())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                on_event,
                self.config.max_groups_per_peer,
                self.config.max_group_name_length,
            )
            .with_max_hops(inbound_max_hops)
            // Wire the per-peer inbound group allowlist from config. Without
            // this the V2 service's `allowed_peer_groups` stayed `None`, so the
            // inbound enforcement gates ran in open mode and any
            // mTLS-authenticated peer could claim arbitrary groups (#1508).
            .with_allowed_peer_groups(allowed_peer_groups_from_peers(&self.config.peers));

            let handle = crate::v2::server::FederationService::start(
                self.config.v2_listen_addr,
                tls_config,
                service,
                self.config.max_message_size,
            );

            self.v2_server_handle = Some(handle);
            info!(
                addr = %self.config.v2_listen_addr,
                "V2 gRPC federation server started"
            );
        }

        // Build V2 TLS config for outbound gRPC clients (if v2 feature is enabled)
        #[cfg(feature = "v2")]
        let v2_tls_config = {
            use tonic::transport::ClientTlsConfig;

            let ca_cert = tonic::transport::Certificate::from_pem(&ca_pem);
            let client_identity = tonic::transport::Identity::from_pem(&cert_pem, &key_pem);

            let cfg = ClientTlsConfig::new()
                .ca_certificate(ca_cert)
                .identity(client_identity);
            self.v2_tls_config = Some(cfg.clone());
            cfg
        };

        // ── HA initialization ─────────────────────────────────────────
        #[cfg(feature = "ha")]
        if let (Some(nats_url), Some(pod_id)) = (&self.config.ha_nats_url, &self.config.pod_id) {
            let client = async_nats::connect(nats_url).await.map_err(|e| {
                FederationError::HaNatsConnect {
                    url: nats_url.clone(),
                    detail: e.to_string(),
                }
            })?;
            let jetstream = async_nats::jetstream::new(client.clone());

            let mut cm = crate::ha::claims::ClaimManager::new(jetstream.clone(), pod_id.clone())
                .await
                .map_err(|e| FederationError::storage(format!("create claim manager: {e}")))?
                .with_client(client);
            let cr = crate::ha::registry::ConnectionRegistry::new(jetstream, pod_id.clone())
                .await
                .map_err(|e| {
                    FederationError::storage(format!("create connection registry: {e}"))
                })?;

            let (adopt_tx, adopt_rx) = tokio::sync::mpsc::channel(HA_CHANNEL_CAPACITY);
            let (lost_tx, lost_rx) = tokio::sync::mpsc::channel(HA_CHANNEL_CAPACITY);
            cm.set_callbacks(
                Arc::new(move |peer_id: PeerId| {
                    if let Err(e) = adopt_tx.try_send(peer_id) {
                        warn!(error = %e, "HA adopt channel full, dropping event");
                    }
                }),
                Arc::new(move |peer_id: PeerId, stale_fence: u64| {
                    tracing::debug!(
                        peer_id = %hash_cn(peer_id.as_str()),
                        stale_fence = stale_fence,
                        "claim lost, queuing disconnect"
                    );
                    if let Err(e) = lost_tx.try_send(peer_id) {
                        warn!(error = %e, "HA claim-lost channel full, dropping event");
                    }
                }),
            );

            cm.start().await;
            cr.start().await;

            info!(
                pod_id = %pod_id,
                nats_url = %nats_url,
                "HA claim manager and connection registry started"
            );

            self.claim_manager = Some(cm);
            self.connection_registry = Some(cr);
            self.ha_adopt_rx = Some(adopt_rx);
            self.ha_lost_rx = Some(lost_rx);
        }

        // Connect to all enabled outbound peers
        for peer_config in &self.config.peers {
            if !peer_config.enabled || !peer_config.is_outbound {
                continue;
            }

            if let Err(e) = self.check_outbound(peer_config) {
                warn!(
                    peer_id = %peer_config.id,
                    address = %peer_config.address,
                    error = %e,
                    "skipping peer that cannot be connected to"
                );
                continue;
            }

            // In HA mode, only connect to peers we can claim
            #[cfg(feature = "ha")]
            let ha_fencing_token = if let Some(ref cm) = self.claim_manager {
                match cm.try_claim(&peer_config.id).await {
                    Some(token) => Some(token),
                    None => {
                        info!(
                            peer_id = %hash_cn(peer_config.id.as_str()),
                            "peer claimed by another pod, skipping"
                        );
                        continue;
                    }
                }
            } else {
                None
            };

            let Ok(addr) = parse_peer_address(peer_config) else {
                continue;
            };

            let peer = Arc::new(PeerHandle::with_circuit_breaker(
                peer_config.clone(),
                self.config.circuit_breaker_threshold,
                self.config.circuit_breaker_timeout.as_secs(),
            ));

            match peer_config.protocol_version {
                1 => {
                    let on_v1_client =
                        Self::create_v1_dedup_callback(&v1_dedup, &on_inbound, "outbound client");
                    let replay_drain =
                        Self::create_v1_replay_drain(&self.replay_buffers, peer_config);

                    let client = V1Client::start(
                        Arc::clone(&peer),
                        crate::v1::client::V1ClientConfig {
                            connector: connector.clone(),
                            addr,
                            server_name: addr.ip().to_string(),
                            server_uid: self.config.federate_id.clone(),
                            heartbeat_interval: self.config.heartbeat_interval,
                            heartbeat_timeout: self.config.heartbeat_timeout,
                            reconnect_delay: self.config.reconnect_delay,
                            max_reconnects: self.config.max_reconnects,
                            on_message: on_v1_client,
                            replay_drain: Some(replay_drain),
                            pinned_peer_cn: resolve_pinned_peer_cn(
                                self.require_peer_cn_match,
                                peer_config,
                            ),
                        },
                    );

                    info!(
                        peer_id = %hash_cn(peer_config.id.as_str()),
                        addr = %addr,
                        "started V1 federation client"
                    );

                    #[cfg(feature = "mesh-routing")]
                    self.mesh_notify_neighbor_up(&peer_config.id);
                    let _ = self.peers.insert(peer_config.id.clone(), peer);
                    let _ = self.clients.insert(
                        peer_config.id.clone(),
                        Arc::new(FederationClient::V1(client)),
                    );
                }
                #[cfg(feature = "v2")]
                2 => {
                    let on_event = Self::create_v2_event_handler(
                        &on_inbound,
                        &self.config.federate_id,
                        self.config.trust_peer_groups,
                    );
                    let replay_drain =
                        Self::create_v2_replay_drain(&self.replay_buffers, peer_config);

                    // SEC-1: build the CN-pin verifier for this V2 peer (if
                    // pinned). Fail closed — skip the peer rather than connect
                    // it unpinned if a required verifier cannot be built.
                    let pin_verifier = match Self::build_v2_pin_verifier(
                        self.require_peer_cn_match,
                        self.ca_pem.as_deref(),
                        peer_config,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            warn!(
                                peer_id = %hash_cn(peer_config.id.as_str()),
                                error = %e,
                                "failed to build V2 CN-pin verifier; skipping peer"
                            );
                            continue;
                        }
                    };

                    let client = crate::v2::client::V2Client::start(
                        Arc::clone(&peer),
                        crate::v2::client::V2ClientConfig {
                            address: peer_config.address.clone(),
                            tls_config: v2_tls_config.clone(),
                            federate_id: self.config.federate_id.clone(),
                            groups: peer_config.groups.clone(),
                            health_interval: self.config.health_check_interval,
                            reconnect_delay: self.config.reconnect_delay,
                            max_reconnects: self.config.max_reconnects,
                            on_event,
                            replay_drain: Some(replay_drain),
                            max_hops: self.config.max_hops,
                            compression: peer_config.compression,
                            pin_verifier,
                        },
                    );

                    info!(
                        peer_id = %hash_cn(peer_config.id.as_str()),
                        addr = %addr,
                        "started V2 gRPC federation client"
                    );

                    #[cfg(feature = "mesh-routing")]
                    self.mesh_notify_neighbor_up(&peer_config.id);
                    let _ = self.peers.insert(peer_config.id.clone(), peer);
                    let _ = self.clients.insert(
                        peer_config.id.clone(),
                        Arc::new(FederationClient::V2(client)),
                    );
                }
                other => {
                    warn!(
                        peer_id = %peer_config.id,
                        protocol_version = other,
                        "skipping peer with unsupported protocol version"
                    );
                    continue;
                }
            }

            // Register outbound connection in the HA registry
            #[cfg(feature = "ha")]
            if let Some(ref cr) = self.connection_registry
                && let Err(e) = cr
                    .register(
                        &peer_config.id,
                        crate::ha::registry::Direction::Outbound,
                        ha_fencing_token,
                    )
                    .await
            {
                warn!(
                    peer_id = %peer_config.id,
                    error = %e,
                    "failed to register connection in HA registry"
                );
            }
        }

        self.running = true;
        info!(
            federate_id = %self.config.federate_id,
            v1_server = self.config.v1_enabled,
            outbound_peers = self.clients.len(),
            "federation manager started"
        );

        Ok(())
    }

    /// Forward a message payload to all relevant connected federation peers.
    ///
    /// Injects a flow tag into the XML for traceability, then filters peers
    /// by group overlap: a peer receives the message only if at least one of
    /// its configured groups matches one of the `source_groups`. If either
    /// `source_groups` or the peer's groups are empty, the message is
    /// forwarded unconditionally (broadcast behavior).
    ///
    /// For V2 peers, the raw XML payload is converted to a FederatedEvent
    /// before sending over gRPC.
    ///
    /// Returns the number of peers the message was successfully queued to.
    pub async fn forward(&self, payload: Bytes, source_groups: &[String]) -> usize {
        self.forward_with_metadata(payload, source_groups, None)
            .await
    }

    /// Forward a message and re-check its TTL at the federation boundary.
    ///
    /// If `metadata` is supplied and the message is already expired by the
    /// time forwarding runs, the message is dropped without being queued to
    /// any peer. This guards against in-flight expiration: a message that
    /// was queued for federation but stalled (e.g. behind a slow channel
    /// or backpressured peer) past its TTL must not waste bandwidth.
    #[tracing::instrument(
        name = "federation_forward",
        level = "debug",
        skip_all,
        fields(
            peer_count = self.clients.len(),
            source_groups = ?source_groups,
            payload_bytes = payload.len(),
        ),
    )]
    pub async fn forward_with_metadata(
        &self,
        payload: Bytes,
        source_groups: &[String],
        metadata: Option<&Metadata>,
    ) -> usize {
        if let Some(meta) = metadata
            && meta.is_expired()
        {
            warn!(
                source_groups = ?source_groups,
                ttl = ?meta.ttl,
                "dropping expired message at federation forward boundary"
            );
            #[cfg(feature = "api")]
            crate::metrics::forward_ttl_expired().inc();
            return 0;
        }

        self.forward_inner(payload, source_groups, metadata).await
    }

    /// Inner forwarding logic, separated so the caller's
    /// `#[tracing::instrument]` boundary stays small. The span attached
    /// to [`Self::forward_with_metadata`] is automatically inherited by
    /// this future.
    ///
    /// Each peer passes, in order: tenant scope, standby hold-back,
    /// outbound groups, a read-only availability check, the V2
    /// conversion, and only then the circuit breaker admission
    /// ([`PeerHandle::admit`]), which the send follows at once. Every
    /// gate that can skip a peer comes before the admission, so an
    /// admitted send always ends in exactly one recorded outcome.
    async fn forward_inner(
        &self,
        payload: Bytes,
        source_groups: &[String],
        metadata: Option<&Metadata>,
    ) -> usize {
        let mut sent = 0;

        // Inject flow tag for traceability (identifies which federation server
        // processed this message and when). `add_flow_tag` returns the
        // original `Bytes` (refcount clone) when no marker is found, so the
        // common no-op case avoids a `Vec<u8>` allocation entirely.
        #[cfg(feature = "v2")]
        let payload = crate::v2::convert::add_flow_tag(&payload, &self.config.federate_id);
        #[cfg(not(feature = "v2"))]
        let payload = payload;

        // Lazily convert to FederatedEvent only if there are V2 peers
        #[cfg(feature = "v2")]
        let mut v2_event: Option<crate::v2::proto::figpb::FederatedEvent> = None;

        // Buffer the message for replay on reconnection. Pass through
        // the originating TTL so the persistent store can re-evaluate
        // expiry on a future rehydrate.
        self.buffer_for_replay(&payload, source_groups, metadata);

        // Snapshot clients and peer handles so callers can release the outer
        // lock before we block on per-peer channel sends.
        let mut snapshot: Vec<(PeerId, Arc<FederationClient>, Arc<PeerHandle>)> = self
            .clients
            .iter()
            .filter_map(|(id, client)| {
                self.peers
                    .get(id)
                    .map(|peer| (id.clone(), Arc::clone(client), Arc::clone(peer)))
            })
            .collect();

        // Sort peers by routing preference: same-region first, then by
        // measured latency (ascending), then by priority (ascending).
        sort_peers_by_preference(&mut snapshot, self.config.local_region.as_deref());

        // Tenant + topology filter. The message's `tenant_id` (set on
        // `Metadata` at the router accept path, post-#859) selects the
        // candidate peer set: shared peers (`tenants = []` / `["*"]`)
        // accept every message, pinned peers receive only their tagged
        // tenant. The Active/Standby promotion rule then partitions the
        // candidates — Standbys are held back unless every Active peer
        // in scope is currently unavailable, in which case they are
        // promoted for this forwarding pass.
        //
        // The scan asks `would_be_available`, which changes no breaker
        // state. It must never ask `admit`: that admits a send,
        // and on a peer whose cooldown has elapsed it would take the
        // only HalfOpen probe slot, so the send loop below would find
        // the peer refused and it would never be probed (#1887).
        //
        // A recovering Active peer (Open with its cooldown elapsed, or
        // HalfOpen with a free probe slot) therefore counts as
        // available here: the message that finds it in that state is
        // its probe, and Standbys are held back for that one message.
        // If the probe fails the circuit re-opens with a fresh cooldown,
        // the scan reports the peer unavailable from the next message
        // on, and Standbys are promoted until the cooldown elapses
        // again. The probe message itself is not re-sent to Standbys in
        // the same pass (it stays in the replay buffer). While another
        // forward holds the probe slot the scan reports the peer
        // unavailable, so Standbys carry the traffic meanwhile. The
        // scan is a snapshot: if a concurrent forward takes the probe
        // slot between the scan and the admission below, this pass
        // skips the Active peer with the Standbys already held back.
        let tenant_id = metadata.and_then(|m| m.tenant_id.as_deref());
        let any_active_in_scope = snapshot.iter().any(|(_, _, peer)| {
            peer.config.serves_tenant(tenant_id)
                && peer.config.topology_role == crate::config::TopologyRole::Active
                && peer.would_be_available()
        });

        // Every gate that can skip a peer runs before the admission
        // ([`PeerHandle::admit`]), and the admission is immediately
        // followed by the send, whose result settles it. Keep it that
        // way: a `continue` between admission and send would hand the
        // probe slot back unused at best, and anything that held it
        // without reporting would stall the peer's recovery.
        for (id, client, peer) in &snapshot {
            // Gate 1, tenant scope: pinned peers never see traffic
            // outside their tenant list; shared peers see everything.
            if !peer.config.serves_tenant(tenant_id) {
                continue;
            }

            // Gate 2, standby promotion: hold standbys back unless every
            // matching Active peer is currently unavailable. Inline
            // re-check of the same rule encoded in
            // `topology::select_peers_for_tenant` — the spec module
            // has unit tests against the rule that this branch
            // implements on the hot path.
            if peer.config.topology_role == crate::config::TopologyRole::Standby
                && any_active_in_scope
            {
                continue;
            }

            // Gate 3, group-aware filtering: forward only if source
            // groups overlap with this peer's outbound groups
            // (directional filtering).
            if !peer.config.admits_source_groups(source_groups) {
                continue;
            }

            // Gate 4, read-only availability: skip a disconnected or
            // circuit-open peer before doing any per-peer work (the V2
            // conversion below). Takes no probe slot.
            if !peer.would_be_available() {
                continue;
            }

            let (admitted, result) = match client.as_ref() {
                FederationClient::V1(v1) => {
                    // Gate 6, admission: last gate before the send.
                    let Some(admitted) = peer.admit() else {
                        continue;
                    };
                    let result = v1.send(payload.clone()).await;
                    (admitted, result)
                }
                #[cfg(feature = "v2")]
                FederationClient::V2(v2) => {
                    // Gate 5, V2 wire form: convert the XML payload to a
                    // FederatedEvent (once, on the first V2 peer) before
                    // admitting, so a payload that does not convert
                    // cannot hold a probe slot.
                    let event = match self.v2_event_for_forward(&payload, &mut v2_event) {
                        Ok(event) => event,
                        Err(e) => {
                            warn!(
                                peer_id = %id,
                                error = %e,
                                "failed to convert XML to FederatedEvent for V2 peer"
                            );
                            continue;
                        }
                    };
                    // PR-C of #852: extract the explicit trace context
                    // from the source `Metadata` (when carried by an
                    // inbound federation hop) and hand it to the V2
                    // client so the outbound `traceparent` continues
                    // the upstream trace rather than spawning a new
                    // one. `metadata` here is the upstream
                    // `Metadata` from the routing layer, NOT the
                    // V2 federation provenance metadata built for the
                    // event.
                    let trace_ctx = metadata.and_then(|m| m.trace_context.clone());
                    // Gate 6, admission: last gate before the send.
                    let Some(admitted) = peer.admit() else {
                        continue;
                    };
                    let result = v2.send_with_trace(event, trace_ctx).await;
                    (admitted, result)
                }
            };

            match result {
                Ok(()) => {
                    if admitted.success() {
                        info!(
                            peer_id = %hash_cn(id.as_str()),
                            "circuit breaker recovered — peer is healthy again"
                        );
                        #[cfg(feature = "api")]
                        crate::metrics::circuit_breaker_recoveries().inc();
                        audit::federation_circuit_recovered(id);
                    }
                    // Track cross-region forwards for observability
                    #[cfg(feature = "api")]
                    if let Some(ref local) = self.config.local_region
                        && peer.config.region.as_ref().is_some_and(|r| r != local)
                    {
                        crate::metrics::cross_region_forwards().inc();
                    }
                    sent += 1;
                }
                Err(e) => {
                    if admitted.failure() {
                        // The trip counter is bumped by the breaker's
                        // observer, which may run later on another
                        // thread that is reporting an earlier transition,
                        // so this count can be one behind.
                        let trips = peer.circuit_trip_count();
                        warn!(
                            peer_id = %id,
                            trips = trips,
                            "circuit breaker tripped — skipping peer until recovery timeout"
                        );
                        #[cfg(feature = "api")]
                        crate::metrics::circuit_breaker_trips().inc();
                        audit::federation_circuit_tripped(id, trips);
                    }
                    warn!(
                        peer_id = %id,
                        error = %e,
                        "failed to forward message to federation peer"
                    );
                }
            }
        }
        sent
    }

    /// Return `payload` as a V2 `FederatedEvent`, converting it on the
    /// first call of a forwarding pass and reusing the cached event for
    /// every later V2 peer.
    ///
    /// The event carries this server as its first provenance hop. A
    /// failed conversion is not cached: each V2 peer of the pass retries
    /// and logs it.
    #[cfg(feature = "v2")]
    fn v2_event_for_forward(
        &self,
        payload: &Bytes,
        cache: &mut Option<crate::v2::proto::figpb::FederatedEvent>,
    ) -> std::result::Result<
        crate::v2::proto::figpb::FederatedEvent,
        crate::v2::convert::ConvertError,
    > {
        if let Some(event) = cache {
            return Ok(event.clone());
        }
        let mut prov_metadata = crate::provenance::FederationMetadata::new(self.config.max_hops);
        // F-113: convert the configured `federate_id` (still a bare
        // `String` on disk for wire compatibility) into the typed
        // wrappers at the federation API boundary.
        let self_peer = rustgate_core::PeerId::new(self.config.federate_id.as_str());
        let self_name = rustgate_core::ServerName::new(self.config.federate_id.as_str());
        prov_metadata.add_hop(&self_peer, &self_name);
        let event = crate::v2::convert::xml_to_federated_event(payload, &prov_metadata)?;
        *cache = Some(event.clone());
        Ok(event)
    }

    /// Store a message in the replay buffer for all configured peers.
    ///
    /// Called during forwarding so that messages are available for replay
    /// when a peer reconnects after a disconnection.
    ///
    /// The persisted record carries the **post-increment** hop counter
    /// — what the message would have carried if it had been emitted
    /// live. Pre-#763 this method persisted before the hop bump, so a
    /// message at `current_hops = max_hops - 1` was incorrectly
    /// allowed through on drain because the hop hadn't been bumped
    /// yet; that gap is closed by computing the post-increment value
    /// here, before any peer write.
    fn buffer_for_replay(&self, payload: &Bytes, groups: &[String], metadata: Option<&Metadata>) {
        if self.config.replay_buffer_capacity == 0 {
            return;
        }
        let enqueued_at_unix_ms = crate::replay_buffer::now_unix_ms();
        let ttl_ms: Option<u64> = metadata
            .and_then(|m| m.ttl)
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64);
        // Closes #763: persist what we would emit, not what we received.
        // The live forwarder builds a fresh `FederationMetadata` and
        // calls `add_hop` exactly once (this server as first hop), so
        // the post-increment count is `1`. If/when the live path
        // changes to thread an inbound hop count through, this is the
        // single point that needs to follow it.
        let current_hops_post_increment: u32 = 1;
        let tenant_id = metadata.and_then(|m| m.tenant_id.as_deref());
        if let Ok(mut buffers) = self.replay_buffers.lock() {
            for (peer_id, peer) in &self.peers {
                // Buffer only what live forwarding could send this peer:
                // a peer must never receive, on replay, a message its
                // tenant scope or outbound groups exclude.
                if !peer.config.admits_message(tenant_id, groups) {
                    continue;
                }
                let buffer = buffers.entry(peer_id.clone()).or_insert_with(|| {
                    Self::make_replay_buffer_for(
                        peer_id,
                        self.config.replay_buffer_capacity,
                        self.replay_store.as_ref(),
                    )
                });
                let _ = buffer.push_with_tenant(
                    payload.clone(),
                    groups.to_vec(),
                    tenant_id.map(str::to_owned),
                    enqueued_at_unix_ms,
                    ttl_ms,
                    current_hops_post_increment,
                );
            }
        }
    }

    /// Construct a fresh [`ReplayBuffer`] for `peer_id`, attaching the
    /// shared persistent store when one is configured.
    fn make_replay_buffer_for(
        peer_id: &PeerId,
        capacity: usize,
        store: Option<&Arc<ReplayStore>>,
    ) -> ReplayBuffer {
        match store {
            Some(s) => ReplayBuffer::with_store(capacity, peer_id.as_str(), Arc::clone(s)),
            None => ReplayBuffer::new(capacity),
        }
    }

    /// Restore per-peer replay buffers from the persistent store on startup.
    ///
    /// Reads every entry from `store`, groups by peer id, and inserts a
    /// hydrated [`ReplayBuffer`] into the manager's in-memory map for each
    /// peer that has at least one persisted entry. Excess entries beyond
    /// the in-memory capacity are evicted (and deleted from the store)
    /// during hydrate.
    fn rehydrate_replay_buffers_from_store(&self, store: &Arc<ReplayStore>) {
        if self.config.replay_buffer_capacity == 0 {
            return;
        }
        let entries = match store.load_all() {
            Ok(e) => e,
            Err(e) => {
                warn!(error = %e, "failed to load persisted replay entries");
                return;
            }
        };
        if entries.is_empty() {
            return;
        }

        // Drop entries whose TTL (per `Metadata::is_expired()`) has
        // already elapsed before they ever land in an in-memory ring.
        // Without this filter, persistence would silently bypass the
        // forward-time TTL check (#554) across restarts: a server
        // bounce would resurrect messages that should have been
        // dropped. Expired records are also deleted from the store so
        // they don't accumulate across reboots.
        let now_ms = crate::replay_buffer::now_unix_ms();
        let mut by_peer: HashMap<String, Vec<BufferedMessage>> = HashMap::new();
        let mut skipped_ttl: u64 = 0;
        for entry in entries {
            if let Some(ttl_ms) = entry.ttl_ms
                && entry.enqueued_at_unix_ms.saturating_add(ttl_ms) < now_ms
            {
                skipped_ttl = skipped_ttl.saturating_add(1);
                if let Err(e) = store.delete(&entry.peer_id, entry.seq) {
                    warn!(
                        peer_id = %entry.peer_id,
                        seq = entry.seq,
                        error = %e,
                        "failed to delete expired persisted replay entry"
                    );
                }
                continue;
            }
            by_peer
                .entry(entry.peer_id.clone())
                .or_default()
                .push(BufferedMessage::from(entry));
        }
        if skipped_ttl > 0 {
            #[cfg(feature = "api")]
            crate::metrics::replay_restored_skipped_ttl().inc_by(skipped_ttl);
            info!(
                skipped = skipped_ttl,
                "skipped expired persisted replay entries during rehydrate"
            );
        }
        if by_peer.is_empty() {
            return;
        }

        let Ok(mut buffers) = self.replay_buffers.lock() else {
            return;
        };
        for (peer_id_str, mut records) in by_peer {
            records.sort_by_key(|m| m.seq);
            let pid = PeerId::from(peer_id_str.as_str());
            let mut buf =
                Self::make_replay_buffer_for(&pid, self.config.replay_buffer_capacity, Some(store));
            let restored_count = records.len();
            buf.hydrate_from_records(records);
            #[cfg(feature = "api")]
            crate::metrics::replay_restored().inc_by(restored_count as u64);
            info!(
                peer_id = %hash_cn(&peer_id_str),
                restored = restored_count,
                in_memory = buf.len(),
                "rehydrated persisted replay buffer"
            );
            let _ = buffers.insert(pid, buf);
        }
    }

    /// Get buffered messages for a peer since a given sequence number.
    ///
    /// Returns all messages if `since_seq` is 0 (full replay).
    /// Returns an empty vec if the peer has no replay buffer or if
    /// the buffer lock cannot be acquired.
    ///
    /// F-113: takes a typed [`PeerId`] reference. The lookup against
    /// the in-memory `HashMap<PeerId, _>` is unchanged — `Borrow<str>`
    /// on `PeerId` keeps the existing key shape working.
    ///
    /// Returns the buffer's contents as stored, without the tenant and
    /// outbound-group check the replay drain applies; do not send them to
    /// the peer without that check.
    pub fn replay_messages(
        &self,
        peer_id: &PeerId,
        since_seq: u64,
    ) -> Vec<crate::replay_buffer::BufferedMessage> {
        if let Ok(buffers) = self.replay_buffers.lock() {
            buffers
                .get(peer_id)
                .map(|buf| buf.messages_since(since_seq))
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    /// Get all buffered messages for a peer, deduplicated by payload.
    ///
    /// Used during reconnection replay to avoid resending identical
    /// messages. Returns an empty vec if the peer has no buffer.
    ///
    /// Like [`Self::replay_messages`], returns stored contents without the
    /// drain's tenant and outbound-group check.
    pub fn replay_messages_deduped(
        &self,
        peer_id: &PeerId,
    ) -> Vec<crate::replay_buffer::BufferedMessage> {
        if let Ok(buffers) = self.replay_buffers.lock() {
            buffers
                .get(peer_id)
                .map(|buf| buf.all_messages_deduped())
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    /// Remove the replay buffer for a specific peer.
    ///
    /// Called when a peer is permanently disconnected or removed from
    /// configuration. Frees the memory used by its buffered messages and
    /// deletes its persisted entries, so they neither return after a restart
    /// nor share sequence numbers with a later buffer for the same id.
    pub fn remove_replay_buffer(&self, peer_id: &PeerId) {
        if let Ok(mut buffers) = self.replay_buffers.lock()
            && buffers.remove(peer_id).is_some()
        {
            info!(peer_id = %hash_cn(peer_id.as_str()), "removed replay buffer for peer");
        }
        // Even with no buffer in memory: entries may be left over from an
        // earlier run.
        if let Some(ref store) = self.replay_store
            && let Err(e) = store.clear_peer(peer_id.as_str())
        {
            warn!(
                peer_id = %hash_cn(peer_id.as_str()),
                error = %e,
                "failed to delete persisted replay entries for peer"
            );
        }
    }

    /// Clear the replay buffer for a specific peer after successful replay.
    ///
    /// Called after all buffered messages have been resent on reconnection
    /// so the same messages are not replayed again on the next reconnect.
    pub fn clear_replay_buffer(&self, peer_id: &PeerId) {
        if let Ok(mut buffers) = self.replay_buffers.lock()
            && let Some(buf) = buffers.get_mut(peer_id)
        {
            buf.clear();
        }
    }

    /// Get a shared handle to the replay buffers map.
    ///
    /// Used to create replay drain callbacks for outbound clients.
    pub fn shared_replay_buffers(&self) -> SharedReplayBuffers {
        Arc::clone(&self.replay_buffers)
    }

    /// Gracefully shut down the federation manager and all connections.
    pub async fn shutdown(&mut self) {
        if !self.running {
            return;
        }

        // Shut down V1 server
        if let Some(mut server) = self.v1_server.take() {
            server.shutdown().await;
            info!("V1 federation server stopped");
        }

        // Shut down V2 gRPC server
        #[cfg(feature = "v2")]
        if let Some(handle) = self.v2_server_handle.take() {
            handle.abort();
            info!("V2 gRPC federation server stopped");
        }

        // Shut down all outbound clients
        for (id, client) in self.clients.drain() {
            let Ok(client) = Arc::try_unwrap(client) else {
                warn!(peer_id = %id, "could not unwrap federation client Arc during shutdown");
                continue;
            };
            match client {
                FederationClient::V1(mut v1) => {
                    v1.shutdown().await;
                    info!(peer_id = %hash_cn(id.as_str()), "V1 federation client stopped");
                }
                #[cfg(feature = "v2")]
                FederationClient::V2(mut v2) => {
                    v2.shutdown().await;
                    info!(peer_id = %hash_cn(id.as_str()), "V2 federation client stopped");
                }
            }
        }

        self.peers.clear();
        self.unclaimed.clear();

        // Clear all replay buffers
        if let Ok(mut buffers) = self.replay_buffers.lock() {
            let count = buffers.len();
            buffers.clear();
            if count > 0 {
                info!(count, "cleared all replay buffers during shutdown");
            }
        }

        // Shut down HA subsystem (releases claims, unregisters connections)
        #[cfg(feature = "ha")]
        {
            if let Some(ref cm) = self.claim_manager {
                cm.stop().await;
                info!("HA claim manager stopped");
            }
            if let Some(ref cr) = self.connection_registry {
                cr.stop().await;
                info!("HA connection registry stopped");
            }
        }

        self.running = false;
        info!("federation manager shut down");
    }

    /// Get the status snapshot for a specific peer.
    ///
    /// Accepts any string-like reference (e.g. `&str`, `&PeerId`) via
    /// `AsRef<str>`. The internal `HashMap<PeerId, _>` lookup uses
    /// `PeerId: Borrow<str>` so the existing `&str` callers (HTTP path
    /// parameters bound to opaque user input) keep working without
    /// constructing a temporary `PeerId`.
    pub fn peer_status(&self, id: impl AsRef<str>) -> Option<PeerStatus> {
        self.peers.get(id.as_ref()).map(|p| p.status())
    }

    /// Get status snapshots for all peers.
    pub fn all_peer_statuses(&self) -> Vec<PeerStatus> {
        self.peers.values().map(|p| p.status()).collect()
    }

    /// Snapshot per-peer outbound queue lag for metrics export.
    ///
    /// Returns a vector of `(peer_id, queue_bytes, oldest_age_seconds)`
    /// tuples. `oldest_age_seconds` is `0.0` when the peer's queue is empty.
    pub fn peer_lag_snapshot(&self) -> Vec<(String, u64, f64)> {
        self.peers
            .iter()
            .map(|(id, p)| {
                (
                    id.to_string(),
                    p.queue_bytes(),
                    p.oldest_queued_age_secs().unwrap_or(0.0),
                )
            })
            .collect()
    }

    /// Snapshot per-peer EWMA latency for metrics export.
    ///
    /// Returns a vector of `(peer_id, latency_nanos)` tuples.
    pub fn peer_latency_snapshot(&self) -> Vec<(String, u64)> {
        self.peers
            .iter()
            .map(|(id, p)| (id.to_string(), p.latency_nanos()))
            .collect()
    }

    /// Get the live trust store, if one is configured.
    ///
    /// The returned `Arc<TrustStore>` is the same instance used by the
    /// `DynamicCertVerifier` — changes made via `add_certificate_from_pem`
    /// or `remove_certificate` will take effect on the next TLS handshake.
    pub fn trust_store(&self) -> Option<&Arc<TrustStore>> {
        self.trust_store.as_ref()
    }

    /// Get the aggregated federation status.
    pub fn status(&self) -> FederationStatus {
        #[cfg(feature = "v2")]
        let v2_active = self.v2_server_handle.is_some();
        #[cfg(not(feature = "v2"))]
        let v2_active = false;

        #[cfg(feature = "ha")]
        let ha_enabled = self.claim_manager.is_some();
        #[cfg(not(feature = "ha"))]
        let ha_enabled = false;

        FederationStatus {
            running: self.running,
            v1_server_active: self.v1_server.is_some(),
            v2_server_active: v2_active,
            total_peers: self.peers.len(),
            connected_peers: self.connected_peer_count(),
            peers: self.all_peer_statuses(),
            ha_enabled,
            pod_id: self.config.pod_id.clone(),
        }
    }

    /// Get the number of currently connected peers.
    pub fn connected_peer_count(&self) -> usize {
        self.peers.values().filter(|p| p.is_connected()).count()
    }

    /// Get the total number of tracked peers.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Check whether the manager is running.
    pub fn is_running(&self) -> bool {
        self.running
    }

    /// Get a reference to the federation configuration.
    pub fn config(&self) -> &FederationConfig {
        &self.config
    }

    // ── Helper methods for replay and callback creation ────────────────

    /// Create a replay drain closure for a V1 client.
    ///
    /// The returned closure, when called with a peer ID, returns the
    /// deduped buffered messages that `config` still admits and clears the
    /// buffer (see [`Self::drain_replay`]).
    fn create_v1_replay_drain(
        buffers: &SharedReplayBuffers,
        config: &crate::config::PeerConfig,
    ) -> crate::v1::client::ReplayDrain {
        let buffers = Arc::clone(buffers);
        let config = config.clone();
        Arc::new(move |peer_id: &PeerId| Self::drain_replay(&buffers, peer_id, &config, "v1"))
    }

    /// Create a replay drain closure for a V2 client.
    ///
    /// Same as the V1 drain. The V2 client handles XML-to-FederatedEvent
    /// conversion during replay.
    #[cfg(feature = "v2")]
    fn create_v2_replay_drain(
        buffers: &SharedReplayBuffers,
        config: &crate::config::PeerConfig,
    ) -> crate::v2::client::V2ReplayDrain {
        let buffers = Arc::clone(buffers);
        let config = config.clone();
        Arc::new(move |peer_id: &PeerId| Self::drain_replay(&buffers, peer_id, &config, "v2"))
    }

    /// Take `peer_id`'s buffered messages, deduped, and clear its buffer,
    /// keeping only those `config` admits ([`PeerConfig::admits_message`]).
    ///
    /// Buffering already skips messages the peer's config excluded at the
    /// time. Checking again here covers entries restored from disk,
    /// including ones written before tenants were recorded, which replay
    /// only to shared peers.
    ///
    /// [`PeerConfig::admits_message`]: crate::config::PeerConfig::admits_message
    fn drain_replay(
        buffers: &SharedReplayBuffers,
        peer_id: &PeerId,
        config: &crate::config::PeerConfig,
        protocol: &'static str,
    ) -> Vec<crate::replay_buffer::BufferedMessage> {
        let (kept, total) = match buffers.lock() {
            Ok(mut guard) => match guard.get_mut(peer_id) {
                Some(buf) => {
                    // Filter before deduplicating, so a copy the peer does
                    // not admit cannot hide a later copy it does.
                    let kept = buf.messages_deduped_where(|m| {
                        config.admits_message(m.tenant_id.as_deref(), &m.groups)
                    });
                    let total = buf.all_messages_deduped().len();
                    buf.clear();
                    (kept, total)
                }
                None => return Vec::new(),
            },
            Err(_) => return Vec::new(),
        };
        let dropped = total.saturating_sub(kept.len());
        if dropped > 0 {
            warn!(
                peer_id = %hash_cn(peer_id.as_str()),
                protocol,
                dropped,
                "dropped buffered messages outside the peer's tenant scope or outbound groups"
            );
            rustgate_core::audit::federation_event_rejected(
                if protocol == "v1" {
                    "v1.replay_drain"
                } else {
                    "v2.replay_drain"
                },
                peer_id.as_str(),
                "outside_peer_scope",
            );
        }
        kept
    }

    /// SEC-1: build the CN-pinning server-certificate verifier for a V2
    /// (gRPC) peer, or `None` when the peer is not pinned.
    ///
    /// Returns `Ok(None)` when no pin applies (the historical default).
    /// Returns `Err` only when a pin *is* required but the verifier cannot be
    /// built (e.g. no CA PEM) — callers must treat this as fail-closed and
    /// skip the peer rather than connecting it unpinned.
    #[cfg(feature = "v2")]
    fn build_v2_pin_verifier(
        require_match: bool,
        ca_pem: Option<&str>,
        peer_config: &crate::config::PeerConfig,
    ) -> Result<Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>> {
        resolve_pinned_peer_cn(require_match, peer_config)
            .map(|cn| Self::v2_pin_verifier_for(cn, ca_pem, peer_config))
            .transpose()
    }

    /// The V2 server-certificate verifier that pins `peer_config` to
    /// `expected_cn`.
    #[cfg(feature = "v2")]
    fn v2_pin_verifier_for(
        expected_cn: String,
        ca_pem: Option<&str>,
        peer_config: &crate::config::PeerConfig,
    ) -> Result<Arc<dyn rustls::client::danger::ServerCertVerifier>> {
        let ca = ca_pem.ok_or_else(|| {
            FederationError::other("no CA PEM available to build V2 CN-pin verifier")
        })?;
        crate::connector::build_pinned_server_cert_verifier(
            ca,
            expected_cn,
            peer_config.address.clone(),
        )
    }

    /// Check that an outbound connection to `peer_config` can be started:
    /// its address parses, this build supports its protocol version, and a V2
    /// peer's pin verifier can be built.
    ///
    /// Called before claiming a peer in HA mode. A claim this pod cannot use
    /// keeps the peer from the others, and giving it up again sets every pod
    /// adopting, this one included.
    fn check_outbound(&self, peer_config: &crate::config::PeerConfig) -> Result<()> {
        let _ = parse_peer_address(peer_config)?;
        match peer_config.protocol_version {
            1 => Ok(()),
            #[cfg(feature = "v2")]
            2 => {
                if let Some(cn) = pinned_peer_cn(self.require_peer_cn_match, peer_config) {
                    let _ = Self::v2_pin_verifier_for(cn, self.ca_pem.as_deref(), peer_config)?;
                }
                Ok(())
            }
            other => Err(unsupported_protocol(other, &peer_config.id)),
        }
    }

    /// Create a V1 dedup-wrapping message callback.
    ///
    /// Returns a callback that checks incoming messages against the shared
    /// dedup cache before forwarding to the inbound handler. Duplicate
    /// messages (same UID + timestamp) are silently dropped for loop detection.
    fn create_v1_dedup_callback(
        dedup: &Arc<Mutex<MessageDedup>>,
        on_inbound: &OnInbound,
        context: &str,
    ) -> crate::v1::client::OnMessage {
        let dedup = Arc::clone(dedup);
        let on_inbound = Arc::clone(on_inbound);
        let context = context.to_owned();
        Arc::new(move |peer_id: PeerId, data| {
            if let Ok(mut guard) = dedup.lock()
                && guard.is_duplicate(&data)
            {
                tracing::debug!(
                    peer_id = %hash_cn(peer_id.as_str()),
                    context = %context,
                    "dropped duplicate V1 message (loop detection)"
                );
                return;
            }
            // PR-C of #852: V1 federation predates W3C trace context;
            // there is no `traceparent` carry on the V1 wire format, so
            // V1 inbound surfaces `None` and the consumer falls back to
            // the active OTel span (or no trace).
            on_inbound(peer_id, data, None);
        })
    }

    /// Create a V2 event handler callback.
    ///
    /// Returns a callback that checks provenance metadata (loop detection and
    /// hop limits), then converts `FederatedEvent` payloads to XML before
    /// forwarding to the inbound handler.
    ///
    /// # Trust boundary
    ///
    /// The inbound event's `federate_groups` field represents the peer's
    /// claim about the origin CN's group memberships. When
    /// `trust_peer_groups == false` (default, see issue #720), any
    /// non-empty `federate_groups` on the wire is treated as an
    /// unverified claim: the handler emits
    /// [`rustgate_core::audit::federation_group_claim_rejected`] for the
    /// forensic trail. The XML the handler forwards to `on_inbound`
    /// never carries `federate_groups` (the field does not round-trip
    /// through `federated_event_to_xml`), so dropping the claim here is
    /// purely observational — the claim is already silently discarded
    /// by the conversion layer. When `trust_peer_groups == true`
    /// (explicit opt-in) the handler skips the audit emission.
    ///
    /// PR-C of #852: forwards the parsed inbound `TraceContext` (when
    /// present) to the [`OnInbound`] callback so the consumer can
    /// persist it on `RoutableMessage::metadata.trace_context` and
    /// continue the upstream trace across local routing and onto
    /// federation-egress fan-out.
    #[cfg(feature = "v2")]
    fn create_v2_event_handler(
        on_inbound: &OnInbound,
        federate_id: &str,
        trust_peer_groups: bool,
    ) -> crate::v2::client::OnEvent {
        let on_event_inbound = Arc::clone(on_inbound);
        let federate_id = federate_id.to_owned();
        Arc::new(move |event, peer_id, trace_ctx| {
            // Check provenance for loops and hop limits
            let metadata = crate::v2::convert::extract_metadata(&event);
            if metadata.should_drop(&federate_id) {
                warn!(
                    federate = %federate_id,
                    peer = %peer_id,
                    hops = metadata.current_hops,
                    max_hops = metadata.max_hops,
                    "dropped inbound V2 event (loop or hop limit)"
                );
                return;
            }

            // Trust-boundary audit for wire-claimed groups. The claim
            // is always dropped by the XML conversion below — this
            // block only records the attempt for the forensic trail
            // when the operator has NOT opted into peer-group trust.
            if !trust_peer_groups && !event.federate_groups.is_empty() {
                // F-113: `peer_id` is now `PeerId`; the audit emitter takes
                // `&str` (peer_cn / origin_cn are sanitized free-form
                // strings on the audit side), so unwrap via `as_str()`.
                rustgate_core::audit::federation_group_claim_rejected(
                    peer_id.as_str(),
                    peer_id.as_str(),
                    &event.federate_groups,
                );
            }

            // Try GeoEvent first, then fall back to ContactListEntry
            if event.event.is_some() {
                match crate::v2::convert::federated_event_to_xml(&event) {
                    Ok(xml) => {
                        on_event_inbound(peer_id, Bytes::from(xml), trace_ctx);
                    }
                    Err(e) => {
                        warn!(
                            federate = %federate_id,
                            error = %e,
                            "failed to convert inbound V2 GeoEvent to XML"
                        );
                    }
                }
            } else if let Some(ref contact) = event.contact
                && let Some(xml) = crate::v2::convert::contact_list_entry_to_xml(contact)
            {
                on_event_inbound(peer_id, Bytes::from(xml), trace_ctx);
            }
        })
    }

    // ── HA peer management ───────────────────────────────────────────

    /// Connect a single outbound peer, creating its client and PeerHandle.
    ///
    /// Requires that `start()` has been called (connector, on_inbound, etc. are set).
    /// Used by `adopt_peer()` (HA), `add_peer()`, and `swap_peers()` (hot reload).
    pub fn connect_outbound_peer(&mut self, peer_config: &crate::config::PeerConfig) -> Result<()> {
        let connector = self
            .connector
            .as_ref()
            .ok_or(FederationError::NotInitialized(
                "connector not initialized (call start() first)",
            ))?
            .clone();
        let on_inbound = self
            .on_inbound
            .as_ref()
            .ok_or(FederationError::NotInitialized(
                "on_inbound not set (call start() first)",
            ))?
            .clone();
        let v1_dedup = self
            .v1_dedup
            .as_ref()
            .ok_or(FederationError::NotInitialized(
                "v1_dedup not set (call start() first)",
            ))?
            .clone();

        let addr = parse_peer_address(peer_config)?;

        let peer = Arc::new(PeerHandle::with_circuit_breaker(
            peer_config.clone(),
            self.config.circuit_breaker_threshold,
            self.config.circuit_breaker_timeout.as_secs(),
        ));

        match peer_config.protocol_version {
            1 => {
                let on_v1_client =
                    Self::create_v1_dedup_callback(&v1_dedup, &on_inbound, "outbound client");
                let replay_drain = Self::create_v1_replay_drain(&self.replay_buffers, peer_config);

                let client = V1Client::start(
                    Arc::clone(&peer),
                    crate::v1::client::V1ClientConfig {
                        connector,
                        addr,
                        server_name: addr.ip().to_string(),
                        server_uid: self.config.federate_id.clone(),
                        heartbeat_interval: self.config.heartbeat_interval,
                        heartbeat_timeout: self.config.heartbeat_timeout,
                        reconnect_delay: self.config.reconnect_delay,
                        max_reconnects: self.config.max_reconnects,
                        on_message: on_v1_client,
                        replay_drain: Some(replay_drain),
                        pinned_peer_cn: resolve_pinned_peer_cn(
                            self.require_peer_cn_match,
                            peer_config,
                        ),
                    },
                );

                info!(
                    peer_id = %hash_cn(peer_config.id.as_str()),
                    addr = %addr,
                    "started V1 federation client (adoption)"
                );

                #[cfg(feature = "mesh-routing")]
                self.mesh_notify_neighbor_up(&peer_config.id);
                let _ = self.peers.insert(peer_config.id.clone(), peer);
                let _ = self.clients.insert(
                    peer_config.id.clone(),
                    Arc::new(FederationClient::V1(client)),
                );
            }
            #[cfg(feature = "v2")]
            2 => {
                let v2_tls = self
                    .v2_tls_config
                    .as_ref()
                    .ok_or(FederationError::V2TlsConfigMissing)?
                    .clone();

                let on_event = Self::create_v2_event_handler(
                    &on_inbound,
                    &self.config.federate_id,
                    self.config.trust_peer_groups,
                );
                let replay_drain = Self::create_v2_replay_drain(&self.replay_buffers, peer_config);

                // SEC-1: build the CN-pin verifier for this V2 peer (if
                // pinned). Fail closed — a required-but-unbuildable verifier
                // propagates as an error rather than connecting unpinned.
                let pin_verifier = Self::build_v2_pin_verifier(
                    self.require_peer_cn_match,
                    self.ca_pem.as_deref(),
                    peer_config,
                )?;

                let client = crate::v2::client::V2Client::start(
                    Arc::clone(&peer),
                    crate::v2::client::V2ClientConfig {
                        address: peer_config.address.clone(),
                        tls_config: v2_tls,
                        federate_id: self.config.federate_id.clone(),
                        groups: peer_config.groups.clone(),
                        health_interval: self.config.health_check_interval,
                        reconnect_delay: self.config.reconnect_delay,
                        max_reconnects: self.config.max_reconnects,
                        on_event,
                        replay_drain: Some(replay_drain),
                        max_hops: self.config.max_hops,
                        compression: peer_config.compression,
                        pin_verifier,
                    },
                );

                info!(
                    peer_id = %hash_cn(peer_config.id.as_str()),
                    addr = %addr,
                    "started V2 gRPC federation client (adoption)"
                );

                #[cfg(feature = "mesh-routing")]
                self.mesh_notify_neighbor_up(&peer_config.id);
                let _ = self.peers.insert(peer_config.id.clone(), peer);
                let _ = self.clients.insert(
                    peer_config.id.clone(),
                    Arc::new(FederationClient::V2(client)),
                );
            }
            other => {
                return Err(unsupported_protocol(other, &peer_config.id));
            }
        }

        Ok(())
    }

    /// Adopt an orphaned peer whose claim expired (another pod died).
    ///
    /// Claims the peer, waits the adoption delay (gives the remote time to clean up),
    /// then creates a new outbound connection. Registers the connection in the
    /// HA registry.
    #[cfg(feature = "ha")]
    pub async fn adopt_peer(&mut self, peer_id: &PeerId) -> Result<()> {
        // Find the peer config
        let peer_config = self
            .config
            .peers
            .iter()
            .find(|p| p.id == *peer_id && p.enabled && p.is_outbound)
            .cloned()
            .ok_or_else(|| FederationError::NoOutboundPeerConfig(peer_id.to_string()))?;

        // Already connected?
        if self.clients.contains_key(peer_id.as_str()) {
            info!(peer_id = %hash_cn(peer_id.as_str()), "peer already connected, skipping adoption");
            return Ok(());
        }

        self.check_outbound(&peer_config)?;

        // Try to claim the peer and get the fencing token
        let fencing_token = if let Some(ref cm) = self.claim_manager {
            cm.try_claim(peer_id).await
        } else {
            return Err(FederationError::HaClaimManagerMissing);
        };

        let fencing_token = match fencing_token {
            Some(token) => token,
            None => {
                info!(peer_id = %hash_cn(peer_id.as_str()), "peer claimed by another pod during adoption");
                return Ok(());
            }
        };

        // Wait adoption delay + jitter to let the remote clean up
        let delay = crate::ha::claims::ClaimManager::adopt_delay()
            + crate::ha::claims::ClaimManager::adoption_jitter();
        info!(
            peer_id = %hash_cn(peer_id.as_str()),
            fence = fencing_token,
            delay_secs = delay.as_secs(),
            "waiting adoption delay before connecting"
        );
        tokio::time::sleep(delay).await;

        // Re-validate fencing token after adoption delay (split-brain guard).
        // During the delay, another pod may have claimed this peer with a
        // newer token. If so, abort adoption to avoid duplicate connections.
        if let Some(ref cm) = self.claim_manager
            && !cm.is_token_valid(peer_id, fencing_token).await
        {
            warn!(
                peer_id = %peer_id,
                fence = fencing_token,
                "fencing token became stale during adoption delay, aborting"
            );
            return Ok(());
        }

        // Connect
        self.connect_outbound_peer(&peer_config)?;

        self.register_outbound(peer_id, fencing_token).await;

        info!(peer_id = %hash_cn(peer_id.as_str()), "peer adopted successfully");
        Ok(())
    }

    /// Record this pod's outbound connection to `peer_id` in the HA
    /// connection registry, with the fencing token of its claim.
    #[cfg(feature = "ha")]
    async fn register_outbound(&self, peer_id: &PeerId, fencing_token: u64) {
        if let Some(ref cr) = self.connection_registry
            && let Err(e) = cr
                .register(
                    peer_id,
                    crate::ha::registry::Direction::Outbound,
                    Some(fencing_token),
                )
                .await
        {
            warn!(
                peer_id = %hash_cn(peer_id.as_str()),
                error = %e,
                "failed to register outbound connection in HA registry"
            );
        }
    }

    /// Disconnect a peer cleanly.
    ///
    /// Stops the outbound client, removes the peer handle and the replay
    /// buffer with its persisted entries. When HA is enabled, also
    /// unregisters from the HA connection registry and releases the claim if
    /// this pod still holds it.
    pub async fn disconnect_peer(&mut self, peer_id: &PeerId) {
        self.stop_peer_client(peer_id).await;
        self.remove_replay_buffer(peer_id);

        // Unregister from connection registry / release claim (HA only)
        #[cfg(feature = "ha")]
        {
            if let Some(ref cr) = self.connection_registry
                && let Err(e) = cr.unregister(peer_id).await
            {
                warn!(peer_id = %peer_id, error = %e, "failed to unregister connection");
            }

            if let Some(ref cm) = self.claim_manager
                && let Err(e) = cm.release(peer_id).await
            {
                warn!(peer_id = %peer_id, error = %e, "failed to release claim");
            }
        }
    }

    /// Stop a peer's outbound client and drop its handle, keeping its replay
    /// buffer and, in HA mode, its claim and registration. The first half of
    /// [`Self::disconnect_peer`], and all that replacing a peer needs.
    async fn stop_peer_client(&mut self, peer_id: &PeerId) {
        // Remove and shut down the client
        if let Some(client) = self.clients.remove(peer_id.as_str()) {
            match Arc::try_unwrap(client) {
                Ok(FederationClient::V1(mut v1)) => {
                    v1.shutdown().await;
                    info!(peer_id = %hash_cn(peer_id.as_str()), "V1 client stopped");
                }
                #[cfg(feature = "v2")]
                Ok(FederationClient::V2(mut v2)) => {
                    v2.shutdown().await;
                    info!(peer_id = %hash_cn(peer_id.as_str()), "V2 client stopped");
                }
                Err(_) => {
                    warn!(peer_id = %peer_id, "could not unwrap federation client Arc during disconnect");
                }
            }
        }

        let _ = self.peers.remove(peer_id.as_str());

        // Withdraw mesh routes that used this peer as next hop. No-op
        // when no mesh router is installed.
        #[cfg(feature = "mesh-routing")]
        self.mesh_notify_neighbor_down(peer_id);
    }

    // ── Hot reload ────────────────────────────────────────────────────

    /// Add (or replace) a single outbound peer at runtime.
    ///
    /// If the peer already exists in the configured set with the same id,
    /// it is first disconnected and then reconnected with the new config.
    /// Its replay buffer is discarded: the buffer holds recent messages
    /// whether or not they were delivered, and the new config may name a
    /// different partner. Disabled or inbound-only peers are stored in config
    /// but no client is started for them.
    ///
    /// In HA mode only the pod holding the peer's claim connects to it. A
    /// replaced peer keeps its claim throughout, so no other pod adopts it
    /// meanwhile; a peer claimed by another pod is stored in config and left
    /// to that pod.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer cannot be connected to or, in HA mode, if
    /// the claim store cannot be reached. The config is stored either way, and
    /// in the latter case [`Self::swap_peers`] tries the peer again.
    pub async fn add_peer(&mut self, peer_config: crate::config::PeerConfig) -> Result<()> {
        self.add_peer_claiming(peer_config, true).await
    }

    /// [`Self::add_peer`]; with `claims_reachable` false, a peer this pod
    /// would have to claim fails at once instead of waiting for a claim store
    /// already found to be unreachable.
    async fn add_peer_claiming(
        &mut self,
        peer_config: crate::config::PeerConfig,
        claims_reachable: bool,
    ) -> Result<()> {
        let id = peer_config.id.clone();
        let starts_client = self.running && peer_config.enabled && peer_config.is_outbound;
        // `retry_unclaimed` may have claimed the peer without connecting yet;
        // a peer that is not to be connected must give that claim up.
        let gives_up_retry = !starts_client && self.unclaimed.remove(&id);

        if gives_up_retry || self.clients.contains_key(id.as_str()) {
            if starts_client {
                self.stop_peer_client(&id).await;
            } else {
                self.disconnect_peer(&id).await;
            }
        }

        if let Some(slot) = self.config.peers.iter_mut().find(|p| p.id == id) {
            *slot = peer_config.clone();
            self.remove_replay_buffer(&id);
        } else {
            self.config.peers.push(peer_config.clone());
        }

        if !peer_config.enabled || !peer_config.is_outbound {
            info!(peer_id = %hash_cn(id.as_str()), "peer added (no outbound client started)");
            return Ok(());
        }

        if !self.running {
            info!(peer_id = %hash_cn(id.as_str()), "peer added; client will start when manager starts");
            return Ok(());
        }

        match self.claim_and_connect(&peer_config, claims_reachable).await {
            Ok(true) => {
                info!(peer_id = %hash_cn(id.as_str()), "peer added and outbound client started");
                Ok(())
            }
            Ok(false) => {
                info!(
                    peer_id = %hash_cn(id.as_str()),
                    "peer added; claimed by another pod, not connecting"
                );
                self.disconnect_peer(&id).await;
                Ok(())
            }
            // Nothing to clean up in a claim store that does not answer, and
            // each attempt would wait for it again.
            Err(e) if is_claim_store_outage(&e) => Err(e),
            Err(e) => {
                self.disconnect_peer(&id).await;
                Err(e)
            }
        }
    }

    /// Start `peer_config`'s outbound client, in HA mode only if this pod
    /// holds the peer's claim or can take it. Returns `false` if another pod
    /// holds it.
    // justification: without the `ha` feature nothing here awaits and
    // `claims_reachable` is unused; callers are the same in both builds.
    #[cfg_attr(not(feature = "ha"), allow(clippy::unused_async, unused_variables))]
    async fn claim_and_connect(
        &mut self,
        peer_config: &crate::config::PeerConfig,
        claims_reachable: bool,
    ) -> Result<bool> {
        // First, so that a peer that cannot be connected to is not waited for.
        let retried = self.unclaimed.remove(&peer_config.id);
        self.check_outbound(peer_config)?;

        // A peer claimed by `retry_unclaimed` is not registered yet; one whose
        // claim is held otherwise is being replaced and still is.
        #[cfg(feature = "ha")]
        let token_to_register = if let Some(ref cm) = self.claim_manager {
            match cm.fencing_token(&peer_config.id).await {
                Some(token) => retried.then_some(token),
                None => {
                    let claim = if claims_reachable {
                        cm.claim(&peer_config.id).await
                    } else {
                        Err(FederationError::storage("claim store is unreachable"))
                    };
                    match claim {
                        Ok(Some(token)) => Some(token),
                        Ok(None) => return Ok(false),
                        Err(e) => {
                            if is_claim_store_outage(&e) {
                                let _ = self.unclaimed.insert(peer_config.id.clone());
                            }
                            return Err(e);
                        }
                    }
                }
            }
        } else {
            None
        };

        self.connect_outbound_peer(peer_config)?;

        #[cfg(feature = "ha")]
        if let Some(token) = token_to_register {
            self.register_outbound(&peer_config.id, token).await;
        }
        Ok(true)
    }

    /// Try again to claim a peer in [`Self::unclaimed`], and connect to it on
    /// the call after the one that claims it. Returns whether it connected.
    ///
    /// An outage long enough to matter also let the claims of connected pods
    /// expire. Waiting one round gives a pod that was connected to this peer
    /// time to see that its claim is gone and disconnect.
    // justification: without the `ha` feature nothing here awaits; the caller
    // is the same in both builds.
    #[cfg_attr(not(feature = "ha"), allow(clippy::unused_async))]
    async fn retry_unclaimed(
        &mut self,
        peer_config: &crate::config::PeerConfig,
        claims_reachable: bool,
    ) -> Result<bool> {
        #[cfg(feature = "ha")]
        if let Some(ref cm) = self.claim_manager
            && cm.fencing_token(&peer_config.id).await.is_none()
        {
            if !claims_reachable {
                return Err(FederationError::storage("claim store is unreachable"));
            }
            return match cm.claim(&peer_config.id).await {
                Ok(Some(_)) => {
                    info!(
                        peer_id = %hash_cn(peer_config.id.as_str()),
                        "claimed peer after an outage; connecting on the next reload \
                         or discovery cycle"
                    );
                    Ok(false)
                }
                // Another pod has it now.
                Ok(None) => {
                    let _ = self.unclaimed.remove(&peer_config.id);
                    Ok(false)
                }
                Err(e) => {
                    if !is_claim_store_outage(&e) {
                        // It can never be claimed, so stop trying.
                        let _ = self.unclaimed.remove(&peer_config.id);
                    }
                    Err(e)
                }
            };
        }
        self.claim_and_connect(peer_config, claims_reachable).await
    }

    /// Remove a peer from the configuration and disconnect it cleanly.
    ///
    /// Returns `true` if the peer was present in the configured set.
    ///
    /// F-113: takes a typed [`PeerId`] reference. Operators who only have
    /// a free-form `&str` (e.g. an HTTP path parameter sourced from user
    /// input) construct a `PeerId` at the boundary with `PeerId::new(s)`.
    pub async fn remove_peer(&mut self, peer_id: &PeerId) -> bool {
        self.disconnect_peer(peer_id).await;
        let _ = self.unclaimed.remove(peer_id);
        let before = self.config.peers.len();
        let id_str = peer_id.as_str();
        self.config.peers.retain(|p| p.id.as_str() != id_str);
        before != self.config.peers.len()
    }

    /// Atomically reconcile the configured peer set against `new_peers`.
    ///
    /// Peers present in `new_peers` but not currently configured are added
    /// (and connected if enabled+outbound). Peers no longer in `new_peers`
    /// are disconnected and removed. Peers whose configuration changed are
    /// disconnected and reconnected with the new settings. In HA mode, peers
    /// an earlier call could not claim because the claim store was
    /// unreachable are tried again (see [`PeerSwapDiff::retry`]).
    pub async fn swap_peers(&mut self, new_peers: Vec<crate::config::PeerConfig>) -> PeerSwapDiff {
        let mut diff = PeerSwapDiff::default();

        let new_ids: std::collections::HashSet<String> = new_peers
            .iter()
            .map(|p| p.id.as_str().to_string())
            .collect();

        // Snapshot peer ids of items that have vanished from the new set.
        // Using `PeerId` here keeps the loop body in the typed path without
        // intermediate `String` reconstruction.
        let removed: Vec<PeerId> = self
            .config
            .peers
            .iter()
            .filter(|p| !new_ids.contains(p.id.as_str()))
            .map(|p| p.id.clone())
            .collect();
        for id in removed {
            if self.remove_peer(&id).await {
                diff.removed.push(id);
            }
        }

        let mut claims_reachable = true;
        for mut peer in new_peers {
            let id = peer.id.clone();
            let existing = self.config.peers.iter().find(|p| p.id == id).cloned();
            if peer.discovered
                && let Some(prev) = existing.as_ref()
            {
                keep_settings_discovery_left_unset(&mut peer, prev);
            }
            // `Ok(true)` if the peer was added or connected just now.
            let result = match existing {
                Some(prev) if peers_equal(&prev, &peer) => {
                    if self.clients.contains_key(id.as_str()) {
                        // Adopted since.
                        let _ = self.unclaimed.remove(&id);
                    }
                    if self.unclaimed.contains(&id) {
                        self.retry_unclaimed(&peer, claims_reachable).await
                    } else {
                        Ok(false)
                    }
                }
                existing => {
                    // Strict mode pins a static peer to its id, but refuses to
                    // derive a pin from a discovered one's. Spell the pin out,
                    // or taking over discovery's config would drop it.
                    if peer.discovered
                        && let Some(prev) = existing
                        && pinned_peer_cn(self.require_peer_cn_match, &peer).is_none()
                    {
                        peer.trust_cert_cn = pinned_peer_cn(self.require_peer_cn_match, &prev);
                    }
                    self.add_peer_claiming(peer, claims_reachable)
                        .await
                        .map(|()| true)
                }
            };
            match result {
                Ok(true) => diff.added.push(id),
                Ok(false) => diff.unchanged.push(id),
                Err(e) => {
                    if is_claim_store_outage(&e) {
                        claims_reachable = false;
                    }
                    let err_str = e.to_string();
                    warn!(peer_id = %id, error = %err_str, "failed to add peer during swap");
                    diff.failed.push((id, err_str));
                }
            }
        }

        diff.retry = !self.unclaimed.is_empty();

        info!(
            added = diff.added.len(),
            removed = diff.removed.len(),
            unchanged = diff.unchanged.len(),
            failed = diff.failed.len(),
            "federation peer set reconciled"
        );

        diff
    }

    /// Take the HA event receivers (adoption and claim-lost channels).
    ///
    /// Returns `(adopt_rx, claim_lost_rx)`. Can only be called once — subsequent
    /// calls return `(None, None)`. The caller (typically main.rs) spawns tasks
    /// that read from these channels and call `adopt_peer()` / `disconnect_peer()`.
    #[cfg(feature = "ha")]
    pub fn take_ha_receivers(
        &mut self,
    ) -> (
        Option<tokio::sync::mpsc::Receiver<PeerId>>,
        Option<tokio::sync::mpsc::Receiver<PeerId>>,
    ) {
        (self.ha_adopt_rx.take(), self.ha_lost_rx.take())
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::*;
    use crate::config::{FederationConfig, PeerConfig, RoutingMode};

    /// Write a private-key PEM to disk with mode 0o600 so it satisfies
    /// the strict `read_secret_file` permissions gate that
    /// `FederationManager::start` now enforces (closes #797). On non-
    /// Unix the chmod is a no-op — the helper skips the perm check
    /// there.
    fn write_secret_pem(path: &Path, contents: &str) {
        std::fs::write(path, contents).expect("write secret pem");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0o600");
        }
    }

    fn test_config() -> FederationConfig {
        FederationConfig {
            federate_id: "test-federation".into(),
            v1_enabled: false,
            v1_listen_addr: "127.0.0.1:0".parse().expect("valid addr"),
            v2_enabled: false,
            v2_listen_addr: "127.0.0.1:0".parse().expect("valid addr"),
            peers: vec![],
            heartbeat_interval: Duration::from_secs(30),
            heartbeat_timeout: Duration::from_secs(90),
            health_check_interval: Duration::from_secs(5),
            client_timeout: Duration::from_secs(15),
            max_message_size: 10 * 1024 * 1024,
            reconnect_delay: Duration::from_secs(30),
            max_reconnects: -1,
            max_hops: 10,
            default_group: "__ANON__".into(),
            store_path: None,
            skip_hostname_verify: false,
            trust_store_dir: None,
            cert_file: PathBuf::from("/nonexistent/cert.pem"),
            key_file: PathBuf::from("/nonexistent/key.pem"),
            ca_file: PathBuf::from("/nonexistent/ca.pem"),
            jwt_secret: None,
            jwt_expiry_secs: 3600,
            circuit_breaker_threshold: 5,
            circuit_breaker_timeout: Duration::from_secs(60),
            replay_buffer_capacity: 1000,
            replay_buffer_dir: None,
            replay_max_bytes: crate::replay_persist::DEFAULT_REPLAY_MAX_BYTES,
            pod_id: None,
            ha_nats_url: None,
            local_region: None,
            max_groups_per_peer: crate::config::DEFAULT_MAX_GROUPS_PER_PEER,
            max_group_name_length: crate::config::DEFAULT_MAX_GROUP_NAME_LENGTH,
            trust_peer_groups: false,
        }
    }

    fn test_peer_config(id: &str, groups: Vec<String>) -> PeerConfig {
        PeerConfig {
            id: id.into(),
            address: "127.0.0.1:9001".into(),
            groups,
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
        }
    }

    #[cfg(feature = "v2")]
    #[test]
    fn allowed_peer_groups_built_from_per_peer_inbound_groups() {
        // #1508: the manager must populate the V2 service's inbound allowlist
        // from config — explicit `inbound_groups` when set, otherwise falling
        // back to the peer's `groups`. Pre-fix this map was never built, so the
        // service ran in open mode (any peer could claim any group).
        let peer_a = PeerConfig {
            inbound_groups: Some(vec!["Alpha".into()]),
            ..test_peer_config("peer-a", vec!["Gamma".into()])
        };
        // peer-b has no explicit inbound_groups → falls back to `groups`.
        let peer_b = test_peer_config("peer-b", vec!["Beta".into()]);
        let map = allowed_peer_groups_from_peers(&[peer_a, peer_b]);

        assert_eq!(
            map.get("peer-a"),
            Some(&HashSet::from(["Alpha".to_string()])),
            "explicit inbound_groups must be used as the allowlist",
        );
        assert_eq!(
            map.get("peer-b"),
            Some(&HashSet::from(["Beta".to_string()])),
            "missing inbound_groups must fall back to the peer's groups",
        );
        // The whole point: peer-b is NOT authorized for peer-a's group.
        assert!(!map.get("peer-b").unwrap().contains("Alpha"));
    }

    // ── SEC-1: pinned-CN resolution table ───────────────────────────

    #[test]
    fn pin_resolution_explicit_trust_cn_always_wins() {
        // An explicit `trust_cert_cn` is honoured regardless of the global
        // strict flag — it is the per-peer opt-in and must never be
        // overridden by the peer `id` fallback.
        let mut cfg = test_peer_config("peer-id-7", vec!["Alpha".into()]);
        cfg.trust_cert_cn = Some("federation-prod-east".into());

        assert_eq!(
            resolve_pinned_peer_cn(false, &cfg),
            Some("federation-prod-east".to_string()),
            "explicit trust_cert_cn must pin even with the flag off"
        );
        assert_eq!(
            resolve_pinned_peer_cn(true, &cfg),
            Some("federation-prod-east".to_string()),
            "explicit trust_cert_cn must not be overridden by the id fallback"
        );
    }

    #[test]
    fn pin_resolution_strict_flag_pins_to_id() {
        // No explicit CN + strict flag → pin to the configured peer id.
        let cfg = test_peer_config("peer-id-7", vec!["Alpha".into()]);
        assert_eq!(
            resolve_pinned_peer_cn(true, &cfg),
            Some("peer-id-7".to_string())
        );
    }

    #[test]
    fn pin_resolution_default_is_unpinned() {
        // No explicit CN + flag off → unpinned (historical chain-only
        // behaviour). This is the non-breaking default.
        let cfg = test_peer_config("peer-id-7", vec!["Alpha".into()]);
        assert_eq!(resolve_pinned_peer_cn(false, &cfg), None);
    }

    #[test]
    fn pin_resolution_blank_trust_cn_is_treated_as_unset() {
        // A blank/whitespace `trust_cert_cn` must not pin to the empty
        // string (no certificate CN can match it) — it falls through to
        // the flag-driven default.
        let mut cfg = test_peer_config("peer-id-7", vec!["Alpha".into()]);
        cfg.trust_cert_cn = Some("   ".into());
        assert_eq!(
            resolve_pinned_peer_cn(false, &cfg),
            None,
            "blank trust_cert_cn with flag off must be unpinned"
        );
        assert_eq!(
            resolve_pinned_peer_cn(true, &cfg),
            Some("peer-id-7".to_string()),
            "blank trust_cert_cn with flag on must fall back to the id"
        );
    }

    #[test]
    fn pin_resolution_discovered_peer_with_require_match_is_unpinned() {
        // SEC-1 regression guard: a discovered peer under require_match with
        // no trusted CN must NOT be pinned to its (attacker-influenced)
        // discovery id — it is left unpinned (chain-only). This is the whole
        // point of the fix; if a future refactor reintroduced the id
        // fallback for discovered peers, this test fails.
        let mut cfg = test_peer_config("discovered-node-42", vec!["Alpha".into()]);
        cfg.discovered = true;
        assert_eq!(
            resolve_pinned_peer_cn(true, &cfg),
            None,
            "discovered peer must never be pinned to its discovery id"
        );
    }

    #[test]
    fn pin_resolution_discovered_peer_with_explicit_cn_still_pins() {
        // An operator-supplied trusted CN carried in discovery metadata
        // (e.g. Consul `rustgate-trust-cn`) must still pin the discovered
        // peer — the SEC-1 refusal only applies to the id fallback, not to
        // an explicit metadata CN.
        let mut cfg = test_peer_config("discovered-node-42", vec!["Alpha".into()]);
        cfg.discovered = true;
        cfg.trust_cert_cn = Some("federation-prod-east".into());
        assert_eq!(
            resolve_pinned_peer_cn(true, &cfg),
            Some("federation-prod-east".to_string()),
            "explicit metadata CN must pin a discovered peer"
        );
        assert_eq!(
            resolve_pinned_peer_cn(false, &cfg),
            Some("federation-prod-east".to_string()),
            "explicit metadata CN pins regardless of the global flag"
        );
    }

    #[test]
    fn pin_resolution_static_peer_keeps_id_fallback_under_require_match() {
        // The discovered-peer refusal must not regress static peers: a
        // static (operator-authored) peer with no explicit CN still pins to
        // its id under require_match, because a static id is trusted
        // operator input.
        let cfg = test_peer_config("static-peer", vec!["Alpha".into()]);
        assert!(!cfg.discovered, "test helper builds a static peer");
        assert_eq!(
            resolve_pinned_peer_cn(true, &cfg),
            Some("static-peer".to_string()),
            "static peers keep the id fallback"
        );
    }

    #[test]
    fn pin_resolution_discovered_peer_flag_off_is_unpinned() {
        // With require_match off, a discovered peer with no CN is simply
        // unpinned — same as any peer. No audit event is expected on this
        // path (the event only fires when the flag is on and the id
        // fallback is refused).
        let mut cfg = test_peer_config("discovered-node", vec!["Alpha".into()]);
        cfg.discovered = true;
        assert_eq!(resolve_pinned_peer_cn(false, &cfg), None);
    }

    #[test]
    fn peers_equal_ignores_discovered_provenance_marker() {
        // `discovered` is a provenance marker, not a connection parameter.
        // Two otherwise-identical peers that differ only in `discovered`
        // must compare equal so the hot-reload diff does not churn a live
        // connection when a peer transitions between static and discovered
        // sourcing.
        let mut a = test_peer_config("peer-x", vec!["Alpha".into()]);
        let mut b = test_peer_config("peer-x", vec!["Alpha".into()]);
        a.discovered = false;
        b.discovered = true;
        assert!(
            peers_equal(&a, &b),
            "discovered marker must not affect structural equality"
        );
    }

    #[test]
    fn new_manager_is_not_running() {
        let manager = FederationManager::new(test_config());
        assert!(!manager.is_running());
        assert_eq!(manager.peer_count(), 0);
        assert_eq!(manager.connected_peer_count(), 0);
    }

    #[test]
    fn new_manager_has_empty_status() {
        let manager = FederationManager::new(test_config());
        let status = manager.status();
        assert!(!status.running);
        assert!(!status.v1_server_active);
        assert_eq!(status.total_peers, 0);
        assert_eq!(status.connected_peers, 0);
        assert!(status.peers.is_empty());
    }

    #[test]
    fn new_manager_returns_config() {
        let config = test_config();
        let manager = FederationManager::new(config.clone());
        assert_eq!(manager.config().federate_id, "test-federation");
    }

    #[test]
    fn peer_status_returns_none_for_unknown() {
        let manager = FederationManager::new(test_config());
        assert!(manager.peer_status("nonexistent").is_none());
    }

    #[test]
    fn all_peer_statuses_empty() {
        let manager = FederationManager::new(test_config());
        assert!(manager.all_peer_statuses().is_empty());
    }

    #[tokio::test]
    async fn shutdown_when_not_running_is_safe() {
        let mut manager = FederationManager::new(test_config());
        manager.shutdown().await;
        assert!(!manager.is_running());
    }

    #[tokio::test]
    async fn double_shutdown_is_safe() {
        let mut manager = FederationManager::new(test_config());
        manager.shutdown().await;
        manager.shutdown().await;
        assert!(!manager.is_running());
    }

    #[tokio::test]
    async fn start_fails_with_missing_certs() {
        let mut manager = FederationManager::new(test_config());
        let on_inbound: OnInbound = Arc::new(|_cn, _data, _trace| {});
        let result = manager.start(on_inbound).await;
        assert!(result.is_err());
        assert!(!manager.is_running());
    }

    #[tokio::test]
    async fn start_and_shutdown_with_real_certs() {
        use rustgate_test_utils::certs::TestCa;

        let ca = TestCa::new("Test CA");
        let server_cert = ca.issue_server_cert("localhost", &["localhost"]);

        let tmp = tempfile::tempdir().expect("tempdir");
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        let ca_path = tmp.path().join("ca.pem");

        std::fs::write(&cert_path, &server_cert.cert_pem).expect("write cert");
        write_secret_pem(&key_path, &server_cert.key_pem);
        std::fs::write(&ca_path, &ca.cert_pem).expect("write ca");

        let config = FederationConfig {
            federate_id: "test-server".into(),
            v1_enabled: true,
            v1_listen_addr: "127.0.0.1:0".parse().expect("valid addr"),
            cert_file: cert_path,
            key_file: key_path,
            ca_file: ca_path,
            ..test_config()
        };

        let mut manager = FederationManager::new(config);
        let on_inbound: OnInbound = Arc::new(|_cn, _data, _trace| {});

        manager.start(on_inbound).await.expect("start");
        assert!(manager.is_running());
        assert!(manager.status().v1_server_active);

        manager.shutdown().await;
        assert!(!manager.is_running());
    }

    #[tokio::test]
    async fn start_rejects_double_start() {
        use rustgate_test_utils::certs::TestCa;

        let ca = TestCa::new("Test CA");
        let server_cert = ca.issue_server_cert("localhost", &["localhost"]);

        let tmp = tempfile::tempdir().expect("tempdir");
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        let ca_path = tmp.path().join("ca.pem");

        std::fs::write(&cert_path, &server_cert.cert_pem).expect("write cert");
        write_secret_pem(&key_path, &server_cert.key_pem);
        std::fs::write(&ca_path, &ca.cert_pem).expect("write ca");

        let config = FederationConfig {
            federate_id: "test-server".into(),
            v1_enabled: false,
            cert_file: cert_path,
            key_file: key_path,
            ca_file: ca_path,
            ..test_config()
        };

        let mut manager = FederationManager::new(config);
        let on_inbound: OnInbound = Arc::new(|_cn, _data, _trace| {});

        manager.start(Arc::clone(&on_inbound)).await.expect("start");
        let result = manager.start(on_inbound).await;
        assert!(result.is_err());
        assert!(
            result
                .expect_err("double start should fail")
                .to_string()
                .contains("already running")
        );

        manager.shutdown().await;
    }

    #[tokio::test]
    async fn start_with_outbound_peers() {
        use rustgate_test_utils::certs::TestCa;

        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("federation-client", &["Alpha"]);

        let tmp = tempfile::tempdir().expect("tempdir");
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        let ca_path = tmp.path().join("ca.pem");

        std::fs::write(&cert_path, &client_cert.cert_pem).expect("write cert");
        write_secret_pem(&key_path, &client_cert.key_pem);
        std::fs::write(&ca_path, &ca.cert_pem).expect("write ca");

        let config = FederationConfig {
            federate_id: "test-server".into(),
            v1_enabled: false,
            peers: vec![
                test_peer_config("peer-1", vec!["Alpha".into()]),
                test_peer_config("peer-2", vec!["Beta".into()]),
            ],
            cert_file: cert_path,
            key_file: key_path,
            ca_file: ca_path,
            reconnect_delay: Duration::from_secs(1),
            max_reconnects: 0,
            ..test_config()
        };

        let mut manager = FederationManager::new(config);
        let on_inbound: OnInbound = Arc::new(|_cn, _data, _trace| {});

        manager.start(on_inbound).await.expect("start");
        assert_eq!(manager.peer_count(), 2);

        // Peers exist but won't be connected (no server listening)
        assert!(manager.peer_status("peer-1").is_some());
        assert!(manager.peer_status("peer-2").is_some());

        // Give clients time to try and fail
        tokio::time::sleep(Duration::from_millis(200)).await;

        let statuses = manager.all_peer_statuses();
        assert_eq!(statuses.len(), 2);

        manager.shutdown().await;
        assert_eq!(manager.peer_count(), 0);
    }

    #[tokio::test]
    async fn start_skips_disabled_and_inbound_peers() {
        use rustgate_test_utils::certs::TestCa;

        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("federation-client", &["Alpha"]);

        let tmp = tempfile::tempdir().expect("tempdir");
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        let ca_path = tmp.path().join("ca.pem");

        std::fs::write(&cert_path, &client_cert.cert_pem).expect("write cert");
        write_secret_pem(&key_path, &client_cert.key_pem);
        std::fs::write(&ca_path, &ca.cert_pem).expect("write ca");

        let mut disabled = test_peer_config("disabled-peer", vec!["Alpha".into()]);
        disabled.enabled = false;

        let mut inbound_only = test_peer_config("inbound-only", vec!["Beta".into()]);
        inbound_only.is_outbound = false;

        let mut bad_version = test_peer_config("bad-version", vec!["Gamma".into()]);
        bad_version.protocol_version = 99;

        let config = FederationConfig {
            federate_id: "test-server".into(),
            v1_enabled: false,
            peers: vec![
                disabled,
                inbound_only,
                bad_version,
                test_peer_config("active-peer", vec!["Delta".into()]),
            ],
            cert_file: cert_path,
            key_file: key_path,
            ca_file: ca_path,
            reconnect_delay: Duration::from_secs(1),
            max_reconnects: 0,
            ..test_config()
        };

        let mut manager = FederationManager::new(config);
        let on_inbound: OnInbound = Arc::new(|_cn, _data, _trace| {});

        manager.start(on_inbound).await.expect("start");
        // Only active-peer should be started (disabled, inbound-only, and bad version skipped)
        assert_eq!(manager.peer_count(), 1);
        assert!(manager.peer_status("active-peer").is_some());

        manager.shutdown().await;
    }

    #[tokio::test]
    async fn start_skips_invalid_address() {
        use rustgate_test_utils::certs::TestCa;

        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("federation-client", &["Alpha"]);

        let tmp = tempfile::tempdir().expect("tempdir");
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        let ca_path = tmp.path().join("ca.pem");

        std::fs::write(&cert_path, &client_cert.cert_pem).expect("write cert");
        write_secret_pem(&key_path, &client_cert.key_pem);
        std::fs::write(&ca_path, &ca.cert_pem).expect("write ca");

        let mut bad_addr = test_peer_config("bad-peer", vec!["Alpha".into()]);
        bad_addr.address = "not-a-valid-address".into();

        let config = FederationConfig {
            federate_id: "test-server".into(),
            v1_enabled: false,
            peers: vec![bad_addr],
            cert_file: cert_path,
            key_file: key_path,
            ca_file: ca_path,
            ..test_config()
        };

        let mut manager = FederationManager::new(config);
        let on_inbound: OnInbound = Arc::new(|_cn, _data, _trace| {});

        // Start should succeed even with bad address (skipped with warning)
        manager.start(on_inbound).await.expect("start");
        assert_eq!(manager.peer_count(), 0);

        manager.shutdown().await;
    }

    #[tokio::test]
    async fn start_with_trust_store_dir() {
        use rustgate_test_utils::certs::TestCa;

        let ca = TestCa::new("Base CA");
        let server_cert = ca.issue_server_cert("localhost", &["localhost"]);

        let tmp = tempfile::tempdir().expect("tempdir");
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        let ca_path = tmp.path().join("ca.pem");
        let trust_dir = tmp.path().join("trust-store");
        std::fs::create_dir_all(&trust_dir).expect("create trust dir");

        std::fs::write(&cert_path, &server_cert.cert_pem).expect("write cert");
        write_secret_pem(&key_path, &server_cert.key_pem);
        std::fs::write(&ca_path, &ca.cert_pem).expect("write ca");

        // Write an additional CA to the trust store directory
        let extra_ca = TestCa::new("Extra Federation CA");
        std::fs::write(trust_dir.join("extra-ca.pem"), &extra_ca.cert_pem).expect("write extra ca");
        // The base CA is in the trust store too, so removing it there leaves
        // it trusted through the CA file; start must record that.
        std::fs::write(trust_dir.join("base-copy.pem"), &ca.cert_pem).expect("write base copy");

        let config = FederationConfig {
            federate_id: "test-trust-store".into(),
            v1_enabled: true,
            v1_listen_addr: "127.0.0.1:0".parse().expect("valid addr"),
            cert_file: cert_path,
            key_file: key_path,
            ca_file: ca_path,
            trust_store_dir: Some(trust_dir),
            ..test_config()
        };

        let mut manager = FederationManager::new(config);
        let on_inbound: OnInbound = Arc::new(|_cn, _data, _trace| {});

        // Start should succeed — trust store dir loaded and merged
        manager
            .start(on_inbound)
            .await
            .expect("start with trust store");
        assert!(manager.is_running());
        assert!(manager.status().v1_server_active);

        let ts = manager.trust_store().expect("trust store").clone();
        let fp = |cn: &str| {
            ts.find_certificates(cn).expect("lookup")[0]
                .fingerprint
                .clone()
        };
        assert_eq!(
            ts.still_trusted_by(&fp("Base CA")),
            vec![crate::trust_store::StillTrustedBy::CaFile],
            "a CA also in --ca stays trusted after removal from the store"
        );
        assert!(
            ts.still_trusted_by(&fp("Extra Federation CA")).is_empty(),
            "a store-only CA is no longer trusted once removed (V2 is off here)"
        );

        manager.shutdown().await;
    }

    #[tokio::test]
    async fn start_with_empty_trust_store_dir() {
        use rustgate_test_utils::certs::TestCa;

        let ca = TestCa::new("Base CA");
        let server_cert = ca.issue_server_cert("localhost", &["localhost"]);

        let tmp = tempfile::tempdir().expect("tempdir");
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        let ca_path = tmp.path().join("ca.pem");
        let trust_dir = tmp.path().join("empty-trust-store");

        std::fs::write(&cert_path, &server_cert.cert_pem).expect("write cert");
        write_secret_pem(&key_path, &server_cert.key_pem);
        std::fs::write(&ca_path, &ca.cert_pem).expect("write ca");

        // Empty trust store dir (will be created by TrustStore::load_from_directory)
        let config = FederationConfig {
            federate_id: "test-empty-trust-store".into(),
            v1_enabled: true,
            v1_listen_addr: "127.0.0.1:0".parse().expect("valid addr"),
            cert_file: cert_path,
            key_file: key_path,
            ca_file: ca_path,
            trust_store_dir: Some(trust_dir),
            ..test_config()
        };

        let mut manager = FederationManager::new(config);
        let on_inbound: OnInbound = Arc::new(|_cn, _data, _trace| {});

        // Start should succeed — empty trust store just uses base CA
        manager
            .start(on_inbound)
            .await
            .expect("start with empty trust store");
        assert!(manager.is_running());

        manager.shutdown().await;
    }

    /// A CA in the trust store directory at startup can be removed at
    /// runtime: the outbound connector stops trusting it on its next
    /// connection. Boot-time trust store CAs used to be baked into the
    /// connector's fixed base CA, so they stayed trusted until a restart.
    #[tokio::test]
    async fn boot_time_trust_store_ca_can_be_removed_at_runtime() {
        use rustgate_test_utils::certs::TestCa;
        use rustgate_tls::{TlsConfig, TlsListener};

        let base_ca = TestCa::new("Base CA");
        let partner_ca = TestCa::new("Partner CA");
        let ours = base_ca.issue_client_cert("local-federate", &["Alpha"]);

        let tmp = tempfile::tempdir().expect("tempdir");
        let (cert_path, key_path, ca_path) = (
            tmp.path().join("cert.pem"),
            tmp.path().join("key.pem"),
            tmp.path().join("ca.pem"),
        );
        let trust_dir = tmp.path().join("trust");
        std::fs::create_dir_all(&trust_dir).expect("trust dir");
        std::fs::write(&cert_path, &ours.cert_pem).expect("write cert");
        write_secret_pem(&key_path, &ours.key_pem);
        std::fs::write(&ca_path, &base_ca.cert_pem).expect("write ca");
        std::fs::write(trust_dir.join("partner.pem"), &partner_ca.cert_pem).expect("partner");

        let mut manager = FederationManager::new(FederationConfig {
            federate_id: "boot-trust".into(),
            cert_file: cert_path,
            key_file: key_path,
            ca_file: ca_path,
            trust_store_dir: Some(trust_dir),
            ..test_config()
        });
        let on_inbound: OnInbound = Arc::new(|_cn, _data, _trace| {});
        manager.start(on_inbound).await.expect("start");

        // A partner server whose certificate only the trust store vouches for.
        let partner = partner_ca.issue_server_cert("localhost", &["localhost"]);
        let tls = TlsConfig::from_pem(&partner.cert_pem, &partner.key_pem, &base_ca.cert_pem)
            .expect("partner tls");
        let listener = TlsListener::bind("127.0.0.1:0", &tls).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let mut sessions = Vec::new();
            while let Ok(session) = listener.accept().await {
                sessions.push(session);
            }
        });

        let connector = manager.connector.clone().expect("connector");
        let first = connector.connect(addr, "localhost").await;
        assert!(
            first.is_ok(),
            "partner CA is trusted at boot: {:?}",
            first.err()
        );

        let trust_store = Arc::clone(manager.trust_store().expect("trust store"));
        assert!(matches!(
            trust_store
                .remove_certificate("Partner CA")
                .expect("remove"),
            crate::trust_store::Removal::Removed(_)
        ));
        assert!(
            connector.connect(addr, "localhost").await.is_err(),
            "a removed boot-time CA must not be trusted"
        );

        server.abort();
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn trust_store_certs_used_in_tls_verification() {
        use rustgate_test_utils::certs::TestCa;
        use rustgate_tls::{TlsConfig, TlsListener};

        // Two separate CAs — base and extra
        let base_ca = TestCa::new("Base CA");
        let extra_ca = TestCa::new("Extra Federation CA");

        // Server cert signed by base CA
        let server_cert = base_ca.issue_server_cert("localhost", &["localhost"]);
        // Client cert signed by extra CA (not base CA!)
        let client_cert = extra_ca.issue_client_cert("trust-store-client", &["Alpha"]);

        // Build merged CA PEM (simulating what FederationManager does with trust store)
        let trust_store = crate::trust_store::TrustStore::new(None);
        let _ = trust_store
            .add_certificate_from_pem(extra_ca.cert_pem.as_bytes())
            .expect("add extra CA to trust store");

        let mut merged_ca = base_ca.cert_pem.clone();
        merged_ca.push('\n');
        merged_ca.push_str(&trust_store.certificates_pem().expect("trust store PEM"));

        // Server uses merged CA — should accept clients from both CAs
        let tls_config =
            TlsConfig::from_pem(&server_cert.cert_pem, &server_cert.key_pem, &merged_ca)
                .expect("tls config with merged CA");
        let listener = TlsListener::bind("127.0.0.1:0", &tls_config)
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");

        let handle = tokio::spawn(async move {
            let _session = listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        // Connect with client cert signed by extra CA — should succeed
        let mut client_ca = base_ca.cert_pem.clone();
        client_ca.push('\n');
        client_ca.push_str(&extra_ca.cert_pem);

        let connector = crate::connector::PeerConnector::from_pem(
            &client_cert.cert_pem,
            &client_cert.key_pem,
            &client_ca,
            false,
        )
        .expect("create connector");

        let result = connector.connect(addr, "localhost").await;
        assert!(
            result.is_ok(),
            "client cert from trust store CA should be accepted: {:?}",
            result.err()
        );

        handle.abort();
    }

    #[tokio::test]
    async fn forward_with_no_peers_returns_zero() {
        let manager = FederationManager::new(test_config());
        let sent = manager
            .forward(Bytes::from("test"), &["Alpha".into()])
            .await;
        assert_eq!(sent, 0);
    }

    /// Issue #554: a message whose TTL has expired between local routing
    /// and the federation forward boundary must be dropped, not forwarded.
    #[tokio::test]
    async fn forward_with_metadata_drops_expired_ttl() {
        use std::time::{Duration, SystemTime};

        use rustgate_core::message::{MessageType, Metadata};

        let manager = FederationManager::new(test_config());

        // Build a metadata header that expired in the past: received_at is
        // 2 seconds ago, ttl is 1 second.
        let metadata = Metadata::new(
            SystemTime::now() - Duration::from_secs(2),
            "tcp".into(),
            MessageType::Position,
        )
        .with_ttl(Duration::from_secs(1));
        assert!(metadata.is_expired(), "test fixture must be expired");

        let sent = manager
            .forward_with_metadata(Bytes::from("expired"), &["Alpha".into()], Some(&metadata))
            .await;
        assert_eq!(sent, 0, "expired messages must not be forwarded");
    }

    /// Acceptance test for issue #554: queue a TTL=1s message, stall the
    /// forward path for 2s, assert the message is dropped at the boundary.
    #[tokio::test]
    async fn forward_with_metadata_stall_then_expired_is_dropped() {
        use std::time::{Duration, SystemTime};

        use rustgate_core::message::{MessageType, Metadata};

        let manager = FederationManager::new(test_config());

        let metadata = Metadata::new(SystemTime::now(), "tcp".into(), MessageType::Position)
            .with_ttl(Duration::from_secs(1));

        // Stall: simulate the message sitting in a federation queue for 2s.
        tokio::time::sleep(Duration::from_millis(1_200)).await;

        let sent = manager
            .forward_with_metadata(Bytes::from("stalled"), &["Alpha".into()], Some(&metadata))
            .await;
        assert_eq!(
            sent, 0,
            "TTL must be re-checked at the federation forward boundary"
        );
    }

    /// A message without a TTL must never be considered expired.
    #[tokio::test]
    async fn forward_with_metadata_no_ttl_not_expired() {
        use std::time::SystemTime;

        use rustgate_core::message::{MessageType, Metadata};

        let manager = FederationManager::new(test_config());

        let metadata = Metadata::new(SystemTime::now(), "tcp".into(), MessageType::Position);

        // No peers, so the call still returns 0 — but it must reach the
        // peer-iteration path rather than short-circuit on TTL.
        let sent = manager
            .forward_with_metadata(Bytes::from("alive"), &["Alpha".into()], Some(&metadata))
            .await;
        assert_eq!(sent, 0);
        assert!(!metadata.is_expired());
    }

    #[test]
    fn federation_status_serializes() {
        let status = FederationStatus {
            running: true,
            v1_server_active: true,
            v2_server_active: false,
            total_peers: 2,
            connected_peers: 1,
            peers: vec![],
            ha_enabled: false,
            pod_id: None,
        };
        let json = serde_json::to_string(&status).expect("serialize");
        assert!(json.contains("\"running\":true"));
        assert!(json.contains("\"v1_server_active\":true"));
        assert!(json.contains("\"total_peers\":2"));
    }

    #[test]
    fn manager_debug_output() {
        let manager = FederationManager::new(test_config());
        let debug = format!("{manager:?}");
        assert!(debug.contains("FederationManager"));
    }

    #[test]
    fn ha_fields_none_by_default() {
        let config = test_config();
        assert!(config.pod_id.is_none());
        assert!(config.ha_nats_url.is_none());

        let manager = FederationManager::new(config);
        let status = manager.status();
        assert!(!status.ha_enabled);
        assert!(status.pod_id.is_none());
    }

    #[test]
    fn manager_uses_shared_hash_cn_for_peer_id_log_cardinality_cap() {
        // F-30 (#773) — The federation manager emits many
        // `info!`/`debug!` log lines carrying `peer_id` (peer
        // attached, replay-buffer rehydrated, peer adopted, V1/V2
        // client started, etc.). All of these now run the value
        // through `rustgate_core::masking::hash_cn` so the SIEM index
        // sees a bounded set of fleet-peer hashes rather than the
        // unbounded raw `peer_id` value space. A peer attacker
        // controlling many federated `federate_id`s could otherwise
        // inflate the index by emitting a unique value on every
        // reconnect. Pin that the module's `hash_cn` import resolves
        // to the public helper — a regression to a stray crate-local
        // copy or to the raw `peer_id` would silently revert the cap.
        let raw = "federate-peer-canary-007.fleet.example.test";
        let from_module = hash_cn(raw);
        let from_core = rustgate_core::masking::hash_cn(raw);
        assert_eq!(
            from_module, from_core,
            "manager.rs must use the shared `rustgate_core::masking::hash_cn`"
        );
        assert_eq!(from_module.len(), 12);
        assert!(!from_module.contains(raw));
    }

    #[test]
    fn ha_status_shows_pod_id_from_config() {
        let config = FederationConfig {
            pod_id: Some("pod-abc".into()),
            ..test_config()
        };
        let manager = FederationManager::new(config);
        let status = manager.status();
        // HA is not enabled (no claim manager started) but pod_id is visible
        assert!(!status.ha_enabled);
        assert_eq!(status.pod_id.as_deref(), Some("pod-abc"));
    }

    #[test]
    fn ha_status_serialization_omits_null_pod_id() {
        let status = FederationStatus {
            running: true,
            v1_server_active: false,
            v2_server_active: false,
            total_peers: 0,
            connected_peers: 0,
            peers: vec![],
            ha_enabled: false,
            pod_id: None,
        };
        let json = serde_json::to_string(&status).expect("serialize");
        // pod_id should be omitted when None due to skip_serializing_if
        assert!(!json.contains("pod_id"));
        assert!(json.contains("\"ha_enabled\":false"));
    }

    #[test]
    fn ha_status_serialization_includes_pod_id() {
        let status = FederationStatus {
            running: true,
            v1_server_active: false,
            v2_server_active: false,
            total_peers: 0,
            connected_peers: 0,
            peers: vec![],
            ha_enabled: true,
            pod_id: Some("my-pod".into()),
        };
        let json = serde_json::to_string(&status).expect("serialize");
        assert!(json.contains("\"pod_id\":\"my-pod\""));
        assert!(json.contains("\"ha_enabled\":true"));
    }

    #[cfg(feature = "ha")]
    #[test]
    fn take_ha_receivers_returns_none_without_start() {
        let mut manager = FederationManager::new(test_config());
        let (adopt, lost) = manager.take_ha_receivers();
        assert!(adopt.is_none());
        assert!(lost.is_none());
    }

    /// Verify that concurrent forward() calls via read locks do not deadlock
    /// or panic when interleaved with peer mutations via write locks.
    ///
    /// This exercises the snapshot pattern in forward(): by collecting
    /// Arc clones of clients/peers before iterating, forward() releases
    /// its references to the inner HashMaps so the outer RwLock can be
    /// dropped before the async sends complete.
    #[tokio::test]
    async fn forward_snapshot_handles_concurrent_peer_churn() {
        use rustgate_test_utils::certs::TestCa;
        use tokio::sync::RwLock;

        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("federation-client", &["Alpha"]);

        let tmp = tempfile::tempdir().expect("tempdir");
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        let ca_path = tmp.path().join("ca.pem");

        std::fs::write(&cert_path, &client_cert.cert_pem).expect("write cert");
        write_secret_pem(&key_path, &client_cert.key_pem);
        std::fs::write(&ca_path, &ca.cert_pem).expect("write ca");

        // Create a manager with several peers to churn through.
        let peers: Vec<PeerConfig> = (0..5)
            .map(|i| test_peer_config(&format!("peer-{i}"), vec!["Alpha".into()]))
            .collect();

        let config = FederationConfig {
            federate_id: "churn-test".into(),
            v1_enabled: false,
            peers,
            cert_file: cert_path,
            key_file: key_path,
            ca_file: ca_path,
            reconnect_delay: Duration::from_secs(1),
            max_reconnects: 0,
            ..test_config()
        };

        let mut manager = FederationManager::new(config);
        let on_inbound: OnInbound = Arc::new(|_cn, _data, _trace| {});
        manager.start(on_inbound).await.expect("start");
        assert_eq!(manager.peer_count(), 5);

        let manager = Arc::new(RwLock::new(manager));

        // Spawn concurrent forward tasks (read locks).
        let mut forward_handles = Vec::new();
        for i in 0..10 {
            let mgr = Arc::clone(&manager);
            forward_handles.push(tokio::spawn(async move {
                // Small stagger so forwards overlap with mutations.
                tokio::time::sleep(Duration::from_millis(i * 5)).await;
                let guard = mgr.read().await;
                // Sends will fail (no remote server), but should not panic.
                let _sent = guard
                    .forward(Bytes::from("<event/>"), &["Alpha".into()])
                    .await;
            }));
        }

        // Spawn concurrent peer mutation tasks (write locks).
        // Directly remove clients and peers from the maps to simulate churn
        // without requiring the HA feature gate on disconnect_peer().
        let mut mutate_handles = Vec::new();
        for i in 0..3u64 {
            let mgr = Arc::clone(&manager);
            let peer_id = format!("peer-{i}");
            mutate_handles.push(tokio::spawn(async move {
                // Stagger so some mutations overlap with forwards.
                tokio::time::sleep(Duration::from_millis(10 + i * 10)).await;
                let mut guard = mgr.write().await;
                // Simulate peer churn: remove the client and peer handle.
                let _ = guard.clients.remove(peer_id.as_str());
                let _ = guard.peers.remove(peer_id.as_str());
            }));
        }

        // All tasks should complete without deadlock or panic.
        for handle in forward_handles {
            handle.await.expect("forward task should not panic");
        }
        for handle in mutate_handles {
            handle.await.expect("mutation task should not panic");
        }

        // Verify peers were actually removed.
        let guard = manager.read().await;
        assert_eq!(
            guard.peer_count(),
            2,
            "3 of 5 peers should have been disconnected"
        );

        // Forward still works after churn.
        let _sent = guard
            .forward(Bytes::from("<event/>"), &["Alpha".into()])
            .await;

        drop(guard);
        manager.write().await.shutdown().await;
    }

    // ── Replay buffer tests ─────────────────────────────────────────

    /// Each peer's buffer holds only the messages its outbound groups
    /// admit: replay must never send a peer what live forwarding would not.
    /// (This test used to expect both peers to buffer both messages.)
    #[test]
    fn buffer_for_replay_populates_per_peer() {
        let mut config = test_config();
        config.replay_buffer_capacity = 100;
        let mut manager = FederationManager::new(config);

        // Manually add peers so buffer_for_replay has targets
        let peer1 = Arc::new(PeerHandle::new(test_peer_config(
            "peer-1",
            vec!["Alpha".into()],
        )));
        let peer2 = Arc::new(PeerHandle::new(test_peer_config(
            "peer-2",
            vec!["Beta".into()],
        )));
        let _ = manager.peers.insert("peer-1".into(), peer1);
        let _ = manager.peers.insert("peer-2".into(), peer2);

        manager.buffer_for_replay(&Bytes::from("msg1"), &["Alpha".into()], None);
        manager.buffer_for_replay(&Bytes::from("msg2"), &["Beta".into()], None);

        let p1 = PeerId::new("peer-1");
        let p2 = PeerId::new("peer-2");
        let msgs1 = manager.replay_messages(&p1, 0);
        assert_eq!(msgs1.len(), 1);
        assert_eq!(msgs1[0].payload, Bytes::from("msg1"));

        let msgs2 = manager.replay_messages(&p2, 0);
        assert_eq!(msgs2.len(), 1);
        assert_eq!(msgs2[0].payload, Bytes::from("msg2"));
    }

    #[test]
    fn buffer_for_replay_skipped_when_capacity_zero() {
        let mut config = test_config();
        config.replay_buffer_capacity = 0;
        let mut manager = FederationManager::new(config);

        let peer = Arc::new(PeerHandle::new(test_peer_config(
            "peer-1",
            vec!["Alpha".into()],
        )));
        let _ = manager.peers.insert("peer-1".into(), peer);

        manager.buffer_for_replay(&Bytes::from("msg1"), &["Alpha".into()], None);

        let p1 = PeerId::new("peer-1");
        let msgs = manager.replay_messages(&p1, 0);
        assert!(msgs.is_empty());
    }

    #[test]
    fn remove_replay_buffer_cleans_up() {
        let mut config = test_config();
        config.replay_buffer_capacity = 100;
        let mut manager = FederationManager::new(config);

        let peer = Arc::new(PeerHandle::new(test_peer_config(
            "peer-1",
            vec!["Alpha".into()],
        )));
        let _ = manager.peers.insert("peer-1".into(), peer);

        manager.buffer_for_replay(&Bytes::from("msg1"), &["Alpha".into()], None);
        let p1 = PeerId::new("peer-1");
        assert_eq!(manager.replay_messages(&p1, 0).len(), 1);

        manager.remove_replay_buffer(&p1);
        assert!(manager.replay_messages(&p1, 0).is_empty());
    }

    #[test]
    fn clear_replay_buffer_empties_but_keeps_entry() {
        let mut config = test_config();
        config.replay_buffer_capacity = 100;
        let mut manager = FederationManager::new(config);

        let peer = Arc::new(PeerHandle::new(test_peer_config(
            "peer-1",
            vec!["Alpha".into()],
        )));
        let _ = manager.peers.insert("peer-1".into(), peer);

        manager.buffer_for_replay(&Bytes::from("msg1"), &["Alpha".into()], None);
        manager.buffer_for_replay(&Bytes::from("msg2"), &["Alpha".into()], None);
        let p1 = PeerId::new("peer-1");
        assert_eq!(manager.replay_messages(&p1, 0).len(), 2);

        manager.clear_replay_buffer(&p1);
        assert!(manager.replay_messages(&p1, 0).is_empty());

        // Buffer entry still exists — new messages can be buffered
        manager.buffer_for_replay(&Bytes::from("msg3"), &["Alpha".into()], None);
        assert_eq!(manager.replay_messages(&p1, 0).len(), 1);
    }

    #[test]
    fn replay_messages_deduped_removes_duplicates() {
        let mut config = test_config();
        config.replay_buffer_capacity = 100;
        let mut manager = FederationManager::new(config);

        let peer = Arc::new(PeerHandle::new(test_peer_config(
            "peer-1",
            vec!["Alpha".into()],
        )));
        let _ = manager.peers.insert("peer-1".into(), peer);

        manager.buffer_for_replay(&Bytes::from("msg1"), &["Alpha".into()], None);
        manager.buffer_for_replay(&Bytes::from("msg1"), &["Alpha".into()], None); // duplicate
        manager.buffer_for_replay(&Bytes::from("msg2"), &["Alpha".into()], None);

        let p1 = PeerId::new("peer-1");
        let deduped = manager.replay_messages_deduped(&p1);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].payload, Bytes::from("msg1"));
        assert_eq!(deduped[1].payload, Bytes::from("msg2"));
    }

    #[test]
    fn v1_replay_drain_returns_and_clears() {
        let mut config = test_config();
        config.replay_buffer_capacity = 100;
        let manager = FederationManager::new(config);

        // Manually populate the buffer
        {
            let mut buffers = manager.replay_buffers.lock().expect("lock");
            let buf = buffers
                .entry("peer-1".into())
                .or_insert_with(|| ReplayBuffer::new(100));
            let _ = buf.push(Bytes::from("msg-a"), vec!["Alpha".into()]);
            let _ = buf.push(Bytes::from("msg-b"), vec!["Beta".into()]);
        }

        let drain = FederationManager::create_v1_replay_drain(
            &manager.replay_buffers,
            &test_peer_config("peer-1", vec![]),
        );

        // First drain returns all messages.
        // F-113: ReplayDrain takes `&PeerId`; tests construct typed
        // values explicitly so the closure path is exercised against
        // the typed signature.
        let p1 = PeerId::new("peer-1");
        let messages = drain(&p1);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].payload, Bytes::from("msg-a"));
        assert_eq!(messages[1].payload, Bytes::from("msg-b"));

        // Second drain returns empty (buffer was cleared)
        let messages = drain(&p1);
        assert!(messages.is_empty());
    }

    #[tokio::test]
    async fn shutdown_clears_all_replay_buffers() {
        let mut config = test_config();
        config.replay_buffer_capacity = 100;
        let mut manager = FederationManager::new(config);

        // Manually populate replay buffers
        {
            let mut buffers = manager.replay_buffers.lock().expect("lock");
            let buf1 = buffers
                .entry("peer-1".into())
                .or_insert_with(|| ReplayBuffer::new(100));
            let _ = buf1.push(Bytes::from("msg1"), vec![]);

            let buf2 = buffers
                .entry("peer-2".into())
                .or_insert_with(|| ReplayBuffer::new(100));
            let _ = buf2.push(Bytes::from("msg2"), vec![]);
        }

        manager.running = true; // simulate running state
        manager.shutdown().await;

        let buffers = manager.replay_buffers.lock().expect("lock");
        assert!(buffers.is_empty());
    }

    // ── Hot reload (swap_peers) tests ────────────────────────────────

    #[tokio::test]
    async fn swap_peers_adds_new_peer_to_config_when_not_running() {
        let mut manager = FederationManager::new(test_config());
        let new_peers = vec![
            test_peer_config("alpha", vec!["g1".into()]),
            test_peer_config("beta", vec!["g2".into()]),
        ];
        let diff = manager.swap_peers(new_peers).await;
        assert_eq!(diff.added.len(), 2);
        assert_eq!(diff.removed.len(), 0);
        assert_eq!(manager.config().peers.len(), 2);
        assert_eq!(manager.peer_count(), 0);
    }

    #[tokio::test]
    async fn swap_peers_removes_peers_no_longer_in_set() {
        let mut config = test_config();
        config.peers = vec![
            test_peer_config("alpha", vec!["g1".into()]),
            test_peer_config("beta", vec!["g2".into()]),
        ];
        let mut manager = FederationManager::new(config);

        let diff = manager
            .swap_peers(vec![test_peer_config("beta", vec!["g2".into()])])
            .await;
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].as_str(), "alpha");
        assert_eq!(diff.unchanged.len(), 1);
        assert_eq!(manager.config().peers.len(), 1);
        assert_eq!(manager.config().peers[0].id.as_str(), "beta");
    }

    #[tokio::test]
    async fn swap_peers_reports_unchanged_peers() {
        let mut config = test_config();
        config.peers = vec![test_peer_config("alpha", vec!["g1".into()])];
        let mut manager = FederationManager::new(config);

        let diff = manager
            .swap_peers(vec![test_peer_config("alpha", vec!["g1".into()])])
            .await;
        assert_eq!(diff.added.len(), 0);
        assert_eq!(diff.removed.len(), 0);
        assert_eq!(diff.unchanged.len(), 1);
        assert_eq!(diff.unchanged[0].as_str(), "alpha");
    }

    #[tokio::test]
    async fn swap_peers_replaces_peer_when_address_changes() {
        let mut config = test_config();
        config.peers = vec![test_peer_config("alpha", vec!["g1".into()])];
        let mut manager = FederationManager::new(config);

        let mut updated = test_peer_config("alpha", vec!["g1".into()]);
        updated.address = "127.0.0.1:9999".into();
        let diff = manager.swap_peers(vec![updated]).await;
        assert_eq!(diff.added.len(), 1);
        assert_eq!(manager.config().peers.len(), 1);
        assert_eq!(manager.config().peers[0].address, "127.0.0.1:9999");
    }

    /// A metadata record tagged with `tenant`, for the replay filter tests.
    fn tenant_metadata(tenant: &str) -> Metadata {
        Metadata::new(
            std::time::SystemTime::now(),
            "test".to_string(),
            rustgate_core::message::MessageType::Position,
        )
        .with_tenant_id(tenant)
    }

    /// A tenant-pinned peer's buffer holds only messages for its tenants;
    /// a shared peer's holds every tenant's and untagged ones too.
    #[test]
    fn buffer_for_replay_respects_tenant_scope() {
        let mut config = test_config();
        config.replay_buffer_capacity = 100;
        let mut manager = FederationManager::new(config);
        let mut pinned = test_peer_config("pinned", vec![]);
        pinned.tenants = vec!["alpha".into()];
        let shared = test_peer_config("shared", vec![]);
        let _ = manager
            .peers
            .insert("pinned".into(), Arc::new(PeerHandle::new(pinned)));
        let _ = manager
            .peers
            .insert("shared".into(), Arc::new(PeerHandle::new(shared)));

        let alpha = tenant_metadata("alpha");
        let bravo = tenant_metadata("bravo");
        manager.buffer_for_replay(&Bytes::from("for-alpha"), &[], Some(&alpha));
        manager.buffer_for_replay(&Bytes::from("for-bravo"), &[], Some(&bravo));
        manager.buffer_for_replay(&Bytes::from("untagged"), &[], None);

        let payloads = |id: &str| -> Vec<Bytes> {
            manager
                .replay_messages(&PeerId::new(id), 0)
                .into_iter()
                .map(|m| m.payload)
                .collect()
        };
        assert_eq!(payloads("pinned"), vec![Bytes::from("for-alpha")]);
        assert_eq!(payloads("shared").len(), 3);
        let pinned_msgs = manager.replay_messages(&PeerId::new("pinned"), 0);
        assert_eq!(pinned_msgs[0].tenant_id.as_deref(), Some("alpha"));
    }

    /// The drain checks every message against the peer's config again, so
    /// entries that reached its buffer by another route (restored from
    /// disk, including records written before tenants were stored) are
    /// still held back, and the buffer is cleared either way.
    #[test]
    fn replay_drain_drops_messages_the_peer_does_not_admit() {
        let mut config = test_config();
        config.replay_buffer_capacity = 100;
        let manager = FederationManager::new(config);
        let mut peer = test_peer_config("peer-1", vec!["Alpha".into()]);
        peer.tenants = vec!["alpha".into()];
        {
            let mut buffers = manager.replay_buffers.lock().expect("lock");
            let buf = buffers
                .entry("peer-1".into())
                .or_insert_with(|| ReplayBuffer::new(100));
            let push =
                |buf: &mut ReplayBuffer, body: &'static str, group: &str, tenant: Option<&str>| {
                    let _ = buf.push_with_tenant(
                        Bytes::from(body),
                        vec![group.to_string()],
                        tenant.map(str::to_owned),
                        crate::replay_buffer::now_unix_ms(),
                        None,
                        1,
                    );
                };
            push(buf, "ok", "Alpha", Some("alpha"));
            push(buf, "other-group", "Bravo", Some("alpha"));
            push(buf, "other-tenant", "Alpha", Some("bravo"));
            // An entry with no tenant, as restored from an older record.
            push(buf, "untagged", "Alpha", None);
        }

        let drain = FederationManager::create_v1_replay_drain(&manager.replay_buffers, &peer);
        let id = PeerId::new("peer-1");
        let replayed: Vec<Bytes> = drain(&id).into_iter().map(|m| m.payload).collect();
        assert_eq!(replayed, vec![Bytes::from("ok")]);
        assert!(drain(&id).is_empty(), "the drain must clear the buffer");
    }

    /// Changing only a peer's tenant scope replaces it, so its live gates
    /// and its replay drain use the new scope.
    #[tokio::test]
    async fn swap_peers_replaces_peer_when_tenants_change() {
        let mut config = test_config();
        config.peers = vec![test_peer_config("alpha", vec!["g1".into()])];
        let mut manager = FederationManager::new(config);

        let mut updated = test_peer_config("alpha", vec!["g1".into()]);
        updated.tenants = vec!["tenant-a".into()];
        let diff = manager.swap_peers(vec![updated]).await;
        assert_eq!(
            diff.added.len(),
            1,
            "a tenant change must not count as unchanged"
        );
        assert_eq!(
            manager.config().peers[0].tenants,
            vec!["tenant-a".to_string()]
        );
    }

    /// A discovered peer cannot clear the tenant scope of a peer with the
    /// same id: discovery backends have no way to express one, so the
    /// discovered copy always arrives shared.
    #[tokio::test]
    async fn discovery_does_not_clear_a_peers_tenant_scope() {
        let mut config = test_config();
        let mut pinned = test_peer_config("alpha", vec!["g1".into()]);
        pinned.tenants = vec!["tenant-a".into()];
        config.peers = vec![pinned];
        let mut manager = FederationManager::new(config);

        let mut discovered = test_peer_config("alpha", vec!["g1".into()]);
        discovered.discovered = true;
        let diff = manager.swap_peers(vec![discovered.clone()]).await;
        assert_eq!(diff.unchanged.len(), 1, "{diff:?}");
        assert_eq!(
            manager.config().peers[0].tenants,
            vec!["tenant-a".to_string()]
        );

        // A discovered change to another field replaces the peer, still
        // pinned.
        discovered.address = "127.0.0.1:9999".into();
        let diff = manager.swap_peers(vec![discovered]).await;
        assert_eq!(diff.added.len(), 1, "{diff:?}");
        assert_eq!(
            manager.config().peers[0].tenants,
            vec!["tenant-a".to_string()]
        );
    }

    /// The drain filters before it deduplicates, so an untagged copy of a
    /// payload (as restored from an older record) cannot hide a later copy
    /// tagged for the peer's tenant.
    #[test]
    fn replay_drain_filters_before_deduplicating() {
        let mut config = test_config();
        config.replay_buffer_capacity = 100;
        let manager = FederationManager::new(config);
        let mut peer = test_peer_config("peer-1", vec![]);
        peer.tenants = vec!["alpha".into()];
        {
            let mut buffers = manager.replay_buffers.lock().expect("lock");
            let buf = buffers
                .entry("peer-1".into())
                .or_insert_with(|| ReplayBuffer::new(100));
            for tenant in [None, Some("alpha".to_string())] {
                let _ = buf.push_with_tenant(
                    Bytes::from("same"),
                    vec![],
                    tenant,
                    crate::replay_buffer::now_unix_ms(),
                    None,
                    1,
                );
            }
        }
        let drain = FederationManager::create_v1_replay_drain(&manager.replay_buffers, &peer);
        let replayed = drain(&PeerId::new("peer-1"));
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].tenant_id.as_deref(), Some("alpha"));
    }

    /// Every setting a reload can change makes two configs unequal, so the
    /// change is applied rather than reported as "unchanged".
    #[test]
    fn peers_equal_notices_a_change_to_any_setting() {
        type Change = fn(&mut PeerConfig);
        let base = test_peer_config("peer-x", vec!["Alpha".into()]);
        let changes: Vec<(&str, Change)> = vec![
            ("id", |p| p.id = "other".into()),
            ("address", |p| p.address = "127.0.0.1:9999".into()),
            ("groups", |p| p.groups = vec!["Bravo".into()]),
            ("inbound_groups", |p| p.inbound_groups = Some(vec![])),
            ("outbound_groups", |p| p.outbound_groups = Some(vec![])),
            ("enabled", |p| p.enabled = false),
            ("is_outbound", |p| p.is_outbound = false),
            ("trust_cert_cn", |p| p.trust_cert_cn = Some("cn".into())),
            ("routing_mode", |p| p.routing_mode = RoutingMode::Broadcast),
            ("protocol_version", |p| p.protocol_version = 2),
            ("jwt_token", |p| p.jwt_token = Some("token".into())),
            ("region", |p| p.region = Some("east".into())),
            ("zone", |p| p.zone = Some("a".into())),
            ("priority", |p| p.priority = 1),
            ("compression", |p| {
                p.compression = Some(crate::config::CompressionKind::Gzip);
            }),
            ("tenants", |p| p.tenants = vec!["alpha".into()]),
            ("topology_role", |p| {
                p.topology_role = crate::config::TopologyRole::Standby;
            }),
        ];
        assert!(peers_equal(&base, &base.clone()));
        for (field, change) in changes {
            let mut changed = base.clone();
            change(&mut changed);
            assert!(
                !peers_equal(&base, &changed),
                "a change to {field} is ignored"
            );
        }
    }

    /// A reload that changes only the pinned CN takes effect.
    #[tokio::test]
    async fn swap_peers_applies_a_changed_pin() {
        let mut config = test_config();
        let mut pinned = test_peer_config("alpha", vec!["g1".into()]);
        pinned.trust_cert_cn = Some("old-cn".into());
        config.peers = vec![pinned.clone()];
        let mut manager = FederationManager::new(config);

        pinned.trust_cert_cn = Some("new-cn".into());
        let diff = manager.swap_peers(vec![pinned]).await;
        assert_eq!(diff.added.len(), 1, "{diff:?}");
        assert_eq!(
            manager.config().peers[0].trust_cert_cn.as_deref(),
            Some("new-cn")
        );
    }

    /// Discovery leaves settings it did not express as they were, whether or
    /// not it changes anything else, and applies the ones it does express.
    #[tokio::test]
    async fn discovery_does_not_clear_settings_it_leaves_unset() {
        let mut config = test_config();
        let mut configured = test_peer_config("alpha", vec!["g1".into()]);
        configured.trust_cert_cn = Some("pinned-cn".into());
        configured.jwt_token = Some("token".into());
        configured.compression = Some(crate::config::CompressionKind::Gzip);
        configured.topology_role = crate::config::TopologyRole::Standby;
        configured.routing_mode = RoutingMode::Broadcast;
        config.peers = vec![configured.clone()];
        let mut manager = FederationManager::new(config);

        let mut discovered = test_peer_config("alpha", vec!["g1".into()]);
        discovered.discovered = true;
        let diff = manager.swap_peers(vec![discovered.clone()]).await;
        assert_eq!(diff.unchanged.len(), 1, "{diff:?}");

        // Blank metadata counts as unset.
        discovered.trust_cert_cn = Some("  ".into());
        discovered.address = "127.0.0.1:9999".into();
        let diff = manager.swap_peers(vec![discovered.clone()]).await;
        assert_eq!(diff.added.len(), 1, "{diff:?}");
        let mut expected = configured;
        expected.address = "127.0.0.1:9999".into();
        assert!(
            peers_equal(&manager.config().peers[0], &expected),
            "{:?}",
            manager.config().peers[0]
        );

        // A CN published through the backend's metadata rotates the pin.
        discovered.trust_cert_cn = Some("rotated-cn".into());
        let _ = manager.swap_peers(vec![discovered]).await;
        assert_eq!(
            manager.config().peers[0].trust_cert_cn.as_deref(),
            Some("rotated-cn")
        );
    }

    /// A started manager with one outbound peer, `peer-1`, that nothing
    /// answers for, and a persistent replay store. Keep the directory alive.
    async fn started_with_replay_store() -> (FederationManager, tempfile::TempDir) {
        use rustgate_test_utils::certs::TestCa;

        let ca = TestCa::new("Replace CA");
        let cert = ca.issue_client_cert("federation-client", &["Alpha"]);
        let tmp = tempfile::tempdir().expect("tempdir");
        let cert_file = tmp.path().join("cert.pem");
        let key_file = tmp.path().join("key.pem");
        let ca_file = tmp.path().join("ca.pem");
        std::fs::write(&cert_file, &cert.cert_pem).expect("write cert");
        write_secret_pem(&key_file, &cert.key_pem);
        std::fs::write(&ca_file, &ca.cert_pem).expect("write ca");
        let mut manager = FederationManager::new(FederationConfig {
            peers: vec![test_peer_config("peer-1", vec!["Alpha".into()])],
            cert_file,
            key_file,
            ca_file,
            replay_buffer_dir: Some(tmp.path().join("replay")),
            ..test_config()
        });
        manager
            .start(Arc::new(|_cn, _data, _trace| {}) as OnInbound)
            .await
            .expect("start");
        (manager, tmp)
    }

    fn persisted_entries(manager: &FederationManager) -> usize {
        let store = manager.replay_store.as_ref().expect("replay store");
        store.load_all().expect("load").len()
    }

    /// Removing a peer deletes its persisted replay entries as well as its
    /// buffer, so they do not come back after a restart.
    #[tokio::test]
    async fn removing_a_peer_deletes_its_persisted_replay_entries() {
        let (mut manager, _tmp) = started_with_replay_store().await;
        manager.buffer_for_replay(&Bytes::from("msg"), &["Alpha".into()], None);
        assert_eq!(persisted_entries(&manager), 1);

        assert!(manager.remove_peer(&PeerId::new("peer-1")).await);
        assert_eq!(persisted_entries(&manager), 0);
        manager.shutdown().await;
    }

    /// Shutting down keeps the persisted entries: replaying them after a
    /// restart is what they are for.
    #[tokio::test]
    async fn shutdown_keeps_persisted_replay_entries() {
        let (mut manager, _tmp) = started_with_replay_store().await;
        manager.buffer_for_replay(&Bytes::from("msg"), &["Alpha".into()], None);
        manager.shutdown().await;
        assert_eq!(persisted_entries(&manager), 1);
    }

    /// A replaced peer reconnects with the new settings and an empty replay
    /// buffer, in memory and on disk: the buffer's messages were for whoever
    /// the old config named.
    #[tokio::test]
    async fn a_replaced_peer_starts_with_an_empty_replay_buffer() {
        let (mut manager, _tmp) = started_with_replay_store().await;
        manager.buffer_for_replay(&Bytes::from("msg"), &["Alpha".into()], None);
        assert_eq!(persisted_entries(&manager), 1);

        let mut peer = test_peer_config("peer-1", vec!["Alpha".into()]);
        peer.trust_cert_cn = Some("new-cn".into());
        let diff = manager.swap_peers(vec![peer]).await;
        assert_eq!(diff.added.len(), 1, "{diff:?}");
        let handle = manager.peers.get("peer-1").expect("reconnecting");
        assert_eq!(handle.config.trust_cert_cn.as_deref(), Some("new-cn"));
        assert!(manager.clients.contains_key("peer-1"));
        assert!(
            manager
                .replay_messages(&PeerId::new("peer-1"), 0)
                .is_empty()
        );
        assert_eq!(persisted_entries(&manager), 0);
        manager.shutdown().await;
    }

    /// Strict mode pins a static peer to its id. Discovery reporting that
    /// peer at a new address must not leave it unpinned.
    #[tokio::test]
    async fn discovery_does_not_drop_a_static_peers_implied_pin() {
        let config = FederationConfig {
            peers: vec![test_peer_config("alpha", vec!["g1".into()])],
            ..test_config()
        };
        let mut manager = FederationManager::new(config).with_require_peer_cn_match(true);
        let mut discovered = test_peer_config("alpha", vec!["g1".into()]);
        discovered.discovered = true;

        let diff = manager.swap_peers(vec![discovered.clone()]).await;
        assert_eq!(diff.unchanged.len(), 1, "{diff:?}");
        discovered.address = "127.0.0.1:9999".into();
        let diff = manager.swap_peers(vec![discovered.clone()]).await;
        assert_eq!(diff.added.len(), 1, "{diff:?}");
        let stored = &manager.config().peers[0];
        assert_eq!(pinned_peer_cn(true, stored).as_deref(), Some("alpha"));
        // The next discovery tick changes nothing.
        let diff = manager.swap_peers(vec![discovered]).await;
        assert_eq!(diff.unchanged.len(), 1, "{diff:?}");
    }

    #[tokio::test]
    async fn remove_peer_returns_false_for_unknown() {
        let mut manager = FederationManager::new(test_config());
        assert!(!manager.remove_peer(&PeerId::new("ghost")).await);
    }

    /// F-113: pin that the typed-`PeerId` API surface on the manager
    /// keeps existing per-peer storage queries working. The methods that
    /// take `&PeerId` (`replay_messages`, `replay_messages_deduped`,
    /// `remove_replay_buffer`, `clear_replay_buffer`, `remove_peer`) are
    /// exercised here in a single test so a regression that broadened
    /// any one back to `&str` (or that swapped the `HashMap<PeerId, _>`
    /// key for `String` and dropped `Borrow<str>`) trips the suite at
    /// the manager-API layer rather than at a far-away call site.
    #[tokio::test]
    async fn manager_replay_api_round_trips_through_typed_peer_id() {
        let mut config = test_config();
        config.replay_buffer_capacity = 100;
        let mut manager = FederationManager::new(config);

        let peer_handle = Arc::new(PeerHandle::new(test_peer_config(
            "typed-peer",
            vec!["Alpha".into()],
        )));
        let _ = manager.peers.insert("typed-peer".into(), peer_handle);

        manager.buffer_for_replay(&Bytes::from("hello"), &["Alpha".into()], None);

        // All three reads accept a typed `&PeerId`.
        let pid = PeerId::new("typed-peer");
        assert_eq!(manager.replay_messages(&pid, 0).len(), 1);
        assert_eq!(manager.replay_messages_deduped(&pid).len(), 1);

        // peer_status accepts both `&str` (HTTP-bound caller) and `&PeerId`
        // via the `impl AsRef<str>` shim.
        assert!(manager.peer_status("typed-peer").is_some());
        assert!(manager.peer_status(&pid).is_some());
        assert!(manager.peer_status("ghost").is_none());

        // Mutating ops accept `&PeerId`.
        manager.clear_replay_buffer(&pid);
        assert_eq!(manager.replay_messages(&pid, 0).len(), 0);
        manager.remove_replay_buffer(&pid);
        assert!(manager.replay_messages(&pid, 0).is_empty());
    }

    #[tokio::test]
    async fn add_peer_inserts_into_config() {
        let mut manager = FederationManager::new(test_config());
        let mut p = test_peer_config("alpha", vec!["g1".into()]);
        p.is_outbound = false;
        manager.add_peer(p).await.expect("add_peer");
        assert_eq!(manager.config().peers.len(), 1);
        assert_eq!(manager.config().peers[0].id.as_str(), "alpha");
    }

    // ── Latency-aware routing tests ─────────────────────────────────

    fn test_peer_config_with_region(id: &str, region: Option<&str>, priority: u32) -> PeerConfig {
        PeerConfig {
            id: id.into(),
            address: "127.0.0.1:9001".into(),
            groups: vec!["Alpha".into()],
            inbound_groups: None,
            outbound_groups: None,
            enabled: true,
            is_outbound: true,
            trust_cert_cn: None,
            routing_mode: RoutingMode::default(),
            protocol_version: 1,
            jwt_token: None,
            region: region.map(String::from),
            zone: None,
            priority,
            compression: None,
            tenants: Default::default(),
            topology_role: Default::default(),
            discovered: false,
        }
    }

    /// Helper to sort PeerHandles and return their IDs in order.
    fn sorted_peer_ids(handles: &mut [Arc<PeerHandle>], local_region: Option<&str>) -> Vec<String> {
        handles.sort_by(|a, b| crate::peer::compare_routing_preference(a, b, local_region));
        handles.iter().map(|h| h.id.to_string()).collect()
    }

    #[test]
    fn sort_peers_same_region_preferred() {
        let remote = Arc::new(PeerHandle::new(test_peer_config_with_region(
            "remote",
            Some("eu-west"),
            100,
        )));
        let local = Arc::new(PeerHandle::new(test_peer_config_with_region(
            "local",
            Some("us-east"),
            100,
        )));
        let mut handles = vec![remote, local];

        let ids = sorted_peer_ids(&mut handles, Some("us-east"));

        assert_eq!(ids, vec!["local", "remote"]);
    }

    #[test]
    fn sort_peers_lower_latency_preferred() {
        let slow = Arc::new(PeerHandle::new(test_peer_config_with_region(
            "slow",
            Some("us-east"),
            100,
        )));
        let fast = Arc::new(PeerHandle::new(test_peer_config_with_region(
            "fast",
            Some("us-east"),
            100,
        )));

        slow.record_rtt(50_000_000); // 50ms
        fast.record_rtt(5_000_000); // 5ms

        let mut handles = vec![slow, fast];
        let ids = sorted_peer_ids(&mut handles, Some("us-east"));

        assert_eq!(ids, vec!["fast", "slow"]);
    }

    #[test]
    fn sort_peers_priority_breaks_ties() {
        let low_pri = Arc::new(PeerHandle::new(test_peer_config_with_region(
            "low-pri",
            Some("us-east"),
            200,
        )));
        let high_pri = Arc::new(PeerHandle::new(test_peer_config_with_region(
            "high-pri",
            Some("us-east"),
            50,
        )));

        // Same latency
        low_pri.record_rtt(10_000_000);
        high_pri.record_rtt(10_000_000);

        let mut handles = vec![low_pri, high_pri];
        let ids = sorted_peer_ids(&mut handles, Some("us-east"));

        assert_eq!(ids, vec!["high-pri", "low-pri"]);
    }

    #[test]
    fn record_rtt_ewma_converges() {
        let peer = PeerHandle::new(test_peer_config("test", vec![]));

        // First sample initializes directly
        peer.record_rtt(100_000);
        assert_eq!(peer.latency_nanos(), 100_000);

        // EWMA: new = (3 * sample + 7 * old) / 10
        peer.record_rtt(200_000);
        // expected: (3 * 200_000 + 7 * 100_000) / 10 = 130_000
        assert_eq!(peer.latency_nanos(), 130_000);

        peer.record_rtt(200_000);
        // expected: (3 * 200_000 + 7 * 130_000) / 10 = 151_000
        assert_eq!(peer.latency_nanos(), 151_000);
    }

    #[test]
    fn zero_latency_treated_as_unknown() {
        let unknown = Arc::new(PeerHandle::new(test_peer_config_with_region(
            "unknown",
            Some("us-east"),
            100,
        )));
        let measured = Arc::new(PeerHandle::new(test_peer_config_with_region(
            "measured",
            Some("us-east"),
            100,
        )));

        // Only one peer has measured latency
        measured.record_rtt(10_000_000);
        // unknown has latency_nanos == 0 (no samples)

        let mut handles = vec![unknown, measured];
        let ids = sorted_peer_ids(&mut handles, Some("us-east"));

        // Measured peer should sort before unmeasured
        assert_eq!(ids, vec!["measured", "unknown"]);
    }

    // --- create_v2_event_handler: trust_peer_groups boundary (#720) ---

    /// `create_v2_event_handler` must still forward events when the
    /// peer claims groups but `trust_peer_groups = false`. The wire
    /// `federate_groups` field does not round-trip through
    /// `federated_event_to_xml`, so the XML forwarded to `on_inbound`
    /// carries no group claims — the audit event is the only artifact
    /// of the rejected claim.
    #[cfg(feature = "v2")]
    #[tokio::test]
    async fn v2_handler_forwards_even_with_untrusted_wire_groups() {
        use bytes::Bytes;

        let forwarded: Arc<std::sync::Mutex<Vec<(PeerId, Bytes)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let forwarded_clone = Arc::clone(&forwarded);
        let on_inbound: OnInbound = Arc::new(move |cn, data, _trace| {
            let _ = forwarded_clone.lock().map(|mut v| v.push((cn, data)));
        });

        let handler = FederationManager::create_v2_event_handler(
            &on_inbound,
            "local-federate",
            /* trust_peer_groups */ false,
        );

        let event = crate::v2::proto::figpb::FederatedEvent {
            event: Some(crate::v2::proto::figpb::GeoEvent {
                uid: "forged-uid".into(),
                r#type: "a-f-G".into(),
                ..Default::default()
            }),
            federate_groups: vec!["Admin".into(), "Command".into()],
            ..Default::default()
        };

        handler(event, "malicious-peer".into(), None);

        // Event was forwarded. The XML produced by `federated_event_to_xml`
        // does not embed `federate_groups`, so the forged claim is
        // already gone by the time `on_inbound` sees the payload.
        let entries = forwarded.lock().expect("lock").clone();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "malicious-peer");
        let xml = String::from_utf8(entries[0].1.to_vec()).expect("utf8");
        assert!(
            !xml.contains("Admin"),
            "forwarded XML must not leak wire-claimed group: {xml}"
        );
        assert!(
            !xml.contains("Command"),
            "forwarded XML must not leak wire-claimed group: {xml}"
        );
    }

    /// When `trust_peer_groups = true` the handler still produces the
    /// same XML (groups never round-trip through the XML codec), but
    /// skips the audit emission. This test pins the "still forwards"
    /// guarantee so any future change to the conversion layer is caught.
    #[cfg(feature = "v2")]
    #[tokio::test]
    async fn connect_outbound_peer_without_start_returns_not_initialized_variant() {
        // Construct a manager and skip `start()` — the connector,
        // on_inbound, and v1_dedup slots are all `None`. Pin that
        // every "uninitialized" branch maps to the typed
        // `NotInitialized` variant rather than to the previous
        // anyhow string. The Display string is also pinned to the
        // verbatim pre-migration text to keep operator log greps
        // working.
        let mut mgr = FederationManager::new(test_config());
        let cfg = PeerConfig {
            id: "alpha".into(),
            address: "10.0.0.1:9001".into(),
            groups: vec![],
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
        let err = mgr
            .connect_outbound_peer(&cfg)
            .expect_err("must error before start()");
        match err {
            crate::FederationError::NotInitialized(msg) => {
                assert_eq!(msg, "connector not initialized (call start() first)");
            }
            other => panic!("expected NotInitialized variant, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn add_peer_with_invalid_address_returns_invalid_peer_address_variant() {
        // `connect_outbound_peer` parses the address eagerly. With
        // every `start()` slot populated, the next failure mode is
        // the address parse — pin that it surfaces as the typed
        // [`FederationError::InvalidPeerAddress`] variant carrying
        // both the malformed input and the chained `AddrParseError`.
        // Operators relying on the previous anyhow string can still
        // grep "invalid peer address" in the Display rendering.
        //
        // Skip the start() handshake by pre-populating only the
        // fields connect_outbound_peer reads before the parse: the
        // connector, on_inbound, and v1_dedup. Real `start()` would
        // do more, but the parse happens early enough that the
        // synthetic state is sufficient for this contract test.
        let mut mgr = FederationManager::new(test_config());

        // Fabricate a connector + on_inbound + v1_dedup so the parse
        // is reached. We intentionally do not start any real I/O.
        use rustgate_test_utils::certs::TestCa;
        let ca = TestCa::new("Test CA");
        let client_cert = ca.issue_client_cert("test-client", &["Alpha"]);
        let connector = OutboundConnector::Static(
            PeerConnector::from_pem(
                &client_cert.cert_pem,
                &client_cert.key_pem,
                &ca.cert_pem,
                false,
            )
            .expect("static connector"),
        );
        mgr.connector = Some(connector);
        mgr.on_inbound = Some(Arc::new(|_cn, _data, _trace| {}) as OnInbound);
        mgr.v1_dedup = Some(Arc::new(Mutex::new(MessageDedup::new())));

        let cfg = PeerConfig {
            id: "bad-addr".into(),
            address: "not a socket address".into(),
            groups: vec![],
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
        let err = mgr
            .connect_outbound_peer(&cfg)
            .expect_err("must error on bad addr");
        match err {
            crate::FederationError::InvalidPeerAddress {
                ref address,
                source: _,
            } => {
                assert_eq!(address, "not a socket address");
            }
            other => panic!("expected InvalidPeerAddress variant, got {other:?}"),
        }
        // Display still mentions the address, so the existing
        // operator log greps continue to work.
        assert!(
            err.to_string()
                .contains("invalid peer address 'not a socket address'"),
            "display rendering should preserve the pre-migration prefix: {err}",
        );
    }

    #[cfg(feature = "v2")]
    #[tokio::test]
    async fn v2_handler_forwards_when_peer_groups_trusted() {
        use bytes::Bytes;

        let forwarded: Arc<std::sync::Mutex<Vec<(PeerId, Bytes)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let forwarded_clone = Arc::clone(&forwarded);
        let on_inbound: OnInbound = Arc::new(move |cn, data, _trace| {
            let _ = forwarded_clone.lock().map(|mut v| v.push((cn, data)));
        });

        let handler = FederationManager::create_v2_event_handler(
            &on_inbound,
            "local-federate",
            /* trust_peer_groups */ true,
        );

        let event = crate::v2::proto::figpb::FederatedEvent {
            event: Some(crate::v2::proto::figpb::GeoEvent {
                uid: "legit-uid".into(),
                r#type: "a-f-G".into(),
                ..Default::default()
            }),
            federate_groups: vec!["Alpha".into()],
            ..Default::default()
        };

        handler(event, "trusted-peer".into(), None);
        let entries = forwarded.lock().expect("lock").clone();
        assert_eq!(entries.len(), 1);
    }

    // ── Circuit breaker recovery on the forwarding path (#1887) ─────

    /// A CoT event that both the V1 path (raw XML) and the V2 path
    /// (XML → `FederatedEvent`) accept.
    const COT_EVENT: &str = "<event version=\"2.0\" uid=\"ALPHA-1\" type=\"a-f-G-U-C\" how=\"m-g\" \
         time=\"2021-02-27T20:32:24.000Z\" start=\"2021-02-27T20:32:24.000Z\" \
         stale=\"2021-02-27T20:37:24.000Z\">\
         <point lat=\"38.8977\" lon=\"-77.0365\" hae=\"10.5\" ce=\"50.0\" le=\"30.0\"/>\
         <detail/></event>";

    /// A started manager whose outbound peers have no remote.
    ///
    /// Every peer dials a port nothing listens on, so its client parks
    /// in the reconnect backoff (an hour) with its outbound queue open:
    /// a forwarded message is accepted into the queue and the send
    /// reports success. The peers are then marked connected by hand,
    /// which is all the forwarding path looks at. Nothing drains the
    /// queues, so a test may send a peer at most 64 messages (the V1
    /// queue depth) before a send parks.
    ///
    /// The breaker cooldown is configured in whole seconds and runs on
    /// the wall clock, so the recovery tests really wait for it. A
    /// cooldown of zero would not do: a zero-length probe window expires
    /// at once, which hides a leaked probe slot.
    struct ForwardHarness {
        manager: FederationManager,
        cooldown: Duration,
        _certs: tempfile::TempDir,
    }

    impl ForwardHarness {
        async fn start(mut peers: Vec<PeerConfig>, cooldown: Duration) -> Self {
            use rustgate_test_utils::certs::TestCa;

            use crate::peer::PeerState;

            let ca = TestCa::new("Test CA");
            let client_cert = ca.issue_client_cert("federation-client", &["Alpha"]);
            let certs = tempfile::tempdir().expect("tempdir");
            let cert_path = certs.path().join("cert.pem");
            let key_path = certs.path().join("key.pem");
            let ca_path = certs.path().join("ca.pem");
            std::fs::write(&cert_path, &client_cert.cert_pem).expect("write cert");
            write_secret_pem(&key_path, &client_cert.key_pem);
            std::fs::write(&ca_path, &ca.cert_pem).expect("write ca");

            for peer in &mut peers {
                // Port 1 (tcpmux) has no listener: the dial is refused
                // at once.
                peer.address = "127.0.0.1:1".into();
            }
            let ids: Vec<PeerId> = peers.iter().map(|p| p.id.clone()).collect();

            let config = FederationConfig {
                federate_id: "recovery-test".into(),
                peers,
                cert_file: cert_path,
                key_file: key_path,
                ca_file: ca_path,
                reconnect_delay: Duration::from_secs(3600),
                // Unlimited: a client that gives up closes its queue.
                max_reconnects: -1,
                circuit_breaker_threshold: 1,
                circuit_breaker_timeout: cooldown,
                ..test_config()
            };
            let mut manager = FederationManager::new(config);
            let on_inbound: OnInbound = Arc::new(|_cn, _data, _trace| {});
            manager.start(on_inbound).await.expect("start");

            // Wait for each client's first dial to fail. From then on
            // the client sleeps and no longer writes the peer state, so
            // the hand-set `Connected` below stays put.
            for id in &ids {
                let peer = manager.peers.get(id).expect("peer handle");
                let deadline = std::time::Instant::now() + Duration::from_secs(20);
                while peer.state() != PeerState::Reconnecting {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "peer {id} never reached the reconnect backoff"
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                peer.mark_connected();
            }

            Self {
                manager,
                cooldown,
                _certs: certs,
            }
        }

        fn peer(&self, id: &str) -> Arc<PeerHandle> {
            Arc::clone(self.manager.peers.get(id).expect("peer handle"))
        }

        /// Forward one CoT event from `groups`; returns the peers sent to.
        async fn forward(&self, groups: &[&str]) -> usize {
            self.forward_payload(COT_EVENT, groups).await
        }

        async fn forward_payload(&self, payload: &'static str, groups: &[&str]) -> usize {
            let groups: Vec<String> = groups.iter().map(|g| (*g).to_string()).collect();
            self.manager.forward(Bytes::from(payload), &groups).await
        }

        /// Sleep until a breaker tripped before this call is due a probe.
        async fn wait_out_cooldown(&self) {
            tokio::time::sleep(self.cooldown + Duration::from_millis(100)).await;
        }

        /// Stop a V1 peer's client so every later send to it fails
        /// (closed queue), while the peer still reads as connected.
        async fn break_sends(&mut self, id: &str) {
            let client = self.manager.clients.get_mut(id).expect("client");
            match Arc::get_mut(client).expect("no forward in flight") {
                FederationClient::V1(v1) => v1.shutdown().await,
                #[cfg(feature = "v2")]
                FederationClient::V2(_) => panic!("break_sends supports V1 peers only"),
            }
            self.peer(id).mark_connected();
        }
    }

    /// #1887: the first message after the cooldown is the probe, it is
    /// actually sent, and its success closes the circuit. Before the fix
    /// the any-active scan took the probe slot, the send loop was then
    /// refused, and the peer never left HalfOpen.
    #[tokio::test]
    async fn tripped_peer_recovers_on_the_first_message_after_the_cooldown() {
        use crate::peer::CircuitState;

        let h = ForwardHarness::start(
            vec![test_peer_config("peer-0", vec!["Alpha".into()])],
            Duration::from_secs(1),
        )
        .await;
        let peer = h.peer("peer-0");

        assert_eq!(h.forward(&["Alpha"]).await, 1, "a healthy peer is sent to");
        assert_eq!(peer.circuit_state(), CircuitState::Closed);

        assert!(peer.record_failure(), "one failure trips the breaker");
        assert_eq!(peer.circuit_state(), CircuitState::Open);
        assert_eq!(h.forward(&["Alpha"]).await, 0, "open: skipped");
        assert_eq!(peer.circuit_state(), CircuitState::Open);

        h.wait_out_cooldown().await;
        assert_eq!(
            h.forward(&["Alpha"]).await,
            1,
            "the first message after the cooldown is sent as the probe"
        );
        assert_eq!(peer.circuit_state(), CircuitState::Closed);
        assert_eq!(peer.circuit_trip_count(), 1, "the probe did not fail");
        assert_eq!(h.forward(&["Alpha"]).await, 1, "and the peer stays in use");
    }

    /// #1887 with two Active peers: whichever one tripped, it recovers
    /// on the first message after the cooldown and both receive it. The
    /// preferred peer is the one the scan reaches first, so it was the
    /// one that used to get stuck.
    #[tokio::test]
    async fn tripped_preferred_peer_recovers_and_both_active_peers_receive() {
        use crate::peer::CircuitState;

        let mut first = test_peer_config("first", vec!["Alpha".into()]);
        first.priority = 10;
        let mut second = test_peer_config("second", vec!["Alpha".into()]);
        second.priority = 200;
        let h = ForwardHarness::start(vec![first, second], Duration::from_secs(1)).await;
        let first = h.peer("first");
        let second = h.peer("second");
        assert_eq!(h.forward(&["Alpha"]).await, 2, "both healthy");

        for victim in [&first, &second] {
            assert!(victim.record_failure());
            assert_eq!(h.forward(&["Alpha"]).await, 1, "only the healthy peer");

            h.wait_out_cooldown().await;
            assert_eq!(
                h.forward(&["Alpha"]).await,
                2,
                "{}: the tripped peer is probed and both receive",
                victim.id
            );
            assert_eq!(first.circuit_state(), CircuitState::Closed);
            assert_eq!(second.circuit_state(), CircuitState::Closed);
            assert_eq!(victim.circuit_trip_count(), 1);
        }
    }

    /// A message the outbound-group filter drops never reaches the
    /// admission, however many of them arrive: the breaker is not
    /// touched at all, and the next matching message is the probe. The
    /// cooldown is several seconds so that an expired probe window
    /// cannot hide a slot leaked by the filtered messages.
    #[tokio::test]
    async fn message_filtered_by_outbound_groups_does_not_take_the_probe() {
        use crate::peer::CircuitState;

        let h = ForwardHarness::start(
            vec![test_peer_config("peer-0", vec!["Alpha".into()])],
            Duration::from_secs(3),
        )
        .await;
        let peer = h.peer("peer-0");
        assert_eq!(h.forward(&["Alpha"]).await, 1);
        assert!(peer.record_failure());
        h.wait_out_cooldown().await;

        // Each of these runs the any-active scan and the read-only gate
        // against a breaker that is due a probe.
        for _ in 0..50 {
            assert_eq!(h.forward(&["Bravo"]).await, 0, "no group overlap");
        }
        assert_eq!(
            peer.circuit_state(),
            CircuitState::Open,
            "a filtered message admits nothing: no HalfOpen transition"
        );
        assert_eq!(peer.circuit_trip_count(), 1);

        assert_eq!(
            h.forward(&["Alpha"]).await,
            1,
            "the next matching message is sent at once as the probe"
        );
        assert_eq!(peer.circuit_state(), CircuitState::Closed);
        assert_eq!(peer.circuit_trip_count(), 1);
    }

    /// The tenant-scope and standby hold-back gates also run before the
    /// admission: a peer skipped by either keeps an untouched breaker.
    /// With a zero cooldown a tripped breaker is due a probe at once, so
    /// any admission would show as a HalfOpen transition.
    #[tokio::test]
    async fn peers_skipped_by_tenant_or_standby_gates_are_never_admitted() {
        use crate::config::TopologyRole;
        use crate::peer::CircuitState;

        let active = test_peer_config("active", vec!["Alpha".into()]);
        let mut standby = test_peer_config("standby", vec!["Alpha".into()]);
        standby.topology_role = TopologyRole::Standby;
        let mut pinned = test_peer_config("pinned", vec!["Alpha".into()]);
        pinned.tenants = ["other-tenant".to_string()].into_iter().collect();
        let h = ForwardHarness::start(vec![active, standby, pinned], Duration::ZERO).await;
        let standby = h.peer("standby");
        let pinned = h.peer("pinned");
        assert!(standby.record_failure());
        assert!(pinned.record_failure());

        for _ in 0..10 {
            assert_eq!(h.forward(&["Alpha"]).await, 1, "the Active peer only");
        }
        assert_eq!(
            standby.circuit_state(),
            CircuitState::Open,
            "held back: not admitted"
        );
        assert_eq!(
            pinned.circuit_state(),
            CircuitState::Open,
            "out of tenant scope: not admitted"
        );
    }

    /// A payload that does not convert to a V2 `FederatedEvent` is
    /// dropped before the admission: the breaker is not touched and the
    /// next convertible message is the probe. The cooldown is several
    /// seconds so that an expired probe window cannot hide a leak.
    #[cfg(feature = "v2")]
    #[tokio::test]
    async fn v2_conversion_failure_does_not_take_the_probe() {
        use crate::peer::CircuitState;

        const NOT_COT: &str = "this is not a CoT event";
        let prov = crate::provenance::FederationMetadata::new(10);
        assert!(
            crate::v2::convert::xml_to_federated_event(NOT_COT.as_bytes(), &prov).is_err(),
            "precondition: the payload does not convert"
        );
        assert!(
            crate::v2::convert::xml_to_federated_event(COT_EVENT.as_bytes(), &prov).is_ok(),
            "precondition: the control payload converts"
        );

        let mut v2_peer = test_peer_config("v2-peer", vec!["Alpha".into()]);
        v2_peer.protocol_version = 2;
        let h = ForwardHarness::start(vec![v2_peer], Duration::from_secs(3)).await;
        let peer = h.peer("v2-peer");
        assert_eq!(
            h.forward(&["Alpha"]).await,
            1,
            "a healthy V2 peer is sent to"
        );
        assert!(peer.record_failure());
        h.wait_out_cooldown().await;

        for _ in 0..5 {
            assert_eq!(h.forward_payload(NOT_COT, &["Alpha"]).await, 0);
        }
        assert_eq!(
            peer.circuit_state(),
            CircuitState::Open,
            "a payload that does not convert admits nothing"
        );

        assert_eq!(
            h.forward(&["Alpha"]).await,
            1,
            "the next convertible message is sent at once as the probe"
        );
        assert_eq!(peer.circuit_state(), CircuitState::Closed);
        assert_eq!(peer.circuit_trip_count(), 1);
    }

    /// Standby promotion around a recovering Active peer whose probe
    /// succeeds: while the Active peer is open the Standby carries the
    /// traffic; the first message after the cooldown is the Active
    /// peer's probe and the Standby is held back for it; the probe
    /// closes the circuit and the Standby stays held back.
    #[tokio::test]
    async fn standby_is_held_back_while_a_recovering_active_peer_is_probed() {
        use crate::config::TopologyRole;
        use crate::peer::CircuitState;

        let active = test_peer_config("active", vec!["Alpha".into()]);
        let mut standby = test_peer_config("standby", vec!["Alpha".into()]);
        standby.topology_role = TopologyRole::Standby;
        let h = ForwardHarness::start(vec![active, standby], Duration::from_secs(1)).await;
        let active = h.peer("active");
        let standby = h.peer("standby");

        assert_eq!(h.forward(&["Alpha"]).await, 1);
        let active_queued = active.queue_bytes();
        assert!(active_queued > 0, "the Active peer got it");
        assert_eq!(standby.queue_bytes(), 0, "the Standby was held back");

        // The Active peer trips: the Standby is promoted.
        assert!(active.record_failure());
        assert_eq!(h.forward(&["Alpha"]).await, 1);
        assert_eq!(active.queue_bytes(), active_queued, "open: skipped");
        let standby_queued = standby.queue_bytes();
        assert!(standby_queued > 0, "the Standby was promoted");

        // Cooldown over: the scan reports the Active peer available
        // without probing it, so this message goes to it as the probe.
        h.wait_out_cooldown().await;
        assert_eq!(h.forward(&["Alpha"]).await, 1);
        assert!(active.queue_bytes() > active_queued, "the probe was sent");
        assert_eq!(standby.queue_bytes(), standby_queued, "held back again");
        assert_eq!(active.circuit_state(), CircuitState::Closed);
        assert_eq!(active.circuit_trip_count(), 1);

        assert_eq!(h.forward(&["Alpha"]).await, 1);
        assert_eq!(standby.queue_bytes(), standby_queued, "still held back");
    }

    /// Standby promotion around a recovering Active peer whose probe
    /// fails. The message that is the probe goes to the Active peer
    /// only; when it fails the circuit re-opens, and the Standby is
    /// promoted from the very next message. The same holds while another
    /// forward has the probe in flight.
    #[tokio::test]
    async fn standby_is_promoted_from_the_message_after_a_failed_probe() {
        use crate::config::TopologyRole;
        use crate::peer::CircuitState;

        let active = test_peer_config("active", vec!["Alpha".into()]);
        let mut standby = test_peer_config("standby", vec!["Alpha".into()]);
        standby.topology_role = TopologyRole::Standby;
        let mut h = ForwardHarness::start(vec![active, standby], Duration::from_secs(1)).await;
        h.break_sends("active").await;
        let active = h.peer("active");
        let standby = h.peer("standby");

        // The message that discovers the failure trips the breaker. The
        // Standby was held back for it (the Active peer looked healthy).
        assert_eq!(h.forward(&["Alpha"]).await, 0);
        assert_eq!(active.circuit_state(), CircuitState::Open);
        assert_eq!(active.circuit_trip_count(), 1);
        assert_eq!(standby.queue_bytes(), 0);

        // Open: the Standby is promoted.
        assert_eq!(h.forward(&["Alpha"]).await, 1);
        let promoted_once = standby.queue_bytes();
        assert!(promoted_once > 0);

        // Cooldown over: this message is the Active peer's probe, and
        // the Standby is held back for it. The probe fails.
        h.wait_out_cooldown().await;
        assert_eq!(h.forward(&["Alpha"]).await, 0, "the probe failed");
        assert_eq!(active.circuit_state(), CircuitState::Open, "re-opened");
        assert_eq!(active.circuit_trip_count(), 2, "the probe was attempted");
        assert_eq!(standby.queue_bytes(), promoted_once, "held back for it");

        // The very next message: the Standby is promoted again.
        assert_eq!(h.forward(&["Alpha"]).await, 1);
        let promoted_twice = standby.queue_bytes();
        assert!(promoted_twice > promoted_once);
        assert_eq!(active.circuit_trip_count(), 2, "open: not attempted");

        // A probe in flight elsewhere (the slot is taken): the scan
        // reports the Active peer unavailable, so the Standby carries
        // the traffic and the in-flight probe is left alone.
        h.wait_out_cooldown().await;
        let probe = active.admit().expect("another forward admits the probe");
        assert_eq!(active.circuit_state(), CircuitState::HalfOpen);
        assert_eq!(h.forward(&["Alpha"]).await, 1);
        assert!(standby.queue_bytes() > promoted_twice);
        assert_eq!(active.circuit_state(), CircuitState::HalfOpen);
        assert_eq!(active.circuit_trip_count(), 2);
        probe.release();
    }

    /// A forward that is dropped while its admitted send is parked on a
    /// full outbound queue reports no verdict, so the probe slot is
    /// handed back rather than held until the probe window expires. The
    /// cooldown is several seconds so that expiry cannot hide a leak.
    #[tokio::test]
    async fn cancelled_forward_hands_the_probe_back() {
        use crate::peer::CircuitState;

        let h = ForwardHarness::start(
            vec![test_peer_config("peer-0", vec!["Alpha".into()])],
            Duration::from_secs(3),
        )
        .await;
        let peer = h.peer("peer-0");

        // Fill the outbound queue: nothing drains it, so once it is full
        // a send parks until the forward is dropped.
        let mut accepted = 0;
        while tokio::time::timeout(Duration::from_millis(500), h.forward(&["Alpha"]))
            .await
            .is_ok()
        {
            accepted += 1;
            assert!(accepted < 10_000, "the outbound queue never filled");
        }
        assert!(accepted > 0, "the queue accepted messages before filling");
        assert_eq!(peer.circuit_state(), CircuitState::Closed);

        assert!(peer.record_failure());
        h.wait_out_cooldown().await;

        let parked = tokio::time::timeout(Duration::from_millis(500), h.forward(&["Alpha"])).await;
        assert!(parked.is_err(), "the probe send parks on the full queue");
        assert_eq!(
            peer.circuit_state(),
            CircuitState::HalfOpen,
            "the probe was admitted, and cancelled without a verdict"
        );
        assert_eq!(peer.circuit_trip_count(), 1);
        assert!(
            peer.would_be_available(),
            "the cancelled probe gave its slot back"
        );
        let next = peer.admit().expect("so the next send is admitted at once");
        assert!(next.is_probe());
    }
}

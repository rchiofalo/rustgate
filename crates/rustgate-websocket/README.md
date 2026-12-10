# rustgate-websocket

WebSocket (`wss://`) listener with mandatory mTLS.

## Role in the workspace

`rustgate-websocket` accepts WebSocket connections, performs the mTLS
handshake, extracts client identity from the certificate, runs the
WebSocket upgrade, and registers each authenticated session with the shared
router. It depends on [rustgate-core](../rustgate-core/README.md),
[rustgate-cot](../rustgate-cot/README.md),
[rustgate-resilience](../rustgate-resilience/README.md) (for the per-IP
sliding-window connection limiter), and
[rustgate-transport](../rustgate-transport/README.md) (for `TlsConfig`, the
identity extractor, and the router). Wired into
[rustgate-server](../rustgate-server/README.md) under `--features websocket`.

## Public API surface

- `WsListener`, `WsListenerConfig` — WebSocket-over-TLS accept loop with
  per-IP rate limiting, configurable max frame / message size, the
  RFC 6455 §4.2.2 subprotocol negotiation, and RFC 7692
  `permessage-deflate` extension negotiation
- `compression::{CompressionConfig, PermessageDeflateConfig, NegotiatedExtension,
  Deflater, Inflater}` — `permessage-deflate` (RFC 7692) negotiation
  envelope and DEFLATE codec helpers
- `WebSocketServer`, `WsServerConfig`, `WsSessionHooks` — manages the
  accept loop and session lifecycle with router integration
- `WsSession`, `WsStream` — authenticated WebSocket session and the
  underlying TLS-over-tungstenite stream type
- `OnFederationForward`, `OnHttpForward`, `OnNatsPublish` — hooks the
  server binary uses to bridge WebSocket sessions into the federation /
  HTTP egress / NATS publish paths
- `OnWsAcceptFn`, `OnWsRejectFn` — connection lifecycle callbacks for
  metrics / audit
- `health` — liveness / readiness response helpers shared with the metrics
  endpoint
- `TRANSPORT_LABEL` (`"websocket"`) — canonical value of the `transport`
  field in this crate's structured-log events
- `DEFAULT_CONN_RATE_LIMIT`, `DEFAULT_CONN_RATE_WINDOW`,
  `DEFAULT_MAX_FRAME_SIZE`, `DEFAULT_MAX_MESSAGE_SIZE`,
  `DEFAULT_MAX_WRITE_BUFFER_BYTES` — operator-tunable defaults

## Feature flags

_None._

## Topology / deployment notes

mTLS is mandatory — identity is derived exclusively from the X.509 client
certificate and never from headers or query params. The accept order is
fixed: TCP accept → per-IP rate-limit check → TLS handshake → identity
extraction → WebSocket upgrade. Per-IP rate limiting uses the raw TCP peer
address and exists to mitigate slow-handshake DoS; behind NAT or a load
balancer all clients sharing one egress IP are limited together (see the
threat-model entry for D8).

### Subprotocol negotiation (RFC 6455 §1.9 / §4.2.2)

Subprotocol negotiation is opt-in via
`WsListenerConfig::supported_subprotocols`; when empty the handshake
proceeds with no `Sec-WebSocket-Protocol` response header (the historical
default). When non-empty, the server walks the client's offered tokens
in *client* preference order and picks the first match (case-sensitive
ABNF tokens per RFC 7230). On a no-match,
`WsListenerConfig::subprotocol_strict` controls behaviour: the **lenient**
default lets the upgrade complete with no header echoed (TAK and similar
tactical clients probe several subprotocols and fall back to native
non-subprotocol framing on no-match), and **strict** mode rejects with
400 Bad Request (the right choice for homogeneous-fleet deployments
where a config drift should surface in server-side logs). The CLI
exposes this as `--ws-subprotocol-strict`.

### `permessage-deflate` compression (RFC 7692)

Compression negotiation is enabled by default at the RFC 7692 maxima
(`server_max_window_bits=15`, `client_max_window_bits=15`,
`allow_server_no_context_takeover=true`,
`require_client_no_context_takeover=false`). The server inspects the
client's `Sec-WebSocket-Extensions` request header, picks the first
`permessage-deflate` offer whose parameters fit
`WsListenerConfig::compression`'s envelope, and echoes the agreed
parameter set back. Operators can disable the entire negotiation surface
via `CompressionConfig::Disabled` or `--ws-compression-disabled` —
useful where a CRIME/BREACH-style threat model is in scope (mTLS already
neutralises the standard CRIME attack against the TLS layer, but the
kill-switch ships nonetheless) or where an upstream deep-inspection
device rejects compressed frames.

The bandwidth-savings claim is pinned by a unit-level codec round-trip
that must compress a 64 KiB CoT-shaped XML payload to under 30% of its
original size; the typical observed ratio is around 1% (a 99% reduction
on repetitive XML). The on-wire per-frame compressed-payload codec is
gated on a future tokio-tungstenite release exposing the upstream
`deflate` feature — until that lands, this crate ships the negotiation
surface plus the codec helpers (`compression::Deflater` /
`compression::Inflater`) so the wire-up follow-up is mechanical rather
than design work. See `crates/rustgate-websocket/src/compression.rs`
module-level docs for the full rationale.

## Where to look first

- `crates/rustgate-websocket/src/lib.rs` — `WsListener::accept` and the
  RFC 6455 subprotocol negotiation logic
- `crates/rustgate-websocket/src/server.rs` — `WebSocketServer` lifecycle
  and the hooks the server binary wires for routing / federation / egress

<!-- BEGIN GENERATED by `cargo xtask sync` from Cargo.toml. Do not edit this block. -->
## Place in the workspace

**Group:** Client-facing transports

```mermaid
flowchart LR
  classDef foundation fill:#e8f5e9,stroke:#2e7d32,color:#1b3a1d
  classDef transports fill:#e3f2fd,stroke:#1565c0,color:#0d2a4a
  classDef codecs fill:#fffde7,stroke:#f9a825,color:#3e2f00
  classDef partners fill:#f3e5f5,stroke:#6a1b9a,color:#2e0a3a
  classDef pipeline fill:#fff3e0,stroke:#ef6c00,color:#4a2600
  classDef ops fill:#eceff1,stroke:#455a64,color:#1c262b
  classDef focus stroke-width:4px
  c_rustgate_2d_websocket["rustgate-websocket"]
  c_rustgate_2d_server["rustgate-server"] -.-> c_rustgate_2d_websocket
  c_rustgate_2d_websocket --> c_rustgate_2d_core["rustgate-core"]
  c_rustgate_2d_websocket --> c_rustgate_2d_cot["rustgate-cot"]
  c_rustgate_2d_websocket -.-> c_rustgate_2d_metrics["rustgate-metrics"]
  c_rustgate_2d_websocket --> c_rustgate_2d_resilience["rustgate-resilience"]
  c_rustgate_2d_websocket --> c_rustgate_2d_router["rustgate-router"]
  c_rustgate_2d_websocket --> c_rustgate_2d_tls["rustgate-tls"]
  class c_rustgate_2d_server ops
  class c_rustgate_2d_websocket transports
  class c_rustgate_2d_core,c_rustgate_2d_cot,c_rustgate_2d_metrics,c_rustgate_2d_resilience,c_rustgate_2d_router,c_rustgate_2d_tls foundation
  class c_rustgate_2d_websocket focus
```

Solid arrows: one crate uses another (from `Cargo.toml`). Dashed arrows: an optional dependency, enabled by a feature. Dev-dependencies are not shown. The whole workspace is drawn in the [top-level README](../../README.md#architecture).

**Depends on:** [`rustgate-core`](../rustgate-core/README.md), [`rustgate-cot`](../rustgate-cot/README.md), [`rustgate-metrics`](../rustgate-metrics/README.md), [`rustgate-resilience`](../rustgate-resilience/README.md), [`rustgate-router`](../rustgate-router/README.md), [`rustgate-tls`](../rustgate-tls/README.md)

**Used by:** [`rustgate-server`](../rustgate-server/README.md)

## Inside the crate

```mermaid
flowchart LR
  classDef foundation fill:#e8f5e9,stroke:#2e7d32,color:#1b3a1d
  classDef transports fill:#e3f2fd,stroke:#1565c0,color:#0d2a4a
  classDef codecs fill:#fffde7,stroke:#f9a825,color:#3e2f00
  classDef partners fill:#f3e5f5,stroke:#6a1b9a,color:#2e0a3a
  classDef pipeline fill:#fff3e0,stroke:#ef6c00,color:#4a2600
  classDef ops fill:#eceff1,stroke:#455a64,color:#1c262b
  classDef focus stroke-width:4px
  classDef gated stroke-dasharray:4 3
  c_m_20_lib_20_["rustgate-websocket"]
  c_m_20_lib_20_compression["compression"]
  c_m_20_lib_20_health["health"]
  c_m_20_lib_20_metrics["metrics<br/>cfg(feature = #quot;metrics#quot;)"]
  c_m_20_lib_20_rate__limit["rate_limit"]
  c_m_20_lib_20_server["server"]
  c_m_20_lib_20_ --> c_m_20_lib_20_compression
  c_m_20_lib_20_ --> c_m_20_lib_20_health
  c_m_20_lib_20_ --> c_m_20_lib_20_metrics
  c_m_20_lib_20_ --> c_m_20_lib_20_rate__limit
  c_m_20_lib_20_ --> c_m_20_lib_20_server
  c_m_20_lib_20_ -.-> c_m_20_lib_20_compression
  c_m_20_lib_20_ -.-> c_m_20_lib_20_server
  c_m_20_lib_20_server -.-> c_m_20_lib_20_health
  c_m_20_lib_20_server -.-> c_m_20_lib_20_metrics
  c_m_20_lib_20_server -.-> c_m_20_lib_20_rate__limit
  class c_m_20_lib_20_,c_m_20_lib_20_compression,c_m_20_lib_20_health,c_m_20_lib_20_rate__limit,c_m_20_lib_20_server,c_m_20_lib_20_metrics transports
  class c_m_20_lib_20_metrics gated
```

Solid arrows: a module and the modules inside it. Dashed arrows: one module uses another. A dashed border marks a module behind a `cfg` gate. Read from the source.

### Functions

61 functions in 6 modules. Every function outside test code is listed: free functions, methods, trait methods, trait impl methods and functions nested in other functions, and functions written inside a `macro_rules!` body in this crate. Functions that a macro from another crate generates are not, since only this crate's source is read. Each name links to its line in the source.

<details>
<summary><code>crate root</code> (<code>src/lib.rs</code>): 19 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`identity`](src/lib.rs#L106) | method | `WsSession` | pub |  |
| [`identity_arc`](src/lib.rs#L110) | method | `WsSession` | pub |  |
| [`peer_addr`](src/lib.rs#L114) | method | `WsSession` | pub |  |
| [`negotiated_subprotocol`](src/lib.rs#L123) | method | `WsSession` | pub | The subprotocol token selected by the server during the WebSocket |
| [`negotiated_compression`](src/lib.rs#L132) | method | `WsSession` | pub | The outcome of the RFC 7692 `permessage-deflate` negotiation, or |
| [`into_stream`](src/lib.rs#L136) | method | `WsSession` | pub |  |
| [`into_parts`](src/lib.rs#L140) | method | `WsSession` | pub |  |
| [`fmt`](src/lib.rs#L146) | trait impl method | `Debug for WsSession` | trait |  |
| [`fmt`](src/lib.rs#L216) | trait impl method | `Debug for WsListener` | trait |  |
| [`fmt`](src/lib.rs#L282) | trait impl method | `Debug for WsListenerConfig` | trait |  |
| [`default`](src/lib.rs#L300) | trait impl method | `Default for WsListenerConfig` | trait |  |
| [`bind`](src/lib.rs#L316) | method | `WsListener` | pub | Bind to the given address with SO_REUSEADDR for clean restarts. |
| [`bind_with_config`](src/lib.rs#L321) | method | `WsListener` | pub | Bind to the given address with custom protocol limits. |
| [`local_addr`](src/lib.rs#L379) | method | `WsListener` | pub | Returns the local address this listener is bound to. |
| [`fire_rejected`](src/lib.rs#L386) | method | `WsListener` | private |  |
| [`accept`](src/lib.rs#L407) | async method | `WsListener` | pub | Accept a new WebSocket connection with mTLS authentication. |
| [`build_400`](src/lib.rs#L629) | fn |  | private | Build a 400 Bad Request response for the tungstenite handshake callback. |
| [`negotiate_subprotocol`](src/lib.rs#L690) | fn |  | private | Decide which `Sec-WebSocket-Protocol` outcome applies to this request. |
| [`extract_client_identity`](src/lib.rs#L726) | fn |  | private | Extract client identity from TLS peer certificates. |

</details>

<details>
<summary><code>compression</code> (<code>src/compression.rs</code>): 17 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`default`](src/compression.rs#L97) | trait impl method | `Default for CompressionConfig` | trait |  |
| [`is_enabled`](src/compression.rs#L106) | const method | `CompressionConfig` | pub | Whether negotiation is enabled at all. The negotiator short-circuits |
| [`default`](src/compression.rs#L145) | trait impl method | `Default for PermessageDeflateConfig` | trait |  |
| [`negotiate_extension`](src/compression.rs#L194) | fn |  | pub | Negotiate a `permessage-deflate` offer from the request headers. |
| [`try_negotiate_offer`](src/compression.rs#L249) | fn |  | private |  |
| [`is_valid_window_bits`](src/compression.rs#L304) | const fn |  | private |  |
| [`format_response_header`](src/compression.rs#L308) | fn |  | private |  |
| [`split_top_level_comma`](src/compression.rs#L342) | fn |  | private | Split a list-valued HTTP header on top-level commas (RFC 7230 §3.2.2). |
| [`parse_offer`](src/compression.rs#L348) | fn |  | private | Parse a single extension element such as |
| [`fmt`](src/compression.rs#L440) | trait impl method | `Debug for Deflater` | trait |  |
| [`new`](src/compression.rs#L451) | const method | `Deflater` | pub | Build a new deflater for a session with the given negotiated |
| [`compress_message`](src/compression.rs#L463) | method | `Deflater` | pub | Compress one message and strip the trailing empty stored block per |
| [`window_bits`](src/compression.rs#L488) | const method | `Deflater` | pub | LZ77 window size, in bits, this deflater was constructed with. |
| [`fmt`](src/compression.rs#L501) | trait impl method | `Debug for Inflater` | trait |  |
| [`new`](src/compression.rs#L512) | const method | `Inflater` | pub | Build a new inflater for a session with the given negotiated |
| [`decompress_message`](src/compression.rs#L522) | method | `Inflater` | pub | Decompress one wire payload, re-injecting the RFC 7692 §7.2.1 |
| [`window_bits`](src/compression.rs#L542) | const method | `Inflater` | pub | LZ77 window size, in bits, this inflater was constructed with. |

</details>

<details>
<summary><code>health</code> (<code>src/health.rs</code>): 5 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`new_last_pong`](src/health.rs#L31) | fn |  | pub | Construct a fresh [`LastPong`] anchored at `Instant::now()`, so a session |
| [`ping_enabled`](src/health.rs#L61) | method | `HealthCheckConfig` | pub | `true` when outbound pings should be sent for this session. |
| [`deadline_enabled`](src/health.rs#L66) | method | `HealthCheckConfig` | pub | `true` when absence of Pongs should terminate the session. |
| [`is_stale`](src/health.rs#L75) | method | `HealthCheckConfig` | pub | Decide whether the peer has gone silent for too long. |
| [`default`](src/health.rs#L85) | trait impl method | `Default for HealthCheckConfig` | trait |  |

</details>

<details>
<summary><code>metrics</code> (<code>src/metrics.rs</code>, <code>cfg(feature = "metrics")</code>): 5 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`init`](src/metrics.rs#L46) | fn |  | pub | Register WebSocket crate-side metrics with the default Prometheus |
| [`active_connections`](src/metrics.rs#L122) | fn |  | pub | Live authenticated WebSocket connections gauge. |
| [`messages_total`](src/metrics.rs#L127) | fn |  | pub | Per-direction message counter. |
| [`compression_negotiated_total`](src/metrics.rs#L134) | fn |  | pub | RFC 7692 compression-negotiation outcome counter. |
| [`subprotocol_selected_total`](src/metrics.rs#L145) | fn |  | pub | Subprotocol-selection counter. |

</details>

<details>
<summary><code>rate_limit</code> (<code>src/rate_limit.rs</code>): 8 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`new`](src/rate_limit.rs#L38) | method | `WsRateLimiter` | pub | Create a new rate limiter with the given limits. |
| [`check`](src/rate_limit.rs#L55) | method | `WsRateLimiter` | pub | Check if a frame of `size` bytes should be accepted. |
| [`should_disconnect`](src/rate_limit.rs#L79) | method | `WsRateLimiter` | pub | Returns `true` if the client should be disconnected due to |
| [`frame_count`](src/rate_limit.rs#L84) | method | `WsRateLimiter` | pub | Current frame count in the active window. |
| [`byte_count`](src/rate_limit.rs#L89) | method | `WsRateLimiter` | pub | Current byte count in the active window. |
| [`max_frames_per_sec`](src/rate_limit.rs#L94) | method | `WsRateLimiter` | pub | Configured maximum frames per second. |
| [`max_bytes_per_sec`](src/rate_limit.rs#L99) | method | `WsRateLimiter` | pub | Configured maximum bytes per second. |
| [`maybe_reset_window`](src/rate_limit.rs#L104) | method | `WsRateLimiter` | private | Reset the window if a second has elapsed. |

</details>

<details>
<summary><code>server</code> (<code>src/server.rs</code>): 7 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`fmt`](src/server.rs#L75) | trait impl method | `Debug for WsSessionHooks` | trait |  |
| [`fmt`](src/server.rs#L135) | trait impl method | `Debug for WsServerConfig` | trait |  |
| [`run`](src/server.rs#L153) | async method | `WebSocketServer` | pub | Run the WebSocket server accept loop. |
| [`handle_ws_session`](src/server.rs#L254) | async fn |  | private |  |
| [`ws_read_loop`](src/server.rs#L448) | async fn |  | private |  |
| [`tick_or_never`](src/server.rs#L618) | async fn |  | private | Await the next tick of an optional interval, or never if the interval |
| [`ws_write_loop`](src/server.rs#L645) | async fn |  | private | Write loop for WebSocket sessions with biased priority drain. |

</details>
<!-- END GENERATED -->

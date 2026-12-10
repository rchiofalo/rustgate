# rustgate-dds

DDS (Data Distribution Service) Pub/Sub bridge for **NATO Generic Vehicle
Architecture (NGVA, STANAG 4754)** and the US Army's **VICTORY** standard.

## Status

This crate ships the DDS bridge end-to-end. The default build is a
trait + config + mock + wiring scaffold; the **`dds-real` feature**
layers on real bindings backed by [`rustdds`] (pure-Rust RTPS) and
[`ros2-client`] (ROS 2 graph compatibility on top of rustdds).

Two production-grade bridge implementations:

| Type | Use case | Wire format |
|---|---|---|
| [`MockDdsBridge`] (`dds-mock`) | In-memory tests | Broadcast channel per topic |
| [`RealDdsBridge`] (`dds-real`) | Raw DDS-RTPS peers (NGVA, VICTORY, Cyclone DDS, RTI Connext, FastDDS) | CDR-encoded `DdsPayloadWire` |
| [`Ros2Bridge`] (`dds-real`) | ROS 2 nodes — `ros2 topic echo`, `ros2 bag record`, `ros2 node list` see published topics | CDR-encoded ROS 2 IDL types |

The `Ros2Bridge` shares its `DomainParticipant` with the `RealDdsBridge`
so a single rustgate process serves both DDS-native peers and ROS 2
graph tools without running two parallel RTPS stacks.

This closes the DDS half of #870 (the GeoJSON output half landed in
#1326). DDS Security plugin configuration remains deferred to a
follow-up — in-vehicle deployments today rely on link-layer security
(IPsec / MACsec / RF crypto) rather than DDS-level auth.

## Why DDS

Every modern NATO armored vehicle and a growing fleet of US Army platforms
ship a DDS data bus carrying Navigation, Video, Alarms, and Weapons topics
under the **NGVA Land Data Model**. DDS is mandated by:

- **STANAG 4754** — NATO Generic Vehicle Architecture (NGVA)
- **VICTORY** — US Army Vehicular Integration for C4ISR/EW Interoperability

Adding DDS gives rustgate access to the in-vehicle telemetry and command
surface of those platforms without bolt-on translation layers.

## Public API

| Item | Purpose |
|------|---------|
| `DdsBridge` | Async trait — `subscribe_topic`, `publish_sample`, `shutdown` |
| `DdsSample` / `QosProfile` / `Reliability` / `Durability` / `History` | Wire types and DDS QoS shape |
| `DdsConfig` | TOML config root with `[[subscriptions]]` array |
| `Subscription` / `PropertyMap` | Per-topic config + property-map rule |
| `PropertyMapper` | Stateless dotted-path entity ↔ JSON projection |
| `MockDdsBridge` (feature `dds-mock`) | In-memory bridge for tests |
| `RealDdsBridge` (feature `dds-real`) | Real DDS-RTPS bridge via rustdds |
| `Ros2Bridge` / `Ros2TopicConfig` (feature `dds-real`) | ROS 2 graph bridge via ros2-client |
| `wiring::spawn_outbound` / `wiring::spawn_inbound` | Background-task constructors |

## NGVA Land Data Model topic mapping

The MVP target schema for in-vehicle deployments:

| NGVA topic                     | rustgate `entity-kind` | Recommended QoS                  |
|--------------------------------|------------------------|----------------------------------|
| `rustgate.ngva.Navigation`     | `ground`               | `QosProfile::TELEMETRY`          |
| `rustgate.ngva.Video`          | `sensor`               | `QosProfile::TELEMETRY`          |
| `rustgate.ngva.Alarms`         | `track`                | `QosProfile::COMMAND`            |
| `rustgate.ngva.Weapons`        | `munition`             | `QosProfile::COMMAND`            |

The trait is generic over topic name and entity kind so a deployment can
extend the table with platform-specific topics without touching this crate.

## Property-map machinery

Operators bind rustgate-side `Entity` fields to DDS sample properties
through a TOML table:

```toml
[dds]
domain-id = 0
participant-name = "rustgate"

[[dds.subscriptions]]
topic = "rustgate.ngva.Navigation"
entity-kind = "ground"
property-map = [
    { dds = "uid", entity = "uid" },
    { dds = "callsign", entity = "callsign" },
    { dds = "position.lat", entity = "position.lat" },
    { dds = "position.lon", entity = "position.lon" },
    { dds = "velocity.speed_m_s", entity = "velocity.speed_m_s" },
]

[[dds.subscriptions]]
topic = "rustgate.ngva.Weapons"
entity-kind = "munition"
qos = { reliability = "reliable", durability = "transient-local", history = { kind = "keep-all" } }
property-map = [
    { dds = "uid", entity = "uid" },
    { dds = "weapon.state", entity = "attributes.weapon_state" },
]
```

Supported entity-side dotted paths: `uid`, `callsign`,
`mil_std_2525_sidc`, `position.lat|lon|hae_meters`,
`velocity.speed_m_s|course_deg`, `attributes.<key>`. A typo surfaces as
`DdsError::PathNotFound`. Optional fields absent on the source entity
are silently skipped.

## Offline replay

When the bridge returns `DdsError::ParticipantUnavailable`, the outbound
task queues the sample in an in-memory FIFO capped at
`OFFLINE_QUEUE_CAPACITY = 4096` entries. On the next successful publish
the queue drains in order with **last-writer-wins** collapse — duplicate
`(topic, uid)` entries are merged so the most recent projection is the
one that lands on the wire. On overflow the oldest entry is evicted.

A persistent on-disk queue lands once the real SDK is wired up — the
existing `rustgate-router::store_forward` redb-backed queue is the
natural sink, and the swap is contained to the wiring module.

## Out of scope (deferred)

- **Real DDS SDK integration** — `dds-real` feature is a placeholder
  today. Pinning a specific impl (Cyclone DDS via `cyclonedds-rs`,
  RTI Connext via FFI, or `dust-dds` once 1.0 ships) is the contained
  follow-up.
- **DDS Security plugin configuration** — the DDS Security spec's
  authentication / access-control / cryptographic plugins are the
  SDK adapter's responsibility.
- **CDR (Common Data Representation) wire format** — the MVP wiring
  carries DDS samples as JSON-encoded property bags so the property-map
  machinery is portable across SDKs. A real SDK adapter MAY widen this
  to CDR by translating CDR ↔ JSON inside the implementation.
- **DDSI-RTPS discovery tuning** — QoS profiles ride through the trait
  as a `QosProfile`; the mapping from the QoS shape to the underlying
  DDS implementation's policy bag is the real-SDK adapter's job.
- **Per-mapping configurable inbound `Destination`** — inbound messages
  are `Broadcast` today; tightening to `Destination::Group(...)` per
  subscription is a contained follow-up.
- **On-disk persistent offline queue** — in-memory MVP only; the
  existing `rustgate-router::store_forward` redb-backed queue is the
  natural sink for a follow-up.

## Quality gates

```
cargo +nightly fmt --all
cargo clippy --locked --workspace --all-targets \
    --features nats,enrollment,est,proto,full-detail,metrics,federation,federation-ha,websocket,mqtt,otel,http,dds,dds-mock
cargo nextest run -p rustgate-dds --features dds-mock
```

[`DdsBridge`]: src/bridge.rs
[`PropertyMapper`]: src/mapper.rs
[`MockDdsBridge`]: src/mock.rs

<!-- BEGIN GENERATED by `cargo xtask sync` from Cargo.toml. Do not edit this block. -->
## Place in the workspace

**Group:** Partner and platform integrations

```mermaid
flowchart LR
  classDef foundation fill:#e8f5e9,stroke:#2e7d32,color:#1b3a1d
  classDef transports fill:#e3f2fd,stroke:#1565c0,color:#0d2a4a
  classDef codecs fill:#fffde7,stroke:#f9a825,color:#3e2f00
  classDef partners fill:#f3e5f5,stroke:#6a1b9a,color:#2e0a3a
  classDef pipeline fill:#fff3e0,stroke:#ef6c00,color:#4a2600
  classDef ops fill:#eceff1,stroke:#455a64,color:#1c262b
  classDef focus stroke-width:4px
  c_rustgate_2d_dds["rustgate-dds"]
  c_rustgate_2d_server["rustgate-server"] -.-> c_rustgate_2d_dds
  c_rustgate_2d_dds --> c_rustgate_2d_core["rustgate-core"]
  c_rustgate_2d_dds --> c_rustgate_2d_router["rustgate-router"]
  class c_rustgate_2d_server ops
  class c_rustgate_2d_dds partners
  class c_rustgate_2d_core,c_rustgate_2d_router foundation
  class c_rustgate_2d_dds focus
```

Solid arrows: one crate uses another (from `Cargo.toml`). Dashed arrows: an optional dependency, enabled by a feature. Dev-dependencies are not shown. The whole workspace is drawn in the [top-level README](../../README.md#architecture).

**Depends on:** [`rustgate-core`](../rustgate-core/README.md), [`rustgate-router`](../rustgate-router/README.md)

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
  c_m_20_lib_20_["rustgate-dds"]
  c_m_20_lib_20_bridge["bridge"]
  c_m_20_lib_20_config["config"]
  c_m_20_lib_20_error["error"]
  c_m_20_lib_20_mapper["mapper"]
  c_m_20_lib_20_wiring["wiring"]
  c_m_20_lib_20_wiring_3a__3a_testing["testing"]
  c_m_20_lib_20_mock["mock<br/>cfg(feature = #quot;dds-mock#quot;)"]
  c_m_20_lib_20_real["real<br/>cfg(feature = #quot;dds-real#quot;)"]
  c_m_20_lib_20_ros2["ros2<br/>cfg(feature = #quot;dds-real#quot;)"]
  c_m_20_lib_20_ --> c_m_20_lib_20_bridge
  c_m_20_lib_20_ --> c_m_20_lib_20_config
  c_m_20_lib_20_ --> c_m_20_lib_20_error
  c_m_20_lib_20_ --> c_m_20_lib_20_mapper
  c_m_20_lib_20_ --> c_m_20_lib_20_wiring
  c_m_20_lib_20_wiring --> c_m_20_lib_20_wiring_3a__3a_testing
  c_m_20_lib_20_ --> c_m_20_lib_20_mock
  c_m_20_lib_20_ --> c_m_20_lib_20_real
  c_m_20_lib_20_ --> c_m_20_lib_20_ros2
  c_m_20_lib_20_ -.-> c_m_20_lib_20_bridge
  c_m_20_lib_20_ -.-> c_m_20_lib_20_config
  c_m_20_lib_20_ -.-> c_m_20_lib_20_error
  c_m_20_lib_20_ -.-> c_m_20_lib_20_mapper
  c_m_20_lib_20_ -.-> c_m_20_lib_20_mock
  c_m_20_lib_20_ -.-> c_m_20_lib_20_real
  c_m_20_lib_20_ -.-> c_m_20_lib_20_ros2
  c_m_20_lib_20_ -.-> c_m_20_lib_20_wiring
  c_m_20_lib_20_bridge -.-> c_m_20_lib_20_error
  c_m_20_lib_20_config -.-> c_m_20_lib_20_bridge
  c_m_20_lib_20_mapper -.-> c_m_20_lib_20_config
  c_m_20_lib_20_mapper -.-> c_m_20_lib_20_error
  c_m_20_lib_20_wiring -.-> c_m_20_lib_20_bridge
  c_m_20_lib_20_wiring -.-> c_m_20_lib_20_config
  c_m_20_lib_20_wiring -.-> c_m_20_lib_20_error
  c_m_20_lib_20_wiring -.-> c_m_20_lib_20_mapper
  c_m_20_lib_20_mock -.-> c_m_20_lib_20_bridge
  c_m_20_lib_20_mock -.-> c_m_20_lib_20_error
  c_m_20_lib_20_real -.-> c_m_20_lib_20_bridge
  c_m_20_lib_20_real -.-> c_m_20_lib_20_error
  c_m_20_lib_20_ros2 -.-> c_m_20_lib_20_bridge
  c_m_20_lib_20_ros2 -.-> c_m_20_lib_20_error
  c_m_20_lib_20_ros2 -.-> c_m_20_lib_20_real
  class c_m_20_lib_20_,c_m_20_lib_20_bridge,c_m_20_lib_20_config,c_m_20_lib_20_error,c_m_20_lib_20_mapper,c_m_20_lib_20_wiring,c_m_20_lib_20_wiring_3a__3a_testing,c_m_20_lib_20_mock,c_m_20_lib_20_real,c_m_20_lib_20_ros2 partners
  class c_m_20_lib_20_mock,c_m_20_lib_20_real,c_m_20_lib_20_ros2 gated
```

Solid arrows: a module and the modules inside it. Dashed arrows: one module uses another. A dashed border marks a module behind a `cfg` gate. Read from the source.

### Functions

76 functions in 10 modules. Every function outside test code is listed: free functions, methods, trait methods, trait impl methods and functions nested in other functions, and functions written inside a `macro_rules!` body in this crate. Functions that a macro from another crate generates are not, since only this crate's source is read. Each name links to its line in the source.

<details>
<summary><code>crate root</code> (<code>src/lib.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>bridge</code> (<code>src/bridge.rs</code>): 4 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`default`](src/bridge.rs#L126) | trait impl method | `Default for History` | trait |  |
| [`subscribe_topic`](src/bridge.rs#L210) | async trait method | `trait DdsBridge` | pub | Subscribe to a single DDS topic. |
| [`publish_sample`](src/bridge.rs#L229) | async trait method | `trait DdsBridge` | pub | Publish a single DDS sample. |
| [`shutdown`](src/bridge.rs#L237) | async trait method | `trait DdsBridge` | pub | Tear down the underlying DDS participant. |

</details>

<details>
<summary><code>config</code> (<code>src/config.rs</code>): 3 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`default`](src/config.rs#L85) | trait impl method | `Default for DdsConfig` | trait |  |
| [`default_domain_id`](src/config.rs#L94) | fn |  | private |  |
| [`default_participant_name`](src/config.rs#L98) | fn |  | private |  |

</details>

<details>
<summary><code>error</code> (<code>src/error.rs</code>): 1 function</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`is_participant_unavailable`](src/error.rs#L79) | method | `DdsError` | pub | Returns `true` when the variant indicates that a retry on |

</details>

<details>
<summary><code>mapper</code> (<code>src/mapper.rs</code>): 10 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`new`](src/mapper.rs#L93) | method | `PropertyMapper` | pub | Construct a mapper from the configured rule list. |
| [`len`](src/mapper.rs#L98) | method | `PropertyMapper` | pub | Number of configured rules. Surfaced for diagnostics. |
| [`is_empty`](src/mapper.rs#L103) | method | `PropertyMapper` | pub | Returns `true` when the rule list is empty. |
| [`entity_to_dds`](src/mapper.rs#L116) | method | `PropertyMapper` | pub | Project an entity onto a DDS sample property bag. |
| [`dds_to_entity_overlay`](src/mapper.rs#L135) | method | `PropertyMapper` | pub | Reverse projection: inbound DDS property bag → partial entity |
| [`resolve_entity_path`](src/mapper.rs#L179) | fn |  | private | Resolve a dotted path against an entity into a JSON value. |
| [`apply_overlay`](src/mapper.rs#L211) | fn |  | private | Apply a single inbound rule by writing the value into the |
| [`json_number`](src/mapper.rs#L282) | fn |  | private |  |
| [`attribute_to_json`](src/mapper.rs#L288) | fn |  | private |  |
| [`json_to_attribute`](src/mapper.rs#L297) | fn |  | private |  |

</details>

<details>
<summary><code>wiring</code> (<code>src/wiring.rs</code>): 13 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`spawn_outbound`](src/wiring.rs#L113) | fn |  | pub | Spawn the outbound wiring task. |
| [`spawn_inbound`](src/wiring.rs#L135) | fn |  | pub | Spawn the inbound wiring task. |
| [`run_outbound`](src/wiring.rs#L151) | async fn |  | private | Internal: outbound loop. Drains the receiver until shutdown, |
| [`build_outbound_bindings`](src/wiring.rs#L185) | fn |  | private | Build the per-`entity-kind` binding table from the config. |
| [`handle_outbound`](src/wiring.rs#L236) | async fn |  | private | Project a single message through the binding table and either |
| [`dispatch_entity`](src/wiring.rs#L263) | async fn |  | pub | Project an `Entity` and dispatch it through the bridge. This is |
| [`enqueue_with_lww`](src/wiring.rs#L323) | fn |  | private | Push a pending publish onto the queue, applying last-writer-wins |
| [`drain_offline_queue`](src/wiring.rs#L334) | async fn |  | private | Drain queued publishes until the queue is empty or the bridge |
| [`run_inbound`](src/wiring.rs#L382) | async fn |  | private | Internal: inbound loop. Opens one subscription per configured |
| [`run_inbound_subscription`](src/wiring.rs#L414) | async fn |  | private |  |
| [`sample_to_message`](src/wiring.rs#L454) | fn |  | private | Project a single DDS sample into a `RoutableMessage` the router |
| [`build_entity_from_overlay`](src/wiring.rs#L517) | fn |  | private | Compose an `Entity` from the overlay produced by the property |
| [`guid_to_hex`](src/wiring.rs#L551) | fn |  | private | Render a 16-byte DDS GUID as a 32-char lowercase hex string. Used |

</details>

<details>
<summary><code>wiring::testing</code> (<code>src/wiring.rs</code>): 6 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`build_bindings_for_test`](src/wiring.rs#L568) | fn |  | pub | Construct a wiring-internal binding table directly from the |
| [`fresh_queue`](src/wiring.rs#L573) | fn |  | pub | Fresh empty offline queue for tests. |
| [`dispatch_for_test`](src/wiring.rs#L578) | async fn |  | pub | Re-export of the dispatch helper. |
| [`queue_depth`](src/wiring.rs#L588) | fn |  | pub | Inspect the current queue depth. |
| [`queue_keys`](src/wiring.rs#L593) | fn |  | pub | Inspect the queue contents (topic, uid) pairs in order. |
| [`guid_to_hex_for_test`](src/wiring.rs#L601) | fn |  | pub | Render a GUID exactly as the wiring does for fallback UIDs. |

</details>

<details>
<summary><code>mock</code> (<code>src/mock.rs</code>, <code>cfg(feature = "dds-mock")</code>): 14 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`fmt`](src/mock.rs#L73) | trait impl method | `Debug for MockDdsBridge` | trait |  |
| [`default`](src/mock.rs#L87) | trait impl method | `Default for MockDdsBridge` | trait |  |
| [`new`](src/mock.rs#L94) | method | `MockDdsBridge` | pub | Construct a fresh bridge in the available state. |
| [`set_unavailable`](src/mock.rs#L110) | method | `MockDdsBridge` | pub | Toggle the transient-unavailable kill-switch. When `true`, |
| [`is_unavailable`](src/mock.rs#L116) | method | `MockDdsBridge` | pub | Returns `true` when the bridge is currently in the transient- |
| [`is_shutdown`](src/mock.rs#L121) | method | `MockDdsBridge` | pub | Returns `true` once `shutdown()` has been called. |
| [`published`](src/mock.rs#L127) | method | `MockDdsBridge` | pub | Inspect the per-topic publish log. Used by tests to assert |
| [`published_count`](src/mock.rs#L137) | method | `MockDdsBridge` | pub | Total samples logged across every topic. |
| [`inject_sample`](src/mock.rs#L146) | method | `MockDdsBridge` | pub | Inject a synthetic sample. Used by tests to drive the inbound |
| [`channel_for`](src/mock.rs#L161) | method | `MockDdsBridge` | private |  |
| [`check_available`](src/mock.rs#L170) | method | `MockDdsBridge` | private |  |
| [`subscribe_topic`](src/mock.rs#L187) | async trait impl method | `DdsBridge for MockDdsBridge` | trait |  |
| [`publish_sample`](src/mock.rs#L199) | async trait impl method | `DdsBridge for MockDdsBridge` | trait |  |
| [`shutdown`](src/mock.rs#L217) | async trait impl method | `DdsBridge for MockDdsBridge` | trait |  |

</details>

<details>
<summary><code>real</code> (<code>src/real.rs</code>, <code>cfg(feature = "dds-real")</code>): 12 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`from_sample`](src/real.rs#L114) | method | `DdsPayloadWire` | private |  |
| [`into_sample`](src/real.rs#L132) | method | `DdsPayloadWire` | private |  |
| [`map_qos`](src/real.rs#L153) | fn |  | pub(crate) | Map our [`QosProfile`] shape to rustdds's `QosPolicies` bag. |
| [`fmt`](src/real.rs#L206) | trait impl method | `Debug for RealDdsBridge` | trait |  |
| [`new`](src/real.rs#L226) | method | `RealDdsBridge` | pub | Construct a new bridge attached to the given DDS domain. |
| [`domain_id`](src/real.rs#L240) | method | `RealDdsBridge` | pub | DDS domain ID this bridge is bound to. |
| [`participant`](src/real.rs#L250) | method | `RealDdsBridge` | pub | Borrow the underlying rustdds participant. |
| [`get_or_create_topic`](src/real.rs#L254) | method | `RealDdsBridge` | private |  |
| [`ensure_writer`](src/real.rs#L286) | method | `RealDdsBridge` | private |  |
| [`subscribe_topic`](src/real.rs#L315) | async trait impl method | `DdsBridge for RealDdsBridge` | trait |  |
| [`publish_sample`](src/real.rs#L354) | async trait impl method | `DdsBridge for RealDdsBridge` | trait |  |
| [`shutdown`](src/real.rs#L379) | async trait impl method | `DdsBridge for RealDdsBridge` | trait |  |

</details>

<details>
<summary><code>ros2</code> (<code>src/ros2.rs</code>, <code>cfg(feature = "dds-real")</code>): 13 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`chatter`](src/ros2.rs#L101) | method | `Ros2TopicConfig` | pub | Construct a config for `/chatter` carrying `std_msgs/String` — |
| [`fmt`](src/ros2.rs#L143) | trait impl method | `Debug for Ros2Bridge` | trait |  |
| [`from_real`](src/ros2.rs#L156) | method | `Ros2Bridge` | pub | Construct a ROS 2 bridge sharing the rustdds participant |
| [`from_participant`](src/ros2.rs#L169) | method | `Ros2Bridge` | pub | Construct a ROS 2 bridge wrapping an existing rustdds |
| [`spawn_spinner`](src/ros2.rs#L219) | async method | `Ros2Bridge` | pub | Spawn the ROS 2 node's spinner task. ROS 2 discovery, |
| [`build_topic`](src/ros2.rs#L232) | method | `Ros2Bridge` | private | Build a ROS 2 topic handle from a [`Ros2TopicConfig`]. |
| [`get_or_create_publisher`](src/ros2.rs#L245) | async method | `Ros2Bridge` | private | Get-or-create a ROS 2 publisher for the given config. |
| [`subscribe_ros2`](src/ros2.rs#L275) | async method | `Ros2Bridge` | pub | Subscribe to a ROS 2 topic. Returns a sample stream identical |
| [`subscribe_topic`](src/ros2.rs#L322) | async trait impl method | `DdsBridge for Ros2Bridge` | trait | `topic` is interpreted as the ROS 2 topic name. The package |
| [`publish_sample`](src/ros2.rs#L335) | async trait impl method | `DdsBridge for Ros2Bridge` | trait |  |
| [`shutdown`](src/ros2.rs#L354) | async trait impl method | `DdsBridge for Ros2Bridge` | trait |  |
| [`guid_to_bytes`](src/ros2.rs#L360) | fn |  | private |  |
| [`ros2_timestamp_to_system`](src/ros2.rs#L364) | fn |  | private |  |

</details>
<!-- END GENERATED -->

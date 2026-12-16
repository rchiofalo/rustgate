# rustgate-ogc-sensorthings

Client integration for the [OGC SensorThings] v1.0 IoT sensor data
standard.

[OGC SensorThings] is the open-standard REST + JSON + MQTT interface
for IoT sensor data. NGA, NATO CMRE, and allied agencies use it for
geospatial sensor sharing — weather stations, hydrometric gauges,
seismic networks, CBRN detectors, and similar fixed-station telemetry.

## Status

This crate ships **both transports** defined by SensorThings v1.0:

### HTTP polling (default)

- Per-`Datastream` polling with configurable cadence, page size, and
  optional `?$expand=Datastream/Thing/Locations` for single-round-trip
  geospatial resolution.
- `Observation` → canonical `rustgate_core::entity::Entity` mapping
  preserving the strict subset of SensorThings fields the router
  cares about, with the rest carried opaque on the
  `attributes.sensorthings.*` namespace.
- Background polling task wired through
  `rustgate_router::Router::route` — every observation reaches the
  router as a `RoutableMessage` for normal cross-protocol fan-out.
- Bearer-token auth via a path-on-disk secret (`Zeroizing` wrapped
  by the wiring layer at startup).
- Typed failure surface: `Transport` / `HttpStatus` / `Decode` /
  `Timeout` / `Config`, with `is_transient()` driving the polling
  task's backoff decision.

### MQTT push (`--features mqtt-push`, opt-in)

- Subscribes to the SensorThings v1.0 §10 topic shape
  `v1.0/Datastreams(<id>)/Observations` for every configured
  `[[sensorthings.subscriptions]]` entry.
- Reuses the polling path's `observation_to_entity` mapper verbatim
  — the `Observation` JSON payload is identical to the REST form.
- Pluggable broker via `[sensorthings.mqtt-push]` config block
  (`broker-uri`, `client-id`, `keepalive-secs`).
- `rumqttc` owns reconnect; the subscriber task tails its event
  stream and logs transient failures.
- **MVP transport caveats**: `mqtt://` only (`mqtts://` rejected at
  startup), no auth, QoS 1 per subscription. TLS, auth, and
  per-subscription QoS land in a follow-up extension to
  `MqttPushConfig`.

Operators who want both transports can configure them
side-by-side; the cross-path dedup cache in
`rustgate_router::dedup` collapses any observation that arrives via
both routes.

## Public API

| Item | Purpose |
|------|---------|
| `SensorThingsClient` | HTTP polling client; per-config one instance |
| `SensorThingsConfig` / `Subscription` | TOML config root + per-`Datastream` subscription entry |
| `MqttPushConfig` | MQTT push subscriber config (feature `mqtt-push`) |
| `EntityKindTag` | Closed-vocabulary tag controlling the mapped `EntityKind` |
| `Observation` / `Datastream` / `Thing` / `Location` / `ObservationsPage` | Strict-subset wire types |
| `observation_to_entity` | Pure projection helper |
| `wiring::spawn_polling_task` | Background polling task constructor |
| `mqtt_push::spawn_mqtt_push_task` | Background MQTT subscriber task (feature `mqtt-push`) |
| `mqtt_push::observation_topic_for` / `datastream_id_from_topic` | SensorThings topic helpers (feature `mqtt-push`) |
| `wiring::SOURCE_OGC_SENSORTHINGS` | Source-protocol tag for emitted `RoutableMessage`s |
| `SensorThingsError` | Typed failure enum |

## Configuration

Operators bind one or more `Datastream` ids to subscriptions through a
single `[sensorthings]` block in `rustgate.toml`:

```toml
[sensorthings]
endpoint = "https://example.org/SensorThings/v1.0"
auth-token-path = "/secrets/sensorthings-token"   # optional bearer
poll-interval-secs = 30
request-timeout-secs = 10
expand-location = true

[[sensorthings.subscriptions]]
datastream-id = 42
entity-kind = "sensor"      # any closed-vocabulary EntityKind tag
group = "weather"           # optional Destination::Group target
poll-interval-secs = 15     # per-subscription override
page-size = 100             # ?$top= for the polling URL

# Optional. Requires building rustgate-ogc-sensorthings with
# --features mqtt-push. The subscriber binds the topic list from the
# datastream-id values configured in [[sensorthings.subscriptions]].
[sensorthings.mqtt-push]
broker-uri = "mqtt://broker.example.com:1883"
client-id = "rustgate-edge-7"
keepalive-secs = 30
```

The schema uses `kebab-case` field names with `deny_unknown_fields`
so a typo (`poll_interval_secs` instead of `poll-interval-secs`) is
rejected at parse time.

## Polling URL composition

For every subscription `S` with `datastream-id = N` the client
issues a GET against:

```
<endpoint>/Datastreams(<N>)/Observations
    ?$top=<page>
    &$orderby=phenomenonTime+asc
    [&$expand=Datastream/Thing/Locations]
    [&$filter=phenomenonTime gt <iso8601>]
```

`$expand` is included when `expand-location = true` (default) — this
is the standard SensorThings idiom for fetching the sensor station's
lat/lon in a single round trip. `$filter` is added once the polling
task has seen at least one `phenomenonTime`, so subsequent polls
request only newer observations and the on-the-wire footprint stays
small.

## Round-trip discipline

`Observation` → `Entity` is intentionally **lossy** — only the
strict subset of SensorThings fields the router and downstream
codecs can usefully act on are projected onto the typed entity slots:

- `Observation.@iot.id` → `Entity::uid` (as
  `"sensorthings-observation-{id}"`)
- `Observation.Datastream.Thing.Locations[0].location` →
  `Entity::position` (only when the `location` is a GeoJSON `Point`)
- `Observation.Datastream.name` → `Entity::callsign`
- `Observation.phenomenonTime` →
  `attributes.sensorthings.phenomenon_time`
- `Observation.result` →
  `attributes.sensorthings.result` (scalars) or
  `attributes.sensorthings.result_json` (objects, arrays)

The full upstream document is recoverable through
`attributes.sensorthings.self_link` when the SensorThings server
included `@iot.selfLink`.

## Out of scope (deferred)

- **MQTT push TLS, auth, and per-subscription QoS** — the
  `mqtt-push` feature accepts only `mqtt://` URIs with no auth and
  subscribes at QoS 1. TLS / auth / QoS knobs are a follow-up
  extension to `MqttPushConfig`.
- **HistoricalLocations / FeaturesOfInterest enumeration** — the MVP
  polls `Datastreams(N)/Observations` and resolves Location via
  `$expand`. The full hypermedia surface is not exposed.
- **Server-side filter authoring** — operators configure
  `$filter` strings via TOML, but this crate does not compose
  filters from rustgate-side ACL/authz state.
- **Submitting observations back** — this is a one-way client
  (server → rustgate). Bidirectional support
  (`POST /Observations` from rustgate) is out of scope.
- **Token rotation** — the bearer token is loaded once at startup;
  rotation lands alongside the future SIGHUP-driven config-reload
  umbrella.

## Companion protocols

Issue #869 covers SAPIENT (BSI Flex 335) + NFFI (STANAG 5527, NATO
Blue Force Tracking) + OGC SensorThings (this crate). SAPIENT shipped
in #1327; NFFI ships alongside this PR. With this PR plus the NFFI
PR both merged, #869 closes.

[OGC SensorThings]: https://www.ogc.org/standard/sensorthings/
[`mapper`]: src/mapper.rs

<!-- BEGIN GENERATED by `cargo xtask sync` from Cargo.toml. Do not edit this block. -->
## Place in the workspace

**Group:** Partner and platform integrations

```mermaid
flowchart LR
  classDef ops fill:#ffffff,stroke:#455a64,stroke-width:1.5px,color:#1c262b
  classDef pipeline fill:#ffffff,stroke:#ef6c00,stroke-width:1.5px,color:#4a2600
  classDef partners fill:#ffffff,stroke:#6a1b9a,stroke-width:1.5px,color:#2e0a3a
  classDef transports fill:#ffffff,stroke:#1565c0,stroke-width:1.5px,color:#0d2a4a
  classDef routing fill:#ffffff,stroke:#f9a825,stroke-width:1.5px,color:#3e2f00
  classDef codecs fill:#ffffff,stroke:#2e7d32,stroke-width:1.5px,color:#1b3a1d
  classDef foundation fill:#ffffff,stroke:#455a64,stroke-width:1.5px,color:#1c262b
  classDef focus stroke-width:4px
  classDef gated stroke-dasharray:4 3
  c_rustgate_2d_ogc_2d_sensorthings["rustgate-ogc-sensorthings"]
  c_rustgate_2d_server["rustgate-server"] -.-> c_rustgate_2d_ogc_2d_sensorthings
  c_rustgate_2d_ogc_2d_sensorthings --> c_rustgate_2d_core["rustgate-core"]
  c_rustgate_2d_ogc_2d_sensorthings --> c_rustgate_2d_router["rustgate-router"]
  class c_rustgate_2d_server ops
  class c_rustgate_2d_ogc_2d_sensorthings partners
  class c_rustgate_2d_router routing
  class c_rustgate_2d_core foundation
  class c_rustgate_2d_ogc_2d_sensorthings focus
  click c_rustgate_2d_core href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-core/README.md" "Open the rustgate-core README"
  click c_rustgate_2d_router href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-router/README.md" "Open the rustgate-router README"
  click c_rustgate_2d_server href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-server/README.md" "Open the rustgate-server README"
  linkStyle default stroke:#8a939b,stroke-width:1px
```

Solid arrows: one crate uses another (from `Cargo.toml`). Dashed arrows: an optional dependency, enabled by a feature. Dev-dependencies are not shown. Click a crate to open its README. The whole workspace is drawn in the [top-level README](../../README.md#architecture).

**Depends on:** [`rustgate-core`](../rustgate-core/README.md), [`rustgate-router`](../rustgate-router/README.md)

**Used by:** [`rustgate-server`](../rustgate-server/README.md)

## Inside the crate

```mermaid
flowchart LR
  classDef ops fill:#ffffff,stroke:#455a64,stroke-width:1.5px,color:#1c262b
  classDef pipeline fill:#ffffff,stroke:#ef6c00,stroke-width:1.5px,color:#4a2600
  classDef partners fill:#ffffff,stroke:#6a1b9a,stroke-width:1.5px,color:#2e0a3a
  classDef transports fill:#ffffff,stroke:#1565c0,stroke-width:1.5px,color:#0d2a4a
  classDef routing fill:#ffffff,stroke:#f9a825,stroke-width:1.5px,color:#3e2f00
  classDef codecs fill:#ffffff,stroke:#2e7d32,stroke-width:1.5px,color:#1b3a1d
  classDef foundation fill:#ffffff,stroke:#455a64,stroke-width:1.5px,color:#1c262b
  classDef focus stroke-width:4px
  classDef gated stroke-dasharray:4 3
  c_m_20_lib_20_["rustgate-ogc-sensorthings"]
  c_m_20_lib_20_client["client"]
  c_m_20_lib_20_config["config"]
  c_m_20_lib_20_error["error"]
  c_m_20_lib_20_mapper["mapper"]
  c_m_20_lib_20_mqtt__push["mqtt_push<br/>cfg(feature = #quot;mqtt-push#quot;)"]
  c_m_20_lib_20_types["types"]
  c_m_20_lib_20_wiring["wiring"]
  c_m_20_lib_20_wiring_3a__3a_testing["testing"]
  c_m_20_lib_20_ --> c_m_20_lib_20_client
  c_m_20_lib_20_ --> c_m_20_lib_20_config
  c_m_20_lib_20_ --> c_m_20_lib_20_error
  c_m_20_lib_20_ --> c_m_20_lib_20_mapper
  c_m_20_lib_20_ --> c_m_20_lib_20_mqtt__push
  c_m_20_lib_20_ --> c_m_20_lib_20_types
  c_m_20_lib_20_ --> c_m_20_lib_20_wiring
  c_m_20_lib_20_wiring --> c_m_20_lib_20_wiring_3a__3a_testing
  c_m_20_lib_20_ -.-> c_m_20_lib_20_client
  c_m_20_lib_20_ -.-> c_m_20_lib_20_config
  c_m_20_lib_20_ -.-> c_m_20_lib_20_error
  c_m_20_lib_20_ -.-> c_m_20_lib_20_mapper
  c_m_20_lib_20_ -.-> c_m_20_lib_20_mqtt__push
  c_m_20_lib_20_ -.-> c_m_20_lib_20_types
  c_m_20_lib_20_ -.-> c_m_20_lib_20_wiring
  c_m_20_lib_20_client -.-> c_m_20_lib_20_config
  c_m_20_lib_20_client -.-> c_m_20_lib_20_error
  c_m_20_lib_20_client -.-> c_m_20_lib_20_types
  c_m_20_lib_20_config -.-> c_m_20_lib_20_error
  c_m_20_lib_20_mapper -.-> c_m_20_lib_20_types
  c_m_20_lib_20_mqtt__push -.-> c_m_20_lib_20_config
  c_m_20_lib_20_mqtt__push -.-> c_m_20_lib_20_error
  c_m_20_lib_20_mqtt__push -.-> c_m_20_lib_20_mapper
  c_m_20_lib_20_mqtt__push -.-> c_m_20_lib_20_types
  c_m_20_lib_20_mqtt__push -.-> c_m_20_lib_20_wiring
  c_m_20_lib_20_wiring -.-> c_m_20_lib_20_client
  c_m_20_lib_20_wiring -.-> c_m_20_lib_20_config
  c_m_20_lib_20_wiring -.-> c_m_20_lib_20_error
  c_m_20_lib_20_wiring -.-> c_m_20_lib_20_mapper
  c_m_20_lib_20_wiring -.-> c_m_20_lib_20_types
  class c_m_20_lib_20_,c_m_20_lib_20_client,c_m_20_lib_20_config,c_m_20_lib_20_error,c_m_20_lib_20_mapper,c_m_20_lib_20_types,c_m_20_lib_20_wiring,c_m_20_lib_20_wiring_3a__3a_testing,c_m_20_lib_20_mqtt__push partners
  class c_m_20_lib_20_mqtt__push gated
  linkStyle default stroke:#8a939b,stroke-width:1px
```

Solid arrows: a module and the modules inside it. Dashed arrows: one module uses another. A dashed border marks a module behind a `cfg` gate. Read from the source.

### Functions

40 functions in 9 modules. Every function outside test code is listed: free functions, methods, trait methods, trait impl methods, `extern` functions, functions nested in other functions or in `const` blocks, and functions written inside a `macro_rules!` body in this crate. Code that a build script or another crate's macro generates is not, since only this crate's source files are read. Each name links to its source file.

<details>
<summary><code>crate root</code> (<code>src/lib.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>client</code> (<code>src/client.rs</code>): 8 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`fmt`](src/client.rs) | trait impl method | `Debug for SensorThingsClient` | trait |  |
| [`new`](src/client.rs) | method | `SensorThingsClient` | pub | Construct a client for the given configuration. |
| [`from_parts`](src/client.rs) | method | `SensorThingsClient` | pub | Construct a client from already-built parts. |
| [`with_bearer`](src/client.rs) | method | `SensorThingsClient` | pub | Replace the bearer token. |
| [`build_url`](src/client.rs) | method | `SensorThingsClient` | pub(crate) | Compose the polling URL for a given datastream id, page size, and `since` cursor. |
| [`poll`](src/client.rs) | async method | `SensorThingsClient` | pub | Issue one poll for the given datastream. |
| [`is_transient_status`](src/client.rs) | method | `SensorThingsClient` | pub | HTTP status helper — `true` when the previous poll failed with a transient HTTP status. |
| [`would_exceed_limit`](src/client.rs) | fn |  | private | Whether appending `incoming` bytes to an already-`accumulated` buffer would push it past `limit`. |

</details>

<details>
<summary><code>config</code> (<code>src/config.rs</code>): 11 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`to_entity_kind`](src/config.rs) | method | `EntityKindTag` | pub | Project the configuration tag onto the canonical `rustgate_core::entity::EntityKind`. |
| [`validate`](src/config.rs) | method | `SensorThingsConfig` | pub | Validate the configuration's runtime invariants. |
| [`effective_poll_interval`](src/config.rs) | method | `SensorThingsConfig` | pub | Resolve the polling interval for a particular subscription — the per-subscription override when present, otherwise the top-level value. |
| [`effective_request_timeout`](src/config.rs) | method | `SensorThingsConfig` | pub | Resolve the per-request timeout — currently only the top-level value, but exposed as a method so a future per-subscription override is a non-breaking change. |
| [`effective_page_size`](src/config.rs) | method | `SensorThingsConfig` | pub | Resolve the page size for a particular subscription. |
| [`normalised_endpoint`](src/config.rs) | method | `SensorThingsConfig` | pub | Normalise the endpoint by stripping a trailing slash, so the polling client can append `/Datastreams(N)/Observations` uniformly. |
| [`default_poll_interval_secs`](src/config.rs) | fn |  | private |  |
| [`default_request_timeout_secs`](src/config.rs) | fn |  | private |  |
| [`default_expand_location`](src/config.rs) | fn |  | private |  |
| [`default_mqtt_keepalive_secs`](src/config.rs) | fn |  | private | (`cfg(feature = "mqtt-push")`) |
| [`default_page_size_opt`](src/config.rs) | fn |  | private |  |

</details>

<details>
<summary><code>error</code> (<code>src/error.rs</code>): 1 function</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`is_transient`](src/error.rs) | method | `SensorThingsError` | pub | Returns `true` when the variant represents a transport-level failure that benefits from backoff + retry. |

</details>

<details>
<summary><code>mapper</code> (<code>src/mapper.rs</code>): 5 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`observation_to_entity`](src/mapper.rs) | fn |  | pub | Project an `Observation` onto a canonical `Entity` with the configured `EntityKind`. |
| [`project_result`](src/mapper.rs) | fn |  | private | Project the `result` field onto the attribute bag. |
| [`project_datastream`](src/mapper.rs) | fn |  | private | Project the expanded `Datastream` onto the entity. |
| [`project_thing`](src/mapper.rs) | fn |  | private | Project the expanded `Thing` onto the entity. |
| [`location_to_position`](src/mapper.rs) | fn |  | private | Project the first `Location` document onto an `rustgate_core::entity::Position` when its `location` payload is a GeoJSON `Point` shape with valid coordinates. |

</details>

<details>
<summary><code>mqtt_push</code> (<code>src/mqtt_push.rs</code>, <code>cfg(feature = "mqtt-push")</code>): 7 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`spawn_mqtt_push_task`](src/mqtt_push.rs) | fn |  | pub | Spawn the MQTT push subscriber as a managed subsystem. |
| [`observation_topic_for`](src/mqtt_push.rs) | fn |  | pub | Compose the SensorThings MQTT topic for a single subscription. |
| [`parse_broker_uri`](src/mqtt_push.rs) | fn |  | pub | Parse the configured broker URI. |
| [`parse_port`](src/mqtt_push.rs) | fn |  | private |  |
| [`datastream_id_from_topic`](src/mqtt_push.rs) | fn |  | pub | Extract the numeric `<id>` from a SensorThings MQTT observation topic of the form `v1.0/Datastreams(<id>)/Observations`. |
| [`run_subscriber`](src/mqtt_push.rs) | async fn |  | private | Drive the subscriber: subscribe to every configured topic, then loop on the rumqttc event stream until shutdown is requested. |
| [`handle_publish`](src/mqtt_push.rs) | async fn |  | private | Decode one inbound PUBLISH frame and route the resulting observation through the same path the polling task uses. |

</details>

<details>
<summary><code>types</code> (<code>src/types.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>wiring</code> (<code>src/wiring.rs</code>): 6 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`spawn_polling_task`](src/wiring.rs) | fn |  | pub | Spawn one polling task per configured subscription. |
| [`run_supervisor`](src/wiring.rs) | async fn |  | private |  |
| [`run_subscription`](src/wiring.rs) | async fn |  | private |  |
| [`poll_once`](src/wiring.rs) | async fn |  | pub(crate) | Drive one polling round. |
| [`max_parseable_cursor`](src/wiring.rs) | fn |  | private | Return the maximum *parseable* RFC 3339 `phenomenonTime` across a page, in its original string form, for use as the next poll cursor. |
| [`observation_to_message`](src/wiring.rs) | fn |  | private | Project an `Observation` onto a `RoutableMessage`. |

</details>

<details>
<summary><code>wiring::testing</code> (<code>src/wiring.rs</code>): 2 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`observation_to_message_for_test`](src/wiring.rs) | fn |  | pub | Public-test-only wrapper around the private `observation_to_message`. |
| [`decode_entity_payload`](src/wiring.rs) | fn |  | pub | Decode the `Entity` payload from a `RoutableMessage` the wiring emitted. |

</details>
<!-- END GENERATED -->

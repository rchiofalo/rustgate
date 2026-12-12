# rustgate-sapient

SAPIENT (BSI Flex 335, NATO/UK MOD) autonomous-sensor-network
protobuf codec. SAPIENT — *Sensors for Asset Protection using
Integrated Electronic Networked Technology* — is the UK MOD/Dstl
interface standard adopted across NATO for counter-UAS,
perimeter security, and autonomous-sensor exchange. The wire
form has been protobuf since v2.0 (March 2024); the schema lives
at <https://github.com/dstl/SAPIENT-Proto-Files> under Crown
Copyright.

## What this crate does

- Decodes a `SapientMessage` payload (`&[u8]`) into a typed
  [`SapientMessage`] envelope plus the active `oneof content` arm.
- Decodes the `DetectionReport` arm fully (location, classification
  list, ENU velocity, detection confidence, colour, identifier).
- Encodes a typed [`SapientMessage`] back into wire-format bytes
  with byte-exact round-trip for non-MVP arms via the opaque
  [`SapientPayload::Other`] variant.
- Implements the canonical [`rustgate_core::entity::EntityCodec`]
  trait so the workspace router can fan an entity out across
  SAPIENT alongside CoT XML, MAVLink, ASTERIX, STANAG-4586,
  Meshtastic, VMF, and DIS.

## Wire form (BSI Flex 335 v2.0)

```
SapientMessage {
    1 google.protobuf.Timestamp timestamp
    2 string                    node_id           (UUID)
    3 string                    destination_id    (UUID, optional)
    // oneof content:
    4..12 Registration / RegistrationAck / StatusReport
          / DetectionReport / Task / TaskAck / Alert
          / AlertAck / Error
    13 string                   additional_information
}

DetectionReport {
    1  string  report_id (ULID)
    2  string  object_id (ULID)
    3  string  task_id (ULID)
    4  string  state
    // oneof location_oneof:
    5  RangeBearing range_bearing
    6  Location     location
    7  float        detection_confidence
    11 DetectionReportClassification (repeated)
    19 ENUVelocity  enu_velocity
    22 string       colour
    23 string       id
}
```

Coordinate fields ride as IEEE-754 doubles (no integer scaling),
so same-codec round-trip is bit-exact for every wire-format
scalar. SAPIENT's `Location` puts longitude on `x` and latitude
on `y` — the codec exposes `Location::lat()` / `Location::lon()`
accessors so callers do not need to remember the convention.

## Why hand-rolled protobuf

The MVP scope (envelope + `DetectionReport`) is small enough that
adding a `build.rs` + `prost` dependency would dwarf the crate.
Hand-rolled wire-format parsing keeps the dependency footprint at
`bytes` + `thiserror` + `rustgate-core` and surfaces every wire-tag
mistake at the read site rather than behind generated code. The
parser is forward-compatible: unknown fields are skipped (the
canonical protobuf "ignore unknown" behaviour) and the seven
non-MVP `oneof content` arms ride opaque so a future schema
revision stays decodable.

## MVP scope

Fully decoded:

- `SapientMessage` envelope — every header field plus the
  `oneof content` discriminator.
- `DetectionReport` arm — the position-bearing surface that maps
  to the canonical `Entity` shape.

Carried opaque (round-trip preserving):

- `Registration`, `RegistrationAck`, `StatusReport`, `Task`,
  `TaskAck`, `Alert`, `AlertAck`, `Error` — ride as
  `SapientPayload::Other` with the field-number tag preserved.
- Inside `DetectionReport`: `track_info`, `object_info`,
  `behaviour`, `signal`, `prediction_location`,
  `associated_file`, `associated_detection`,
  `derived_detection` — skip cleanly on the read side; the
  canonical `Entity` shape does not surface them.

## Forward compatibility

Unknown protobuf fields are skipped by wire type (varint /
length-delimited / fixed32 / fixed64). Varint overflow (>10 bytes),
unknown wire types, invalid UTF-8 in string fields, and
length-delimited prefixes that exceed the payload cap surface as
typed `SapientError` variants rather than panicking.

## What is deliberately absent

- **Transport binding.** SAPIENT transports — TCP framing, MQTT
  topic envelope, gRPC body — are the responsibility of a listener
  crate. This codec consumes / emits the inner `SapientMessage`
  payload only.
- **Other content arms.** `Registration`, `StatusReport`, `Task`,
  `TaskAck`, `Alert`, `AlertAck`, `Error` decode/encode to typed
  structs — out of scope for the MVP. They round-trip verbatim
  through `SapientPayload::Other` but do not produce typed access
  today.
- **Validation against `proto_options` annotations.** BSI Flex 335
  annotates fields with `is_mandatory`, `is_uuid`, `is_ulid`
  semantic markers. This codec treats those as documentary —
  strict validation belongs in a follow-up policy layer.
- **`ENUVelocityUnits` honour.** The MVP assumes the SI default
  (m/s) for ENU velocity scalars.

## Companion protocols (issue #869)

Issue #869 covers three protocols. SAPIENT lands here as the MVP.
NFFI (STANAG 5527 — NATO Blue Force Tracking, XML over DDS / SOAP /
REST) and OGC SensorThings (REST + JSON + MQTT for IoT sensor
data) are deferred to follow-up issues; #869 stays open until both
land.

<!-- BEGIN GENERATED by `cargo xtask sync` from Cargo.toml. Do not edit this block. -->
## Place in the workspace

**Group:** Tactical protocol codecs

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
  c_rustgate_2d_sapient["rustgate-sapient"]
  c_rustgate_2d_server["rustgate-server"] --> c_rustgate_2d_sapient
  c_rustgate_2d_sapient --> c_rustgate_2d_core["rustgate-core"]
  class c_rustgate_2d_server ops
  class c_rustgate_2d_sapient codecs
  class c_rustgate_2d_core foundation
  class c_rustgate_2d_sapient focus
  click c_rustgate_2d_core href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-core/README.md" "Open the rustgate-core README"
  click c_rustgate_2d_server href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-server/README.md" "Open the rustgate-server README"
  linkStyle default stroke:#8a939b,stroke-width:1px
```

Solid arrows: one crate uses another (from `Cargo.toml`). Dashed arrows: an optional dependency, enabled by a feature. Dev-dependencies are not shown. Click a crate to open its README. The whole workspace is drawn in the [top-level README](../../README.md#architecture).

**Depends on:** [`rustgate-core`](../rustgate-core/README.md)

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
  c_m_20_lib_20_["rustgate-sapient"]
  c_m_20_lib_20_codec["codec"]
  c_m_20_lib_20_error["error"]
  c_m_20_lib_20_proto["proto"]
  c_m_20_lib_20_ --> c_m_20_lib_20_codec
  c_m_20_lib_20_ --> c_m_20_lib_20_error
  c_m_20_lib_20_ --> c_m_20_lib_20_proto
  c_m_20_lib_20_ -.-> c_m_20_lib_20_codec
  c_m_20_lib_20_ -.-> c_m_20_lib_20_error
  c_m_20_lib_20_ -.-> c_m_20_lib_20_proto
  c_m_20_lib_20_codec -.-> c_m_20_lib_20_error
  c_m_20_lib_20_codec -.-> c_m_20_lib_20_proto
  c_m_20_lib_20_proto -.-> c_m_20_lib_20_error
  class c_m_20_lib_20_,c_m_20_lib_20_codec,c_m_20_lib_20_error,c_m_20_lib_20_proto codecs
  linkStyle default stroke:#8a939b,stroke-width:1px
```

Solid arrows: a module and the modules inside it. Dashed arrows: one module uses another. A dashed border marks a module behind a `cfg` gate. Read from the source.

### Functions

49 functions in 4 modules. Every function outside test code is listed: free functions, methods, trait methods, trait impl methods, `extern` functions, functions nested in other functions or in `const` blocks, and functions written inside a `macro_rules!` body in this crate. Code that a build script or another crate's macro generates is not, since only this crate's source files are read. Each name links to its source file.

<details>
<summary><code>crate root</code> (<code>src/lib.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>codec</code> (<code>src/codec.rs</code>): 18 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`new`](src/codec.rs) | const method | `SapientCodec` | pub | Construct a fresh codec instance. |
| [`to_entity`](src/codec.rs) | trait impl method | `EntityCodec for SapientCodec` | trait |  |
| [`from_entity`](src/codec.rs) | trait impl method | `EntityCodec for SapientCodec` | trait |  |
| [`message_to_entity`](src/codec.rs) | fn |  | private | Map a decoded `SapientMessage` into the canonical `Entity` shape. |
| [`detection_report_to_entity`](src/codec.rs) | fn |  | private |  |
| [`populate_classification_attributes`](src/codec.rs) | fn |  | private |  |
| [`populate_location_attributes`](src/codec.rs) | fn |  | private |  |
| [`populate_velocity_attributes`](src/codec.rs) | fn |  | private |  |
| [`detection_location_to_position`](src/codec.rs) | fn |  | private |  |
| [`classify_entity_kind`](src/codec.rs) | fn |  | private |  |
| [`derive_uid`](src/codec.rs) | fn |  | private |  |
| [`timestamp_to_system_time`](src/codec.rs) | fn |  | private |  |
| [`system_time_to_timestamp`](src/codec.rs) | fn |  | private |  |
| [`entity_to_message`](src/codec.rs) | fn |  | private | Encode an `Entity` into a `SapientMessage` with a `DetectionReport` content arm. |
| [`build_classification_list`](src/codec.rs) | fn |  | private |  |
| [`attr_str`](src/codec.rs) | fn |  | private |  |
| [`attr_int`](src/codec.rs) | fn |  | private |  |
| [`attr_float`](src/codec.rs) | fn |  | private |  |

</details>

<details>
<summary><code>error</code> (<code>src/error.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>proto</code> (<code>src/proto.rs</code>): 31 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`lat`](src/proto.rs) | method | `Location` | pub | Decimal-degree latitude, when `Location::coordinate_system` is `LocationCoordinateSystem::LatLngDegM`. |
| [`lon`](src/proto.rs) | method | `Location` | pub | Decimal-degree longitude, when `Location::coordinate_system` is `LocationCoordinateSystem::LatLngDegM`. |
| [`from_wire`](src/proto.rs) | method | `LocationCoordinateSystem` | pub | Convert from the wire-format integer value. |
| [`to_wire`](src/proto.rs) | method | `LocationCoordinateSystem` | pub | Convert to the wire-format integer value. |
| [`from_wire`](src/proto.rs) | method | `LocationDatum` | pub | Convert from the wire-format integer value. |
| [`to_wire`](src/proto.rs) | method | `LocationDatum` | pub | Convert to the wire-format integer value. |
| [`to_speed_course`](src/proto.rs) | method | `EnuVelocity` | pub | Convert the ENU vector to a tactical `(speed_m_s, course_deg_clockwise_from_north)` pair, the form the canonical `rustgate_core::entity::Velocity` expects. |
| [`from_speed_course`](src/proto.rs) | method | `EnuVelocity` | pub | Reverse of `Self::to_speed_course`: build an ENU vector from a tactical `(speed_m_s, course_deg)` pair. |
| [`decode_sapient_message`](src/proto.rs) | fn |  | pub | Decode a SAPIENT message from a transport-stripped byte slice. |
| [`encode_sapient_message`](src/proto.rs) | fn |  | pub | Encode a SAPIENT message into a fresh `Vec<u8>`. |
| [`decode_timestamp`](src/proto.rs) | fn |  | private |  |
| [`encode_timestamp`](src/proto.rs) | fn |  | private |  |
| [`decode_detection_report`](src/proto.rs) | fn |  | private |  |
| [`encode_detection_report`](src/proto.rs) | fn |  | private |  |
| [`decode_location`](src/proto.rs) | fn |  | private |  |
| [`encode_location`](src/proto.rs) | fn |  | private |  |
| [`decode_enu_velocity`](src/proto.rs) | fn |  | private |  |
| [`encode_enu_velocity`](src/proto.rs) | fn |  | private |  |
| [`decode_classification`](src/proto.rs) | fn |  | private |  |
| [`encode_classification`](src/proto.rs) | fn |  | private |  |
| [`read_varint`](src/proto.rs) | fn |  | private | Read a base-128 varint from `cursor`, advancing it. |
| [`write_varint`](src/proto.rs) | fn |  | private | Write a varint to `out`, using as many 7-bit groups as needed. |
| [`read_length_delimited`](src/proto.rs) | fn |  | private | Read a length-delimited segment (varint length followed by bytes) from `cursor`, advancing past both. |
| [`write_length_delimited`](src/proto.rs) | fn |  | private | Write a length-delimited segment (varint length, then payload). |
| [`read_double`](src/proto.rs) | fn |  | private | Read an IEEE-754 little-endian `double` (wire type 1, fixed64). |
| [`write_double`](src/proto.rs) | fn |  | private | Write an IEEE-754 little-endian `double` (wire type 1, fixed64). |
| [`read_float`](src/proto.rs) | fn |  | private | Read an IEEE-754 little-endian `float` (wire type 5, fixed32). |
| [`write_float`](src/proto.rs) | fn |  | private | Write an IEEE-754 little-endian `float` (wire type 5, fixed32). |
| [`skip_unknown_field`](src/proto.rs) | fn |  | private | Skip an unknown field, dispatching on the wire type encoded in the low three bits of `tag`. |
| [`bytes_to_utf8`](src/proto.rs) | fn |  | private | Validate a length-delimited byte slice as UTF-8. |
| [`fmt`](src/proto.rs) | trait impl method | `Display for SapientPayload` | trait |  |

</details>
<!-- END GENERATED -->

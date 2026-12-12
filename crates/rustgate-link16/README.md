# rustgate-link16

Link 16 / JREAP-C (STANAG 5518) tactical-data-link codec for rustgate.

## Role in the workspace

`rustgate-link16` is a pure decode/encode library for the **JREAP-C**
wire format — the TCP/IP framing of MIL-STD-6016 J-series messages
exchanged between Joint Range Extension (JRE) gateways and tactical
command-post systems on a garrison or coalition-grade IP backbone. It
deliberately depends on nothing else in the workspace beyond
`rustgate-core` (for the `EntityCodec` trait), `bytes`, and
`thiserror`, so it can be reused outside rustgate without dragging in
transport / routing concerns. The integration layer that wires a TCP
listener on port 4444 (and the TLS / HAIPE-encrypted enclave wrapping
that real coalition deployments sit behind) is intentionally elsewhere
— a future PR per issue #866 follow-ups will land it.

## MVP scope

This crate ships **JREAP-C frame header** decode/encode plus the
**J2.2 Air Track** J-series message bidirectionally — decode of a
wire frame into `J2_2AirTrack` and encode of one back to bytes. Other
J-series messages (J3.2 Air PPLI, J3.5 Land Point, J7.0 Track
Management, J13.2 Air Platform & System Status, …) decode into
`JseriesMessage::Other { label, body }` so a multi-message TCP stream
can still be framed and a follow-up PR can extend the typed coverage
one J-series message at a time. The placeholder-then-extend strategy
mirrors how `rustgate-asterix` grew from CAT-062 to add CAT-021 and
CAT-048: one message at a time, behind the same trait impl.

JREAP-C connection-management messages (link-connect, heartbeat,
link-disconnect) are surfaced as `JreapMessageType::Other(u8)` for
the same reason.

## Public API surface

- `Link16Codec` — `EntityCodec` impl bridging JREAP-C frames and the
  canonical `rustgate_core::entity::Entity` shape.
- `JreapFrame` — typed view over the 16-byte JREAP-C frame header.
- `JreapMessageType` — typed view over the JREAP-C message-type byte.
- `JseriesMessage` — enum carrying `J2_2AirTrack(...)` plus opaque
  `Other { label, body }` for non-MVP J-series.
- `J2_2AirTrack`, `IffCodes`, `JseriesKinematics`, `PlatformType` —
  typed views over the J2.2 wire form.
- `Link16Error`, `Link16EntityError` — typed error surfaces.
- `JREAP_DEFAULT_TCP_PORT = 4444` — default JREAP-C listener TCP port.
- `JREAP_C_VERSION = 0x03` — JREAP-C version byte.
- `JREAP_HEADER_LEN = 16` — JREAP-C frame header length.
- `LINK16_PREFIX = "link16."` — `Entity.attributes` key prefix.

## Feature flags

This crate has none of its own. The optional `link16` feature on the
workspace toggles the integration layer (TLS-wrapped TCP listener
wiring, registration in the codec registry) — that layer lands in a
follow-up PR.

## Wire layout

JREAP-C is TCP/IP-framed. Each frame begins with a fixed 16-byte
big-endian header followed by a body of `body_length` bytes. The
header layout is:

| Offset | Size | Field        | Notes                                        |
|--------|------|--------------|----------------------------------------------|
| 0      | 1    | version      | `0x03` for JREAP-C                           |
| 1      | 1    | message_type | `0x01` = J-series data                       |
| 2      | 1    | exercise_id  | Coalition exercise group (site-defined)      |
| 3      | 1    | reserved     | Reserved (zero on encode, preserved on decode)|
| 4      | 4    | sequence     | Per-connection monotonic counter             |
| 8      | 4    | timestamp    | Seconds since UNIX epoch (sender clock)      |
| 12     | 4    | body_length  | Bytes following the header                   |

The J2.2 body shape is documented in `src/jseries/j2_2.rs` — 29 bytes
total comprising the 0x22 label, a 32-bit track number, signed
microdegree latitude / longitude, signed metre altitude, the platform
type, IFF status byte and Mode-3/A code, and three-field kinematics
(speed in cm/s, course in centidegrees, climb rate in dm/s).

## Spec assumptions

STANAG 5518 (JREAP) and MIL-STD-6016 (Link 16 J-series) are
restricted-distribution documents. The wire shapes pinned in this MVP
are the layered subset published in open-literature interoperability
guides (NATO STANAG 5602 cross-references, AFRL technical reports,
vendor integration manuals for the open-source SIMPLE / JREAP test
harnesses) plus the layout pinned by issue #866. Where open
literature leaves a field ambiguous (most often the bit-vs-byte
alignment of optional sub-fields), the codec uses the most common
width and documents the choice inline. A reviewer with access to the
closed spec can correct individual widths without touching the codec
scaffolding.

The MVP keeps every J2.2 field byte-aligned for parser simplicity. A
follow-up PR can layer the bit-packed MIL-STD-6016 wire form behind
the same `J2_2AirTrack` struct shape if a deployment needs the
on-radio bit-packed form.

## Out of scope (deferred to follow-up issues)

- TLS / HAIPE-encrypted enclave handling for classified-network
  deployments.
- TCP listener wiring on port 4444; codec registration in
  `rustgate-server`.
- Other J-series messages (J3.2 Air PPLI, J3.5 Land Point, J7.0
  Track Management, J13.2 Air Platform & System Status, full J-series
  catalogue).
- JREAP-A (multicast) and JREAP-B (serial / SATCOM) variants.
- IFF code lookup tables — the codec preserves raw IFF bytes; the
  resolution against the at-issue NATO IFF table is a deployment
  configuration concern.
- Mapping `Entity` → `RoutableMessage` (issue #847).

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
  c_rustgate_2d_link16["rustgate-link16"]
  c_rustgate_2d_server["rustgate-server"] --> c_rustgate_2d_link16
  c_rustgate_2d_link16 --> c_rustgate_2d_core["rustgate-core"]
  class c_rustgate_2d_server ops
  class c_rustgate_2d_link16 codecs
  class c_rustgate_2d_core foundation
  class c_rustgate_2d_link16 focus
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
  c_m_20_lib_20_["rustgate-link16"]
  c_m_20_lib_20_codec["codec"]
  c_m_20_lib_20_error["error"]
  c_m_20_lib_20_header["header"]
  c_m_20_lib_20_jseries["jseries"]
  c_m_20_lib_20_jseries_3a__3a_j2__2["j2_2"]
  c_m_20_lib_20_ --> c_m_20_lib_20_codec
  c_m_20_lib_20_ --> c_m_20_lib_20_error
  c_m_20_lib_20_ --> c_m_20_lib_20_header
  c_m_20_lib_20_ --> c_m_20_lib_20_jseries
  c_m_20_lib_20_jseries --> c_m_20_lib_20_jseries_3a__3a_j2__2
  c_m_20_lib_20_ -.-> c_m_20_lib_20_codec
  c_m_20_lib_20_ -.-> c_m_20_lib_20_error
  c_m_20_lib_20_ -.-> c_m_20_lib_20_header
  c_m_20_lib_20_ -.-> c_m_20_lib_20_jseries
  c_m_20_lib_20_codec -.-> c_m_20_lib_20_error
  c_m_20_lib_20_codec -.-> c_m_20_lib_20_header
  c_m_20_lib_20_codec -.-> c_m_20_lib_20_jseries
  c_m_20_lib_20_header -.-> c_m_20_lib_20_error
  c_m_20_lib_20_jseries -.-> c_m_20_lib_20_error
  c_m_20_lib_20_jseries -.-> c_m_20_lib_20_jseries_3a__3a_j2__2
  c_m_20_lib_20_jseries_3a__3a_j2__2 -.-> c_m_20_lib_20_error
  class c_m_20_lib_20_,c_m_20_lib_20_codec,c_m_20_lib_20_error,c_m_20_lib_20_header,c_m_20_lib_20_jseries,c_m_20_lib_20_jseries_3a__3a_j2__2 codecs
  linkStyle default stroke:#8a939b,stroke-width:1px
```

Solid arrows: a module and the modules inside it. Dashed arrows: one module uses another. A dashed border marks a module behind a `cfg` gate. Read from the source.

### Functions

23 functions in 6 modules. Every function outside test code is listed: free functions, methods, trait methods, trait impl methods, `extern` functions, functions nested in other functions or in `const` blocks, and functions written inside a `macro_rules!` body in this crate. Code that a build script or another crate's macro generates is not, since only this crate's source files are read. Each name links to its source file.

<details>
<summary><code>crate root</code> (<code>src/lib.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>codec</code> (<code>src/codec.rs</code>): 7 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`to_entity`](src/codec.rs) | trait impl method | `EntityCodec for Link16Codec` | trait |  |
| [`from_entity`](src/codec.rs) | trait impl method | `EntityCodec for Link16Codec` | trait |  |
| [`decode_jreap_c`](src/codec.rs) | fn |  | private | Decode a JREAP-C frame carrying a J2.2 Air Track into the canonical `Entity` shape. |
| [`encode_jreap_c`](src/codec.rs) | fn |  | private | Encode a position-bearing `Entity` as a JREAP-C frame carrying a J2.2 Air Track. |
| [`lookup_int`](src/codec.rs) | fn |  | private |  |
| [`derive_track_number_from_uid`](src/codec.rs) | fn |  | private |  |
| [`populate_attributes`](src/codec.rs) | fn |  | private |  |

</details>

<details>
<summary><code>error</code> (<code>src/error.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>header</code> (<code>src/header.rs</code>): 5 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`from_u8`](src/header.rs) | method | `JreapMessageType` | pub | Decode a wire byte into a typed `JreapMessageType`. |
| [`to_u8`](src/header.rs) | method | `JreapMessageType` | pub | Convert back to the wire byte. |
| [`new`](src/header.rs) | method | `JreapFrame` | pub | Build a new frame header with the given message type and body length, defaulting to `JREAP_C_VERSION`, zero exercise / reserved / sequence / timestamp. |
| [`decode`](src/header.rs) | method | `JreapFrame` | pub | Decode the 16-byte JREAP-C frame header from the start of `buf`. |
| [`encode_into`](src/header.rs) | method | `JreapFrame` | pub | Encode the header into the supplied byte sink. |

</details>

<details>
<summary><code>jseries</code> (<code>src/jseries/mod.rs</code>): 2 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`decode`](src/jseries/mod.rs) | method | `JseriesMessage` | pub | Decode a J-series message from a frame-body slice. |
| [`encode_into`](src/jseries/mod.rs) | method | `JseriesMessage` | pub | Encode the J-series message into the supplied byte sink. |

</details>

<details>
<summary><code>jseries::j2_2</code> (<code>src/jseries/j2_2.rs</code>): 9 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`decode`](src/jseries/j2_2.rs) | method | `J2_2AirTrack` | pub | Decode a J2.2 message from a frame-body slice. |
| [`encode_into`](src/jseries/j2_2.rs) | method | `J2_2AirTrack` | pub | Encode the J2.2 message into the supplied byte sink. |
| [`latitude_deg`](src/jseries/j2_2.rs) | method | `J2_2AirTrack` | pub | Convenience: latitude in WGS-84 decimal degrees. |
| [`longitude_deg`](src/jseries/j2_2.rs) | method | `J2_2AirTrack` | pub | Convenience: longitude in WGS-84 decimal degrees. |
| [`from_u8`](src/jseries/j2_2.rs) | method | `PlatformType` | pub | Decode a wire byte into a typed `PlatformType`. |
| [`to_u8`](src/jseries/j2_2.rs) | method | `PlatformType` | pub | Convert back to the wire byte. |
| [`validate_latitude`](src/jseries/j2_2.rs) | fn |  | private |  |
| [`validate_longitude`](src/jseries/j2_2.rs) | fn |  | private |  |
| [`validate_course`](src/jseries/j2_2.rs) | fn |  | private |  |

</details>
<!-- END GENERATED -->

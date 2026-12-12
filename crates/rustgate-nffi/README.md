# rustgate-nffi

NFFI (NATO Friendly Force Information, STANAG 5527) Blue Force
Tracking XML codec. NFFI is the standardised XML schema family
adopted across NATO command-and-control suites (Systematic
SitaWare, Norwegian NORCCIS, MIP-compliant national systems) for
exchanging friendly-force position, identification, and
operational status across coalition boundaries.

## What this crate does

- Decodes an NFFI XML payload (`&[u8]`) into a typed
  `NffiDocument` carrying one or more `NffiTrack` records.
- Encodes a typed `NffiDocument` back into wire-format bytes
  with same-codec lossless round-trip on the strict-subset
  fields and verbatim preservation of unrecognised siblings via
  `UnknownElement`.
- Implements the canonical `rustgate_core::entity::EntityCodec`
  trait so the workspace router can fan an entity out across
  NFFI alongside CoT XML, MAVLink, ASTERIX, STANAG-4586,
  Meshtastic, VMF, SAPIENT, DIS, and Link 16.
- Decodes the 15-character APP-6A Symbol Identification Code
  carried under `<identificationData><sidc>` into typed
  affiliation / battle-dimension / status fields, and exposes
  the dispatch from APP-6A battle dimension to canonical
  `EntityKind`.

## Wire form (STANAG 5527 v2.0)

```
<nffi xmlns="urn:nato:stanag:5527:nffi:2.0:1">
  <track>
    <positionalData>
      <wgs84Position lat="38.0" lon="-77.0" alt="100"/>
      <kinematics speed="12.5" course="270" accuracy="5"/>
      <datetime>2026-05-08T12:00:00Z</datetime>
    </positionalData>
    <identificationData>
      <sidc>SFGPUCI-----C--</sidc>
      <unitName>Alpha-1</unitName>
      <nationality>USA</nationality>
    </identificationData>
    <operStatusData>...</operStatusData>  <!-- carried opaque -->
  </track>
</nffi>
```

The `xmlns` attribute is preserved verbatim on decode (or
omitted if the source did not carry one) so a same-codec
round-trip emits the same root namespace declaration the
source supplied. Coordinate fields ride as IEEE-754 doubles —
same-codec round-trip is bit-exact for every wire-format scalar.

## APP-6A SIDC parsing

The 15-character SIDC body decomposes into:

| Position | Meaning              | Notes                                        |
|----------|----------------------|----------------------------------------------|
| 1        | Coding scheme        | `S` = warfighting (the only scheme in scope) |
| 2        | Affiliation          | `F` friend, `H` hostile, `N` neutral, `U` unknown, etc. |
| 3        | Battle dimension     | `A` air, `G` ground, `S`/`U` sea, …          |
| 4        | Status               | `P` present, `A` anticipated/planned         |
| 5..10    | Function ID          | Codec-opaque; preserved verbatim on the entity |
| 11..15   | Reserved             | Often `-----`                                |

The codec's `Entity::kind` dispatch consumes positions 1-4 only;
positions 5-15 ride opaque on `Entity::mil_std_2525_sidc` so a
downstream consumer with a full APP-6A taxonomy can decode them
without help from this crate.

## MVP scope

| Feature                                     | Status                 |
|---------------------------------------------|------------------------|
| `<nffi>` root + xmlns preservation          | Decoded + encoded      |
| `<track>` (multiple per document)           | Decoded + encoded      |
| `<wgs84Position lat lon alt>`               | Decoded + encoded      |
| `<kinematics speed course accuracy>`        | Decoded + encoded      |
| `<datetime>` (ISO-8601 body)                | Decoded + encoded      |
| `<sidc>` (15-char APP-6A)                   | Typed parse + encoded  |
| `<unitName>`, `<nationality>`               | Decoded + encoded      |
| `<operStatusData>` and other unknown siblings | Carried opaque (round-trippable) |
| Cross-protocol fan-out (`EntityCodec`)      | First track only       |

## Out of scope (deferred to follow-up issues)

- **Transport binding.** NFFI rides over DDS topics, SOAP over
  HTTP, or REST endpoints depending on the deployment. This
  crate consumes / emits the XML payload only; the listener
  wiring lands in a follow-up PR.
- **`<operStatusData>` typed decode.** Operational-status
  fields (fuel, ammunition, casualty count, mission state)
  round-trip verbatim through `UnknownElement`. A typed
  schema is deferred so the MVP wire shape stays small.
- **STANAG 5527 XSD validation.** The parser accepts
  well-formed XML but does not validate against the upstream
  XSD — strict validation belongs in a policy layer.
- **Multi-track entity fan-out.** `EntityCodec::to_entity`
  surfaces the first `<track>` in a multi-track document; a
  router-side iterate-all-tracks hook lands in a follow-up.

## Companion protocols

Tracked under issue #869 — autonomous-sensor / coalition-BFT
wire formats. Sister crates: SAPIENT (BSI Flex 335) ships in
`rustgate-sapient`. OGC SensorThings (REST + MQTT) ships in
a parallel PR that closes the issue.

## License

AGPL-3.0-only, same as the rest of the workspace. See the workspace `LICENSE`
and `NOTICE`.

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
  c_rustgate_2d_nffi["rustgate-nffi"]
  c_rustgate_2d_server["rustgate-server"] --> c_rustgate_2d_nffi
  c_rustgate_2d_nffi --> c_rustgate_2d_core["rustgate-core"]
  class c_rustgate_2d_server ops
  class c_rustgate_2d_nffi codecs
  class c_rustgate_2d_core foundation
  class c_rustgate_2d_nffi focus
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
  c_m_20_lib_20_["rustgate-nffi"]
  c_m_20_lib_20_codec["codec"]
  c_m_20_lib_20_error["error"]
  c_m_20_lib_20_sidc["sidc"]
  c_m_20_lib_20_ --> c_m_20_lib_20_codec
  c_m_20_lib_20_ --> c_m_20_lib_20_error
  c_m_20_lib_20_ --> c_m_20_lib_20_sidc
  c_m_20_lib_20_ -.-> c_m_20_lib_20_codec
  c_m_20_lib_20_ -.-> c_m_20_lib_20_error
  c_m_20_lib_20_ -.-> c_m_20_lib_20_sidc
  c_m_20_lib_20_codec -.-> c_m_20_lib_20_error
  c_m_20_lib_20_codec -.-> c_m_20_lib_20_sidc
  c_m_20_lib_20_sidc -.-> c_m_20_lib_20_error
  class c_m_20_lib_20_,c_m_20_lib_20_codec,c_m_20_lib_20_error,c_m_20_lib_20_sidc codecs
  linkStyle default stroke:#8a939b,stroke-width:1px
```

Solid arrows: a module and the modules inside it. Dashed arrows: one module uses another. A dashed border marks a module behind a `cfg` gate. Read from the source.

### Functions

21 functions in 4 modules. Every function outside test code is listed: free functions, methods, trait methods, trait impl methods, `extern` functions, functions nested in other functions or in `const` blocks, and functions written inside a `macro_rules!` body in this crate. Code that a build script or another crate's macro generates is not, since only this crate's source files are read. Each name links to its source file.

<details>
<summary><code>crate root</code> (<code>src/lib.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>codec</code> (<code>src/codec.rs</code>): 19 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`new`](src/codec.rs) | const method | `NffiCodec` | pub | Construct a fresh codec instance. |
| [`to_entity`](src/codec.rs) | trait impl method | `EntityCodec for NffiCodec` | trait |  |
| [`from_entity`](src/codec.rs) | trait impl method | `EntityCodec for NffiCodec` | trait |  |
| [`decode_document`](src/codec.rs) | fn |  | pub | Decode an NFFI XML payload into a typed `NffiDocument`. |
| [`encode_document`](src/codec.rs) | fn |  | pub | Encode an `NffiDocument` into the canonical NFFI XML wire form. |
| [`write_track`](src/codec.rs) | fn |  | private |  |
| [`read_wgs84`](src/codec.rs) | fn |  | private |  |
| [`read_kinematics`](src/codec.rs) | fn |  | private |  |
| [`parse_f64`](src/codec.rs) | fn |  | private |  |
| [`check_range`](src/codec.rs) | fn |  | private |  |
| [`format_f64`](src/codec.rs) | fn |  | private | Render an `f64` with the `{}` formatter. |
| [`parse_iso8601`](src/codec.rs) | fn |  | private | Best-effort ISO-8601 → `SystemTime`. |
| [`format_iso8601`](src/codec.rs) | fn |  | private | Render a `SystemTime` as an RFC-3339 / ISO-8601 string in UTC. |
| [`epoch_to_ymdhms`](src/codec.rs) | fn |  | private | Convert epoch seconds into broken-down (year, month, day, hour, min, sec) tuple. |
| [`is_leap`](src/codec.rs) | fn |  | private |  |
| [`track_to_entity`](src/codec.rs) | fn |  | private | Translate an `NffiTrack` into the canonical `Entity` shape. |
| [`entity_to_document`](src/codec.rs) | fn |  | private | Translate an `Entity` back into an `NffiDocument` carrying a single track. |
| [`attr_str`](src/codec.rs) | fn |  | private |  |
| [`attr_float`](src/codec.rs) | fn |  | private |  |

</details>

<details>
<summary><code>error</code> (<code>src/error.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>sidc</code> (<code>src/sidc.rs</code>): 2 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`parse`](src/sidc.rs) | method | `AppSixA` | pub | Parse the four-position APP-6A header from a 15-character SIDC string. |
| [`entity_kind`](src/sidc.rs) | method | `AppSixA` | pub | Map the battle-dimension byte to a canonical `rustgate_core::entity::EntityKind`. |

</details>
<!-- END GENERATED -->

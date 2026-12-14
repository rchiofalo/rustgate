# rustgate-missions

TAK-compatible **Data Package** storage — the lightweight half of
the TAK Mission Sync feature family
([issue #860](https://github.com/rchiofalo/rustgate/issues/860),
Feature 17). Content-addressed, HMAC-tagged, filesystem-backed.

## What this crate does

- Accepts ZIP-bodied **TAK Mission Packages** through a
  content-addressed store keyed by the SHA-256 hash of the body.
- Validates the package's `MANIFEST/manifest.xml` as a v2
  MissionPackageManifest (best-effort) so the HTTP layer can reject
  malformed uploads early.
- Tags every sidecar metadata blob with HMAC-SHA256 under a
  store-local integrity key, verified in constant time on every
  download via `rustgate_core::crypto::hmac_sha256_verify`. An
  attacker who tampers with the JSON sidecar cannot redirect a
  download by rewriting the `name` or `creator_uid` fields.
- Refuses a package whose sidecar was copied from another package,
  names a media type other than `application/zip`, or whose body no
  longer hashes to its name; refused downloads are audited.
- Writes bodies and sidecars through a temporary file, `fsync` and a
  rename, so a crash never leaves a truncated file.
- Enforces per-package and per-store size caps so a malicious or
  buggy uploader cannot fill the operator's disk.

## Wire-level scope (HTTP API in `rustgate-admin`)

| Method | Path                       | Purpose                                              |
|--------|----------------------------|------------------------------------------------------|
| POST   | `/api/packages`            | Upload a Mission Package (multipart/form-data, ZIP)  |
| GET    | `/api/packages`            | List stored packages (JSON array)                    |
| GET    | `/api/packages/{hash}`     | Download body by SHA-256 hash                        |
| DELETE | `/api/packages/{hash}`     | Remove                                               |

The HTTP routing lives in
[`rustgate-admin`](../rustgate-admin/README.md) under the `missions`
feature flag; this crate owns the on-disk store, the manifest
parser, and the integrity-tag discipline.

## TAK package format

```
package.zip
├── MANIFEST/
│   └── manifest.xml       (MissionPackageManifest v2)
└── <hash-folder>/
    ├── truststore-root.p12
    ├── server-connection.pref
    └── overlay.kmz
```

The manifest parser ([`manifest::parse_manifest_xml`]) validates
just enough of the v2 schema to confirm:

1. Root element is `<MissionPackageManifest version="2">`.
2. `<Configuration>` parameters are present as a flat
   `name → value` map.
3. At least one `<Content zipEntry="…">` entry exists.

Unrecognised elements and attributes are ignored — a future
schema revision rides through without a parser change.

## Integrity model

Every sidecar (`{hash}.meta.json`) is a `{ meta, tag }` envelope
where `tag` is the lowercase-hex HMAC-SHA256 over the canonical
metadata blob `hash || size || name || creator_uid || upload_time`.

```
                ┌─────────────────────┐
                │ canonical_tag_input │
                └──────────┬──────────┘
                           │
         hash ┐  size ┐  name ┐ creator_uid ┐ upload_time
              └─0x00──┴─0x00──┴────0x00─────┴────0x00────
                           │
                           ▼
                ┌─────────────────────┐
                │  HMAC-SHA256(key)   │
                └──────────┬──────────┘
                           │
                           ▼
                       hex(tag) → sidecar
```

Verification on every read uses
`rustgate_core::crypto::hmac_sha256_verify`, which delegates to
`subtle::ConstantTimeEq` — the timing-side-channel discipline lives
in one place workspace-wide.

The tag does not bind a sidecar to its file or its body, and does
not cover `mime_type`, which a download serves as its
`Content-Type`. So every read also refuses a sidecar whose `hash` is
not the one it is stored under (`metadata_mismatch`) or whose
`mime_type` is not `application/zip`, the only type the store
writes (`media_type_mismatch`), and a download refuses a body whose
size or SHA-256 no longer matches (`content_mismatch`). A bad tag is
`tag_mismatch`. Each refused download emits
`package.download_refused` with that reason. Uploading the same
bytes again rewrites a missing or damaged body.

## What is **not** here (deferred)

This crate is the **MVP / Feature 17 of #860** only. The longer
Feature 6 — full Missions API — is intentionally out of scope and
remains tracked under the same umbrella issue:

- `POST /api/missions/{name}` — create mission
- `GET  /api/missions/{name}` — metadata
- `POST /api/missions/{name}/packages` — upload to a named mission
- `POST /api/missions/{name}/subscribe` — subscribe a client
- `GET  /api/missions/{name}/changes` — Server-Sent Events stream
- Mission CoT events: `t-x-m-c` (created), `t-x-m-d` (deleted),
  `t-x-m-n` (notification)
- Optional `KeyRing`-encrypted body storage via
  `rustgate_archive::encrypted::EncryptedWriter`

Federation replication of stored packages across rustgate peers is
also deferred — a future federation-V2 message can fan the manifest
plus a content-fetch URL across the mesh.

## Where to look first

- `crates/rustgate-missions/src/store.rs` — `PackageStore`,
  capacity tracking, sidecar envelope layout, HMAC verification.
- `crates/rustgate-missions/src/manifest.rs` — minimal v2 manifest
  parser.
- `crates/rustgate-missions/src/error.rs` — typed error surface
  consumed by the HTTP handler.

<!-- BEGIN GENERATED by `cargo xtask sync` from Cargo.toml. Do not edit this block. -->
## Place in the workspace

**Group:** Higher-order pipeline

```mermaid
flowchart LR
  classDef ops fill:#ffffff,stroke:#455a64,stroke-width:1.5px,color:#1c262b
  classDef pipeline fill:#ffffff,stroke:#ef6c00,stroke-width:1.5px,color:#4a2600
  classDef partners fill:#ffffff,stroke:#6a1b9a,stroke-width:1.5px,color:#2e0a3a
  classDef transports fill:#ffffff,stroke:#1565c0,stroke-width:1.5px,color:#0d2a4a
  classDef codecs fill:#ffffff,stroke:#f9a825,stroke-width:1.5px,color:#3e2f00
  classDef foundation fill:#ffffff,stroke:#2e7d32,stroke-width:1.5px,color:#1b3a1d
  classDef focus stroke-width:4px
  classDef gated stroke-dasharray:4 3
  c_rustgate_2d_missions["rustgate-missions"]
  c_rustgate_2d_admin["rustgate-admin"] -.-> c_rustgate_2d_missions
  c_rustgate_2d_server["rustgate-server"] -.-> c_rustgate_2d_missions
  c_rustgate_2d_missions --> c_rustgate_2d_core["rustgate-core"]
  class c_rustgate_2d_admin,c_rustgate_2d_server ops
  class c_rustgate_2d_missions pipeline
  class c_rustgate_2d_core foundation
  class c_rustgate_2d_missions focus
  click c_rustgate_2d_admin href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-admin/README.md" "Open the rustgate-admin README"
  click c_rustgate_2d_core href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-core/README.md" "Open the rustgate-core README"
  click c_rustgate_2d_server href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-server/README.md" "Open the rustgate-server README"
  linkStyle default stroke:#8a939b,stroke-width:1px
```

Solid arrows: one crate uses another (from `Cargo.toml`). Dashed arrows: an optional dependency, enabled by a feature. Dev-dependencies are not shown. Click a crate to open its README. The whole workspace is drawn in the [top-level README](../../README.md#architecture).

**Depends on:** [`rustgate-core`](../rustgate-core/README.md)

**Used by:** [`rustgate-admin`](../rustgate-admin/README.md), [`rustgate-server`](../rustgate-server/README.md)

## Inside the crate

```mermaid
flowchart LR
  classDef ops fill:#ffffff,stroke:#455a64,stroke-width:1.5px,color:#1c262b
  classDef pipeline fill:#ffffff,stroke:#ef6c00,stroke-width:1.5px,color:#4a2600
  classDef partners fill:#ffffff,stroke:#6a1b9a,stroke-width:1.5px,color:#2e0a3a
  classDef transports fill:#ffffff,stroke:#1565c0,stroke-width:1.5px,color:#0d2a4a
  classDef codecs fill:#ffffff,stroke:#f9a825,stroke-width:1.5px,color:#3e2f00
  classDef foundation fill:#ffffff,stroke:#2e7d32,stroke-width:1.5px,color:#1b3a1d
  classDef focus stroke-width:4px
  classDef gated stroke-dasharray:4 3
  c_m_20_lib_20_["rustgate-missions"]
  c_m_20_lib_20_error["error"]
  c_m_20_lib_20_manifest["manifest"]
  c_m_20_lib_20_multipart["multipart"]
  c_m_20_lib_20_store["store"]
  c_m_20_lib_20_ --> c_m_20_lib_20_error
  c_m_20_lib_20_ --> c_m_20_lib_20_manifest
  c_m_20_lib_20_ --> c_m_20_lib_20_multipart
  c_m_20_lib_20_ --> c_m_20_lib_20_store
  c_m_20_lib_20_ -.-> c_m_20_lib_20_error
  c_m_20_lib_20_ -.-> c_m_20_lib_20_manifest
  c_m_20_lib_20_ -.-> c_m_20_lib_20_multipart
  c_m_20_lib_20_ -.-> c_m_20_lib_20_store
  c_m_20_lib_20_manifest -.-> c_m_20_lib_20_error
  c_m_20_lib_20_store -.-> c_m_20_lib_20_error
  class c_m_20_lib_20_,c_m_20_lib_20_error,c_m_20_lib_20_manifest,c_m_20_lib_20_multipart,c_m_20_lib_20_store pipeline
  linkStyle default stroke:#8a939b,stroke-width:1px
```

Solid arrows: a module and the modules inside it. Dashed arrows: one module uses another. A dashed border marks a module behind a `cfg` gate. Read from the source.

### Functions

41 functions in 5 modules. Every function outside test code is listed: free functions, methods, trait methods, trait impl methods, `extern` functions, functions nested in other functions or in `const` blocks, and functions written inside a `macro_rules!` body in this crate. Code that a build script or another crate's macro generates is not, since only this crate's source files are read. Each name links to its source file.

<details>
<summary><code>crate root</code> (<code>src/lib.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>error</code> (<code>src/error.rs</code>): 1 function</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`io`](src/error.rs) | method | `MissionsError` | pub(crate) | Build a `MissionsError::Io` tagged with the path being touched. |

</details>

<details>
<summary><code>manifest</code> (<code>src/manifest.rs</code>): 1 function</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`parse_manifest_xml`](src/manifest.rs) | fn |  | pub | Parse a raw `manifest.xml` byte slice into a `MissionPackageManifest`. |

</details>

<details>
<summary><code>multipart</code> (<code>src/multipart.rs</code>): 5 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`extract_boundary`](src/multipart.rs) | fn |  | pub | Extract the `boundary=` token from a `Content-Type` header value. |
| [`find_bytes`](src/multipart.rs) | fn |  | private | Find the first byte offset of `needle` within `haystack`. |
| [`split_parts`](src/multipart.rs) | fn |  | private | Yield the byte ranges between successive `delimiter` occurrences in `body`, mirroring `str::split` over raw bytes. |
| [`extract_multipart_field`](src/multipart.rs) | fn |  | pub | Return the raw bytes of the multipart part whose `Content-Disposition` header contains `name="<field>"`. |
| [`extract_multipart_filename`](src/multipart.rs) | fn |  | pub | Return the `filename="…"` attribute of the first `Content-Disposition` header in `body` that carries one. |

</details>

<details>
<summary><code>store</code> (<code>src/store.rs</code>): 34 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`default`](src/store.rs) | trait impl method | `Default for StoreLimits` | trait |  |
| [`with_max_total_bytes`](src/store.rs) | method | `StoreLimits` | pub | Override `StoreLimits::max_total_bytes` with a builder-style setter so test code and CLI parsers can tune one cap without re-stating both. |
| [`with_max_package_bytes`](src/store.rs) | method | `StoreLimits` | pub | Override `StoreLimits::max_package_bytes`. |
| [`new`](src/store.rs) | async method | `PackageStore` | pub | Create a store rooted at `base_dir`, with `integrity_key` used for HMAC-SHA256 tagging of sidecar metadata. |
| [`package_path`](src/store.rs) | method | `PackageStore` | private | Path to the on-disk ZIP body for `hash`. |
| [`meta_path`](src/store.rs) | method | `PackageStore` | private | Path to the sidecar JSON for `hash`. |
| [`upload`](src/store.rs) | async method | `PackageStore` | pub | Upload a package body. |
| [`download`](src/store.rs) | async method | `PackageStore` | pub | Read a package body by hash, after verifying its sidecar integrity tag. |
| [`metadata`](src/store.rs) | async method | `PackageStore` | pub | Look up the metadata for a package without reading its body. |
| [`delete`](src/store.rs) | async method | `PackageStore` | pub | Delete a package and its sidecar. |
| [`list`](src/store.rs) | async method | `PackageStore` | pub | List every stored package's metadata, sorted by `upload_time` descending (newest first). |
| [`current_total_bytes`](src/store.rs) | async method | `PackageStore` | pub | Sum of every currently-stored package body in bytes. |
| [`limits`](src/store.rs) | method | `PackageStore` | pub | Clone of the configured `StoreLimits`. |
| [`hex_sha256`](src/store.rs) | fn |  | private | Lowercase hex SHA-256 of `data`. |
| [`is_valid_hex_hash`](src/store.rs) | fn |  | private | Validate that `s` is exactly 64 lowercase-hex characters. |
| [`canonical_tag_input`](src/store.rs) | fn |  | private | Build the canonical byte sequence that the HMAC tag covers. |
| [`hex_encode`](src/store.rs) | fn |  | private | Hex-encode a byte slice (lowercase). |
| [`hex_decode`](src/store.rs) | fn |  | private | Decode a lowercase-hex string to bytes. |
| [`decode_nibble`](src/store.rs) | fn |  | private |  |
| [`build_envelope`](src/store.rs) | fn |  | private | Build a `SidecarEnvelope` by computing the HMAC tag over the canonical metadata blob. |
| [`verify_envelope`](src/store.rs) | fn |  | private | Verify the HMAC tag inside a `SidecarEnvelope` against its metadata using constant-time comparison. |
| [`verify_sidecar`](src/store.rs) | fn |  | private | Verify a sidecar read from `{hash}.meta.json`: its tag, that it describes the package stored under `hash` (a valid sidecar copied onto another package's name carries the other hash), and that it names the only media type the store writes (the tag does not cover `mime_type`). |
| [`audit_refusal`](src/store.rs) | fn |  | private | Log and audit a download refused because the package failed an integrity check, and return the error. |
| [`write_atomically`](src/store.rs) | async fn |  | private | Write `bytes` to `path` through a temporary file, `fsync` and a rename, so a crash leaves the old file or the new one, never a truncated one. |
| [`write_atomically_blocking`](src/store.rs) | fn |  | private |  |
| [`read_body_blocking`](src/store.rs) | fn |  | private | Read the package body at `path` if it is a regular file of `size` bytes whose SHA-256 is `hash`; `None` if it is not. |
| [`read_regular_file_of_size`](src/store.rs) | fn |  | private | Read `path` if it is a regular file of exactly `size` bytes; `None` if it is a link, a FIFO or another special file, or another length. |
| [`open_no_follow_nonblocking`](src/store.rs) | fn |  | private | Open `path` read-only without following a link at the path and without blocking if it is a FIFO. (`cfg(unix)`) |
| [`open_no_follow_nonblocking`](src/store.rs) | fn |  | private | Elsewhere: check the path without following a link, then open it. (`cfg(not(unix))`) |
| [`body_matches`](src/store.rs) | async fn |  | private | Whether the body stored at `path` is a regular file holding exactly `data`, read as `read_regular_file_of_size` does. |
| [`remove_stale_temp_files`](src/store.rs) | async fn |  | private | Remove temporary files (`write_atomically`) older than `STALE_TEMP_AGE` from `dir`. |
| [`is_temp_file_name`](src/store.rs) | fn |  | private | Whether `name` is a temporary file from `write_atomically`: a 64-character hex hash, a `.`, and a `.tmp` ending. |
| [`read_envelope`](src/store.rs) | async fn |  | private | Read and JSON-parse a sidecar file. |
| [`compute_initial_total`](src/store.rs) | async fn |  | private | Walk the base directory at construction time and sum every verified sidecar's `size`. |

</details>
<!-- END GENERATED -->

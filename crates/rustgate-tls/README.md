# rustgate-tls

TLS / mTLS configuration, certificate handling, OCSP stapling, SPIFFE
workload identity, and TCP listeners.

## Role in the workspace

`rustgate-tls` owns the **cryptography boundary**: every TLS handshake,
every certificate verification, every CRL load, every OCSP fetch, every
SPIFFE SVID rotation. Extracted from `rustgate-transport` in #890 to
scope the cross-cutting `fips` / `post-quantum` / `ocsp` / `spiffe`
feature matrix to a single crate so security-sensitive code lives in
one auditable place.

`rustgate-transport` now focuses on routing, session management,
codecs, store-and-forward, throttling, ACL, and UDP — purely
post-handshake concerns. **Anything that touches an X.509 cert, a
private key, an OCSP responder, or a Workload API SVID lives here.**

## Public API surface

### Configuration + setup

- `TlsConfig` / `TlsConfigBuilder` — assemble the rustls
  `ServerConfig` with mTLS, CRL, hot-reload, and OCSP options
- `TlsMinVersion` — `1.2` / `1.3` enum (CNSA 2.0 paths require `1.3`)
- `install_provider_with_kx_groups` — install the rustls
  `CryptoProvider` with a per-deployment key-exchange-group preference
- `install_fips_provider` (feature `fips`) — install the FIPS 140-3
  aws-lc-rs provider
- `install_pq_provider` (feature `post-quantum`) — install the
  X25519MLKEM768 hybrid PQ provider

### Listeners

- `TlsListener` — accepts mTLS connections, runs the handshake, calls
  back with `(stream, identity)` on success
- `DEFAULT_MAX_HANDSHAKES` — bound on concurrent handshakes (default
  256)
- `OnHandshakeError = Arc<dyn Fn(SocketAddr, &str) + Send + Sync>` —
  workspace-standard `On*` callback for handshake failure reporting
- `PlaintextListener` / `PlaintextIdentityConfig` /
  `PlaintextSession` — unauthenticated TCP/UDP listeners for trusted-
  network bridges (CoT relays, UDP multicast ingress)

### Identity extraction

- `extract_identity(cert)` — pulls `Identity { cn, groups, fingerprint, tenant, spiffe_id, attributes }` from an X.509 certificate
- `ExpectedKeyUsage` — the key-usage extension policy applied to client certs
- `validate_key_usage(cert, expected)` — enforce the policy on accepted certs

### Hot-reload

- `CertReloader` — file-system-watcher-driven atomic cert swap
  (matches the polling-and-hash pattern used by
  `rustgate-admin::AclReloader` and `rustgate-server::AuthzReloader`)

### Verifier

- `DynamicCertVerifier` — wraps a `rustls::WebPkiClientVerifier` with
  hot-swappable root store; CRL hot-reload triggers a verifier rebuild
- `RootStoreProvider` — pluggable source of the trust anchors

### Session

- `AuthenticatedSession` — wraps a server-side mTLS stream with the
  identity extracted at handshake; consumers reach for `SessionReader`
  / `SessionWriter` for I/O
- `SessionReader` / `SessionWriter` — split-direction halves for
  per-direction backpressure

### OCSP (feature `ocsp`)

- `ClientOcspVerifier` — Tier-1 fail-open OCSP for client certificates
  via the workspace's `WebPkiClientVerifier` wrapper
- `OcspStaplerFetcher` — server-side stapling via the `ocsp-stapler`
  crate
- `OcspFetcher` / `FetchFuture` — pluggable fetcher trait for tests

### SPIFFE (feature `spiffe`)

- `SpiffeIdentity` (re-exported under the `spiffe` module) — workload-
  identity wrapper that drives `CertReloader` on SVID rotation events
  from the SPIFFE Workload API

## Feature flags

| Feature | Description |
|---|---|
| `fips` | Uses the AWS-LC FIPS module (`rustls/fips`). Requires Go + cmake. |
| `post-quantum`, `mldsa-certs` | No effect; kept so existing feature lists still build. Hybrid PQ key exchange and ML-DSA verification are on in every build (ADR 0037). |
| `ocsp` | OCSP stapling (server) + client-side OCSP verification via the `ocsp-stapler` crate. Adds a background fetcher task. |
| `spiffe` | SPIFFE Workload API integration via the `spiffe` crate. Subscribes to SVID rotation events and feeds them through `CertReloader`. |

`fips` and `post-quantum` both pull in `aws-lc-rs` — they are
**mutually exclusive in their stable provider variants** today.
`post-quantum` uses aws-lc-rs's `unstable` module which is gated as
`not(feature = "fips")` upstream
([aws-lc-rs #964](https://github.com/aws/aws-lc-rs/issues/964) — the
critical-path blocker for full CNSA 2.0 in rustgate).

## Topology / deployment notes

### Hot-reload triggers

- **Certificate file change** (`CertReloader` polling tick) → new
  rustls `ServerConfig` constructed → atomic `ArcSwap::store`
- **CRL file change** → verifier rebuild via `DynamicCertVerifier`
  (the verifier's root store is hot-swapped; existing connections
  keep their already-verified identity)
- **SPIFFE SVID rotation** (`spiffe` feature) → Workload API event
  triggers a synthetic cert-reload tick

All three paths are lock-free on the read path
([ADR 0003](../../docs/adr/0003-arcswap-hot-reload.md)
`ArcSwap<Option<T>>`).

### Listener tactical-socket hardening

`TlsListener` calls `rustgate_core::net::configure_tactical_socket` on
every accepted TCP stream before TLS negotiation
([ADR 0013](../../docs/adr/0013-tactical-tcp-socket-hardening.md)) —
TCP keepalive (idle=30s, interval=10s) + `TCP_NODELAY` to keep dead
NAT middleboxes from hanging connection slots and to avoid the
~40 ms Nagle + DELACK stall on tactical traffic.

### Connection limits

`DEFAULT_MAX_HANDSHAKES = 256` bounds the in-flight handshake count
behind a semaphore. Misbehaving clients that connect-and-never-finish
the TLS handshake can't exhaust file descriptors past this cap.

### Where this crate does NOT go

- **Routing** — handled by `rustgate-router` (post-handshake)
- **Codecs / framing** — handled by `rustgate-transport`
- **Federation** — `rustgate-federation` uses `rustgate-tls`'s
  config but owns the peer-mTLS lifecycle separately
- **Enrollment / cert issuance** — `rustgate-enrollment` owns CSR
  signing and PKCS#12 issuance; `rustgate-tls` is decode-only

## Testing

Inline unit tests cover the per-module contracts. Smoke-level
integration coverage lives in `tests/handshake_smoke.rs` — exercises
an end-to-end mTLS handshake against a `TestCa`-issued client + server
cert, verifies the identity extraction recovers the cert's CN and OUs,
and confirms the listener rejects revoked certs.

Full OCSP / SPIFFE / hot-reload integration coverage is out of scope
for the smoke layer; see the integration tests in
`rustgate-transport` and `rustgate-federation` for those flows in
their natural context.

<!-- BEGIN GENERATED by `cargo xtask sync` from Cargo.toml. Do not edit this block. -->
## Place in the workspace

**Group:** Foundation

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
  c_rustgate_2d_tls["rustgate-tls"]
  c_rustgate_2d_admin["rustgate-admin"] --> c_rustgate_2d_tls
  c_rustgate_2d_enrollment["rustgate-enrollment"] --> c_rustgate_2d_tls
  c_rustgate_2d_federation["rustgate-federation"] --> c_rustgate_2d_tls
  c_rustgate_2d_mqtt["rustgate-mqtt"] --> c_rustgate_2d_tls
  c_rustgate_2d_server["rustgate-server"] --> c_rustgate_2d_tls
  c_rustgate_2d_websocket["rustgate-websocket"] --> c_rustgate_2d_tls
  c_rustgate_2d_tls --> c_rustgate_2d_core["rustgate-core"]
  class c_rustgate_2d_admin,c_rustgate_2d_server ops
  class c_rustgate_2d_enrollment,c_rustgate_2d_federation,c_rustgate_2d_mqtt,c_rustgate_2d_websocket transports
  class c_rustgate_2d_core,c_rustgate_2d_tls foundation
  class c_rustgate_2d_tls focus
  click c_rustgate_2d_admin href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-admin/README.md" "Open the rustgate-admin README"
  click c_rustgate_2d_core href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-core/README.md" "Open the rustgate-core README"
  click c_rustgate_2d_enrollment href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-enrollment/README.md" "Open the rustgate-enrollment README"
  click c_rustgate_2d_federation href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-federation/README.md" "Open the rustgate-federation README"
  click c_rustgate_2d_mqtt href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-mqtt/README.md" "Open the rustgate-mqtt README"
  click c_rustgate_2d_server href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-server/README.md" "Open the rustgate-server README"
  click c_rustgate_2d_websocket href "https://github.com/rchiofalo/rustgate/blob/main/crates/rustgate-websocket/README.md" "Open the rustgate-websocket README"
  linkStyle default stroke:#8a939b,stroke-width:1px
```

Solid arrows: one crate uses another (from `Cargo.toml`). Dashed arrows: an optional dependency, enabled by a feature. Dev-dependencies are not shown. Click a crate to open its README. The whole workspace is drawn in the [top-level README](../../README.md#architecture).

**Depends on:** [`rustgate-core`](../rustgate-core/README.md)

**Used by:** [`rustgate-admin`](../rustgate-admin/README.md), [`rustgate-enrollment`](../rustgate-enrollment/README.md), [`rustgate-federation`](../rustgate-federation/README.md), [`rustgate-mqtt`](../rustgate-mqtt/README.md), [`rustgate-server`](../rustgate-server/README.md), [`rustgate-websocket`](../rustgate-websocket/README.md)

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
  c_m_20_lib_20_["rustgate-tls"]
  c_m_20_lib_20_cert__reloader["cert_reloader"]
  c_m_20_lib_20_config["config"]
  c_m_20_lib_20_crl__store["crl_store"]
  c_m_20_lib_20_extract["extract"]
  c_m_20_lib_20_listener["listener"]
  c_m_20_lib_20_pem["pem"]
  c_m_20_lib_20_plaintext["plaintext"]
  c_m_20_lib_20_policy["policy"]
  c_m_20_lib_20_session["session"]
  c_m_20_lib_20_verifier["verifier"]
  c_m_20_lib_20_client__ocsp["client_ocsp<br/>cfg(feature = #quot;ocsp#quot;)"]
  c_m_20_lib_20_ocsp["ocsp<br/>cfg(feature = #quot;ocsp#quot;)"]
  c_m_20_lib_20_spiffe["spiffe<br/>cfg(feature = #quot;spiffe#quot;)"]
  c_m_20_lib_20_ --> c_m_20_lib_20_cert__reloader
  c_m_20_lib_20_ --> c_m_20_lib_20_config
  c_m_20_lib_20_ --> c_m_20_lib_20_crl__store
  c_m_20_lib_20_ --> c_m_20_lib_20_extract
  c_m_20_lib_20_ --> c_m_20_lib_20_listener
  c_m_20_lib_20_ --> c_m_20_lib_20_pem
  c_m_20_lib_20_ --> c_m_20_lib_20_plaintext
  c_m_20_lib_20_ --> c_m_20_lib_20_policy
  c_m_20_lib_20_ --> c_m_20_lib_20_session
  c_m_20_lib_20_ --> c_m_20_lib_20_verifier
  c_m_20_lib_20_ --> c_m_20_lib_20_client__ocsp
  c_m_20_lib_20_ --> c_m_20_lib_20_ocsp
  c_m_20_lib_20_ --> c_m_20_lib_20_spiffe
  c_m_20_lib_20_ -.-> c_m_20_lib_20_cert__reloader
  c_m_20_lib_20_ -.-> c_m_20_lib_20_client__ocsp
  c_m_20_lib_20_ -.-> c_m_20_lib_20_config
  c_m_20_lib_20_ -.-> c_m_20_lib_20_crl__store
  c_m_20_lib_20_ -.-> c_m_20_lib_20_extract
  c_m_20_lib_20_ -.-> c_m_20_lib_20_listener
  c_m_20_lib_20_ -.-> c_m_20_lib_20_plaintext
  c_m_20_lib_20_ -.-> c_m_20_lib_20_session
  c_m_20_lib_20_ -.-> c_m_20_lib_20_spiffe
  c_m_20_lib_20_ -.-> c_m_20_lib_20_verifier
  c_m_20_lib_20_cert__reloader -.-> c_m_20_lib_20_pem
  c_m_20_lib_20_cert__reloader -.-> c_m_20_lib_20_policy
  c_m_20_lib_20_config -.-> c_m_20_lib_20_crl__store
  c_m_20_lib_20_config -.-> c_m_20_lib_20_pem
  c_m_20_lib_20_config -.-> c_m_20_lib_20_verifier
  c_m_20_lib_20_listener -.-> c_m_20_lib_20_config
  c_m_20_lib_20_listener -.-> c_m_20_lib_20_extract
  c_m_20_lib_20_listener -.-> c_m_20_lib_20_policy
  c_m_20_lib_20_listener -.-> c_m_20_lib_20_session
  c_m_20_lib_20_policy -.-> c_m_20_lib_20_config
  c_m_20_lib_20_spiffe -.-> c_m_20_lib_20_cert__reloader
  class c_m_20_lib_20_,c_m_20_lib_20_cert__reloader,c_m_20_lib_20_config,c_m_20_lib_20_crl__store,c_m_20_lib_20_extract,c_m_20_lib_20_listener,c_m_20_lib_20_pem,c_m_20_lib_20_plaintext,c_m_20_lib_20_policy,c_m_20_lib_20_session,c_m_20_lib_20_verifier,c_m_20_lib_20_client__ocsp,c_m_20_lib_20_ocsp,c_m_20_lib_20_spiffe foundation
  class c_m_20_lib_20_client__ocsp,c_m_20_lib_20_ocsp,c_m_20_lib_20_spiffe gated
  linkStyle default stroke:#8a939b,stroke-width:1px
```

Solid arrows: a module and the modules inside it. Dashed arrows: one module uses another. A dashed border marks a module behind a `cfg` gate. Read from the source.

### Functions

204 functions in 14 modules. Every function outside test code is listed: free functions, methods, trait methods, trait impl methods, `extern` functions, functions nested in other functions or in `const` blocks, and functions written inside a `macro_rules!` body in this crate. Code that a build script or another crate's macro generates is not, since only this crate's source files are read. Each name links to its source file.

<details>
<summary><code>crate root</code> (<code>src/lib.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>cert_reloader</code> (<code>src/cert_reloader.rs</code>): 13 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`new`](src/cert_reloader.rs) | method | `CertReloader` | pub | Load the initial certificate and key, returning a reloader ready for use. |
| [`from_der`](src/cert_reloader.rs) | method | `CertReloader` | pub | Construct a reloader from an initial in-memory certificate chain and private key (both DER-encoded). |
| [`certified_key`](src/cert_reloader.rs) | method | `CertReloader` | pub | Return a clone of the current `CertifiedKey` handle. |
| [`reload`](src/cert_reloader.rs) | method | `CertReloader` | pub | Re-read the certificate and key files. |
| [`spawn_watcher`](src/cert_reloader.rs) | method | `CertReloader` | pub | Spawn a background task that polls the certificate files at the given interval and reloads when changes are detected. |
| [`build_certified_key`](src/cert_reloader.rs) | method | `CertReloader` | private | Build a `CertifiedKey` from raw PEM file bytes. |
| [`load_signing_key`](src/cert_reloader.rs) | method | `CertReloader` | private | Convert a `PrivateKeyDer` into a rustls `rustls::sign::SigningKey` using the active crypto provider. |
| [`compute_hash`](src/cert_reloader.rs) | method | `CertReloader` | private | SHA-256 digest of the concatenated cert and key bytes. |
| [`extract_serial`](src/cert_reloader.rs) | method | `CertReloader` | private | Best-effort extraction of the certificate serial number for audit logging. |
| [`update_from_der`](src/cert_reloader.rs) | method | `CertReloader` | pub | Atomically swap the active `CertifiedKey` from an in-memory certificate chain and private key supplied as DER bytes. |
| [`resolve`](src/cert_reloader.rs) | trait impl method | `ResolvesServerCert for CertReloader` | trait |  |
| [`fmt`](src/cert_reloader.rs) | trait impl method | `Debug for CertReloader` | trait |  |
| [`checked_certified_key`](src/cert_reloader.rs) | fn |  | private | Pair a chain with its signing key, rejecting a key that does not belong to the leaf certificate. |

</details>

<details>
<summary><code>config</code> (<code>src/config.rs</code>): 25 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`from_str_version`](src/config.rs) | method | `TlsMinVersion` | pub | Parse a version string into a `TlsMinVersion`. |
| [`protocol_versions`](src/config.rs) | method | `TlsMinVersion` | private | Return the `rustls` protocol versions matching this minimum. |
| [`from_pem`](src/config.rs) | method | `TlsConfig` | pub | Builds a TLS configuration from the server certificate chain, its private key and the client CA bundle. |
| [`with_crl_warn_stale`](src/config.rs) | method | `TlsConfig` | pub | Control whether stale CRL warnings are emitted. |
| [`with_crls`](src/config.rs) | method | `TlsConfig` | pub | Load Certificate Revocation Lists from PEM data. |
| [`with_tls_min_version`](src/config.rs) | method | `TlsConfig` | pub | Set the minimum TLS protocol version. |
| [`build_server_config`](src/config.rs) | method | `TlsConfig` | pub | Builds a `rustls::ServerConfig` that requires client certificates checked against the CA store and CRLs. |
| [`build_server_config_with_verifier`](src/config.rs) | method | `TlsConfig` | pub | Build a `rustls::ServerConfig` using a custom client certificate verifier. |
| [`build_default_verifier`](src/config.rs) | method | `TlsConfig` | pub | Build the default `WebPkiClientVerifier` from the configured CA store and CRLs. |
| [`build_dynamic_crl_verifier`](src/config.rs) | method | `TlsConfig` | pub | Build a hot-swappable client-cert verifier backed by `crl_store`. |
| [`build_dynamic_crl_verifier_with_gate`](src/config.rs) | method | `TlsConfig` | pub | Like `build_dynamic_crl_verifier`, but attaches the opt-in fail-closed staleness gate (`crate::FailClosedGate`). |
| [`build_reloadable_server_config`](src/config.rs) | method | `TlsConfig` | pub | Build a `rustls::ServerConfig` using a custom client certificate verifier and a dynamic certificate resolver. |
| [`server_config_builder`](src/config.rs) | method | `TlsConfig` | private | A server config builder on the process-default crypto provider, offering the protocol versions `--tls-min-version` allows. |
| [`client_ca_store`](src/config.rs) | method | `TlsConfig` | pub | Get a reference to the client CA root store. |
| [`validate_crl_file`](src/config.rs) | method | `TlsConfig` | pub | Re-read and validate a CRL PEM file from disk. |
| [`crls`](src/config.rs) | method | `TlsConfig` | pub | Get a clone of the loaded CRLs. |
| [`crl_max_age_seconds`](src/config.rs) | method | `TlsConfig` | pub | Return the age in seconds of the oldest loaded CRL. |
| [`crl_max_age_seconds`](src/config.rs) | fn |  | pub | Return the age in seconds of the "stalest" loaded CRL — the largest elapsed time since any CRL's `thisUpdate` field. |
| [`check_crl_freshness`](src/config.rs) | fn |  | pub | Check freshness of loaded CRLs by examining the `nextUpdate` field. |
| [`install_fips_provider`](src/config.rs) | fn |  | pub | Install the FIPS 140-3 crypto provider (aws-lc-rs in FIPS mode). (`cfg(feature = "fips")`) |
| [`is_fips_provider_active`](src/config.rs) | fn |  | pub | Returns `true` if the FIPS crypto provider is the active default. |
| [`install_default_provider`](src/config.rs) | fn |  | pub | Install rustgate's default crypto provider: aws-lc-rs, offering hybrid post-quantum key exchange (X25519MLKEM768) first with classical fallback, and verifying ML-DSA certificate signatures (ADR 0037). |
| [`provider_with_kx_groups`](src/config.rs) | fn |  | pub | Build (but do not install) the aws-lc-rs provider with a custom key-exchange group preference order — for example `X25519` alone, to keep handshakes classical on bandwidth-constrained links. |
| [`parse_kx_groups`](src/config.rs) | fn |  | pub(crate) | Parse a comma-separated list of key exchange group names into rustls `SupportedKxGroup` references. |
| [`is_pq_provider_active`](src/config.rs) | fn |  | pub | Returns `true` if the installed crypto provider supports post-quantum key exchange groups (specifically `X25519MLKEM768`). |

</details>

<details>
<summary><code>crl_store</code> (<code>src/crl_store.rs</code>): 13 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`from_path`](src/crl_store.rs) | method | `CrlStore` | pub | Load the CRL file at `path` and build the initial store (generation 1). |
| [`reload`](src/crl_store.rs) | method | `CrlStore` | pub | Re-read the CRL file and swap it in if the bytes changed. |
| [`snapshot`](src/crl_store.rs) | method | `CrlStore` | pub | Cheap snapshot for the verifier's rebuild path: the current generation and a refcount-bumped handle to the immutable CRL list. |
| [`revoked_set`](src/crl_store.rs) | method | `CrlStore` | pub | The revoked `(issuer, serial)` set of the current generation. |
| [`health`](src/crl_store.rs) | method | `CrlStore` | pub | Current freshness summary (cloned). |
| [`reevaluate_health`](src/crl_store.rs) | method | `CrlStore` | pub | Re-evaluate freshness of the *currently loaded* CRL set against the wall clock and refresh the cached `CrlHealth`, returning it. |
| [`generation`](src/crl_store.rs) | method | `CrlStore` | pub | Current generation counter (test/diagnostic accessor). |
| [`spawn_watcher`](src/crl_store.rs) | method | `CrlStore` | pub | Spawn a background task that re-reads the CRL file every `interval`. |
| [`spawn_watcher_with_observer`](src/crl_store.rs) | method | `CrlStore` | pub | Like `spawn_watcher`, but invokes `observer` with the current `CrlHealth` on **every** tick — after a reload attempt and *including* ticks where the file bytes were unchanged. |
| [`read_crl_file`](src/crl_store.rs) | fn |  | private | Read the CRL file. |
| [`parse_and_summarize`](src/crl_store.rs) | fn |  | private | Parse a PEM CRL bundle into DER, reject an empty set, and summarize freshness. |
| [`revoked_set`](src/crl_store.rs) | fn |  | private | Collect every revoked `(issuer CN, serial)` pair across `crls`. |
| [`summarize_health`](src/crl_store.rs) | fn |  | private | Compute the all-stale freshness summary by parsing each CRL's `nextUpdate`. |

</details>

<details>
<summary><code>extract</code> (<code>src/extract.rs</code>): 18 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`extract_identity_with_chain`](src/extract.rs) | fn |  | pub | Extract identity from a presented chain: the leaf (`extract_identity`) plus, once `enable_chain_revocation_keys` has been called, the `(issuer, serial)` revocation key of every CA certificate that is on some issuer path from the leaf, so the revocation sweep can evict sessions whose intermediate is revoked (ADR 0025). |
| [`enable_chain_revocation_keys`](src/extract.rs) | fn |  | pub | Make `extract_identity_with_chain` record the issuer-path revocation keys (and enforce its chain-size limits). |
| [`identity_with_chain_keys`](src/extract.rs) | fn |  | pub(crate) | `extract_identity_with_chain` with chain revocation keys always on. |
| [`issuer_path_keys`](src/extract.rs) | fn |  | private | Breadth-first search up from the leaf through the presented certificates. |
| [`signed_by`](src/extract.rs) | fn |  | private | Whether `issuer`'s key verifies `child`'s signature, trying the installed provider's algorithms that match both the signature and key algorithm. |
| [`oid_tlv`](src/extract.rs) | fn |  | private | DER encoding of an OID (tag, length, value), the prefix of an AlgorithmIdentifier's contents. |
| [`first_issuer_cn`](src/extract.rs) | fn |  | private | The first issuer CN that is a plain string type. |
| [`extract_identity`](src/extract.rs) | fn |  | pub | Extract identity from an X.509 certificate. |
| [`extract_attributes`](src/extract.rs) | fn |  | private | Extract ABAC attributes and (optionally) a SPIFFE ID from a parsed cert. |
| [`attr_byte_cost`](src/extract.rs) | fn |  | private | Estimate the heap footprint of an attribute value for budget accounting. |
| [`current_bag_bytes`](src/extract.rs) | fn |  | private | Sum the byte cost of an attribute map. |
| [`insert_if_within_budget`](src/extract.rs) | fn |  | private | Insert an attribute iff it fits within `MAX_ATTR_BAG_BYTES`. |
| [`canonicalize_spiffe_id`](src/extract.rs) | fn |  | private | Canonicalize a SPIFFE ID per the SPIFFE ID spec. |
| [`first_subject_attr`](src/extract.rs) | fn |  | private |  |
| [`extract_cn`](src/extract.rs) | fn |  | private | Extract the Common Name (CN) from the certificate's subject. |
| [`extract_groups`](src/extract.rs) | fn |  | private | Extract `groups` from the cert's OU fields. |
| [`validate_key_usage`](src/extract.rs) | fn |  | pub | Validate that the certificate contains the expected Extended Key Usage extension. |
| [`compute_fingerprint`](src/extract.rs) | fn |  | private |  |

</details>

<details>
<summary><code>listener</code> (<code>src/listener.rs</code>): 18 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`source_key`](src/listener.rs) | fn |  | private | The address handshakes are counted against. |
| [`try_reserve`](src/listener.rs) | method | `PerSourceHandshakes` | private | Count one more handshake for `source`. |
| [`drop`](src/listener.rs) | trait impl method | `Drop for SourceSlot` | trait |  |
| [`accept_with_permit`](src/listener.rs) | async fn |  | pub | Wait for a permit from `slots`, then for the next TCP connection on `listener`. |
| [`fmt`](src/listener.rs) | trait impl method | `Debug for TlsListener` | trait |  |
| [`bind`](src/listener.rs) | async method | `TlsListener` | pub | Bind a TLS listener with the default handshake concurrency limit. |
| [`bind_with_handshake_limit`](src/listener.rs) | async method | `TlsListener` | pub | Bind a TLS listener with a configurable handshake concurrency limit. |
| [`bind_with_server_config`](src/listener.rs) | async method | `TlsListener` | pub | Bind a TLS listener with a pre-built `ServerConfig`. |
| [`set_handshake_timeout`](src/listener.rs) | method | `TlsListener` | pub | Set how long a TLS handshake may take before the connection is dropped and reported as a handshake failure. |
| [`set_max_handshakes_per_ip`](src/listener.rs) | method | `TlsListener` | pub | Set the most TLS handshakes one source may have in progress once the listener runs short of handshake slots; `0` removes the limit. |
| [`set_on_handshake_refused`](src/listener.rs) | method | `TlsListener` | pub | Register a callback invoked when a connection is refused before its handshake by the per-source limit. |
| [`set_on_handshake_error`](src/listener.rs) | method | `TlsListener` | pub | Register a callback invoked whenever a TLS handshake fails. |
| [`set_on_handshake_duration`](src/listener.rs) | method | `TlsListener` | pub | Register a callback invoked after every handshake attempt with the measured duration and an outcome label (`"success"` / `"failure"`). |
| [`local_addr`](src/listener.rs) | method | `TlsListener` | pub | Returns the local address the listener is bound to, including an OS-assigned port. |
| [`accept`](src/listener.rs) | async method | `TlsListener` | pub | Accept a new mTLS connection. |
| [`next_connection`](src/listener.rs) | async method | `TlsListener` | private | Wait for a free handshake slot, then for the next TCP connection. |
| [`handshake`](src/listener.rs) | method | `TlsListener` | private | Run one connection's TLS handshake and identity extraction, holding `permit` and `source_slot` until the handshake ends. |
| [`extract_client_identity`](src/listener.rs) | method | `TlsListener` | private |  |

</details>

<details>
<summary><code>pem</code> (<code>src/pem.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>plaintext</code> (<code>src/plaintext.rs</code>): 8 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`default`](src/plaintext.rs) | trait impl method | `Default for PlaintextIdentityConfig` | trait |  |
| [`identity`](src/plaintext.rs) | method | `PlaintextSession` | pub | Returns the synthetic identity assigned to this plaintext connection. |
| [`peer_addr`](src/plaintext.rs) | method | `PlaintextSession` | pub | Returns the remote address of the connected client. |
| [`into_split`](src/plaintext.rs) | method | `PlaintextSession` | pub | Split into a standard tokio read/write pair. |
| [`fmt`](src/plaintext.rs) | trait impl method | `Debug for PlaintextListener` | trait |  |
| [`bind`](src/plaintext.rs) | async method | `PlaintextListener` | pub | Bind to the given address. |
| [`local_addr`](src/plaintext.rs) | method | `PlaintextListener` | pub | Returns the local address the listener is bound to, including an OS-assigned port. |
| [`accept`](src/plaintext.rs) | async method | `PlaintextListener` | pub | Accept a new plaintext TCP connection. |

</details>

<details>
<summary><code>policy</code> (<code>src/policy.rs</code>): 46 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`as_str`](src/policy.rs) | const method | `CryptoProfile` | pub | The CLI and config spelling. |
| [`is_post_quantum_only`](src/policy.rs) | const method | `CryptoProfile` | pub | Whether every TLS connection must use post-quantum key exchange and ML-DSA certificates. |
| [`reports_classical_fallback`](src/policy.rs) | const method | `CryptoProfile` | pub | Whether a handshake that falls back to classical cryptography is logged and audited. |
| [`fmt`](src/policy.rs) | trait impl method | `Display for CryptoProfile` | trait |  |
| [`from_str`](src/policy.rs) | trait impl method | `FromStr for CryptoProfile` | trait |  |
| [`as_str`](src/policy.rs) | const method | `SignatureFamily` | pub | The CLI and config spelling. |
| [`is_post_quantum`](src/policy.rs) | const method | `SignatureFamily` | pub | Whether this is a post-quantum (ML-DSA) family. |
| [`of_key`](src/policy.rs) | method | `SignatureFamily` | private | The family of a public key, from its SPKI `AlgorithmIdentifier`. |
| [`of_certificate`](src/policy.rs) | method | `SignatureFamily` | pub | The family of a certificate's public key, or `None` for a key type rustgate does not recognise. |
| [`of_signature_algorithm`](src/policy.rs) | method | `SignatureFamily` | private | A name for a certificate signature algorithm, and the families whose keys produce it. |
| [`of_parsed_key`](src/policy.rs) | method | `SignatureFamily` | private |  |
| [`from_str`](src/policy.rs) | trait impl method | `FromStr for SignatureFamily` | trait |  |
| [`is_post_quantum_group`](src/policy.rs) | fn |  | pub | Whether a key-exchange group is post-quantum (pure ML-KEM or a hybrid). |
| [`resolve`](src/policy.rs) | method | `CryptoPolicy` | pub | Resolve `profile` with the operator's `choices`. |
| [`profile`](src/policy.rs) | const method | `CryptoPolicy` | pub | The profile this policy was resolved from. |
| [`min_version`](src/policy.rs) | const method | `CryptoPolicy` | pub | The minimum TLS version. |
| [`signature_families`](src/policy.rs) | method | `CryptoPolicy` | pub | The certificate signature families the policy accepts. |
| [`allows_every_signature_family`](src/policy.rs) | method | `CryptoPolicy` | private | Whether the policy accepts every signature family (no restriction). |
| [`provider`](src/policy.rs) | method | `CryptoPolicy` | pub | The rustls provider that enforces this policy. |
| [`check_own_chain`](src/policy.rs) | method | `CryptoPolicy` | pub | Check a certificate chain this process presents (a server certificate, or a client certificate for an outbound connection), so rustgate never authenticates itself with something the profile rules out. |
| [`check_issuer_key`](src/policy.rs) | method | `CryptoPolicy` | pub | Check a CA whose key signs what this process accepts (certificates it issues, data packages it verifies): its key must be of an allowed family, or those signatures use an algorithm the profile refuses. |
| [`parse_and_check_key`](src/policy.rs) | method | `CryptoPolicy` | private | Parse `der` and require its key to be of an allowed family. |
| [`check_trust_anchors`](src/policy.rs) | method | `CryptoPolicy` | pub | Check that a trust store can verify anything under the policy: at least one anchor must have an allowed key, since an anchor with any other key can only verify signatures the policy rejects. |
| [`kx_group_names`](src/policy.rs) | method | `CryptoPolicy` | pub | Key-exchange group names, in preference order. |
| [`tls_version_names`](src/policy.rs) | method | `CryptoPolicy` | pub | TLS versions the policy can actually negotiate. |
| [`cipher_suite_names`](src/policy.rs) | method | `CryptoPolicy` | pub | Cipher suite names. |
| [`signature_family_names`](src/policy.rs) | method | `CryptoPolicy` | pub | Signature family names. |
| [`activate`](src/policy.rs) | fn |  | pub | Install `policy`'s provider as the process-default rustls provider and record it as the active policy. |
| [`active`](src/policy.rs) | fn |  | pub | The active policy, if `activate` has run. |
| [`admit`](src/policy.rs) | method | `FallbackLimiter` | private | `Some(n)` to report now, `n` being how many reports of this kind were suppressed since the last one; `None` to suppress. |
| [`observe_handshake`](src/policy.rs) | fn |  | pub | Report a completed handshake under the active policy. |
| [`negotiable_tls_versions`](src/policy.rs) | fn |  | pub | The TLS versions `provider` can negotiate, oldest first. |
| [`versions_for`](src/policy.rs) | fn |  | private |  |
| [`allowed_kx_groups`](src/policy.rs) | fn |  | private | Groups each profile allows. |
| [`pq_only_groups`](src/policy.rs) | fn |  | private | Post-quantum groups, hybrid first. |
| [`default_kx_groups`](src/policy.rs) | fn |  | private | Default group order for each profile. |
| [`suite_allowed`](src/policy.rs) | fn |  | private | Whether a cipher suite is within a profile. |
| [`allowed_signature_families`](src/policy.rs) | fn |  | private | Signature families each profile allows. |
| [`parse_cipher_suites`](src/policy.rs) | fn |  | private |  |
| [`not_allowed`](src/policy.rs) | fn |  | private |  |
| [`group_name`](src/policy.rs) | fn |  | private |  |
| [`suite_name`](src/policy.rs) | fn |  | private |  |
| [`names`](src/policy.rs) | fn |  | private |  |
| [`allows_every_signature_family`](src/policy.rs) | fn |  | private |  |
| [`verification_algorithms`](src/policy.rs) | fn |  | private | Restrict `base` to `families`: certificate chain signatures (`all`) and TLS `CertificateVerify` schemes (`mapping`). |
| [`leak`](src/policy.rs) | fn |  | private | rustls takes `'static` slices for signature algorithms. |

</details>

<details>
<summary><code>session</code> (<code>src/session.rs</code>): 15 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`new`](src/session.rs) | method | `AuthenticatedSession` | pub(crate) |  |
| [`identity`](src/session.rs) | method | `AuthenticatedSession` | pub | Returns the identity extracted from the client certificate. |
| [`identity_arc`](src/session.rs) | method | `AuthenticatedSession` | pub | Returns a shared handle to the client identity without cloning the identity itself. |
| [`peer_addr`](src/session.rs) | method | `AuthenticatedSession` | pub | Returns the remote address of the connected client. |
| [`split`](src/session.rs) | method | `AuthenticatedSession` | pub | Splits the session into independent read and write halves that share the client identity. |
| [`poll_read`](src/session.rs) | trait impl method | `AsyncRead for AuthenticatedSession` | trait |  |
| [`poll_write`](src/session.rs) | trait impl method | `AsyncWrite for AuthenticatedSession` | trait |  |
| [`poll_flush`](src/session.rs) | trait impl method | `AsyncWrite for AuthenticatedSession` | trait |  |
| [`poll_shutdown`](src/session.rs) | trait impl method | `AsyncWrite for AuthenticatedSession` | trait |  |
| [`identity`](src/session.rs) | method | `SessionReader` | pub | Returns the identity of the client this read half belongs to. |
| [`poll_read`](src/session.rs) | trait impl method | `AsyncRead for SessionReader` | trait |  |
| [`identity`](src/session.rs) | method | `SessionWriter` | pub | Returns the identity of the client this write half belongs to. |
| [`poll_write`](src/session.rs) | trait impl method | `AsyncWrite for SessionWriter` | trait |  |
| [`poll_flush`](src/session.rs) | trait impl method | `AsyncWrite for SessionWriter` | trait |  |
| [`poll_shutdown`](src/session.rs) | trait impl method | `AsyncWrite for SessionWriter` | trait |  |

</details>

<details>
<summary><code>verifier</code> (<code>src/verifier.rs</code>): 20 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`now`](src/verifier.rs) | trait method | `trait GraceClock` | pub | Current monotonic instant. |
| [`now`](src/verifier.rs) | trait impl method | `GraceClock for SystemClock` | trait |  |
| [`fmt`](src/verifier.rs) | trait impl method | `Debug for FailClosedGate` | trait |  |
| [`new`](src/verifier.rs) | method | `FailClosedGate` | pub | Build a gate with the given grace window using the real system clock. |
| [`with_clock`](src/verifier.rs) | method | `FailClosedGate` | pub | Build a gate with an injected clock (test seam). |
| [`is_engaged`](src/verifier.rs) | method | `FailClosedGate` | pub | Hot-path read: is the gate currently rejecting all handshakes? |
| [`observe`](src/verifier.rs) | method | `FailClosedGate` | pub | Observe the latest CRL freshness. |
| [`clear`](src/verifier.rs) | method | `FailClosedGate` | pub | Release the gate and reset the staleness window. |
| [`new`](src/verifier.rs) | method | `DynamicCertVerifier` | pub | Create a new dynamic verifier. |
| [`with_crl_provider`](src/verifier.rs) | method | `DynamicCertVerifier` | pub | Like `new`, but the CRL set is pulled from a generation-counted `CrlProvider` (e.g. a hot-reloadable `crate::CrlStore`) instead of being frozen at construction. |
| [`with_crl_provider_and_gate`](src/verifier.rs) | method | `DynamicCertVerifier` | pub | Like `with_crl_provider`, but also attaches an opt-in `FailClosedGate`. |
| [`fail_closed_gate`](src/verifier.rs) | method | `DynamicCertVerifier` | pub | The attached fail-closed gate, if any. |
| [`build_verifier`](src/verifier.rs) | method | `DynamicCertVerifier` | private | Build a `WebPkiClientVerifier` from the given root store and CRLs. |
| [`current_verifier`](src/verifier.rs) | method | `DynamicCertVerifier` | private | Get the current inner verifier, rebuilding if the root-store **or** the CRL generation changed since the last build. |
| [`fmt`](src/verifier.rs) | trait impl method | `Debug for DynamicCertVerifier` | trait |  |
| [`root_hint_subjects`](src/verifier.rs) | trait impl method | `ClientCertVerifier for DynamicCertVerifier` | trait |  |
| [`verify_client_cert`](src/verifier.rs) | trait impl method | `ClientCertVerifier for DynamicCertVerifier` | trait |  |
| [`verify_tls12_signature`](src/verifier.rs) | trait impl method | `ClientCertVerifier for DynamicCertVerifier` | trait |  |
| [`verify_tls13_signature`](src/verifier.rs) | trait impl method | `ClientCertVerifier for DynamicCertVerifier` | trait |  |
| [`supported_verify_schemes`](src/verifier.rs) | trait impl method | `ClientCertVerifier for DynamicCertVerifier` | trait |  |

</details>

<details>
<summary><code>client_ocsp</code> (<code>src/client_ocsp.rs</code>, <code>cfg(feature = "ocsp")</code>): 17 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`fetch`](src/client_ocsp.rs) | trait method | `trait OcspFetcher` | pub | Fetch the OCSP status for the given DER-encoded leaf/issuer pair. |
| [`default`](src/client_ocsp.rs) | trait impl method | `Default for OcspStaplerFetcher` | trait | (`cfg(feature = "ocsp")`) |
| [`fetch`](src/client_ocsp.rs) | trait impl method | `OcspFetcher for OcspStaplerFetcher` | trait | (`cfg(feature = "ocsp")`) |
| [`fmt`](src/client_ocsp.rs) | trait impl method | `Debug for ClientOcspVerifier` | trait |  |
| [`new`](src/client_ocsp.rs) | method | `ClientOcspVerifier` | pub | Wrap an inner verifier with the OCSP cache and background fetcher. |
| [`new_with_good_ttl`](src/client_ocsp.rs) | method | `ClientOcspVerifier` | pub | Like `Self::new` but with an explicit re-validation window for cached `Good` answers (#1625). |
| [`cached_status`](src/client_ocsp.rs) | method | `ClientOcspVerifier` | private | Read the cached OCSP status for the given certificate fingerprint. |
| [`schedule_fetch`](src/client_ocsp.rs) | method | `ClientOcspVerifier` | private | Schedule a background OCSP fetch. |
| [`cache_len`](src/client_ocsp.rs) | method | `ClientOcspVerifier` | pub | Number of cached entries. |
| [`now_unix_secs`](src/client_ocsp.rs) | fn |  | private | Current wall-clock time as whole seconds since the Unix epoch, used to stamp cached `Good` answers. |
| [`good_entry_is_stale`](src/client_ocsp.rs) | fn |  | private | Whether a `Good` entry recorded at `cached_at_secs` is stale at handshake time `now_secs`, given the re-validation window `ttl_secs`. |
| [`cache_key`](src/client_ocsp.rs) | fn |  | private | Compute the cache key for a leaf certificate. |
| [`root_hint_subjects`](src/client_ocsp.rs) | trait impl method | `ClientCertVerifier for ClientOcspVerifier` | trait |  |
| [`verify_client_cert`](src/client_ocsp.rs) | trait impl method | `ClientCertVerifier for ClientOcspVerifier` | trait |  |
| [`verify_tls12_signature`](src/client_ocsp.rs) | trait impl method | `ClientCertVerifier for ClientOcspVerifier` | trait |  |
| [`verify_tls13_signature`](src/client_ocsp.rs) | trait impl method | `ClientCertVerifier for ClientOcspVerifier` | trait |  |
| [`supported_verify_schemes`](src/client_ocsp.rs) | trait impl method | `ClientCertVerifier for ClientOcspVerifier` | trait |  |

</details>

<details>
<summary><code>ocsp</code> (<code>src/ocsp.rs</code>, <code>cfg(feature = "ocsp")</code>): 2 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`wrap_resolver`](src/ocsp.rs) | fn |  | pub | Wrap an existing certificate resolver with an OCSP-stapling layer. |
| [`preload`](src/ocsp.rs) | fn |  | pub | Pre-fetch the OCSP response for the given `CertifiedKey` so the very first TLS handshake after startup can include a stapled response. |

</details>

<details>
<summary><code>spiffe</code> (<code>src/spiffe.rs</code>, <code>cfg(feature = "spiffe")</code>): 9 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`default`](src/spiffe.rs) | trait impl method | `Default for SpiffeConfig` | trait |  |
| [`fetch_initial_identity`](src/spiffe.rs) | async fn |  | pub | Fetch the initial X.509-SVID from the Workload API, seed a `CertReloader` with it, and return both the reloader and the trust bundle PEM so the caller can construct the TLS server config. |
| [`spawn_refresh_task`](src/spiffe.rs) | fn |  | pub | Spawn a background task that periodically re-fetches the X.509-SVID from the Workload API and hands it to `CertReloader::update_from_der` for atomic rotation. |
| [`refresh_once`](src/spiffe.rs) | async fn |  | private | Fetch once and update the reloader. |
| [`svid_to_der`](src/spiffe.rs) | fn |  | private | Convert an `X509Svid` into the DER-encoded cert chain + PKCS#8 private key bytes expected by `CertReloader::update_from_der`. |
| [`append_cert_pem`](src/spiffe.rs) | fn |  | private | Append a single DER-encoded certificate to a PEM string buffer. |
| [`append_der_as_pem`](src/spiffe.rs) | fn |  | private | Append an arbitrary DER blob as PEM with the given label. |
| [`svid_expiry_unix`](src/spiffe.rs) | fn |  | private | Extract the notAfter field of the leaf cert as a unix timestamp. |
| [`fmt`](src/spiffe.rs) | trait impl method | `Debug for SpiffeHooks` | trait |  |

</details>
<!-- END GENERATED -->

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
  classDef foundation fill:#e8f5e9,stroke:#2e7d32,color:#1b3a1d
  classDef transports fill:#e3f2fd,stroke:#1565c0,color:#0d2a4a
  classDef codecs fill:#fffde7,stroke:#f9a825,color:#3e2f00
  classDef partners fill:#f3e5f5,stroke:#6a1b9a,color:#2e0a3a
  classDef pipeline fill:#fff3e0,stroke:#ef6c00,color:#4a2600
  classDef ops fill:#eceff1,stroke:#455a64,color:#1c262b
  classDef focus stroke-width:4px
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
```

Solid arrows: one crate uses another (from `Cargo.toml`). Dashed arrows: an optional dependency, enabled by a feature. Dev-dependencies are not shown. The whole workspace is drawn in the [top-level README](../../README.md#architecture).

**Depends on:** [`rustgate-core`](../rustgate-core/README.md)

**Used by:** [`rustgate-admin`](../rustgate-admin/README.md), [`rustgate-enrollment`](../rustgate-enrollment/README.md), [`rustgate-federation`](../rustgate-federation/README.md), [`rustgate-mqtt`](../rustgate-mqtt/README.md), [`rustgate-server`](../rustgate-server/README.md), [`rustgate-websocket`](../rustgate-websocket/README.md)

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
```

Solid arrows: a module and the modules inside it. Dashed arrows: one module uses another. A dashed border marks a module behind a `cfg` gate. Read from the source.

### Functions

194 functions in 14 modules. Every function outside test code is listed: free functions, methods, trait methods, trait impl methods and functions nested in other functions, and functions written inside a `macro_rules!` body in this crate. Functions that a macro from another crate generates are not, since only this crate's source is read. Each name links to its line in the source.

<details>
<summary><code>crate root</code> (<code>src/lib.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>cert_reloader</code> (<code>src/cert_reloader.rs</code>): 13 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`new`](src/cert_reloader.rs#L58) | method | `CertReloader` | pub | Load the initial certificate and key, returning a reloader ready for use. |
| [`from_der`](src/cert_reloader.rs#L105) | method | `CertReloader` | pub | Construct a reloader from an initial in-memory certificate chain and |
| [`certified_key`](src/cert_reloader.rs#L149) | method | `CertReloader` | pub | Return a clone of the current [`CertifiedKey`] handle. |
| [`reload`](src/cert_reloader.rs#L163) | method | `CertReloader` | pub | Re-read the certificate and key files. If their content has changed, |
| [`spawn_watcher`](src/cert_reloader.rs#L237) | method | `CertReloader` | pub | Spawn a background task that polls the certificate files at the |
| [`build_certified_key`](src/cert_reloader.rs#L286) | method | `CertReloader` | private | Build a [`CertifiedKey`] from raw PEM file bytes. |
| [`load_signing_key`](src/cert_reloader.rs#L301) | method | `CertReloader` | private | Convert a [`PrivateKeyDer`] into a rustls [`rustls::sign::SigningKey`] using the |
| [`compute_hash`](src/cert_reloader.rs#L316) | method | `CertReloader` | private | SHA-256 digest of the concatenated cert and key bytes. |
| [`extract_serial`](src/cert_reloader.rs#L324) | method | `CertReloader` | private | Best-effort extraction of the certificate serial number for audit logging. |
| [`update_from_der`](src/cert_reloader.rs#L352) | method | `CertReloader` | pub | Atomically swap the active [`CertifiedKey`] from an in-memory |
| [`resolve`](src/cert_reloader.rs#L411) | trait impl method | `ResolvesServerCert for CertReloader` | trait |  |
| [`fmt`](src/cert_reloader.rs#L423) | trait impl method | `Debug for CertReloader` | trait |  |
| [`checked_certified_key`](src/cert_reloader.rs#L440) | fn |  | private | Pair a chain with its signing key, rejecting a key that does not belong |

</details>

<details>
<summary><code>config</code> (<code>src/config.rs</code>): 24 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`from_str_version`](src/config.rs#L33) | method | `TlsMinVersion` | pub | Parse a version string into a `TlsMinVersion`. |
| [`protocol_versions`](src/config.rs#L45) | method | `TlsMinVersion` | private | Return the `rustls` protocol versions matching this minimum. |
| [`from_pem`](src/config.rs#L68) | method | `TlsConfig` | pub |  |
| [`with_crl_warn_stale`](src/config.rs#L95) | method | `TlsConfig` | pub | Control whether stale CRL warnings are emitted. |
| [`with_crls`](src/config.rs#L109) | method | `TlsConfig` | pub | Load Certificate Revocation Lists from PEM data. |
| [`with_tls_min_version`](src/config.rs#L143) | method | `TlsConfig` | pub | Set the minimum TLS protocol version. |
| [`build_server_config`](src/config.rs#L148) | method | `TlsConfig` | pub |  |
| [`build_server_config_with_verifier`](src/config.rs#L158) | method | `TlsConfig` | pub | Build a `rustls::ServerConfig` using a custom client certificate verifier. |
| [`build_default_verifier`](src/config.rs#L189) | method | `TlsConfig` | pub | Build the default `WebPkiClientVerifier` from the configured CA store and CRLs. |
| [`build_dynamic_crl_verifier`](src/config.rs#L217) | method | `TlsConfig` | pub | Build a hot-swappable client-cert verifier backed by `crl_store`. |
| [`build_dynamic_crl_verifier_with_gate`](src/config.rs#L235) | method | `TlsConfig` | pub | Like [`build_dynamic_crl_verifier`](Self::build_dynamic_crl_verifier), |
| [`build_reloadable_server_config`](src/config.rs#L264) | method | `TlsConfig` | pub | Build a `rustls::ServerConfig` using a custom client certificate verifier |
| [`client_ca_store`](src/config.rs#L285) | method | `TlsConfig` | pub | Get a reference to the client CA root store. |
| [`validate_crl_file`](src/config.rs#L300) | method | `TlsConfig` | pub | Re-read and validate a CRL PEM file from disk. |
| [`crls`](src/config.rs#L356) | method | `TlsConfig` | pub | Get a clone of the loaded CRLs. |
| [`crl_max_age_seconds`](src/config.rs#L365) | method | `TlsConfig` | pub | Return the age in seconds of the oldest loaded CRL. |
| [`crl_max_age_seconds`](src/config.rs#L402) | fn |  | pub | Return the age in seconds of the "stalest" loaded CRL — the largest |
| [`check_crl_freshness`](src/config.rs#L426) | fn |  | pub | Check freshness of loaded CRLs by examining the `nextUpdate` field. |
| [`install_fips_provider`](src/config.rs#L476) | fn |  | pub | Install the FIPS 140-3 crypto provider (aws-lc-rs in FIPS mode). (`cfg(feature = "fips")`) |
| [`is_fips_provider_active`](src/config.rs#L505) | fn |  | pub | Returns `true` if the FIPS crypto provider is the active default. |
| [`install_default_provider`](src/config.rs#L518) | fn |  | pub | Install rustgate's default crypto provider: aws-lc-rs, offering hybrid |
| [`provider_with_kx_groups`](src/config.rs#L537) | fn |  | pub | Build (but do not install) the aws-lc-rs provider with a custom |
| [`parse_kx_groups`](src/config.rs#L547) | fn |  | pub(crate) | Parse a comma-separated list of key exchange group names into rustls |
| [`is_pq_provider_active`](src/config.rs#L585) | fn |  | pub | Returns `true` if the installed crypto provider supports post-quantum |

</details>

<details>
<summary><code>crl_store</code> (<code>src/crl_store.rs</code>): 13 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`from_path`](src/crl_store.rs#L77) | method | `CrlStore` | pub | Load the CRL file at `path` and build the initial store (generation 1). |
| [`reload`](src/crl_store.rs#L105) | method | `CrlStore` | pub | Re-read the CRL file and swap it in if the bytes changed. |
| [`snapshot`](src/crl_store.rs#L147) | method | `CrlStore` | pub | Cheap snapshot for the verifier's rebuild path: the current generation |
| [`revoked_set`](src/crl_store.rs#L160) | method | `CrlStore` | pub | The revoked `(issuer, serial)` set of the current generation. Cheap — a |
| [`health`](src/crl_store.rs#L169) | method | `CrlStore` | pub | Current freshness summary (cloned). |
| [`reevaluate_health`](src/crl_store.rs#L188) | method | `CrlStore` | pub | Re-evaluate freshness of the *currently loaded* CRL set against the wall |
| [`generation`](src/crl_store.rs#L201) | method | `CrlStore` | pub | Current generation counter (test/diagnostic accessor). |
| [`spawn_watcher`](src/crl_store.rs#L210) | method | `CrlStore` | pub | Spawn a background task that re-reads the CRL file every `interval`. |
| [`spawn_watcher_with_observer`](src/crl_store.rs#L225) | method | `CrlStore` | pub | Like [`spawn_watcher`](Self::spawn_watcher), but invokes `observer` with |
| [`read_crl_file`](src/crl_store.rs#L280) | fn |  | private | Read the CRL file. CRLs are public — a plain read, no secret-file handling. |
| [`parse_and_summarize`](src/crl_store.rs#L290) | fn |  | private | Parse a PEM CRL bundle into DER, reject an empty set, and summarize freshness. |
| [`revoked_set`](src/crl_store.rs#L325) | fn |  | private | Collect every revoked `(issuer CN, serial)` pair across `crls`. |
| [`summarize_health`](src/crl_store.rs#L353) | fn |  | private | Compute the all-stale freshness summary by parsing each CRL's `nextUpdate`. |

</details>

<details>
<summary><code>extract</code> (<code>src/extract.rs</code>): 18 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`extract_identity_with_chain`](src/extract.rs#L68) | fn |  | pub | Extract identity from a presented chain: the leaf ([`extract_identity`]) |
| [`enable_chain_revocation_keys`](src/extract.rs#L86) | fn |  | pub | Make [`extract_identity_with_chain`] record the issuer-path revocation |
| [`identity_with_chain_keys`](src/extract.rs#L91) | fn |  | pub(crate) | [`extract_identity_with_chain`] with chain revocation keys always on. |
| [`issuer_path_keys`](src/extract.rs#L116) | fn |  | private | Breadth-first search up from the leaf through the presented |
| [`signed_by`](src/extract.rs#L167) | fn |  | private | Whether `issuer`'s key verifies `child`'s signature, trying the installed |
| [`oid_tlv`](src/extract.rs#L197) | fn |  | private | DER encoding of an OID (tag, length, value), the prefix of an |
| [`first_issuer_cn`](src/extract.rs#L208) | fn |  | private | The first issuer CN that is a plain string type. |
| [`extract_identity`](src/extract.rs#L224) | fn |  | pub | Extract identity from an X.509 certificate. |
| [`extract_attributes`](src/extract.rs#L276) | fn |  | private | Extract ABAC attributes and (optionally) a SPIFFE ID from a parsed cert. |
| [`attr_byte_cost`](src/extract.rs#L424) | fn |  | private | Estimate the heap footprint of an attribute value for budget |
| [`current_bag_bytes`](src/extract.rs#L439) | fn |  | private | Sum the byte cost of an attribute map. |
| [`insert_if_within_budget`](src/extract.rs#L449) | fn |  | private | Insert an attribute iff it fits within `MAX_ATTR_BAG_BYTES`. If the |
| [`canonicalize_spiffe_id`](src/extract.rs#L481) | fn |  | private | Canonicalize a SPIFFE ID per the [SPIFFE ID spec][spec]. |
| [`first_subject_attr`](src/extract.rs#L528) | fn |  | private |  |
| [`extract_cn`](src/extract.rs#L551) | fn |  | private | Extract the Common Name (CN) from the certificate's subject. |
| [`extract_groups`](src/extract.rs#L594) | fn |  | private | Extract `groups` from the cert's OU fields. |
| [`validate_key_usage`](src/extract.rs#L653) | fn |  | pub | Validate that the certificate contains the expected Extended Key Usage extension. |
| [`compute_fingerprint`](src/extract.rs#L694) | fn |  | private |  |

</details>

<details>
<summary><code>listener</code> (<code>src/listener.rs</code>): 9 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`fmt`](src/listener.rs#L67) | trait impl method | `Debug for TlsListener` | trait |  |
| [`bind`](src/listener.rs#L81) | async method | `TlsListener` | pub | Bind a TLS listener with the default handshake concurrency limit. |
| [`bind_with_handshake_limit`](src/listener.rs#L92) | async method | `TlsListener` | pub | Bind a TLS listener with a configurable handshake concurrency limit. |
| [`bind_with_server_config`](src/listener.rs#L107) | async method | `TlsListener` | pub | Bind a TLS listener with a pre-built `ServerConfig`. |
| [`set_on_handshake_error`](src/listener.rs#L137) | method | `TlsListener` | pub | Register a callback invoked whenever a TLS handshake fails. |
| [`set_on_handshake_duration`](src/listener.rs#L149) | method | `TlsListener` | pub | Register a callback invoked after every handshake attempt with the |
| [`local_addr`](src/listener.rs#L153) | method | `TlsListener` | pub |  |
| [`accept`](src/listener.rs#L168) | async method | `TlsListener` | pub | Accept a new mTLS connection. Loops internally on TCP/TLS failures, |
| [`extract_client_identity`](src/listener.rs#L261) | method | `TlsListener` | private |  |

</details>

<details>
<summary><code>pem</code> (<code>src/pem.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>plaintext</code> (<code>src/plaintext.rs</code>): 8 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`default`](src/plaintext.rs#L31) | trait impl method | `Default for PlaintextIdentityConfig` | trait |  |
| [`identity`](src/plaintext.rs#L48) | method | `PlaintextSession` | pub |  |
| [`peer_addr`](src/plaintext.rs#L52) | method | `PlaintextSession` | pub |  |
| [`into_split`](src/plaintext.rs#L57) | method | `PlaintextSession` | pub | Split into a standard tokio read/write pair. |
| [`fmt`](src/plaintext.rs#L78) | trait impl method | `Debug for PlaintextListener` | trait |  |
| [`bind`](src/plaintext.rs#L91) | async method | `PlaintextListener` | pub | Bind to the given address. |
| [`local_addr`](src/plaintext.rs#L108) | method | `PlaintextListener` | pub |  |
| [`accept`](src/plaintext.rs#L118) | async method | `PlaintextListener` | pub | Accept a new plaintext TCP connection. |

</details>

<details>
<summary><code>policy</code> (<code>src/policy.rs</code>): 46 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`as_str`](src/policy.rs#L76) | const method | `CryptoProfile` | pub | The CLI and config spelling. |
| [`is_post_quantum_only`](src/policy.rs#L89) | const method | `CryptoProfile` | pub | Whether every TLS connection must use post-quantum key exchange and |
| [`reports_classical_fallback`](src/policy.rs#L96) | const method | `CryptoProfile` | pub | Whether a handshake that falls back to classical cryptography is |
| [`fmt`](src/policy.rs#L102) | trait impl method | `Display for CryptoProfile` | trait |  |
| [`from_str`](src/policy.rs#L110) | trait impl method | `FromStr for CryptoProfile` | trait |  |
| [`as_str`](src/policy.rs#L159) | const method | `SignatureFamily` | pub | The CLI and config spelling. |
| [`is_post_quantum`](src/policy.rs#L174) | const method | `SignatureFamily` | pub | Whether this is a post-quantum (ML-DSA) family. |
| [`of_key`](src/policy.rs#L179) | method | `SignatureFamily` | private | The family of a public key, from its SPKI `AlgorithmIdentifier`. |
| [`of_certificate`](src/policy.rs#L199) | method | `SignatureFamily` | pub | The family of a certificate's public key, or `None` for a key type |
| [`of_signature_algorithm`](src/policy.rs#L207) | method | `SignatureFamily` | private | A name for a certificate signature algorithm, and the families whose |
| [`of_parsed_key`](src/policy.rs#L230) | method | `SignatureFamily` | private |  |
| [`from_str`](src/policy.rs#L260) | trait impl method | `FromStr for SignatureFamily` | trait |  |
| [`is_post_quantum_group`](src/policy.rs#L276) | fn |  | pub | Whether a key-exchange group is post-quantum (pure ML-KEM or a hybrid). |
| [`resolve`](src/policy.rs#L322) | method | `CryptoPolicy` | pub | Resolve `profile` with the operator's `choices`. |
| [`profile`](src/policy.rs#L425) | const method | `CryptoPolicy` | pub | The profile this policy was resolved from. |
| [`min_version`](src/policy.rs#L431) | const method | `CryptoPolicy` | pub | The minimum TLS version. |
| [`signature_families`](src/policy.rs#L437) | method | `CryptoPolicy` | pub | The certificate signature families the policy accepts. |
| [`allows_every_signature_family`](src/policy.rs#L442) | method | `CryptoPolicy` | private | Whether the policy accepts every signature family (no restriction). |
| [`provider`](src/policy.rs#L448) | method | `CryptoPolicy` | pub | The rustls provider that enforces this policy. |
| [`check_own_chain`](src/policy.rs#L464) | method | `CryptoPolicy` | pub | Check a certificate chain this process presents (a server certificate, |
| [`check_issuer_key`](src/policy.rs#L505) | method | `CryptoPolicy` | pub | Check a CA whose key signs what this process accepts (certificates it |
| [`parse_and_check_key`](src/policy.rs#L517) | method | `CryptoPolicy` | private | Parse `der` and require its key to be of an allowed family. |
| [`check_trust_anchors`](src/policy.rs#L551) | method | `CryptoPolicy` | pub | Check that a trust store can verify anything under the policy: at |
| [`kx_group_names`](src/policy.rs#L574) | method | `CryptoPolicy` | pub | Key-exchange group names, in preference order. |
| [`tls_version_names`](src/policy.rs#L580) | method | `CryptoPolicy` | pub | TLS versions the policy can actually negotiate. |
| [`cipher_suite_names`](src/policy.rs#L586) | method | `CryptoPolicy` | pub | Cipher suite names. |
| [`signature_family_names`](src/policy.rs#L592) | method | `CryptoPolicy` | pub | Signature family names. |
| [`activate`](src/policy.rs#L605) | fn |  | pub | Install `policy`'s provider as the process-default rustls provider and |
| [`active`](src/policy.rs#L618) | fn |  | pub | The active policy, if [`activate`] has run. |
| [`admit`](src/policy.rs#L656) | method | `FallbackLimiter` | private | `Some(n)` to report now, `n` being how many reports of this kind were |
| [`observe_handshake`](src/policy.rs#L698) | fn |  | pub | Report a completed handshake under the active policy. |
| [`negotiable_tls_versions`](src/policy.rs#L750) | fn |  | pub | The TLS versions `provider` can negotiate, oldest first. A version needs |
| [`versions_for`](src/policy.rs#L754) | fn |  | private |  |
| [`allowed_kx_groups`](src/policy.rs#L775) | fn |  | private | Groups each profile allows. |
| [`pq_only_groups`](src/policy.rs#L793) | fn |  | private | Post-quantum groups, hybrid first. The hybrids stay secure if either |
| [`default_kx_groups`](src/policy.rs#L804) | fn |  | private | Default group order for each profile. The open profiles keep rustls's |
| [`suite_allowed`](src/policy.rs#L823) | fn |  | private | Whether a cipher suite is within a profile. |
| [`allowed_signature_families`](src/policy.rs#L832) | fn |  | private | Signature families each profile allows. |
| [`parse_cipher_suites`](src/policy.rs#L846) | fn |  | private |  |
| [`not_allowed`](src/policy.rs#L887) | fn |  | private |  |
| [`group_name`](src/policy.rs#L901) | fn |  | private |  |
| [`suite_name`](src/policy.rs#L907) | fn |  | private |  |
| [`names`](src/policy.rs#L913) | fn |  | private |  |
| [`allows_every_signature_family`](src/policy.rs#L921) | fn |  | private |  |
| [`verification_algorithms`](src/policy.rs#L927) | fn |  | private | Restrict `base` to `families`: certificate chain signatures (`all`) and |
| [`leak`](src/policy.rs#L955) | fn |  | private | rustls takes `'static` slices for signature algorithms. They are built |

</details>

<details>
<summary><code>session</code> (<code>src/session.rs</code>): 15 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`new`](src/session.rs#L24) | method | `AuthenticatedSession` | pub(crate) |  |
| [`identity`](src/session.rs#L36) | method | `AuthenticatedSession` | pub |  |
| [`identity_arc`](src/session.rs#L40) | method | `AuthenticatedSession` | pub |  |
| [`peer_addr`](src/session.rs#L44) | method | `AuthenticatedSession` | pub |  |
| [`split`](src/session.rs#L48) | method | `AuthenticatedSession` | pub |  |
| [`poll_read`](src/session.rs#L64) | trait impl method | `AsyncRead for AuthenticatedSession` | trait |  |
| [`poll_write`](src/session.rs#L74) | trait impl method | `AsyncWrite for AuthenticatedSession` | trait |  |
| [`poll_flush`](src/session.rs#L82) | trait impl method | `AsyncWrite for AuthenticatedSession` | trait |  |
| [`poll_shutdown`](src/session.rs#L86) | trait impl method | `AsyncWrite for AuthenticatedSession` | trait |  |
| [`identity`](src/session.rs#L98) | method | `SessionReader` | pub |  |
| [`poll_read`](src/session.rs#L104) | trait impl method | `AsyncRead for SessionReader` | trait |  |
| [`identity`](src/session.rs#L120) | method | `SessionWriter` | pub |  |
| [`poll_write`](src/session.rs#L126) | trait impl method | `AsyncWrite for SessionWriter` | trait |  |
| [`poll_flush`](src/session.rs#L134) | trait impl method | `AsyncWrite for SessionWriter` | trait |  |
| [`poll_shutdown`](src/session.rs#L138) | trait impl method | `AsyncWrite for SessionWriter` | trait |  |

</details>

<details>
<summary><code>verifier</code> (<code>src/verifier.rs</code>): 20 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`now`](src/verifier.rs#L36) | trait method | `trait GraceClock` | pub | Current monotonic instant. |
| [`now`](src/verifier.rs#L44) | trait impl method | `GraceClock for SystemClock` | trait |  |
| [`fmt`](src/verifier.rs#L79) | trait impl method | `Debug for FailClosedGate` | trait |  |
| [`new`](src/verifier.rs#L89) | method | `FailClosedGate` | pub | Build a gate with the given grace window using the real system clock. |
| [`with_clock`](src/verifier.rs#L94) | method | `FailClosedGate` | pub | Build a gate with an injected clock (test seam). |
| [`is_engaged`](src/verifier.rs#L104) | method | `FailClosedGate` | pub | Hot-path read: is the gate currently rejecting all handshakes? |
| [`observe`](src/verifier.rs#L117) | method | `FailClosedGate` | pub | Observe the latest CRL freshness. Call on every watcher tick and on |
| [`clear`](src/verifier.rs#L139) | method | `FailClosedGate` | pub | Release the gate and reset the staleness window. Idempotent — only logs |
| [`new`](src/verifier.rs#L255) | method | `DynamicCertVerifier` | pub | Create a new dynamic verifier. |
| [`with_crl_provider`](src/verifier.rs#L277) | method | `DynamicCertVerifier` | pub | Like [`new`](Self::new), but the CRL set is pulled from a |
| [`with_crl_provider_and_gate`](src/verifier.rs#L289) | method | `DynamicCertVerifier` | pub | Like [`with_crl_provider`](Self::with_crl_provider), but also attaches an |
| [`fail_closed_gate`](src/verifier.rs#L316) | method | `DynamicCertVerifier` | pub | The attached fail-closed gate, if any. Callers (e.g. the CRL watcher in |
| [`build_verifier`](src/verifier.rs#L321) | method | `DynamicCertVerifier` | private | Build a `WebPkiClientVerifier` from the given root store and CRLs. |
| [`current_verifier`](src/verifier.rs#L337) | method | `DynamicCertVerifier` | private | Get the current inner verifier, rebuilding if the root-store **or** the |
| [`fmt`](src/verifier.rs#L392) | trait impl method | `Debug for DynamicCertVerifier` | trait |  |
| [`root_hint_subjects`](src/verifier.rs#L407) | trait impl method | `ClientCertVerifier for DynamicCertVerifier` | trait |  |
| [`verify_client_cert`](src/verifier.rs#L415) | trait impl method | `ClientCertVerifier for DynamicCertVerifier` | trait |  |
| [`verify_tls12_signature`](src/verifier.rs#L436) | trait impl method | `ClientCertVerifier for DynamicCertVerifier` | trait |  |
| [`verify_tls13_signature`](src/verifier.rs#L452) | trait impl method | `ClientCertVerifier for DynamicCertVerifier` | trait |  |
| [`supported_verify_schemes`](src/verifier.rs#L468) | trait impl method | `ClientCertVerifier for DynamicCertVerifier` | trait |  |

</details>

<details>
<summary><code>client_ocsp</code> (<code>src/client_ocsp.rs</code>, <code>cfg(feature = "ocsp")</code>): 17 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`fetch`](src/client_ocsp.rs#L80) | trait method | `trait OcspFetcher` | pub | Fetch the OCSP status for the given DER-encoded leaf/issuer pair. |
| [`default`](src/client_ocsp.rs#L98) | trait impl method | `Default for OcspStaplerFetcher` | trait | (`cfg(feature = "ocsp")`) |
| [`fetch`](src/client_ocsp.rs#L107) | trait impl method | `OcspFetcher for OcspStaplerFetcher` | trait | (`cfg(feature = "ocsp")`) |
| [`fmt`](src/client_ocsp.rs#L161) | trait impl method | `Debug for ClientOcspVerifier` | trait |  |
| [`new`](src/client_ocsp.rs#L200) | method | `ClientOcspVerifier` | pub | Wrap an inner verifier with the OCSP cache and background fetcher. |
| [`new_with_good_ttl`](src/client_ocsp.rs#L212) | method | `ClientOcspVerifier` | pub | Like [`Self::new`] but with an explicit re-validation window for cached |
| [`cached_status`](src/client_ocsp.rs#L267) | method | `ClientOcspVerifier` | private | Read the cached OCSP status for the given certificate fingerprint. |
| [`schedule_fetch`](src/client_ocsp.rs#L273) | method | `ClientOcspVerifier` | private | Schedule a background OCSP fetch. Drops the request if the queue |
| [`cache_len`](src/client_ocsp.rs#L280) | method | `ClientOcspVerifier` | pub | Number of cached entries. Test/observability helper. |
| [`now_unix_secs`](src/client_ocsp.rs#L290) | fn |  | private | Current wall-clock time as whole seconds since the Unix epoch, used to |
| [`good_entry_is_stale`](src/client_ocsp.rs#L302) | fn |  | private | Whether a `Good` entry recorded at `cached_at_secs` is stale at handshake |
| [`cache_key`](src/client_ocsp.rs#L312) | fn |  | private | Compute the cache key for a leaf certificate. |
| [`root_hint_subjects`](src/client_ocsp.rs#L319) | trait impl method | `ClientCertVerifier for ClientOcspVerifier` | trait |  |
| [`verify_client_cert`](src/client_ocsp.rs#L323) | trait impl method | `ClientCertVerifier for ClientOcspVerifier` | trait |  |
| [`verify_tls12_signature`](src/client_ocsp.rs#L393) | trait impl method | `ClientCertVerifier for ClientOcspVerifier` | trait |  |
| [`verify_tls13_signature`](src/client_ocsp.rs#L402) | trait impl method | `ClientCertVerifier for ClientOcspVerifier` | trait |  |
| [`supported_verify_schemes`](src/client_ocsp.rs#L411) | trait impl method | `ClientCertVerifier for ClientOcspVerifier` | trait |  |

</details>

<details>
<summary><code>ocsp</code> (<code>src/ocsp.rs</code>, <code>cfg(feature = "ocsp")</code>): 2 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`wrap_resolver`](src/ocsp.rs#L56) | fn |  | pub | Wrap an existing certificate resolver with an OCSP-stapling layer. |
| [`preload`](src/ocsp.rs#L69) | fn |  | pub | Pre-fetch the OCSP response for the given `CertifiedKey` so the very |

</details>

<details>
<summary><code>spiffe</code> (<code>src/spiffe.rs</code>, <code>cfg(feature = "spiffe")</code>): 9 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`default`](src/spiffe.rs#L75) | trait impl method | `Default for SpiffeConfig` | trait |  |
| [`fetch_initial_identity`](src/spiffe.rs#L90) | async fn |  | pub | Fetch the initial X.509-SVID from the Workload API, seed a |
| [`spawn_refresh_task`](src/spiffe.rs#L184) | fn |  | pub | Spawn a background task that periodically re-fetches the X.509-SVID |
| [`refresh_once`](src/spiffe.rs#L237) | async fn |  | private | Fetch once and update the reloader. Returns the new SPIFFE ID, trust |
| [`svid_to_der`](src/spiffe.rs#L271) | fn |  | private | Convert an [`X509Svid`] into the DER-encoded cert chain + PKCS#8 private |
| [`append_cert_pem`](src/spiffe.rs#L282) | fn |  | private | Append a single DER-encoded certificate to a PEM string buffer. |
| [`append_der_as_pem`](src/spiffe.rs#L291) | fn |  | private | Append an arbitrary DER blob as PEM with the given label. |
| [`svid_expiry_unix`](src/spiffe.rs#L310) | fn |  | private | Extract the notAfter field of the leaf cert as a unix timestamp. |
| [`fmt`](src/spiffe.rs#L334) | trait impl method | `Debug for SpiffeHooks` | trait |  |

</details>
<!-- END GENERATED -->

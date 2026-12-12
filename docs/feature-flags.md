# Feature Flags Reference

Every Cargo feature flag across the rustgate workspace. The
[per-crate reference](#per-crate-reference) is generated from each
crate's `Cargo.toml` and gives the current totals; the same name can be
defined by several crates (`metrics`, `fips`, `post-quantum`, etc.).

This file is the operational answer to "which features should I enable
on the rustgate binary?". For the architectural rationale behind a
specific feature, see the corresponding ADR in `docs/adr/`. For the
build-time and runtime cost of each, see `docs/performance-tuning.md`.

## How feature flags work

- **Top-level surface**: the features declared on `rustgate-server`
  (the binary). These are what an operator selects with `--features`
  at `cargo build` time, or what a Helm chart sets via
  `image.build.features`.
- **Propagation**: most server-level features turn into dependency
  features on workspace crates (e.g. `--features fips` on the server
  flips `rustls/aws_lc_rs` + `rustls/fips` on `rustgate-tls`,
  `rustgate-federation`, `rustgate-enrollment`, and `rustgate-http`).
  Per-crate features are listed in the [Per-crate reference](#per-crate-reference)
  below.
- **Default features**: rustgate-server has **no default features**.
  Every capability is opt-in. The default release binary in
  `dockerfiles/` enables the canonical operator bundle: `nats,
  enrollment, est, proto, full-detail, metrics, federation,
  federation-ha, websocket, mqtt, otel, http`.
- **Special-build features**: a handful of features change the
  toolchain or build matrix (Go + cmake required for FIPS; protoc
  required for proto / OTel). Marked with **(special build)** below.
- **CI coverage**: `cargo hack check --feature-powerset --depth 2` runs
  on every PR, excluding `jemalloc, fips, otel, post-quantum,
  mavlink-pq`. Independent CI jobs cover those: `fips` in the `fips`
  lane (including ML-DSA issuance), and `mavlink-pq` in the
  `post-quantum` lane.

### Quick-start bundles

| Bundle | `--features …` | Purpose |
|---|---|---|
| **Default release binary** | `nats,enrollment,est,proto,full-detail,metrics,federation,federation-ha,websocket,mqtt,otel,http` | Canonical operator build — what `docker pull rustgate:latest` ships. |
| **Tactical edge** | `metrics,websocket,mqtt,proto,full-detail` | Minimal binary for resource-constrained edge nodes (no federation, no NATS). |
| **Federated hub** | `nats,enrollment,est,metrics,federation,federation-ha,otel,http,management-api,peer-discovery` | Central federation hub with auto-discovery, observability, and a management plane. |
| **FIPS** | `fips,enrollment,est,metrics,federation,websocket,otel,jemalloc` | AWS-LC FIPS module; hybrid PQ key exchange still preferred. |

---

## Top-level features (`rustgate-server`)

### Default features

`rustgate-server` declares **no defaults** — every feature is opt-in.
This is deliberate so consumers can build a minimal binary by setting
`--no-default-features` and then explicitly listing what they need
(useful for FIPS, air-gap, and SBOM-restricted builds).

### Transport & protocol features

| Feature | Adds | Special build? | Notes |
|---|---|---|---|
| `nats` | NATS/JetStream bridge (publisher + JetStream pull-consumer) | No | Brings in `rustgate-nats` and admin glue. |
| `enrollment` | PKCS#12 certificate enrollment HTTP endpoint | No | Required by EST. |
| `est` | EST (RFC 7030) endpoints | No | Implies `enrollment`. Brings `cms` / `der` / `x509-cert`. |
| `proto` | Protobuf message support (Federation V2, TAK proto wire) | **protoc required** | Implies `rustgate-transport/proto` and downstream HTTP target proto. |
| `websocket` | WebSocket transport adapter (mTLS-authenticated) | No | RFC 6455; RFC 7692 `permessage-deflate` available at runtime. |
| `mqtt` | MQTT 5.0 + 3.1.1 broker adapter | No | mTLS-authenticated. Includes retained-message store and LWT. |
| `http` | HTTP/webhook egress publishers | No | Per-target circuit breaker + dead-letter queue. |
| `full-detail` | Extended CoT parsing (delta encoding, full attribute set) | No | Implies `nats`. Slightly larger binary; needed for production CoT. |

### Federation features

| Feature | Adds | Notes |
|---|---|---|
| `federation` | Server-to-server federation, V2 gRPC, API | Implies `rustgate-federation/v2` + `/api`. |
| `federation-ha` | HA federation via shared NATS-backed state | Implies `federation`. |
| `mesh-routing` | DSR-style multi-hop mesh routing across federation peers | Implies `federation`. |
| `peer-discovery` | All three peer discovery backends (umbrella) | Implies the three below. |
| `peer-discovery-dns-sd` | DNS-SD / mDNS peer discovery | RFC 6762 / 6763. |
| `peer-discovery-consul` | HashiCorp Consul service-catalogue discovery | HTTP-based; respects ACL token. |
| `peer-discovery-etcd` | etcd-backed peer discovery | gRPC; respects TLS + auth. |

### Crypto & security features

| Feature | Adds | Special build? | Notes |
|---|---|---|---|
| `fips` | AWS-LC FIPS module as the TLS provider | **Go + cmake required** | Hybrid PQ key exchange and ML-DSA verification stay on. See [fips.md](https://github.com/rchiofalo/rustgate/blob/main/docs/fips.md). |
| `post-quantum`, `mldsa-certs` | Nothing | No | Kept so existing feature lists build; PQ is on in every build (ADR 0037). |
| `ocsp` | OCSP stapling for served certificates | No | Background fetcher with cached good/revoked. |
| `spiffe` | SPIFFE Workload API integration | No | Auto-rotating SVIDs; trust-bundle refresh. |
| `cedar` | Cedar policy backend for authorization | No | Default backend is built-in; Cedar is opt-in. |
| `guard` | Cross-domain inspection guard on the router's egress | No | Off by default; brings in `rustgate-guard` and the `--guard-config-file` boundary gate. See [cross-domain-guard.md](https://github.com/rchiofalo/rustgate/blob/main/docs/cross-domain-guard.md). |

### Observability features

| Feature | Adds | Special build? | Notes |
|---|---|---|---|
| `metrics` | Prometheus instrumentation (154 metrics) | No | Endpoint `/metrics` on `--metrics-bind`. See `docs/metrics-reference.md`. |
| `otel` | OpenTelemetry OTLP gRPC trace export | **protoc required** | Configure via `--otel-endpoint` (or `OTEL_EXPORTER_OTLP_ENDPOINT`). |
| `jemalloc` | jemalloc allocator replacement | Platform-specific (Linux x86_64 + aarch64 only) | Adds 4 RSS-attribution gauges. |
| `management-api` | REST admin endpoints (clients, drain, archive) | No | Bearer-token authenticated; emits `mgmt.api_accessed` audit events. |

### Higher-order integrations

These features wire rustgate into larger ecosystems. Most are
mock-able (`*-mock`) for local development without external infra.

| Feature | Adds | Companion `-mock` / `-real` | Notes |
|---|---|---|---|
| `marti-compat` | Marti-flavour CoT compatibility shim | — | Implies `enrollment`, `video`, `rustgate-admin/marti-compat`. |
| `lattice` | Anduril Lattice SDK integration umbrella | `lattice-mock`, `lattice-real` | Use `lattice-mock` for dev/CI (it pulls in `tokio-stream` for the mock backend); `lattice-real` requires an SDK token. |
| `foundry` | Palantir Foundry data-egress integration umbrella | `foundry-mock` | Mock-only in workspace (real path is enterprise). |
| `dds` | OMG DDS / ROS 2 bridge umbrella | `dds-mock` | Mock-only in workspace; `dds-real` enables `rustdds` + `ros2-client`. |
| `inference` | Edge ML inference pipeline (rustgate-inference) | `inference-mock` | Wired into the router's `OnRouted` callback; needs a backend (`inference-mock` today; ONNX is a follow-up). See `docs/inference.md`. |
| `correlation` | Cross-domain entity-correlation engine | — | Implies `rustgate-correlation`. |
| `missions` | TAK data-package REST API (`/api/packages`) | — | Implies `rustgate-missions` + `rustgate-admin/missions`. Needs `metrics` + `--packages-dir`; reuses `--metrics-token-file` for auth. |
| `ogc-sensorthings` | OGC SensorThings API ingest | — | OGC standard for IoT sensor data. |
| `meshtastic` | Meshtastic LoRa mesh bridge | — | LoRaWAN-adjacent low-bandwidth bridge. |
| `sapient` | UK MOD SAPIENT ASE/ASM bridge | — | Sensor data over publish/subscribe. |
| `video` | Video metadata processing | — | Brings `quick-xml`. |

### Schema & utility features

| Feature | Adds | Notes |
|---|---|---|
| `schema` | JSON Schema export for the config surface | Brings `schemars`. Used by the operator and `--print-schema`. |

---

## Per-crate reference

Every crate's features and what each one turns on, generated from the
crates' `Cargo.toml`. The same feature name can mean different things
on different crates; this list is the source of truth. `cargo xtask
check` fails when it is out of date; run `cargo xtask sync` to refresh
it.

<!-- BEGIN GENERATED by `cargo xtask sync` from each crate's [features]. Do not edit this block. -->

59 feature names across 28 crates, 112 definitions in all (the same name can be defined by several crates).

### `rustgate-admin`

| Feature | Turns on |
|---|---|
| `correlation` | `rustgate-correlation` |
| `federation` | `rustgate-federation` |
| `http` | `rustgate-http` |
| `management-api` | `rustgate-archive` |
| `marti-compat` | `rustgate-enrollment`, `missions`, `video` |
| `missions` | `rustgate-missions` |
| `nats` | `rustgate-nats` |
| `video` | `quick-xml` |

### `rustgate-archive`

| Feature | Turns on |
|---|---|
| `metrics` | nothing (a marker other code checks) |

### `rustgate-authz`

| Feature | Turns on |
|---|---|
| `cedar` | `cedar-policy` |
| `cjadc2` | nothing (a marker other code checks) |
| `default` | nothing (a marker other code checks) |
| `metrics` | `prometheus`, `rustgate-metrics` |

### `rustgate-core`

| Feature | Turns on |
|---|---|
| `fuzz` | `arbitrary` |
| `pem` | `rustls`, `rustls-pki-types` |
| `tls-provider` | `rustls` |

### `rustgate-cot`

| Feature | Turns on |
|---|---|
| `fuzz` | `arbitrary`, `rustgate-core/fuzz` |
| `metrics` | `prometheus`, `rustgate-metrics` |

### `rustgate-dds`

| Feature | Turns on |
|---|---|
| `dds-mock` | nothing (a marker other code checks) |
| `dds-real` | `rustdds`, `ros2-client` |
| `default` | nothing (a marker other code checks) |

### `rustgate-enrollment`

| Feature | Turns on |
|---|---|
| `est` | `cms`, `der`, `x509-cert` |
| `fips` | `rcgen/fips`, `aws-lc-rs/fips` |
| `post-quantum` | nothing (a marker other code checks) |

### `rustgate-federation`

| Feature | Turns on |
|---|---|
| `api` | `hyper`, `http-body-util`, `prometheus`, `rustgate-metrics` |
| `default` | nothing (a marker other code checks) |
| `fips` | `rustls/fips`, `aws-lc-rs/fips` |
| `ha` | `async-nats` |
| `jwks` | `reqwest` |
| `mesh-routing` | nothing (a marker other code checks) |
| `otel` | `v2`, `opentelemetry`, `tracing-opentelemetry` |
| `peer-discovery` | `peer-discovery-dns-sd`, `peer-discovery-consul`, `peer-discovery-etcd` |
| `peer-discovery-consul` | `async-trait`, `reqwest` |
| `peer-discovery-dns-sd` | `async-trait`, `mdns-sd` |
| `peer-discovery-etcd` | `async-trait`, `etcd-client` |
| `post-quantum` | nothing (a marker other code checks) |
| `v2` | `prost`, `tonic`, `tonic-prost`, `tokio-stream`, `prost-build`, `tonic-prost-build`, `rustgate-proto` |

### `rustgate-foundry`

| Feature | Turns on |
|---|---|
| `default` | nothing (a marker other code checks) |
| `foundry-mock` | nothing (a marker other code checks) |
| `foundry-real` | nothing (a marker other code checks) |

### `rustgate-guard`

| Feature | Turns on |
|---|---|
| `metrics` | `prometheus`, `rustgate-metrics`, `rustgate-resilience/metrics` |

### `rustgate-http`

| Feature | Turns on |
|---|---|
| `fips` | `rustls/fips` |
| `metrics` | `prometheus`, `rustgate-metrics`, `rustgate-resilience/metrics` |
| `otel` | `opentelemetry`, `tracing-opentelemetry` |
| `post-quantum` | nothing (a marker other code checks) |
| `proto` | `prost`, `rustgate-proto` |

### `rustgate-inference`

| Feature | Turns on |
|---|---|
| `default` | nothing (a marker other code checks) |
| `inference-mock` | nothing (a marker other code checks) |

### `rustgate-lattice`

| Feature | Turns on |
|---|---|
| `default` | nothing (a marker other code checks) |
| `lattice-mock` | `tokio-stream` |
| `lattice-real` | nothing (a marker other code checks) |

### `rustgate-mavlink`

| Feature | Turns on |
|---|---|
| `mavlink-pq` | `aws-lc-rs`, `ciborium`, `hkdf`, `chacha20poly1305`, `serde` |

### `rustgate-meshtastic`

| Feature | Turns on |
|---|---|
| `meshtastic-ingress` | nothing (a marker other code checks) |

### `rustgate-mqtt`

| Feature | Turns on |
|---|---|
| `default` | nothing (a marker other code checks) |
| `metrics` | `prometheus`, `rustgate-metrics` |

### `rustgate-nats`

| Feature | Turns on |
|---|---|
| `full-detail` | `rustgate-proto` |

### `rustgate-ogc-sensorthings`

| Feature | Turns on |
|---|---|
| `mqtt-push` | `rumqttc` |

### `rustgate-operator`

| Feature | Turns on |
|---|---|
| `controller` | `kube`, `k8s-openapi`, `tokio`, `axum`, `prometheus`, `time`, `futures`, `fastrand`, `schemars` |
| `default` | nothing (a marker other code checks) |

### `rustgate-proto`

| Feature | Turns on |
|---|---|
| `default` | nothing (a marker other code checks) |
| `metrics` | `prometheus`, `rustgate-metrics` |

### `rustgate-resilience`

| Feature | Turns on |
|---|---|
| `metrics` | nothing (a marker other code checks) |

### `rustgate-router`

| Feature | Turns on |
|---|---|
| `cjadc2` | `rustgate-authz/cjadc2` |

### `rustgate-server`

| Feature | Turns on |
|---|---|
| `cedar` | `rustgate-authz/cedar` |
| `correlation` | `rustgate-correlation`, `rustgate-admin/correlation` |
| `dds` | `rustgate-dds` |
| `dds-mock` | `dds`, `rustgate-dds/dds-mock` |
| `enrollment` | `rustgate-enrollment` |
| `est` | `enrollment`, `rustgate-enrollment/est` |
| `federation` | `rustgate-federation`, `rustgate-federation/v2`, `rustgate-federation/api`, `rustgate-admin/federation` |
| `federation-ha` | `federation`, `rustgate-federation/ha` |
| `fips` | `rustgate-tls/fips`, `rustgate-federation?/fips`, `rustgate-enrollment?/fips`, `rustgate-http?/fips` |
| `foundry` | `rustgate-foundry` |
| `foundry-mock` | `foundry`, `rustgate-foundry/foundry-mock` |
| `full-detail` | `nats`, `rustgate-nats/full-detail` |
| `guard` | `rustgate-guard` |
| `http` | `rustgate-http`, `rustgate-admin/http` |
| `inference` | `rustgate-inference` |
| `inference-mock` | `inference`, `rustgate-inference/inference-mock` |
| `jemalloc` | `tikv-jemallocator`, `tikv-jemalloc-ctl` |
| `lattice` | `rustgate-lattice` |
| `lattice-mock` | `lattice`, `rustgate-lattice/lattice-mock` |
| `lattice-real` | `lattice`, `rustgate-lattice/lattice-real` |
| `management-api` | `rustgate-admin/management-api` |
| `marti-compat` | `rustgate-admin/marti-compat`, `enrollment`, `video`, `missions` |
| `mesh-routing` | `federation`, `rustgate-federation/mesh-routing` |
| `meshtastic` | nothing (a marker other code checks) |
| `metrics` | `prometheus`, `hyper`, `http-body-util`, `rustgate-metrics`, `rustgate-authz/metrics`, `rustgate-cot/metrics`, `rustgate-proto?/metrics`, `rustgate-mqtt?/metrics`, `rustgate-websocket?/metrics`, `rustgate-http?/metrics` |
| `missions` | `rustgate-missions`, `rustgate-admin/missions` |
| `mldsa-certs` | `rustgate-tls/mldsa-certs`, `rustgate-transport/mldsa-certs` |
| `mqtt` | `rustgate-mqtt` |
| `nats` | `rustgate-nats`, `rustgate-admin/nats` |
| `ocsp` | `rustgate-tls/ocsp` |
| `ogc-sensorthings` | `rustgate-ogc-sensorthings` |
| `otel` | `opentelemetry`, `opentelemetry_sdk`, `opentelemetry-otlp`, `tracing-opentelemetry`, `rustgate-http?/otel` |
| `peer-discovery` | `federation`, `rustgate-federation/peer-discovery`, `peer-discovery-dns-sd`, `peer-discovery-consul`, `peer-discovery-etcd` |
| `peer-discovery-consul` | `federation`, `rustgate-federation/peer-discovery-consul` |
| `peer-discovery-dns-sd` | `federation`, `rustgate-federation/peer-discovery-dns-sd` |
| `peer-discovery-etcd` | `federation`, `rustgate-federation/peer-discovery-etcd` |
| `post-quantum` | `rustgate-tls/post-quantum`, `rustgate-federation?/post-quantum`, `rustgate-http?/post-quantum` |
| `proto` | `rustgate-proto`, `rustgate-transport/proto`, `rustgate-http?/proto` |
| `sapient` | nothing (a marker other code checks) |
| `schema` | `schemars` |
| `spiffe` | `rustgate-tls/spiffe` |
| `video` | `rustgate-admin/video` |
| `websocket` | `rustgate-websocket` |

### `rustgate-stanag4586`

| Feature | Turns on |
|---|---|
| `stream` | nothing (a marker other code checks) |

### `rustgate-test-utils`

| Feature | Turns on |
|---|---|
| `default` | nothing (a marker other code checks) |
| `nats` | `tempfile`, `tokio`, `async-nats` |

### `rustgate-tls`

| Feature | Turns on |
|---|---|
| `fips` | `rustls/fips` |
| `mldsa-certs` | nothing (a marker other code checks) |
| `ocsp` | `ocsp-stapler`, `lru`, `rasn-ocsp` |
| `post-quantum` | nothing (a marker other code checks) |
| `spiffe` | `spiffe` |

### `rustgate-transport`

| Feature | Turns on |
|---|---|
| `fips` | `rustgate-tls/fips` |
| `mavlink` | `rustgate-mavlink` |
| `mldsa-certs` | `rustgate-tls/mldsa-certs` |
| `ocsp` | `rustgate-tls/ocsp` |
| `post-quantum` | `rustgate-tls/post-quantum` |
| `proto` | `rustgate-proto` |
| `spiffe` | `rustgate-tls/spiffe` |

### `rustgate-websocket`

| Feature | Turns on |
|---|---|
| `default` | nothing (a marker other code checks) |
| `metrics` | `prometheus`, `rustgate-metrics` |

<!-- END GENERATED FEATURES -->

---

## Special-build prerequisites

These features change the build toolchain. Plan CI accordingly.

| Feature | Why | Required tools | Linker / sysroot |
|---|---|---|---|
| `fips` | The AWS-LC FIPS module build uses Go and cmake | Go ≥ 1.21, cmake, gcc | `musl` for static-FIPS images; `glibc` ≥ 2.31 for dynamic. |
| `proto` | `prost-build` invokes `protoc` for proto codegen | protoc ≥ 3.20 | Bundled into the Docker build image. |
| `otel` | Pulls `opentelemetry-proto` via prost | protoc ≥ 3.20 | Same as `proto`. |
| `jemalloc` | `tikv-jemallocator` is Linux-only (x86_64, aarch64) | None beyond `cargo` | Skipped on macOS / Windows. |

The default `Dockerfile` (UBI Iron Bank base) installs all four toolchains so the canonical operator build doesn't need extra steps. Local builds can omit them by dropping the corresponding features.

---

## Feature combinations and conflicts

A handful of combinations are technically valid but operationally
unwise. The compiler doesn't refuse them — these are advisory:

| Combination | Why it's surprising |
|---|---|
| `default` (none) + every observability flag | Builds the smallest possible binary with full instrumentation hooks; useful for benchmarks where you want the metrics path but no transports. |
| `federation` without `proto` | Federation V2 needs `proto`. Cargo errors out at link time; pair them. |
| `est` without `enrollment` | Cargo resolves this automatically (`est` declares `enrollment`), but it's a useful mental model that `est` is "enrollment with EST RFC 7030 on top". |
| `mesh-routing` without `federation-ha` | Allowed. Mesh routing works in non-HA federation; HA only adds NATS-backed shared state. |
| `peer-discovery-consul` + air-gap mode | Allowed at compile time; runtime rejects with `air_gap.violation` audit event. |
| `*-real` integration features in CI | Almost always wrong — these need external SDKs or production tokens. Use `*-mock`. |

---

## Recommended starter sets

For a fresh deployment, pick from these:

```bash
# Minimal demo (single-node, no federation)
cargo build --release --features metrics,websocket,mqtt

# Tactical edge node (resource-constrained, no federation)
cargo build --release --features metrics,websocket,mqtt,proto,full-detail

# Federated production hub
cargo build --release --features nats,enrollment,est,proto,full-detail,metrics,federation,federation-ha,websocket,mqtt,otel,http,management-api

# FIPS (hybrid PQ key exchange stays on)
cargo build --release --features fips,enrollment,est,proto,metrics,federation,websocket,otel,jemalloc
```

The Helm chart's `values.yaml` exposes the canonical operator build
via `image.tag` selection. Custom feature combinations require
rebuilding the image; see `docs/deployment.md` for the multi-stage
Dockerfile that consumes `--build-arg FEATURES=…`.

---

## Keeping this catalogue in sync

The per-crate reference is generated: run `cargo xtask sync` after
changing a crate's `[features]`. The top-level tables above are written
by hand, and `cargo xtask check` (run by CI) fails when a
`rustgate-server` feature is missing from them, so a new server feature
needs a row in the right table in the same PR.

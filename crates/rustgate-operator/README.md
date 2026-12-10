# rustgate-operator

Kubernetes operator for the `RustgateCluster` CRD. Closes #874.

## What it does

Manages a `rustgate.io/v1alpha1/RustgateCluster` resource. For each cluster, the
operator owns:

- a `StatefulSet` (rustgate replicas)
- a headless `Service` (stable pod DNS)
- a client-facing `ClusterIP` `Service` (tactical traffic)
- a `ConfigMap` (rendered `rustgate.toml`, plus a `federation-peers.json`
  peer file — referenced from the TOML via `federation-peers-file` — when
  `spec.federation.autoDiscover: true`)
- a `cert-manager.io/v1/Certificate` (when `spec.certManager` is set)

Owner-references are applied so deletion of the parent cascade-deletes
every child object.

## Two operating modes

The binary supports two modes from a single Rust crate:

| Mode | Build | Subcommand | Behaviour |
|---|---|---|---|
| Render-only | `cargo build` (default) | `render`, `validate` | Pure-function renderer; no kube client, no async runtime. Produces YAML for `kubectl apply -f -` |
| Live controller | `cargo build --features controller` | `run` | Full kube-runtime harness: watches `RustgateCluster`, server-side-applies the renderer's output, reads back observed `StatefulSet.status`, patches `RustgateCluster.status`, leader-elects via `coordination.k8s.io/v1` Lease |

The default build stays lean so the renderer is independently usable in CI
pipelines, dry-run workflows, and `kubectl apply -f -` smoke tests. The
release Docker image enables `--features controller` so deploying the
operator into Kubernetes just works.

## Crate layout

| Module          | Always-on | Purpose                                                |
| --------------- | --------- | ------------------------------------------------------ |
| `crd`           | ✓         | Hand-rolled serde projection of `rustgate.io/v1alpha1` |
| `render`        | ✓         | Pure manifest renderer                                 |
| `reconcile`     | ✓         | Validate → render → status-patch contract              |
| `error`         | ✓         | `OperatorError` + `Result<T>`                          |
| `kube_types`    | controller| `#[derive(CustomResource)]` view of `RustgateCluster`  |
| `apply`         | controller| Server-side apply with stable field manager            |
| `controller`    | controller| `kube_runtime::Controller` reconcile loop              |
| `leader`        | controller| Lease-based leader election                            |
| `events`        | controller| Kubernetes Event emission via `Recorder`               |
| `health`        | controller| `axum` HTTP server for `/healthz`, `/readyz`, `/metrics`|
| `metrics`       | controller| Prometheus counters / gauges / histogram               |

## Build

```bash
# Default: pure render binary, no kube deps.
cargo build -p rustgate-operator
cargo nextest run -p rustgate-operator

# Live controller — enables the `run` subcommand.
cargo build -p rustgate-operator --features controller
cargo nextest run -p rustgate-operator --features controller
```

## CLI

```bash
# Render manifests for a RustgateCluster YAML and pipe into kubectl.
rustgate-operator render -i my-cluster.yaml | kubectl apply -f -

# Validate a manifest in CI without contacting the cluster.
rustgate-operator validate -i my-cluster.yaml

# Run the live controller (requires --features controller).
rustgate-operator run                                       # cluster-wide
rustgate-operator run --namespace rustgate                  # single-namespace watch
rustgate-operator run --no-leader-elect                     # only with replicas=1
rustgate-operator run --http-addr 0.0.0.0:8080              # change probe / metrics port

# Print the binary version.
rustgate-operator version
```

## Controller architecture

```
                          ┌───────────────────┐
SIGTERM ─────────────────▶│ signal handler    │──▶ shutdown watch
                          └───────────────────┘          │
┌─────────────────────┐                                  ▼
│ axum HTTP server    │◀── /healthz, /readyz, /metrics
└─────────────────────┘                                  │
┌─────────────────────┐    ┌─────────────────────┐       │
│ Lease election loop │───▶│ LeaderGate (RwLock) │◀──────┤
└─────────────────────┘    └─────────────────────┘       │
                                     │                   │
                                     ▼                   │
                          ┌────────────────────┐         │
                          │ Controller (kube)  │─────────┘
                          │                    │
                          │  watch RGC + owns  │
                          │  StatefulSet/      │
                          │  Service/ConfigMap │
                          └────────────────────┘
                                     │
                                     ▼
                          ┌────────────────────┐
                          │ reconcile_fn       │
                          │                    │
                          │ 1. Gate on leader  │
                          │ 2. Pure reconcile  │──▶ render::render_all
                          │ 3. apply::apply_all│
                          │ 4. Read STS status │
                          │ 5. Patch RGC.status│
                          │ 6. Emit Event      │
                          └────────────────────┘
```

### Reconcile lifecycle

1. **Validate** the spec — invalid specs surface as a `Ready=False/InvalidSpec`
   condition and a `Warning/InvalidSpec` Event.
2. **Render** the owned manifests via the pure `render_all`. The renderer
   already attaches owner references.
3. **Server-side apply** each manifest with field manager
   `rustgate-operator`, `force: true`. Drift from human `kubectl edit`s is
   re-asserted on every pass.
4. **Read back** the observed `StatefulSet.status` (`readyReplicas`,
   `availableReplicas`).
5. **Patch** `RustgateCluster.status` with a merge patch. When
   `readyReplicas == availableReplicas > 0` the `Progressing` condition is
   replaced with `Ready=True`.
6. **Emit** a `Normal/Reconciled` Event with the apply summary so
   `kubectl describe rustgatecluster <name>` shows progress.
7. **Re-queue** for 30 s (drift catch) or for 15 s on the error path.

### Leader election

Multi-replica operator Deployments coordinate via a
`coordination.k8s.io/v1` Lease named `rustgate-operator-leader-election`.
The follower's reconcile loop runs but no-ops (no API calls, no events)
while it doesn't hold the lease, keeping watches warm so leader handover
is fast. On SIGTERM the leader clears the `holderIdentity` so a peer can
take over immediately rather than wait the full `leaseDuration`.

### Observability

| Endpoint | Behaviour |
|---|---|
| `GET /healthz` | Always 200 while the process is up. |
| `GET /readyz` | 200 when the API server is reachable, 503 otherwise. Not gated on leadership — followers are also "ready." |
| `GET /metrics` | Prometheus text exposition of the operator's metrics namespace (`rustgate_operator_*`). |

Metrics:

- `rustgate_operator_reconcile_total{result}`
- `rustgate_operator_reconcile_duration_seconds`
- `rustgate_operator_apply_total{kind, result}`
- `rustgate_operator_clusters_total`
- `rustgate_operator_leader`
- `rustgate_operator_last_reconcile_timestamp_seconds`

## CRD schema

The CRD is shipped as `helm/crds/rustgatecluster.yaml`. Helm 3 installs CRDs
from `helm/crds/*.yaml` once on first install and does not touch them on
upgrade. Apply manually with:

```bash
kubectl apply -f helm/crds/rustgatecluster.yaml
```

## Helm chart

Set `operator.enabled: true` in `helm/values.yaml` to deploy the operator
Deployment + RBAC alongside the bare StatefulSet path. With
`cluster.create: true` the chart also creates a `RustgateCluster` instance
the operator reconciles. The default chart runs with `replicas: 2` and
leader election enabled; set `operator.leaderElection.enabled: false` and
`operator.replicas: 1` for single-replica mode.

## Scope

Live cluster controller, leader election, Prometheus metrics, Kubernetes
Event emission, graceful drain on SIGTERM. Backup/restore controllers and
HorizontalPodAutoscaler integration remain deferred.

<!-- BEGIN GENERATED by `cargo xtask sync` from Cargo.toml. Do not edit this block. -->
## Place in the workspace

**Group:** Server, client and operations

```mermaid
flowchart LR
  classDef foundation fill:#e8f5e9,stroke:#2e7d32,color:#1b3a1d
  classDef transports fill:#e3f2fd,stroke:#1565c0,color:#0d2a4a
  classDef codecs fill:#fffde7,stroke:#f9a825,color:#3e2f00
  classDef partners fill:#f3e5f5,stroke:#6a1b9a,color:#2e0a3a
  classDef pipeline fill:#fff3e0,stroke:#ef6c00,color:#4a2600
  classDef ops fill:#eceff1,stroke:#455a64,color:#1c262b
  classDef focus stroke-width:4px
  c_rustgate_2d_operator["rustgate-operator"]
  class c_rustgate_2d_operator ops
  class c_rustgate_2d_operator focus
```

Solid arrows: one crate uses another (from `Cargo.toml`). Dashed arrows: an optional dependency, enabled by a feature. Dev-dependencies are not shown. The whole workspace is drawn in the [top-level README](../../README.md#architecture).

**Depends on:** none

**Used by:** none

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
  c_m_20_lib_20_["rustgate-operator (lib)"]
  c_m_20_lib_20_crd["crd"]
  c_m_20_lib_20_error["error"]
  c_m_20_lib_20_reconcile["reconcile"]
  c_m_20_lib_20_render["render"]
  c_m_20_lib_20_apply["apply<br/>cfg(feature = #quot;controller#quot;)"]
  c_m_20_lib_20_controller["controller<br/>cfg(feature = #quot;controller#quot;)"]
  c_m_20_lib_20_events["events<br/>cfg(feature = #quot;controller#quot;)"]
  c_m_20_lib_20_health["health<br/>cfg(feature = #quot;controller#quot;)"]
  c_m_20_lib_20_kube__types["kube_types<br/>cfg(feature = #quot;controller#quot;)"]
  c_m_20_lib_20_leader["leader<br/>cfg(feature = #quot;controller#quot;)"]
  c_m_20_lib_20_metrics["metrics<br/>cfg(feature = #quot;controller#quot;)"]
  c_m_20_bin_20_rustgate_2d_operator_20_["rustgate-operator (bin rustgate-operator)"]
  c_m_20_lib_20_ --> c_m_20_lib_20_crd
  c_m_20_lib_20_ --> c_m_20_lib_20_error
  c_m_20_lib_20_ --> c_m_20_lib_20_reconcile
  c_m_20_lib_20_ --> c_m_20_lib_20_render
  c_m_20_lib_20_ --> c_m_20_lib_20_apply
  c_m_20_lib_20_ --> c_m_20_lib_20_controller
  c_m_20_lib_20_ --> c_m_20_lib_20_events
  c_m_20_lib_20_ --> c_m_20_lib_20_health
  c_m_20_lib_20_ --> c_m_20_lib_20_kube__types
  c_m_20_lib_20_ --> c_m_20_lib_20_leader
  c_m_20_lib_20_ --> c_m_20_lib_20_metrics
  c_m_20_lib_20_ -.-> c_m_20_lib_20_controller
  c_m_20_lib_20_ -.-> c_m_20_lib_20_crd
  c_m_20_lib_20_ -.-> c_m_20_lib_20_error
  c_m_20_lib_20_ -.-> c_m_20_lib_20_leader
  c_m_20_lib_20_ -.-> c_m_20_lib_20_reconcile
  c_m_20_lib_20_ -.-> c_m_20_lib_20_render
  c_m_20_lib_20_crd -.-> c_m_20_lib_20_error
  c_m_20_lib_20_reconcile -.-> c_m_20_lib_20_crd
  c_m_20_lib_20_reconcile -.-> c_m_20_lib_20_error
  c_m_20_lib_20_reconcile -.-> c_m_20_lib_20_render
  c_m_20_lib_20_render -.-> c_m_20_lib_20_crd
  c_m_20_lib_20_render -.-> c_m_20_lib_20_error
  c_m_20_lib_20_apply -.-> c_m_20_lib_20_error
  c_m_20_lib_20_apply -.-> c_m_20_lib_20_metrics
  c_m_20_lib_20_apply -.-> c_m_20_lib_20_render
  c_m_20_lib_20_controller -.-> c_m_20_lib_20_apply
  c_m_20_lib_20_controller -.-> c_m_20_lib_20_crd
  c_m_20_lib_20_controller -.-> c_m_20_lib_20_error
  c_m_20_lib_20_controller -.-> c_m_20_lib_20_events
  c_m_20_lib_20_controller -.-> c_m_20_lib_20_kube__types
  c_m_20_lib_20_controller -.-> c_m_20_lib_20_leader
  c_m_20_lib_20_controller -.-> c_m_20_lib_20_metrics
  c_m_20_lib_20_controller -.-> c_m_20_lib_20_reconcile
  c_m_20_lib_20_events -.-> c_m_20_lib_20_kube__types
  c_m_20_lib_20_health -.-> c_m_20_lib_20_controller
  c_m_20_lib_20_kube__types -.-> c_m_20_lib_20_crd
  c_m_20_lib_20_kube__types -.-> c_m_20_lib_20_error
  c_m_20_lib_20_leader -.-> c_m_20_lib_20_apply
  c_m_20_lib_20_leader -.-> c_m_20_lib_20_error
  c_m_20_lib_20_leader -.-> c_m_20_lib_20_metrics
  class c_m_20_lib_20_,c_m_20_lib_20_crd,c_m_20_lib_20_error,c_m_20_lib_20_reconcile,c_m_20_lib_20_render,c_m_20_bin_20_rustgate_2d_operator_20_,c_m_20_lib_20_apply,c_m_20_lib_20_controller,c_m_20_lib_20_events,c_m_20_lib_20_health,c_m_20_lib_20_kube__types,c_m_20_lib_20_leader,c_m_20_lib_20_metrics ops
  class c_m_20_lib_20_apply,c_m_20_lib_20_controller,c_m_20_lib_20_events,c_m_20_lib_20_health,c_m_20_lib_20_kube__types,c_m_20_lib_20_leader,c_m_20_lib_20_metrics gated
```

Solid arrows: a module and the modules inside it. Dashed arrows: one module uses another. A dashed border marks a module behind a `cfg` gate. Read from the source.

### Functions

107 functions in 13 modules. Every function outside test code is listed: free functions, methods, trait methods, trait impl methods and functions nested in other functions, and functions written inside a `macro_rules!` body in this crate. Functions that a macro from another crate generates are not, since only this crate's source is read. Each name links to its line in the source.

<details>
<summary><code>lib: crate root</code> (<code>src/lib.rs</code>): 0 functions</summary>

No functions: this module only declares types, constants or child modules.

</details>

<details>
<summary><code>lib: crd</code> (<code>src/crd.rs</code>): 11 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`default`](src/crd.rs#L121) | trait impl method | `Default for RustgateClusterSpec` | trait |  |
| [`default_replicas`](src/crd.rs#L135) | fn |  | private |  |
| [`default_image`](src/crd.rs#L139) | fn |  | private |  |
| [`default_image_pull_policy`](src/crd.rs#L143) | fn |  | private |  |
| [`default_service_port`](src/crd.rs#L147) | fn |  | private |  |
| [`default_termination_grace`](src/crd.rs#L151) | fn |  | private |  |
| [`default_issuer_kind`](src/crd.rs#L175) | fn |  | private |  |
| [`default`](src/crd.rs#L193) | trait impl method | `Default for FederationConfig` | trait |  |
| [`default_federation_port`](src/crd.rs#L201) | fn |  | private |  |
| [`new`](src/crd.rs#L272) | method | `RustgateCluster` | pub | Construct a freshly-defaulted `RustgateCluster` with the given name |
| [`validate`](src/crd.rs#L290) | method | `RustgateCluster` | pub | Validate the spec. Returns an [`OperatorError::InvalidSpec`] on the |

</details>

<details>
<summary><code>lib: error</code> (<code>src/error.rs</code>): 3 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`invalid_spec`](src/error.rs#L65) | method | `OperatorError` | pub | Construct an [`OperatorError::InvalidSpec`] from any displayable. |
| [`from`](src/error.rs#L73) | trait impl method | `From<Error> for OperatorError` | trait |  |
| [`from`](src/error.rs#L79) | trait impl method | `From<Error> for OperatorError` | trait |  |

</details>

<details>
<summary><code>lib: reconcile</code> (<code>src/reconcile.rs</code>): 3 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`reconcile`](src/reconcile.rs#L62) | fn |  | pub | Run a single reconcile pass for the given cluster. |
| [`ready_condition`](src/reconcile.rs#L87) | fn |  | pub | Build the terminal `Ready=True` condition for a fully-rolled-out |
| [`failure_condition`](src/reconcile.rs#L101) | fn |  | pub | Build the failure condition for a rejected reconcile attempt. |

</details>

<details>
<summary><code>lib: render</code> (<code>src/render.rs</code>): 19 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`to_yaml`](src/render.rs#L44) | method | `RenderedManifest` | pub | Serialize the manifest as YAML (suitable for `kubectl apply -f -`). |
| [`render_all`](src/render.rs#L55) | fn |  | pub | Render every manifest the operator owns for the given cluster. |
| [`headless_service_name`](src/render.rs#L69) | fn |  | private | `metadata.name` for the headless StatefulSet service. |
| [`client_service_name`](src/render.rs#L74) | fn |  | private | `metadata.name` for the client-facing service. |
| [`configmap_name`](src/render.rs#L79) | fn |  | private | `metadata.name` for the rendered ConfigMap. |
| [`certificate_name`](src/render.rs#L84) | fn |  | private | `metadata.name` for the cert-manager Certificate. |
| [`tls_secret_name`](src/render.rs#L89) | fn |  | private | `Secret` name that the Certificate writes to (and the StatefulSet mounts). |
| [`labels`](src/render.rs#L94) | fn |  | private | Standard labels applied to every owned object. |
| [`owner_references`](src/render.rs#L116) | fn |  | private | Build the owner-references slice that ties a child object to its parent |
| [`render_headless_service`](src/render.rs#L130) | fn |  | private |  |
| [`render_client_service`](src/render.rs#L170) | fn |  | private |  |
| [`render_rustgate_toml`](src/render.rs#L232) | fn |  | pub | Render the `rustgate.toml` the operator embeds in the ConfigMap. |
| [`render_federation_peers_json`](src/render.rs#L272) | fn |  | pub | Render the `federation-peers.json` the server ingests via |
| [`pod_dns`](src/render.rs#L294) | fn |  | pub | Stable pod DNS name for replica `i`. Mirrors the layout the StatefulSet |
| [`render_configmap`](src/render.rs#L309) | fn |  | private |  |
| [`render_certificate`](src/render.rs#L333) | fn |  | private |  |
| [`render_statefulset`](src/render.rs#L373) | fn |  | private |  |
| [`volume_claim_template`](src/render.rs#L512) | fn |  | private | Build a `volumeClaimTemplate` entry. An empty `storage_class` means |
| [`render_all_yaml`](src/render.rs#L534) | fn |  | pub | Convenience: render every owned manifest as a single multi-document YAML |

</details>

<details>
<summary><code>lib: apply</code> (<code>src/apply.rs</code>, <code>cfg(feature = "controller")</code>): 7 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`apply_all`](src/apply.rs#L74) | async fn |  | pub | Apply every rendered manifest server-side. Returns a list of refs to |
| [`apply_one`](src/apply.rs#L96) | async fn |  | private |  |
| [`parse_gvk`](src/apply.rs#L191) | fn |  | private |  |
| [`pluralize`](src/apply.rs#L209) | fn |  | private | Heuristic pluralisation. The renderer only emits a small, known set |
| [`is_cluster_scoped`](src/apply.rs#L235) | fn |  | private | Returns true for kinds the operator might apply that live at the |
| [`owner_reference`](src/apply.rs#L252) | fn |  | pub | Build an owner reference back-pointer for any child object. The |
| [`type_meta`](src/apply.rs#L274) | fn |  | pub | Synthesize a `TypeMeta` for the kube DynamicObject API surface. |

</details>

<details>
<summary><code>lib: controller</code> (<code>src/controller.rs</code>, <code>cfg(feature = "controller")</code>): 12 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`fmt`](src/controller.rs#L87) | trait impl method | `Debug for Context` | trait |  |
| [`run`](src/controller.rs#L100) | async fn |  | pub | Build a Controller for `RustgateCluster` and run it to completion. |
| [`reconcile_fn`](src/controller.rs#L151) | async fn |  | pub | The reconcile function — top of the apply pipeline. Returns an |
| [`error_policy`](src/controller.rs#L261) | fn |  | pub | kube_runtime error policy. Called when [`reconcile_fn`] returns |
| [`read_observed_status`](src/controller.rs#L272) | async fn |  | private |  |
| [`build_status`](src/controller.rs#L293) | fn |  | private |  |
| [`condition_to_kube`](src/controller.rs#L321) | fn |  | private |  |
| [`patch_status`](src/controller.rs#L331) | async fn |  | private |  |
| [`to_kube_status_value`](src/controller.rs#L353) | fn |  | private |  |
| [`applied_summary`](src/controller.rs#L357) | fn |  | private |  |
| [`from`](src/controller.rs#L384) | method | `ObjectKey` | private |  |
| [`kube_reachable`](src/controller.rs#L394) | async fn |  | pub | Health probe: returns true when the kube client can reach the API |

</details>

<details>
<summary><code>lib: events</code> (<code>src/events.rs</code>, <code>cfg(feature = "controller")</code>): 6 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`reporter`](src/events.rs#L35) | fn |  | pub | Reporter identity baked into every Event. The Kubernetes Event |
| [`new`](src/events.rs#L51) | method | `EventRecorder` | pub |  |
| [`info`](src/events.rs#L58) | async method | `EventRecorder` | pub | Emit a `Normal` Event on the given cluster. |
| [`warning`](src/events.rs#L64) | async method | `EventRecorder` | pub | Emit a `Warning` Event on the given cluster. |
| [`publish`](src/events.rs#L69) | async method | `EventRecorder` | private |  |
| [`fmt`](src/events.rs#L87) | trait impl method | `Debug for EventRecorder` | trait |  |

</details>

<details>
<summary><code>lib: health</code> (<code>src/health.rs</code>, <code>cfg(feature = "controller")</code>): 5 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`router`](src/health.rs#L49) | fn |  | pub | Build the HTTP router. Pure-function — the binding is done by |
| [`healthz`](src/health.rs#L58) | async fn |  | private |  |
| [`readyz`](src/health.rs#L62) | async fn |  | private |  |
| [`metrics_handler`](src/health.rs#L70) | async fn |  | private |  |
| [`serve`](src/health.rs#L92) | async fn |  | pub | Serve the HTTP endpoints. Returns when the shutdown receiver flips |

</details>

<details>
<summary><code>lib: kube_types</code> (<code>src/kube_types.rs</code>, <code>cfg(feature = "controller")</code>): 14 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`default_replicas`](src/kube_types.rs#L73) | fn |  | private |  |
| [`default_image`](src/kube_types.rs#L77) | fn |  | private |  |
| [`default_image_pull_policy`](src/kube_types.rs#L81) | fn |  | private |  |
| [`default_service_port`](src/kube_types.rs#L85) | fn |  | private |  |
| [`default_termination_grace`](src/kube_types.rs#L89) | fn |  | private |  |
| [`default_federation_port`](src/kube_types.rs#L93) | fn |  | private |  |
| [`default_issuer_kind`](src/kube_types.rs#L97) | fn |  | private |  |
| [`default`](src/kube_types.rs#L121) | trait impl method | `Default for FederationConfigKube` | trait |  |
| [`to_render_cluster`](src/kube_types.rs#L175) | fn |  | pub | Convert the controller-side resource into the renderer's view by |
| [`to_kube_status`](src/kube_types.rs#L184) | fn |  | pub | Convert the renderer's status back into the controller-side wire |
| [`_shape_sync_check`](src/kube_types.rs#L204) | fn |  | private |  |
| [`_federation_sync`](src/kube_types.rs#L250) | fn |  | private |  |
| [`_storage_sync`](src/kube_types.rs#L264) | fn |  | private |  |
| [`_certmgr_sync`](src/kube_types.rs#L284) | fn |  | private |  |

</details>

<details>
<summary><code>lib: leader</code> (<code>src/leader.rs</code>, <code>cfg(feature = "controller")</code>): 12 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`new`](src/leader.rs#L74) | method | `LeaderConfig` | pub | Build a default config given the operator's running namespace and |
| [`new`](src/leader.rs#L93) | method | `LeaderGate` | pub |  |
| [`new_held`](src/leader.rs#L102) | method | `LeaderGate` | pub | Construct a gate that's already in the held state. Used by |
| [`is_leader`](src/leader.rs#L109) | async method | `LeaderGate` | pub | Returns true when this replica currently holds the lease. |
| [`set`](src/leader.rs#L113) | async method | `LeaderGate` | private |  |
| [`fmt`](src/leader.rs#L134) | trait impl method | `Debug for LeaderElector` | trait |  |
| [`new`](src/leader.rs#L142) | method | `LeaderElector` | pub |  |
| [`run`](src/leader.rs#L147) | async method | `LeaderElector` | pub | Run the election loop. Returns when the future is cancelled. |
| [`tick`](src/leader.rs#L186) | async method | `LeaderElector` | private |  |
| [`patch_spec`](src/leader.rs#L263) | async method | `LeaderElector` | private |  |
| [`release`](src/leader.rs#L275) | async method | `LeaderElector` | private |  |
| [`default_identity`](src/leader.rs#L304) | fn |  | pub | Build a default identity string for the operator process. Uses |

</details>

<details>
<summary><code>lib: metrics</code> (<code>src/metrics.rs</code>, <code>cfg(feature = "controller")</code>): 8 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`init`](src/metrics.rs#L46) | fn |  | pub | Initialise the operator's metrics on the given registry. Idempotent — |
| [`fallback_counter_vec`](src/metrics.rs#L115) | fn |  | private |  |
| [`reconcile`](src/metrics.rs#L132) | fn |  | pub | Increment the reconcile counter for the given outcome (`"ok"` or |
| [`reconcile_timer`](src/metrics.rs#L147) | fn |  | pub | Returns a histogram timer guard. Drop the guard to record elapsed |
| [`apply`](src/metrics.rs#L166) | fn |  | pub | Increment the apply counter for a given object kind and outcome. |
| [`set_clusters_total`](src/metrics.rs#L180) | fn |  | pub | Record the current number of watched clusters. |
| [`set_leader`](src/metrics.rs#L193) | fn |  | pub | Update the leader gauge — pass `true` when this replica acquires the |
| [`set_last_reconcile_now`](src/metrics.rs#L207) | fn |  | pub | Record the Unix time (in seconds) of the most recent successful |

</details>

<details>
<summary><code>bin rustgate-operator: crate root</code> (<code>src/main.rs</code>): 7 functions</summary>

| Function | Kind | Belongs to | Visibility | Description |
|---|---|---|---|---|
| [`main`](src/main.rs#L92) | fn |  | private |  |
| [`init_tracing`](src/main.rs#L109) | fn |  | private |  |
| [`run_render`](src/main.rs#L119) | fn |  | private |  |
| [`run_validate`](src/main.rs#L138) | fn |  | private |  |
| [`run_controller`](src/main.rs#L162) | fn |  | private | (`cfg(not(feature = "controller"))`) |
| [`run_controller`](src/main.rs#L171) | fn |  | private | (`cfg(feature = "controller")`) |
| [`read_cluster`](src/main.rs#L337) | fn |  | private |  |

</details>
<!-- END GENERATED -->

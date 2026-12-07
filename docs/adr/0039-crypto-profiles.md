# ADR 0039: Selectable crypto profiles

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** maintainer
- **Related:** #1834, #1833, #1835, #504, ADR 0019, ADR 0037

## Context

rustgate offers hybrid post-quantum key exchange and verifies ML-DSA
certificates by default (ADR 0037), but an operator who wants a fully
post-quantum deployment had no way to say so. `--cnsa2` only logged a
report. `--kx-groups` and `--tls-min-version` were separate knobs, and
`--tls-min-version` reached only the client listeners: enrollment,
federation and every outbound client still negotiated TLS 1.2, so asking
for TLS 1.3 was quietly not honoured everywhere. Nothing restricted cipher
suites or which certificate signature algorithms were accepted.

Every TLS surface in the server process builds its configuration from the
process-default rustls provider, including the configs reqwest, tonic and
async-nats build internally. Restricting that one provider therefore
governs all of them.

## Decision

Add `--crypto-profile` (config key `crypto-profile`), default
`pq-preferred`:

| Profile | Key exchange | TLS | Certificates |
|---|---|---|---|
| `compatible` | hybrid PQ preferred, classical fallback | 1.2+ | classical and ML-DSA |
| `pq-preferred` | as `compatible`; classical fallbacks logged and audited | 1.2+ | classical and ML-DSA |
| `pq-only` | X25519MLKEM768, SECP256R1MLKEM768, MLKEM1024, MLKEM768 | 1.3 | ML-DSA only |
| `cnsa2` | MLKEM1024 | 1.3, `TLS13_AES_256_GCM_SHA384` | ML-DSA-87 only |
| `custom` | anything the build supports | | |

`rustgate_tls::policy::CryptoPolicy` resolves a profile plus the
operator's choices (`--kx-groups`, `--tls-min-version`, `--cipher-suites`,
`--signature-algorithms`) and yields the rustls provider that
`policy::activate` installs as the process default. Its rules:

1. **Choices only narrow.** Each profile has an allowed set and a default
   within it. A choice outside the allowed set fails startup with an error
   naming the profile, the value and what is allowed. Nothing is ever
   silently widened.
2. **Versions through cipher suites.** A TLS 1.3 minimum removes the TLS 1.2
   suites from the provider, so no surface can negotiate TLS 1.2 whatever
   version list it asks for. `--tls-min-version` therefore now applies to
   every TLS connection.
3. **Signature algorithms through the provider.** The provider's
   `signature_verification_algorithms` (chain signatures and
   `CertificateVerify` schemes) are filtered to the allowed families, so
   peers presenting other keys fail verification. Certificates rustgate
   presents are checked against the same families, every key and signature
   in the chain: the server certificate at startup and on every rotation
   (file or SPIFFE; a refused rotation keeps the current certificate), and
   the client certificates for the NATS bridge, SIEM forwarding and HTTP
   egress. The trusted CA bundle must hold at least one allowed key. The
   enrollment CAs must have allowed keys, and each certificate they issue
   must be one the profile accepts from a client (#1833). So must the
   data-package signature CA (#1835).
4. **Nothing uncovered under a strict profile.** Under `pq-only` and
   `cnsa2`, components that do cryptography outside the provider with
   classical algorithms refuse to start: a classical enrollment CA
   (`--ca-key`; enrollment runs with `--mldsa-ca-key` alone, and its legacy
   PKCS#12 endpoint, MACed with SHA-1, answers 403, #1833) and OCSP
   (stapling and client verification). So do outbound destinations configured without TLS
   (NATS, federation HA NATS, OTEL, Consul, etcd; HTTP egress and
   SensorThings refuse their subsystem when their config file loads),
   except on the loopback interface. Each refusal names the component or
   host, never a full URL, which can carry credentials. The checks that need
   no files also run in `check-config`.
5. **Visible fallbacks.** Under `pq-preferred`, a handshake with a classical
   key exchange or a classical peer key logs a warning and emits
   `tls.classical_fallback`, at most once an hour per surface, peer address
   and kind, with a count of the repeats in between, so a classical fleet
   does not add an audit record per connection. This covers the handshakes
   rustgate drives itself (client listeners, federation V1, enrollment, the
   SIEM connection); connections made inside libraries (NATS, HTTP egress,
   discovery, SensorThings, OTEL, federation V2) cannot be observed and are
   listed in `docs/post-quantum.md` for checking by hand before `pq-only`.
   The effective policy is logged and audited at startup
   (`crypto.policy_applied`).

## Alternatives considered

- **Separate flags only, no profiles.** Leaves operators to assemble a
  consistent post-quantum posture from four knobs and get it subtly wrong;
  rejected.
- **Overrides that replace the profile's choice.** Simpler, but lets a typo
  or a stale config file weaken a strict profile without any signal; the
  maintainer chose refusal over silent weakening.
- **Per-surface policies.** More flexible (for example a classical-only
  webhook destination under `pq-only`), but every surface already shares
  one provider; a per-destination exception can be added later if needed.
- **Make `--cnsa2` enforce.** It is documented as report-only and is a
  config-file key, so changing its meaning could stop existing deployments;
  `--crypto-profile cnsa2` enforces instead.

## Consequences

- One setting governs every TLS surface in the server process. The
  `rustgate-client` library, the `test-connection` subcommand and the
  operator are separate processes and keep rustls's defaults.
- Strict profiles cut off peers that cannot do ML-KEM or ML-DSA in TLS, by
  design. Inbound plaintext surfaces (the plaintext TCP/UDP listeners, the
  tactical codecs, the metrics and management endpoints) and DNS-SD
  discovery are enabled separately and are outside the profile.
- New strict-profile coverage (ML-DSA enrollment, ML-DSA data-package
  signatures) lifts the matching startup refusal as it lands.
- rustls has no P-384 + ML-KEM-1024 hybrid yet; when it does, `cnsa2` can
  prefer it.

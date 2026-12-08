# Post-Quantum TLS

This document describes rustgate's post-quantum (PQ) protection and what is
still outstanding.

## Current Status

Every rustgate build uses **rustls** with the **aws-lc-rs** crypto provider
([ADR 0037](https://github.com/rchiofalo/rustgate/blob/main/docs/adr/0037-aws-lc-rs-post-quantum-default.md)). With no
configuration:

- **Key exchange:** X25519MLKEM768 (X25519 + ML-KEM-768) is offered first.
  Peers that do not support it negotiate X25519, P-384 or P-256.
- **Certificate verification:** ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures
  are verified, alongside the classical ECDSA, Ed25519 and RSA schemes.
- **Symmetric ciphers:** AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305. Grover's
  algorithm halves effective key strength; 256-bit keys remain secure.

The provider is process-wide, so the same settings apply to client mTLS
connections, federation (V1 mTLS and V2 gRPC) and HTTP egress.

## Crypto profiles

`--crypto-profile` (`RUSTGATE_CRYPTO_PROFILE`, config key `crypto-profile`)
sets the whole posture in one place, from most compatible to strictest
([ADR 0039](https://github.com/rchiofalo/rustgate/blob/main/docs/adr/0039-crypto-profiles.md)):

| Profile | Key exchange | TLS | Certificates |
|---|---|---|---|
| `compatible` | hybrid PQ preferred, classical fallback | 1.2+ | classical and ML-DSA |
| `pq-preferred` *(default)* | as `compatible`; classical fallbacks are logged and audited (`tls.classical_fallback`) | 1.2+ | classical and ML-DSA |
| `pq-only` | X25519MLKEM768, SECP256R1MLKEM768, MLKEM1024, MLKEM768 | 1.3 | ML-DSA only |
| `cnsa2` | MLKEM1024 | 1.3, AES-256-GCM only | ML-DSA-87 only |
| `custom` | anything the build supports | | |

The profile governs every TLS connection the server accepts or makes:
client listeners (TLS, WebSocket, MQTT), enrollment, federation, NATS, HTTP
egress, discovery, SIEM forwarding and OCSP fetches.

`--kx-groups`, `--tls-min-version`, `--cipher-suites` and
`--signature-algorithms` can narrow the profile further. They can never
widen it: a value the profile does not allow refuses to start, naming the
profile and what it allows. `rustgate check-config` runs the same checks.

Certificates rustgate presents are held to the profile's signature
algorithms: the server certificate chain (every key and signature, at
startup and on every rotation, file-based or SPIFFE) and the client
certificates it presents to the NATS bridge, the SIEM collector and HTTP
egress targets. A rotation to a certificate the profile rules out is
refused and the current certificate keeps serving. The trusted CA bundle
(`--ca`) must contain at least one certificate with an allowed key. The
enrollment CAs must have allowed keys, and the enrollment server refuses a
CSR whose certificate the profile would not accept from a client, such as a
P-256 key under `--signature-algorithms ml-dsa-87,ecdsa-p384`. The
data-package signature CA (`--package-signature-ca`) must have an allowed
key too.

Under `pq-only` and `cnsa2`, the server also refuses to start with a
component that would still use classical cryptography outside TLS (a
classical enrollment CA, `--ca-key`: use `--mldsa-ca-key` alone; and OCSP),
or with an outbound
destination configured without TLS: a NATS
bridge without `--nats-tls-required` or `tls://`, `--federation-ha-nats-url`
without `tls://`, and an `--otel-endpoint`, Consul address or etcd endpoint
without `https://`. HTTP egress targets and the SensorThings endpoint
without `https://` refuse their subsystem when its config file loads.
Destinations on the loopback interface are allowed, since that traffic
never leaves the host. Inbound plaintext protocols (the plaintext TCP/UDP
listeners, the tactical codecs such as MAVLink, DIS and ASTERIX, and the
metrics and management HTTP endpoints) are separate, explicitly enabled
surfaces and are outside the profile.

To move up safely, run `pq-preferred` and watch `tls.classical_fallback`
events. These report each classical handshake, once an hour per surface,
peer address and kind, with a count of repeats in between, on the client
listeners (TLS, WebSocket, MQTT), federation V1 links, the enrollment server
and the SIEM connection. Connections made inside libraries are not
observed: the NATS bridge, HTTP egress, peer discovery, SensorThings, OTEL
export and federation V2 (gRPC). Before switching to `pq-only`, confirm that
each of those endpoints supports ML-KEM key exchange and presents an ML-DSA
certificate, for example with OpenSSL 3.5 or later:
`openssl s_client -connect host:port -groups X25519MLKEM768:MLKEM1024`.
The effective policy is logged and audited at startup
(`crypto.policy_applied`).

## Why Post-Quantum Matters

The primary risk is **harvest-now-decrypt-later (HNDL)**: an adversary records
encrypted traffic today and decrypts it once a cryptographically relevant
quantum computer (CRQC) exists. Message confidentiality in tactical systems may
need to hold for years, so HNDL matters before a CRQC exists. Hybrid key
exchange closes this gap for traffic negotiated today.

Authentication is different: forging a signature requires a CRQC at the time
of the handshake, so classical certificates are not exposed to HNDL. The
long-lived credential worth migrating first is the CA (see below).

## Key Exchange

X25519MLKEM768 is a hybrid: the session is secure if either X25519 or ML-KEM-768
holds. No client-side changes are required; a client that does not offer the
hybrid group negotiates classical X25519.

`--kx-groups` (`RUSTGATE_KX_GROUPS`) replaces the offered groups and their
order, within the crypto profile. Accepted names: `X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM768`,
`MLKEM1024`, `X25519`, `secp256r1`, `secp384r1` (case-insensitive,
comma-separated).

| Setting | Use |
|---|---|
| _(unset)_ | Hybrid PQ preferred, classical fallback. The right default. |
| `--kx-groups X25519` | Bandwidth-constrained links, under `compatible`, `pq-preferred` or `custom`. An X25519MLKEM768 key share adds about 1.2 KB to each direction of the handshake. |
| `--kx-groups MLKEM1024` | ML-KEM-1024 only. `--crypto-profile cnsa2` sets this together with the rest of CNSA 2.0. |

`--prefer-post-quantum` is deprecated: hybrid key exchange is already
preferred. It is still accepted and logs that it changes nothing.

## Certificate Authentication

**Issuance (#502, #1825, #1833):** the enrollment server issues pure
ML-DSA-87 client certificates and CRLs (RFC 9881) from the CA whose private
key is in `--mldsa-ca-key`. The CA certificate must be in `--ca`, so the
server trusts the certificates it issues. A CSR with an ML-DSA-87 key gets an
ML-DSA-87 certificate and that CA's certificate in the response; any other
CSR gets a classical certificate from `--ca-key`, if set. A CSR whose CA is
not configured is refused, never issued by the other CA, and ML-DSA-44 and
ML-DSA-65 CSRs are refused. With `--revocation-db`, each CA signs its own CRL
over the same revocation list: `/api/crl` serves both, classical first, and
`--crl` loads the file as is. The two CA certificates must have different
subject names, since verifiers pick a CRL by issuer name; rustgate refuses to
start otherwise. Under `pq-only` and `cnsa2`, the legacy
`/Marti/api/tls/signClient` endpoint is refused, because its PKCS#12 response
is MACed with SHA-1; clients use `/Marti/api/tls/signClient/v2`. Signing uses aws-lc-rs, inside the AWS-LC FIPS
module on `fips` builds. The key is PKCS#8 PEM in any of its encodings, so
OpenSSL 3.5 keys work as they are:

```bash
openssl genpkey -algorithm ML-DSA-87 -out mldsa-ca.key
openssl req -x509 -new -key mldsa-ca.key -out mldsa-ca.pem -days 3650 \
  -subj "/CN=rustgate ML-DSA CA"
cat mldsa-ca.pem >> ca.pem
rustgate --ca ca.pem --enrollment-bind 0.0.0.0:8446 \
  --mldsa-ca-key mldsa-ca.key ...
```

Clients enroll as before, with an ML-DSA-87 key in the CSR, for example
`openssl req -new -newkey ml-dsa-87 -noenc -keyout client.key -out client.csr -subj "/CN=client"`
(rustgate sets the CN from the enrollment username).

**Data-package signatures (#1835):** packages uploaded with a detached
signature are verified with the key of the `--package-signature-ca`
certificate, under the one algorithm that key calls for: ECDSA P-256 with
SHA-256, ECDSA P-384 with SHA-384, RSA-PSS with SHA-256, or pure ML-DSA-44,
ML-DSA-65 or ML-DSA-87 (FIPS 204, empty context) over the package bytes. A CA
with any other key, or an RSA key outside 2048 to 8192 bits, refuses to start.
With OpenSSL 3.5, sign a package and
send the base64 signature in the `X-Package-Signature` header:

```bash
openssl pkeyutl -sign -rawin -inkey package-ca.key -in package.zip -out package.sig
curl --cacert ca.pem -u user:pass \
  -H "X-Package-Signature: $(base64 < package.sig | tr -d '\n')" \
  --data-binary @package.zip https://rustgate:8446/Marti/sync/upload
```

A package is checked again on every download. Its content must still match
the SHA-256 it is stored under, so a package changed on disk is never
served, signed or not, and its signature must verify against the CA that
verified it at upload. Metadata no upload could have written, such as a
recorded signer with its signature deleted, is refused in every mode. With
`--package-strict-signatures`, a package with no signature is not served or
listed either, including one uploaded before strict mode was turned on, so
only packages a configured CA signed are served. Search does not read
packages, so it can still list one whose signature does not verify; the
download is refused. Package names and uploaders are not signed, and anyone
able to write to the package directory can still put back a package a
configured CA signed earlier, or, without strict mode, add unsigned ones:
protect the directory itself. To
rotate the CA, for example to an ML-DSA CA before moving to `pq-only`:

1. Point `--package-signature-ca` at the new CA and
   `--package-signature-previous-ca` at the old one. Packages the old CA
   signed are still served; new uploads must be signed by the new CA.
2. Upload the old packages again, signed by the new CA.
3. Remove `--package-signature-previous-ca`. A package still signed only by
   the old CA is then refused, logged as signed by a CA that is no longer
   configured rather than as tampering, and audited as
   `package.download_refused`.

Packages record their CA in metadata as the SHA-256 of its
SubjectPublicKeyInfo, which the server also logs when it loads each CA. For
a CA certificate, compute it with
`openssl x509 -in ca.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256`.
Packages stored before this was recorded get it the first time they verify
on download; one that no configured CA verifies is refused as either
altered or signed by a CA that is no longer configured.

A previous CA's key verifies signatures too, so the crypto profile holds it
to the same rule: under `pq-only` and `cnsa2`, finish the rotation before
switching profiles.

**Verification (#501):** on in every build. A chain is only verified with
ML-DSA when its issuer key is ML-DSA, which means a trust anchor the operator
configured with `--ca`. `--mldsa-client-certs` is deprecated and changes
nothing.

### Recommended deployment: ML-DSA-87 issuer, classical leaves

The migration shape worth adopting first is a **post-quantum root CA signing
classical (ECDSA P-384) leaves**:

- A root CA has a 10–20 year lifetime, so it is the credential exposed to
  harvest-now-forge-later. Leaves rotate in days or months.
- It works with **every existing client, unmodified**, because the client
  still signs with its classical key.
- It lets the PKI migrate on its own schedule, independent of endpoint fleets.

A pure ML-DSA-87 *leaf* also works, on either side of the connection: give
`rustgate-client` or the server an ML-DSA-87 certificate and its PKCS#8
private key in the usual PEM files and it signs the TLS 1.3 handshake with
ML-DSA-87. No flag is needed. Keys from OpenSSL 3.5 load in each of its
PKCS#8 encodings (seed only, expanded only, or both, the default), for
example:

```bash
openssl genpkey -algorithm ML-DSA-87 -out client.key
```

The constraints below apply.

### Constraints

| Constraint | Detail |
|---|---|
| **TLS 1.3 only in practice** | TLS 1.2's `ClientCertificateType` registry has no ML-DSA entry, so a TLS 1.2 CertificateRequest cannot coherently ask for an ML-DSA credential. |
| **Interop** | ML-DSA in TLS is still an IETF draft (draft-ietf-tls-mldsa), and not every TLS stack supports it yet. |
| **Preference order** | ML-DSA schemes are advertised **after** every classical scheme, so dual-credential peers do not send a ~7 KB ML-DSA credential where a ~100-byte ECDSA one suffices. |

An ML-DSA-87 public key is 2592 bytes and a signature is 4627 bytes. On
constrained links an ML-DSA-signed chain measurably increases handshake size,
which is a further reason to start with the issuer-only migration.

## FIPS

`--features fips` uses the AWS-LC FIPS module. Hybrid key exchange and ML-DSA
verification work under it, and the provider still reports FIPS mode. Which
module version a build links, and its certification status, is in
[fips.md](fips.md).

## Remaining Work

- Composite (hybrid dual-signature) certificates, #503. The format is now
  RFC 10073; no Rust library implements it yet.
- Full CNSA 2.0, tracked in [ADR 0019](https://github.com/rchiofalo/rustgate/blob/main/docs/adr/0019-cnsa2-hybrid-mldsa.md).
  `--crypto-profile cnsa2` enforces it; `--cnsa2` logs a readiness report.

## NIST PQ Standards Reference

| Standard | Algorithm | Use | Status |
|----------|-----------|-----|--------|
| FIPS 203 | ML-KEM (Kyber) | Key encapsulation | Finalized (2024) |
| FIPS 204 | ML-DSA (Dilithium) | Digital signatures | Finalized (2024) |
| FIPS 205 | SLH-DSA (SPHINCS+) | Stateless hash-based signatures | Finalized (2024) |

## Further Reading

- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [Rustls Post-Quantum Support](https://docs.rs/rustls/latest/rustls/)
- [CISA Post-Quantum Guidance](https://www.cisa.gov/quantum)

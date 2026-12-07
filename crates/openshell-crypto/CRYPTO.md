# Cryptography and FIPS

OpenShell routes first-party security-sensitive cryptography through
`openshell-crypto`. Executable packages select their backend explicitly.
The opt-in `openssl` feature supplies a system-OpenSSL backend for explicit
context selection. Neither backend asserts deployment FIPS compliance, and strict
posture requests fail closed. Application startup, dependency-owned transports,
and downstream packaging/qualification remain separate OpenSSL integration work.

## Backend boundary

Application code owns protocol choices, authorization policy, and persisted
formats. The backend owns cryptographic implementations and key resources.
`CryptoBackend` provides randomness, incremental SHA-256, and AES-256-GCM;
`ProtocolBackend` adapts Rustls, certificate signing, key import/generation, and
JWT operations. Backend neutrality preserves explicit algorithm choices required
by existing protocols and stored data.

Signing keys retain backend ownership and may refuse private-key export.
rcgen encodes certificates using those keys. Persisted CA metadata is parsed
without a cryptographic verification backend; parsing does not establish trust.
The proxy checks certificate/key matching through the selected TLS provider and
retains the original CA certificate in issued chains.

Backend failures propagate to callers without selecting another implementation.
Authentication failures must not expose plaintext or secret-bearing diagnostics.
Existing ciphertext layouts, digest inputs, JWT algorithms, and protocol versions
remain compatibility constraints when adding or changing a backend.

## Selection and initialization

Reusable libraries inherit a backend-neutral workspace dependency and enable
integration features on the facade. Executable packages select AWS-LC explicitly;
standalone library tests select it through development dependencies. An embedder
must select a backend and install its context before facade use. Select the context before constructing clients,
listeners, or dependencies that initialize process-wide crypto providers.

Explicit context selection controls first-party TLS builders even when a
dependency initialized Rustls first. Without explicit selection, those builders
preserve an embedder's installed provider. JWT adapters retain jsonwebtoken's
process-global provider constraints; that provider cannot be replaced safely.
Neither behavior redirects dependency-owned cryptography automatically. Enabling
OpenSSL does not replace the AWS-LC default; an embedder must install its context
explicitly. System libraries and provider configuration belong to the deployment;
the backend does not modify provider policy.

Runtime TLS configuration uses the facade's `try_client_builder` and
`try_server_builder` APIs (including explicit protocol-version variants). A
provider with no usable cipher suites or compatible key-exchange groups produces
a configuration error without panic or fallback. The older infallible builders
are compatibility helpers, not the runtime error-handling contract.

## Contributor rules and coverage

Route new first-party security-sensitive hashing, randomness, encryption,
signing, verification, and TLS/PKI/JWT operations through `openshell-crypto`.
If an operation is missing, extend the facade and backend implementation rather
than calling an external cryptographic implementation from an application crate.
Test backend dispatch, failure handling, and any affected compatibility contract.

Protocol and parsing types may remain in application code. Non-security uses
and dependency-owned operations require explicit classification; do not claim
that the selected backend covers them or silently expand an existing exception.
The [crate README](README.md#compatibility-and-exclusions)
records current coverage, including remaining artifact-integrity hashes, policy
cache fingerprints, UUID entropy, SSH, and other dependency-owned operations.
Review changes against that scope. Cargo features and contributor instructions
alone do not prove exclusive backend ownership.

## Dependency guardrail

The root `deny.toml` uses cargo-deny's `bans.deny` and `wrappers` rules to reject
unapproved direct dependencies on named crypto implementations. AWS-LC and OpenSSL
are accessible through `openshell-crypto` and the explicitly listed libraries
that own their own crypto operations. Native `*-sys` crates and the OpenSSL
protocol adapters have separate rules to prevent bypassing the provider boundary.
`openssl-src` is banned without wrapper exceptions: OpenSSL must come from the
system, including when enabled transitively through another dependency.
The catalog also covers RustCrypto hashes, MACs, ciphers, and signature libraries.
Protocol/parsing types remain usable in application crates.

Cargo Deny in Branch Checks enforces the policy with all workspace features and
no target filter, including build and development dependencies. Renaming a
dependency in `Cargo.toml` does not bypass a package-name ban. An allowed wrapper
on one path does not excuse another unapproved direct parent of the same package.
Run the policy and its offline regression fixtures with:

```shell
mise run rust:deny:policy
```

Run just the regression fixtures with `mise run rust:deny:crypto-test`. They use
the cargo-deny version pinned in `mise.toml`, as does the Branch Checks job; the
fixtures reject a mismatched tool version before checking dependency graphs. They use
local stub packages to exercise cargo-deny without compiling cryptography or
downloading dependencies. They test allowed provider paths, shared-dependency
bypasses, aliases, build/dev/target dependencies, and unapproved intermediary
wrappers. The normal policy check separately validates the real dependency graph.

### Existing direct first-party exceptions

These are package-level allowances, not permission to add new security-sensitive
operations outside the facade. Migration must preserve protocols and stored
identities and propagate backend failures. Remove an allowance when its last use
is migrated or deleted.

| Dependency | Allowed application crates | Classification |
| --- | --- | --- |
| `sha2` | `openshell-driver-vm`, `openshell-supervisor-network` | Artifact integrity and DNS policy binding; security-sensitive migration remains required. The outer-fence evidence digest in `openshell-isolation-interface` that used to share this row migrated to `openshell_crypto::sha256` (RHAI-131300); that crate's `sha2` wrapper exception is removed. |
| `sha2` | `openshell-supervisor-process` | Diagnostic debug-token fingerprints. |
| `rsa` | `openshell-server` | Development dependency for OIDC test keys. Cargo-deny cannot restrict a wrapper exception to development dependencies. |
| `sha1` | `openshell-supervisor-network` | WebSocket accept-handshake hashing, a protocol requirement rather than cryptographic authentication. |

The other wrappers in `deny.toml` cover dependency-owned operations: SSH,
TLS/X.509/JWT, AWS SigV4, OAuth PKCE, database protocols, archive handling,
artifact/content hashing, and implementation-to-implementation dependencies.
The existing Rustls/Ring exceptions support the Z3 downloader; wrapper rules
constrain direct parents, not an entire ancestry exclusively to Z3. Dependency
upgrades that introduce a new parent must receive review instead of automatically
adding that parent to the allowlist.

This is an enumerated dependency guardrail, not a source scanner or a FIPS
attestation. It does not automatically recognize a new cryptographic crate,
detect hand-written cryptography, inspect calls through re-exports, or prevent
new uses inside an already allowed package. Generic entropy sources such as
`rand`, `getrandom`, and `uuid` remain outside this catalog because ordinary
scheduling and dependency-owned entropy coexist with the outstanding
security-sensitive UUID uses. Standalone Cargo workspaces require their own
policy invocation. Review source changes as well as manifests, extend the catalog
when introducing a crypto library, and document every new exception here with
its scope and migration requirement. Do not weaken the policy merely to pass CI.

## OpenSSL and FIPS follow-up

Backend capability reporting describes that backend's operations. A backend name,
successful operation, dynamic link, or clean dependency scan alone does not
establish deployment compliance. A production OpenSSL/FIPS profile requires:

- A defined supported feature set and disposition for every security-sensitive
  crypto path, including dependencies and all shipped processes.
- Dynamic linking to the intended system OpenSSL and provider packages in the
  supported runtime image, with recorded versions and provenance.
- Separate evidence for provider ownership, effective provider policy, host
  operating mode, and actual TLS configurations. A strict requirement must
  reject missing evidence or unsupported operations without fallback.
- TLS policy validation for clients, listeners, and reload paths, including the
  TLS 1.2 Extended Master Secret requirement for the intended FIPS profile.
- Checks of the selected build graph and shipped artifacts, including dynamic
  dependencies, bundled crypto, and an accurate dependency manifest. Required
  evidence must fail validation when unavailable.
- Tests in the qualified target environment covering TLS/mTLS, JWT, persisted CA
  loading, credential encryption, and negative startup/algorithm cases.

These are follow-up requirements, not guarantees of the current backends. The
OpenSSL protocol adapters also have infallible callbacks and provider-ownership
limitations documented in the crate README; backend tests do not resolve those
deployment requirements.

### check-payload / cargo-auditable workspace scoping (RHAI-131300)

`cargo auditable build`'s embedded SBOM (what `check-payload scan`'s "rust
binary uses bundled crypto" finding reads) reflects the whole workspace's
unified `Cargo.lock` feature resolution, not the unit graph actually compiled
for the target binary. In a multi-binary workspace, any sibling binary's
dependency requirements can appear in another binary's SBOM even when nothing
from that dependency was ever compiled into it. Confirmed by reproducing the
same behavior in an isolated two-binary workspace (one binary reports a
dependency only the *other* binary requests, confirmed absent from both the
`Compiling ...` build log and the running binary's actual behavior).

For `openshell-gateway` built with `crypto-openssl`, as of this investigation:
- **Confirmed false positives** (absent from the build log's `Compiling ...`
  lines, hence not actually linked): `ed25519-dalek`, `curve25519-dalek`,
  `p256`, `p384`, `p521`, `ecdsa`, `elliptic-curve`, `ring`. All are pulled
  into the shared `Cargo.lock` only by `openshell-supervisor-process`'s
  unconditional `russh = "0.65.0"` (default `aws-lc-rs` backend, no
  `crypto-openssl` equivalent of `openshell-gateway`'s wiring exists there
  yet). Every one of these was a real finding earlier in this investigation
  and became a false positive for `openshell-gateway` specifically once
  russh's PKCS8 parsing/encoding, X25519 KEX (`kex/x25519.rs`), and
  NIST-curve KEX (`kex/ecdh_nistp.rs`: `ecdh-sha2-nistp256/384/521`) all
  grew OpenSSL backends and those crates became true optional dependencies.
  Migrating `openshell-supervisor` to the same `crypto-openssl`/
  `crypto-aws-lc` pattern as `openshell-gateway` would remove this
  cross-contamination entirely, in addition to being its own separate FIPS
  work for that binary -- deferred, not done as part of this investigation.
- **Resolved as cargo-tree dev-dependency artifacts** (previously listed
  here as "confirmed real"): `aws-lc-rs`, `aws-lc-sys`, `hmac`, `md-5`,
  `sha2` are absent from the `crypto-openssl` gateway's production graph.
  The earlier attribution came from `cargo tree` runs using default edge
  selection, which includes the selected package's dev-dependencies:
  `openshell-gateway`'s dev-dependencies enable `openshell-crypto/aws-lc`,
  whose feature fan-out (`rcgen/aws_lc_rs`, `kube?/rustls-tls`,
  `sqlx?/tls-rustls-aws-lc-rs`, `jsonwebtoken/aws_lc_rs`,
  `rustls/aws_lc_rs`, `spiffe?/jwt-verify-aws-lc-rs`) lights `aws-lc-rs`
  up across the entire displayed graph. `cargo build` never compiles
  dev-dependencies: with `-e normal` none of those crates appear, and the
  ubi-fips build log confirms it (no `Compiling` line for any of them,
  nor for `ring`; the binary links the system `libssl`/`libcrypto`). In
  that production graph `jsonwebtoken` is compiled with no built-in
  provider (the `jsonwebtoken-openssl` adapter supplies it), `rcgen`
  without a crypto backend, `rustls` with `rustls-openssl` as its
  provider, and `kube`/`reqwest`/`sqlx`/`spiffe` on their OpenSSL-linked
  paths. Audit production graphs with `cargo tree -e normal` (and
  `--target all` when platform-specific dependencies matter), not with
  default edge selection.
- `md5` v0.8 (not the RustCrypto `md-5`) does remain in the graph via
  the `russh` fork: legacy OpenSSL PEM `DEK-Info` key derivation for
  password-protected keys, with the AES step routed through OpenSSL on
  that backend (see the fork's `keys/format/pkcs5.rs`).
- **Resolved** (previously in this list, no longer in the `crypto-openssl`
  gateway graph): `rsa`, `pkcs1`, `aes`, `aes-gcm`, `cbc`, `ctr`, `sha1`,
  `sha3`. The `russh` fork now parses PKCS#1 RSA keys through libcrypto
  (`d2i_RSAPrivateKey`) instead of the RustCrypto `pkcs1` crate, and its
  `openssl` feature no longer forwards the `rsa`/`pkcs1`/`pkcs5`
  RustCrypto chain (`pkcs5`'s PBES2 was the source of the `aes`/`cbc`
  entries; `sha3` left with `ml-kem/openssl`; `sha1`'s last gateway
  consumer was the non-OpenSSL `hmac-sha1` path). `RsaKeypair` storage is
  plain `Mpint` bytes (no cryptography), and all RSA crypto -- keygen,
  sign, verify, PKCS#8/PKCS#1 reading -- goes through OpenSSL. The
  `rsa` row in the first-party exception table above is unrelated: it is a
  development dependency of `openshell-server` for OIDC test keys.

To check whether a given crate is genuinely compiled into `openshell-gateway`
rather than an artifact of this scoping gap, cross-reference the Kaniko/cargo
build log's `Compiling <crate> v<version>` lines (ground truth for what was
actually built) against
`cargo tree -p openshell-gateway --no-default-features --features "telemetry,in-tree-compute-drivers,crypto-openssl" -e normal`
(ground truth for the feature-gated production dependency graph; `-e normal`
excludes dev-dependencies, which default edge selection includes); don't rely
on the raw check-payload finding list alone for
`openshell-gateway`-specific conclusions.

### Pinned SSH negotiation algorithms (RHAI-131300)

Both production russh endpoints pin an explicit `Preferred` algorithm list
instead of russh's backend-dependent default menu (whose effective content
differs between the aws-lc-rs and OpenSSL backends of the russh fork): the
sandbox SSH server (`ssh_server_init` in `openshell-supervisor-process`) and
the gateway exec-relay client (`exec_ssh_client_config` in `openshell-server`).
The two lists are identical and must stay in sync.

The pinned set is the intersection of what both russh backends implement,
restricted to a defensible FIPS posture: AES-GCM/CTR ciphers and SHA-2 MACs
only; KEX limited to the ML-KEM hybrid (`mlkem768x25519-sha256`, acceptable
under NIST IR 8547's hybrid-key-establishment guidance) and the NIST ECDH
curves; host-key algorithms limited to Ed25519, ECDSA-NIST, and RSA-SHA2.

Known deviation: the host keys the gateway issues are Ed25519. EdDSA is not
on the RHEL 9 OpenSSL FIPS 140-3 module's approved-algorithms list, so this
is an algorithm-approval gap, not a module-routing one: the Ed25519 sign and
verify operations themselves run inside the validated modules (the system
OpenSSL in the `crypto-openssl` gateway build, aws-lc in the supervisor),
and `ed25519-dalek` is absent from the gateway's production graph (the
check-payload flag on it is the workspace-scoping false positive described
above). Ed25519 therefore remains in the offered host-key list (excluding it
would break the server, since `parse_host_key` only accepts unencrypted
Ed25519 host keys). Migrating host-key issuance to ECDSA-NIST or RSA is
separate follow-up work; until then this deviation is intentional and
contained to host-key authentication.

Implementation details and extension APIs live in the
[crypto crate README](README.md).

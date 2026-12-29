# Dependency license policy

## Scope

Every third-party package in the locked Rust dependency graph must declare a
license expression. Kitrove does not accept a package that provides only an
unreviewed license file or no license metadata.

The repository check accepts only the exact SPDX expressions currently reviewed
for the locked graph. Those expressions are composed from these approved
licenses and exception:

- Apache-2.0
- BSD-2-Clause (standalone only for the pinned test dependency below)
- BSD-3-Clause
- BSL-1.0
- CC0-1.0
- CDLA-Permissive-2.0
- ISC
- LGPL-2.1-or-later
- MIT and MIT-0
- Unicode-3.0
- Unlicense
- Zlib
- LLVM-exception

An expression's presence in this list is not advance approval for a new
dependency. Any lockfile change requires review of the package's source,
license expression, compatibility, provenance, security advisories, feature
graph, and whether the dependency is shipped in source or binary form.

The S3 protocol tests use `rusty-s3` 0.12.0 with only its `rustcrypto`
feature. The standalone BSD-2-Clause expression is restricted to this exact
name and version under the reviewed lockfile. The crate records source commit
`261b2cb00d1e3f2cb0a6d4af827a830fc0f73221`. Keep its complete copyright,
conditions and disclaimer in the generated attribution bundle (LICENSE SHA-256
`62603b92bdbf27077c33e8abe448a8edcef5ce24c97dbfbb2af5b859047c7a84`).

The lockfile adds 21 packages for request construction, HTTP/1, TLS,
XML and ephemeral test certificates. The workspace normal and build
dependencies and their enabled features are unchanged. The transport and
loopback server compile only for unit tests. Moving the transport into a
shipping binary requires a new review of that dependency graph.

The macOS-only `calcifer-macos-acl` 0.1.0 dependency is pinned exactly after
review of its complete source. It is MIT licensed, declares Rust 1.85 support,
adds no transitive Rust dependencies, and isolates system-libc ACL calls behind
a bounded safe descriptor API. Kitrove uses only its read API to fail closed on
extended ACLs attached to already-open cleanup directories.

The Windows-only `windows-sys` 0.61.2 dependency is pinned exactly and was
already present in the reviewed locked graph. Its MIT OR Apache-2.0 licensing
is approved. Kitrove's direct edge enables only the Foundation, Security,
Security Authorization, Globalization, FileSystem, and Threading bindings needed by the
non-published handle-bound security wrapper; no new third-party package entered
the graph.

The macOS-only `unicase` 2.9.0 and `unicode-normalization` 0.1.25 dependencies
were already present in the reviewed locked graph. Both are MIT OR Apache-2.0
licensed. Kitrove's new direct edges use their safe, deterministic Unicode case
folding and normalization APIs when rejecting overlapping private authority
roots on case-insensitive macOS filesystems. The lockfile change adds only those
two dependency edges: it changes no package, version, source, checksum, or
transitive package.

The Windows-only `pageant` 0.2.0 dependency is pulled unconditionally by the
exact-pinned `russh` release even though Kitrove does not use Pageant for SSH
authentication. Its Apache-2.0 license is approved. The crate declares Rust
1.85 support but contains one let-chain that requires Rust 1.88. Kitrove retains
the exact published source under `third_party/pageant` and rewrites only that
condition into equivalent nested control flow; the package version, public API,
features, and dependency graph remain unchanged. Provenance and the complete
source difference are recorded in `third_party/pageant/KITROVE_PATCH.md`.

Phase 6 offline release verification adds the exact-pinned Apache-2.0 `sigstore-*` 0.11.0
verification family, together with its ASN.1/X.509, canonical JSON, Merkle, and AWS-LC cryptographic
dependencies. The maintained verifier, rather than Kitrove code, owns certificate-chain, SCT,
transparency-log, timestamp, DSSE signature, and artifact-digest verification. AWS-LC builds audited
native cryptographic code and declares the combined ISC, Apache-2.0, MIT, BSD-3-Clause, and MIT-0
expressions now listed explicitly by the fail-closed license check. The complete graph builds on Rust
1.85 and its direct packages declare Rust 1.70 or compatible floors.

Upstream `sigstore-rekor` and `sigstore-tsa` 0.11.0 compile reachable HTTP clients even when their
default features are disabled. Kitrove vendors their complete published Apache-2.0 sources and
feature-gates only the client modules and network dependencies. Offline parsing and verification code
is unchanged. Exact crates.io hashes, upstream commit identity, source differences, and removal
conditions are recorded in `third_party/sigstore-rekor/KITROVE_PATCH.md` and
`third_party/sigstore-tsa/KITROVE_PATCH.md`. The release-provenance crate exposes no Sigstore or
network types. It pins the embedded public-good trust-root bytes to SHA-256
`6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66` and requires an explicit
reviewed update before different trust material can become authority.

The separately scoped heapless advisory repair retains the complete published
MIT faster-hex 0.10.1 source under `third_party/faster-hex`. Its only changed
upstream file is the active manifest, pinning heapless to 0.9.4 (MIT OR
Apache-2.0; Rust 1.88) rather than 0.8 and declaring the effective package Rust
floor as 1.88 instead of the upstream 1.61. Kitrove's Rust 1.89 floor is unchanged.
The package remains excluded from the workspace and counted as third party.
Every Rust, build-script and license byte is unchanged; exact archive/member
hashes and the noalloc nominal-type boundary are recorded in its patch note.
The notice detector recognizes the exact LICENSE-THIRD-PARTY directory so both
nested MIT attributions are retained with their original paths. Dependency
resolution and Rust1.89 metadata confirm only the intended source/heapless
version/checksum delta with unchanged dependency lists. Fresh audit removes all
nine unsound warnings; the existing chrono informational record remains. The
exact graph delta is approved. A real normal-command binding refusal supplied
the reviewed BLAKE3 digest; the exact binding update and complete retained notice
generation/check now pass with386 third-party packages. Preparatory Rust1.89
feature contracts pass; final combined-source/native validation is required.
See [`review/heapless-compatibility-repair.md`](review/heapless-compatibility-repair.md).

The scoped `pin-project-lite` update from 0.2.17 to 0.2.19 replaces a
withdrawn version with the published upstream soundness repair. It changes only
the package version and checksum, with the same license texts and Rust 1.37
dependency minimum. See the [source and lockfile review](review/pin-project-lite-0.2.19.md).

The scoped `serde_json` update from 1.0.151 to 1.0.157 resolves two RustSec
advisories without adding a locked dependency edge or changing Kitrove's Rust
1.89 floor. See the [source and lockfile review](review/serde-json-1.0.157.md).

## Enforcement

The separately approved RC5.3 dependency repair replaces withdrawn crypto-bigint
0.7.6 with 0.7.10 and its required ctutils 0.4.5 with 0.4.6. Both retain
Apache-2.0 OR MIT licensing and Rust 1.87 requirements, within Kitrove's Rust 1.88
floor. Only the two registry versions/checksums change; package identities,
dependency edges and enabled features are unchanged. Source/API-bound review,
archive identities and validation limits are recorded in
[`review/rc53-dependency-review.md`](review/rc53-dependency-review.md).

The hosted signing repair also updates ctutils 0.4.2 to 0.4.4 and Tokio 1.53.1 to
1.53.3 for RUSTSEC-2026-0385 and RUSTSEC-2026-0386. No package, feature or dependency
edge is added; licenses remain Apache-2.0 OR MIT and MIT, respectively. Rust 1.88
remains sufficient. The exact source/checksum review is recorded in
[`review/signing-repairs-dependency-review.md`](review/signing-repairs-dependency-review.md).

The November 2026 SSH transport remediation replaces `russh` 0.62.0 with
exact-pinned 0.65.1 (Apache-2.0; Rust 1.89) for RUSTSEC-2026-0492 and
RUSTSEC-2026-0495, raising the project minimum to Rust 1.89.
Default features remain disabled. The lock delta moves five elliptic-curve and
signature packages from release candidates to final releases, replaces
`internal-russh-num-bigint` with `num-bigint` 0.5.1, and adds `sha3` 0.12.0 and
`sponge-cursor` 0.1.0 (both MIT OR Apache-2.0; Rust 1.85; no build script).

The RC5.13 filesystem dependency update selects rustix 1.1.6 for
RUSTSEC-2026-0486. The published crate keeps its Apache-2.0 OR MIT license
and declares Rust 1.65. Only its locked version and checksum change relative
to the reviewed SSH update. The existing Windows binding selections are
preserved after validating the published dependency ranges.

The October 2026 security remediation replaces ZIP 6.0.0 with exact-pinned
9.0.5 (MIT; Rust 1.88) for RUSTSEC-2026-0367/0368/0369. Default features
remain disabled. The complete lock delta removes `arbitrary`/`derive_arbitrary`,
adds `typed-path` 0.12.4 (MIT OR Apache-2.0; Rust 1.65; no dependencies or
build script), and adds ZIP's macOS/BSD `nix` edge with its `fs` feature.
`nix` 0.31.3 was already locked. No other package version changes.
The new path library supports ZIP's path helpers; KitRove retains independent
raw-name validation and does not call ZIP's filesystem extraction helpers.
The source and feature review is recorded in
[`review/zip9-linux-lock-remediation.md`](review/zip9-linux-lock-remediation.md).
Earlier version/build statements below are historical dependency evidence.

Shared ownership fixtures add Windows-only edges from the non-published testkit
to existing `cap-std` and `kitrove-windows-security` dependencies. These reuse the
workspace configuration without enabling new features. The complete lockfile
delta adds only those two edges; no package identity, source, version, checksum,
license expression or transitive package changes. The helper uses the existing
safe ownership API for synthetic tests and adds no production dependency.

Installer provenance boundary tests add a dev-only edge to the already reviewed
exact-pinned `zip` 6.0.0 dependency, using the workspace's disabled default features.
The complete lockfile delta adds only that edge; no package identity, version,
source, checksum or transitive dependency changes. It builds synthetic stored ZIP
fixtures in memory and adds no production dependency or new license expression.

The installer preflight adds a workspace-only edge to `kitrove-state-lifecycle`.
The accompanying dependency review updates the withdrawn RustCrypto `wnaf` 0.14.0
to 0.14.1 (Apache-2.0 OR MIT, Rust 1.85). The complete published source delta was
reviewed against upstream PR 1913: scalar endianness now uses `PrimeFieldExt` and
associated bounds. The only added transitive edge points to already-locked `primefield`
0.14.0; no other third-party version changes. Package checksum is
`795ca18b3fdb5e62bf982199278341ddcf7ebf7d32e25e212ad05d496e95f6fa`, source commit
`f722e37cee96e31e1b98b970f58bde43ef1a7b88`. Native compilation and Rust 1.85 Windows
compilation accept the changed bounds through `primeorder`, P-256/P-384/P-521,
`ssh-key` and `russh`. Fresh RustSec audit reports no warnings or vulnerabilities.
The earlier withdrawn-package warning below records historical evidence, not an
outstanding warning on this new graph.

The state-lifecycle snapshot edge reuses the existing exact-locked RustCrypto `sha2`
0.11.0 package (MIT OR Apache-2.0, declared Rust 1.85). Its workspace configuration
enables no new features. The reviewed lockfile delta adds only that direct edge:
no package, source, checksum, version or transitive dependency changes. State-tree
fingerprints use its safe incremental SHA-256 API without custom cryptography or
execution. Rust 1.85 Windows compilation passes; a fresh RustSec audit exits successfully
with the existing `wnaf` 0.14.0 yanked-package warning in the SSH graph, unrelated to this
edge. Its replacement requires separate compatibility review before release. The complete
locked SPDX inventory passes the existing fail-closed license command (382 packages).

The local dashboard uses the operating system random source through the
already-locked `getrandom` 0.3.4 (MIT OR Apache-2.0, Rust 1.63) for its session
token. The lockfile adds one direct edge from `kitrove-cli` to that package.
No other lockfile bytes change, and the edge enables no new features.

`cargo xtask licenses` first binds the complete reviewed `Cargo.lock` bytes to a
checked-in BLAKE3 digest. Any package, version, source, checksum, dependency
edge, or other lockfile change therefore fails until the complete graph receives
fresh dependency and license review and the reviewed digest is updated. It then
reads the exact locked graph through Cargo metadata, rejects missing or newly
introduced license expressions, verifies that every Kitrove workspace package
declares `MIT OR Apache-2.0`, and prints a stable third-party inventory. The
canonical `cargo ci` check runs the same policy.

Before signing a release, save that inventory with the release evidence and
include all attribution and license text required by the packages actually
distributed. A dependency update is incomplete until the policy and
`THIRD_PARTY_NOTICES.md` remain accurate.

ADR-0066 makes these materials mandatory companions in both release archive
families. `scripts/release_notices.py --check` reproduces the complete inventory
and deduplicated source license/attribution text from checksum-authenticated
registry archives, tracked patches and reviewed source-pinned supplements. It
runs in canonical CI and before each credential-free release build. Missing or
stale materials fail; no old/optional archive shape is accepted. Review supplement
provenance and generated text whenever the locked graph changes. The generated
inventory intentionally includes the entire locked graph, not only linked code;
this packaging check is not a legal conclusion or a new license approval.

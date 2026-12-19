# December dependency advisory and withdrawn releases

A fresh audit of the public 0.1.7 source reported
[RUSTSEC-2026-0662](https://rustsec.org/advisories/RUSTSEC-2026-0662.html)
and newly withdrawn locked versions of ecdsa, p521, serde, serde_core and
serde_derive. The advisory concerns deterministic P-521 signing of prehashes
at least 66 bytes long. Kitrove's production SSH authentication passes public
identities to the local SSH agent and delegates signing to that agent.
The client has no direct calls to the affected signing APIs. This source review
does not establish the versions or signing behavior of outside agents.

Select p521 0.14.1, ecdsa 0.17.1, elliptic-curve 0.14.3 and the three
Serde 1.0.230 releases. P-521 requires the updated elliptic-curve and ECDSA
packages. All six published archives match the registry checksums and the
corresponding locally extracted sources. The previous archives and source
diffs were checked against the previous locked checksums.

The ECDSA update uses the leftmost order-width bits when interpreting long
prehashes in signing, verification and recovery, and adds regression vectors.
P-521 updates its imports for the newer arithmetic macros and its test vectors.
Elliptic-curve fixes the endianness of padding short secret-key byte slices.
The Serde changes raise the minimum Rust version to 1.71, remove obsolete
compiler compatibility branches, and adjust generated attributes. The three
Serde packages remain coordinated at the same patch version.
The updated cryptography packages require Rust 1.87, within Kitrove's 1.89
minimum. The six lock entries change only versions and checksums. The
unrelated tempfile random-provider edge selected by Cargo's resolver was
restored before validation.

The candidate audit reports zero known vulnerabilities and retains the
previously documented informational unmaintained Chrono advisory
[RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html).
The update preserves the existing advisory policy and platform checks.
The reviewed cryptography licenses remain Apache-2.0 OR MIT, and the Serde
licenses remain MIT OR Apache-2.0. The lock fingerprint is
`424570ea32eb481b8e0f7acd368c2b31d2883069a2f7b78c9a4fdb0eefd397fc`.
License and notice generation bind the reviewed dependency graph. Application
and Linux distribution versions remain those of the existing release.

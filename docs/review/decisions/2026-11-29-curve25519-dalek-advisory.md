# Curve25519 dependency advisory

The audit on the starter walkthrough merge identified
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)
in the already locked curve25519-dalek 5.0.0. The advisory applies to the
x86-64 AVX-512 backend. The starter walkthrough changed documentation and
examples. The audit finding alone does not establish exposure in a particular
Kitrove build.

Select the registry's 5.1.0 release, the first version listed as patched.
Both crate archives match their published checksums and the source files Cargo
uses. The published update fixes the reported arithmetic bug. It also adds
point-decoding and variable-time scalar multiplication APIs and changes some
field arithmetic and precomputed tables. The locked consumers do not call the
new APIs. This review covers the package and integration change.

The Kitrove lockfile changes only the crate version and checksum. The registry
metadata retains the same runtime dependency requirements, features, and Rust
1.85 minimum. The build script is byte-identical. The crate retains BSD-3-Clause
and adds a copyright line to the license text. Rebind the reviewed lock digest
and regenerate the notice documents from the authenticated archives.

The candidate audit reports zero known vulnerabilities. It still reports the
existing unmaintained chrono 0.4.45 advisory, RUSTSEC-2026-0543. Keep the audit
policy and platform checks in place. This source change carries no application
version or packaging change.

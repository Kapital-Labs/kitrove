# Review of pin-project-lite 0.2.19

The public registry marks both our locked 0.2.17 and its immediate successor
0.2.18 as withdrawn. Upstream documents corrections to pinned destructor
validation in 0.2.19, including checks on the projected type and which
destructor forms may be combined. This is an upstream soundness repair, not
evidence that a Kitrove call site can trigger the issue.

- [Upstream changelog](https://github.com/taiki-e/pin-project-lite/blob/main/CHANGELOG.md#0219---2026-12-02)
- [Published crate metadata](https://crates.io/crates/pin-project-lite/0.2.19)

Both published archives matched the checksums in the corresponding lockfiles
and the registry. The production delta is confined to `src/lib.rs`. There
is no build script, added runtime dependency or changed licensing. Both
packages declare Rust 1.37 and Apache-2.0 OR MIT, and the two license files
are byte-identical. The source review covered the macro parsing and generated
destructor changes, not a proof of upstream correctness.

The only package-record changes are version and checksum. The existing
dependents are futures-util, Tokio and tracing. No Kitrove version, minimum
Rust version, dependency edge or registry source changes. The same fresh
advisory audit reported zero known vulnerabilities before and after the
update. The withdrawn-package warning is gone. The already-recorded
[chrono informational advisory](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)
remains unchanged.

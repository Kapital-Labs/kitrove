# Review of serde_json 1.0.157

The December 7 advisory scan flags locked serde_json 1.0.151 for
[RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html) and
[RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html).
The [registry](https://crates.io/crates/serde_json/1.0.157) lists 1.0.157 as
published and not withdrawn. It is the first version satisfying both patched
ranges. These are upstream parser issues, not proof of reachability from a
Kitrove call site.

The reviewed published archives match the registry checksums. The new archive
has SHA-256 `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc`
and records source commit `fb0e0849a5f39efdf2847519d762fd130ec9f290`.
Both versions declare Rust 1.71 and MIT OR Apache-2.0. Both license bodies are
unchanged. The changed build script generates patch-versioned private module
files under Cargo's `OUT_DIR`. It adds no network access or process execution.
Kitrove consumes the public API, not those private names.

Kitrove raises the declared minimum to 1.0.157 and updates that one registry
record's version and checksum. No other locked dependency record or edge
changes. The patch adds an upstream optional `foldhash` edge behind
`preserve_order`, which is not enabled by Kitrove's locked graph. Other
Kitrove dependency versions and the Rust 1.89 floor are unchanged. The release
notices were regenerated from the reviewed archive. The same compatibility,
license, source and full workspace gates still apply.

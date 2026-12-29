# Roadmap

Dates are intentionally omitted. Progress is gated by evidence, not calendar pressure.

Current release checkpoint (November 18, 2026): RC5.18 is a published evaluation
preview with verified Homebrew and matching website. The historical checkpoints
below record what was known at each implementation stage; they are not current
download or support statements. Use the [release claims ledger](launch/CLAIMS.md)
for availability and acceptance limits, and [product priorities](PRODUCT-PRIORITIES.md)
for the proposed usability and stable-launch gaps. Grok Bot remains a
[pilot proposal](integrations/grokbot/README.md), not a released adapter or service.

## Phase 0 — Foundation

Governance, product review, harness research, threat model, domain ADRs, and synthetic fixtures.

## Phase 1 — Skills vertical slice

Read-only inventory before initialization, six-state receipt-backed scan, directory and policy-supported standalone skills, adopt, plan, apply, compatibility, and four compiled tier-one adapters.

## Phase 2 — Cross-machine continuity

Git/filesystem backends, reverse edits, semantic conflicts, active-profile application, and local
bindings. Active-profile application and atomic multi-target batches are implemented. A bounded SSH
Git implementation now includes canonical URLs, explicit known-host authority, agent-only
authentication, shared smart-Git validation, fixed service commands, and CLI composition. Phase 2
also includes an explicitly selected, fixed-name HTTPS environment credential provider without
Kitrove storage or helper execution. Native Windows OpenSSH named-pipe evidence closes ADR-0028;
Pageant and ambient Git helper discovery remain explicitly unsupported.

## Phase 3 — Broader portable capabilities

Instructions, commands/prompts, agents/subagents, and basic MCP declarations, including consistent
adopt, inspect, apply, update, remove, conflict, and fidelity-reporting workflows where supported.
Standing instructions, prompt commands, and inert subagents have complete local lifecycles. ADR-0032
completes the phase with remote HTTPS declarations, local authentication bindings, and structured
shared-document ownership. Phase 3 is accepted at implementation head `4d5d343`. OpenCode V2
projection was deferred at that checkpoint until trustworthy harness-version evidence;
Phase 5 below closes that gate without reopening the completed portable lifecycle.

## Phase 4 — Packs and native preservation

Aggregate identity; complete pack create/adopt, list, inspect, apply, update, local removal, and
rollback workflows; native hooks/plugins/extensions at user and project scope; and the Gstack stress
test. Deterministic read-only pack list/inspect, shared bounded component traversal, and confirmed
atomic creation from existing members with one shared exact non-harness distribution source are
implemented. Plan/apply can also select one or more packs, expand their nested leaf assets through
the shared bounded resolver, and commit the resulting multi-target projection through the existing
atomic batch transaction. Exact-prior pack update replaces direct membership, re-derives and reports
every affected parent aggregate, and atomically commits the complete manifest/lock graph through the
shared crash-recoverable mutation transaction. ADR-0033 adds bounded machine-local pack application
claims to the same atomic receipt transaction; overlapping packs share ownership, while direct and
profile application takes retention precedence. This is the fail-closed prerequisite for coherent
removal. Exact-prior removal now atomically releases historical claims; deletes exclusively owned
skill, prompt-command, instruction, and MCP projections; coalesces mixed retained/removed regions
and entries once per physical document; retains receipts shared by another pack; and preserves
portable pack authority. Exact native-extension removal and rollback recovery are implemented for
existing claims without requiring continued executable trust. Explicit executable-bound Pi evidence
now authorizes new claims, and saved read-only Pi trust additionally gates project-scope application.
`pack remove` is the local deactivation
workflow: it releases local application claims and projections while preserving portable pack
authority. Bounded filesystem, Git HTTPS, and Git SSH history inspection now selects an exact prior
pack revision, plans a selective graft while preserving unrelated current authority, fetches and
installs only the required verified historical objects, and commits through the shared
crash-recoverable portable transaction. The confirmed `pack rollback` CLI exposes that workflow
with redacted text and JSON plans. Portable agents now use their existing typed policies and atomic
batch participant for confirmed first adoption, exact-prior update, direct/profile/pack application,
receipt-backed ownership, and exact direct or pack removal without a parallel mutation path.
Read-only distribution discovery and confirmed selective adoption now import one exact pack closure
from verified filesystem, Git HTTPS, or Git SSH Kitrove snapshot authority. Arbitrary third-party
repository resolution remains a separate source-provider feature rather than a sync-backend shortcut.
Project-scope Pi executable materialization is implemented behind exact local content trust,
executable-bound supported version evidence, and Pi's effective saved project trust.

ADR-0034 fixes the remaining rollback boundary: select an exact prior pack revision only from
bounded verified accepted snapshot history, graft its complete component closure into current
authority, re-derive affected aggregates, and commit through the existing portable transaction.
Backend history selection, exact historical-object recovery, and the rollback command are implemented.
Snapshot catalogs and the filesystem, Git HTTPS, Git SSH, retained-base, and local transaction
paths now carry exact portable and native instruction, prompt-command, agent, and MCP envelopes
through one shared bounded document-object dispatcher. This closes the history-object prerequisite
for rolling back mixed-capability packs.

## Phase 5 — Trust and ecosystem

Executable trust, provenance verification, trusted harness-version acquisition, and only then an
adapter/registry proposal if demand exists. Pi's explicit executable-bound probe is implemented and
fails closed unless version, exact-content, and target-scope authority agree. OpenCode V2 uses its
separately published `opencode2` identity; exact probe evidence now unlocks version-gated
instructions, commands, agents, and MCP targets and is bound into confirmation digests. Portable
skills retain the conservative current-policy fallback because current and V2 destinations and
formats are identical. Phase 5 is complete on Unix and Windows. Windows uses retained executable
and ancestor authority plus atomic Job Object containment, while saved Pi project trust uses a
bounded handle-derived read with current-user file ownership and DACL authority. Focused native
probe, user/project CLI plan/apply, confirmation revalidation, and Rust 1.85 evidence include the
complete CLI dependency graph.

## Phase 6: Public alpha

Fresh public repository; license; reproducible, signed macOS/Linux/Windows packages; install,
application-upgrade, and rollback workflows; docs; examples; and security disclosure. Tag-only
four-platform archive, checksum, installer, and public-attestation generation is implemented without
pull-request release jobs. Native hosted build and product signing evidence is complete for both
Mac architectures and Windows. End-to-end release and installer acceptance remains required.
ADR-0040 now defines application installation and upgrade as an external, version-pinned transaction
with offline rollback material. Archive intake, guarded replacement, crash recovery,
terminal retention/history and explicit offline upgrade/rollback command routing are
implemented. Windows terminal-history acceptance passed at `c97f2ea`; the command and
untouched-preparation recovery checkpoint at `bf3267f` passed full local validation and
focused native Windows run `34139864182`, including all 183 fresh-process invocations
and the command workflows. Final cross-platform release rehearsal,
authenticated bootstrap and real-artifact installer acceptance remain open.
The maintainer approved source publication to `Kapital-Labs/kitrove`; the public
repository now contains the product source. Local release
verification now pins its repository and organization IDs. Installer-specific offline
authentication shares the application verifier while retaining a separate opaque
result. Read-only commands now select exactly one authenticated application or
installer bundle from bounded GitHub JSONL collections. Trusted first acquisition
and signed bootstrap acceptance remain unfinished.
These implementation checkpoints
do not mean Phase 6 or public production support is complete.

Signing checkpoint (2026-09-09): local Apple Silicon CLI/installer notarization and
scoped native Windows Authenticode, publisher, timestamp and archive verification
have passed. The Windows rehearsal's temporary federation and signing role are
removed. The September 16 checkpoint below supersedes the earlier pending Intel Mac
and hosted archive evidence. Offline bootstrap/container, public release provenance
and two-version acceptance remain required. No release is
published and production signing activation remains disabled.
Subsequent credential checkpoint: the operator approved Apple credential custody;
isolated hosted check `34365796564` passed. That check covered the minimal credential
workflow; it did not establish product signing acceptance. Product source publication
has since completed without publishing private development history.
Explicit signing Keychain selection is implemented for both Apple native tools;
the subsequent tiny-fixture rehearsal `34378308650` passed signing/notarization and
cleanup. The temporary Keychain lifecycle now wraps existing CLI/installer archive
preparation in the disabled production workflow. Windows provisioning is complete:
the dedicated public GitHub identity has only certificate-profile signing access.
PR #4 added a protected, non-publishing product rehearsal; post-merge CI passed on
all supported platforms at `5481b2c`.

Hosted product checkpoint (2026-09-16): rehearsal
[`35118722213`](https://github.com/Kapital-Labs/kitrove/actions/runs/35118722213)
passed for the actual CLI and installer on Apple Silicon, Intel Mac and Windows at
`1267b8438276d70fd3f083cfa9e4a8576a31178b`. It includes signing, Apple notarization,
credential cleanup and final archive verification. Main CI and the advisory audit
passed on that revision. Evidence was preserved and its archive checksums verified;
temporary rehearsal activation was removed. This closes the hosted product signing
gate, not public provenance, installer execution or production release acceptance.

September 22 implementation checkpoint: the Mac-only hosted DMG rehearsal
`35224395532` passed for both architectures, its evidence was preserved and verified,
and temporary signing authorization was removed. Opaque container provenance
authentication now reuses the existing offline verifier. The read-only
`verify-installer-container` command adds strict local image intake without mounting
or execution. These close implementation checkpoints, not trusted binary bootstrap,
real production-tag provenance, or clean-machine launch acceptance.

The remaining release work is:

1. Establish and test trusted first acquisition of the installer. Implement the
   approved stapled Mac DMG direction in ADR-0043 and prove the real offline
   first-launch path before promising that support.
2. Demonstrate first installation, two-version upgrade, failed or interrupted upgrade
   recovery, and rollback on macOS, Linux and Windows with the real release artifacts.
3. Validate all release archives, checksums and exact GitHub provenance. Review the
   download instructions and security-reporting process, then obtain approval for
   production activation and a release-candidate publication.
4. Run a bounded public alpha against the supported capability and tool combinations
   before declaring stable production support.

Execution order, evidence requirements and approval boundaries are tracked in
[release acceptance](RELEASE-ACCEPTANCE.md). Two-version acceptance requires an
explicitly approved release-candidate pair; a nonpublishing rehearsal cannot satisfy
the production verifier's tag/workflow/provenance policy.

ADR-0037's identity-bearing, mutation-lock-only, globally bounded quarantine cleanup is implemented
for Unix transaction coordinators at implementation head `40b1a6f` and for Windows at implementation
head `b6b0492`. Windows uses complete 128-bit native identity plus handle-relative, no-replace move
and exact deletion primitives; legacy retained names remain permanently non-authoritative. ADR-0038's
handle-bound private directory/file ACL enforcement and shared retained-tree validation are accepted
with native Windows runtime evidence. Stable failure behavior and the explicit operator repair
boundary are documented in `docs/QUARANTINE-RECOVERY.md`.

## Agent-safe CLI workflows

This bounded milestone is required before advertising autonomous agent use.
It builds on the existing capability lifecycle and transaction machinery, not
general package management or a second mutation engine. It must not delay
distribution approvals or time-sensitive repository metadata renewal.

- [ ] Consistent read-only previews and exact-digest approval for adoption,
  pack creation/update/import, application, and removal. Materialization's first
  increment is defined in [ADR-0049](adr/0049-agent-materialization-approval.md);
  pack authoring, removal, and adoption/update approval are described in
  [ADR-0050](adr/0050-agent-pack-authoring-approval.md),
  [ADR-0051](adr/0051-agent-removal-approval.md),
  [ADR-0052](adr/0052-agent-adoption-approval.md), and
  [ADR-0055](adr/0055-agent-pack-import-approval.md).
  Implementation alone does not complete this milestone.
- [ ] Stable, documented JSON plans/results and exit codes, including stale
  approval, conflicts, unsupported capabilities, trust requirements, and recovery
  errors. Unattended commands must never wait for interactive input.
  [ADR-0057](adr/0057-agent-json-errors.md) adds opt-in versioned code-only
  error envelopes; broader result-contract consistency remains a separate gate.
- [ ] Approval binds the selected content, destinations, ownership changes and
  other effects. Changed plans require fresh authorization; no automatic
  reapproval, credential transfer, implicit executable trust or unattended
  recovery is permitted. A digest protects plan freshness, not user identity.
- [x] Bounded end-to-end agent acceptance on real Mac and Linux machines: package a
  synthetic capability, transfer it, inspect and approve the destination plan,
  apply it, return an edit, and prove stale approval and unmanaged-file
  protection. Authored-pack candidate `85ac15f` passed the closed-stdin synthetic
  skill roundtrip, including member provenance, reverse edits, historical claim
  removal, rollback and machine-local authority exclusion. This is not acceptance
  of live harness execution, every capability/transport, or cloud support.

Deliver these as reviewed, independently tested increments using the existing
planning and commit coordinators. Keep ordinary interactive workflows compatible.
See [agent workflow](AGENT-WORKFLOW.md) for the current interface and limitations.
An MCP server remains optional and demand-driven after the CLI contracts are
proven; any future wrapper must reuse those same authority boundaries.

## Optional user-owned cloud sync

Deliver after the four near-term items in the [product priorities](PRODUCT-PRIORITIES.md):
native tool acceptance, the real two-computer Git workflow, support and pack
updates, and consistent automation contracts. Cloud sync is optional storage in
an account the user controls. It is not a hosted Kitrove service or a registry.

- [ ] Start with one AWS S3 bucket and an explicit collection prefix. Upload
  verified immutable objects create-only. Publish the collection head only when
  its observed ETag still matches, and do not use the ETag as a content digest.
  Qualify other S3-compatible providers individually. See [S3 conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html).
- [ ] Native Google Cloud Storage and Azure Blob Storage backends.
- [ ] Consider Dropbox/Google Drive convenience integrations only after demand and
  separately reviewed conflict and consistency semantics justify them.
- [ ] Shared backend contract: immutable verified objects, conditional head updates,
  bounded history, explicit conflicts, recovery and corruption/concurrency tests.
- [ ] Operation-local least-privilege authentication; never credentials in packs,
  portable manifests, evidence or transferred machine state. No implicit execution,
  trust, automatic approval, or replacement of tool provenance with bucket location.

The [offline S3 tests](review/s3-transport.md) cover conditional publication,
recovery and HTTPS against a local test server. Live provider access and
user-facing cloud sync are still pending. Locally authored packs are defined in
[ADR-0056](adr/0056-locally-authored-packs.md); bounded synthetic skill acceptance
passed as described above. Provider-specific acceptance remains future work.

## Engineering sustainability gate

Large-module splitting and shared filesystem-traversal utilities are required engineering work rather
than user-facing phases. Establish tested shared traversal and validation contracts first, then split
modules along demonstrated planning, validation, mutation, recovery, and persistence boundaries.
Refactors must remove verified duplication, preserve platform-specific security handling, and complete
before additional feature work enlarges an affected area.

## Explicitly unplanned until after v1

A Kitrove-operated hosted cloud service, desktop GUI, enterprise policy server, marketplace monetization, general package
management, and credential storage. Using an operating-system or Git credential provider is in scope;
persisting credential values in Kitrove is not.

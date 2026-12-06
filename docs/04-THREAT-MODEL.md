# Threat Model

**Status:** Public-alpha release-candidate threat model
**Review trigger:** Any new source type, executable capability, sync backend, secret resolver, or public adapter interface.

## Security objective

Move agent capabilities without turning synchronization into a path for credential theft, arbitrary code execution, silent instruction injection, or destructive filesystem mutation.

## Protected assets

Harness credentials, API keys, private sources, work/personal identity boundaries, portable-state integrity, harness configuration integrity, trust decisions, provenance, receipts, release signing identities and keys, private development history, and the filesystem outside managed destinations.

## Trust boundaries

```text
remote source -> resolver -> untrusted captured object -> inspect/classify -> trust -> staging -> managed destination
remote sync state -> transport -> semantic merge -> local portable state
local binding resolver -> transient secret -> target process/config
verified executable object -> machine-local exact-content trust -> fresh plan -> recovery journal -> Pi auto-discovery root
private staging tree -> approved source manifest -> materialized clean tree -> secret scan -> fresh public repository
reviewed source revision -> pinned CI workflow -> release build -> signing identity -> public artifact
```

## Adversaries and failures

Malicious publishers, compromised repositories, careless collaborators, accidental credential capture, generated-state scanning, path traversal, source-layout aliasing, malicious plugins/hooks, receipt or recovery-journal tampering, stale or over-broad executable trust, adapter deletion bugs, merge bugs, stale harness assumptions, active probe execution, lockfile substitution, private-history disclosure, compromised CI dependencies, release-artifact substitution, signing-key exposure, and secret leakage through logs or process arguments.

## Content classes

- **Data-only:** static content; still capable of influencing an agent.
- **Agent-active:** instructions, skills, prompts, and agents.
- **Executable:** hooks, plugins, extensions, scripts, binaries, installers, and lifecycle commands.

## Key threats and mitigations

### Local dashboard

ADR-0080 confines optional browser access to a foreground IPv4 loopback
listener. A reviewed source pin binds its socket and response-stream code.
Exact Host and same-origin writes plus an ephemeral session token protect local
collection actions from unrelated websites. The browser receives text and
embedded assets only, never interpolated HTML from skills. Bound request framing
and avoid CORS, external resources, cookies or background service state.
An authenticated request alone cannot approve a write. The matching current
plan digest must also be explicitly confirmed, with existing rechecks at commit.
Bulk placement rechecks the exact selected skills and what was excluded before
invoking the existing atomic planner. Optional confirmed-action history uses a
bounded, guarded machine-local file. It contains no raw output or write
authority and is not part of the synchronized collection.
Undo requires the recorded receipt fingerprint to match current state and an
exact removal plan. Duplicate cleanup rechecks the matching shared copy and
refuses edited or pack-owned managed copies. Known-source pack intake verifies
the selected revision and objects through the existing backend. The browser
cannot construct backends, collect Git credentials, or grant executable trust.
Do not share the session address. This is not isolation from software with
control of the local browser or user account.

### Agent command-server pilot

ADR-0077 exposes only fixed read operations on a private synthetic collection.
Model input cannot choose commands, paths, environment, credentials, trust or
writes. Closed schemas, bounded frames/output and minimal result projection keep
raw skill content, private paths and provider errors outside the Bot response.
Collected instructions remain untrusted data. Pin the operator's trusted CLI,
validate the private no-follow fixture and stop on recovery or unknown control
files. A plan or MCP read-only hint never authorizes another action.

The POSIX runner reserves the leader's PID until all group signals finish,
checks terminal cleanup and stops the session on uncertainty. Windows and missing
native ownership primitives refuse. These are bounds for a trusted CLI, not an OS
sandbox against its owner, detached processes or an uncatchable outer death.
Provider connection/data transfer remains separately approved; a source prototype
and local protocol proof do not establish live account acceptance or Bot isolation.

### Nested native inspection cleanup

Read-only Apple ticket validation uses the private owned boundary in ADR-0069.
Its exact Python supervisors reconcile closed nested start/finish records under
one absolute deadline. Missing/uncertain inner cleanup prevents credential-state
deletion and subsequent controls; a successful signal or native exit alone is not
cleanup. This does not contain hostile processes or guarantee disappearance after
an uncatchable outer termination. All original native/image/source checks remain
mandatory; no signer, notary, attachment retry or live invocation is authorized.

The separately approved ADR-0070 recovery is validation-only: at most3 calls on
one retained image and original deadline, requiring the exact complete bounded
connection-loss68/-1005 class and opaque cleanup proof between calls. Unknown,
contradictory, changed-image, cancellation or deadline evidence refuses. Closed
source/image-bound V2 evidence retains each failure and cannot downgrade to legacy
V1 acceptance. Final native0 still requires every original signature/payload/source
check and the complete verifier exit0. No cached-success or unstapled fallback,
side-effect retry, longer lifetime or live signing permission is introduced.

### Credential synchronization

Use explicit portable/local schemas, adapter exclusions, known-auth path deny rules, canary secret tests, symbolic bindings, redaction, and a future `inspect-portable` command.

### Arbitrary upstream execution

Fetch and inspect without execution; inventory executable content; require local trust; support exact-hash trust; never run arbitrary installers automatically.

### Executable trust inheritance

Trust only the independently verified exact native object hash in machine-local state. Bind layout, paths, modes, bytes, entrypoint, and native identity into that object. A changed object returns to unreviewed, denial overrides prior trust, and portable synchronization never transports or infers the decision.

### Auto-discovered executable placement

Keep preservation, trust, and destination mutation as separate confirmations. Re-verify trust before selecting or mutating the destination; confine the first supported target to the compiled Pi user-extension root; require receipt ownership for replacement; never launch Pi, import TypeScript, resolve modules, or install dependencies.

### Local transaction substitution

Serialize trust, adoption, skill, extension, and synchronization mutations through the reviewed local-state interlock. Bind recovery journals to the complete old/new authority tuple, exact staged hashes, operation policy, and confined paths. Unknown, malformed, cross-operation, redirected, or concurrently changed recovery evidence fails closed without deleting it.

### Prompt supply-chain attack

Classify Markdown instructions as agent-active, retain provenance and diffs, pin sources, and never equate text-only with safe.

Guided bulk adoption approves only an explicitly displayed ordered set of exact
plans. Numbered exclusions bind the original scan, not a fresh list. Fresh commit
planning must match each preview digest; source/state changes or pending recovery
stop later items. Names, loss reasons and omissions remain visible. No blanket
future approval, implicit overwrite, trust, Apply or sync follows from collection.
See ADR-0047. Enter at selection only previews recommendations. Following a
complete nonempty preview, a separate Enter or y explicitly approves only that
displayed exact set; EOF, invalid input, cancellation and an empty set never
grant approval. Every fresh per-item check remains mandatory. Immediate keys
restore the prior input mode before any operation; other confirmation boundaries
and defaults are unchanged.
Queued trailing Enter/repeats are discarded before another terminal question;
read-ahead cannot become consent for an unseen preview. Cancellation and input
drain/restoration failures stop rather than granting fallback approval.

An explicit setup `from TOOL` filter chooses only observations from that tool in
the displayed scan; it does not merge same-name native sources or infer ownership.
Original-number exclusions, full ready-plan fidelity/loss output and fresh exact
commit checks remain mandatory. Skipped-item details may be summarized with full
details on request; an empty ready set grants no adoption authority or success.

The setup-only numbered source choice after an empty duplicate preview narrows
the current original inventory indices, never restoring exclusions or granting
adoption. Kitrove treats a selected compatibility observation as a second view
of a selected native source only when their captured path, scope, layout, name
and exact source hash agree. The native observation supplies the existing
adoption plan. Separate source paths require a choice for a repeated name,
even when their bytes match. A fresh complete preview
and separate approval remain required; read-ahead barriers still prevent a
trailing Enter from becoming consent. Occupied names are not evidence of matching
content or prior adoption. See the November9 ADR-0047 amendment.

### Path traversal and symlink escape

Interactive scan may hand off to guided collection only on the displayed Add to
collection key. Keep the original capture selection and exact observed identities;
never substitute an all-harness or user-only rescan. Collection initialization and
adoption retain separate confirmations and fresh lifecycle/digest checks. Browsing,
JSON, verbose and non-terminal scan remain non-mutating. A post-handoff exit must
not claim no files changed; already completed steps remain on later failure or quit.

Normalize paths, reject absolute and parent-traversal entries, inspect symlinks, stage in isolated directories, and test cross-platform edge cases.

### Aggregate scan exhaustion

Bound discovery globally and apply request-wide capture file-attempt and byte budgets in addition to per-candidate limits. Repeated reads through overlapping roots consume the global budget again. When capture capacity is exhausted, stop opening content and retain remaining safe locators as unknown.

### Unreadable managed-instruction output

Refuse insertion when a co-owned document has reached its existing managed-region
ceiling. Single and coalesced planners share that pure guard before mutation;
same-region updates remain allowed and all surrounding bytes are preserved.
Do not raise limits, truncate another region or repair invalid input implicitly.
See ADR-0064.

### Profile graph stack exhaustion

Validate flat profile-parent graphs iteratively with completed-node memoization
and per-walk cycle detection. A valid deep chain must not exhaust the native
thread stack, and deep or disconnected cycles still return the existing closed
validation error. Intake byte/record limits remain unchanged. See ADR-0063.

### Source-layout aliasing

Include the layout tag, original document name, modes, and raw bytes in exact identity. Keep portable projection identity separate. A standalone file cannot satisfy a directory receipt through equal portable content.

### Destructive ownership mistake

Require receipts, compare hashes, plan destructive operations, preserve backups, and treat unmanaged content as advisory rather than removable.

Atomic-batch rollback resumes only persisted journal progress after interruption;
it does not repeat prohibited transitions or broaden destination ownership.
Target removal/restoration and terminal artifact cleanup retain exact identity
checks and never overwrite later user changes. See ADR-0062.

### Silent capability loss

Require fidelity results and structured reasons, golden and round-trip tests, and native preservation.

Portable skill projection reports omitted native-only frontmatter with a fixed
redacted reason. Adoption consumes the projector's complete loss report;
cross-harness results cannot claim full portability after such an omission.
Exact native source bytes remain preserved. See ADR-0060.

Present MCP activation switches must be booleans. Malformed values block portable
intake and exact-native object decoding rather than becoming an enabled portable
declaration. Diagnostics retain fixed reasons, not authored values. See ADR-0061.

### Sync-state compromise

Use hashes and immutable resolutions, review executable changes, retain provenance, and add optional signing only after the core model is stable.

Retained sync history is an aggregate of already bounded verified objects, not
one skill. Verify only its reconstructed exact files and their directory
ancestors and existing empty envelope payload directories, retaining file/byte
budgets and same-handle no-follow/private-state checks. Unknown entries or changed bytes refuse without changing the selected
base. Individual skill traversal limits remain unchanged; interrupted base
commit resumes journal-bound publication evidence, never a fresh upload.

### Private history or source-boundary disclosure

Never change the private staging repository's visibility or publish filtered history. Materialize a fresh tree from the copyright-holder-approved include set, require the private continuity set to be completely absent, inspect the exact file list, reject links and credential-like filenames, run a whole-tree secret scan, and create clean public commits only after separate authorization.

### CI and release supply-chain compromise

Keep workflow permissions minimal, pin reviewed third-party actions and release tools, bind builds to an accepted source revision and locked dependency graph, inspect archive contents, build supported platforms reproducibly, verify signatures and checksums from an isolated consumer context, and keep signing material outside source, logs, caches, and portable state. Repository creation, package publication, and signing identities remain separate approval gates.

Platform signing uses an isolated copy of the validated release executable. Native
signature verification and Apple notarization must succeed before final manifest,
checksum and provenance generation. Retain the signed file identity and bytes through
verification; a signer failure cannot publish unsigned output. Hosted signing remains
disabled until protected credential/tool provisioning is separately approved. The
release tool never exports a key or enrolls a signing provider automatically. See ADR-0042.

The hosted Apple operator wrapper owns each native process group through completion,
timeout and cancellation. Confirm descendant termination before Keychain cleanup;
if that cannot be confirmed, refuse success and preserve the private temporary
credential directory for ephemeral-runner destruction. Notarization diagnostics
retain only validated submission IDs, fixed statuses and artifact/source/target
bindings. Raw provider messages, account details and credential-bearing paths never
enter logs. These diagnostic receipts grant no retry or release authority. See ADR-0059.

One separately approved existing-image diagnostic may use repository-scoped
Actions-read only to fetch a fixed producer/artifact/ZIP/component-hash-bound ARM
input before its fixed expiry. Its native step receives no token or signing
credentials. Strip Authorization at the closed HTTPS blob redirect, parse bounded
exact ZIP members in memory, and preserve the original snapshot. Attempt-one and
single-run guards permit only one ticket attachment on a fresh private copy;
strict Developer ID and native ticket checks remain mandatory. Output only closed
error categories, numeric codes and exact hashes. No image upload, new submission,
signing, product execution, trust/network workaround or release authority follows
from this copy-only diagnostic. Missing/expired input refuses without refresh.
See ADR-0059; this explicit token-read grant is not an artifact-only server grant.

Apple artifact CPU targets are independent of the reviewed macOS build host CPU.
Current publication selects only Apple Silicon macOS, alongside x86-64 Linux and
Windows; Intel signing refuses before credential use. Historical Intel archive
recognition remains separate from this closed publication selection. Old releases
remain verifiable under their exact reviewed source/policy; missing current
artifacts or extra Intel artifacts cannot satisfy complete publication inventory.
The pinned build tool must match the host, while product/archive verification
matches the artifact target. Cross-compilation grants no execution, firewall
change, signature bypass, retry or publication authority. All native verification
and final source/target-bound attestations remain required. See ADR-0065/0067.

Release archives require reviewed third-party notices, complete locked inventory
and license text as exact named companions before signing. Reproduce checked-in
material from checksum-bound source archives and tracked supplements, without
extracting or executing upstream content. Reject missing, empty or stale material;
do not relax path/mode/size/signature/provenance gates. See ADR-0066.

### Secret resolver leakage

Never log resolver output; minimize exposure; avoid argv where possible; use transient values; prefer target environment references over materialized values.

### Adapter version drift

Production scan reports unknown version and runs no harness process. Typed callers may supply verified evidence that selects a documented policy line. Unknown versions use conservative read-only rules and block later destructive behavior when evidence is missing.

### Active harness probing

Keep process execution and network APIs out of scan. A future diagnostic probe requires a separate command, consent model, and threat review. Process-spawn sentinels cover every C2 policy.

### Local receipt tampering

Use restrictive permissions, scoped receipt identities, normalized destinations, per-record shape checks, plans for destructive operations, and explicit local state boundaries. One malformed receipt cannot prove ownership or hide valid sibling receipts during scan.

## Secret boundaries

Portable state may include a binding name and placement rule. It may not include resolved values, OAuth tokens, API keys, cookies, credential databases, or password-manager exports.

## Logging rules

Never log environment-variable values, resolver output, or full secret-bearing target configuration. Use redacted wrappers and apply the same rules to JSON output and error chains.

## Public-release gates

Private native-inspection lifecycle/output mechanics have one shared source,
with only exact reviewed launch exceptions; neighbouring files remain denied.
The ADR-0068 extraction alone adds no caller or retry. The closed ADR-0069 ticket
caller preserves the outer supervisor's cancellation/cleanup contract and refuses
uncertainty, rather than hiding a surviving nested group behind an outer cleanup
claim. Neither prerequisite grants automatic recovery or live signing authority.

Independent threat-model review; secret scanning; archive and path traversal tests; Windows filesystem tests; dependency audit; complete executable trust UX; supported-version policy; canary credential tests; and no known silent-loss path.

## Required security fixtures

- directory containing `.env` canary
- standalone Markdown with credential metadata and an unsupported source position
- archive with `../` entry
- symlink to a credential file
- pack with setup/postinstall script
- stale receipt pointing to user-replaced content
- malformed receipt beside a valid sibling receipt
- process sentinel proving scan launches no harness binary
- sync conflict touching an executable variant
- resolver returning a known secret followed by failure
- unknown future harness version
- adapter omission that must produce `Partial`

### Tool-first guided installation and content-status confusion

A selected tool, same-name discovery observation or matching native content is
not ownership, trust, runtime loading or write permission. Setup compares native
content only through manifest-authorized no-follow object loading; missing,
other-tool or unverifiable variants remain unverified. Grouping copies retains
original observation IDs/numbers and grants no merge or preferred-source authority.

The tool-first menu delegates every destination and write to existing exact
materialization plans. Shared tool version-selection rules prevent both unused
skill probes and omitted required Pi/OpenCode gates, including pack leaves.
Project scope is explicit; no tool is launched, configured or trusted implicitly.
Filtered bulk selection is limited to visible matches. Paged summaries preserve
full plan details, fidelity loss and connection effects before approval. Pending
keystrokes cannot approve a later preview; source/destination/state revalidation
and unmanaged ownership refusal are unchanged. See ADR-0073.


## Text-helper skill placement

Eligible scripts remain Executable even in regular mode. Collection stores only bounded verified objects; placement requires a private machine-local decision for the complete asset revision. Full portable/native risk and format validation precedes review, and locked commit reloads every component. No approval is copied through sync. A changed helper, native variant, principal document or recorded mode changes the subject and requires review again. Script inspection escapes terminal controls and never imports or executes payload code.

Apply planning verifies the selected portable object and local decision before destination discovery; fresh confirmation and atomic commit bind source, destination and full local state. Executable-mode staging needs a sealed exact-tree approval. Ordinary staging still refuses executable modes, and platforms unable to preserve them fail before writes. Credential/native lifecycle/compiled payload guards remain. Receipt-backed removal can proceed after denial using exact ownership evidence; denial alone does not delete deployed files or revoke tool permissions. Existing rollback and provider credential boundaries remain unchanged.

Claim-only retention of a denied shared script requires the exact previously placed complete asset revision and present rendered bytes/modes. Its sealed NoOp plan preserves the existing receipt and trust decision; temporary NoOp staging cannot authorize installation, restoration, update or reassociation. Removing the last owner still uses exact receipt-backed removal.

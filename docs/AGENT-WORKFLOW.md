# Agent-facing plan and approval workflows

Agents can inspect and invoke Kitrove through its CLI. No MCP server is required.
The agent must still obtain the user's authorization for the selected operation;
a digest is a stale-plan safeguard, not a substitute for that authorization.

The new adoption, pack, application and removal approval interfaces described
here, including `--authored` and `--json-errors`, are post-RC4.2 development work.
They are not included in the immutable published RC4.2 packages. Use a build that
contains the corresponding changes on each machine; merging these changes does
not update installed clients or publish a new release.

## Refuse interactive execution

Use a build that supports the leading `--non-interactive` selector to fail
before dispatching commands that might prompt, even if stdin is still open:

```sh
kitrove --json-errors --non-interactive plan --asset review --target codex --json
```

Place `--non-interactive` after optional `--json-errors`, before the command.
Use the same selector for the separately approved `--confirm` invocation.
Interactive setup, Configure, `ui` and operator-only `lock` repair return exit 2
with `cli.interactive_required`. Scan needs `--json` or `--verbose`. Adoption,
placement, removal and pack changes require explicit preview or confirmation
flags. Legacy `--yes` pack authorization is refused. Explicit initialization,
read-only queries and existing exact-digest trust and recovery commands retain
their ordinary interfaces. Retained-file preservation is currently macOS-only.

Select `--git-env-credentials` for HTTPS Git operations (including remote pack
reads). Kitrove uses the existing operation-local credential provider if a
challenge needs authentication. Existing pinned SSH or filesystem selections
need no additional flag. The selector prevents Kitrove terminal prompts. SSH
agent authorization remains subject to the agent provider, so establish
unattended SSH access separately. An interrupted sync blocks non-interactive `sync apply`
with `sync.recovery_required`. Use the operator recovery workflow, review the
outcome, then generate and approve a new plan.

## Machine-readable results and failures

Put `--json-errors` first to opt into versioned JSON errors on stderr.
For example, run `kitrove --json-errors --non-interactive adopt ... --plan --json`.
A handled operational or usage error emits only the code envelope
`{"schema_version":1,"error":{"code":"..."},"exit_code":1}` (exit 1 or 2 as
appropriate), with empty stdout. No raw diagnostic message or input content
is included. Use the command's `--json` flag for its own stdout report.
Without the error selector, human errors use their ordinary format. See
[ADR-0057](adr/0057-agent-json-errors.md).

With `--json` and the two leading selectors, interpret the exit code,
output stream and command's report together.

| Exit | Stream | Meaning |
| --- | --- | --- |
| 0 | stdout | Completed command or successful preview. Inspect the command-specific result fields. |
| 1 | stderr | Operational error or refusal, with the versioned error envelope. |
| 1 | stdout | A structured adoption block (`phase: blocked`), which may include a diagnostic digest. |
| 2 | stderr | Invalid usage or interactive entry point refused, with the versioned error envelope. |
| 3 | stdout | Structured attention or conflict report, such as scan, status, doctor, trust audit or blocked sync planning. |

A scan with exit 3 can contain valid adoption candidates. Inspect the
inventory and findings before selecting observations for exact planning.
Unknown codes or unexpected report shapes require review. Never infer retry,
approval or permission from a nonzero result. Use `--non-interactive` with the
documented explicit forms and closed stdin. Legacy interactive prompts may
precede an error message. Guided setup, process termination, panic and
output-stream failure are outside the error-envelope contract.

For synchronization, `--json` reports carry `schema_version: 1` and
`operation: sync_plan` or `operation: sync_apply`. A ready plan also
includes its disposition, approval digest and transfer summary.

| Operation | Status | Exit | Interpretation |
| --- | --- | --- | --- |
| `sync_plan` | `ready` | 0 | A reviewed plan may be confirmed with its `plan_digest`. |
| `sync_plan` | `blocked` | 3 | Conflicts are listed and there is no approval digest. |
| `sync_apply` | `committed` | 0 | The confirmed transaction completed. |
| `sync_apply` | `recovered` | 0 | Recovery completed. Legacy recovery of an earlier interrupted transaction supplies no new plan digest. |

Use the operator recovery workflow for an interrupted transaction when
using `--non-interactive`. Obtain a fresh preview and approval for each
subsequent transaction.

Use the digest field from the matching successful preview and obtain approval
for its complete effects. The existing JSON contracts have different
digest field names.

| Preview command | Field to pass to the matching `--confirm` |
| --- | --- |
| `plan` (for `apply`) | `batch_digest` |
| `remove --plan` or `pack remove --plan` | `batch_digest` |
| `pack create --plan` or `pack update --plan` | `digest` |
| `pack adopt --plan` or `pack rollback --plan` | `digest` |
| `adopt --plan`, including `adopt --update … --plan` | `plan_digest` when `phase` is `planned` |
| `sync plan --json` | `plan_digest` when `status` is `ready` |
| `trust plan --json` | `plan_digest` when `phase` is `planned` |
| `recover plan --json` (macOS) | `plan_digest` when `outcome` is `preview` |

Stop on a blocked report. Approve only the exact successful plan digest
for the intended command.

## Preview, approve, apply

Run the read-only plan with explicit collection, assets and destinations:

```sh
kitrove plan --environment /absolute/path/to/collection \
  --asset review --target codex --json
```

Review the complete result, including destinations, fidelity/blocked results and
pack ownership when applicable. Keep the returned **`batch_digest`**.
Single-item plans also contain `plan_digest`, which is not whole-batch approval.

After approval, repeat the same selection:

```sh
kitrove apply --environment /absolute/path/to/collection \
  --asset review --target codex --confirm 'blake3:APPROVED_BATCH_DIGEST' --json
```

Replace the placeholder with the exact returned value. This form does not prompt
or read stdin. It recomputes the plan, rejects changed authority, revalidates, and
uses the existing receipt-backed atomic transaction. It does not install tools,
move credentials, grant executable trust, or overwrite unmanaged destinations.
Do not automatically approve a newly generated digest after a stale-plan error.

A pending or invalid batch journal stops both `--non-interactive plan` and
confirmed apply before they produce a new approval or perform a write. Handle
recovery explicitly through the existing operator workflow, review its outcome,
then generate and approve a new plan. Do not delete journals or local state to
force the command through. The ordinary interactive `apply` workflow is unchanged.

## Pack authoring

Preview grouping existing members without changing the collection:

```sh
kitrove pack create --pack suite --member tooling --plan --json
```

For tools captured from native harnesses or multiple origins, explicitly use
`pack create --authored --pack suite --member tooling --plan --json`, and repeat
`--authored` with the exact approval digest. This creates an authored aggregate,
not a claim that its members share an upstream distribution. Each member retains
its original provenance. Update preserves the pack's mode automatically and still
requires its exact prior revision. Both machines must support authored packs;
older clients reject the new source kind. Cloud backends remain roadmap work.

After reviewing and approving the full plan, repeat the selection with
`--confirm <digest>` instead of `--plan`. Use the returned `digest`, not a pack
revision. `pack update` supports the same flags and still requires
`--expected-prior <pack-revision>`. These modes do not read stdin; the flags are
mutually exclusive. Existing interactive behavior is unchanged.
Without `--json`, the preview shows which members would be added or removed
and how many other packs would get new revisions. The exact digest and revision
details follow the summary.

The approved commit refuses pending portable recovery under the environment lock.
It changes only portable pack authority, never installed projections or trust.
A fresh plan is required after changing members, collection authority, or
handling recovery. Do not automatically approve a replacement digest.

## Adoption and exact-prior updates

`adopt --plan` previews a selected current scan observation without writing or
reading stdin. After operator authorization, repeat the identical selection with
`--confirm <digest>` instead of `--plan`, using the returned `plan_digest`.
The flags are mutually exclusive. This applies to skills, instructions, prompt
commands, agents, MCP entries and native extensions within their existing
capability policies.

`adopt --update <asset-id> --expected-prior <content-hash>` accepts the same
approval flags. Existing source eligibility and receipt requirements remain:
approval does not turn an unmanaged standard-root file into a managed update.
Skill/instruction approved updates require an initialized local-state directory;
they do not silently initialize one. Native extensions remain executable and
require separate machine-local trust before application.

Neither mode performs recovery. A pending adoption journal stops preview;
approved commits also refuse pending recovery under their mutation locks,
including the portable sync journal used by native extensions.
Even a valid pending journal from the same plan requires operator recovery and
fresh review. Stale approval never triggers automatic reapproval. Interactive
adoption and its explicit recovery behavior remain unchanged.

## Other operations and limits

Direct `remove` and `pack remove` also accept mutually exclusive `--plan` and
`--confirm <batch_digest>`. Preview does not recover earlier transactions or
change files. Approval covers the complete receipt-backed batch, including
retained pack co-owners. Pack removal still requires `--expected-prior` for the
historical application revision. Modified or unmanaged destinations are refused,
and portable assets remain in the collection. These flags do not add support
for new asset kinds: direct removal currently supports instructions, prompt
commands, agents and MCP entries; skill/extension removal uses existing pack
ownership where available.

`sync plan` / `sync apply --confirm` and `trust plan` / `trust apply --confirm`
already have explicit digest approval. Sync can publish as well as receive.
Each machine keeps its own credentials, bindings, trust and receipts.
Human-readable sync errors can point to the SSH host key, authentication, Git
connection or shared folder. The `--json-errors` contract still reports
`sync.backend_failed` without connection details. Verify the fingerprint with the
Git provider or administrator before changing a saved SSH host key.

Pack adopt/rollback also support `--plan` and `--confirm <digest>`, mutually
exclusive with each other and legacy `--yes`. Repeat the same remote and pack
selection; rollback still requires `--expected-prior` and `--to`.
Preview performs verified remote history/object reads without committing
collection or native authority. Backends may perform temporary/cache writes
and network access. It refuses pending adoption recovery; approved commits
also refuse other pending portable recovery under lock, before cleanup.
Exact objects, history selection and local authority are still validated.
Legacy interactive/`--yes` behavior is unchanged; `--yes` is not approval of
a previously inspected digest. None of these operations grants executable trust.

Guided `init` and `configure` require a terminal; explicit initialization is
available for scripts.

The native Mac/Ubuntu RC4.2 acceptance covered a synthetic directory skill,
filesystem-backend transfer, reverse editing, exact native preservation, local
canary exclusion, conflicts, and unmanaged-target refusal. It does not establish
live harness execution, all capability types, all transport providers, or stable
production support.

The authored-pack candidate at `85ac15f` additionally passed a closed-stdin real
Mac/Linux filesystem-backend roundtrip: native adoption, explicit authored pack
creation, selective import, apply, Linux member update, reverse Mac apply,
stale-digest refusal on both machines, unmanaged-target refusal, historical
pack-claim removal and rollback. Member provenance and machine-local authority
boundaries were checked. This remains synthetic skill acceptance, not live
harness execution, all capability types, or cloud support.

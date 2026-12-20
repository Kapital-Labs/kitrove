# ADR-0082: Explicit non-interactive CLI execution

- Status: Implemented for source review
- North Star: NS-05, NS-06, NS-07, NS-09, NS-10
- Related decisions: ADR-0049, ADR-0051, ADR-0052, ADR-0055, ADR-0057

## Decision

A leading `--non-interactive` selector gives automation an explicit way to
refuse any command that might require interactive confirmation or credentials.
It follows the optional leading `--json-errors` selector. After ordinary
argument parsing and before command dispatch, classify the typed command.
Return `cli.interactive_required` with exit 2 if the selected form needs an
interactive entry point, a legacy confirmation, or an operator-only repair.
The same refusal applies when stdin is a pipe with input waiting.

Explicit adoption, placement, removal, pack changes and import require their
existing plan or exact-confirm form. Legacy `--yes` is insufficient under this
selector. Guided setup, Configure, the local dashboard, and `lock` require a
separate invocation. Scan requires `--json` or `--verbose`. HTTPS remote
operations require `--git-env-credentials` so the existing operation-local
provider is selected, even if the remote turns out to allow anonymous reads.
Filesystem and pinned SSH remote selection retain their existing behavior. The
selector governs Kitrove terminal prompts; any separate authorization imposed
by an existing SSH agent remains the responsibility of that provider.

Sync apply uses the existing exact-sync path that refuses interrupted sync
recovery before consuming a new confirmation. Explicit `recover plan` and
`recover preserve --confirm` remain available with their normal safeguards.
The opt-in selector does not itself perform recovery or confer authority.
Ordinary CLI invocations and existing JSON success and error schemas retain
their behavior. New command variants must receive an explicit classification.

## Verification

Exercise refusal for legacy confirmation, implicit recovery and terminal-only
routes with closed stdin and with an open input pipe. Verify exact approved
operations still work, stale confirmation leaves existing authority unchanged,
and pending sync recovery receives the existing `sync.recovery_required` code.
Retain the legacy command behavior and code-only `--json-errors` envelope.

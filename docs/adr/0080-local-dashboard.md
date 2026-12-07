# ADR-0080: Foreground loopback dashboard

**Status**: Implemented for source review

## Context

The local browser prototype showed how a large collection and copy comparisons
could be easier to navigate than terminal menus. A live view should use the same
evidence and approval boundaries as the CLI.

## Decision

- `kitrove ui` starts only on explicit invocation. It listens on an ephemeral
  IPv4 loopback port in the foreground and does not launch another process.
- Put socket I/O in one module at a fixed path. Governance verifies its reviewed
  source digest before permitting network APIs and response stream writes in
  that module only. It cannot open an outgoing connection and cannot choose
  another binding address. Other production sources retain their existing
  restrictions.
- Require a random per-session token for API access and exact origin on a write.
  Reject nonmatching Host values, request bodies, and ambiguous framing. Serve
  only embedded assets with no external resources. The token appears in the
  URL fragment and is sent only in an API request header.
- Use the existing Kitrove read and planning entry points. A single exact
  reviewed digest authorizes one matching confirmation, and the current plan
  is checked again at commit. The browser never starts automatic recovery.
- Bulk placement selects at most 20 saved skills, one tool and one scope.
  Review distinguishes edits and conflicts from current or shared copies. An
  eligible subset requires a fresh preview. Confirmation rechecks the reviewed
  selection and then uses the existing atomic batch transaction.
- Record up to 100 successful dashboard confirmations per local collection
  location using the existing private state lifecycle and guarded replacement.
  The log does not authorize writes and is never synced. Interrupted or invalid
  log files are preserved. Recording can fail independently of a completed
  operation, which remains successful.
- Drift review compares the selected receipt, saved revision, and present copy.
  It reuses exact adoption and placement without replacing edited or unmanaged
  files. Undo binds a fresh single placement's receipt ID and fingerprint to
  an exact removal plan. Duplicate cleanup revalidates both observed copies
  and removes only an unchanged managed copy with a matching shared copy.
- Sync and pack backends and project boundaries are selected only on the
  command line. The browser never accepts credentials. Known-source pack
  inspection is revision-pinned and import verifies the exact object closure.
  Git setup, executable trust changes and retained-file recovery stay in the
  terminal.

## Consequences

No extra runtime is required. Browser management adds a local request boundary
that must be reviewed and tested when changed. Local software with control of
the user's browser or session address is outside that boundary. This is not a
remotely hosted dashboard and has no background service.

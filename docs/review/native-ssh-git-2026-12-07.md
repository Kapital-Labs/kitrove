# Native SSH Git round trip, December 7, 2026

A real OpenSSH server on the loopback interface served a real bare Git repository
through Git's upload-pack and receive-pack commands. Only the exact disposable
repository was reachable through the fixture. The server, agent socket, host key,
client key, collections and local state were temporary. No actual Git provider,
installed Kitrove executable, collection, private state or sync settings changed.

## Failure and repair

OpenSSH 10.3p1 accepted the host-key and public-key exchange and launched the Git
service. The original source-matched Kitrove 0.1.6 CLI still refused the first
plan. A closed diagnostic emitted `sync_backend.ssh_transport_failed` and proved
that the first message after requesting command execution was `WindowAdjusted`.
OpenSSH can adjust the channel's receive window before sending its `Success`
reply. The SSH library applies that flow-control adjustment before reporting it.

The repair waits for `Success` under the existing operation deadline. It skips
only an informational window adjustment in that acknowledgment phase. Missing
replies, rejection, premature payload data and other events still fail closed.
Host-key verification, agent identity, command syntax, packet bounds, content
hashes, approval checking and conditional publication are unchanged.

## Same fixture with the repair

- A first collection published to the empty repository. An independent empty
  collection received it without changing the remote again.
- The receiver placed the skill, edited the managed file, collected the update
  against its exact prior revision and published it. The first profile received
  that same revision.
- After the remote advanced, work based on the earlier plan was refused. The
  receiver's manifest and lock and the Git reference stayed unchanged.
- Different edits to the same skill produced a conflict. Both local revisions
  and the remote Git reference stayed in place. The published tree contained
  neither private state nor the fixture's known-hosts file.

This proves the SSH transport and collection behavior for the exact local
fixture with two profiles on one Mac. It does not stand in for two separate
machines, a hosted Git provider, HTTPS credentials or recovery after a network
interruption. The general CLI `sync.backend_failed` message still does not
explain the verified closed category. That distinction belongs in the user-facing
support and automation work, separate from this transport repair.

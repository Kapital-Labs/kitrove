# S3 transport qualification

The offline suite runs with `cargo test --locked -p kitrove-core --lib s3_sync_protocol`.
The protocol, signer, resolver and loopback listener are test modules. There is
no CLI option, dashboard action, provider account lookup or public route.
Git and shared folders remain the supported sync paths.

## What the fixtures exercise

- A collection uses a reserved prefix under one bucket, region and expected
  owner. Requests sign the expected owner. Each read or apply session acquires
  its own synthetic temporary credentials and drops them with its budget.
  The signer rejects missing tokens and expired sessions. Signed request
  lifetimes are capped at 60 seconds and bounded by credential expiration.
- Fixed vectors cover a list, an object read and both conditional write modes.
  The resolver receives only the canonical hostname. The client accepts only a
  loopback answer and verifies that hostname with an ephemeral test trust root.
  Resolution, connection, TLS and response reading share a deadline. An error
  or redirect cannot start another request automatically.
- A missing key requires a matching service response. A first publication
  also requires evidence that the prefix is empty. A denial, delete marker,
  malformed XML, truncated body or missing checksum stops the operation.
- Immutable objects are verified on readback. A conditional write publishes
  the head last. A competing change to its ETag invalidates the original
  approval even if the selected snapshot has the same contents.
- A lost reply may mean the write succeeded. If the session runs out of
  requests, a fresh session reconciles the original intent against selected
  history before any retry. Unselected objects cannot establish success.

## Before an opt-in provider test

Use an explicitly approved disposable bucket and unique prefix, synthetic
collections on two isolated machines, temporary scoped credentials and a
request and cost budget. Keep deletion, lifecycle changes and unconditional
replacement outside writer permissions. Review a separate cleanup procedure.
No bucket or credential is required to run the offline tests.

1. Review the production resolver, address policy, trusted roots and operation
   cancellation separately. Confirm error handling with a real missing key,
   empty listing, denied read, wrong owner and wrong region. Never follow a
   redirect with signed data.
2. Verify the live listing encoding, checksums and conditional responses.
   Publish once, receive on the second machine, edit independently and race
   two approved changes. Only one may advance the same head.
3. Interrupt publication before and after the head write. Reopen from the
   durable journal, verify selected history and confirm both machines converge
   without losing a divergent edit or silently repeating an upload.
4. Inspect redacted outcomes and the object inventory. Keep local credentials,
   trust, receipts and private state out of transferred content. Never retain
   signed URLs, authorization headers, tokens or raw provider bodies in logs.

Query signatures are sensitive until they expire. Short-lived signer and HTTP
library copies may remain in process memory. This suite makes no guarantee of
complete memory erasure or protection from a privileged bucket administrator.

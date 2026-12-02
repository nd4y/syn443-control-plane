# One-off owner NetBird adapter verifier

This is a non-release, local owner test of the exact NetBird adapter from
`4d7350a8dc690916571cb8428b5a6116f94be7d5`. It does not install or enable the
broker, use its SQL data, modify a stack, create groups or manage unrelated peers.
The ordinary runtime build list and the adapter itself are unchanged.

The existing `overlay-worker` requires a private database, encryption material
and resource configuration and polls durable work. Its `--check-ready` does not
call the provider. `enrollment-admin` modifies the SQL resource catalog;
`resource-inspect` supports Remnawave. Those binaries do not provide this isolated
owner test. The separate `tools/netbird-verify` command uses the actual bounded
`netbirdapi` client with a fixed `https://api.netbird.io` origin, ordinary TLS,
public-address egress and no environmental proxy or custom root/network input.

## Build and evidence

The dedicated workflow triggers only on a push to the literal branch
`codex/netbird-owned-verifier-20261202`. It receives no credentials, account,
groups or live input. Synthetic unit/TLS tests run in Actions; then Actions
builds Linux amd64 ELF with CGO disabled. A separate Linux job runs the exact ELF
through real parent pipes with invalid or synthetic input. The Cloud factory
refuses execution whenever `GITHUB_ACTIONS` is present, before creating a client.
Tests explicitly inject a loopback TLS client; they do not contact NetBird Cloud.

Six named roots, package completion, at least80% adapter and session coverage,
the two exact adapter source hashes, public-data and Gitleaks checks are required.
The artifact contains only ELF, SOURCE.txt and SHA256SUMS, retained three days.
Its synthetic report is separate. There is no normal runtime/release integration
or new provider API. Both hosted jobs are still required before
using this source; no local compiled tests/builds are performed.

## Private local parent protocol

Run `netbird-verify-linux-amd64` with no arguments, outside Actions, through the
already verified WSL Debian runtime. No rebuild is needed. Both stdin and stdout must be
parent-owned OS pipes, not terminal or regular-file handles. The parent must
capture stdout in memory, never echo the full prepare response into chat,
Actions, transcripts or files. Pipe classification cannot control a downstream
parent's retention. The owner must enforce that private handling.

Send UTF-8 JSON lines, closing each line with a newline. The first object has
exactly `schemaVersion:1`, `accountId`, `token`, `operationTag` and `groups`.
The tag is a fresh cryptographic32-byte value encoded as canonical unpadded
base64url (43characters); groups are explicit approved existing IDs. No origin,
credential path, SQL setting or caller-provided ownership receipt is accepted.
The raw input/output buffers are cleared on return; immutable decoded Go strings
are not claimed to have been securely erased. The process never writes files.

Every reply has exactly the base fields `schemaVersion`, `stage`, `ok`, `code`
and `outcomeUnknown`, plus the stage-specific success fields below. Errors
contain only fixed codes. Provider bodies, account/group/peer identities and
the management token are never written. Only successful prepare returns the
new setup secret, intentionally, to this private parent pipe.

| Explicit line | Success code and extra fields | Actual adapter behavior |
| --- | --- | --- |
| Initial owner object | `ready`, no extra fields | Validate input and construct the fixed client; no provider request |
| `{"action":"prepare"}` | `created`; `setupKey`, `setupKeyId` | Find the opaque operation first, then call CreateOneOff exactly once; refuse an existing operation |
| `{"action":"reconcile","expectedPeerId":"..."}` | `owned`; `peerOwned:true` | Find exactly the current key, confirm its single use, discover provider audit ownership and match the explicit peer |
| `{"action":"disable"}` | `disabled`; `keyDisabled:true` | Rediscover the same peer, then DisableOwned while preserving use evidence |
| `{"action":"delete-peer"}` | `peer_delete_acknowledged`; `peerDeleteAcknowledged:true` | Inspect the disabled key, rediscover the same immutable peer proof, then RevokeVerifiedPeer |
| `{"action":"delete-key"}` | `key_delete_acknowledged`; `keyDeleteAcknowledged:true` | RevokeOwned only for the key created in this process, after the peer deletion acknowledgement; exit |

The parent uses only the returned setupKey for an independently authorized
official NetBird login through its private tmpfs setup-key-file. It must not
start a tunnel or alter another installation. Registration, group/account/token
approval and identifying the explicitly disposable peer are owned by that
separate harness, not by this executable.

The process is limited to five minutes, eight commands and45seconds per stage;
input is bounded to16384bytes, commands to1024bytes. Explicit read-only reconcile
may repeat within that budget. The first expected peer is pinned; later input
cannot switch it. Proof is obtained afresh from the adapter and held only in RAM,
never accepted from stdin. This fresh immediate proof is not a durable broker
journal and does not prove broker crash recovery or post-audit-retention cleanup.

There is no creation retry, cleanup loop, mutation on EOF or automatic recovery.
An uncertain mutation latches further mutations off; read-only reconciliation
does not silently remove that latch. Lost prepare output also ends the process
without another provider mutation. After process loss, never repeat prepare
with that tag; the owner must reconcile and clean the explicitly known operation
independently. Caller intent across restarts is not durably enforced by this
temporary executable. A key's provider expiry is24hours; closing the program
does not revoke it. The parent is responsible for explicit cleanup/readback.

Deletion replies acknowledge the provider operation. They do not pretend an
independent absence readback. The parent must confirm absence separately and
retain only a sanitized outcome. No source test or successful artifact build is
evidence that a real Cloud peer was created, disabled or deleted.

The earlier Windows cross-build was rejected by the unchanged public-data
scanner before any binary upload. Its exact matching value was not exported;
Windows delivery is not accepted. The owner chose the narrower Linux ELF path
with the existing scanner behavior. No scanner rule, exception or coverage floor
was changed. This artifact must pass both Linux jobs before private local use.

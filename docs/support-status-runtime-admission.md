# Restricted SQL admission for status requests

`SQLSupportStatusAdmission` implements only the request branch of the existing
operator backend, in its caller-owned `*sql.Tx`. Its constructor receives the
existing enrollment store for receipt AEAD and an independent trusted EpochHead.
It opens no connection, has no owner fallback, and no service configures it by
default. Metadata, cancellation, result read and worker operations remain denied.

The actual existing role is `syn443_control_api`. The additive owner migration
grants it EXECUTE on exactly two functions:

- `managed_support_status_admit(text,text,text,text,integer,bigint,bigint,bytea,bigint,bigint)`
  stages or retries one exact actor/request/device admission and returns the six
  closed Metadata fields. It returns no result, result hash, binding or proof.
- `managed_support_status_admission_revalidate(text,text,text,text,integer,bigint,bigint)`
  rechecks that exact original request after the operator audit and returns only
  a boolean. It performs no mutation and cannot enumerate commands.

Both SECURITY DEFINER functions use the migration owner and a fixed
`pg_catalog,pg_temp` search path. All application tables are qualified. The
shared authority helper has no runtime EXECUTE grant. There are no direct table
or column privileges on status commands, proofs, permits or results. Runtime
roles other than control cannot call either operation; owner/SET ROLE access is
not a substitute for the required runtime session.

The SQL path locks account, device, exact original `support.status.request` ACL
and epoch before the command advisory/row lock. It checks approval, active state,
key/grant binding, current floors, original grant incarnation and explicit
external epoch. New admission requires at least 60 seconds of effective
authority, including the original authenticated MFA/session limit. The original
payload hash comes from the verified envelope's exact Payload bytes. The command
ID and canonical command/hash are generated from closed live fields in SQL.
Go fixtures compare that command with the actual model decoder and canonical hash.

The outer operator transaction owns mandatory audit and commit. It invokes the
same-transaction revalidation after audit, reading the independent epoch again.
`recorded_xid` identifies a new staged admission so the 60-second minimum is
checked again before commit. Exact retries keep the original timestamps and
incarnation; they do not replace a proof or acquire a new minimum/TTL. Different
payload bytes or TTL conflict. A revoked/regranted grant, unbound historical
row, absent admission or changed epoch is denied rather than adopted. Negative
SQL elapsed wall-clock deltas are clamped to zero; the operator retains its
monotonic clock fence around the complete transaction.

## One live pending status request per device

Admission allows one eligible pending `runtime.status.v1` command per device.
This conservative local v1 capacity matches the single foreground/manual status
offer: a second independent capture request adds no useful parallel device work.
Another new request receives the existing closed conflict response. There is no
new wire field, remote capacity setting, grant or exception to exact retry.
Prior-version rows are retained; admission cannot add another eligible request
while any existing one occupies the slot.

This is not redundant with ingress protection. The control API has 120 requests
per IP/minute and three normal in-flight slots; its proof store holds up to 256
unexpired proofs per actor for at most 120 seconds. Those limits do not bound the
number of status commands for a device over their 60..900-second TTL, or across
actors/processes. Status admission does not insert the ordinary configuration
operation ledger rows that have their own quotas. Body/ciphertext size limits
bound each record, not pending cardinality.

The already verified device receives a transaction advisory lock before the
command-ID lock. This avoids upgrading the adapter's existing shared device row
lock, which concurrent requests may also hold. The capacity check is only on the
new INSERT branch: exact established retries, including old requests while a
newer command occupies the slot, retain the original metadata and receipt hash.
The command/device lock order and original authority checks remain mandatory.

Only requested commands with unexpired command and original admission windows,
the live exact original request ACL/incarnation, and the current key, account
binding, epoch and floor occupy the slot. Completed/canceled, expired and
obsolete commands cannot block a fresh request. The original admission deadline
also bounds CONFIG approval and subsequently signed permits, so an expired
admission is not still deliverable under a longer command TTL. This check never
deletes retained lineage or accepted results and does not refresh their times.
A partial device/expiry index avoids scanning expired command history.

New writes require READ COMMITTED; other transaction isolation levels fail
closed. Exact readback retries need no new capacity check. The explicit VOLATILE
function obtains a fresh snapshot for each internal query after the device lock
wait, as described in PostgreSQL's [function volatility](https://www.postgresql.org/docs/current/xfunc-volatility.html)
and [transaction isolation](https://www.postgresql.org/docs/current/transaction-iso.html)
documentation. A repeatable transaction snapshot must not admit from an old
pending view after another creator commits.

The hosted invitation PostgreSQL gate must retain all existing outcomes and add:

- `TestSupportStatusAdmissionPendingCapPreservesExactRetryAndDeviceScope`
- `TestSupportStatusAdmissionPendingCapReleasesOnlyIneligibleCommands`
- `TestSupportStatusAdmissionPendingCapSerializesConcurrentRequestIDs`
- `TestSupportStatusAdmissionPendingCapRetainsRoleAndIsolationBoundary`

The concurrency fixture observes an actual advisory wait between distinct IDs
before committing the first admission. Other cases exercise actual Control HTTP
admission/retry/conflict, per-device isolation, both deadline boundaries,
cancellation/completion, grant/epoch/floor changes, restricted SQL roles and the
isolation refusal. No local Go/PostgreSQL execution is claimed by this source
stage. This is a pending-work bound, not a total retained-history quota or purge
implementation; those resource lifecycle gates remain open.

## Original candidate for independent CONFIG verification

`managed_support_status_admissions` retains this private candidate:

| Column | Meaning |
| --- | --- |
| `command_id` | Immutable command FK/primary key. |
| `payload_hash` | SHA-256/base64url of the exact verified envelope Payload. |
| `admitted_at_ms` | Original `invitation.Receipt.AcceptedAt * 1000`. |
| `admission_until_ms` | Original authenticated deadline clamped to account/ACL and accepted time +180 seconds. |
| `receipt_hash` | SHA-256/base64url of the first encrypted receipt. |
| `recorded_xid` | Private transaction fence, never a wire projection. |

`managed_support_status_admission_proofs` holds the exact first AES-GCM encrypted
JSON `invitation.Receipt` (29..65564 bytes) until CONFIG verification or expiry.

The command row retains `requested_by`, `request_id`, the same hash as
`input_hash`, and `request_grant_incarnation`. Receipt AAD is exactly
`support-status/admission/v1/<command_id>`. Existing enrollment-store AEAD uses
its 12-byte nonce followed by ciphertext/tag. No receipt key enters SQL.
`admitted_at_ms` is an original whole-second receipt timestamp; command
`requested_at_ms` is the trusted observed server time advanced across SQL waits.
Their difference at first admission is nonnegative and less than 180000ms.
They must not be assumed equal by CONFIG.

The Go entry authenticates AEAD and checks original envelope ID/action, exact
payload hash, device, TTL and accepted time against the already authenticated
operator scope. It does not replace independent CONFIG verification of the
original OIDC/DPoP/MFA proof. SQL checks opaque ciphertext bounds, not its
cryptographic validity: the trusted control DB role can submit bounded opaque
bytes to its permitted function. Such staged rows must never authorize an offer,
permit or result without the independent CONFIG proof check. This is the same
separation from service-role trust used by the existing configuration queue.
Only the scoped [CONFIG worker](support-status-config-worker.md) can read pending
proofs through its bounded function.

The proof cannot be updated. Approval or expiry removes its bytes while retaining
the immutable hashes and lineage for exact retries. The pending-work cap above
does not bound retained history. Total storage quota/retention and explicit
operator/device runtime activation remain separate integration gates.

The hosted PostgreSQL gates use actual restricted-role transactions and control
routing for exact encrypted readback, conflicts, regrant/epoch denial, malformed
historical binding, raw/oversize Go-input rejection, SQL size/privilege boundaries,
required-audit rollback and final-head failure. A separate commit-visibility clock
fixture proves a late request reply preserves the committed request/audit and is
retryable. Production maps that unavailable disposition to an opaque HTTP503;
reads and precommit denials remain forbidden.

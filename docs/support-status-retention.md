# Owner-only status retention

This source slice adds one explicit `supportstatusstore.Store.Maintain` operation
for LOG-07 `runtime.status.v1`. It enables no endpoint, runtime SQL privilege,
actor grant, production worker, environment variable or scheduled cleanup.
The owner must deliberately choose the retention interval and invocation time.
Full LOG-07 end-to-end and operational acceptance remain open.

## Owner command

Use the existing owner enrollment configuration with
`enrollment-admin support-status-maintain --retention-hours 168 --batch 32`.
Supply both values on every invocation. The command obtains time from the
database-backed server clock, verifies the owner through the maintenance
transaction and processes one batch. It prints the committed `expired` and
`purged` counts. The owner chooses when to invoke it.

## Limits and retention boundary

Every call supplies trusted server time as a positive, whole Unix millisecond
within the existing safe-integer range, a whole-millisecond retention duration
from 24 hours through 30 days inclusive, and a batch limit from 1 through 64.
There is no default retention or unbounded drain. A five-second context cap
also applies; a shorter caller deadline/cancellation is preserved. Bad arguments
and nonowner connections fail with closed errors and no committed counts.

Retention starts at the command's immutable original `expiresAtMs`, including
completed and canceled commands. Thus early completion/cancellation cannot
shorten the original TTL or the historical receipt window. A terminal command
is eligible for purge exactly when `expiresAtMs + retention <= now`. Before
that boundary the exact first permit, result bytes and acceptance time remain.
An expired permit does not make a first result valid; existing live-authority
checks and first-upload deadlines remain unchanged.

A requested command becomes expired exactly at its original command deadline,
even if its original actor ACL, device session or account authority has since
been revoked. Expiration is owner housekeeping, not permission to deliver,
read or execute a status request. A requested row selected by a batch is expired
and audited first; it is not purged by that same batch even if already very old.

After purge, historical receipt/readback is unavailable. This operation does not
create or authorize a replacement command. The existing control admission must
reject replayed/expired sealed authorization; callers must not reuse request
identifiers. This slice introduces no permanent replay tombstone or changes to
`Store.Create`/`Accept`. Audit records have their separate existing lifecycle and
are not deleted by command cleanup.

## Transaction and lock order

The operation first verifies `current_user = session_user = table owner` for all
three existing support-status tables. It does not invoke the live `Guard` or
read account/device/ACL/session authority, particularly after acquiring a
command lock. This avoids reversing the ordinary authority-before-command order
when expiring a request whose original authority no longer exists.

One expiry-ordered query selects at most the caller's batch limit across the
eligible requested and terminal states with `FOR UPDATE OF c SKIP LOCKED`.
An additive owner index supports expiry/id order across both kinds of state.
Locked rows are left for later calls; no loop waits or retries them. Only small
command metadata is read, never the command JSON, result or signed permit.

Each selected requested row is conditionally changed to expired. Each selected
terminal row is conditionally deleted. Schema-defined foreign keys remove its
permit, result, CONFIG approval and admission with any remaining proof in the
same transaction. No general
`CASCADE` statement, device/account deletion, other child traversal, or new
security-definer function is introduced. The existing deferred invariants apply
at commit. Every changed row must produce exactly one affected parent row.

The same transaction records `support.status.expire` or `support.status.purge`
using the existing audit mechanism, empty administrator actor, actual SQL service
actor and immutable command correlation. No snapshot, raw command/permit,
credentials or free-text error is included. An audit failure rolls back the
whole batch, including child deletion and earlier audit entries. A summary is
published only after successful commit; it contains only `expired` and `purged`
counts. An unavailable commit never claims successful committed counts.

## Required hosted evidence

Five named `TestSupportStatusMaintenance...` roots in
`internal/deviceprovisioning/support_status_maintenance_postgres_test.go` run
inside the existing disposable PostgreSQL provisioning race suite. They cover:

- Exact expiry and retention boundaries after original ACL revocation, without
  invoking the live guard or deleting a fresh receipt.
- Immutable historical result/permit bytes and acceptance time through the full
  original TTL plus retention, completed/canceled cleanup, and known-child scope.
- Concurrent bounded workers while another transaction holds command and account
  locks; skipped commands remain untouched and audits are not duplicated.
- Failure on the second mandatory audit rolling back the whole expire/purge
  batch, including parent, permit, result and first audit.
- Denial for all four ordinary runtime roles, invalid/inexact time/duration/batch,
  cancellation, exact valid limits and the closed count-only summary.

`tools/check_support_status_maintenance_evidence.py` requires exact source-bound
roots, one actual run/pass per root, one successful package completion, and
nonempty maintenance source coverage of at least 80%. Missing, foreign,
renamed, skipped, failed, duplicated or late evidence cannot substitute. Its
four validator unit cases run in the existing documents job. Existing race,
timeout, coverage, privacy and upload gates are retained. Local lightweight
validator success is not execution of these PostgreSQL tests; actual Go/SQL
acceptance is provided only by the matching GitHub Actions run.

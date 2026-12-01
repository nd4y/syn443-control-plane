# Owner-only reconnect suggestion persistence

This source slice persists the closed informational
`runtime.reconnect.suggest.v1` contract. It does not install a runtime backend,
endpoint, worker, device delivery loop or database role grant. No suggestion
starts, stops or reconnects a VPN.

`internal/supportreconnectstore.Schema` is an additive owner migration. Its
commands, first CONFIG approval/POLICY permit and first result/receipt use
separate tables and advisory-lock names from status commands. The command ID
uses the fixed `support.reconnect.suggest` domain plus the original requester
digest and request ID. The original authorized request bytes and digest are
immutable; a differently encoded retry conflicts. Command and receipt hashes
use the existing canonical contract representation. Terminal device receipts
remain only acknowledged/dismissed. Canceled/expired are internal command
states and cannot manufacture a device response.

The package reuses the installed account/device revocation floors and trusted
external epoch boundary. Its own exact-action ACL-incarnation sidecar records
`support.reconnect.suggest` grants. Status grants cannot authorize this path.
Schema reapplication preserves existing incarnations. Revoke/regrant cannot
adopt an old command. The database connection must be the owner of all involved
tables; neither runtime credentials nor `SET ROLE` into another identity pass
the store's owner check.

Owner admission permits one eligible pending suggestion per device, across all
operators. This fixed capacity matches the single foreground suggestion and is
not a runtime setting. After verifying authority, Create takes a per-device
transaction advisory lock before its command-ID lock; it does not upgrade the
shared device row lock. READ COMMITTED and the partial pending-device index let
the availability check observe the preceding holder's commit. The lock remains
held through required audit, final authority checks and commit or rollback.

An established exact retry still takes those locks but bypasses the capacity
check and retains the original bytes, identity and lifetime. Only a new request
ID conflicts with a live pending reservation. Completed/canceled/expired
commands, expired first permits, an expired or replaced original ACL incarnation
and obsolete key/binding/epoch/floor do not occupy a slot. The check leaves those
records unchanged and does not guess external approval/proof state. A concurrent
uncommitted cancellation or revocation can conservatively yield a conflict;
a retry after its commit observes the new state. Status-command capacity is
separate and unchanged.

`New` requires a guard and independent bounded external epoch reader. The guard
must verify original protected admission/MFA and current caller action or
device session/DPoP, holding the ordinary account/device/session/caller-ACL
locks in the same transaction. The store then locks its original exact ACL,
epoch and command. Later checks reuse the original locked scope. The guard's
returned deadline is trusted server state. `Check.InputHash` binds the original
operator body; `Check.ResultInputHash` binds the exact submitted response bytes,
not a remarshaled representation. The guard seam is not an implementation of
transport authentication or original admission verification.

Create, Issue, Accept, Cancel and Expire require an audit in their transaction
and repeat authority/deadline checks after audit. First issuance verifies the
CONFIG signature and separate trusted POLICY signer, storing exact compact
bytes once. A live exact issuance retry does not need the private key and
cannot renew the approval or permit. First and repeated responses read that
stored permit, verify its original approval and current binding, and require
its original live window. Reencoded or changed responses conflict; expired
historical response replay is denied. Lock waits count against the deadline.
After commit, a late deadline or independent epoch change produces opaque
unavailable instead of exposing the persisted projection. Such a disposition
does not undo the already committed operation.

The tagged PostgreSQL fixture explicitly installs this schema; ordinary boot
remains unchanged. Prepared tests cover immutable create/domain separation,
first signed permit and receipt, exact raw retries, current authority and grant
reincarnation, every mutation's audit rollback, concurrent create/cancel/expiry,
deadline crossing under a real command lock, final authority rollback, exact
body guard binding, commit-visible epoch suppression, migration reapplication
and denied runtime roles. Source formatting/privacy checks do not establish
Go compilation or PostgreSQL execution; hosted execution is required.

The additional `TestSupportReconnectPendingCap` PostgreSQL roots require exact
retry/device scope, each obsolete-authority or terminal release case, distinct
request IDs waiting on the real device advisory lock, elapsed authority and
audit rollback while a second request waits, and the existing owner/status
isolation. The workflow requires their actual run/pass outcomes without
replacing or relaxing the prior storage and status gates.

Owner maintenance is explicit. The owner-only `enrollment-admin` command
`support-reconnect-maintain --retention-hours N --batch N` requires both options
in that order with canonical decimal integers: 24-720 hours and 1-64 records.
Missing, repeated, reordered or out-of-range options fail before configuration
or database access. It uses the existing private enrollment configuration,
reads PostgreSQL `clock_timestamp()` and truncates it to whole milliseconds;
there is no user-supplied cutoff, default retention, timer or boot hook. The
command opens one bounded maintenance call and prints only its closed count
summary. Running it requires a separately authorized owner connection and
operational retention choice; runtime credentials are rejected.

`supportreconnectstore.Maintain` and `Store.Maintain` require an
actual owner connection, a trusted whole-millisecond cutoff, retention from
24 hours through 30 days, and a batch from 1 through 64. There is no default.
The cutoff must come from a trusted owner clock, never a device/operator wire
claim. A call uses one transaction bounded to five seconds and returns only
`expired` and `purged` counts. Existing runtime roles remain denied.

Maintenance takes bounded command rows in original expiry/ID order with
`FOR UPDATE SKIP LOCKED`; it takes no later account/device/ACL or advisory lock
and calls neither the original Guard nor the external epoch reader. Requested
commands become expired only at the original command deadline, even after
original authority is withdrawn or their immutable first permit expires.
Terminal commands are purged only at original command expiry plus retention.
An overdue requested record first receives its expiry audit and may be purged
by a later call, never silently deleted in that first transition. These rules
do not change command or permit lifetimes, receipt bytes or acceptance times.

The same transaction records one exact `support.reconnect.expire` or
`support.reconnect.purge` audit for each changed command. It uses the database
service actor, original command ID/device and request digest (expiry only),
not a fabricated administrator or device response. A required audit failure
rolls back the entire batch, including declared permit/result child cascades.
Audit history and shared account/device/ACL/floor/epoch rows are not purged.
Six named `TestSupportReconnectMaintenance` PostgreSQL roots and an exact
source-bound outcome gate cover deadlines, preserved receipts and status
isolation, concurrent batches/locked rows, audit rollback and owner/input
bounds. Hosted coverage must include this maintenance source at 80% or above.
The gate has negative Python tests; local source checks are not PostgreSQL
execution evidence.

Exact request idempotence is retained only while the original row exists.
After retention purge, reusing an old ID with a fresh current authorization
can begin a new lifecycle; this slice adds no indefinite tombstone. The installed
admission/proof sidecars retain declared child-cascade protection. The joined
PostgreSQL fixture creates the original through the actual restricted Control
admission, then checks exact retained sealed bytes, the full command/admission/
proof cascade, denied runtime maintenance/direct proof access and required
purge-audit rollback. It leaves grant lineage unchanged. This is synthetic
hosted acceptance scope; no target migration or live cleanup is claimed.

Release boundaries remain open: restricted-role transaction adapter,
cryptographically reopened original admission guard, approved runtime worker
and device transport, action-specific operator readback, pending admission
integration for a future restricted runtime backend and approved operational
maintenance scheduling/retention selection. Owner Expire still requires live
original authority; only explicit owner Maintain performs revoked-row
housekeeping. Device deletion cascades these records. No live migration,
runtime activation or physical acceptance is claimed by this slice.

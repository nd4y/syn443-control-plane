# Restricted archive upload transaction

This source joins protected owner admission, the first CONFIG approval and the
distinct first POLICY permit to the existing device HTTP ingress and encrypted
custody. It adds no startup caller, remote grant, migration deployment, automatic
collection or scheduler. The default API still returns 404 for archive routes.
Typed confirmation is not evidence of a foreground preview, consent gesture or
possession; actual Android interaction remains a separate acceptance gate.

## Explicit prerequisites

After the owner custody, admission, CONFIG, POLICY and restricted read schemas,
an owner may explicitly install `SupportArchiveDeviceStoreSchema`. Its only
runtime grant is EXECUTE of `managed_support_archive_device_store` to the
existing `syn443_identity_api`. There are no direct table grants and no runtime
owner connection. A future deployment must also include the per-device pending
admission bound and its expiry index. LIMIT 1 bounds an offer response, not the
catalogue scanned. Historical receipt rows remain unchanged; a missing wire
sidecar is not adopted as an authenticated upload.

`API.InstallSupportArchive` is an explicit pre-serve opt-in with no callers.
It rejects repeated installation, a nonrestricted database role, an absent
external epoch source, malformed or overlapping CONFIG/POLICY trust domains,
an uninitialized codec, and retention outside 15 minutes through 30 days.
Retention must be an exact number of milliseconds. Root maps and public points
are copied; the initialized codec is privately cloned. Later caller mutations
cannot replace installed trust. Installation performs only a bounded role
metadata check and an external head read. It does not infer schema readiness or
create durable epoch state. Each transaction compares that fresh external head
to the separately managed durable epoch under the existing session lock.

## One atomic first upload

The adapter runs exclusively in the caller's existing `WithDeviceSession`
transaction. The HTTP layer verifies current device DPoP over the exact binary
frame before the restricted adapter can load the command. Existing locks order
account, device, session, original exact archive ACL, epoch/floors/incarnation,
archive command and immutable signature pair. The private read functions check
the first CONFIG/POLICY custody and their paired audit lineage. The Go adapter
verifies both actual signatures with the pinned, independent roots and current
original operator/device binding. CONFIG bytes remain server-private; an offer
contains only the original command and portable POLICY permit.

The HTTP layer validates the complete bounded remote ZIP, the byte-exact embedded
manifest and canonical confirmation, then seals that exact ZIP with the pinned
AEAD codec. The store receives a fresh trusted observation time separately from
the receipt's original `acceptedAtMs`. The fixed SECURITY DEFINER wrapper has
`search_path=pg_catalog,pg_temp`, reuses current session/authority locks and writes
the existing immutable receipt, ciphertext, canonical wire sidecar and exact
`support.archive.upload.accept` audit in one transaction. A missing, rewritten
or failed audit rolls all of them back. Deferred ciphertext consistency checks
also roll back mutation. SQL validates bounded structure and custody; it does
not independently prove DPoP, AEAD authentication, signatures or UI consent.
The identity role remains the trusted service boundary and must not be exposed
as a generic SQL capability.

The receipt binds `uploadHash` to the full raw frame, separately from command,
permit, ZIP and manifest hashes. An exact current retry returns the same first
canonical response without sealing, writing, extending retention or adding a
second acceptance audit. A different valid frame conflicts. Revoke/regrant,
epoch rotation, expiry and missing original authority reject retry as well as
first upload; this is not historical replay after permit expiry.
Every first-receipt read also locks and rechecks its exact original acceptance
audit. Missing or altered acceptance lineage denies read/replay without
reconstructing the audit or replacing ciphertext or receipt metadata.

## Commit, retention and evidence boundaries

SQL advances the trusted observation by nonnegative elapsed lock time. Go
rechecks current deadlines and external epoch before returning from the device
transaction. After commit the HTTP layer reads the bounded external head again
and rechecks its monotonic deadline. A stale or unavailable head yields an opaque
503, without undoing a committed first receipt; a recovered exact retry can
retrieve that receipt under still-current authority. ACL rows remain locked
through commit; this slice does not claim a second postcommit ACL transaction.

The first retention deadline is at least the original command expiry, never
greater than the explicitly installed retention horizon. Existing owner-only
audited purge removes receipt, ciphertext and wire sidecar together. No new
retention default or background delete is installed. Original command/approval/
permit lifecycle retention remains a separate prerequisite; this upload layer
does not silently prune or recycle their identifiers.

The eight `TestSupportArchiveDeviceStore*` roots use actual PostgreSQL roles,
protected admission, real independent CONFIG/POLICY producers, device session,
HTTP DPoP and the raw binary frame. They cover first encryption/readback, exact
retry and substitution, mandatory audit/ciphertext rollback, obsolete authority,
concurrent uploads, a commit-visible epoch failure, and immutable installation
with direct grants denied, plus privileged fixture corruption of the original
acceptance audit. The Actions checker requires all eight actual root
run/pass pairs and package completion, with negative checker tests. Local work
is limited to syntax, source/fixture review and privacy checks; PostgreSQL and
Go results must come from the hosted run of the exact published commit.

## Current session authority for Android

Before requesting an offer and again before submission, POST exactly `{}`
to `/v1/device/support-archive/authority` with the device session and fresh
DPoP. The response is the closed, canonical eight-field document in
`contracts/v1/support-archive-session-authority.schema.json`. Match the
device, key thumbprint and session generation against the current session.
The support epoch and revocation floor are independent of route policy
versions. A signed offer must not supply its own comparison values.
The statement expires at the earliest account, access or refresh deadline.
A revoked or replaced session cannot reuse it.

This read is restricted to the current device. It neither creates a command
nor gives consent. It never returns an operator identity, account grant hash,
archive, peer, credential or list of devices. The archive endpoints remain
disabled by default. For an already opted-in service, apply the owner
definitions including device schema and role grants before enabling the new
binary. Recheck the current external epoch and the original command grant in
the submission transaction as before. No handset may fall back to a cached
statement, policy epoch or an ordinary local support bundle.

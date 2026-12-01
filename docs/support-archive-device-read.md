# Restricted archive read prerequisites

This isolated source step adds a wire-evidence sidecar and two explicit
`syn443_identity_api` SQL projections. It does not install a runtime backend,
store an uploaded archive, grant direct table access or add startup/migration
calls. The existing owner storage and maintenance implementation are unchanged.
`store` and the complete four-method Go ingress adapter remain the next step.

Explicit disposable owner setup installs the existing archive owner custody,
admission, CONFIG and POLICY schemas first, then
`SupportArchiveDeviceStorageSchema`, `SupportArchiveDeviceSchema` and
`SupportArchiveDeviceRoles`. Only the owner may install these prerequisites.
Only the existing identity API session role can execute the two projections;
the private scope/lock helpers remain unavailable directly. No owner DSN is
introduced into an API or worker.

## Sidecar and legacy custody

`managed_support_archive_upload_receipts` references the existing archive
receipt by `archive_id` with `ON DELETE CASCADE`. It retains `request_hash`,
`permit_hash`, whole-frame `upload_hash`, exact canonical confirmation and exact
canonical wire receipt. It retains no plaintext ZIP or manifest. Existing
metadata, ciphertext, key IDs, digests and accepted/retention times are not
rewritten or backfilled. An existing receipt without a sidecar is legacy owner
custody: load denies projection, offer excludes it, and no wire receipt is
invented. The migration itself creates no sidecar rows.

Sidecar constraints bind the command/first permit, original device/key, accepted
time and exact canonical fields to the existing immutable parent receipt.
New wire retention must reach the original command expiry, remain within the
parent's thirty-day cap, and cannot be extended by replay. Without that minimum,
purging a receipt while its permit is live could allow a second first upload.
The existing explicit audited owner purge cascades the new sidecar. Its trigger
permits only that parent-deletion cascade, not standalone update/deletion.
There is no FK from ciphertext custody to authorization commands that would
prematurely delete retained archives during a future command cleanup.

## Exact projections and lock order

`managed_support_archive_device_offer(device,key,grant,session,epoch,at,retention)`
selects at most one live command for the current recipient, excluding every
already stored receipt. The locator checks exact original ACL incarnation,
key/binding/epoch/floor, first CONFIG/POLICY lineage and proof consumption, then
locks and rechecks it. A successful offer appends an exact
`support.archive.offer` audit in the caller's transaction. Signature or callback
failure before commit must roll that staged audit back.

`managed_support_archive_device_load(device,key,grant,session,id,epoch,at,retention)`
loads only the exact current recipient's command, first CONFIG/POLICY assertions
and existing wire sidecar when present. This is a server-private projection:
CONFIG and original requester metadata must never be returned to Android.
The existing ingress exposes only command + POLICY after full Go verification.

Both wrappers use fixed `pg_catalog,pg_temp` search paths and qualified tables.
They reuse the unchanged private status session helper. Lock order is current
account/device/session, original exact archive ACL, shared epoch and explicit
floor/incarnation locks, archive command advisory and row, then immutable
approval/permit and optional receipt/sidecar. SQL time adds nonnegative elapsed
lock time to the supplied trusted clock; expiry equality denies access.
Configured retention is an explicit 15-minute to 30-day argument, with no
default, client setting or scheduler.

The result carries canonical command and its hash, exact first CONFIG/POLICY
compacts/hashes/times, requester hash/incarnation, original operator horizon,
current response cutoff, optional first wire receipt/confirmation and retention
end. The operator horizon is separate from the session cutoff: shortening a
session must not invalidate the original signed lease by pretending it was
issued with a shorter lifetime. Session expiry still bounds SQL access and
`WithDeviceSession` commit/projection. Future Go code must also perform bounded
external epoch checks before and after commit and the existing full two-root
signature verification, never treating SQL metadata as cryptographic proof.

## Hosted evidence and remaining gates

Seven tagged roots in `support_archive_device_read_postgres_test.go` are required
by `tools/check_support_archive_device_read.py` in the existing provisioning
Actions stream. They join real owner admission -> CONFIG -> distinct POLICY to
an actual invitation session, signed DPoP and `WithDeviceSession` on the real
restricted database role. They cover stale/foreign scopes, original regrant,
floor/epoch/expiry, exact stored wire metadata, legacy preservation, sidecar
canonical/retention constraints, audit rollback, actual advisory wait expiry,
private/direct/other-role denial and the still-disabled HTTP backend.

The first-wire custody fixture deliberately uses owner-seeded structural
ciphertext metadata; it is not the next runtime `store` or AEAD upload proof.
OIDC principals are synthetic. Go/PostgreSQL execution remains hosted-only.
The existing disposable owner fixture's `TRUNCATE` now uses `CASCADE` solely to
clear this added FK child during isolated test setup/cleanup; production purge
and authorization are unchanged.

Before runtime activation, implement atomic metadata+ciphertext+wire+audit
`store`, exact retry and conflict paths, complete private Go adapter and explicit
installation guards. Add a bounded pending/per-device admission catalog gate:
`LIMIT 1` bounds the projection, not the number of pending records or work
scanned. The new `(device,expires_at_ms,id)` index helps selection but is not a
quota. Full command/approval/permit retention, actual device delivery/upload and
foreground consent also remain separate acceptance boundaries.

Rollback of this unactivated source step is reverting its new files, evidence
gates and disposable fixture cleanup change. No live schema, rows or grants have
been changed by preparing this code.

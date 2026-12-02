# Local-trial admission compaction

This source adds an explicit owner operation for expired device witnesses and
their at-most-one Control admission. It does not activate trial admission,
CONFIG/POLICY delivery, Android execution or a background maintenance job.

`enrollment-admin local-trial-admission-maintain --retention-hours 24 --batch 16`
requires both arguments, in that order. Retention accepts whole hours from 24
through 720; batch accepts 1 through 64 witness chains. There are no deletion
defaults. The existing private owner configuration and database clock are used;
runtime connections fail the actual database/table-owner checks. The operation
has a five-second transaction budget and emits only witness/admission counts.
An absent schema is an error, not an implicit installation.

## Durable identity and transaction order

Only a witness whose original `until_ms` is at or before `now - retention` is
eligible. Its optional admission must also satisfy that cutoff. Maintenance
does not consult, renew or alter current grants, sessions or policy: withdrawn
authority must not prevent removal of an expired record. Live deadlines remain
immutable. It excludes trials already linked to CONFIG retention and never
reads or changes that ciphertext, first approval or signed provenance.
After locking the witness and optional admission it repeats that link check in
a fresh READ COMMITTED statement, before either row is compacted. A CONFIG link
committed during a child-row wait is therefore preserved even when its own
retention dates have passed. This check adds no CONFIG or authority row locks.

One READ COMMITTED transaction selects up to the explicit batch ordered by
deadline and ID, taking witness row locks with `FOR UPDATE SKIP LOCKED`, then
the corresponding admission row lock. It never subsequently takes account,
device, ACL, session, epoch or per-device advisory locks. Normal writers retain
their original authority-first order. No global table lock is introduced.

For each chain, the operation checks both original accepted audit records,
including the execution principal, before recording compaction audits, inserting
private immutable tombstones and deleting child then parent. All effects commit
together. Failure of either required audit, a malformed first record, a SQL
error or cancellation rolls the transaction back. An ambiguous commit is an
opaque error; another invocation sees the retained tombstones and cannot create
another compaction audit for the removed rows.

Witness tombstones retain the original witness/trial IDs, body and intent hashes,
deadline and audit link. Admission tombstones retain admission, actor/request and
witness identity, body hash, deadline and audit link. A domain-separated digest
and the compaction audit bind each to its original record. They contain no token,
proof, candidate bytes or new authority. Original audit rows are retained.

The runtime first-record lookup precedes its tombstone lookup. A concurrent
`SELECT FOR SHARE` that waits for compaction either keeps the original row locked
or observes its deletion, then sees the committed tombstone in the next SQL
statement. Fresh DPoP, a changed body, a new session or a new witness cannot
reuse a retired trial or original actor/request identity. These barriers are
permanent; compaction deliberately does not make an old request reusable.

## Scope and evidence

Three ordinary and seven real PostgreSQL roots are required by
`tools/check_local_trial_compaction.py`, in addition to the unchanged admission
and custody gates. Tests include actual enrollment/Control HTTP retries,
observed row-lock waits, both expired paired rows, audit rollback, cutoff equality,
bounded batches, skip-locked rows, immutable tombstones and actual runtime-role
denials. The concurrency cases deliberately use a later trusted maintenance
cutoff and a lagged runtime clock to prove deletion cannot recreate identity
even while independently authenticated runtime requests still have authority.
The witness-only case also advances runtime beyond its original expiry.

The CONFIG exclusion fixture uses an owner-seeded opaque sentinel only. It
proves preservation, not admission-to-CONFIG authorization. CONFIG custody is
still a separate component without an admission FK or installed real provider.
A future provider must revalidate and hold the original admission/witness in
its own transaction; it cannot authorize a trial from a tombstone. This source
does not claim safety for a future provider that writes after expiry without
those locks. No current producer is activated here.

For the same original CONFIG authority, a new first retention after expiry is
not authorized: `managed_local_trial_config_lock` requires advancing transaction
time strictly before the minimum of original trial, restoration, preview,
account and exact grant deadlines, and `managed_local_trial_config_retain`
checks that cutoff again immediately before insertion. Exact retry cannot
replace the scope or extend its deadlines. The negative fixture calls that
actual restricted first-retention entry at the original trial deadline and
requires no record or audit. A direct owner insert is outside that authorization
boundary; the late-link fixture deliberately uses one only to demonstrate the
fresh preservation check. This is not authority for an unconnected future
provider to reinterpret an old trial ID as a new request.

Permanent tombstones, retained audits and CONFIG ciphertext cleanup still need
separate lifecycle/quota decisions before release. This is bounded sidecar
compaction, not complete storage retention. Hosted execution, explicit owner
installation and operational scheduling are distinct acceptance stages.

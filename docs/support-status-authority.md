# Owner authority for runtime status commands

The LOG-07 owner migration records authority that does not depend on an
assigned VPN policy. It does not enable a status endpoint, worker, or database
runtime privilege. The owner-only reader accepts an existing transaction and
a current epoch supplied by a trusted local source independent of PostgreSQL.
The migration installs no epoch value, and the reader rejects missing,
unavailable, invalid and mismatched values.

The reader locks the account, exact device and exact original operator grant,
then the epoch. It rechecks live account/device approval and expiry after the
lock waits. It derives the key/grant binding from these live rows. Caller
session authentication, MFA admission, current inspection permissions and
active-engine publication proof are separate checks and are outside this slice.

Protected shadow rows assign a higher floor on real changes to identity rights
or binding. The effective floor is the greater of the account and device floor.
Only an exact `support.status.request` row for `target_kind=device` receives a
grant incarnation. Deletion and reissue, or a changed expiry or target, produces
a new incarnation. The caller retains the original incarnation with the
immutable admission record. Ordinary runtime revision and lock-guard writes
do not relabel current authority. The effective permit deadline is bounded by
current account and grant expiry as well as the protocol's other deadlines.
Historical reads still check current authority against the original command
and admission. They cannot reseal or extend an expired permit.

## Restores

Before replacing or rolling back a database, stop the writers and keep both
APIs and workers isolated. The deployment must advance an external epoch kept
out of PostgreSQL snapshots and independently retained from the database being
restored. The authorized isolated owner migration must match that new epoch
before serving LOG-07. Do not decrement the external epoch even on rollback.
Reconcile post-backup account, device and operator withdrawals and retire
restored sessions when continuity cannot be established. Rotation of this
epoch does not modify the registered device ID, key, approval or VPN policy.

A restored older database with a different epoch cannot pass the reader.
This mechanism relies on advancing external state before any replacement.
It cannot discover an uncoordinated in-place rewind to a backup made in the
same epoch. The existing database recovery procedure prohibits that path.
The local file reader accepts a canonical positive decimal epoch and one
optional final newline. The deployment supplies an absolute regular file
outside the database backup and uses atomic replacement. The reader rejects
group or world writable files, symlinks, invalid content and a replacement
during a read. Production epoch writing and service readiness remain separate.

The disposable PostgreSQL suite covers a real custom-format dump and isolated
restore, fail-closed epoch mismatch, preserved policy-less binding, changed
account/grant and exact revoke/reissue, post-lock expiry and least privilege.

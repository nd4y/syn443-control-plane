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
a new incarnation. The strict owner storage entry retains the original
incarnation with the immutable command. Ordinary runtime revision and lock-guard writes
do not relabel current authority. The effective permit deadline is bounded by
current account and grant expiry as well as the protocol's other deadlines.
Historical reads still check current authority against the original command
and admission. They cannot reseal or extend an expired permit.

## Durable command binding

`supportstatusstore.NewBound` requires the existing transaction Guard and an
independent `EpochHead`. Its first Create locks caller authority through Guard,
then reads the exact account/device/request ACL and epoch with Reader before
taking the command lock. The same insert stores `request_grant_incarnation`.
Later Create retries, issuance, acceptance, cancellation, expiry and metadata
reads compare that persisted value through Reader.Check while retaining all
Guard checks. Reader checks run again after command waits and required audit;
elapsed Guard/Reader/deadline waits advance trusted server time. A broad caller
deadline cannot exceed the current exact authority deadline for a permit.
New command insertion and commit also require at least the normative 60 seconds
of remaining authority. An exact request retry retains its original timestamps
and does not acquire a new minimum lifetime.

The additive column has no default or backfill. Historical null rows cannot be
adopted by NewBound, and a revoked/regranted ACL cannot relabel a prior command.
The immutable command trigger also rejects updates to the original incarnation.
There is no foreign key to the current grant: deleting an ACL must leave the
old command's original value available to reject revival. The older `New` entry
remains an unbound owner-fixture seam and rejects bound commands. No runtime role
has access to the new column, and neither entry supplies an owner DSN or route.

The binding identifies the original operator authorization incarnation, not an
OIDC/MFA assertion. The existing CONFIG approval is separate signed evidence for
the actor and immutable command. A protected original request/MFA receipt bound
to the stored raw input hash and its production validator remain required before
integration; no JWT, bearer token or DPoP proof is stored by this change. The
owner metadata method returns only the command and receipt under a separate
exact get grant and required audit; accepted result contents and signing bytes
are not part of that projection. Runtime denied-read audit integration remains open.

These owner methods open their own transactions and are not an implementation
of the operator/device backend that receives an existing transaction. A future
adapter must share that caller transaction and compare its exact selected device
before any mutation or commit; it must not nest these methods and check the
target afterward. Expire also enforces current original authority, so withdrawn
or superseded commands need a separately specified bounded housekeeping/pruning
path. This slice adds no such worker and no authority bypass for cleanup.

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
during a read.

While the APIs and workers are isolated, the database owner runs
`enrollment-admin support-status-align-epoch --expected 7`, using the existing
owner configuration and the current `SYN443_SUPPORT_STATUS_EPOCH_FILE`.
Use `--expected 0` for first initialization. This command reconciles the database
with the already persisted external epoch and audits the change in its
transaction. It checks the exact expected database value, handles a repeat of
the same alignment and re-reads the external file before and after commit.
Reconnect the workers and APIs after the epoch and recovered access are verified.

The disposable PostgreSQL suite covers a real custom-format dump and isolated
restore, fail-closed epoch mismatch, preserved policy-less binding, changed
account/grant and exact revoke/reissue, post-lock expiry and least privilege.
The binding fixture adds real persisted commands through CONFIG/POLICY issuance,
exact retries, eight denied operations after regrant, unbound historical rows,
actual lock waits, post-audit head change rollback, separate metadata permissions
and audit failure, unchanged runtime column denials and exact deadline clamping.
These are hosted synthetic acceptance gates, not an enabled production flow.

# Original CONFIG trial clock storage

This private storage port retains one immutable clock plan per original
authenticated admission. The [authenticated CONFIG authority](local-trial-config-approval.md#authenticated-config-authority)
uses it inside the existing approval and readback transactions. A failed
transaction rolls back any first clock created there. The existing explicit
`upgrade-local-trial-admission` owner transaction gains the optional schema;
ordinary startup does not install it.

The owner must explicitly supply a positive duration-policy version, trial and
restore-reserve durations in whole seconds, and the SHA-256 base64url hash of
the exact closed canonical policy bytes. The existing contract bounds apply;
there are no defaults. The origin is the admission's original `requestedAt`,
never a capture, retry or commit time. The policy hash and complete original
33-field admission/proof/lineage/preview/holder snapshot are retained with the
absolute trial/restore cutoffs. Retrying a changed policy or scope fails; a
successful retry returns the original stored plan and account ceiling.

The trial must finish strictly before the original/current short admission
ceiling. Restoration may outlive that short trial-action permission, but must
finish strictly before both current ordinary account validity and the existing
signed-witness offline ceiling. These SQL checks are not independent current
signature verification. The real consumer must first authenticate the original
proof, verify the exact installed bootstrap and independently verify the signed
baseline through the Enrollment owner. Those operations happen outside SQL
locks. A final current authority fence before approval remains mandatory.

The storage function reuses the exact metadata lock order and compares every
captured field under those locks. Account validity is read under the account
SHARE already held by that helper. The new row uses unique first insertion and
an immutable read, with no SHARE upgrade, advisory lock, update or external I/O.
A competing insertion can wait; elapsed time is checked again after the wait
using the same trusted after-BEGIN anchor. The private Go port has a five-second
context and does not begin or commit a transaction. Its caller owns rollback,
the final fence and any postcommit reauthorization. A retained plan is not an
authorization token. Expired/purged admission cannot be revived by reading it.

Only the restricted CONFIG publisher receives EXECUTE on one fixed function;
API, CONTROL, POLICY and the publisher receive no raw table rights. Owner
installation remains atomic/repeatable and preserves the existing role guards.
The plan is an immutable child of the original admission; existing owner purge
can remove it only with that parent. This does not retain baseline ciphertext or
change the separate candidate/restore retention requirements.

Three ordinary and seven real-role PostgreSQL roots cover explicit policy,
origin/boundaries, repeated/concurrent first insertion, original scope drift,
independent restore ceilings, actual contended expiry, cancellation rollback,
role denials and repeat owner installation. The inherited owner-upgrade root
also checks clock-table atomicity. All actual Go/PG outcomes are required in
GitHub Actions; local Python/source checks are not execution acceptance.

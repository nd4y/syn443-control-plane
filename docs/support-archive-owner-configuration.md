# Owner-only first archive CONFIG approval

This source prerequisite adds one explicit `ArchiveOwnerConfiguration.Approve`
operation for an already committed archive admission. It does not enable a
remote command, runtime grant, worker, CLI, migration at startup, delivery,
capture, consent or upload. The operator cannot pass a new receipt, actor,
permission, lifetime or parsed authority to this operation.

`ArchiveAdmissionSchema` and then `ArchiveConfigurationSchema` must be installed
explicitly by the database owner in an isolated fixture. The owner must also own
the exact archive and shared authority tables. Ordinary Control, identity,
publisher and worker roles receive no table or function grants. No owner DSN is
added to a runtime constructor or configuration publisher.

## First approval and retry

The operation first reads the stored command, admission lineage and original
encrypted proof in an owner transaction. It opens that exact AEAD ciphertext
using the existing archive AAD and verifies the original canonical Control body,
OIDC principal, DPoP body/method/URI/key, MFA, accepted time and fixed
`support.archive.request` purpose. It never calls admission again. The input,
body and ciphertext digests are distinct and compared to the original rows.
Potential issuer verification happens before row locks.

The mutation transaction uses this order: current account, device, exact
original archive ACL, shared epoch, explicit account/device floors and original
ACL incarnation; archive command advisory lock; command row; proof row. All
authority rows use shared locks. The command and lineage bytes/scalars are
compared to the first snapshot under the command lock. The proof must still be
the exact first ciphertext. Expired-proof pruning takes only proof row locks
and cannot invert this order. A competing prune or approval cannot supply a
replacement receipt.

CONFIG signs the closed archive approval with its configured P-256 key and
immediately verifies that signature with the configured CONFIG roots. Expiry is
the minimum of the original command, admission proof deadline, original
verified principal/MFA deadline and current account/ACL deadline. Equality at
expiry is denied. A command's requested time, original grant incarnation, key,
binding, epoch and revocation floor are not adopted or refreshed.

The transaction stores the first exact compact and its hash/timestamps in
`managed_support_archive_approvals`, deletes exactly one original proof and
inserts exactly one `support.archive.approve` audit. Audit binds the original
requester, target, request ID, approval time, first ciphertext hash and approval
hash. A dropped, changed or rejected audit rolls back approval and deletion.
Deferred consistency requires proof consumption and original expiry bounds.
The approval is immutable while its admission parent exists.

An exact retry has no original proof to reopen. It verifies the first stored
CONFIG signature against the same immutable command and current locked original
incarnation/authority, checks its exact stored digest and timestamps, then
returns the same bounded metadata without signing, renewing or auditing again.
Concurrent first calls serialize at the command and retain only one compact.
After expiry, revoke/regrant or floor/epoch/binding changes, retry is denied.
No historical expired authorization is projected.

Final authority and time checks happen before commit. A finite independent
external epoch read and original deadline check happen again after commit. A
late failure returns opaque unavailable with no approval metadata; already
committed approval/audit remain durable for a still-valid exact retry. The
returned view contains only approval hash and approval/expiry times, never the
CONFIG compact, original token, ciphertext or requester proof.

Admission and approval are separate committed transactions. The existing
admission constraint still requires its first encrypted proof at admission
commit. This implementation does not weaken it to permit an unproved admission.

## Evidence and remaining work

The tagged PostgreSQL roots are required from the existing provisioning Actions
JSON stream by `tools/check_support_archive_config.py`:

- `TestSupportArchiveOwnerConfigurationSignsOriginalProofAtomically`
- `TestSupportArchiveOwnerConfigurationPreservesExactFirstRetry`
- `TestSupportArchiveOwnerConfigurationRejectsExpiredAndRotatedAuthority`
- `TestSupportArchiveOwnerConfigurationReopensOnlyFirstProtectedProof`
- `TestSupportArchiveOwnerConfigurationAuditAndConstraintFailuresRollback`
- `TestSupportArchiveOwnerConfigurationSerializesAndFencesCommit`
- `TestSupportArchiveOwnerConfigurationLeavesRuntimeRestricted`

Fixtures use actual owner admission, AEAD, signed DPoP, PostgreSQL roles,
constraints, transactions and ES256 CONFIG signatures. The OIDC verifier returns
a synthetic principal; these tests do not establish a real issuer, production
deployment, user possession or foreground consent. Source preparation and the
Python evidence-gate negatives do not substitute for hosted Go/PostgreSQL runs.

The existing explicit proof-prune operation still handles expired unconsumed
proofs. Command/admission/approval retention and audit-aware purge, a restricted
CONFIG candidate/fence/record interface, actual POLICY first-permit production,
device offer/upload authorization and real UI consent remain separate work.
The exact CONFIG compact is a fixed server assertion with pseudonymous bindings,
not the operator credential; it is stored under owner permissions and must stay
server-side. Future POLICY must verify this first CONFIG assertion and separate
POLICY roots. Android receives only a POLICY permit, never this CONFIG proof.

Rollback of this unactivated source slice is reverting the new files and the two
additive evidence-gate lines. No live schema or data has been changed by source
preparation; an eventual installed-schema rollback needs its own migration and
retention decision.

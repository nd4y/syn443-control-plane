# Owner-only first archive POLICY permit

This source prerequisite joins committed owner archive admission, the actual
first CONFIG producer and a distinct POLICY signer. `ArchiveOwnerPolicy.Issue`
accepts only a command ID and a trusted bounded clock. It does not enable a
route, runtime role, worker, scheduler, migration at startup or archive upload.
A returned portable assertion does not establish a device session, possession,
user preview or foreground consent.

The isolated owner fixture explicitly installs `ArchiveAdmissionSchema`,
`ArchiveConfigurationSchema` and `ArchivePolicySchema`. Ordinary Control,
identity, publisher and worker roles receive no new table/function privileges.
There is no owner DSN passed to a deployed worker. POLICY receives its private
key and separate CONFIG/POLICY public roots; it never receives the CONFIG
private signing key. The existing owner admission object supplies storage and
the private authority check. This is logical signer separation inside an
owner-only source prerequisite, not a claim of deployed process/role isolation.

## Exact first chain

The POLICY loader has no receipt-byte query, decryption or OIDC verification.
It loads only the original command/input, immutable admission hashes and times,
first CONFIG compact/metadata, first permit when present, and a boolean testing
that the original proof was consumed. Its initial owner read uses a consistent
read-only snapshot. The original CONFIG assertion stays server-side.

The mutation transaction takes current account/device/exact original archive
ACL/epoch/floor/incarnation locks before the archive command advisory and row
lock, then a shared lock on the first CONFIG approval. It compares the immutable
snapshot bytes and scalars, exact current device key/binding/epoch/floor and
original requester's grant incarnation. The original proof cannot be replaced
or reused, and a regrant cannot adopt the old request.

CONFIG signature verification checks the exact first bytes and stored
hash/timestamps. Its original `support.archive.approve` audit must match requester,
device, request ID, approval time, first ciphertext hash and first approval hash.
The existing full archive signer/verifier enforces closed purpose, command and
holder binding, distinct key IDs and P-256 public points across both complete
root sets, and the original/current deadlines. First POLICY expiry cannot exceed
CONFIG, original command/proof/principal bounds or current authority. Equality
at expiry is rejected.

The first exact portable compact, digest, CONFIG digest and issued/expiry times
are stored in `managed_support_archive_permits`. The same transaction appends
exactly one `support.archive.issue` audit, linking approval hash to permit hash
with the same requester, target and request ID. Audit rejection, suppression,
rewriting or deferred constraint failure rolls back the permit. The approval and
its earlier audit remain. SQL constraints retain immutable first permit bytes,
the exact approval lineage, consumed-proof requirement and original deadlines.

An exact retry verifies both retained signatures and the two original audit
links against current original authority. It neither calls a signer nor appends
another audit. The tests make its private signer unavailable to prove this
distinction. Retry does not refresh TTL or permit historical expired projection.
The returned owner-only value has only the original command and exact POLICY
compact; generic JSON/fmt output is suppressed. It contains no CONFIG compact,
OIDC receipt, requester identity or raw grant.

Authority and time are rechecked before commit. After commit, a finite external
epoch read and a new bounded transaction revalidate the original account,
device, ACL incarnation, floors and epoch; a final external epoch/time fence
precedes projection. A late denial produces opaque unavailable and no portable
permit in the return value. The first committed permit/audit remain durable;
only a still-authorized exact retry can retrieve them. No deadline is extended
to compensate for waiting or commit time.

## Evidence boundary

The existing provisioning PostgreSQL Actions stream must pass all seven roots
through `tools/check_support_archive_policy.py`:

- `TestSupportArchiveOwnerPolicyJoinsActualAdmissionAndConfiguration`
- `TestSupportArchiveOwnerPolicyRetainsExactFirstPortableRetry`
- `TestSupportArchiveOwnerPolicyRejectsExpiredOrRotatedAuthority`
- `TestSupportArchiveOwnerPolicyRequiresDistinctRootsAndAuditLineage`
- `TestSupportArchiveOwnerPolicyAuditAndConstraintFailuresRollback`
- `TestSupportArchiveOwnerPolicySerializesAndFencesCommit`
- `TestSupportArchiveOwnerPolicyLeavesRuntimeRestricted`

The positive fixture goes through actual owner admission and first CONFIG
production, not inserted success rows. AEAD, DPoP, CONFIG and POLICY signatures,
SQL roles, locks, constraints and transactions are real fixture operations. Its
OIDC verifier returns a synthetic principal. Postcommit tests observe durability
on a separate connection before rotating the epoch/original grant or crossing
the deadline. Static source checks and Python gate tests do not establish that
these Go/PostgreSQL roots ran; hosted execution remains required.

There is still no restricted deployed CONFIG/POLICY adapter, device delivery,
DPoP upload integration or real consent UI in this slice. Full command/approval/
permit retention and audit-aware purge remain separate; the existing explicit
expired-proof prune remains unchanged. Any future Android-facing offer exposes
only POLICY and requires its own session/current-authority and I/O fences.
Rollback of this unactivated source slice is reverting its new files and two
additive evidence gates. No live schema, data or permissions were changed.

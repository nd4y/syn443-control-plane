# Restricted archive CONFIG step

This source adds an explicit, bounded `ConfigurationPublisher` operation after
restricted Control admission. The configuration worker schedules this step
only with the explicit archive epoch setting and the restricted startup
preflight. An owner installs the schema separately.

The existing `syn443_identity_publisher` receives EXECUTE only on three fixed
functions: `managed_support_archive_config_candidates`,
`managed_support_archive_config_fence` and
`managed_support_archive_config_record`. There are no direct command, proof or
approval table grants. The private archive authority helper is shared by the
two explicitly allowed service roles, but remains unavailable for direct
execution. Both existing Control outer functions retain their own exact
`syn443_control_api` guard; CONFIG outer calls require the publisher role.

A single candidate query selects at most four live pending originals, ordered
by their original proof deadline and command ID. It reuses the existing
deadline indexes and one usable per-device admission cap. The response batch
and five-second step budget are bounded; this is not a claim that LIMIT alone
bounds the entire database scan. No new proof is supplied by a caller and no
stale pending proof is automatically pruned or renewed.

The same package-private original receipt verifier is used by owner tools and
this restricted step. It opens the original purpose-bound ciphertext, verifies
OIDC/DPoP/MFA and exact canonical request bytes, both hashes, actor, request ID,
device, TTL and original accepted timestamp. All issuer access happens after
the candidate rows are closed and before a mutation transaction or row locks.
No owner admission object is constructed by the runtime path.

The current read-committed transaction locks account, device, exact original
archive ACL, durable epoch, explicit floors/incarnation, command advisory/row,
then original proof and any first approval. CONFIG does not create commands
and therefore does not acquire the admission-cap device advisory lock. Exact
candidate lineage, canonical bytes and current holder/binding/epoch/floor are
checked again under those locks. The fence returns the shortest unchanged
original/current deadline and, when another worker already committed, only
the exact first CONFIG compact for private signature verification.

The signer uses the existing CONFIG key and CONFIG roots with the archive
approval purpose. It never receives a POLICY private key, emits a device permit
or establishes foreground consent. The existing separate POLICY verifier still
requires distinct key IDs/public points before a portable permit can be issued.

First approval insertion, deletion of exactly the original proof and the
existing closed `support.archive.approve` audit are atomic. Silent drop/rewrite
of audit or proof deletion is a rollback failure. Both first and retry paths
require the exact first audit lineage. A concurrent/retried candidate returns
the saved compact/hash/timestamps without signing again; a later normal batch
does not select completed approvals. Missing proof without first approval,
expired authority and revoke/regrant cannot create a replacement lifecycle.

Authority and the external epoch are rechecked around signing, recording and
commit. If the deadline or epoch becomes invalid after commit, the caller gets
opaque unavailable and no metadata; the first durable outcome remains. The
public response and upload protocol are unchanged. CONFIG bytes stay with
trusted server holders and are not an Android payload.

Eight named PostgreSQL roots cover the actual restricted Control -> CONFIG ->
distinct POLICY chain, original verification outside locks, exact first retry
and concurrent workers, current authority/expiry, audit and proof-deletion
rollback, pre/postcommit fences, role isolation and signer-purpose separation.
The Actions evidence gate requires each actual named run/pass and successful
package completion. Source checks require the declared opt-in entry point
and reject additional invocations.

Local evidence is syntax, static readback and privacy only. Hosted Go/PostgreSQL
execution, migration installation, worker activation and foreground/device/live
acceptance remain separate. Expired-proof removal remains the existing explicit
owner maintenance operation; full lineage retention is still a separate gate.

CONFIG uses one caller time sample taken after the database transaction
starts. SQL fences and the record procedure include elapsed time from that
same transaction start. Time spent between caller and SQL invocation counts
toward the deadline. The worker separately verifies the first compact
approval with a fresh local time after acquiring the command lock.

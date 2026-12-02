# Restricted enrollment activation reader

This source joins the existing enrollment crypto verifier and private pinned
channel to a real restricted PostgreSQL reader. It adds no listener, startup
setting, worker, signer, device action or live installation. Go/PostgreSQL
execution remains a required hosted gate. The existing CONTROL admission key
ownership and service startup are separate integration work.

`NewStoredRouteDiagnosticActivationVerifier` accepts the existing enrollment
`Store`, copied POLICY public roots, an independently owned epoch-head reader
and trusted clock. It requires an actual restricted `syn443_identity_api`
session, the exact owner-defined function and fixed search path; foreign roles,
executable overloads and raw private epoch/floor grants are rejected. The Store
DB and AEAD references are captured without exporting key material. A missing
dependency, invalid public root, unavailable head or unsafe clock fails closed.

The seventh definition of the explicit owner-only
`upgrade-support-route-diagnostic` operation installs exactly
`managed_support_route_activation_read(text,text,bigint,bigint,bigint)`.
Only the existing Enrollment role receives EXECUTE. No table/column grants or
ordinary schema/startup installation are added. The existing upgrade transaction
and lock cover all seven definitions, including repeated installation and late
failure rollback. The DEVICE constructor accepts this named sibling capability
without widening its four delivery/result entry points.

The SQL function selects one exact device/key/publication revision, bounds the
ciphertext before transfer, and independently checks approved/current account,
device, grant, database epoch, revocation floors and active committed/degraded
publication. Its output contains the protected ciphertext only inside the
enrollment key owner. The existing crypto verifier authenticates the publication
AAD, POLICY signature, envelope digest, exact assigned route and original
check count (1-4). Only the closed nonsecret `LiveBinding` crosses the channel.

Every lookup has a fresh read-only transaction, a clock anchor sampled after
BEGIN, a 1250 ms SQL statement timeout and a 1500 ms cancellation context that
also covers pool/BEGIN waits, epoch reads and cryptographic work. Elapsed SQL
time is advanced conservatively from the transaction anchor. The existing
durable clock floor is read and compared; it is never updated or adopted if
ahead of the caller's owned clock. There are no row/advisory locks and no
`Store.Now` call, because CONFIG/POLICY may already hold those authority rows.
Clock/head callbacks must honor cancellation and hold no incompatible locks.

The independent epoch is checked before the read, before/after its commit and
after cryptographic verification and the final clock sample. A late, cancelled,
backwards-clock or changed-head response is withheld. Owned ciphertext and
plaintext are cleared by the existing verifier on every exit. Existing Go
signature APIs still create transient immutable strings; full string erasure
is not claimed.

An unlocked MVCC snapshot can legitimately observe the last committed state
while a writer holds a row. It is not final operator authority. Existing
CONFIG/POLICY locks, exact original requester incarnation, command/cutoff checks
and pre-/postcommit fences remain mandatory. No active-health inference or
new command parameters are introduced.

Six exact PostgreSQL roots are required by
`tools/check_route_diagnostic_activation_sql.py` in the existing invitations
job. They cover actual restricted reads through both pinned CONFIG/POLICY
clients, independent holder/grant/epoch/activation changes, reads while real
authority/clock writer locks remain held, bounded ciphertext and foreign keys,
late external-head/cancellation/statement-timeout failure, and exact role plus
owner upgrade rollback. The joined fixture uses distinct synthetic enrollment,
CONFIG and POLICY keys and the existing disposable actual-login roles. Five
checker tests reject missing, skipped, repeated, foreign or late evidence.
All previous DEVICE, channel, CONFIG, POLICY, privacy and owner-install gates
remain required. Source fixtures are not evidence of a deployed service.

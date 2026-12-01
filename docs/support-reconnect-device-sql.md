# Restricted reconnect device delivery

This source adds a device-scoped SQL backend for the existing closed
`runtime.reconnect.suggest.v1` HTTP offer and disposition contract. It does not
start, stop or reconnect a VPN. No assigned policy or active engine is required.
The ordinary API constructor keeps reconnect disabled. Owner configuration
migration installs the restricted device functions. The enrollment command
calls `InstallSupportReconnect` before serving only when
`SYN443_SUPPORT_RECONNECT_EPOCH_FILE` is supplied and its database role passes
the reconnect privilege check.

The backend operates only on the `*sql.Tx` passed by `WithDeviceSession`, after
ordinary method/URI/exact-body DPoP and current access-session validation. It
opens no other database connection and uses no owner credentials. Four fixed
functions are executable only by `syn443_identity_api`; the underlying tables
and private scope helper receive no runtime grants. The database owner installs
those functions with fixed `pg_catalog,pg_temp` search paths. SQL parameters
come from authenticated server context, never directly from caller wire claims.
The unchanged private status session helper supplies the shared current session
boundary; status commands and historical status retry behavior stay separate.

The lock order is current account/device/session, original exact reconnect
request ACL, epoch, then the existing command advisory and row lock. Original
ACL incarnation, device key/account binding, current floor and external epoch
must match the immutable command. Delivery requires persisted admission lineage,
the independently recorded CONFIG approval and consumed original proof, plus
byte/hash equality between that approval and the first permit's approval.
The permit must remain within the approval/command deadline. The Go backend
cryptographically verifies the exact POLICY signature purpose, current trusted
roots, closed command and live holder binding before projecting or settling.
CONFIG cryptographic admission and POLICY issuance remain their separate trust
steps; a valid-looking owner-seeded permit without approved lineage is denied.

The only device result states are `acknowledged` and `dismissed`. First acceptance
stores exact raw result bytes, their canonical closed digest and the canonical
first receipt once. SQL independently checks the closed action/body/digest and
rejects extra or duplicate members. A changed disposition or differently encoded
retry conflicts. An exact retry is allowed only while the original session,
command, approval, permit and original ACL remain live: there is no historical
replay exception. Required delivery/accept/retry audit remains in the same
transaction; deadline crossing or an audit failure rolls back staged effects.

After commit, real SQL replies require a bounded external-head reread matching
the original epoch, followed by the original deadline fence. A stale offer is
withheld; an already committed response returns opaque unavailable instead of a
success receipt. The persisted first state remains unchanged; a retry never bypasses current authority or the original window.
The trusted epoch reader must honor its two-second context. Optional synthetic
HTTP test backends keep their existing seam; only the real SQL backend supplies
this mandatory postcommit check. No CONFIG tokens, original encrypted proofs,
operator IDs or SQL internals enter the wire response.

The enrollment HTTP boundary keeps the wall fraction of the trusted server
second for millisecond permit deadlines. If the durable clock is ahead of the
wall second, the request fails before opening a device transaction.

Six mandatory PostgreSQL roots cover actual restricted Control and CONFIG,
current device HTTP/session/SQL, both dispositions and exact live retries,
unapproved first-permit lineage, rotated authority, role/scope denial, audit and
expiry rollback, concurrent exact responses and an actual deferred commit lock
while the independent epoch advances. The first POLICY permit is seeded into
its immutable table using the real distinct POLICY signing primitive; this
fixture does not claim execution of the separately implemented POLICY producer.
The exact-source evidence gate requires every root and package completion plus
at least 80% coverage of the new Go SQL adapter. Its negative validator tests run
in the documents job. Local formatting/privacy checks are not Go/PostgreSQL
execution, target migration, startup activation or physical acceptance.

A separate `TestSupportReconnectDeviceSQLRunsRestrictedProducerToDisposition`
PostgreSQL root adds the joined producer path for both `acknowledged` and
`dismissed`. It uses actual restricted Control admission, consumes the original
proof through CONFIG, and calls `SupportReconnectPolicyIssuer.RunOnce` through
`syn443_identity_publisher`. The normal owner migration supplies the SQL functions;
the new test does not insert permit, approval, result or audit rows. Owner reads
only inspect synthetic evidence. Distinct CONFIG and POLICY keys remain required.
The original six roots, including intentional negative owner-seeded lineage,
remain unchanged apart from removing an unused test import.

The joined root checks empty device offers before CONFIG and before POLICY,
exact persisted first permit bytes/hash/deadlines and issuance audit, and a
second producer step that cannot issue again. Actual DPoP/session HTTP requests
then deliver that permit, settle both dispositions, preserve exact raw retries
and the first receipt, reject reencoding, and deny historical retry at expiry.
The new source-bound gate requires the root, both named subtests and successful
package completion in the existing PostgreSQL JSON stream. Four negative
validator tests run in the documents job. Existing coverage, role, privacy and
artifact gates remain mandatory. This is a prepared synthetic producer E2E
campaign; hosted execution, deployed worker scheduling, client effects and
physical acceptance remain separate evidence.

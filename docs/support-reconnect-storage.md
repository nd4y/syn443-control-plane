# Owner-only reconnect suggestion persistence

This source slice persists the closed informational
`runtime.reconnect.suggest.v1` contract. It does not install a runtime backend,
endpoint, worker, device delivery loop or database role grant. No suggestion
starts, stops or reconnects a VPN.

`internal/supportreconnectstore.Schema` is an additive owner migration. Its
commands, first CONFIG approval/POLICY permit and first result/receipt use
separate tables and advisory-lock names from status commands. The command ID
uses the fixed `support.reconnect.suggest` domain plus the original requester
digest and request ID. The original authorized request bytes and digest are
immutable; a differently encoded retry conflicts. Command and receipt hashes
use the existing canonical contract representation. Terminal device receipts
remain only acknowledged/dismissed. Canceled/expired are internal command
states and cannot manufacture a device response.

The package reuses the installed account/device revocation floors and trusted
external epoch boundary. Its own exact-action ACL-incarnation sidecar records
`support.reconnect.suggest` grants. Status grants cannot authorize this path.
Schema reapplication preserves existing incarnations. Revoke/regrant cannot
adopt an old command. The database connection must be the owner of all involved
tables; neither runtime credentials nor `SET ROLE` into another identity pass
the store's owner check.

`New` requires a guard and independent bounded external epoch reader. The guard
must verify original protected admission/MFA and current caller action or
device session/DPoP, holding the ordinary account/device/session/caller-ACL
locks in the same transaction. The store then locks its original exact ACL,
epoch and command. Later checks reuse the original locked scope. The guard's
returned deadline is trusted server state. `Check.InputHash` binds the original
operator body; `Check.ResultInputHash` binds the exact submitted response bytes,
not a remarshaled representation. The guard seam is not an implementation of
transport authentication or original admission verification.

Create, Issue, Accept, Cancel and Expire require an audit in their transaction
and repeat authority/deadline checks after audit. First issuance verifies the
CONFIG signature and separate trusted POLICY signer, storing exact compact
bytes once. A live exact issuance retry does not need the private key and
cannot renew the approval or permit. First and repeated responses read that
stored permit, verify its original approval and current binding, and require
its original live window. Reencoded or changed responses conflict; expired
historical response replay is denied. Lock waits count against the deadline.
After commit, a late deadline or independent epoch change produces opaque
unavailable instead of exposing the persisted projection. Such a disposition
does not undo the already committed operation.

The tagged PostgreSQL fixture explicitly installs this schema; ordinary boot
remains unchanged. Prepared tests cover immutable create/domain separation,
first signed permit and receipt, exact raw retries, current authority and grant
reincarnation, every mutation's audit rollback, concurrent create/cancel/expiry,
deadline crossing under a real command lock, final authority rollback, exact
body guard binding, commit-visible epoch suppression, migration reapplication
and denied runtime roles. Source formatting/privacy checks do not establish
Go compilation or PostgreSQL execution; hosted execution is required.

Release boundaries remain open: restricted-role transaction adapter,
cryptographically reopened original admission guard, approved runtime worker
and device transport, action-specific operator readback, pending admission
capacity, bounded retention/purge and revoked-row housekeeping. Owner Expire
still requires live original authority; it is not a housekeeping bypass for
withdrawn grants. Device deletion cascades these records. No live migration,
runtime activation or physical acceptance is claimed by this slice.

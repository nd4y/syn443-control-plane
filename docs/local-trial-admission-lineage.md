# Original local-trial admission lineage

This source slice records the original authenticated admission timing and receipt
commitment. It does not install `LocalTrialConfigAuthority`, store the OIDC token
or DPoP compact, issue a trial, deliver candidate bytes or enable a runtime path.
The original three-field response and four restricted SQL entry points remain.

After the existing independent admin OIDC/MFA/DPoP verification, Go computes a
bounded SHA-256 commitment to the exact original `invitation.Receipt`. Its JSON
buffer is cleared. Only the digest, accepted-at second expressed in milliseconds
and principal/MFA deadline enter SQL. The original canonical action body, device
witness and exact preview checks remain mandatory.

The explicit owner installer adds five nullable fields to the immutable admission:
`original_accepted_at_ms`, `original_principal_until_ms`, `original_receipt_hash`,
`admission_lineage_hash` and `lineage_audit_id`. The private lineage digest binds
the full first admission identity, original body/intent/preview/witness references,
incarnation, requested/expiry times, first admission audit and these original
receipt fields. It is a storage commitment, not a wire signature or proof custody.
The separate required `configuration.local-trial.lineage` audit records only
hashes, existing opaque scope and the actual definer execution principal.
An owner-installed non-unique partial index covers actor/request ID for precisely
this audit action. The duplicate-count check is unchanged; unrelated audit history
does not require a full scan while current authority locks are held.

First insertion, both audits and original DPoP consumption share one transaction.
An audit failure rolls them all back. SQL requires accepted-at <= requested-at <=
advancing transaction time and requested-at >= the trusted after-BEGIN anchor.
The original principal cutoff cannot exceed accepted-at +180 seconds; admission
expiry remains the minimum of all existing witness/session/account/MFA/ACL/preview
bounds. SQL dispatch and lock waits count once through the existing transaction
clock. Both fences reuse that anchor; postcommit readback gets its own new anchor.

An exact action retry uses a freshly authenticated proof but retains the first
receipt digest, accepted/requested times, deadline and both audits. Current
authority may shorten the reply cutoff, never replace the first metadata. The
new private lineage check is required in both the existing-record branch and
read fence. Missing or substituted lineage/audit fails closed without repair.

Historical rows remain entirely NULL in the five added fields. Installation does
not infer the old principal/MFA time, receipt or signature. Such rows are denied
by runtime replay/readback; a new reviewed action and device witness are required.
They remain eligible for explicit owner compaction under the original retention
rules. New rows must pass their original lineage audit check before compaction;
the permanent tombstone commits that lineage hash and the audit remains retained.
Neither table/column access nor private-helper EXECUTE is granted to runtime roles.

## Hosted acceptance and remaining work

Two ordinary commitment roots and seven real-role PostgreSQL roots are added to
the existing exact admission evidence gate. They cover first receipt and fresh
proof retry, historical/expired denial, atomic lineage-audit rollback, pre-SQL
dispatch delay and invalid clock bounds, raw-role denial, compaction and altered
or duplicated audit. Repeated owner installation must retain the same index OID,
exact key columns/action predicate and original admission bytes. Existing
admission, owner migration and concurrent compaction roots remain
mandatory. Local formatting and source/evidence checks are not Go/PG acceptance.

The digest alone cannot reopen or independently verify the original OIDC/DPoP receipt.
Actual CONFIG authority still requires purpose-separated encrypted proof custody
with a short original-cutoff purge contract, an independent current signed-baseline
verifier and fixed production execution/restoration bounds. The current approver
captures authority again after commit, so deleting its only proof during signing
would break exact readback/retry. This slice deliberately adds no ciphertext
lifecycle, silently chosen trial durations, production service-authority recipe,
CONFIG reader grant, scheduler, deployment or candidate execution capability.

The next [custody slice](local-trial-admission-proof.md) adds only the sealed
original proof, its fenced reopen and bounded owner purge.

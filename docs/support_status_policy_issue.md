# Restricted POLICY issuance for status commands

This source slice provides `SupportStatusPolicyIssuer.RunOnce` for LOG-07
`runtime.status.v1`. It is an optional staging component, with no constructor
call, environment flag, automatic worker loop, HTTP wiring or live deployment.
Neither the worker connection nor its tests use a migration-owner DSN to issue
permits. Original CONFIG approval and device delivery remain independent stages.

## Integration dependencies

Before applying `SupportStatusPolicyIssueSchema` and `SupportStatusPolicyIssueRoles`,
the owner must install the separately implemented immutable
`managed_support_status_approvals(command_id, approval, expires_at_ms)` and private
`managed_support_status_admission_authority(actor, device, external_epoch, at_ms)`
projection. That projection must admit the publisher session internally and
return the current `key_thumbprint`, `binding_hash`, `security_epoch`,
`revocation_floor`, `grant_incarnation` and `authority_until_ms` while retaining
the ordinary authority row locks. It is not granted directly to the publisher.

These dependencies are deliberately not duplicated here. Common owner schema,
roles, process wiring and CI files are left for the integrating stage. The
fixture roots need the integrated dependencies in `ConfigurationSchema` before
execution. Go source itself uses only the existing model/interfaces.

An eventual caller explicitly supplies the existing restricted POLICY
`enrollment.Store`, trusted independent CONFIG roots, its POLICY key/trust roots,
and `supportstatusauthority.EpochHead` (for example the existing bounded
`FileEpochHead`). There is no database-derived or request-derived epoch fallback.
Omitting this component keeps existing processes unchanged.

## Issuance and restricted SQL boundary

Each invocation has a five-second cap and produces at most one first permit.
The role guard requires the existing `syn443_identity_publisher` session and
rejects privileged/inherited role or schema-creation access. The four private
status tables remain unreadable and unwritable directly. Only two closed
SECURITY DEFINER entrypoints are executable by that role; their private scope
helper is not. All entrypoints validate the actual `session_user`, finite
arguments and exact current authority with a fixed search path and schema names.

The candidate projection examines at most 16 pending, unexpired, CONFIG-approved
commands without an existing permit. It takes current account/device/exact ACL/
epoch authority before the command row lock, then uses `FOR UPDATE SKIP LOCKED`
and an exact immutable reread. Its original key, grant, epoch, floor and ACL
incarnation must match. Unknown/revoked scopes are not adopted. A small owner
index supports pending queue order. Already issued commands cannot monopolize
subsequent work. This is a bounded candidate set, not a general unbounded drain
or a guarantee that all eligible queue entries are examined in one call.

The Go issuer checks the closed command/canonical request hash and exact CONFIG
approval signature/type, requesting actor, expiry metadata and original command.
CONFIG and POLICY signing keys must be distinct. The existing
`policy.IssueSupportStatusPermit` and `VerifySupportStatusPermit` perform real
cryptographic issuance/verification; no fixture-supplied bool or owner guard
stands in for them. The effective expiry is bounded by original command,
immutable CONFIG approval and current authority.

The finish projection revalidates the same original authority and locked rows,
exact command/approval hashes and all deadlines, and stores the first exact
approval/permit bytes and hashes. The required content-free audit is in that
same transaction. An exact finish replay returns already-issued (`false`) without
re-signing, renewing timestamps or adding a second first-issuance audit; changed
bytes conflict. Normal worker retry selects no already issued row and needs no
private key when there is no new work. Expired permits remain historical data,
never fresh authority or an invitation to sign a replacement.

The issuer reads the external head before SQL, after signing and after the
required finish/audit. Loss/change of that head, deadline or context prevents a
successful commit. Empty candidate results also recheck the head. SQL and Go
errors expose only fixed existing categories. The public outcome is one bool,
and object formatting is redacted; no command, approval, permit or identity is
returned or logged.

The audit has empty administrator actor, fixed `support.status.permit.issue`,
command correlation and content hashes. The existing audit trigger records the
actual function execution role in `service_actor` (the migration owner while
inside SECURITY DEFINER); the publisher caller is enforced by `session_user`.
This source does not falsify that column or alter the shared audit mechanism.

## Hosted evidence still required

Five named PostgreSQL roots in
`internal/deviceprovisioning/support_status_policy_issue_postgres_test.go` cover
first signed bytes, exact/no-key retry and queue progress, changed/expired replay,
independent CONFIG signature and actor/command/domain/age/expiry, current external
head and original ACL incarnation, post-audit rollback, concurrent workers,
required audit failure and owner/other-runtime/direct-table denials.

The standalone `tools/support_status_policy_issue_evidence.py` requires their
exact source-bound run/pass and successful package completion plus nonempty
source coverage of at least 80%. Its four validator tests are in
`tools/support_status_policy_issue_evidence_test.py`. The integrating Actions
stage must add these commands to its existing documents/provisioning jobs:

```sh
python3 -m unittest discover -s tools -p 'support_status_policy_issue_evidence_test.py'
python3 tools/support_status_policy_issue_evidence.py exit-country-postgres-tests.jsonl --coverage provisioning-coverage.out
```

No common CI/test limit/upload/privacy gate is changed by this isolated slice.
Lightweight Python/gofmt/privacy checks do not establish execution of the SQL
roots. Matching GitHub Actions, staged runtime integration, device delivery and
physical/end-to-end LOG-07 acceptance remain separate required evidence.

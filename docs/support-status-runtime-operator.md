# Restricted operator status readback and cancellation

`SQLSupportStatusOperator` embeds the existing request admission backend and
implements metadata, cancel, result read and final revalidation in the same
caller-owned Control API transaction. No constructor opens an owner connection,
applies a migration or configures a service. Device offer/upload and CONFIG or
POLICY worker operations are outside this slice.

The migration fragments are `supportStatusRuntimeSchema` and
`supportStatusRuntimeRoles`. Integration must append them after the existing
admission schema/roles. This isolated change deliberately does not edit the
shared migration composition or workflow. It introduces five exact EXECUTE
entrypoints for the existing `syn443_control_api` role:

- `managed_support_status_get(text,text,text,bigint,bigint)`;
- `managed_support_status_cancel(text,text,text,bigint,bigint)`;
- `managed_support_status_result_read(text,text,text,bigint,bigint)`;
- `managed_support_status_operator_until(text,text,text,text,bigint,bigint)`;
- `managed_support_status_operator_revalidate(text,text,text,text,bigint,bigint)`.

All have fixed `pg_catalog,pg_temp` search paths. The private lock helper checks
the actual session role and its restricted flags independently of the shared
admission helper. Granting a publisher wrapper access to the shared helper does
not authorize a publisher to call operator wrappers. Private helpers, the new
cancellation fence table and existing command/admission/permit/result tables have
no direct runtime data grants.

Locator reads establish no authority. Each entry locks account, device, the
current caller's exact action/device ACL, then the original request actor's exact
request ACL and epoch, before the command advisory/row lock. It confirms the
selected target, persisted original actor and incarnation, current key/grant
binding and floors, and independently supplied epoch. Missing original lineage
or withdrawn/regranted authority is denied; a current grant cannot adopt it.
The normal operator adapter still verifies OIDC/DPoP/MFA and owns allowed,
denied/conflict audit, rollback and commit. Raw SQL role trust is not operator
authentication or permission to run these operations outside that adapter.

Metadata selects only command and receipt scalar fields needed for the existing
model projection, never result bytes, snapshots or signed tokens. The response
retains the six closed Metadata fields. The separate result wrapper requires
completed state and the stored first permit digest; Go decodes both closed
documents and verifies the original receipt/result digest, capture/acceptance
times and exact target before projecting the seven AdminResult fields. The
accepted snapshot is historical evidence, not a refreshed device observation.

For an active snapshot, result read also checks the locked current published
revision, publication presence, grant and offline lease. The earlier publication
lease is retained as a reply cutoff. Off/unknown results do not acquire an active
VPN policy requirement. These checks use trusted publication storage; this slice
does not reopen a signed configuration/activation witness, implement retention,
or claim a fully integrated active-policy authorization service. Those checks,
CONFIG proof lifecycle and production activation remain release boundaries.

The optional `ConstrainScope` adapter seam retains the earlier original request
ACL/account deadline, plus the active-result lease where relevant. It clamps the
current operator's own deadline before effects and again after audit, then final
revalidation receives a fresh timestamp. A slow commit cannot produce successful
metadata/result after that cutoff. A committed late request/cancel remains an
opaque unavailable outcome suitable for exact retry; read replies are denied.
Request uses its existing admission path and skips this optional seam.

Cancellation changes only a still-requested command before its original expiry.
Completed/expired conflicts never erase data; an old canceled retry returns the
same metadata without renewing TTL. `managed_support_status_cancellations` holds
only command ID and the first top-level transaction ID. This immutable,
owner-private row distinguishes a new staged cancel from an old retry at the
after-audit deadline check. Tuple `xmin` cannot supply this fence because the
operator uses a SAVEPOINT and its tuple can have a subtransaction ID. A failed
audit or late new cancellation rolls back state, fence and audit together.
An after-audit SQL conflict remains the existing adapter's opaque unavailable
disposition with rollback; initial terminal conflicts return conflict normally.

The existing invitation PostgreSQL JSON gate must require exactly one `run` and
`pass` for each of these roots, in addition to all existing required roots:

1. `TestSupportStatusRuntimeOperatorSeparatesMetadataResultAndCaller`
2. `TestSupportStatusRuntimeOperatorOriginalAuthorityAndTypedResultFailClosed`
3. `TestSupportStatusRuntimeOperatorCancelRetryAndAuditDeadlineRollback`
4. `TestSupportStatusRuntimeOperatorRolesAndFinalEpochFence`
5. `TestSupportStatusRuntimeOperatorCancelSerializesWithCompletion`
6. `TestSupportStatusRuntimeOperatorOriginalAndPolicyCutoffSurviveCommit`

Fixtures use actual restricted roles, authenticated synthetic HTTP actions and
real SQL locks. They require the real owner migration to contain both fragments;
they do not silently install test-only SQL when integration is missing.
Accepted results are explicitly owner-seeded readback fixtures
with real separate CONFIG/POLICY signatures and model/deferred-constraint
validation; they do not claim a device upload implementation. The race observes
an actual blocked command row. Commit-cutoff cases advance only when another
connection sees the committed audit, without a sleep-based commit assumption.
They verify the adapter's error disposition; normal HTTP error mapping supplies
the corresponding opaque response. No local Go or PostgreSQL execution is part
of this source-preparation stage; hosted execution is required.

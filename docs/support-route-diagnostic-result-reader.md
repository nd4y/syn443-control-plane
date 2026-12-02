# Retained assigned-route diagnostic result reader

This reader has an [explicit private HTTP transport](support-route-diagnostic-result-http.md),
but is not installed by production startup, ConfigurationControl or the console
BFF. It adds no environment flag, scheduler, live grant, public ingress or
automatic schema installation. The existing owner-only
`upgrade-support-route-diagnostic` definition list gains the explicit reader
schema; that command must still be authorized and executed separately.

The closed `support.route-diagnostic.result.read` payload contains exactly
`schemaVersion`, fixed `action: runtime.diagnostics.route.v1`, `targetDevice`
and `commandId`. A new exact device read grant is independent of the original
request grant; neither wildcard grants, `control.open`, a request grant nor
another device gives read access. The supplied authenticated original receipt
must bind the Keycloak principal, fresh MFA and POST URI/body DPoP. This internal
entry consumes that proof once in the read transaction using the existing
bounded catalog proof ledger. A future HTTP adapter must delegate this action
before generic catalog proof consumption, or introduce a separately reviewed
capability seam. It must not consume twice or skip the existing handlers' checks.

The response has exactly eleven fields: `schemaVersion`, `action`,
`targetDevice`, `commandId`, `routeRef`, `state: completed`,
`observation: retained`, `acceptedAtMs`, `retainedUntilMs`, `outcome`, `checks`.
The result and each of its one to four checks use only the existing closed
outcome/code pairs, in the original profile order. The original route reference
is kept; no current route is substituted. Acceptance time means server receipt,
not measurement/capture time or freshness. There are no request/permit/result
digests, signed compacts, actor identity, target addresses, logs or timings in
the projection. This does not implement full CHK-12 measurements or confidence.
The standalone normative schema is locked in `contracts/lock.json`; it does not
register the action in the public Control API contract or add a BFF capability.

## Two independent checks

Historical custody is evaluated at the immutable first `accepted_at_ms`, with
exclusive original admission/approval/permit/command expiry. Exact canonical
command/input/offer/receipt, raw result hash, first CONFIG and POLICY compacts,
original request incarnation and all five first allowed audit links must agree.
The consumed original encrypted proof must be absent. CONFIG/POLICY signatures
use separately configured trusted public root sets; a retired unknown root fails
closed. No key is taken from the stored envelope. Preserve those trusted public
verification roots while their accepted observations are intentionally readable.
The stored check count is part of immutable owner custody checked by the original
restricted acceptance; it is not newly reconstructed from today's policy.

Current disclosure separately locks the current account and device, the exact
original request grant/incarnation, exact reader grant/incarnation, external and
SQL epochs, and account/device floors. It compares current device key and account
grant binding to the immutable command. Expired/revoked/regranted original
requests still deny. A later ordinary policy revision or expired old publication
does not invalidate an already accepted observation by itself, and never makes
it a report of current health. No publication bytes or activation service are
needed by this read component.

The read cutoff is the minimum of current principal/MFA, both grants, account,
original retention and the bounded operation deadline. Original command and
permit TTL are not reused as current read deadlines. `retainedUntilMs` is stored
once, 15 minutes to 30 days after original command expiry, and is exclusive.
This component does not extend any window and does not implement pruning.
Audited owner expiry/purge and the post-purge retry horizon remain release gates.

## Locks, audit and runtime boundary

The proof ledger's existing actor advisory lock precedes account/device,
original request ACL, reader ACL, epoch/floors/incarnations, existing per-device
and command advisory locks, then immutable custody rows. Later fences reacquire
only those same locks. One anchor sampled after BEGIN advances with SQL
`transaction_timestamp()` elapsed time; pre-dispatch waits cannot renew it.
A read-grant sidecar rotates the exact incarnation on revoke/regrant or lifetime
change. Historical rows and caller-selected digests are not authority.

After typed signature verification, the same restricted transaction records
`support.route-diagnostic.result.read`, binding original raw result hash to the
closed projection hash. Required audit failure rolls back proof consumption.
A precommit fence and bounded external-head check precede commit. After the audit
is durable, a fresh transaction checks both original and reader incarnations,
exact custody and current deadlines again. Late changes yield an opaque failure;
the committed audit means an authorized read attempt, not completed delivery.
The final read-only transaction retains its locks until the return boundary.
The original Read method returns only at this internal boundary. The separate
HTTP entry uses the same fence and a synchronous bounded release while those
locks remain held; its tests do not establish live operator delivery.

Only `syn443_control_api` receives two fixed SECURITY DEFINER EXECUTEs. Helpers,
reader-incarnation data/sequence and original custody tables remain private.
The constructor checks actual current/session role, owned fixed search paths,
exact functions, absent raw grants, copied disjoint public roots and bounded
epoch. No owner connection, encryption key or signer is accepted by the reader.

## Required evidence

Three ordinary contract/schema roots and eight actual-role PostgreSQL roots are
mandatory in Actions. The latter join real restricted CONTROL, CONFIG, POLICY
and DEVICE acceptance before reading; no accepted result or first signature is
seeded directly. They cover historical projection after command expiry/current
revision change, separate exact read grants and proof replay, withdrawn original
authority, missing/altered first audits and foreign roots, exclusive retention
and pre-function dispatch delay, audit rollback, postcommit revoke/regrant/head/
deadline changes, actual-role raw denial and repeated explicit owner install.
The retention test lengthens only the initial synthetic request grant before
admission, preserving original incarnations and immutable windows thereafter.
Local formatting/static/privacy checks are not Go/PostgreSQL execution or live
operator acceptance. No BFF, profile listing, UI or pruning is included.
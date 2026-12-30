# First POLICY permit for a local trial

An approved [CONFIG projection](local-trial-policy-reader.md) identifies
one local trial. The projected approval cannot authorize a second trial
or extend the first one. The issuer signs a permit only after checking the
original admission and finding an empty slot. The
[signing process](local-trial-signing.md) performs a fresh read before
returning the first signed bytes, including on retry.

## Ownership and transaction

The constructor `NewLocalTrialPolicyCustody` takes the independent reader
and a separate set of POLICY public keys. The store behind the reader must
also support first-permit retention. The owner has neither signing key.
It does not need the proposed configuration or the original credentials.

1. `Current` authenticates the original request before obtaining database
   locks. The transaction holds the current enrollment, grant, revocation
   floors and baseline together with the first CONFIG projection. It checks
   the three existing audit records and both signature purposes if a permit
   already exists.
2. `CommitFirst` requires a matching empty slot observed by this owner.
   It repeats the authorization checks inside a new transaction, verifies
   the proposed signature and locks the slot. An earlier winner takes
   precedence. The store must serialize attempts even if no row exists.
3. The first insert and its unique issue audit share that transaction.
   Readback checks the exact bytes, admission, user, device, issuer action,
   outcome and approval-to-permit hashes. The audit ID must be distinct
   from all three earlier audit IDs. A partial record or an unrelated
   compact rejects the entire write.
4. The original authority is checked again before commit. Each attempt
   consumes the caller's remaining deadline, capped at five seconds.
   A canceled, late or uncertain result returns no permit. A later
   authorized retry can recover the retained bytes without signing again.

The in-memory comparison detects a change to previously observed evidence.
It cannot establish current permission or protect another process. The
database must enforce immutable first records across owner instances and
attribute each audit to the actual restricted service.

## Test and deployment boundary

The original five PostgreSQL tests use a disposable owner, synthetic authorization and
test tables for permits and audit links. They exercise the projected
CONFIG signer, independent reader and POLICY issuer together. They
check rollback after an omitted audit or withdrawn permission, rejection
of a substituted CONFIG compact, and identical replay with the POLICY
signing scalar disabled. Two independent issuers can both observe the same empty slot.
Only the transaction holding the lock may create the first record. The other
issuer must return the same bytes and leave one audit. A separate test loses
the response after a real commit. A fresh owner with no in-memory pin must
recover the permit without using the signing scalar. The ordinary assignment
and publication remain unchanged.

## Restricted PostgreSQL store

Four additional PostgreSQL tests install the optional owner definitions after
the CONFIG projection in a disposable database. The existing restricted
publisher calls two functions to read the projection and read or retain the
first permit. It has no direct access to the permit table. Both operations
lock the original admission and use its original deadline. A transaction
that adds a permit also adds its issue audit. A missing audit or a late
withdrawal of authority prevents the caller from receiving a permit.

The independent reader checks the projection and the first three audit links.
The POLICY owner verifies the signed permit on readback. The restricted store
alone cannot authenticate an admission. The tests supply synthetic authority
and check role drift, stale scope, damaged audit links, replay and rollback.

## Verify the original time limits

A separate optional POLICY check locks the clock row retained by CONFIG.
It compares all 33 admission fields with the original snapshot. It also
checks the original duration policy, the trial and restoration deadlines
and the account and offline limits. It checks time again after the row lock
so that waiting cannot extend a trial. A missing or deleted clock rejects
the request. The check has no insertion path and returns only a decision.

The caller must authenticate the original admission, its epoch and signed
baseline in the same transaction. The restricted SQL function cannot do
that on its own. The tests exercise this boundary in isolation.

## Recheck current authority

The authentication owner passes a read-only capability to POLICY. Each capture
reopens the original admission, checks proof of possession and fresh MFA,
and verifies the exact preview and acknowledged baseline through the pinned
Enrollment client. A cold read must repeat these steps even if a permit exists.

Before custody and commit, the reader checks the epoch twice around the
original clock, signed baseline and installed bootstrap in one transaction.
POLICY cannot call the clock creation step through this adapter. PostgreSQL
tests revoke that capability before replay and require rejection on a missing
clock or lost authority. This boundary is in-process. Independent deployment
and isolation of the owner are still outstanding.

## Current source access

CONFIG supplies the authenticated admission and its catalog reader backed by
the same database. Before each issuance and replay it recompiles the exact
preview outside the transaction. It clears candidate bytes and retains only
the locks and digests needed for the transaction. Selected profiles are
excluded from the retained catalog selection.

Before committing, the owner rechecks layer permissions, assignments and
source dependencies under lock and compares the candidate and artifact with
the original audited projection. Withdrawal or a changed share revision
invalidates the request even when the rendered engine bytes would match.
This check does not renew a grant, create a clock or publish a new policy.

## Explicit database owner upgrade

On an existing control plane the database owner can run
`enrollment-admin upgrade-local-trial-policy` with the owner configuration.
The regular upgrade leaves this optional schema alone. Install the admission,
CONFIG and CONFIG projection prerequisites first. Keep the bootstrap fence
in the separately verified deployment sequence.

The command installs the permit store and clock verifier under the same
transaction and advisory lock. If the clock dependency is missing, the
store changes roll back too. Repeating the command preserves earlier
projections, clocks, permits, their audit history and the role boundaries.
It creates no permit for an existing approval.

Installing these definitions does not start a signer or publish a policy.
AC31 still needs deployment, delivery and a device that restores its
previous authorized configuration after losing panel access.

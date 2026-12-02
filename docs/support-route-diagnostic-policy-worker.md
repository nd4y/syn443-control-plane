# Restricted assigned-route POLICY issuance

This explicit component completes first permit custody after restricted Control
admission and independent CONFIG approval. It does not install a running worker,
deliver a command, accept a result or start a diagnostic. The existing pure route
signer and full two-signature verifier define its wire purpose; no new receipt
or generic action is introduced.

## Restricted persistence and separate trust

The owner upgrade adds the POLICY definition fifth, inside the existing owner
transaction and upgrade lock. It uses the already immutable permit table. Only
three fixed entry points are executable by `syn443_identity_publisher`: candidate,
fence and record. Assigned-route tables, sequence and private helper permissions
remain unchanged. Both CONFIG and POLICY processes use this existing SQL role;
their trust separation is distinct process-held signing keys and independently
verified documents, not a new database-role isolation claim.

`NewRouteDiagnosticPolicyIssuer` accepts a restricted database handle, durable
epoch reader, the nonsecret activation verifier, CONFIG public roots and a
distinct POLICY signer/public root set. It validates and privately copies the
P-256 key material and disjoint key IDs/points. It has no original receipt opener,
CONFIG private key or encryption key. Missing verifier/role/capabilities deny
construction. `CheckRuntime` checks existing capabilities, never installs them.

The candidate selects at most one currently usable requested command lacking a
permit. The locked fence reuses the private Control scope: account/device/exact
original request ACL/incarnation/epoch/floors/activation, then device and command
locks. Immutable admission cutoff conservatively replaces the original principal
cutoff; no new receipt or fresh grant is adopted. POLICY tests proof absence with
`EXISTS`, then verifies the first CONFIG compact and exact audit. It never reads
the original encrypted receipt. The reused private authority helper may inspect
publication bytes inside SQL; no POLICY wrapper returns them to the process.

The independently authorized activation verifier receives the same closed value
tuple used by CONFIG and retrieves its own publication. It must return/cancel
within the two-second child context and cannot take incompatible locks while the
caller holds authority/command locks. CONFIG and POLICY share only the bounded
tuple comparison helper; existing CONFIG authorization and signing stay intact.
No production verifier factory is supplied by this slice.

## First bytes and deadlines

The first CONFIG assertion is verified against current original operator and
active recipient/profile bindings before signing. The first permit is recorded
with its exact compact digest, CONFIG digest and issued/expiry times. Its audit
is `support.route-diagnostic.issue`, `before_hash = approval_hash`,
`after_hash = permit_hash`, with the original actor/device/request and issuance
second. Suppressed/rewritten audit, caller rollback or deferred failure cannot
leave a permit. First signatures/audits are rechecked on every exact replay.

A live exact retry retains the original bytes and times and needs no new signing
operation. It creates no additional audit or deadline. Issuance remains within
the original CONFIG/command/admission/current policy authority, including the
existing 180-second first-issuance constraint; deadline equality denies use.
No command state is changed merely by issuance. Terminal device receipts remain
the separate result-persistence contract.

One caller anchor sampled after BEGIN advances from `transaction_timestamp()`
through every nested SQL call and wait. Fresh local time and external epoch are
checked before commit. Durable commit is followed by a new SQL transaction,
independent active-publication verification and final epoch/deadline checks.
Late authority loss returns opaque unavailable while preserving the first row
for a later valid exact retry; it never causes a renewed permit.

## Evidence boundary

Eight named roots in `support_route_diagnostic_policy_worker_postgres_test.go`
are required by the source-bound `check_route_diagnostic_policy.py` gate. They
join real restricted Control and CONFIG fixtures with the new POLICY functions,
separate signing/encryption keys and the independent fixture verifier. The sole
foreign-purpose setup is an explicitly invalid disposable-owner seed, without
trigger bypass, and must never issue successfully.

Coverage includes exact/concurrent replay, foreign purpose/roots/unconsumed
proof, authority/activation withdrawal, unavailable or late verifier results,
dispatch delay/exclusive expiry, audit/commit rollback and durable epoch loss,
raw/foreign-role denial and repeated/failed owner upgrades. Existing CONFIG,
Control, owner, HTTP and browser gates remain mandatory. Static checks do not
establish Go compilation or PostgreSQL execution; hosted Actions must provide it.

The [enrollment activation verifier](support-route-diagnostic-activation-verifier.md)
now supplies the fixture's cryptographic implementation.
Production verifier provisioning, external-mode worker startup and owner
retention/pruning remain separate. Restricted device persistence is described
in the [separate DEVICE slice](support-route-diagnostic-device-runtime.md).
The existing archive startup is a future composition pattern only: no env var,
credential file, scheduler or runtime enablement is added here.

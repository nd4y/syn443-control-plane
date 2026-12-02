# Restricted assigned-route CONFIG approval

This is an explicit component, not an enabled process. The owner-only
`upgrade-support-route-diagnostic` transaction installs the existing storage,
admission and Control definitions followed by the CONFIG definition under the
same upgrade lock. Reinstallation retains original rows, incarnations and bytes;
late DDL failure rolls back all four definitions. No startup, timer, credentials,
POLICY signer or production activation-verifier factory is added.

`NewRouteDiagnosticConfigApprover` requires the real existing publisher role,
an external epoch reader, the CONFIG layer store/verifier/signing roots, and an
independently authorized `RouteDiagnosticActivationVerifier`. Missing capability
fails closed. Only three fixed publisher EXECUTE entries are added: candidates,
fence and record. Assigned-route tables, sequence and private helpers remain inaccessible;
the old Control wrappers explicitly require the Control session role before
entering the shared private authority helper.

## Original proof and current activation

The bounded selector returns at most four first encrypted admissions, their exact
closed request/command and immutable hashes/deadlines. CONFIG reopens the retained
original receipt and verifies OIDC, DPoP, request purpose, canonical body and
fresh assurance before SQL. It never calls admission again or adopts a replacement
receipt. Stale pending proof is denied, not deleted or given a renewed lifetime.

The transaction reuses account/device, original exact device ACL/incarnation,
external/database epoch, floor and activation locks, then device and command
advisory locks and the command row. The first admission, proof and approval are
checked under those locks, including the exact original request audit. One caller
anchor after BEGIN is advanced by SQL from transaction start through dispatch and
lock waits; nested calls never add elapsed time twice.

This CONFIG component receives no enrollment publication ciphertext or key. Existing
publisher grants on ordinary identity tables are unchanged; they are not new
decryption authority. Its injected verifier
receives only the immutable command, current bound holder/epoch/floor/deadline,
active envelope digest, generation, activation/offline times and expected check
count. That separately authorized capability must retrieve its own exact current
publication, verify its POLICY signature and full assigned profile, and return
only `contract.LiveBinding`. CONFIG checks every returned binding against the
locked tuple. This seam does not itself provide authority or an enrollment DSN;
the [enrollment crypto component](support-route-diagnostic-activation-verifier.md)
now implements this check, but its owned production reader/opener provisioning
and private transport remain required before runtime activation.
Each verifier call has a two-second child context inside the five-second step;
a returned value after cancellation cannot authorize a write. The caller holds
authority/command locks, so future adapters must return or cancel without taking
incompatible locks or waiting for that same transaction. A verifier implementation
that ignores cancellation is not a supported runtime adapter.

## Atomic first approval

The CONFIG signer creates one purpose-bound first compact. The SQL record function
checks the original admission and activation again, persists exact compact bytes
and hash, consumes exactly the first proof, and appends the existing closed audit
lineage (`before_hash = request_hash`, `after_hash = approval_hash`) atomically.
Audit suppression/rewrite, failed proof deletion or deferred commit failure rolls
back all effects. A valid retry verifies and returns the first bytes without
signing again, adding another audit or extending any deadline.

Before commit, original authority, activation and first bytes are checked again.
After durable commit, a fresh restricted transaction and external epoch check
must still pass before any success metadata is returned. A changed authority or
deadline withholds success as opaque unavailable while leaving the committed
first approval available for a later valid exact retry. This internal projection
fence does not claim it can recall a response already delivered to a caller.

## Required evidence and remaining work

Seven named PostgreSQL roots in
`internal/deviceprovisioning/support_route_diagnostic_config_worker_postgres_test.go`
are required by `tools/check_route_diagnostic_config.py`. The disposable fixture
uses real restricted Control SQL, original receipt verification, independent
CONFIG/POLICY signing points and different CONFIG/enrollment encryption keys.
Its verifier alone uses a separate fixture-owner handle to retrieve publication;
the CONFIG layer store must fail to decrypt that publication. This establishes
the component boundary, not a production split-key HTTP deployment.

The roots cover first success, substituted proof/verifier/roots, concurrent exact
retry without a signer, expiry/regrant/activation withdrawal, audit/proof rollback,
pre-SQL delay and durable-commit epoch loss, and raw/foreign-role denial. Existing
Control, owner upgrade, storage and HTTP evidence remains mandatory. Local static
checks do not establish Go compilation or PostgreSQL execution; Actions must do so.

[The restricted POLICY component](support-route-diagnostic-policy-worker.md)
adds first permit custody as the fifth explicit owner definition. Restricted
device persistence, production verifier capability,
startup/scheduling and owner retention/pruning remain separate work. This component
does not delete expired proofs, change existing active-status behavior, add raw
runtime grants or initiate any device/network action.

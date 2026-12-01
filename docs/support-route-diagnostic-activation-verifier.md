# Enrollment activation verifier for assigned diagnostics

This source adds the enrollment-owned cryptographic implementation behind the
existing CONFIG/POLICY `RouteDiagnosticActivationVerifier` capability. It does
not install a runtime adapter, SQL grant, transport, listener, startup option or
worker. Hosted Go and PostgreSQL acceptance remains pending for this source.

The reader receives only an exact device/key/publication-revision selector. It
must independently read current protected account/device/grant/epoch/floor and
activation state. The verifier compares that tuple with the caller's separately
locked expectation, including both current and publication grants, the exact
envelope digest, activation generation/revisions/timestamp/outcome and cutoff.
Copying input authority into the reader's output is not a valid implementation.
The reader owns the external epoch comparison and bounds ciphertext allocation
to `policy.MaxBundle + 28`; the exact publication opener holds the enrollment
key and uses the existing publication AAD. Neither capability is given to a
CONFIG/POLICY signer. Only the nonsecret `contract.LiveBinding` leaves verification.

Public POLICY roots and their points are copied at construction. The verifier
reuses `policy.VerifyBound` and `VerifyActiveRouteForPermit` for recipient,
signature, policy epoch/floor, content hash and the complete static assigned
profile/check count. It rejects missing, revoked, changed, malformed, cancelled
or expired input and late reader/opener returns, with a two-second child context
and locally advancing time. No fallback grants, guessed active state, caller
targets or probe execution are introduced. Errors expose no underlying values.
The `now` argument is a trusted owner clock anchor, not wire time. The
[restricted reader](support-route-diagnostic-activation-reader.md) uses an
independently owned clock and a read-only durable-floor check: taking the shared
`Store.Now` row lock while CONFIG/POLICY holds authority locks could deadlock.
This pure capability only advances the supplied anchor with local monotonic
time; it does not access or update the durable clock itself.
Owned ciphertext/plaintext buffers are cleared on success and failure; existing
signature APIs create transient Go strings, whose erasure is not promised.

The reader must use a fresh bounded lookup without incompatible row locks,
because the CONFIG/POLICY transaction already owns authority and activation
locks. Such a lookup can observe retained pre-commit state under concurrency.
It does not replace the existing caller's exact locked authority, original
requester ACL/incarnation and cutoff, external epoch and command-state checks,
or its before-commit and fresh after-commit projection fences. A successful
verification is not durable authorization, an engine health report or evidence
of a deployed cross-process boundary. Transport ownership and installation
remain separate work.

The existing split-key CONFIG fixture now constructs this component using its
separate enrollment reader/opener; the POLICY fixture inherits the same path.
The reader uses plain SELECT via the existing disposable owner connection and
compares its protected epoch with the existing external head. CONFIG retains
key91 and cannot open publication ciphertext encrypted under key83. All seven
CONFIG and eight POLICY required PostgreSQL roots and their real restricted-role
assertions remain unchanged. That original pure component changed no SQL
definitions or grants; the separately scoped reader adds one explicit owner
definition and six further actual-role PostgreSQL roots.

Eight additional ordinary enrollment test roots in
`internal/enrollment/support_route_diagnostic_activation_test.go` are required
by `tools/check_route_diagnostic_activation.py` against the existing core JSON
stream. They cover genuine signed compiled profiles and authenticated storage,
independent grant/epoch/floor/holder/activation/reference substitution,
malformed ciphertext/signers/roots, immutable installed roots, exact deadline
and cancellation boundaries, late/error buffer cleanup and redaction. The gate
requires each exact run/pass plus one successful enrollment package completion;
its own negative tests reject missing, skipped, foreign, repeated and late
outcomes. This is additive to existing source, privacy, role and rollback gates.

# Enrollment-owned local-trial baseline verifier

Enrollment verifies the exact signed and acknowledged ordinary baseline for a
future CONFIG trial. Final same-transaction
`LocalTrialConfigAuthority.LockExact` remains mandatory.

An explicitly configured private mTLS listener can serve the purpose-specific
`/internal/local-trial-baseline/v1` request. CONFIG sends the expected witness
metadata and receives only the verified baseline authority cutoff. The listener
pins allowed CONFIG clients. The client pins its configured HTTPS origin and
server certificate. Both sides enforce the original restore deadline against
their own clocks. Three mandatory GitHub Actions cases cover the mTLS round trip,
peer and endpoint isolation, noncanonical input and insufficient restore time.
Enrollment retains the signed publication and decryption keys. The standard
startup remains unchanged; a deployment must explicitly install this transport.

The typed expectation binds device, key, current grant/authorization binding,
policy revision, envelope/content hashes, activation generation, epoch/floor,
original not-before/offline/authority cutoffs and original restore deadline.
Enrollment independently reads its current protected publication and verifies
`syn443-policy+jws` ES256 schema2 `configure` with copied public POLICY roots.
It requires the current enabled/approved holder, matching current/publication
grant, exact acknowledged active revision/generation, committed/degraded outcome
and activation time within the signed window. The minimum current and original
baseline cutoff must be strictly later than the original restore deadline.
Only a bounded metadata deadline returns; no compact, ciphertext, engine bytes
or decryption key crosses this port. Evidence/results redact formatting and
serialize as empty objects; this is not a device/browser wire format.

The stored adapter reuses the existing Enrollment exact-holder MVCC reader and
opener, restricted-role preflight, clock and external epoch. It adds no SQL or
grant. It never uses CONFIG's layer key or `Store.Now`, and takes no authority
or clock row locks through another connection. The newer owner clock and fresh
external epoch are rechecked after signature verification. Existing route
endpoints and count1..4 verification stay unchanged; no route command or profile
is manufactured for baseline verification.

A zero revocation floor is valid only with exact signed/current tuple equality
and a reader that allows it. The reused stored reader's existing positive-floor
SQL restriction remains unchanged; this component does not widen that grant.

This snapshot proves signed publication/acknowledgement, not present engine
health. It does not authenticate original admin/MFA proof, device session or ACL
incarnation. Retained historical proof and a future CONFIG authority adapter
still need those exact current fields under the final CONFIG transaction's
locks before and after retention/commit. No production baseline channel or
final CONFIG adapter is installed here.

Actions requires five exact ordinary enrollment roots and four real synthetic
PostgreSQL provisioning roots. Normal tests use a minimal signed policy without
route checks and cover recipient, grant, activation, signed purpose/content,
restore boundaries, cancellation/owned-buffer cleanup and redaction. PostgreSQL
tests reuse the existing restricted reader fixture with separate enrollment and
layer keys, reject current changes/foreign roles and post-crypto clock/epoch
drift, and hold incompatible writer locks during the unlocked read. These gates
do not establish final CONFIG, deployment, trial restoration or LTE acceptance.

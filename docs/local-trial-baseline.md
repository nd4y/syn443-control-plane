# Enrollment-owned local-trial baseline verifier

Enrollment verifies the exact signed and acknowledged ordinary baseline for a
future CONFIG trial. Final same-transaction
`LocalTrialConfigAuthority.LockExact` remains mandatory.

An explicitly configured private mTLS listener can serve the purpose-specific
`/internal/local-trial-baseline/v1` request. CONFIG sends the expected witness
metadata. Wire version 3 also sends the maximum of the two live holder
counters and requires an exact echo in the response. A missing or changed
counter cannot trigger a downgrade. Wire version 2 returns the verified
baseline authority cutoff and
the SHA-256 fingerprint of the exact ciphertext checked by Enrollment.
Existing version 1 requests still receive a cutoff-only reply. The listener
pins allowed CONFIG clients. The client pins its configured HTTPS origin and
server certificate. Both sides enforce the original restore deadline against
their own clocks. Four mandatory GitHub Actions cases cover the mTLS round trip,
peer and endpoint isolation, noncanonical input and insufficient restore time.
Enrollment retains the signed publication and decryption keys. Ordinary route
startup remains unchanged; the dedicated baseline opt-in below must be explicitly
installed by its Enrollment owner.

The typed expectation binds device, key, current grant/authorization binding,
policy revision, envelope/content hashes, activation generation, epoch/floor,
original not-before/offline/authority cutoffs and original restore deadline.
Enrollment independently reads its current protected publication and verifies
`syn443-policy+jws` ES256 schema2 `configure` with copied public POLICY roots.
It requires the current enabled/approved holder, matching current/publication
grant, exact acknowledged active revision/generation, committed/degraded outcome
and activation time within the signed window. The minimum current and original
baseline cutoff must be strictly later than the original restore deadline.
The bounded cutoff and fingerprint cross the private channel. The compact,
ciphertext, engine bytes and decryption key remain with Enrollment. Internal
evidence and results redact formatting and serialize as empty objects.

The stored adapter reuses the existing Enrollment exact-holder MVCC reader and
opener, restricted-role preflight, clock and external epoch. It adds no SQL or
grant. It never uses CONFIG's layer key or `Store.Now`, and takes no authority
or clock row locks through another connection. The newer owner clock and fresh
external epoch are rechecked after signature verification. Existing route
endpoints and count1..4 verification stay unchanged; no route command or profile
is manufactured for baseline verification.

Versions 1 and 2 accept only the original shared floor and omit the extra
field. With version 3, the signed revocation floor may be zero and must not
exceed the policy revision. The positive holder counter has its own sequence
and may exceed that revision. Enrollment checks the counter before opening
the publication and the policy floor against the authenticated payload.
All versions require the same live and signed security epoch. The restricted
SQL reader and its permissions are unchanged.

The ordinary Publisher regression uses ordinary device fetch and activation,
the authenticated preview, the mTLS baseline reader and the restricted
approval and permit stores. A retry must reuse the original permit. Advancing
a holder counter must deny the old admission without a new publication.

This snapshot proves signed publication/acknowledgement, not present engine
health. It does not authenticate original admin/MFA proof, device session or ACL
incarnation. The private CONFIG transaction helper now reuses the exact admission
locks, compares the verified fingerprint with the current encrypted publication,
and checks the original trial cutoff and ordinary restoration authority. The
helper leaves commit to its caller. Installing an authority that authenticates
the retained proof, verifies the installed bootstrap, and uses the helper before
signing and on readback remains separate.

Actions requires five exact ordinary enrollment roots and six real synthetic
PostgreSQL provisioning roots. Normal tests use a minimal signed policy without
route checks and cover recipient, grant, activation, signed purpose/content,
restore boundaries, cancellation/owned-buffer cleanup and redaction. PostgreSQL
tests reuse the existing restricted reader fixture with separate enrollment and
layer keys, reject current changes, foreign roles and post-crypto clock or epoch drift.
They also verify the Enrollment read takes no incompatible locks, the CONFIG
fence holds the publication stable, and fresh ciphertext at the same revision
invalidates the earlier fingerprint. These gates
do not establish final CONFIG, deployment, trial restoration or LTE acceptance.

## Dedicated owner startup

The existing `cmd/route-activation-verifier` executable has a separate opt-in
`SYN443_LOCAL_TRIAL_BASELINE_CONFIG`. One invocation selects either that baseline
service or the unchanged `SYN443_ROUTE_ACTIVATION_CONFIG` route service. Setting
both, even to the same path, fails before reading either file or opening a
database/listener. With neither set, it exits successfully without those effects.
CLI options remain unsupported; failures emit only the existing closed error.

The baseline file is strict bounded JSON with `schemaVersion: 1` and exact
`purpose: "syn443/local-trial-baseline-startup/v1"`. Its remaining fields are
`listen`, `databaseFile`, `enrollmentKeyFile`, `epochFile`, `policyRoots`,
`tlsCaFile`, `tlsCertificateFile`, `tlsKeyFile`, and `configClientSpkiSha256`.
The last field pins exactly one independently provisioned CONFIG client SPKI.
POLICY/CONTROL peer fields, legacy route JSON, missing/foreign purposes and
duplicate/unknown fields are rejected. Baseline JSON also fails the route loader.
The CONFIG pin must differ from the server identity and public POLICY roots.

This path reuses private-file ownership/mode/size checks, distinct absolute paths,
private literal listener addresses, strict Enrollment database/key validation,
current independent epoch and owned clock, and actual `syn443_identity_api`
runtime-role preflight. It constructs `NewStoredLocalTrialBaselineVerifier` and
only `NewLocalTrialBaselineServer`. Preflight and bind remain bounded to five
and two seconds, shutdown to three; late resources close and owned key/DSN input
buffers clear. TLS/request details are discarded, not logged. No SQL grants,
owner migration, public endpoint, release manifest or deployment is added.

Eight mandatory startup roots and the existing ordinary/transport/PostgreSQL
roots run in GitHub Actions. Synthetic startup tests use ephemeral files/PKI and
the real private TLS listener with a bounded verifier fixture. They do not prove
that a production baseline channel was configured, final CONFIG authority was
installed, or candidate execution/restoration occurred.

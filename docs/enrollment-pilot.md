# M2 identity and device-enrollment pilot

This is an isolated vertical implementation, not the complete M2 milestone or full administration panel. The Android protocol core is tested on JVM; browser UI, Keystore persistence, device enrollment integration, invitations and physical login acceptance are still pending. M1 cellular/Doze/energy gates remain separate.

## Authority and data flow

The native client uses an external browser, authorization code, S256 PKCE, exact `syn443://oauth/callback`, state, nonce and issuer checks. The protocol core verifies real RSA signatures, audience, authorized party, expiry and key-bound access claims. A nonexportable Android Keystore adapter and a durable single-owner login coordinator are the next integration step. No password form or client secret belongs in the APK.

The test-realm Android public client requires DPoP and includes the custom `syn443-api` access-token audience. Code and refresh credentials bind to the same P-256 key. The web fixture client remains a separate loopback OAuth conformance client. Neither realm role grants Keycloak administration or configuration access.

Android requests `openid`. Its access token also needs `syn443.enroll` when a
returning device registers newly supported capabilities. In an existing pilot
realm, install `syn443.enroll` as an OpenID Connect client scope with **Include in
token scope** enabled. Add it under **Assigned client scopes** as **Default** for
the `syn443-android` client only, keeping its existing scopes. Use the existing
realm and client so current device enrollments keep the same issuer, subject
and key. Verify a fresh Android login yields the scope and the web client remains
without it. The API still checks the pinned issuer and audience, proof of device
key possession and the existing account and enrollment.

`POST /v1/devices/enroll` requires the pinned Keycloak issuer, RS256 signature, API audience, Android authorized party, expiry, cnf.jkt and a fresh ES256 DPoP proof by that key. An owner-authored assignment and active-device limit are checked separately in PostgreSQL. Unknown users receive no common/example configuration. A server challenge nonce precedes enrollment. The registration body carries a random idempotency ID, public key and supported capabilities; POST proofs bind the exact raw body bytes using `req_hash` (SHA256/base64url extension). Do not normalize the body between retries.

The response is a separate opaque device session: access at most ten minutes, absolute refresh family at most one day, both capped by the assignment. Tokens bind to the key; device ID is not a credential. Nonces, proof replay records, refresh hashes, idempotent replies and a monotonic maximum server-time fence survive API-process recreation. Refresh rotates both tokens and nonce. A fresh proof retry with the original session, input refresh token, request ID and exact signed body can recover a lost response for three minutes. Reusing an existing request ID with a different rotation returns only an idempotency conflict. Using a retired refresh token with a new request ID revokes its family. The receipt stores a versioned digest in the existing hash field. During upgrades or rollback, drain the three-minute retry window to preserve lost replies. A receipt written by a different format fails closed and may require sign-in again. Revoke uses its own durable receipt, so a matching fresh-proof retry can confirm an already completed action. Account/device expiry or revocation blocks further access. Offline client leases expire independently; upstream proxy/overlay revocation is not implemented here.

The enrollment API process writes a sampled session refresh outcome to
standard error. Each line contains a fixed outcome and an HTTP status.
For example, `session_refresh outcome=accepted status=200` includes both a
committed rotation and a successful retry of that rotation. Nonce challenges,
proof replays, admission limits and access denials have distinct outcomes.
The process admits at most one sample per outcome per minute. A bounded
queue writes samples independently of HTTP responses. Output can lag the
request, and samples can be dropped when the queue is full. A line records
an API outcome for some request. Exact timing, request counts, and device
correlation require separate evidence.

## Separate publication authority

`enrollment-api` loads no signing key and performs no DDL/assignment writes. An owner migration/authorization CLI and a separate `enrollment-worker` handle these tasks. A grant file supplies the exact issuer/subject, active-device limit, expiration (at most seven days for ordinary grants) and policy template. The API sees its hash. The worker independently verifies the initial encrypted OIDC/DPoP receipt, including key and raw-body binding, against that immutable grant. It never accepts an API-submitted signing request or arbitrary template. Later renewals require an approved immutable identity, matching current grant hash and enabled account/device.

Only the publisher role can approve or update signed publications. Its transaction rechecks account, device, public-key thumbprint, source-body hash and revision before committing. Conflicting/stale work cannot overwrite a newer revision. Failed renewal preserves the preceding authorized publication and records a bounded retry. The worker polls durable desired state; it is not the planned general-purpose job/cohort system. Policy leases are at most one hour and never exceed the grant. Clients must verify the device-scoped ES256/JCS bundle using previously trusted roots and the existing transactional policy coordinator.

## Private pilot operation

The server binaries bind the API listener to an explicit loopback IP. HTTPS is required; plain HTTP is limited to explicit synthetic loopback fixtures. Remote PostgreSQL requires verified TLS, including every fallback. Use separate service identities, owner-only regular configuration/grant/signing files and a protected parent directory. The API and publisher share a purpose-bound AEAD encryption key for stored receipts/replies/publications; opaque tokens are hashed. Never log or upload these files, tokens, grants, real device IDs or phone evidence.

Create an empty, separately owned database. The owner runs `enrollment-admin migrate`; it must not be an application database owned by another project. Create independent NOINHERIT, NOBYPASSRLS LOGIN roles named `syn443_identity_api` and `syn443_identity_publisher`, with no privileged flags or role memberships. Manage passwords outside source. Run `enrollment-admin roles` to apply the checked-in column grants. Runtime startup refuses the owner, wrong identity, role memberships, schema creation or assignment-write privileges. Device identity/revocation transitions also have database invariants. There is no automatic production migration.

Each process reads its own owner-only JSON file through `SYN443_ENROLLMENT_CONFIG`: `listen`, `origin`, `issuer`, `audience`, `clientId`, `database`, `encryptionKey` (base64, 32 random bytes), `roots` (key ID to base64 DER P-256 public key), and API `certificate`/`certificateKey`. Fixture-only `fixtureHttp` defaults false. The worker/owner CLI additionally use `SYN443_ENROLLMENT_GRANTS`, a private JSON array of grants; the worker also uses `SYN443_POLICY_SIGNING_KEY_FILE` (PKCS8 P-256) and `SYN443_POLICY_KEY_ID`. The worker key and grant file must be unreadable by the API service identity. Owner `authorize` writes the permitted assignment hash; it does not register real users by itself. Set operator-controlled absolute paths, never caller-supplied paths.

With `SYN443_CONFIGURATION_CONFIG`, the worker always enforces managed
`NetworkAuthority`. Its optional `SYN443_CONFIGURATION_QUEUE_MODE` defaults to
`embedded`; use exact `external` when the independent configuration worker owns
the administrative queue. External mode requires the configuration file but no
preview private key or administrative IdP discovery in this process. The ordinary
device policy signer remains mandatory. Explicit modes without a configuration
and unknown values fail before unrelated startup. See
[configuration queue ownership](configuration-worker.md#enrollment-worker-queue-ownership).

### Grant expiry and cold start

At startup the worker checks the grant issuer and rejects duplicate owners. It
omits grants that have reached their deadline and logs
`enrollment_worker_expired_grants_skipped` once if any were omitted. Every
active grant still passes the existing policy and lifetime checks. An entirely
expired file leaves the worker with an empty publication grant set. Before
signing, the worker still requires an eligible device, an enabled account, a
current deadline and a matching grant fingerprint.

For restart acceptance, check the process state and restart counter across two
observations. Docker can report `Running=true` while a container is restarting.
Confirm that a previously enrolled eligible device receives a new signed revision
and retains its key binding. The packaged process tests cover an expired and a
valid grant together, including verified HTTP and TLS issuance.
[Protected process evidence](https://github.com/nd4y/syn443-control-plane/actions/runs/45474791888)

This initial schema targets a fresh pilot database; upgrades from an existing production identity schema, key rotation, retention/maintenance under prolonged load, full RBAC/admin sessions, offline logout reconciliation and invitation enrollment are pending. Do not deploy the pilot publicly as a complete service.

## Reproducible evidence

The locked `contracts/v1/enrollment-openapi.json` specifies the five endpoints and bounds. Go tests validate normative request/session shapes, duplicate/case-variant rejection, OIDC/DPoP crypto, admission budgets and transport/file limits. `tools/test_enrollment.sh` creates only its own digest-pinned temporary PostgreSQL fixture and runtime roles. Race tests exercise quota contention, encrypted persistence across new store objects, refresh/replay/idempotency, revoke, grant denial, publisher isolation and renewal. It deletes only its own container/volume. The API/store/publisher coverage gate is 80%; Android protocol/boot/state classes require 90% line coverage and twenty-one actual non-skipped identity JVM test methods. Actual database daemon restart, end-to-end Android enrollment and physical configuration activation remain distinct checks.

Toolchains now require patched Go 1.27.3 for the control plane and Go 1.26.10 for the Android native engine. The CI vulnerability gate detected [GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809) in the earlier runtime; it remains mandatory. Native build admission and AAR metadata checks enforce the exact engine-lock toolchain. A cached older AAR is usable only for compile diagnostics, never accepted as the patched release.

Fresh-identity owner cleanup now handles lost enrollment outcomes after private-key deletion; see the [lifecycle contract](identity-lifecycle.md). Three additional PostgreSQL regressions cover new-key cleanup, foreign ownership, denied assignments, request conflicts and the32-key nonce-admission bound. Android coordinator/interactive login and managed overlay secret namespaces remain pending.

Enrollment publications now require payload2 and `policy.keybound.v2`, with an independently signed device-key thumbprint checked against the local key. Legacy payload1 is preserved for the M1 local-management path, not accepted as a new enrollment policy. See [identity lifecycle](identity-lifecycle.md).

The new bound-policy regressions reject wrong-key delivery even with a valid signature/device ID, reject clients missing the required capability before registration state is created, and reject owner templates that choose a device key. Go/Kotlin consume the same locked public signature fixture; numeric/boolean strings are not coerced. Android browser/controller wiring remains pending.

Approved enrollment request/receipt bytes are now immutable in SQL. Reauthentication
may mint a fresh session for the same active key and equivalent capability set,
but preserves the independently approved evidence used by later publication.
Pending requests may still receive fresh authenticated evidence before approval.
A changed capability set on an approved device returns409 without replacing its
working session or policy. Capability migration is a separate, still pending
approval path, including the older three-capability client upgrade. This guard
does not retrospectively authenticate data in an older database; existing stored
evidence needs the operator's migration review. Actions cover direct restricted-role
SQL attacks, reauthentication, capability ordering/conflicts, renewal, pending
evidence refresh and corrupted approved input. Temporary PostgreSQL readiness
checks now use TCP so the transient initdb Unix-socket server cannot satisfy them.

The current continuation pins Go 1.27.5 after the mandatory vulnerability gate
identified [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859) in Go 1.27.3.
The scanner remains mandatory. All runtime and browser artifacts must be rebuilt
in GitHub Actions; an older green artifact does not satisfy this patched gate.
## Refresh and offline policy deadlines

An operator can set policy timing in an individual enrollment grant. For example,
`"policyTiming":{"refreshAfterSeconds":300,"offlineLeaseSeconds":604800}`
requests renewal after five minutes and allows up to seven days of offline use.
Omitting the object preserves the existing grant fingerprint, five-minute refresh
and one-hour offline lease.

Both values are whole seconds. Refresh must be at least 30 seconds and earlier
than expiry. The lease can be at most seven days. The signed expiry is capped
by the account grant, prepared configuration and any shorter required resource
lifetime. The publisher saves the next refresh time in SQL with the signed
revision. Android can contact the server earlier after a network or policy event.
Changing the timing changes the grant fingerprint and follows the existing
operator approval and publisher workflow.

## Moving the Android sign-in to a different Keycloak realm

Use the new realm as the primary device issuer. Keep the web and support
issuers, audiences and client IDs pinned independently. Provision the new
public client with exact redirects, PKCE, DPoP, device audience and enrollment
scope before enabling it. An OIDC login alone does not grant service access.

For a staged cutover, the private enrollment configuration of the API, owner
and publisher may all specify the same optional `previousDevice` record. Its
fields are `issuer`, `subject`, `deviceId`, `thumbprint` and `until` (absolute Unix
seconds). Obtain these values from one verified, active and approved binding.
The issuer must use the same HTTPS server and a different Keycloak realm path.
Set an absolute deadline within seven days. The existing grant must have a
device limit of one and must expire by the deadline. Keep the database grant,
publisher file and expiry in agreement, including deployments with a separate
telemetry service. Never extend the exception by recalculating it on restart.

The API selects a configured verifier by issuer and verifies the signed
principal and proof key. An invalid token never switches providers. The old
issuer can only renew the approved binding during the window. It cannot
create another device, claim a pending registration, provision from a new
invitation or revoke an account's devices. Its account remains distinct from
every account in the primary realm, even when subject strings match. The
publisher checks the exact device and key before refreshing policy.

To move the pinned login, also supply both `primaryIssuer` and
`primarySubject`. Use a dedicated principal with no operator ACLs or separate
account. Obtain its subject directly from the identity provider. The primary
issuer must equal the device issuer. This phase no longer opens the previous
provider, even during startup. The old account remains the internal owner of
the existing grants, policy and device. The new login cannot add devices and
does not acquire administrative roles. A matching name or email carries no
authority. The same proof key and an exact subject match are both mandatory.

Before switching, stage a short-lived, signed handoff for that exact client.
Keep the client stopped and end its previous sessions at the cutover. The
operator must confirm both the renewed session and policy on the same device
before retiring any former credentials. If the application has already committed
the new identity, a reverse move also needs a freshly signed handoff. Do not
remove the mapping while the stable owner is still in use. The original
deadline still applies. Any later extension requires a separately approved
grant and configuration update.

After a successful handoff, the operator can explicitly keep **one** approved
replacement until revoked. Set `permanent` to `true` and `until` to
`253402300799` (the last Unix second of year 9999) on that mapping only.
Use the same deadline on the matching single-device grant. Stage these files
together. Use `fingerprint-grants` offline to verify both digests. The ordinary
`authorize` command deliberately rejects this term. Under a transaction lock,
verify the old digest, the owner, enabled account, exact device and key, limit
of one, approval and absence of administrative access. Update only the deadline
and digest of that account. Recheck publication and fetch after switching.
To reverse, restore the original pair under the same checks together with the
matching config and grant. Do not revive a revoked or expired grant.

The previous realm still cannot log in. A missing mapping cannot issue a new
session for the permanent account. Neither a different key nor an invitation
can register a second device. Session expiry, policy refresh, offline leases
and revocation are independent of this setting.

Before applying, back up the private configuration, grants and binaries.
Check the new login and the existing device separately, including a policy
fetch and proof of unchanged ID and key. If the check fails, restore the
previous binaries, configuration and compatible grants together before
admitting new clients. Retain the original client until recovery is proven.
An unregistered phone may confirm a newer signed profile for the same service.
An already registered phone requires a separate binding transfer to retire
the old login. This transition window does not transfer account ownership.

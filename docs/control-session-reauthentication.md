# Control session reauthentication

The web console can recover from a fresh-MFA requirement while retaining an
unsaved proposal and its exact pending operation in the original tab. Configure
the control BFF's optional `reauthenticationAcr` to the same assurance value as
the control API. The identity provider must issue a verified authentication time,
the configured ACR and an accepted MFA method. Ordinary scoped reads keep the
existing session. This feature grants no additional rights.

Only an authenticated, proof-bound actor with a live object-scoped grant receives
the closed HTTP403 `catalog_reauthentication_required` response. An expired
session, withdrawn grant, foreign object or invalid proof remains an ordinary
denial. The preflight reads metadata and cannot queue, change, approve or sign
configuration. The independent publisher still verifies the original receipt.

The console opens a separate Keycloak window from an explicit button click,
using fresh PKCE, DPoP, state and login cookies, `prompt=login`, `max_age=0` and
the configured ACR. The destination must match the BFF's configured issuer and
callback. The callback requires the original live session cookie, the same
verified issuer/subject and fresh MFA. Logout or expiry during token exchange
wins over the callback. Success rotates only that session's cookie.

Back in the original tab, **Check sign-in** reads the new session capability.
The administrator explicitly retries the pending operation with the same request
ID and body. Neither the callback nor the capability check saves or publishes.
Popup blocking, a rejected callback or an unavailable server leaves the original
tab's edit intact. A real authorization/session denial clears private buffers.
No proposal, token or private key is placed in browser persistent storage.

GitHub Actions must run the named PostgreSQL scope/no-mutation tests, Go
callback/owner/proof/CSRF/logout-race tests and all five required browser recovery
cases. The browser identity page is synthetic; those tests alone do not prove
real Keycloak MFA conformance, a native administration flow or fleet publication.
The separate loopback Keycloak job creates a client-specific two-level flow,
generates a temporary OTP credential and verifies password-only denial followed
by actual OTP, signed ACR/AMR/authentication-time acceptance and logout. Its AMR
mapper reads completed authenticators, with no fixed claim that could bless a
password-only login. This fixture never changes an operator realm.
The configured live deployment needs separate identity-provider acceptance.

## Keycloak client readiness

Keycloak can accept an OTP while issuing its default ACR. Check the actual
reauthentication callback and the session capability before granting access to
the publication workflow. Map the configured SYN443 ACR to a level reached
through a successful MFA execution. The access-token mapper publishes the
level supplied by the authentication flow.

Copy the existing browser flow and assign the copy only to the SYN443 browser
client. Retain the password, OTP, SSO and passkey executions. Add
`conditional-level-of-authentication` inside the OTP subflow and set the
required level with `loa-condition-level`. Set `loa-max-age` to `0` so the
level applies only to the current authentication. On the required
`auth-otp-form` execution, set `default.reference.value` to `otp` and
`default.reference.maxAge` to `600`, the control API's freshness window in
seconds. Keep the access-token mappers for ACR, AMR and authentication time.
Keycloak accepts numeric ACRs directly. For a named ACR, add the matching
client map entry. Preserve the existing default and minimum ACR.

Before assigning the copy to the live client, validate the same Keycloak
version and flow shape in a disposable realm. Check ordinary password plus OTP
login, ordinary passkey and SSO, rejection of an invalid or missing OTP, and a
fresh OTP on the SYN443 reauthentication path. Require
`reauthenticationFresh: true` after the last check. After the assignment,
verify the same scoped subject and repeat the mobile workflow. To roll back,
restore the previous flow override and ACR mapping. Remove the override to
restore inheritance when the client previously used the realm default.

Rollback removes the optional BFF configuration and restores its prior executable
and UI assets. There is no schema migration or access-grant change.

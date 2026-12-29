# One-use invitation authority

## Mobile and desktop console

Open **Приглашения** to issue a link for one new device. Choose the user
selected in the directory or enter the full recipient ID. The ID also works
for a first device, before the directory has a device to show. Choose
**Проверить назначение** to read the current grant fingerprint, service ID,
signed bootstrap revision and time limit. This step does not issue a link.
Check the recipient and the expiration time before confirming issuance.
If the service predates recipient lookup, choose **Ввести параметры вручную** and enter the values
from the current account assignment and signed bootstrap descriptor.
The console displays the
exact returned link and generates its QR inside the browser. A link that exceeds
QR capacity can still be delivered as text.

After the recipient opens the link, look up its invitation ID. Once the new
device claims it, compare the device key fingerprint and enter the six-digit
code shown on the phone. Confirm to approve that key. Refresh the state to
follow publication and completion. Revocation requires the currently displayed
version and a separate confirmation. Completed devices have their own revocation
workflow.

The pending phone displays the six-digit pairing code. Administrative responses
contain the device fingerprint. The operator obtains the code from the phone
and enters it in the console for server-side verification.

Five incorrect six-digit confirmations revoke that pending invitation. A retry
of the same failed request counts once. After checking the phone, refresh the
invitation and submit a new confirmation. A stale version, a different key,
or insufficient authority does not consume an attempt. Revocation releases the
pending seat. The database retains at most five hashes of actor and request ID
per invitation and discards the digits entered in error.

Deploy the updated web console before or together with the API. A browser tab
running the previous console needs a reload to confirm a pending invitation.
The device claim and completion APIs keep the same response format.

The link and QR disappear on expiry, tab hiding, leaving the section or ending
the session. An ambiguous issue reply can be retried in the same active session
with the original request ID, recipient and expiry. The invitation API enforces
the actor's current ACL and MFA for every mutation.

The console reads the current state with a version-one envelope and
a positive payload version of 1. Only a change uses the latest version
returned by the server. An expired review cannot submit a change. On an
unconfirmed approval or revocation, look up the invitation again. No
pairing code is kept for replay. A stale factor prompts a fresh sign-in
only for an operator who already has the specific action on this recipient.
An ordinary access denial still clears the session. A publication problem
shows a bounded explanation without displaying raw service errors.

The PostgreSQL console fixture sends all four actions through the catalog
HTTP handler and the actual invitation adapter. It checks stale versions,
missing grants and expired authentication, plus the separate phone claim.
Two concurrent writes also wait on the same account until MFA expires.
Neither may commit. Issue and revocation recheck live authority after
database waits. The approval path checks again before recording a successful
approval or charging a failed pairing attempt. Reading state remains available
under its own grant without fresh MFA. The Playwright gate requires QR
decoding, explicit copy, expiry at confirmation and another inspection
after a lost response.

The invitation component reserves a key for an existing enabled account/grant;
it does not create a user or infer authority from Keycloak login alone. An issue
request binds owner, grant hash, service/bootstrap revision and a maximum10-minute
expiry. A cryptographic32-byte code is hashed in SQL; the protected lost-reply
receipt retains the same invitation/link for an exact retry while still unclaimed.

Issuance, approval and revocation require the distinct administrative audience,
DPoP body/key/token binding, live scoped SQL ACL and fresh MFA. Inventory uses the
current session without forcing MFA. Original signed requests are encrypted for
the independent signer to revalidate; a parsed row or control API flag alone is
not publication authority. The control role cannot replace a claim key or issue
device sessions; the device API cannot approve itself.

A claim proves possession of the submitted device key and consumes the code for
that immutable key/request/body. Exact lost-reply retries return the same pairing
code/nonce. Another key cannot rebind it. Claims reserve a bounded account seat
but return no session, profile, subscription or chat access. The administrator
must explicitly confirm the matching key/pair code and current version. Database
constraints prevent owner/key/approval/device/session substitution and revival.

The control API exposes closed invite.recipient.get, invite.issue,
invite.get, invite.approve and invite.revoke actions. The recipient read
uses a version-one envelope of at most 1,024 bytes with one owner ID.
It requires a fresh proof, MFA and the same user-scoped invitations.issue
grant as issuance. It acquires shared account and grant locks and checks
time again after any waits using the request, database and catalog clocks.
The six response fields omit contact details, account limits and device IDs.
The maximum expiration is the earliest of observation plus ten minutes,
the account deadline and the signed descriptor expiration. Times are Unix
seconds. Issuance independently rechecks the grant, descriptor, operator
authority and expiration. No lookup can approve or create an invitation. The
identity API exposes POST /v1/invitations/{claim,status,complete,abandon}, with no
browser Origin or bearer authorization, strict8KiB JSON, body/key/nonce-bound
proofs, bounded admission and durable replay rejection. Both APIs remain disabled
unless an owner-only SYN443_INVITATION_CONFIG supplies separate invitation
ciphertext key, installation anchor, signed descriptor and pinned admin verifier
settings. API, worker and control origins/issuers must agree; startup refuses an
unexpected runtime SQL role. The source worker receives no invitation key.

When an approved invitation already has a published policy, the enrollment
API can restart even if discovery or signing key retrieval temporarily fails
at the configured identity provider. This exception applies only after
validation of the invitation descriptor, origin, issuer, service and database
role. HTTP 502, 503 and 504, connection refusal, DNS failures and request
timeouts before response headers can start the device verifier with no keys.
The same rule applies to an independent web chat verifier for the same issuer.
Each verifier rejects tokens until its own pinned discovery and key validation
succeed. After the 30 second retry interval, a request can trigger recovery.
Cancellation, bad certificates, redirects and invalid metadata fail startup.

A different chat issuer, separate archive download authority, publication
worker and operator services retain their normal startup requirements. This
path cannot issue or approve invitations during an outage or replace an
expired device session. The usual device proof, nonce, expiry and revocation
checks remain mandatory.

The publication worker independently verifies original issue/approval/claim
receipts, then creates the ordinary unapproved identity device under exact
account, invitation and version checks. Each failed item waits 30 seconds
so that the worker can serve the next 16 eligible items. An unavailable
receipt read reports `temporarily_unavailable`. A missing grant still reports
`authorization_changed`. Neither allows the device to register early.
After recovery, device creation, binding and clearing the retry deadline
and error are one transaction. The normal publisher rechecks approval through an
explicit external-approval interface and repeats all account/ACL/receipt/expiry
fences in its final commit; no parser can request arbitrary signatures.

Only after an active device has a committed permitted policy does complete mint
an ordinary key-bound session. Exact lost replies return the same encrypted
cached response for180seconds; refresh generations, account changes and device
revocation fence it. Another completion body/request cannot mint a second
session. Abandon revokes only the captured key/device and its sessions; repeated
cancellation is safe. Status reports provisioning until publication is actually
committed, never infers readiness from a device-row insert. OIDC registration
counts pending invitation reservations against the same device quota.

The PostgreSQL tests interrupt the first publisher read and check the same
key before and after the retry window. In the test fixture, a failed invitation
setup can report the stage and a fixed database error category. The observer
has no access to the console and retains no SQL, parameters or driver messages.

SQL role and end-to-end tests run serially on a dedicated disposable Actions
PostgreSQL fixture, with 80% coverage gates for invitation and its independent
publisher bridge. CI enrolls synthetic accounts. The Android client handles
camera, image import and invitation links in its [enrollment screen](https://github.com/nd4y/syn443-android/blob/c92dc9f3c43a8b05d787f8a51840b9b0ff8cfcbe/app/src/main/kotlin/io/syn443/android/EnrollmentActivity.kt).
End-to-end acceptance of a freshly issued console invitation requires a
disposable device, its trusted descriptor and an authorized grant.

Revoking a link after device preparation also retires the still-uncompleted
identity through the narrow maintenance primitive; it cannot strand device seats.
A separate immutable retired marker prevents repeatedly consuming maintenance
slots. Completed sessions require the explicit device-revocation flow, rather
than confusing link invalidation with device revocation.

The closed invitation wire contract is contracts/v1/invitation-openapi.json.
Runtime request/response types are checked against it in Actions; unknown fields,
missing fields, wrong methods and over-budget bodies are rejected. The signer's
private approval receipt also bounds the final commit by the administrator's
access-token/MFA/proof lifetime, including time spent waiting for row locks.
Online device policy refresh is requested within5minutes, rather than30minutes.

## Recovery after the HTTP response is lost

The PostgreSQL fixture sends real TLS requests to the enrollment API. It closes
the connection after the claim transaction commits and before the response
reaches the client. A repeat uses the same device key and request bytes with a
fresh DPoP proof. It recovers the same pending claim and pairing code.

The fixture uses the normal publisher, then repeats the same network failure
after session completion. The client receives the original session on retry.
The database has one approved device and one session. A different completion
request conflicts and revocation prevents the original request from restoring
access. Physical Android QR recovery and the NetBird peer count remain open.
See the [protected PostgreSQL run](https://github.com/nd4y/syn443-control-plane/actions/runs/45187407160).

## Completing an approved invitation during an IdP outage

An approved invitation with a published policy can complete while the identity
provider is unavailable. The GitHub Actions test uses two separate TLS
listeners. Ordinary enrollment contacts the IdP and receives its simulated
HTTP 503. The invitation then completes through the enrollment API with the
original device key. The device obtains an ordinary DPoP session and verifies
the signature and audience of the fetched policy. No additional IdP request
occurs. Mobile error handling when the enrollment API itself is unreachable
remains a separate test. See the [PostgreSQL result](https://github.com/nd4y/syn443-control-plane/actions/runs/45201243766).

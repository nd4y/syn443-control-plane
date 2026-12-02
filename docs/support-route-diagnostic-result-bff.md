# Retained assigned-route result BFF

This source adds an independently disabled relay to the authenticated Control
console server. `controlSupportRouteDiagnosticResult: true` requires the existing
Control console and a configured fresh-MFA ACR. It does not enable the private
reader, grant read access, create a command, or expose a profile/result UI.
`/session` advertises `supportRouteDiagnosticResults` only for this explicit
opt-in. The request flag and generic action dispatcher cannot open this route.

## Fixed purpose and ownership

Only `POST /control/route-diagnostic/result` is accepted, with no query, encoded
path variant, suffix, content encoding, Range or transfer encoding. The existing
same-origin/CSRF/session checks apply. Origin, CSRF and Content-Type must each
have a single value; Content-Type is exactly `application/json`. The request has
a known length of 2..4096 bytes and is the canonical, closed envelope documented
in [the private HTTP transport](support-route-diagnostic-result-http.md).

The relay validates the original bytes, then signs and transmits those same
bytes once to the fixed configured Control origin plus
`/v1/control/route-diagnostic/result`. DPoP binds POST, this actual URI, the
current session access token/key and the exact original body. There is no
caller URL, generic dispatcher fallback, redirect following, nonce retry, or
result retry. A normal access-token refresh can precede this sole dispatch;
it cannot refresh the original MFA time. The private retained reader remains
the only place that consumes the operator proof and authorizes the separate
`support.route-diagnostic.result.read` grant in its existing audit transaction.

An eleven-field canonical `RetainedResultView` is accepted only for the exact
requested device and command. It remains explicitly `observation: retained`:
original reference, outcomes and custody/retention times are passed unchanged.
This is not a live route-health assertion. No signed permit, credential, target
address or raw backend error is added to the view. Results are neither cached
nor stored by this relay; response and request buffers are cleared on exit.

## Fresh authority and bounded delivery

The existing per-session gate owns the entire operation. Parent-session
cancellation cancels its seven-second context. Scope, current session identity,
access/session expiry and fresh MFA are checked before dispatch and again after
the bounded response read. The final write uses the minimum original retention,
local session/access/MFA, operation, and private-hop deadlines. Wall time can
advance but a backwards clock cannot renew the local anchored window.

Before any upstream dispatch, actual `http.ResponseController` read and write
deadlines must be supported. An unsupported writer fails closed with no private
read. The success body has a known 2..4096-byte length, exactly one JSON content
type, no content/transfer encoding and a valid closed canonical shape. Body
reads are canceled at the earliest allowed deadline; a truncated, excessive,
malformed or uncorrelated result is not released. Session loss is rechecked
after installing the final write deadline. A partial write is never followed
by another JSON error or an automatic retry.

The transport budget bounds delivery after the private reader's authorized
transaction and final write fence. It does not attest a new authority epoch
after that fence has been released. A subsequent grant revocation cannot
retract bytes already handed to an intermediate buffer; this source makes no
instantaneous postcommit revocation or confirmed-operator-delivery claim.

The private HTTP writer adds one internal
`X-SYN443-Route-Result-Budget: v1:<milliseconds>` header after installing the
actual connection deadline. Its positive canonical integer is capped at 5000
milliseconds and computed from that deadline, not a fresh authorization window.
The BFF retains `time.Now()` with its monotonic component immediately before
network dispatch and derives `dispatchStart + budget`. This conservatively
shaves the entire round trip once. It never uses `responseArrival + budget`
or subtracts the round trip again. Missing, repeated, noncanonical, unsupported,
zero or excessive values fail closed. A buffered private response can be used
only while this original window remains live. The header is never forwarded
to the browser and does not change the locked JSON/schema.

Successes and denials keep the existing `no-store` and `nosniff` headers.
Fresh-MFA failures use only the existing exact
`catalog_reauthentication_required` challenge; arbitrary upstream fields or
text are not reflected. Only documented private statuses400/401/403/404/413/429/503 cross this hop,
with generic BFF bodies; other statuses become502. Authentication nonce
challenges are not reflected or retried.
Unknown/revoked commands remain opaque through the private reader. A new
explicit user action would require its own proof and current authorization.

## Required hosted evidence and boundary

Eight named `internal/chatweb` roots cover independent opt-in/purpose, exact
URI/body/key proof and a bounded token refresh, verified MFA, closed/correlated
responses, canonical private budgets, session and original-window loss, a real
TLS upstream plus a deliberately buffered hop, and unsupported writer denial.
Two named `internal/catalog` roots exercise canonical finite budget production,
expired/unsupported denial and an actual HTTP writer/client deadline boundary.
`tools/check_route_result_bff.py` requires all ten real run/pass outcomes and
both actual package completions; five mandatory Python negative tests prevent
missing, substituted, failed, skipped or duplicate evidence from passing.
Existing three ordinary and six actual-producer PostgreSQL private HTTP roots
are preserved. The underlying reader, proof consumption, grants and SQL schema
are unchanged.

Local formatting and lightweight Python checks are source evidence only.
Go/race and real socket test execution must occur in GitHub Actions. No UI,
production configuration, deployment, private-reader startup, live MFA flow,
physical phone or operator acceptance is performed by this source stage.

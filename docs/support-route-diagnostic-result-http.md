# Private retained assigned-route result transport

This source composes the retained reader with the existing private Control API.
The Control listener remains loopback-only. There is no new ingress, environment
variable, default startup call, live ACL or owner connection. This transport stage adds no PatternFly/BFF,
profile listing, shared/public endpoint or generic action fallback is added.
`API.InstallRouteDiagnosticResult` is an explicit one-time pre-serve call; it
checks the reader's exact Control origin/assurance and restricted role/schema.
The reader retains the independently pinned Control Keycloak verifier supplied
by ConfigurationControl; production composition must use that same configured
issuer/audience/client trust. No browser-supplied issuer or trust key is accepted.

## Exact wire and errors

Only `POST /v1/control/route-diagnostic/result` is defined, with no query, encoded
path variant or suffix. Like the existing private Control handlers, wrong
methods return 404 rather than 405. An absent hook also returns 404. Responses
always carry `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

The body is the existing canonical closed envelope, at most 4096 bytes:
`version: 1`, fixed `action: support.route-diagnostic.result.read`, a bounded
`requestId`, and the locked four-field payload (`schemaVersion`, fixed action,
`targetDevice`, `commandId`). Device/command identify existing custody only;
there is no URL, address, probe target, timestamp, selector or current-policy knob.
The eleven-field reply is the same locked `RetainedResultView`, canonical JSON,
with explicit `observation: retained` and immutable original times/reference.
The public generic Control OpenAPI and device transport hashes are unchanged.

The dedicated endpoint accepts exact `application/json`, a known body length,
one Authorization DPoP header and one proof header. Origin, Range, transfer
encoding and Content-Encoding variants are refused. DPoP binds the exact fixed
URI, POST, token/key and transmitted raw body; nothing is re-encoded before
verification. An old `/v1/control/action` proof cannot be transplanted here.

| Condition | Status / closed code |
| --- | --- |
| Disabled, non-exact path or method | 404 (ordinary hidden private route) |
| Missing/ambiguous/invalid token, scope or DPoP | 401 `route_result_authentication_required` |
| Fresh MFA required | 403 `catalog_reauthentication_required` |
| Grant/retention expiry, revoked authority, replay, unknown command/device | 403 `catalog_denied` |
| Invalid closed envelope/header/body length | 400 `catalog_invalid` |
| Body above 4096 bytes | 413 `catalog_invalid` |
| Existing per-IP request quota | 429 `catalog_quota` |
| SQL/head outage, failed audit, operation saturation or late postcommit fence | 503 `catalog_unavailable` |

No denial projects metadata or distinguishes whether a denied command exists.
No raw error, signed compact or authentication value is reflected in replies.
The dedicated handler never calls generic `ConsumeAdminProof` or ExternalAction.
The real reader performs authentication and the sole atomic proof consumption.
Existing generic handlers keep their own authorization and proof behavior.

## Time, audit and response boundary

The endpoint shares the existing bounded private request quota and ordinary
slot budget. A five-second context and actual connection read deadline cover
body reads and database dispatch. The original wall anchor advances through
body/queue work and is checked against the durable catalog clock floor; a future
floor fails closed. Fresh MFA is re-evaluated at the advanced time, not arrival.

After the existing audit transaction commits, the reader acquires its fresh
current-authority fence and holds the final SQL locks through synchronous JSON
serialization/write/flush. It derives an absolute monotonic write deadline from
the minimum original read cutoff and operation context. The callback checks
exact device/command and closed result shape and installs the connection write
deadline before releasing any bytes. Unsupported deadlines or an expired window
produce no result. A partial socket failure cannot be retracted or converted
into another JSON reply; the audit remains an authorized attempt, not confirmed
operator delivery. The callback must not retain the view, log it, or recursively
query the locked custody. The old internal Read API and SQL definitions remain
compatible; HTTP registration is deliberately separate from deployment.

## Private relay budget

The successful private writer additionally emits one internal versioned
`X-SYN443-Route-Result-Budget` header, computed after installing the actual write
deadline and capped at 5000 milliseconds. It carries remaining delivery time,
not new authorization or a JSON field. The separately opt-in
[retained-result BFF](support-route-diagnostic-result-bff.md) validates this
closed header, measures from before dispatch, conservatively charges the entire
round trip once, and strips the header before a browser response. Existing
direct reader authentication, atomic consumption and database fences are
unchanged. Two additional ordinary tests exercise the actual writer contract;
they do not replace the six real PostgreSQL transport roots below.

## Required hosted evidence

Three ordinary roots verify hidden/pre-serve installation, canonical closed
purpose, and exact deadline-bound release. Six real PostgreSQL roots join the
existing restricted CONTROL -> CONFIG -> POLICY -> DEVICE producers before the
actual httptest HTTP client/server. They require fixed URI/body proof binding,
one proof consumption and replay denial, exact retained response, header/path/
size rejection, independent read grant and MFA, unknown-target opacity, audit
rollback and exact proof retry, postcommit epoch/regrant/expiry suppression,
body-delay MFA expiry, backwards clock-floor denial, and durable audit plus
actual blocking of concurrent grant revocation during the final write fence.
They do not seed successful signatures or accepted results directly. Synthetic
owner corruption/fault hooks only exercise denied/rollback boundaries.

No local Go/PostgreSQL execution is part of this source stage. Hosted named
roots, followed separately by authorized startup/rollout and real operator
acceptance, remain necessary. Assigned-profile options and UI are separate work.

# Status command v1 - normative data contract

This ARC-01 contract covers only the LOG-07 action `runtime.status.v1`.
The closed [JSON Schema](../contracts/v1/support-status.schema.json), cross-field
rules below and [synthetic vectors](../contracts/v1/support-status-vectors.json)
are normative together. The Go model validates data and transitions. The signing
helpers seal and verify distinct CONFIG approvals and POLICY permits against the
immutable command. Private PostgreSQL tables store the first approval, permit
and accepted result. Scoped adapters revalidate live authority and audit each
operation.

The [CONFIG worker](support-status-config-worker.md), [POLICY worker](support-status-policy-worker.md)
and [trusted API startup](support-status-api-startup.md) provide the optional
server paths. The [device test](support-status-device-runtime.md) exercises signed
issuance, delivery, submission and operator readback using the real SQL roles.
Live rollout, Android consent on Xperia, owner retention scheduling and the
other LOG-07 commands have separate acceptance checks.

## Device transport

The [OpenAPI description](../contracts/v1/support-status-openapi.json) defines
two device-session DPoP POST operations. The offer operation receives an empty
JSON object. It returns HTTP 204 with an empty body or one closed command/permit
pair. The Android verifier uses the original command object for the canonical
hash and checks the permit against the registered device and key.

The result operation receives the closed Result document and returns its
completed Receipt. Every attempt uses a fresh device proof over the exact
request bytes. An explicit retry retains the original body and receipt time.
Both request bodies are bounded at 1024 UTF-8 bytes. The offer and receipt
responses have independent limits of 4096 and 1024 bytes.

Both device operations check the foreground owner, current session and
captured route before writing headers and body. Result dispatch additionally
checks local consent, the signed offer deadline and snapshot freshness. The
backend rechecks the device session, command scope and exact grant before
delivering or accepting either operation. Client reconciliation after the
local offer expires is a separate transport stage.

## Scope and wire documents

Only a fresh coarse status snapshot may be returned. No shell, arbitrary
parameters, destinations, probes, logs, selected routes, configuration values,
bundle request, reconnect, VPN start/stop or other side effect is permitted.
A command does not expand telemetry scope or consume diagnostic consent.
Existing periodic telemetry admission, cadence and Stop behavior are unchanged.

Each JSON document is UTF-8, at most 1024 bytes, with exactly the required
case-sensitive members in its schema. Duplicate, unknown, omitted and null
members, trailing JSON and unsupported versions are invalid. All numbers are
plain integral decimal JSON numbers within the schema's safe-integer range
(0..9007199254740991); no fractional or exponent encoding is accepted. Timestamps
are positive Unix milliseconds. Digests are canonical unpadded base64url of
32 bytes. Device IDs retain the existing 8..64 ASCII identifier format.

| Definition | Producer and meaning |
| --- | --- |
| `request` | Admin action body: version, fixed action, target and TTL only. Existing authenticated control envelope supplies actor, request ID and original authorization. |
| `command` | Server-created immutable ID, action, device, key, authorization binding, epoch/floor and requested/expiry times. Metadata alone never authorizes execution. |
| `approval` | Internal CONFIG claims binding the exact command hash and original requesting actor. These are not a device permission. |
| `permit` | POLICY claims in the separately trusted status JWS, binding every command field and a clamped issue/expiry interval. |
| `result` | Exact command hash and exact signed-permit byte hash, capture-time interval and the fixed status snapshot. No periodic sequence or prior report is reused. |
| `receipt` | Command/hash, requested/completed/canceled/expired state, result hash and original server acceptance time. Noncompleted states require empty result hash and acceptance time zero. |

`commandId` is SHA-256/base64url of UTF-8
`support.status.request + NUL + authenticatedActorID + NUL + envelopeRequestID`.
Actor/request IDs must first satisfy the existing authenticated envelope rules.
Retries with that identity compare the original exact authorized body and return
the same command. A changed TTL, target or body conflicts; server time is never
reapplied. `authorizationBinding` is SHA-256/base64url of
`keyThumbprint + NUL + currentAccountGrantHash`, following the existing diagnostic
binding pattern. It is not an access token and must not be logged publicly.

`requestHash` hashes the complete command JSON after recursive ASCII member-key
sorting, no whitespace/newline, UTF-8, ordinary decimal integers and JSON
booleans. The closed string alphabet requires no escaping. `resultHash` uses the
same encoding for the complete result. This canonical digest does not authorize
reencoding on retry: the original accepted Result bytes must also match exactly.
`permitHash` hashes the exact compact
signed JWS bytes, not parsed/reencoded claims. Persist the first issued permit
bytes for retries; signature reissuance is not a way to extend validity.

## Trust and permission boundary

The separate status JWS has exactly the protected header members `alg=ES256`,
`kid` (existing trusted-key ASCII identifier, 1..64 characters) and
`typ=syn443-support-status+jws`; its audience is `syn443-support-status` and
scope is `runtime.status.v1`. Compact JWS is bounded to 2048 bytes and uses the
existing canonical signing rules. Resolve only existing trusted bootstrap POLICY
roots, check the exact type/algorithm, signature and canonical claims, then
validate bindings and time. No embedded key, external key URL, diagnostic token,
ordinary policy, or unverified JSON may substitute for a status permit.

CONFIG must independently verify the sealed original control authorization,
fresh MFA, exact body/actor/target and current grant before producing a bounded
approval. Its distinct protected type is `syn443-support-status-approval+jws`,
audience `syn443-support-status-publisher`, and the same ES256/header/size rules
apply. POLICY verifies the CONFIG signature against the CONFIG trust roots,
the exact command hash/actor and current authority before signing a device
permit. Approval age at issuance is at most 180 seconds. Permit issuance cannot
precede approval, and permit expiry cannot exceed approval expiry. Match the
approval's `requestedBy` against the stored authenticated requesting actor.
The separate claims validators do not validate this CONFIG-to-POLICY chain or
perform any of these cryptographic or authorization steps.

| Control action | Required authority and audit action |
| --- | --- |
| Request | Exact `support.status.request` for actor + `target_kind=device` + this target; fresh MFA; audit `support.status.request`. |
| Inspect metadata | Exact `support.status.get` for this device; audit `support.status.get`. It must not include the result. |
| Cancel pending request | Exact `support.status.cancel` for this device; audit `support.status.cancel`. |
| Read accepted result | Separate exact `support.status.result.read` for this device; audit `support.status.result.read`. No inherited drafts/read wildcard. |

The Go administrative decoder accepts the closed `request` document for a new
request. Inspect, cancel and result read take an exact object with
`schemaVersion` 1, `targetDevice` and `commandId`. The selected control action
determines the required grant and does not take a grant from the device input.
The metadata projection returns the device, command, state and request window.
The separate result projection requires a completed receipt bound to the exact
command, result digest and capture window. It returns only the coarse snapshot
and its original capture and acceptance times. The control action handlers
and live authorization are separate implementation stages.

At issuance, delivery, first upload, retry and operator readback, the future
backend must revalidate active approved device, enabled/unexpired account,
original request authority, exact device/key/grant binding and current
security epoch/revocation floor. Authority/session/grant expiry, key/grant
rotation or revocation fences delivery, upload and readback even when a signature
or historical receipt is valid. Command/permit TTL bars new delivery and first
acceptance; historical exact retries/readback follow current authority and
retention without refreshing receipt time. Operator reads additionally require
their own current exact action grant.
The device transport requires its existing live device session and exact
body/method/URI-bound DPoP, nonce/replay and idempotency checks (SEC-04).

Android can compare device ID, key thumbprint, command/hash, trusted bootstrap
roots and TrustedTime independently of an assigned VPN policy. Grant binding,
epoch and floor remain opaque signed values when no policy is available; current
values must be rechecked by the backend. This contract does not invent a client
comparison against unavailable account data or grant any offline authority.

The first client path is foreground/manual: display the fixed data categories,
recipient and deadline, obtain local status-send confirmation, capture a new
snapshot after verifying the permit, preview and send under the same current
device-session generation. No answer/decline sends nothing and expires normally.
This is a bounded choice for the new flow; TEL-01 notification rules and separate
LOG-02/SEC-09 extended-data consent remain unchanged. Logout, device-key change,
or ownership/session change cancels local work. Stop is never converted into
start, probing or permission to send the periodic queue.

## Time and result rules

Request TTL is 60..900 seconds. Command expiry equals original requested time
plus that TTL; reject creation if current authority cannot cover the minimum
TTL. No repeat extends it. A permit has `requestedAt <= issuedAt < expiresAt`,
expires no later than the command or current authority, and is valid only while
`issuedAt <= serverNow < expiresAt`. A shorter permit does not alter the command.

`capturedAfterMs` and `capturedBeforeMs` are inclusive lower/upper bounds on the
fresh capture time from TrustedTime, not device wall-clock assertions. Their
width is at most 50 seconds; the whole interval must be on/after permit issuance
and strictly before permit expiry. If the trusted interval crosses issuance,
wait for a valid interval or do not send; never narrow uncertainty dishonestly.
On first server acceptance the lower bound cannot be in the future or older than
120 seconds; the upper bound cannot be more than 30 seconds ahead of server time.
All deadlines are checked again after lock waits with advancing trusted time.

The snapshot has only build (1..2100000000), phase, policy revision, engine-known,
engine-active and coarse network enum. Unknown engine cannot be active. `off`
requires a known inactive engine; `online` requires a known active engine and
positive policy revision. Any active engine requires a positive revision plus
live matching policy/publication authority at the backend, without refreshing
its lease. Inactive/unknown status with revision zero needs no VPN policy; it
still requires the live device session and command authority. Unknown state must
remain unknown. A client observation is not an independent traffic attestation.

## Serialized transitions and audit

The production database transaction must lock the command, recheck current authority
and time, validate a first result and atomically store the immutable result hash,
server receipt and content-free audit. Pure model transitions do not do this.

| Prior state | Event / condition | Result |
| --- | --- | --- |
| Absent | Authorized new request | `requested`, original immutable command; audit request. |
| Any stored state | Exact request retry | Same command/state; changed original body conflicts, no new TTL. |
| `requested` | Approved/signed/delivered with current binding | Remains `requested`; never claim execution. Audit `support.status.permit.issue` / `support.status.deliver`. |
| `requested` | First fully validated result before both deadlines | `completed`, immutable hash + original accepted time; audit `support.status.result.accept`. |
| `completed` | Exact original result bytes and canonical hash retry with current authority | Same receipt even after TTL, no collection/time renewal; audit `support.status.result.retry`. |
| `completed` | Different result / cancel / expire | Conflict; no mutation or result erasure. |
| `requested` | Authorized cancel before expiry | `canceled`; audit cancel; a concurrent later result conflicts. |
| `canceled` | Exact cancel retry | Same state, no revival. |
| `requested` | Time reaches command expiry | `expired`; audit `support.status.expire`. A first result/cancel at the deadline conflicts. |
| `expired` | Expire again | Same state. |
| `canceled` / `expired` | Result | Reject, no receipt. |
| Any | Authority revoked/changed | Deny delivery/upload/readback; no synthetic completion or silent rebinding. |

Audit uses the existing actor/action/target/correlation mechanism with a closed
outcome (allowed, denied, conflict, expired), command ID and immutable content
hashes where needed. Never include raw request/permit, bearer/DPoP material,
snapshot, local consent text, device addresses or free-form errors. Audit failure
must roll back an acceptance/mutation. Forbidden reads also require the existing
bounded denial audit without exposing result existence/content. Command metadata
and audit access remain separate from result-read authority.

Completion is historical. Display capture bounds and original receipt age;
`completed` never means currently online. [Explicit bounded owner retention](support-status-retention.md)
expires stale requests and purges terminal command/permit/result rows with atomic
audit. Operational scheduling, bounded per-device admission, transport routes,
runtime DB role projections, signing workers and UI still need their separate
implementation/acceptance before an endpoint is enabled.

## Owner-only PostgreSQL storage boundary

`internal/supportstatusstore` is included in the existing owner
`ConfigurationSchema`/`ConfigurationRoles` upgrade. All three tables remain owned by
the migration owner. PUBLIC and all four current runtime roles have no table,
column or trigger-function access. The owner store itself provides no runtime
mutator. A separate, opt-in [SQL admission path](support-status-runtime-admission.md)
grants only two restricted request/revalidation function calls to the existing
control role, without direct status-data access or service enablement.
Every store operation checks `current_user = session_user = table owner` before
reading a command or invoking its mandatory `Guard`. Owner-only `Maintain` is
housekeeping: it invokes no authorization guard, performs no result readback and
can expire revoked requests without acquiring authority under a command lock.

The strict `NewBound` entry also requires the independent external epoch and the
existing [authority Reader](support-status-authority.md). First creation records
the exact request-grant incarnation in a nullable immutable command column in the
same transaction. All later checks use that stored value; current authority is
never adopted for an old command after revoke/regrant. Historical null rows fail
closed through NewBound. The older New entry is retained only for unbound owner
fixtures and cannot downgrade bound commands. No migration guesses or backfills
original authorization, and no runtime privilege or owner connection is added.

This is a storage seam, not a configured authorization service. The future
adapter must use the supplied transaction to lock and revalidate original
request/MFA authority, exact caller action, device/account/key/grant/epoch/floor,
session and active-policy authority. The original validated raw request hash is
available as `Check.InputHash`; the adapter must bind the original sealed admission
to it. A bool or echoed request claims cannot implement this interface. The first
guard call takes authority locks in account -> device -> session order before
any command lock; subsequent calls revalidate the same locked authority after
command serialization and after audit, before commit. Context and server time come from trusted caller
code; elapsed lock/audit waits advance the supplied server time. API code must
not use the migration-owner credentials. No existing runtime path calls this
store, and no actor grant or background worker is enabled by this stage.
For NewBound, Reader follows the Guard's account/device/session locks with exact
original request ACL and epoch checks before command serialization. These
immutable incarnation checks supplement the Guard; they do not prove original
operator authentication/MFA, caller scope, session or active-policy authority.

The command ID advisory lock covers simultaneous creation before a row exists;
`FOR UPDATE` then serializes issuance, result, cancel and expiry. A request retry compares
the hash of the supplied closed-validated raw bytes and returns the original
timestamps; different whitespace/member order is not the same authorized body.
Result retry requires both the normative canonical result hash and the exact first
validated raw result bytes, read in the same transaction under the command lock
after live authority checks. Different whitespace/member order conflicts before
audit or mutation, even when the canonical hash matches. Exact byte retries retain
the original acceptance timestamp unchanged. SQL triggers
reject immutable-field/result updates and require exactly one receipt for the
completed state at transaction commit.

`Store.Issue` verifies the original actor/command-bound CONFIG approval under
trusted server roots while holding the same authority and command locks. Its
`IssuanceGuard.PermitUntil` derives the deadline from the already locked original
authority; a request field or a deadline from a different grant is not accepted.
NewBound additionally clamps it to the current exact bound authority deadline.
The separate POLICY signing key must match trusted POLICY roots. Before commit,
the store verifies both signatures, exact command binding and current expiry,
persists the first compact bytes and their hashes, requires the issuance audit,
then repeats authority/deadline validation. Concurrent issuance therefore returns
the same first signature. Explicit retry requires the same original approval,
current trusted roots and current authority; it needs no private key. Approval
freshness is checked at the original issuance time, while the permit must still
be live now. A replacement approval cannot replace the first permit, and renewal
of an account/ACL deadline cannot revive or extend it. Canceled, expired or
completed commands cannot be issued or offered through this method.

The exact CONFIG/POLICY JWS bytes are owner-only `bytea` evidence. They contain
only the closed coarse claims, no signing key, session token, bearer credential,
endpoint or arbitrary command. Possession does not authorize transport or replace
device consent/current authority. Storing ciphertext would add a key lifecycle
without changing those checks; this slice retains the signed bytes under the
same database/access/backup privacy boundary as the command and result. They must
not appear in public evidence or logs; the Go value formatters redact them.

`Accept` loads the first persisted permit under the command lock and compares its
exact hash with `Result.PermitHash`; there is no caller compact-permit argument.
First acceptance verifies that stored POLICY JWS with server-supplied roots and
rechecks its deadline after audit. SQL requires a matching issuance for every new
result insertion. An exact completed retry matches the persisted result bytes and
canonical hash and returns
the old receipt; it still revalidates live authority but cannot treat an expired
permit as fresh execution permission or require a fresh signature. The additive
upgrade does not fabricate/backfill permits for already completed historical rows;
their unbound owner-fixture exact retries still require their Guard. Strict
NewBound rejects historical rows lacking an original incarnation. No new result can use
that historical path. Failed required `catalog_audit` insertion rolls back the
complete mutation. Production still needs the original sealed request/MFA
admission bound to the raw input hash and a real authority adapter. Denied-read auditing, readback projections,
admission caps and result purge/retention are still blockers for endpoint/worker
integration. This slice adds no pruning or service capable of receiving commands.

The owner-only `Metadata` projection returns the command/receipt, never result
bytes, snapshot, signed permits or incarnation. It requires a separate exact get
grant from Guard, rechecks original bound authority and requires read audit before
returning. It is not an operator endpoint or a replacement for denied-read audit.

The PostgreSQL fixture uses real identity/account/ACL rows and SQL locks, plus an
explicitly synthetic epoch/session context. That fixture guard demonstrates the
transaction boundary; it is not the missing production authority adapter.
Named hosted tests cover concurrent create/result retries, first exact signed
issuance/retry, foreign CONFIG/POLICY roots, unissued or substituted signatures,
authority-clamped expiry and cancellation/issuance races,
grant rotation during an authority-lock wait, audit failure at every mutation,
mandatory final revalidation, immutable SQL state, repeat owner upgrade and
runtime role denial. The existing historical upgrade test also checks new-table
isolation while preserving prior identity/session/grant rows.

## Conformance and outstanding acceptance

Vectors have six base documents, fixed hashes, a trusted `nowMs`, named cases
with RFC 6902 add/replace/remove patches, and named transitions. `schemaValid`
checks shape; `modelValid` additionally checks semantics against the base command
and permit. Android can consume the same JSON and exact hashes; no signing key,
real identifier, endpoint or live sample is embedded. Static hash/schema checks
and hosted Go tests exercise data conformance and the local trust boundary.
Working-command acceptance requires authoritative worker and device delivery.

Required later negative integration cases: wrong actor/action/wildcard/device;
stale MFA, changed same-ID body; wrong session/key/grant/epoch; CONFIG/POLICY key,
type/audience and diagnostic-token substitution; inactive without policy versus
active without a live lease; cached/late/duplicate/changed result; transactional
cancel/accept race and rollback; revoked readback; no consent, logout/Stop and
session replacement; offline expiry and cleanup/quotas. Production grants,
deployed migration, HTTP routes and live acceptance remain open.

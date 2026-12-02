# Assigned route diagnostic

LOG-07 allows an operator to ask a device to run one existing signed route
check. The first contract covers an entire named v2 profile on a concrete
static path. The pure Control Plane verifier resolves that reference against
the device's exact current signed publication. [Request schema](../contracts/v1/support-assigned-route-diagnostic.schema.json)

The request contains schema version 1, `runtime.diagnostics.route.v1`,
the recipient device ID, and a 60–900 second request TTL. Its one `routeRef`
contains `policyRevision`, `contentHash` (the lower-case SHA-256 digest of
the issued engine config), `outboundTag`, `profileId` and `profileRevision`.
The exact outbound tag comes from signed `route_checks[].outbound` and uniquely
matches an engine outbound. The profile identity and revision come from the
matching signed v2 profile. Android derives its display labels `route-N`
from outbound order and uses them only inside its live UI.

The 1,024-byte input limit covers the entire request. Both objects are closed.
The referenced profile supplies all probe methods, targets, predicates, gates,
stages and the local batch deadline. The request TTL establishes only the
future support command lifetime. The operator can select a whole profile.
The evaluator must keep its required gates and declared ordering.
[Bounded route check profiles](route-check-profiles-v2.md)

## Control Plane verification

The caller supplies verified current activation evidence and the device key
thumbprint from an independent trusted source. The resolver checks the
requested device, revision and hash against that evidence. It verifies the
actual signed policy with `policy.VerifyBound`, including its target, key,
capabilities, lease and engine-content hash. The payload must configure the
device. `configuration.ValidateIssuedCheckPlans` checks actual engine nodes,
unique outbounds and the full static path, and `routecheck.DecodePlans`
requires the exact named v2 profile and revision under that outbound.

The first scope admits concrete static HTTP, SOCKS, TCP-capable VLESS and
SSH paths permitted by the existing validator. A directly configured
`direct` row follows the existing terminal-direct rule and requires its
own matching signed profile and explicit user consent. Unknown or indirect
targets, variably selected paths, NetBird, legacy unnamed checks, adaptive
runtime and legacy failover configurations fail closed. The permit binding
also confirms the signed policy and current device authority carry the same
security epoch and revocation floor.

## Command and signatures

The immutable command includes the original request's exact `routeRef` and
lifetime, plus the command ID, target device, key thumbprint, authorization
binding, security epoch and revocation floor. `requestHash` is the unpadded
base64url SHA-256 of the canonical command. Canonical encoding sorts both
levels of object keys and preserves the validated integer representation.
The protected original HTTP request has its own exact raw digest.
[Shared canonical vectors](../contracts/v1/support-assigned-route-diagnostic-vectors.json)
cover both request TTL limits and the largest supported nested revision.

The source defines a separate `support.route-diagnostic.request` grant.
CONFIG signs a `syn443-support-route-diagnostic-approval+jws` with audience
`syn443-support-route-diagnostic-publisher`, binding the command digest and
the original operator grant incarnation. POLICY verifies that approval
before signing `syn443-support-route-diagnostic+jws` with audience
`syn443-support-route-diagnostic` and scope `runtime.diagnostics.route.v1`.
The trust sets have disjoint identifiers and P-256 public points. Server
readback verifies both first assertions against the same current grant,
device authority and active route. Only the POLICY assertion is portable.
It expires by the earliest original command, grant, device authority and
signed policy deadline. The exact deadline is exclusive.

## Android execution boundary

Android already dispatches a local manual check through
`ControlProvider.routes-check`, `TunnelService.checkRoutes`,
`RouteSnapshot.resolveManualCheck` and `RouteSnapshot.request` to the
same-UID `EngineHostService.checkRoutes` and native `routeRunner.start`.
The native `routeRunner.runPlan` evaluates the configured concrete path
and v2 gates with the existing per-probe, profile and batch budgets.
The ordinary completion updates shared route observations and can feed VPN
phase and failover. The current `routes-cancel` cancels that shared batch.

Runtime integration requires a one-shot diagnostic request ID and a
foreground owner. After separate local consent, resolve the same profile
against the current locally verified active policy and ensure the existing
engine owns that config. Reuse its idle, bounded probe slot and evaluator.
Correlate the result and cancel exclusively by that request ID, under the
same session, intent generation, activation, config hash, network epoch and
lease. Keep its completion separate from health, negative history, failover
and activation gates. Owner loss, Stop, a change of scope or expiry must
close the operation. Off, busy and unavailable states can return a closed
diagnostic outcome without launching a VPN or trying a fallback route.

## Result

The result source accepts a closed plan outcome and one to four finite
check outcomes and codes in the signed profile's declared order. The
server gets the count from that exact active profile. It verifies the
original approval and permit, command digest and hash of the first compact
permit. The result carries no route or leaf names, target, timing, network
metadata, request-local engine identifier or arbitrary error details. A
verified result is a device observation and must stay separate from route
health, the selector, policy activation and general telemetry.

Control Plane admission and first-assertion persistence, grant installation,
delivery, Android foreground ownership and separate consent to submit a coarse
result, retention and audit require runtime integration and hosted evidence.
The source here implements the reference, signature and result checks.

## Device transport contract

[OpenAPI](../contracts/v1/support-assigned-route-diagnostic-device-openapi.json) defines the scoped routes and their closed documents.

The foreground device offer is a body-bound DPoP POST to
`/v1/device/support-route-diagnostic/offer`. The request contains an empty
JSON object, capped at 1,024 bytes. The server resolves the device from the
existing opaque session. A deliverable response is one closed
`{ "command": ..., "permit": ... }` object, capped at 4,096 bytes. The
compact permit carries the first POLICY assertion. The response exposes
neither the CONFIG assertion nor protected authority records. An authenticated
poll with no eligible offer returns 204 and an empty body.

After separate local confirmation, a body-bound DPoP POST to
`/v1/device/support-route-diagnostic/result` can send one closed result capped
at 1,024 bytes. A successful response is a receipt with exactly
`schemaVersion`, `action`, `commandId`, `requestHash`, `resultHash` and
`acceptedAtMs`. `resultHash` is the unpadded base64url SHA-256 of the exact
accepted result request body. Matching the receipt requires the current
verified permit and the exact signed profile size. An explicit retry under
current authority can return the first receipt for the same bytes. A changed
body conflicts, and a failed response never proves the observation was
accepted.

Enrollment API uses the existing device session transaction and verifies the
current bound activation record before returning a permit or accepting a
result. Signed issuance and transaction-scoped authority are checked again for
the route referenced by that permit. No pending offer exposes an approval or
publisher state. Success also requires a final backend fence after commit.
The adapter remains disabled until its explicit restricted installation.
The original HTTP fixture exercises actual device DPoP and activation rows with
a bounded synthetic command store. The separate [restricted DEVICE backend](support-route-diagnostic-device-runtime.md)
joins the actual admission/CONFIG/POLICY producers to immutable delivery/result
storage and fresh postcommit authority checks. Its named hosted PostgreSQL gates
are separate from production startup and foreground-device acceptance.

### Private activation verification channel

CONFIG and POLICY can use the same private enrollment-owned activation
verifier through a dedicated TLS 1.3 listener. The listener requires a verified
client certificate and an exact leaf public-key pin. Each client requires the
server CA, hostname and leaf public-key pin. The clients send an explicit v1
request containing the command and exact activation evidence. The response
contains only a bounded cutoff. Both ends enforce the original authority
deadline and the transaction caller revalidates its ordinary epoch and
commit-time authority.

The endpoint uses a dedicated private listener, a distinct certificate per
service role and a private CA. It applies four concurrent verifier slots, a
4 KiB message ceiling and bounded I/O. Clock failure, stale evidence, TLS
failure, invalid or mismatched proof and capacity exhaustion fail closed. The
channel cannot write, issue a permit or return publication contents. It is
independent of the public enrollment and browser API route tables.

GitHub Actions requires four exact loopback mTLS results covering successful
proof reconstruction, wrong and missing pins, strict request framing, and
invalid or stale authority. The PostgreSQL matrix also requires the real
restricted CONFIG and POLICY workers to verify the sealed publication through
this channel with distinct client identities.

CONFIG and POLICY workers register the restricted step only when both
`SYN443_SUPPORT_ROUTE_DIAGNOSTIC_EPOCH_FILE` and
`SYN443_SUPPORT_ROUTE_DIAGNOSTIC_ACTIVATION_CLIENT_FILE` are present. Each
worker receives its own owner-only JSON with `origin`, `caFile`,
`certificateFile`, `keyFile` and the canonical base64url SHA-256 SPKI
`serverPin`. All file paths are absolute. The TLS client is prepared without
connecting. The existing SQL privilege checks run before scheduling, and
POLICY requires the independent external CONFIG signer. A missing pair
fails startup. The ordinary queues keep their original behavior when both
settings are absent.

Pilot activation requires the explicit restricted owner upgrade, properly
paired private runtime credentials and release acceptance.

### Control console boundary

The BFF accepts one canonical, validated assigned-route request through the
existing Control action path when the deployment sets
`controlSupportRouteDiagnostic` and configures Control step-up assurance.
The browser request carries the exact assigned profile reference. The BFF
preserves the original body in its Control DPoP proof and preserves the
standard assurance challenge from Control. The action is unavailable by
default. The Control role still checks exact per-device authorization and
the active signed profile.

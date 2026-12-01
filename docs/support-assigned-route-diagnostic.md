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
runtime and legacy failover configurations fail closed. The verifier returns
only the signed policy's offline cutoff. A later command permit must expire
by that cutoff and the original command, caller and device authority windows.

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

Future Control Plane admission, device-bound command signing, delivery,
Android ownership and request-specific cancellation, separate consent to
submit a coarse result, retention and audit require their own runtime and
hosted evidence. The current contract and resolver cover the reference check.

# Assigned diagnostic profile options - backend source

This optional read supplies exact references for the separate
[Control device-page picker](assigned-route-profile-picker.md). The backend itself
adds no UI, command, probe, key, grant, deployment or device action.
The existing `IssuedSettings`, default device response, signed policy wire and
CONFIG/POLICY admission remain unchanged. Hosted Go and PostgreSQL execution
is still required; this source does not close LOG-07 or full support acceptance.

## Exact signed source

After successful ordinary `policy.Sign`, the publisher uses its existing public
key to independently verify that same recipient-bound JWS. A pure
`supportdiagnostic.ProjectSignedRouteOptions` validates the actual issued engine
and its concrete check paths, applying the existing restrictions on adaptive,
failover, variable and legacy unnamed checks. Eligible named v2 profiles become
only `{routeRef,checkCount}`. No leaf target, address, header, expected exit IP,
source credential, envelope or engine JSON is returned in this projection.

Each reference contains the signed policy revision and `Payload.ContentHash`,
plus exact outbound/profile identifiers and profile revision. Neither the
desired configuration hash nor the ciphertext/envelope hash is substituted.
At most16 eligible options with1-4 leaves are retained. The closed stored
snapshot also binds the original recipient/key, not-before and offline cutoff
and is capped at8192 UTF-8 bytes. Unsupported policy shapes omit the optional
snapshot rather than changing ordinary publication.

The existing publication transaction writes the snapshot as the sibling
`publication_view.routeDiagnosticOptions`, alongside the settings and ciphertext
hash. There is no schema/grant change. Its existing immutability trigger forbids
backfilling an old revision; old publications stay unavailable until an ordinary
new signed issuance. No automatic publication or legacy fallback is added.

## Explicit inventory opt-in

`configuration.inventory.get` may include exactly
`"includeRouteDiagnosticOptions":true`. False, null, strings, numbers and unknown
fields fail closed. The configured route support backend must be present. The
ordinary administrative authentication/DPoP and inventory/per-layer read ACLs
still apply, plus an unexpired exact `support.route-diagnostic.request` grant
for that actor and device. A wildcard alone cannot substitute. The actual
restricted CONTROL role is required, and the request grant is locked and
rechecked before commit with the original account/device lock order.

The SQL read bounds snapshot bytes before transfer and accepts the projection
only when its stored ciphertext hash still matches the current publication.
The recipient/key and issued revision must match; the latest report must name
that same active revision, have committed/degraded outcome, and be timely and
unexpired. Pending, historical, rolled-back, missing, foreign or expired
snapshots yield no selectable options. A newer desired configuration is not
confused with a new issued policy. Historical reads do not opt into this view.

The optional `routeDiagnosticOptions` response has closed `schemaVersion`,
`state`, `observedAtMs`, optional `validUntilMs`, `eligibleCount`, `complete` and
`options`. Its field is capped at4096 UTF-8 bytes, independently of the existing
device-card response bound. A bounded prefix has `state:"bounded"`,
`complete:false` and the full eligible count; it never silently claims every
profile was returned. `state:"unavailable"` carries an empty array and
`complete:false`. The companion picker must show that limitation. An available list
contains all eligible profiles, rather than every network node or legacy check.

The original bound is the minimum of account, principal, exact request grant
and publication lease. Reads do not renew it. The list is a publication-bound
advisory hint, not current epoch/floor authority, a permit or successful traffic
observation. An eventual explicit command must pass the existing fresh MFA,
independent crypto/current authority, exact reference and commit checks. This
read never calls the operator backend or the engine. Existing LayerStore rights
and its ciphertext-hash inventory query remain as before; no Enrollment key or
additional raw SQL capability is introduced.

## Hosted evidence required

`tools/check_route_options_evidence.py` requires five exact core roots and
three actual-role PostgreSQL roots in the existing streams, plus five negative
checker tests. They cover authentic signed v2 projection, foreign/expired or
unsupported sources, closed stored recipient/reference shapes, explicit bounded
prefix completeness, redaction/lease, real publication and authenticated device
activation, opt-in/default-wire preservation, exact independent ACLs, stale or
rolled-back activation and foreign roles. The read fixture's operator fails if
called, so a metadata lookup cannot become a command or probe. The separate
picker has mandatory source-pending browser/MFA gates; live enablement and
physical route tests remain separate work.

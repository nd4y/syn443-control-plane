# Assigned diagnostic profile picker - source pending browser acceptance

The existing PatternFly device card offers a separate assigned-route diagnostic
panel only when the authenticated session explicitly supplies
`supportRouteDiagnosticActions:true`. Opening a card or this panel starts no
read, command, probe or retry. The operator explicitly loads eligible profiles,
selects one, selects a request lifetime and confirms a separate request button.
The phone still needs its independent foreground consent before any diagnostic.

## Exact selection and current context

The explicit `configuration.inventory.get` read adds only
`includeRouteDiagnosticOptions:true`. It consumes the optional
[verified backend projection](assigned-route-profile-options.md); it does not
assemble internal references from configuration, accept manual hashes or infer
that a node is healthy. Each choice shows an ordinal and the number of assigned
checks. Targets, credentials, internal profile IDs and hashes are not rendered.
The request copies every value of that exact selected `routeRef`; canonical key
ordering changes no value. The fixed request action and closed TTL selection use
the existing authenticated CSRF/DPoP BFF and ordinary server admission.

Available, bounded and unavailable projections have separate fixed text. A
bounded prefix states the shown and eligible counts and explicitly says it is
not the entire list. An unavailable or malformed projection has no selectable
fallback. References must match the selected device and its current issued and
reported active revision. Closed reference shapes, counts, identifiers, shared
content hash and the4096-byte projection bound are checked before rendering.

Every async read and submission owns the exact selected card object, inventory
and session epochs, current panel, visible document and original projection.
Refreshing explicitly aborts the previous read; late bodies and cross-device
receipts cannot restore old state. Switching device/section, closing the panel,
page navigation and session loss clear all references, consent and receipts.
Ordinary tab hiding also clears the state. There is no browser storage, logging,
background polling, automatic refresh or network retry.

The local advisory cache expires at the earlier of its original server cutoff
and three minutes measured from the start of the read using monotonic and wall
elapsed time. A longer valid server lease is accepted without extending this
local cache. Expiry invalidates choices and any pending work; another explicit
read is required. This UI hint never substitutes for server authority or a permit.

## Explicit verified step-up and outcome

Only the existing exact server MFA challenge retains a frozen, immutable request
body and request ID. The existing Keycloak flow validates the destination and
`prompt=login`, `max_age=0` and same-origin callback. A tab switch for this
already-rejected MFA request may retain only that request and its original view
in memory, under the unchanged expiry timer; it cannot transmit while hidden.
Navigation, device/session change and lease expiry still erase it. Checking the
fresh session sends no command automatically: a separate explicit retry button
submits the exact original bytes. No other error enables that retry.

A lost, malformed, foreign or conflicting reply is not displayed as success.
The UI explains that the outcome is unconfirmed and will not repeat it. The
closed correlated metadata shows only requested/completed/canceled status,
command ID and expiry. Requested means consent is still needed; completed does
not imply that a result was fetched or the route is healthy. Result transport,
readback and deployment remain separate work.

## Required hosted evidence

`web-tests/control-support-route-diagnostic.spec.js` adds eight mandatory browser
outcomes enforced independently by `tools/check_assigned_route_picker.py` and
the existing whole web report gate. They cover capability-off, exact backend
selection and explicit keyboard submission on a390px viewport, unavailable and
bounded prefixes, aborted/late reads, device changes during read and submission,
explicit same-byte verified MFA retry, navigation/session erasure, malformed
references, local expiry and no retry after an unknown network outcome. The MFA
fixture follows the real popup URL validation and separately dispatches a
deterministic DOM visibility event; it does not claim OS/window-manager proof.
Five negative checker tests reject missing, duplicated, failed, skipped,
substituted and aggregate-only evidence and weakened source ownership guards.
All prior browser requirements remain additive.

Source syntax, Python meta-tests and privacy checks are local lightweight checks.
A browser pass must come from exact GitHub Actions raw JUnit evidence. No local
browser execution, build, real service, handset, network mutation, grant change
or route probe is part of this source slice. LOG-07 remains partial until the
joined deployment/consent/result and physical acceptance boundaries are proved.

## Separate retained-result reader

The companion [result console](assigned-route-result-console.md) uses only this
picker's confirmed command reference. Its in-memory receipt has a separate
lifetime from profile choices; result delivery is authorized independently by
the dedicated BFF. The admission picker still never dispatches a result action
through its generic action path or retries an unknown network outcome.

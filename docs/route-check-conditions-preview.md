# Definition conditions preview

This is a scoped CHK-12 source addition. It explains an existing v2 route-check
definition before Apply. It does not run checks, observe availability, evaluate
measurements, save a draft or publish a policy. Existing sequence, all, any,
quorum and advanced JSON editing remain available.

An administrator explicitly selects **Предпросмотр условий** in the existing
PatternFly profile editor. The preview describes mandatory gates first, followed
by ordered stages and nested all/any/quorum conditions. Leaf numbers refer to a
local legend of fixed method labels, ordered by canonical leaf ID. Neither the
reply nor the visible explanation contains targets or identifiers. The current
profile text and local plan remain unchanged. Apply remains a separate action
through the original valid-only endpoint.

`POST /control/route-check-profile/conditions` accepts the same strict v2 Profile
and 24000-byte request bound as `/control/route-check-profile`. Both use the
existing console session, scope, CSRF, Origin, admission and authentication refresh
path. The old endpoint still returns exactly `{"valid":true}`. Preview itself
makes no upstream profile, provider, runtime or target request; ordinary verified
Keycloak session refresh retains its existing behavior.
The new route clears its submitted raw buffer on return through the existing
defer, including partial-read and oversize failure paths; it does not retain
submitted endpoint bytes.

The new [closed response](../contracts/v1/route-check-conditions-preview.schema.json)
contains only schema version, SHA-256 of the exact submitted UTF-8 bytes, leaf
count, gate ordinals and stage conditions. It is limited to 1024 bytes including
the JSON newline. Each validated leaf occurs once across gates and conditions;
ordinals follow canonical lexical leaf ID order. Stages retain their declared
order, nested nodes retain child order, and `required` preserves each threshold.
The existing validator supplies the four-leaf, seven-node and depth-four limits.
This is a definition projection, not a permission or signed policy.

The browser binds the reply to those exact bytes, editor, selected route, draft
recipient, session and navigation context. Editing, cancellation, navigation,
foreground loss or logout clears the preview and aborts its read. Final checks
also discard late replies. No retry, background read or storage is added.
Pending preview remains keyboard focusable with `aria-disabled`; the next
control cancels it. Success and errors preserve focus and input. The bounded
stream reader rejects mismatched, open or oversized summaries before rendering.
The existing Apply button has no trailing margin, so its full-width box fits the
320px editor. Hosted counterfactual geometry identified that exact margin;
native select and fieldset sizing remain unchanged. The original strict overflow
assertion and failure-only, restored-style fixture diagnostics remain in place.

GitHub Actions must execute three exact Go roots and three exact browser roots
from `check_route_conditions_preview.py`, in addition to every existing gate.
The browser cases cover nested explanation without Apply, late edited/foreign/
session replies, phone layout, keyboard cancellation and malformed/oversized
responses. Go cases cover canonical ordinals, every operator, exact raw hash,
mandatory gates, strict invalid definitions, existing authorization and no
upstream action with a fresh session. Four lightweight checker tests reject
missing, skipped, duplicated, failed and foreign evidence. No compiled tests or
browser runs are performed locally.

CHK-12 remains partial: this preview does not add conditional/fallback plans,
reusable assignment, a full traffic-rule editor, network observations or Android
end-to-end acceptance. Source checks do not establish hosted browser behavior.

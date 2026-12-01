# Support command to suggest reconnecting

This ARC-01 slice defines the data contract, signing and Control API admission
for `runtime.reconnect.suggest.v1` under LOG-07. The optional admission backend
requires explicit server integration. The enrolled device offer and result
are described in the [device OpenAPI](../contracts/v1/support-reconnect-openapi.json).
The status command uses its [separate contract](support-status-command.md).

## User action

The device can display a fixed localized suggestion during an explicit,
foreground support interaction. The operator cannot supply display text,
settings, a route, a target, an endpoint or an executable instruction. The
target device in the request identifies the recipient only. Acknowledge and
Dismiss each produce one closed response. Acknowledge may open the existing
VPN controls as a local UI action after the user chooses it. Any future VPN
operation still needs its own user input and normal local admission.

Receiving, acknowledging, dismissing, losing or expiring the suggestion leaves
the VPN intent, generation, policy, network and engines untouched. In
particular, a suggestion displayed while the VPN is off carries no permission
to start it. Passive screen dismissal, process death, session change, local
Stop or loss of the foreground owner's lifetime invalidates that interaction
without a background action or late response. Display requires a fresh
permit, the original recipient key and trusted time. The client must discard
the interaction if it cannot bound its remaining lifetime.

## Data and grants

The v1 control action `support.reconnect.suggest` uses exact-body DPoP, fresh MFA
and the exact-device action grant. The handler seals the original receipt for
independent verification and writes its audit in the same transaction. The
response contains the command identity, state and original deadline. Delivery
and the user's acknowledgement or dismissal use their own typed boundaries.

The [JSON Schema](../contracts/v1/support-reconnect.schema.json) defines six
closed objects. The [synthetic vectors](../contracts/v1/support-reconnect-vectors.json)
pin the canonical hashes. Documents are limited to 1,024 bytes. Each defined
field is required and non-null. Decoders reject duplicate, case-changed or
unknown names, non-integer numeric encodings and trailing values. Digests
are canonical unpadded base64url SHA-256. Hashes of command and response
objects use ASCII key order, integral decimal values and no insignificant
whitespace or final newline.

| Object | Bound data |
| --- | --- |
| Request | Schema version 1, fixed action, exact target device, integer TTL in 60–900 seconds. |
| Immutable command | Request scope with a server-generated ID, device key thumbprint, opaque device authorization binding, positive security epoch and revocation floor, original request time and expiry. The difference must equal the requested TTL in milliseconds. |
| Private CONFIG approval | Separate audience, command ID and exact canonical command hash, opaque originally authenticated requester digest and exact positive grant incarnation, approved time and bounded expiry. |
| POLICY device permit | Separate audience and reconnect scope, command ID/hash, exact device/key/authorization binding/epoch/floor, original request time, permit issue time and bounded expiry. It carries no operator identity or grant incarnation. |
| Response | Schema version 1, fixed action, command ID, exact canonical command hash, SHA-256 of the original compact permit bytes, and disposition `acknowledged` or `dismissed`. |
| Receipt | Schema version 1, fixed action, command ID/hash, closed state, canonical response hash, and original server acceptance time. A requested receipt has an empty response hash and zero acceptance time. |

The four reserved operator actions require the exact current device-scoped
grants `support.reconnect.suggest`, `support.reconnect.get`,
`support.reconnect.cancel` and `support.reconnect.result.read`,
respectively. No other existing action grant implies any of these grants.
Future request and cancellation operations require fresh MFA. Readback
requires both current original-request authority and the current reader's
separate action grant. All admitted actions, permit deliveries and first
responses need purpose-specific audit events with bounded closed facts. The
operator metadata projection must omit response details, permit bytes, key
binding, authority internals and the private approval. Result readback may
show only the original response disposition and acceptance time.

## Signature, lifetime and use

The protected header has only `alg=ES256`, an existing trusted ASCII `kid`
of 1–64 characters and the exact purpose-specific `typ`. Compact JWS is
limited to 2,048 bytes. The CONFIG approval uses
`typ=syn443-support-reconnect-approval+jws` and
`audience=syn443-support-reconnect-publisher`. The POLICY permit uses
`typ=syn443-support-reconnect+jws`, `audience=syn443-support-reconnect`
and `scope=runtime.reconnect.suggest.v1`. CONFIG and POLICY verification
use their independently configured trust roots and the exact canonical
payload/signature. The two signatures and the existing status signatures
are non-interchangeable, even when command IDs, recipient or signing keys
coincide.

Future CONFIG admission must verify the exact authenticated body,
requester, MFA and original device grant before approval. POLICY verifies
that approval and the current original grant incarnation, exact device/key,
opaque device authorization binding, trusted external epoch and current
revocation floor before issuance. Deadline extension, restore to an older
epoch/floor, a different requester or grant incarnation and device key
substitution all fail closed. The command retains its original times.
The approval can be at most 180 seconds old at issuance and expires no
later than the command and current requester permission. The permit
cannot precede approval and expires no later than the approval, command
and live authority. At each safety boundary the deadline is exclusive.

Delivery and first settlement need the same live identity and original
request authority under the caller's transaction and the ordinary
method/URI/body-bound, current device session and DPoP admission. The
backend must recheck original approval provenance and current exact
grant via `ValidateReconnectOriginalOperator` or equivalent locked
authority logic, alongside the permit and result checks. Cancellation and
expiry fence pending operations before effects. Android can verify the
device ID, key, trusted roots and time. The backend alone revalidates
current server-side grant incarnation, epoch and floor. No assigned VPN
policy or active engine is required.

| Prior receipt | Event | Rule |
| --- | --- | --- |
| Requested | First valid response | Stores that response's canonical hash and trusted server acceptance time once. |
| Acknowledged or dismissed | Same authenticated response within the original permit and authority window | Returns the original receipt unchanged. |
| Acknowledged or dismissed | Different response | Conflicts. |
| Any | Expired permit, cancellation, authority change or invalid scope | No new settlement or replay. |

An authenticated, exact retry must also retain its ordinary transport
request binding. Canonical form alone does not establish transport replay
or operator authorization. A late response cannot create or extend a
command. A future separately authorized retention/readback path may read
an old receipt without renewing it. A receipt proves a response to a
suggestion only. Signature, transactional storage, transport, UI and
deployment acceptance are separate from these data validators.

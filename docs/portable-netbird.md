# Portable managed NetBird configuration

The existing approved layer/preview/publication workflow can now describe one
managed NetBird node as `graph.netbird`. Its closed fields are `tag`, `overlayId`,
`resourceId`, `networkId`, `identityEpoch`, `managementUrl`, optional `hostname`,
`mode`, optional `directIceTimeoutSeconds`, `detour`, `restrictedDetour`
and `directReturnIPv4`. Canonical HTTPS management origins and stable
identity identifiers are required. The portable document contains no setup key,
provider token, SDK path, namespace, enrollment reference or forced-relay setting.

`mode: direct` uses physical networking. The SDK prefers peer-to-peer connections
and may use a relay when a direct peer path is unavailable. This underlay mode
does not claim that every peer currently has a P2P connection. `mode: vless`
requires an explicit graph detour. Every selectable branch must end in VLESS;
direct, HTTP, SOCKS, SSH, cyclic and missing branches are rejected before signing.
There is no automatic switch from an assigned VLESS underlay to physical access.
The current VLESS adapter carries relay traffic through that underlay and blocks
physical ICE/UDP sockets. P2P preference belongs to the normal direct mode; the
emergency VLESS path must not claim a direct peer connection or bypass its proxy.

The node can be a final/route target or an initial hop to a proxy inside the home
network. Its explicit VLESS detour provides the emergency ingress. Expanding the
same managed node as a later generic chain hop is rejected: compilation must not
clone its SDK identity. One managed node, four physical hops, sixteen dependency
levels, sixty-four emitted nodes and the existing byte limits remain enforced.

`network.dnsServers` accepts `transport: netbird` with an `outbound` naming the
actual NetBird node. Address, port, TLS name and DoH path must be absent. Ordered
DNS rules can route only the assigned internal suffixes through this server;
the ordinary final resolver remains explicit. A selector or a non-NetBird node
cannot impersonate the internal resolver. The native NetBird resolver propagates
errors rather than silently resolving the internal name through a public DNS.

The publisher still checks the independent approved layers, live recipient and
source fences. The device must advertise `overlay.credentials.v1`. A managed
configuration also requires a configured independent overlay broker. The broker
checks the actual resource/account/network/group grant and replaces its own
addressed reference atomically with policy publication. Changing direct/VLESS
transport does not change the overlay/resource/network/epoch identity. Neither a
portable field nor a successful preview enrolls a peer or authorizes a resource.

GitHub Actions runs direct/VLESS and source-chain compilation, closed decoding,
identity/hop/cycle/fail-closed checks and real role-restricted PostgreSQL signed
publication, missing-broker retention and reference-continuity tests. These tests
also require the credential module at the approved-layer boundary and retain the
shorter source-freshness deadline and final source fence for mixed configurations.
They
do not prove external provider availability or physical Android acceptance of
this exact compiled publication. Full application settings, four-context client
selection, templates for future devices and remaining mobile administration are
still required M2/M3 work. Current component acceptance is pending its exact CI.


## Inspect an issued overlay

Open the device card and expand the issued policy. Select the NetBird outbound
to see its declared direct transport or VLESS entry in dialing order. Managed
policies also display the assigned overlay, resource and network IDs. An older
saved projection can lack these fields; the card reports the missing detail.
Endpoints, peer addresses, setup references and SDK state stay out of the
inventory. Current management connectivity, P2P and relay state come from
the Android peer report.

## Explicit permission to check a return to Direct

A direct node can name a `restrictedDetour` when the policy enables
cellular detection and the device can negotiate `netbird.restricted.v1`.
The graph must provide a VLESS exit on every selectable branch.
The optional `directReturnIPv4` field is a separate permission for one
public IPv4 destination. Omitting it keeps direct return probes disabled.
An empty value, null, alias, misplaced field or fixed VLESS assignment
fails validation.

The target is paired with the same node's canonical HTTPS management
origin. Use a lower-case DNS hostname with at least two labels and the
implicit port 443. The address must be a public IPv4 literal from the
same address ranges accepted for cellular detection. A change to the
address requires a new signed configuration.

The NetBird path editor operates on a device draft. Select direct with a
VLESS reserve only for an existing identity. Add the adaptive mobile
network checks first. Choose an exit and enter the approved public IPv4
address for the management origin. The editor writes direct mode,
`restrictedDetour` and `directReturnIPv4`. It makes no probe, account change
or publication. The server still verifies the selected TCP path, VLESS
exit on each branch, device capabilities and exact signed assignment.

Existing signed configurations without an address remain readable. The
editor does not infer an address from DNS. Saving a new reserve in the form
requires the operator to supply the address. Switching to direct only or
fixed VLESS removes both reserve fields. Remove the reserve before
removing the mobile network checks.

To stage only the route for an assigned device, save the personal plan
against its current revision and hash. Use the NetBird transfer in the
publication view. It requires a single device layer with complete
`/graph`, `/network` and `/adaptive` entries and no local override.
The detector, peer identity, exit definitions and all other graph fields
must match. The transfer increments only this layer's revision, preserves
the approval deadline and opens an unsaved proposal. Review, save,
preview and publication remain separate operations. For inherited or
partial settings, review the affected layers in the layer editor.

The Android runtime may pause an enrolled peer before it selects a path.
Only the local process can supply the pause flag and identity evidence.
The server rejects `hold_for_path` and `hold_identity_evidence` as keys,
including aliases, inside active profiles and transport headers. A literal
value containing the same text is harmless. Neither field belongs in a
signed document or a subscription exported to another device.

The compiler emits `direct_return_ipv4` on that managed outbound. It
grants no permission for DNS, relay, signal, peer traffic or other
management endpoints. A future check must authenticate the original
hostname and bind the socket to the selected physical network. The
controller removes the permission before passing either configuration
to the SDK. Accepting the document does not advertise a capability,
start a network check or change the selected transport.

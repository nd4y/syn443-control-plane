# Managed adaptive TCP publication

The optional `NetworkPlan.adaptive` contains only canonical base64url graph
metadata, canonical source/profile bindings and group-to-outbound tags. The
publisher resolves these references using the actual addressed device, owner,
key and mode. A shared grant cannot enable `route.adaptive-tcp.v1`.

The dedicated selection lane permits the union of500 adaptive and32 ordinary
profiles. The ordinary selection limit remains64. Source availability, immutable
snapshot identity, expiry and revocation are rechecked under the existing final
SQL locks. Preview dependency fingerprints include the compiled algorithm as
well as engine/activation hashes, capabilities and source dependencies.

Compilation emits the closed `adaptive_routes` wire described by
[`adaptive-runtime.schema.json`](../contracts/v1/adaptive-runtime.schema.json).
It contains normalized protected credentials and must never enter inventory,
logs or public test evidence. The independently addressed publisher revalidates
the compiled wire before signing, including outputs from a substituted authority.
The ordinary inventory projects only explicitly allowed outbound fields.

This format requires key-bound schema2 configure policies, health checks,
`route.decision.v1`, `route.adaptive-tcp.v1` and compiled algorithm
`m4-graph-tcp-v1`. Public groups require a matching fresh HTTPS country predicate;
`PUBLIC` metadata is eligibility for RU/NON_RU, never observed exit authority or
eligibility for INTERNAL. Internal groups use their own reachability predicates.

Bounds:196608 UTF-8 wire bytes,262144 assigned-engine bytes,500 normalized
profiles,64KiB per profile,16 managed TCP groups, four hops,32768 shared decoded
tokens and depth16. Large graph/catalogue documents use dedicated decoders;
ordinary identity/object/array guards remain unchanged.

Managed TCP prefixes may participate in supported ordinary chains. The current
format rejects URLTest/legacy failover coexistence, UDP/ICMP managed groups and
NetBird SDK underlays that depend on a managed group, including hidden VLESS
prefixes. Direct NetBird remains compatible. These exclusions are explicit;
source acceptance does not establish full four-mode runtime or physical routing
acceptance. Those require the matching Android runtime and device verification.

Actions requires27 new core, six real provisioning PostgreSQL and two real
catalogue PostgreSQL outcomes, bound to exact packages and starts/completions.
All earlier race, schema, privacy, browser and coverage gates remain mandatory.
No private device/provider configuration is used in public fixtures.

## Administrative issuer boundary

The owner-only `SYN443_CONFIGURATION_CONFIG.issuer` pins the administrative OIDC
issuer. It may differ from the enrollment worker's device issuer, for example
when client devices and administrators use separate realms. The publisher uses
only this explicit control issuer with the unchanged control audience, pinned
clients, signed scope, DPoP and strong-authentication requirements. It never
falls back to device tokens. Production discovery uses verified HTTPS; the
device grant/issuer and control-API consistency checks remain independent.

The new source tests exercise real TLS discovery and signed tokens whose realms
share a key, kid and subject, plus normal SQL preview/publication and a renewed
key-bound device policy without changing enrollment identity. These additions
require exact-head Actions results; they do not establish live pilot acceptance.

## Home Wi-Fi verification

In the adaptive network draft, open **Проверка домашнего Wi-Fi** and enter
the private IPv4 or ULA IPv6 address, TLS port, DNS name from the certificate,
and the base64url SHA-256 digest of its public key (DER SubjectPublicKeyInfo,
without padding). Choose a service reachable only on the intended home Wi-Fi.
Use **Записать узел в черновик**, review the resulting plan, and save and publish
it through the usual device policy flow. **Удалить узел из черновика** prepares
its removal through the same flow. The field group is available on phone and
desktop. It edits only `network.homeProof`.

The addressed device must advertise `network.home-proof.v1`. Its capability
update must be approved before the publisher can sign this setting. Until
then the device can fetch its previous policy while its lease is valid. The
publisher validates the endpoint again and binds the issued bytes to the same
device key. The handset
binds the probe to the current validated physical Wi-Fi and verifies both the
certificate chain and key pin before selecting home-only routes. A certificate
renewal with a different public key requires updating and publishing the pin.

## Assigned network mode

An adaptive plan can carry `network.modeSelection`. In the web console open a
device draft and choose the preferred mode, which modes its user may select,
and the maximum duration in minutes. An empty list and a limit of zero disable
manual changes. The preference may be AUTO or a specific network mode. Each
permission applies only to its physical transport. HOME_WIFI additionally
requires the assigned home TLS check. A draft can grant between one minute and
one day per selection. Editing the fields updates the draft locally. Publication
uses the ordinary review and approval flow.

The publisher requires independent enrollment capability `network.mode-selection.v1`
and emits the closed `network_mode` object in a key-bound adaptive policy. A
device without this capability retains its previous policy. Android enforcement
and pilot acceptance are tracked separately in the device register.

## Automatic cellular mode detection

MODE-01 remains open. Android currently identifies the selected Android
`Network` as cellular, and an authorized policy or user can select the
restricted-cellular mode. The physical transport describes the current link.
A failed proxy check reports the outcome for that proxy path only.

The detector needs a separate signed authorization for a finite set of
public HTTPS checks. The plan specifies the TLS identity, numeric public
address, expected result, and how each endpoint contributes evidence.
Endpoint roles include a reachable control and independent comparison
targets. A plan can use organization-operated endpoints. The first runtime
should bind its sockets to the selected physical `Network`, verify TLS and
reject redirects. It uses the configured addresses directly. An empty or
expired authorization schedules zero detector traffic.

The publisher accepts `network.cellularDetection` with one `control`
endpoint and two distinct `comparisons`. Each endpoint declares `address`,
`hostname`, `port` and `path` and can also declare `spkiSha256`. Expected
status is HTTP 204. These settings compile to `cellular_detection` and a
`network.cellular-detection.v1` requirement in the signed policy. The device
must already have the approved capability. Policy reads additionally require
`X-SYN443-Accept-Cellular-Detection: 1` for marked policies. Normal policy
reads stay available to older clients with a compatible assignment.

Only after authenticating the device and verifying its current key-bound
policy, a detector or exact-body policy read returns one
`X-SYN443-Device-Capability-Schema` value. A single
`X-SYN443-Accept-HTTPS-Body: 1` selects `19/16`. All other readers receive
`18/15`. The hint accompanies marked successful
reads and the existing `client_capability_required` denial for a missing or
invalid read marker. The two numbers describe this API generation's maximum
capability count and approved-history revision. They do not describe the
device's row, grant approval, or authorize a classic client rollout. Classic
and XMUX-only policies, bad authentication, unverified or expired policies,
pending publication and unrelated failures omit this hint. The response
body, signed publication, `Date`, `ETag` and `no-store` behavior stay intact.
The hint supports a separate authenticated recovery flow; this read cannot
perform enrollment, change capabilities, publish or enable detector traffic.

Restricted access requires repeated completed observations of a working
control and failures at independent comparison targets in the same network
context. A single failure, a common DNS error, a captive portal, an exhausted
budget, a canceled batch, or a control failure leaves the evidence
inconclusive. Independent fresh success can restore the normal mode. Apply
hysteresis and an expiry so that a partial outage does not repeatedly change
the active route. Preserve the existing order of user choice, administrator
preference and automatic mode. Classification informs route eligibility.
The selected route still needs its own appropriate checks to report Online.

Admit the detector on a selected cellular network with a usable address
and route and no captive portal. This allows the assigned checks to run
when Android's internet validation is pending or unavailable. Run the
detector through the existing probe admission budget. While a worker
finishes cancellation, it still occupies its slot. Check the
authorized policy and its lease, VPN intent, selected network and epoch,
physical path continuity, and engine owner at dispatch and result delivery.
Invalidate previous evidence when any of those facts changes. Limit the
native decision to the evidence expiry and current policy lease. Replacing
or expiring a decision uses the existing native owner retirement fence.

Deliver the authorization only to clients that have specifically approved
the detector capability. The existing closed `network_mode` selection
object stays readable by older clients. A new capability needs coordinated
publisher and Android support, an additive capability registry, and an
installed old-to-new-to-old check that preserves the device key and signed
classic policies. Use synthetic Actions cases to check no traffic without
authorization, the bound TLS path on a cellular network without Android
validation, ambiguous failures, expiry, Stop and network changes, and
manual or assigned mode precedence. Accept the detector
on physical cellular networks with both ordinary and restricted access.

The availability registry can hold up to eighteen capabilities and fifteen
approved revisions. A signed policy can require up to sixteen capabilities.
A rollback login from a seventeen-capability app requires
the exact prior approved declaration without the detector. A rollback login
from a sixteen-capability app additionally omits XMUX and proves the actual
previous approval, either directly or through an approved seventeen-
capability predecessor. The approved head stays current. A rollback also
requires a compatible signed policy to have finished activation.

## Probe pacing and recovery reserve

Routine work reserves starts for recovery. The current budget allows at most
six routine starts per rolling minute and 96 per rolling hour. Including
recovery, the maximum is eight per minute and 128 per hour. Maintenance
starts at a one-minute interval for one group and increases as groups share
the budget. Duplicate or stale passive hints cannot start another probe or
mark a path ready.

The protected Android matrix exercises 16 groups over two hours of simulated
time. Regular checks keep running and the reserved budget remains available
for recovery. All three API reports also cover the rejection of stale hints.
Device battery and radio wakeups, natural idle, and policy-configurable
pacing controls still need separate verification.
See the [Android reports](https://github.com/nd4y/syn443-android/actions/runs/45143061923).

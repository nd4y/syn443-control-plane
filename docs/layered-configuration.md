# Declarative configuration layers

## Original approval request queue (acceptance pending)

The API-side ConfigurationControl component preserves each original administrative
JWT, DPoP proof, exact operation body and server acceptance time in an encrypted,
immutable SQL request. It checks the separate administrative scope, fresh MFA,
body/key/token/origin binding and live object ACL. Lost replies reuse the same
operation and receipt. A changed body conflicts; bounded pending/receipt quotas
limit admission. Token/MFA expiry and ACL are checked again after SQL lock waits.
The larger256KiB configuration receipt decoder does not widen invitation inputs.

API SQL grants permit only initial request columns. The publisher owns state and
result fields and cannot rewrite original input. Neither role can use a queue
reply to mutate active configuration heads. Fetch workers cannot read receipts.
The new actual PostgreSQL scenarios cover encrypted original-proof recovery,
replay/conflict/ACL revoke, scope/MFA/key/body failures, size/quota bounds, an
observed admission lock expiring token authority and unchanged active heads.
A separate80% request-authority gate is required. This component is not yet wired
to the HTTP/BFF/native UI; publisher claim/preview/approval/atomic activation and
global layer assignments remain required before that workflow is usable.

## Persistent approved-artifact reader

The independent publisher now has an SQLNetworkLayers reader over immutable
publisher-only preview/version rows and a monotonically increasing per-device
configuration head. The encrypted body must match the signed portable proposal
and effective hashes, original actor/origin, full recipient/key/grant/capability
manifest and its original activation interval. Configuration-head revisions are
distinct from periodically renewed VPN policy revisions. The reader returns owned
portable layers to NetworkAuthority, which resolves current authorized source
snapshots and repeats its source fence in the final signing transaction.

An approved artifact may survive the original administrative token's expiry.
Every refresh still repeats current SQL ACL, live account/device/key/grant,
configuration-head CAS, original approval lifetime and source freshness checks.
New online policy issuance remains capped at seven days and by all shorter
dependencies. It cannot extend a downloaded offline lease or fall back to an
owner's raw template after an authority error. Runtime startup checks reject an
API role accidentally granted approval/head write rights; fetch workers receive
no artifact-body access. Normalized recipient memberships, global layer-version
heads, independent preview/request approval and atomic activation writes are not
provided by this reader yet.

The new PostgreSQL tests seed approved evidence as the fixture owner and exercise
the reader/compiled-policy/final-fence path, including a real signed refresh after
admin-session expiry. They are not end-to-end approval UI evidence. Corrupt/foreign/
expired bodies, recipient/capability mismatches, head/ACL/account/source changes,
immutability, role contamination and cancellation are covered by Actions and a
separate80% reader gate. Owner migrations and runtime CLI/API wiring, immutable
approved layer assignments, full supported application settings and web/native
publication remain required M3 work. No production migration occurs in tests.
All eight Actions jobs passed for the reader at
bdedcfc2d5e06386733b575092b780bac4a16886 (run41499280020).

## Signed preview manifest

The configuration package now defines a purpose-separated ES256 preview ticket.
It binds the actor/control origin, exact draft revision/hash, target scope, network
mode, immutable dependency/effective hashes and the complete ordered recipient
manifest. Each recipient binds its actual owner/device/key/grant, configuration
head revision/hash and advertised capability-set hash. A device preview cannot
name additional recipients; a user preview cannot cross owners. Counts, JSON
shape, origin, time, key and signature representation are bounded and closed.
The ticket lasts at most three minutes and contains no engine body or credentials.

The independent publisher must resolve/compile this manifest before signing and
repeat live ACL/MFA/dependency/recipient/head-CAS checks before publication. The
codec alone does not provide those authorities. API-supplied ready flags are not
inputs. Persistent preview requests, approved layer heads, assignments, approval
receipts, final fences and the web/native publication workflow remain required;
this component does not close the complete configuration flow. Actions exercise
independent cryptographic verification, purpose/actor/origin/impact binding,
expiry, signature malleability, duplicate/unknown JSON fields, key trust,
cancellation and recipient/capability bounds under the existing package gates.
All eight Actions jobs passed at4302019c2ffc6509cab9ba8dde877311e2208415
(run41495913038). This evidence covers the codec and existing paths, not the
complete independently approved publication workflow.

`internal/configuration` is the bounded merge/rebase component, not a compiler
or signing authority. Its output is usable only after a required supported-settings
schema validator accepts it. The catalog/compiler must independently resolve
authorized profiles, source snapshots, recipients and device capabilities.

The order is template, explicitly prioritized groups, user, device, local.
Equal-priority group writes that disagree block the result, including explicit
values equal to the template and parent-delete/child-write collisions. Input
permutation cannot change the result. Each field retains its layer/revision origin.

Changes are explicit set/delete operations on bounded named paths; arrays are
atomic ordered values. Overlapping changes in the same layer and nested null
values are rejected; deletion has its own operation. Default local access is denied. Parent/child locks survive
whole-object replacement. Choice/range/free restrictions combine by intersection;
a lower layer cannot invent a permission absent from its parent or bypass a lock.
An administrator edits an authorized source layer rather than silently flattening
the effective document over every template.

Three-way rebase keeps independent local/server changes, reports base/local/server
for conflicting values and distinguishes deletion from an explicit value. Arrays
and type changes conflict as units. A conflict result preserves server values and
returns an error; it is a review document, not a publishable revision.

Limits include20 layers,16 groups,512 total changes,256 restrictions,4096 fields,
16 path segments and256KiB effective documents. Closed decoding, finite bounded
numbers, explicit schema validation and cancellation apply before a result is
returned. Device identities, permissions granted by Android, counters/caches and
runtime results are not portable settings and must be excluded by the supported
client schema. No remote code, network fetch or shell is evaluated here.

Actions run permutation, permission, collision, rebase, cancellation, bounds,
race and fuzz checks with a new85% package gate. Persistent layer assignment,
source dependency compilation, independent final signing and web/native editors
remain separate required M2/M3 work; this component alone closes none of them.

## Outbound graph compiler

The bounded portable graph references source profiles by source/profile ID,
then compiles independently selected connection parameters into deterministic
native outbounds. There is no provider-routing import or arbitrary native option
injection. Explicit selector and URL-test groups, reusable entry groups/prefixes
and up to four physical proxy hops are validated with cycle, missing-reference,
count, byte and protocol-capability limits. TCP/UDP capability is conservative
across every balancer branch. VLESS datagrams can cross a TCP proxy hop; SOCKS
UDP association cannot silently acquire a direct UDP path through CONNECT.

A selector can be a chain entry. The new contextual expansion also clones every
branch of later selectors, URL-test groups and nested chains through the required
incoming prefix. Selected defaults and ordered members are remapped to the cloned
branches; URL-test measures each complete path. A later direct node aliases the
existing prefix and never discards it for a physical escape. Expanded output
retains the64-node/four-hop limits, and cached subtrees cannot hide a logical
dependency depth beyond16. The expansion passed all eight required jobs atbee360932c07a7f08e59b6708d1e60e6206b2173, Actions41387722951.
These capability results describe compiler constraints, not the native interoperability
acceptance matrix. Routing/DNS emission, full settings persistence and independently
authorized configuration publication remain unfinished. Profile credentials stay
server-private; diagnostics redact compiled data. Actions positive/negative/boundary
and fuzz checks retain the existing85% package gate.

## Typed DNS/routing compiler (acceptance pending)

The new portable network component accepts closed version1 fields instead of native
JSON injection. It emits ordered domain/suffix/keyword/RE2 rules, canonical IPv4/IPv6
prefixes, Android package names, network/port constraints, explicit reject and
explicit match-all rules. Route targets must exist and satisfy their required
TCP/UDP capabilities across every chain/balancer branch. An unspecified route
network requires both; a TCP-only route must declare that restriction.

DNS servers have bounded local/UDP/TCP/TLS/HTTPS/QUIC/H3 transport parameters and
explicit outbound references. Hostname bootstrap uses the app's physical resolver,
not a resolver depending on its own proxy. Unknown transports, insecure TLS flags,
URLs/queries instead of addresses or DoH paths, reserved identifiers, dangling
references and unsupported UDP over TCP-only hops fail before emission. DNS rules
retain ordered match/query-type semantics; deterministic output is bounded256KiB.
System DNS remains an explicit policy choice, not a claim of encrypted DNS.

The positive/negative/boundary tests passed all eight Actions jobs at
689dc43e2850fb691c32468f88eb1b3f378fc7da (run41397718493), retaining the85%
configuration package gate. Native parsing/traffic acceptance remains pending.
This network component does not yet provide the entire portable application-settings
schema, four-mode runtime selection, persistent layer assignment, independent
publication or administrative editors. Those M2/M3 requirements remain open.

## Independent compiled-publication handoff (acceptance pending)

The publisher now has an optional independent configuration-authority interface.
Its target is built from the actual device/account/key/grant row, including the
unchanged enrollment request capabilities and current publication revision. The
prepared network document cannot change the recipient, key, audience, revision,
algorithm or account lease. It must have a nonempty supported outbound graph and
existing final target; native inbounds, embedded setup values and SDK paths are
rejected. Required capabilities must be available on that device. The publisher
recomputes the signed content hash and copies activation input.

The prepared result must carry a final SQL fence. The publisher repeats it before
and after device/revision/ownership locks, with elapsed-time lease checks immediately
before commit. A missing result, changed/revoked dependency, authority outage,
cancellation or late expiry never falls back to a static template and cannot
replace the encrypted last-known-good publication. An unconfigured authority keeps
the existing operator-grant path for compatibility.

Actual PostgreSQL publisher tests cover device-bound compiled signing, two fences,
lease clamping, unavailable authority, first/final conflicts, cancellation and late
expiry. Pure negative tests reject unsupported capability and native authority
injection. A separate80% configuration-authority gate is required. The persistent
layer/approval provider is not wired to this interface yet; this is not acceptance
of the complete editable/publishable configuration flow or full administrative UI.

## Portable network-plan composition (acceptance pending)

NetworkPlan version1 closes the supported graph, DNS/routing and activation input
shape into one portable document. It accepts profile references, not embedded
source credentials or arbitrary native JSON. Compilation composes the existing
bounded graph and typed network compilers with the same required-HTTPS activation
validator used by signed policies. It returns owned native bytes, their SHA256,
activation and protocol-feature inventory. Schema/version/size, capabilities,
source errors, cancellation and caller mutation remain bounded and fail closed.

The API describes both the concise wizard input and the normalized server
document. For example, an IP-only route can omit the host match. An HTTPS 204
check can omit the unused port and banner. A TCP banner check needs both.
An SDK DNS server names its NetBird outbound directly. The six other network
transports can reach a numeric resolver through eligible groups.

The three graph collections can be omitted when empty. The plan reader
normalizes missing maps to empty objects. Explicit null values and
arrays in place of maps are invalid. The direct NetBird mode forbids a fixed
detour even when a client supplies an empty string or null. Host lists
reject empty and duplicate entries. The Go compiler additionally checks
regular expression syntax, UTF-8 byte lengths and destination ownership.

The automatic cellular alternative belongs to the same NetBird identity.
It requires an adaptive plan and a cellular detection grant. The HOME_WIFI
mode needs a home proof. The schema describes these structural constraints.
The policy compiler checks the actual graph, resource bindings, canonical
origins, public or private address ranges and byte limits before issuance.

Layers can merge/rebase this document with field provenance and locks before
compilation. This component has no source-fetch, SQL, signature or publication
authority: the independent publisher must use an authenticated source selection
and final source/layer/recipient/approval fences. Required engine features are
inventory, not a replacement for device policy capabilities or authorization.
NetworkPlan does not yet cover application settings, managed overlay issuance,
route-check metadata, persistent assignments or administrative publication. Those
remain explicit full M2/M3 work. Actions require ordinary/race/85-percent package
gates and a new bounded parser fuzz smoke, with no local compilation.

## Proposed mobile promotion of portable changes

AC28 calls for an administrator to promote selected device edits to a group or
template from a phone. The current device editor prepares a single device
draft. Control validates portable layer proposals and supports group and
template targets. A promotion requires an explicit projection from the source
draft and a review of the destination bindings before ordinary publication.

The preparation request should bind the source device, captured base hash and
revision, private draft ID and revision, destination kind and ID, and the exact
selected changed field paths. Resolve the source with the current actor and
source-device authority. Resolve the destination and eligible recipients using
the current group or template authority and server-owned assignments. Apply the
portable-field validator to each projected change. Accept a referenced profile
only when the destination and every recipient can use its approved resource and
version. Construct the destination layer from its current revision so inherited
fields, locks and existing owners stay authoritative.

The review should show the destination, selected fields, current destination
revision, affected recipients and unresolved dependencies. Show only fields and
recipients visible to the administrator. Keep device identity, enrollment
material, credentials and private source bodies outside the projection. The
destination proposal remains an actor-private draft until the existing reviewed
preview and explicit publish flow succeeds.

Bind any promotion review to both base revisions, the draft revision, the
resolved recipient set and source references. A change to any binding requires
a fresh review. Check grants again when compilation and publication apply the
proposal. An exact retry recovers its own operation receipt. Use the existing
authorized layer publisher and separate device policy signer for final delivery.

Hosted acceptance should exercise selected-field promotion with preserved
inheritance, a stale source draft, changed group membership, stale destination,
an unauthorized target, an unavailable profile dependency, and a lost reply.
A successful case should link the approved group or template revision to each
eligible device policy while verifying that every other device head stays at its
original revision. The Android review should show the resolved scope before it
can send the explicit publish request.

### Bounded scalar preparation source

The new source adds `configuration.promotion.prepare` on the existing Control
action route. It requires a current bound administrative request and fresh MFA,
the actor's exact saved device draft and current source base, and an existing
group or template inherited by that device. The first slice accepts only a SET
of `/network/dnsStrategy` to `prefer_ipv4`, `prefer_ipv6`, `ipv4_only` or
`ipv6_only`. Device identity, permissions, profiles, credentials and source
bodies cannot be selected. A target layer containing an overlapping ancestor
replacement, including `/network`, is rejected.

One bounded read transaction resolves the full one-to-64 assigned cohort and
checks every recipient and layer before exposing any proposal or recipient ID.
It uses the shared form of the publisher's existing layer-authority lock and
the API's existing account/device guard locks. The saved source draft is read
under a row lock in that same transaction. The API receives no new SQL grants,
publisher key, worker or source-provider access. All other portable fields,
permissions and memberships stay unchanged. The destination proposal retains
the recipients' identical current mode and approval horizon; mixed modes or
horizons are rejected. A shorter source-draft horizon only limits the advisory
read, and does not shorten destination configuration validity.

The closed response includes the source draft/base binding, current destination
layer revision/hash, one scalar value, full recipient effects and an ordinary
`LayerProposal`. Recipient order matches the existing publisher's owner/device
ordering, while owner identity stays private. An existing device override is
preserved and may leave that recipient's effective value unchanged. The reply
expires within 180 seconds and the original source-draft expiry/current
authority. Explicit `includePromotionPrepare: true` protocol discovery returns
the version-one field/target descriptor. The default and comment-only protocol
responses remain unchanged.

Preparation commits only the existing read audit. A fresh-proof retry is another
advisory read, and can observe a different source state; it creates no exact
publication receipt. The existing DPoP replay guard still rejects the same
proof. This slice requires already-fresh MFA and preserves generic denial for
stale MFA, without adding a scope-disclosing challenge preflight. The client
must acquire fresh administrative access before requesting preparation.

The response supplies no preview ticket or publication approval. Destination
save, reviewed preview and explicit publication continue through the existing
independent compiler and publisher with their current dependency and CAS fences.
The guarded copy path below rechecks source freshness at save. The mobile
destination editor, broader field projection and complete AC28 acceptance remain
open. New ordinary and real-role PostgreSQL tests require GitHub Actions evidence.

### Guarded scalar copy source

An explicit `includePromotionDraftCreate: true` protocol probe returns a separate
`promotionDraftCreate` version-one field/target descriptor. Default, comment-only
and preparation-only responses retain their previous closed shapes. A client
must obtain this capability before offering the guarded copy. An unsupported
server or uncertain response never authorizes removal of the guard, substitution
of an ordinary save or rewriting retained request bytes.

The existing `configuration.layers.draft.put` accepts an optional, non-null
`promotion` review with exactly `version`, `source`, `target`, `field`, `value`
and `recipients`. These are the corresponding preparation fields, including all
recipient effects and the exact source draft/base and destination revision/hash.
The `draft` remains an ordinary `ConfigurationDraft`. A guarded save accepts only
a new destination at revision zero, with proposal draft revision one and the
same inherited group/template target. Advisory timestamps supply no save grant.

Inside the existing private-draft transaction, the API acquires the shared
publisher lock before the actor-private draft lock. Before a new effect it
recomputes the current source scalar, authorized full cohort, target layer and
all proposal fields, then compares the complete review and posted proposal.
An edited source draft/base, changed cohort, tampered review or changed proposal
rejects the copy without a destination draft, operation or response receipt.
Existing roles, limits, expiry, current authorization and fresh MFA remain
required. Guarded requests with stale MFA preserve generic denial until a
separate source/cohort-safe assurance preflight is provided.

Successful explicit copying creates an independent actor-private snapshot.
Later source edits leave that saved snapshot unchanged. A new copy requires a
new destination and fresh source validation. An exact retained lost-response
retry uses the original ordinary receipt under current destination authority,
before checking the source again. Existing operation reconciliation understands
the exact guarded body. Reusing a request ID with changed bytes conflicts.
The existing signed preview and independent explicit publication retain all
destination dependency, cohort and CAS checks. No publisher key, role grant,
database table, automatic publication or continuing source linkage is added.

Four ordinary roots, two contract roots, five real-role provisioning SQL roots
and one catalog HTTP root require exact GitHub Actions evidence. These source
tests cover explicit-copy semantics and preserve the remaining Android workflow,
per-device activation and full AC28 acceptance boundary.

### Web review of a phone draft

In **Публикация**, open the same administrator's saved device draft by ID or
from the list for that device. The **Перенос стратегии DNS** card requires a
current saved proposal, a positive base revision, one explicit device/local
DNS strategy SET and an inherited group or template. Select a destination
explicitly. No arbitrary group name, device list or additional field can be
supplied. The browser requests both version-one capabilities and sends only
the bound selection to `configuration.promotion.prepare`. The Control BFF
permits only these bounded reads with the existing control session and DPoP.
The server checks fresh assurance, access to every affected object and the
complete cohort. An older server cannot trigger a plain-save fallback.

The card lists the server's effective before and after values per device,
including overrides that stay unchanged. It checks source, target, revision,
recipients and the projected scalar against the returned proposal before
showing any effects. A target or editor change, expiry, navigation away,
hidden tab or session loss clears the review. The browser caps this review
at three minutes or the earlier server deadline. It has no publication power.

The device editor preserves a live assignment's exact approval deadline,
including when less than an hour remains. A first assignment and a renewal
of a server-reported expired assignment still propose a one-hour term.
Before offering confirmation the browser measures the entire guarded request,
including the request ID and review. The browser and Control BFF enforce
the Control API's 262144-byte UTF-8 limit on layer draft writes.

Confirming creates a new independent private draft with the exact `promotion`
review attached to `configuration.layers.draft.put`. An uncertain response
retains the original guarded bytes for explicit retry. A conflict requires a
fresh review. Success opens the copy without modifying the phone draft or
pushing a policy. Use the separate signed preview, recipient and dependency
review, confirmation and publication controls on that copy. A publication
receipt alone does not prove activation on a phone.

This covers the browser part of AC28 for one field. It does not establish
native end-to-end acceptance, general dependency projection or parity of
the entire UI, ADB and API editing pipeline in EDIT-12.

## Private SQL network drafts (acceptance pending)

The catalog adds actor-private, encrypted NetworkDraft proposals with an explicit
template/group/user/device target, declared base hash/revision and expected draft
revision. Put/Get check live object-scoped ACL before accessing the body and
repeat authority checks after work/row-lock waits. Lost replies retain the exact
operation response and cannot overwrite newer drafts; another actor has a separate
namespace even with the same ID. Scope is immutable in SQL and authenticated AAD
binds actor/ID/revision. Source workers and the independent signer cannot read
these unapproved bodies. Incomplete semantic references may be saved for editing;
compilation/publication still require independent live resolution and approval.

A save changes only the proposal, encrypted operation receipt and hash-only audit.
No active layer, source assignment or device publication is touched. There are
hard per-actor bounds of64 drafts and256 saved-operation receipts. Draft discard,
retention, inventory, remaining API/UI lifecycle, immutable approved heads/assignments,
conflict preview, publication and web/native editors remain required work; this
internal persistence component is not the complete administrative workflow.
Actions add actual restricted-role PostgreSQL CAS/replay/scope/ciphertext/quota,
corruption/cancellation and late session/ACL expiry/rollback cases. No live data or
provider is changed and no compilation runs locally.

Basic control API wiring now exposes configuration.draft.get/put with the same
separate admin audience, DPoP body/key/token binding, durable replay protection and
live SQL ACL. A closed versioned NetworkPlan DTO rejects native escapes, unknown
members, null network containers, invalid scope and caller timestamps. Put has an
explicit270336-byte payload bound; all other ordinary action limits are unchanged.
The shared Android/control contract bytes and SHA lock are identical. New actual
HTTP/SQL cases cover private readback, stale revisions, server-owned metadata,
withdrawn rights, fresh-proof lost-reply retry and replay rejection. Exact Actions
acceptance is pending; these endpoints do not publish a configuration or provide
an administrative UI/approval workflow.

## Source-to-publisher composition accepted

At4867e3687c730630650142c5c1b570f2fe25b932 all eight mandatory jobs passed in
[Actions41442820334](https://github.com/nd4y/syn443-control-plane/actions/runs/41442820334).
The independent NetworkAuthority now joins approved portable layers and currently
authorized immutable source snapshots to the per-device publisher. Tests verify
actual ES256 output, recipient/key/grant/base binding, deterministic duplicate
profile aliases, source freshness lease caps, both transaction fences, late layer
denial/source disable/share-head changes/expiry, cancellation and SQL-role isolation.
The previously described plan and private draft/API paths passed their own full
Actions runs. This does not provide persistent approved heads, assignments,
preview/MFA publication, full application settings or the administration UI.

Locally derived managed-overlay waiting flags are forbidden in prepared publisher
input, alongside inline keys, SDK paths and namespace overrides. The Android
identity worker alone may render this fail-closed placeholder for a valid lease.

## Internal configuration work admission

The publisher's private queue plumbing now admits at most4 concurrent20-second
leases, at most3 attempts and the original180-second administrative deadline.
It commits the claim before independent OIDC/MFA/DPoP verification. The original
actor, request/body hash, action, target and accepted time must match; an API
receipt or queued state is never accepted as approval authority.

A package-private producer transaction repeats live object ACL, original session
expiry and exact row/lease ownership before and after its SQL effect. Failed,
cancelled, malformed-result, expired or stolen work rolls back both effect and
queue result. Actual row-lock waiting counts against the lease. A configuration
publication receipt is named `published`; activation on Android remains separate.
Legacy owner-fixture `applied` rows are retained but no new code produces them.
Work diagnostics redact original receipts and identifiers.

Actions use the actual API queue and restricted publisher role to test original
receipt tampering, concurrency, lease takeover, bounded retries, ACL withdrawal,
SQL rollback and cancellation, session expiry during an effect and observed row
lock expiry before effect admission. A separate80% gate covers this new plumbing.
The test SQL marker is explicitly not a signed preview producer: independent
recipient/layer/source resolution, preview signing, activation, HTTP/BFF/worker
loop wiring and the full administration/settings scope still require completion.

## Shared layer and recipient authority

The next SQL component keeps immutable encrypted global layer versions, monotonic
layer heads and publisher-only assignments tied to an approved configuration
version. Composite foreign keys bind both revision and body hash. An API draft or
an asserted group name cannot create membership. The runtime role guard rejects
even unexpected column-level INSERT rights on approval/global tables.

The independent resolver obtains actual live approved devices, their frozen
enrollment keys/capabilities and current account grants. User impact includes all
current approved devices; group/template impact comes only from committed current
assignment rows. Requests cannot omit/add/reorder recipients. Account locks fence
concurrent user enrollment inserts, and membership changes share a short publisher
transaction lock. Configuration heads and global layer versions use separate CAS;
periodic VPN policy renewal alone does not invalidate a configuration preview.

Every referenced layer requires read permission; initial shared-layer creation
and per-device assignment require their explicit rights. Existing non-target
parents must match the current immutable body/revision. A higher global revision
requires the corresponding target, complete recipient impact and exactly the next
revision. User/device/local layer identities must belong to the actual recipient.
Complete layer merging still enforces inherited field restrictions. Prepared
snapshots own their input bytes and repeat identity/grant/head/membership/ACL/time
and global-version checks in the final transaction; they have no approval method.

Actions exercise real SQL/roles for recipient/parent CAS, shared-body conflicts,
user/group/template membership, caller mutation, role contamination, missing
creation/read/assignment rights, source-independent authority changes and explicit
owner-only ciphertext corruption. A separate80% gate covers the resolver. Tests
seed approved artifacts/assignment rows as owner fixtures. The independent
producer below adds a separate composition test; these resolver fixtures remain
explicitly distinct from end-to-end approval. Full application settings and
automatic defaults for new users/devices also remain open.

### Independent preview and desired publication producer

`ConfigurationPublisher` consumes the encrypted original administrative receipt,
reverifies OIDC/DPoP/MFA and resolves actual live recipients/layers. It compiles
each recipient against current authorized source snapshots. A purpose-bound ES256
ticket binds the portable draft/effective hash, owner/device/key/grant/capabilities,
base configuration heads, layer/membership authority and compiled source dependency
vector. Source credentials and native configuration never enter the ticket.
Canonical recipient order is bytewise owner/device, independent of SQL locale.

The final publisher transaction repeats live authority/source fences and atomically
stores immutable global versions, CAS heads, complete device assignments and the
terminal queue receipt. A shortened preview/source deadline is checked before and
after SQL effects, including lock waits. A late failure rolls everything back;
lost acknowledgements reuse the same operation. Deterministic conflict/denial is
terminal; transient errors retain the bounded lease/retry path. No API role can
insert an approved artifact, and `published` remains distinct from device activation.

Actions tests cover independently signed preview -> real desired heads -> the
approved-layer reader/source compiler after the original admin session expires,
shared updates and unchanged global-row reuse, multi-recipient SQL rollback/retry,
scope/ACL/recipient/source changes and deadline expiry. This implementation is
pending its first complete Actions result. Device activation acknowledgements,
full settings and editing UI remain required work.

The optional `SYN443_CONFIGURATION_CONFIG` owner-only file enables the closed
`configuration.preview.request`, `configuration.publish` and
`configuration.request.get` actions in control-api and the control-audience BFF.
It contains the matching control origin, issuer, audience, allowed client IDs and
assurance ACR; distinct layer/source encryption keys; and public preview roots.
Unknown fields (including provider credentials) are refused. The control API
never receives the private preview key or an approved-result insertion method.

After installing identity/catalog owner schemas and roles, the owner explicitly
runs `enrollment-admin configuration-migrate` and `configuration-roles`. Runtime
processes do not migrate or grant themselves access. During an initial migration,
run the separate [configuration worker](configuration-worker.md) first. It can
process normal administrative preview/publication without changing ordinary
device renewal. Publish an approved head for every participating device before
enabling the protected configuration in enrollment-worker, which verifies the control
audience, compiles queued work and renews device policies using `SQLNetworkLayers`.
Only publication workers receive `SYN443_CONFIGURATION_SIGNING_KEY_FILE` and
`SYN443_CONFIGURATION_KEY_ID`; startup checks the matching public root. Ordinary
device publication runs before a separately bounded administrative step.

This is opt-in for a controlled assignment migration: every participating device
needs an approved configuration head before receiving a layered VPN policy. Missing/invalid authority fails closed,
without fallback to the old flat template. Preserve public signing-key history
and encrypted immutable versions across restarts. `published` means desired
server heads are committed; the device's activation receipt remains separate.
HTTP/SQL/role composition and protected runtime parsing have new Actions tests;
live deployment, activation delivery mapping and editing UI are not implied.

### Authorized desired-configuration view

`configuration.inventory.get` reads one live approved device under fresh control
authentication and object-scoped draft/layer read rights. It returns desired
configuration revision/hash, separately issued policy revision, selected layers,
effective portable values, field origins and inherited restrictions. It filters
the original multi-recipient proposal before constructing the response; other
device bundles, native profiles and source credentials are never returned. An
existing device with no layered assignment is explicitly `unassigned`, while an
absent/revoked/unauthorized device is denied. This view is not an activation ACK
or a connectivity check.

Owner migration adds only a non-authoritative `configuration_guard` column to
identity_devices. The API can update that guard solely for PostgreSQL row-lock
eligibility, while identity/key/receipt/active/approved fields remain protected.
The consistent read locks live account/device authority and repeats ACL/time
checks; current head/version/body integrity and complete inherited validation
still apply. SQL/HTTP tests cover scope filtering, field provenance, incomplete
assignment, revoked rights/account/device, ciphertext failures and role isolation.
The view and its editing integration still require complete Actions acceptance.

The dark responsive control console includes the desired-device view. It shows
the issued policy counter separately, preserves field origins/restrictions and
clears private rendered state on logout/revocation. Null empty permission lists
remain compatible with actual Go JSON. Device-response binding is checked before
display; pending mutations disable the viewer, and all values are DOM text. The
browser fixture checks assigned/unassigned/expired views, XSS, mobile overflow,
scope withdrawal and no publication side effect. This UI is read-only; editing,
local testing, three-way review and explicit publication remain separate work.

Layer identity is `(kind,id)`, matching immutable SQL histories and assignments.
The device and local layers may both use the actual device ID. Same-kind
duplicates remain invalid, and shared IDs never bypass inherited locks/choices.
Pure merge and actual multi-layer publication/readback tests cover this case.

### First device admission before configuration assignment

The identity publisher independently verifies the original OIDC/invitation
receipt, device-key proof, grant and advertised capabilities before marking a new
device identity approved. If the configured authority reports no desired head,
that identity admission freezes the original request/receipt but issues no VPN
policy, offline lease, native profile or overlay reservation. It does not fall
back to the owner's flat template. The existing policy endpoint remains pending.

The admitted device can then receive an explicitly authorized first layered
assignment through the same preview/publication pipeline. Device renewal is
scheduled after that atomic publication; ordinary signature/key/grant/source and
activation gates still apply. Admission locks account/device rows, repeats live
quota/receipt/grant/deadline checks and supports a lost reply without rewriting
identity. Original token expiry and invitation fences bound the initial effect.
Existing malformed/unauthorized configuration failures do not trigger admission.

Actions add HTTP direct-login and invitation/SQL/first-policy composition tests
with synthetic identity fixtures and real device-key proofs/transactions,
revocation/receipt substitution, quota shrink, cancellation and late expiry.
Automatic defaults for new accounts, full application settings and capability
upgrades remain required; identity admission is not VPN activation or a default
assignment. Its exact-source mandatory Actions jobs passed; the final integrated
device and full milestone gates remain separate.

### Actor-private layered drafts

The closed `configuration.layers.draft.get/put` actions store an encrypted private
proposal under the authenticated actor and draft ID. Saving requires live
object-scoped `configuration.drafts.write`; reading independently requires
`configuration.drafts.read`. Each save uses an expected revision and a stable
operation ID. An identical lost-acknowledgement retry returns the original saved
revision, even after a later edit or expiration of the proposal's approval time.
Reusing an operation ID with a changed body conflicts. Target scope is immutable.

Draft ciphertext binds actor, ID and revision. Bodies are bounded to256KiB,
64live drafts and256save receipts per actor. Drafts expire after30days, operation
receipts after24hours; a subsequent authorized save reclaims that actor's expired
rows under the same advisory lock. Reads never return expired drafts. Expired
approval windows must be refreshed before another save or preview. Publication
still independently verifies the original submitted proposal and live authority.
The publisher and subscription fetch roles cannot read mutable private drafts.

New SQL/HTTP tests cover concurrent-editor CAS, lost acknowledgements, scope
withdrawal, wrong actor/key, quotas/expiry, schema rejection and role contamination.
This persistence component awaits its complete Actions result. It does not queue
previews, approve configurations, change sources or activate a device. The full
editing/review/publication UI and explicit discard/inventory remain open work.

### Layered browser editing workflow

The control console can start a device-layer proposal from an authorized desired
inventory. It preserves complete inherited layers and base configuration hash,
increments only the selected device layer, then saves an actor-private proposal.
The advanced JSON editor also accepts complete explicitly scoped proposals;
the server remains responsible for validating inheritance, field restrictions
and the exact full recipient set. Other recipients are never silently inferred
from one device's inventory.

Only an unchanged saved proposal can request a preview. The console polls the
bounded server job, checks draft/target/recipient/base bindings and expiry, and
shows the complete proposed changes, recipients and dependency/effective hashes.
An explicit review checkbox and separate Publish action are required. An edit
invalidates review. Queue operations keep identical request bytes when retrying
an unknown acknowledgement; a queued mutation cannot be silently replaced by
another editor action. Terminal server conflicts preserve the saved draft and
require loading/comparing current authority rather than overwriting it.

Server compilation is separate from testing actual connectivity on Android.
After publication the UI explicitly reports desired server state, with activation
still unconfirmed. Authentication withdrawal/logout erase proposals, tickets and
rendered private data; browser persistent storage is unused. Browser fixture
tests cover this flow, but are not live device/publication acceptance. Automatic
shared-target conflict resolution, full settings forms, shared-target inventory
and phone-local testing remain required work. Single-device comparison is
described below. This UI change awaits Actions.

The closed `configuration.history.get` action reads one immutable device revision
only when both its revision and content hash match. Current account, device,
grant and all selected-layer read rights are rechecked; historical membership
does not authorize access. Responses identify `historical` and the current head
revision. Other device bundles/native credentials remain filtered. This is a
read-only base for three-way conflict review, never a restore/publication action.
The console uses `includePublication:true` to read the immutable server
publication time and publisher's opaque audit reference. It also sends
`includePublicationComment:true` to read the comment when present. Each option
uses the same fresh MFA and object scopes. The comment option requires the
publication option. Older clients requesting publication facts continue to
receive the same two fields.
Actual SQL/HTTP tests cover two revisions, wrong hashes, future/zero revisions
and live scope withdrawal. This history component awaits Actions acceptance.

For a single-device proposal the browser comparison reads that bound historical
base and a fresh current desired head. It preserves current inherited parents,
combines independent target-layer path edits and requires an explicit local or
server choice for each conflicting value, including removals. Overlapping paths,
modified inherited layers, wrong history/device bindings and a historical view
used as current are rejected. Unchanged target heads retain their exact immutable
null/empty representation. The original, local, current and proposed result are
shown together. Applying the comparison updates only the editor, without saving
or publishing; the ordinary draft CAS, new preview and explicit publication still
apply. If the head changes again, the publisher rejects that stale base. Shared
targets require full-impact manual proposals; automatic multi-device rebasing is
not implemented. Pure merge and browser conflict scenarios are added to Actions.

### First configuration for a device

Open the plan editor from the selected device to prepare its first configuration. A blank device plan receives that recipient automatically. Staging requires a matching device recipient both in the editor and on any previously opened saved draft. Select a new draft to prepare an independent configuration for another device. Staging stays local until the operator saves the proposal and requests the server preview.

In a blank device draft, enter the recipient, then open **Начальный план для устройства**. Choose the invited-user plan for internet access through an assigned subscription profile. Specify a DNS-over-TLS server reachable through that profile and an HTTPS endpoint that returns 204. The personal-device plan also requires identifiers for an assigned NetBird resource, its management origin and identity epoch, an internal DNS suffix and a private IPv4 prefix. It uses the direct NetBird underlay for that network. The editor accepts no setup key or provider credential in either template.

Preparing a plan fills the editable document and binds it to that device. Starting a new draft clears its inputs. Saving, checking its recipients and publishing remain explicit actions. The [two example documents](examples/first-device-reference-plans.json) use synthetic identifiers and DNS names. The browser suite compares both generated plans to those documents, which the configuration compiler also exercises.

## Effective group network dependencies

Before an operator can confirm a publication to a device, user, group or
template, the web console checks every device's effective settings against the
effective hash from its current server preview. The panel lists a configured
NetBird connection, NetBird DNS and authenticated home network proof separately
for each recipient. A device override can remove an inherited dependency.
The DNS indicator covers the SDK resolver and any configured DNS server
whose outbound can reach NetBird through a chain or a group. It includes a
mixed group even if a different exit is currently selected. The indicator
describes possible use. The compiler independently checks that private names
stay on protected paths.
For a user target every recipient must belong to that user. An internal
route is reported when the effective plan declares an INTERNAL failover
or an adaptive group with that intent. An ordinary-looking name can still
be private. Names and tags alone never set the indicator. A device override
can remove it. This review describes potential use before route activation.

The console also asks whether an activation, route health or URLTest probe
targets a literal private or local address. The review examines every check
in the effective plan, including optional stages. It examines the destination
host only. Expected exit addresses, URL paths and names that might resolve
to a private address do not set this indicator. Home network proof has its own
indicator. The review does not resolve names or contact the probe targets.

The optional request field `includePrivateProbeTargets` adds a
`privateProbeTargets` boolean to each recipient. The console requests this
field alongside the internal route and literal network fields. A missing or malformed requested field blocks
confirmation. Older clients that omit the new flag receive the same fields
as before. The projection contains identifiers and booleans only. The server
uses the same ordered layer merge and digest as the publisher without contacting
a VPN provider. If the comparison fails, the operator can retry the job status
while the original preview remains valid. Upstream resource grants are checked
independently when the publisher prepares and commits the configuration.

The group review can also show DNS servers configured with a literal private or
local address and active routes whose entire prefix fits within a private or
local address range. It includes RFC1918, ULA, loopback, link-local and shared
carrier ranges. A default route, a broad overlapping prefix or a block rule
does not count. Domain names require their own validation. The response
contains two Boolean fields for this optional review. Addresses and route
prefixes stay out of the response.

## Before and after in web publication review

The current publisher returns a before/after review with its authorized preview
receipt. Changed layer revisions are compared with their stored immutable
predecessors. The console shows the recipient scope, recipient count, and the
number of assignments added, removed or changed for each device. Fields show
their configuration section and the difference between an absent entry, a
deletion, or a changed value. Only fixed DNS strategy and permission choices
appear as values. Other values and free-form paths stay hidden. A review shows
up to 16 layers and 24 field changes per layer, with counts for omitted changes.

Changing the draft or allowing the preview to expire clears the review.
Confirmation and publication still use the same signed ticket and authority
checks. The web console opts in on its authenticated job read. The API checks
current preview, assignment and displayed-layer grants and the preview deadline
before returning the display. Direct Android job reads, original operation
retries and reconciliation retain the original preview result shape. An
additive, encrypted field on the immutable preview row stores the display
separately from the original job result, including during mixed-version rollout
and API rollback. The display is optional for old receipts and at the existing
result size limit. This
change covers web publication review. The Android editor and general
shared-target draft authoring remain separate acceptance work.

## DNS rules in new publications

DNS rules are evaluated in their configured order. Two rules with the same
host conditions and query types cannot select different resolvers. Changing
the order of values within one condition does not distinguish the rules.
The console's route explanation reports this conflict and keeps the draft
editable. Control Plane checks every recipient's effective layers before
queuing a new preview. The publisher repeats the check before previewing or
publishing a new revision.

Distinct conditions may overlap. For example, a rule for A and AAAA may
precede a rule for AAAA and TXT that sends the extra type to another resolver.
An exact retry can still retrieve an older queued receipt. Existing stored
configurations retain their original ordering and remain readable and usable
until corrected in a new revision. An administrator can save a draft while
repairing conflicting DNS rules. This covers the DNS conflict check. The
independent signed update, retention and rate limits for portable rule sets
remain to be implemented.

## NetBird names and simple paths

Route names assigned to a NetBird outbound and names assigned to NetBird
DNS are private. Give those names an earlier DNS rule for the same peer
that covers every query type, or choose that peer's resolver as the
default. A DNS server at a literal address reached through the peer also
qualifies. A public exception for a subdomain or even one record type
before full coverage prevents publication. Place unrelated public regular
expressions after the private match because the compiler cannot generally
prove disjointness. A resolver hostname under the private zone would
itself use system DNS for bootstrap, so use its assigned address.

IP-only routes and a final outbound alone do not establish domain ownership.
The compiler does not derive private suffixes from an address range. It
does not move rules or switch an operator's resolver. The adaptive wire
validator repeats these checks independently.

Every possible route has at most four proxy hops. Two consecutive sections
of a path cannot use the same resolved profile, even under different names
or inside nested chains and selectors. Independent alternatives may share
a profile. Identity includes credentials and transport options. A generated
tag or detour does not change profile identity. Reachable members of an
adaptive group also participate in this check.

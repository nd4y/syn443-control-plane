# Read-only Remnawave resource pilot

SYN443 reads assignments with a server-side adapter. The catalog stores
the resource binding and its credential separately from the device policy.
An operator selects which imported profiles a device may receive. A test
run needs no live panel credential or provider URL.

## Assignment reader contract

The worker discovers capabilities locally. The current adapter supports the
catalog of one assigned user, a full read and a connection check during that
read. An empty or incompatible capability set stops the job before network
access. The read interface grants no write operations. A future write feature
requires a separately authorized interface.

The worker compares its source, revision and base snapshot with the job and
checks the binding returned with the resource against that source. The
adapter then checks the user and subscription using the existing two GET
requests on a successful read. No separate connection probe or account-wide
catalog request is needed.

A successful response carries a full-read checkpoint, including the resource
ID, external object ID and observation time. The worker must verify both IDs
before applying a quota or accepting any links. A partial result accompanied
by an error cannot revoke another assignment. Only normalized adapter
failures cross this boundary.

The checkpoint describes an observation. The catalog records a successful
sync only at the guarded snapshot commit, after checking the source and
resource revisions again. The time of the last attempt may advance on
failure. Android receives the approved policy without panel credentials,
session details or the external binding.

## Inspect a source's resource in the console

In **Источники**, choose **Remnawave API** as the source mode, enter the resource
ID and select **Посмотреть ресурс**. A user with read access to that resource sees
the provider, API version, enabled state, configuration revision, linked source
count and the latest synchronization attempt by a linked source using that
resource revision. Both successful and failed attempts contribute. A revision
change starts with no observations. Opening the card reads SQL metadata. The
resource can be enabled before its first successful sync.

Reserved x-ui, 3x-ui, Tailscale and ZeroTier records appear as **Поддержка
запланирована**. They remain disabled and cannot hold credentials or run a sync.
The editor clears the card when its source, owner or resource changes. Account
expiry or loss of read access clears it as well.

Open **Изменить ресурс Remnawave** to rename an existing resource or allow or
stop its source synchronization. A synchronization change shows the number of
affected sources and requires confirmation and fresh administrative login.
**Сохранить ресурс** uses the revision and source-impact digest from the
current card. A conflict requires opening the card again. After a lost
response, the retry control sends the same request identifier and content.
The catalog rechecks the write grant and keeps its existing credential.

## Pinned API contract

The implemented subset follows official Remnawave 3.4 contracts at
`52321390ac4efe04a610811446d87335f1d10a93`:

- [Get user by ID](https://github.com/remnawave/backend/blob/52321390ac4efe04a610811446d87335f1d10a93/libs/contract/commands/users/get-user-by-id.command.ts)
- [User model](https://github.com/remnawave/backend/blob/52321390ac4efe04a610811446d87335f1d10a93/libs/contract/models/users.schema.ts)
- [Protected subscription by ID](https://github.com/remnawave/backend/blob/52321390ac4efe04a610811446d87335f1d10a93/libs/contract/commands/subscriptions/get-by/get-subscription-by-user-id.command.ts)
- [Subscription metadata](https://github.com/remnawave/backend/blob/52321390ac4efe04a610811446d87335f1d10a93/libs/contract/models/subscription-info.schema.ts)

The protected API uses numeric user IDs in this version. UUID-based older APIs
are not guessed or advertised as compatible. Resource API version must be 3.4.
The adapter calls only GET `/api/users/{id}` and GET
`/api/subscriptions/by-id/{id}` on the configured origin. Returned user ID, short
UUID, status and expiration must agree. It never follows subscriptionUrl or a
returned connection link and never calls a provider mutation endpoint.

## Authority and transport

Every binding carries resourceId plus externalUserId; namespaced object keys do
not collide across resources. The registry enables exactly one implemented
panel.remnawave instance. Disabled extension descriptors may be retained, but
x-ui/3x-ui, multiple enabled panels and unknown API versions are not working
adapters. Device delivery requires an authorized SYN443 assignment and
a matching provider binding. Running the inspection CLI grants neither.
The catalog can retain two instance records with the same upstream user ID.
Each source keeps its owner and resource ID when the active instance changes.
The worker reads the credentials attached to that instance. Activation of a
second simultaneous Remnawave instance is rejected before its state changes.

The endpoint is an HTTPS origin without userinfo/path/query/fragment. Ordinary
TLS and optional owner-installed CA roots are verified. Redirects, environment
proxies and compressed API responses are disabled/rejected. Each new connection
resolves at most eight addresses and rejects the whole set if any address is
forbidden. Non-public/private/link-local/special ranges require an explicit owner
CIDR grant. A returned URL cannot redirect this transport into another service.
The adapter permits two concurrent assignments, rejects excess admission without
an unbounded queue, has a 12-second total deadline and caps response bytes/headers,
JSON depth/items, link count/size and credential sizes. Close cancels active work;
late results cannot become a successful snapshot.

Duplicate JSON keys, cross-user metadata, invalid counts, inactive/expired
accounts and empty/suspicious snapshots are explicit failures. Errors expose fixed
codes and a retryable flag, not endpoints, bearer tokens or response bodies.
Resource/binding/client/snapshot ordinary and Go-syntax formatters are redacted.
No automatic retries or silent fallback reinterpret an access denial as success.

## Owner operation

`resource-inspect` reads an absolute, private regular configuration file and a
separate private credential file; symlinks and group/world-readable secret files
are refused. Secret-file parents cannot be group/world writable. Example config
contains only placeholders; supply real data outside the public repository:

```json
{"resourceId":"panel-a","providerType":"panel.remnawave","apiVersion":"3.4","endpoint":"https://panel.example.invalid","enabled":true,"credentialFile":"/run/syn443/private/remnawave-token","allowedNetworks":[]}
```

The optional certificateAuthorityFile holds trusted PEM roots. Public addresses
need no special network grant; a private panel requires narrow allowedNetworks.
No insecure-TLS or arbitrary HTTP option exists. API credentials are never sent
to Android or included in the normalized snapshot.

```text
resource-inspect -config /run/syn443/private/resource.json -user-id 42
resource-inspect -config /run/syn443/private/resource.json -user-id 42 -private-output /run/syn443/private/snapshot-0001.json
```

Default stdout contains only success/count/time metadata or a fixed error code.
Exit 0 means success; exit 1 means rejection/failure, with retryable in error JSON.
The explicit private export contains sensitive provider connection links and
scoped IDs. It creates a new file with mode 0600 and exclusive creation, never overwrites an
existing snapshot and leaves previous output untouched on provider failure.
The source body is not an already validated native-engine configuration.

## Acceptance and remaining M3 work

Actions runs Go/race tests using real temporary HTTPS servers: scoped endpoints,
credential headers, redirects, TLS rejection, malformed/duplicate/oversized JSON,
wrong users/versions, expired/denied access, cancellation/close/admission bounds,
precise integer metadata, namespace isolation and protected owner output. The CLI
is built into the existing runtime artifact with SHA256 inventory. JSON fuzzing
and package coverage thresholds remain mandatory; no local compilation is needed.

The live acceptance still needs an authorized provider, a worker refresh
and confirmation that the intended handset received the published profile.
The following checks use a local provider fixture and a signed test policy.
They do not activate a second instance or modify an external account.

## Who controls each field

SYN443 owns the device assignment, route selection, policy revisions and
publication history. Remnawave owns its proxy credentials, node access,
expiry and upstream quota. A publication can narrow the available set.
It cannot restore provider access, extend expiry or raise an upstream limit.
Editing a source locally cannot clear a provider denial. A subsequent
authorized provider refresh must confirm access.

Version 1 reads the provider over GET. Publication changes the SYN443
database and the signed device policy only. A future write adapter needs
a separate contract defining the writer for each field, how updates
are reconciled after a conflict and how partial failures are recovered.

The [adapter test](https://github.com/nd4y/syn443-control-plane/actions/runs/50704001208/job/156459888445)
enforces the read-only requests. The
[catalog tests](https://github.com/nd4y/syn443-control-plane/actions/runs/50704001208/job/156459888511)
check provider denial, stale reviews, quota, expiry and changes between
compilation and commit. The
[device test](https://github.com/nd4y/syn443-control-plane/actions/runs/50704001208/job/156459888526)
checks delivery when the selected source changes. These tests use synthetic
provider responses and isolated databases.

## Replacing a provider resource

An external object is addressed by the resource ID and the upstream
object ID. A source binds this pair to its owner. The compiler looks up
an imported profile by both source and profile ID. A matching server
address or upstream number does not transfer a grant between resources.
For managed networks the resource and network IDs also participate in
the local identity binding.

To replace a resource in version 1, disable synchronization on the old
instance, enable the new instance, import the new source and explicitly
select its profiles. Existing references keep their original meaning.
Publish a reviewed policy before expecting a different profile on the device.

The [EXT-02 run](https://github.com/nd4y/syn443-control-plane/actions/runs/50702933738)
checked three boundaries.

- The [core tests](https://github.com/nd4y/syn443-control-plane/actions/runs/50702933738/job/156456096178)
  cover namespace collisions and assignment identity.
- The [catalog tests](https://github.com/nd4y/syn443-control-plane/actions/runs/50702933738/job/156456096141)
  use two resources with the same external identifier.
  A mismatched source and profile pair is rejected. Each instance keeps
  its own credentials. Refreshing the first instance after switching
  back restores its original profile reference.
- The [provisioning tests](https://github.com/nd4y/syn443-control-plane/actions/runs/50702933738/job/156456096143)
  check two signed policies on the same device key. The enrollment and
  delivery contract stays unchanged, and private catalog identifiers
  do not appear in either policy.

Resource HTTP now uses the same `internal/egress` boundary as subscription fetches.
Every DNS answer and new connection is checked, including metadata addresses and
IPv4-mapped addresses. An internal-network grant cannot enable production
loopback. Literal loopback fixtures require the separately owner-configured
`fixtureLoopback` context; it is false by default and cannot apply to a public
hostname. Fixture flags are not device/admin resource-credential fields.

The source editor associates a selected SYN443 owner with the exact resource ID and external user ID from the catalog. These fields remain fixed when editing an existing source. The catalog checks scoped read and write grants independently. A successful save response must confirm the same binding and next revision before the console clears its pending request.

## Mixed panel contracts

The resource ID selects the endpoint, credential and sync state. A provider type
and its API version identify the contract for that ID. Editing either field on
an existing ID returns a conflict. A new resource can use a different contract.

The EXT-05 PostgreSQL test stores two Remnawave instances alongside separate
x-ui and 3x-ui descriptors. It attempts to substitute each descriptor's type
and version independently. After switching the active Remnawave instance it
checks the worker's view of all four records. The two reserved descriptors
must still have no credential or successful sync. Their synthetic version
labels do not identify supported API releases.

The registry test also rejects two active instances and attempts to activate
either planned adapter. EXT-06 and EXT-10 limit this check to local fixtures.
Only one panel can sync at a time in version 1.0.

## Planned providers

The catalog reserves `panel.x-ui`, `panel.3x-ui`, `overlay.tailscale` and
`overlay.zerotier`. Operators can inspect their planned status. No connection
or successful health check follows from a saved descriptor. An authorized
attempt to activate an unimplemented provider returns `not_implemented`.
The permission checks apply before this response, so unauthorized callers
cannot use it to discover a resource.

The [catalog tests](https://github.com/nd4y/syn443-control-plane/actions/runs/50708530179/job/156478141177)
check access, activation and the absence of scheduled work. The
[console and signer tests](https://github.com/nd4y/syn443-control-plane/actions/runs/50708530179/job/156478141156)
check that unsupported requests stop before any upstream call and that
ordinary routes and adaptive catalogs reject provider names in place of
transport types. A transport can still use a display label that matches a
panel name. The [browser tests](https://github.com/nd4y/syn443-control-plane/actions/runs/50708530179/job/156478141212)
verify the planned label and read-only controls on the source editor.

## Version 1 provider boundaries

[Control Plane checks on 98ad7739](https://github.com/nd4y/syn443-control-plane/actions/runs/50561721668)
cover the resource registry, PostgreSQL bindings, read-only adapter and subscription importer.

- EXT-06 permits one active Remnawave instance. PostgreSQL rejected simultaneous activation
  of a second instance. The import tests accepted equivalent supported subscription
  formats without requiring the issuing panel's API.
- EXT-10 covers the extension contract. Two synthetic resources used the same external
  user ID. Their credentials, source bindings and states stayed separate when the
  active resource changed. The adapter rejected a foreign resource binding before
  sending a request. Concurrent synchronization across panels is outside version 1.
- OVL-03 reserves Tailscale and ZeroTier names. The server refused the NetBird engine
  for another provider. Both records stayed inactive with no scheduled work.
  [Android tests on the tree merged in PR 427](https://github.com/nd4y/syn443-android/actions/runs/50557911977)
  also rejected identity reuse. On API 29, 35 and 37, a status request returned
  only availability metadata and never read NetBird state.

The test records are in the Control Plane core and catalog reports and in the Android
JVM and emulator reports. These checks require no account with a future provider.

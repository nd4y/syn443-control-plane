# Control catalog service

The `control-api` and `source-worker` executables use separate restricted SQL
roles and owner-protected configuration files. Neither receives a signing key,
device-session grants, schema ownership or permission to create administrative
ACL. Run owner migrations/initial grants separately. The source worker only
loads and normalizes data; a successful source job is not a policy publication.

The control audience is `syn443-control-api`, with the explicitly pinned
`syn443-control-web` and/or `syn443-control-mobile` public clients. Device/chat
tokens cannot substitute for it. The API requires signed scope `syn443.control`,
key/token/body/origin-bound DPoP, a durable unique proof identifier and live SQL
object authority. Initial ACL actor IDs are the SHA256/base64url identity hash of
`issuer + NUL + subject`; display names/email/provider user IDs are not identity.
Sensitive mutations additionally require a signed, pinned IdP ACR plus OTP or
security-key AMR and authentication within ten minutes. Token refresh alone does
not extend that assurance window. IdP configuration must actually issue these
claims after strong authentication; the client cannot assert them.

The [closed API contract](../contracts/v1/control-openapi.json) defines supported
catalog actions. Unknown/missing/case-variant members, URL queries, cross-origin
browser requests, replayed proofs and stale revisions are rejected. Lost replies
retry the same operation ID and body with a new proof. Inventory exposes IDs,
names, types, quota/expiry and state, never outbound credentials. Source import
has a separate 10 MiB decoded budget. Ordinary identity and admin payloads retain their smaller limits.

Source inventory, details and save responses include a read-only
`providerType`. A URL feed uses `subscription.url` whether downloaded by
the server or by a device. Manual imports use `subscription.manual`. Only
a resource binding validated against a Remnawave instance uses
`panel.remnawave`. The type does not identify an individual panel or grant
access to a feed. Recipient permissions remain independent.

The encrypted source specification records the type. For older records
the server derives it from the immutable mode and resource binding without
writing on read. The next approved edit writes the type. An explicit
incompatible value makes the stored record unreadable. The field is absent
from the accepted source draft and the idempotency input, including retries
of operations recorded before this change.

The source worker has 40 seconds per claimed job inside its 60-second lease,
bounded HTTP time/size/redirect/DNS egress and no provider writes. Resource/source
revision, active head, lease and cancellation are rechecked at commit. HTTP
authentication failures preserve only the existing bounded valid snapshot;
explicit upstream user revocation/expiry removes eligibility.
The durable access denial is separate from refresh state: rename, credential
rotation or a later network/authentication failure cannot revive a revoked cache.

An unreadable response or HTTP 401/403 cannot produce a profile snapshot.
Its failed job is the quarantine receipt shown in source history. The existing source-read permission
covers the job ID, source revision, time and reason. SQL erases the input on
completion and records the outcome in the audit log. A new download uses a new
job. Neither the active snapshot nor a pending comparison is replaced. Only
a parsed snapshot can enter the review flow, with its own ID and hash.

Losing exactly 20% of profiles is within the automatic threshold. A larger
loss requires approval. Removing even one profile used by a published route
prevents approval until the dependency is resolved.

HTTP 410, an explicit provider revocation, confirmed expiry or spent quota
blocks the signer and retires the pending approval and cache validators.
A stale comparison, an old 304 or a previous successful operation receipt
cannot restore access. A review also waits for any leased or submitted device
fetch to finish. The console checks access again before sending an approval.
The database repeats the check under the source lock. If an older snapshot
expires naturally, the inventory and review page display the new candidate's
own deadline. The old snapshot remains ineligible for selection. A later response
without quota metadata cannot use the expired quota to discard this candidate.
An explicit denial or an expired source still prevents approval.

Once a provider has supplied a positive expiry, a new set of transfer
counters cannot remove it. Both a missing expiry and `expire=0` retain
that deadline on a full or conditional response. A missing date cannot
replace a pending review that depends on a confirmed deadline. A source
that has never supplied an expiry can continue to operate without one.

After expiry a fresh response must carry a future expiry. After quota
exhaustion it must report available capacity. A new eligible response that
still needs review sets internal access to `unknown`. Its new snapshot ID must
be reviewed even if the profiles match an earlier candidate. Neither selection
nor conditional fetch is permitted for the previous head. Only a successful
promotion of a fresh snapshot restores `allowed`.

Conditional HTTP validators are encrypted for the active snapshot and source
revision. A quarantined candidate cannot attach its validators to the previous
working snapshot. Manual promotion and legacy validators force one full fetch.

By default, server downloads identify the worker with `User-Agent: SYN443-Server/1`
on every request, including redirects. In this mode a custom `User-Agent` in a
stored credential applies only to device downloads. If a provider varies its format by user agent,
check that the server response matches the selected import format. For a feed
bound to the device or its IP, configure a device source. The worker cannot
take over a missed device download.

**Optional virtual subscription client.** Use this option only when the provider
has authorized a shared SYN443 client for this source within its device quota.
Register a separate virtual client with the provider. Never copy a phone's
identifier or rotate identifiers to avoid limits. In the source editor choose
`Заменить` and include `clientId` in the complete HTTPS credential JSON alongside
`url`. Use the same canonical lowercase UUIDv4 for this source in either download
mode. Omit the field for the default behavior. Empty strings and null are invalid.
Keep this value inside the encrypted source secret. In device mode the assigned
device receives it inside `DeviceSourceLease.credential`. Enable this option only
after the assigned client can read the field.

With `clientId`, both downloaders send `X-HWID` with that virtual ID and use
`User-Agent: SYN443-Subscription/1`. Omit `User-Agent` from `headers` or supply
that exact value. Credential validation always rejects explicit hardware headers,
including `X-HWID`. Only `Authorization`, `X-API-Key`, `User-Agent` and `Accept`
are supported in `headers`. The original HTTPS origin receives the configured
credentials. After a redirect to another approved origin, the virtual client
drops its ID and all source headers for the rest of the chain, even on a return
to the original origin. It keeps the fixed subscription agent and `Accept: */*`.
The default server worker also drops configured headers on origin changes.
Cache validators apply only to the initial URL. Quota, expiry, access checks
and review requirements apply to both modes.

The optional version 2 device endpoints carry the active validators in a lease.
The device signs a bounded binary result containing status, allowed metadata and
the provider body only on success. The worker accepts 304 only against the
leased working snapshot and updates quota without transferring profiles again.
Provider error responses carry a status only. The original endpoints still
accept and return the previous wire format.

A portable network plan can set `network.routeChecks` with a separate list of
TCP, TLS, HTTPS 204 or SSH banner checks for each configured outbound. Up to
16 outbounds and four checks per outbound are accepted. Invalid or unsupported
targets and incompatible paths are rejected in preview. Required checks
participate in activation on a client advertising `route.health.v1`. The
publisher rejects plans with these checks for clients that lack that capability.

The opt-in `network.routeFailover` pilot applies to one named internal
destination rule on Wi-Fi. It requires a noninterrupting selector with
two to eight concrete proxy paths and identical signed probes for the
selector and its members. The selector cannot also be the default route,
a detour for another outbound, or a DNS path. It is only issued to a
client advertising `route.failover.v1`.
Cache TTL and provider expiry remain visible even when the most recent refresh failed. Source recipient
changes require both share and receive authority; device-fetched data is personal.
Large removals are quarantined until an exact hash/head/revision-bound decision.
Review cannot approve expired/quota-exhausted access or dangling profile references.

Device fetch sources carry an immutable `fetchDeviceId` in addition to the owner.
The API requires scope over both objects when saving the source. The compiler
rejects every other device, including another device of the same owner. Binding
an older unaddressed source drops its active snapshot pointer.

The SQL catalog can lease one pending fetch to the addressed device and accept
its bounded, encrypted input. The regular worker starts normalization only after
upload. The lease, source revision and snapshot head fence expired work and
lost responses. The device API accepts proof-bound claim and result requests
only from a live session for that owner and device. Enable `deviceFetchEnabled`
on the catalog API and worker and configure `SYN443_DEVICE_FETCH_KEY_FILE` on
enrollment API with the owner-only catalog encryption key file. It is distinct
from the identity encryption key. Apply the scoped view grants before enabling.

This runtime path schedules sources permitted in the generic Wi-Fi context.
The Android supervisor fetches on validated physical Wi-Fi while the VPN is On.
Conditional provider refresh, separate home/cellular classification and actual
provider/device acceptance remain open. A failed fetch leaves the existing
authorized snapshot subject to its original expiry.

For a known allowance, `source.snapshot` includes `trafficBytes.used` and
`trafficBytes.limit` as unsigned decimal strings. The largest counter is
`18446744073709551615`. A zero limit denotes an unlimited allowance. The
existing numeric fields in `snapshot.quota` are retained for compatible clients.
For an empty 200 or 204 the device v2 result must include `empty: true`, the
status and optionally the quota header. Any body, ETag or modification date
invalidates this result. An unmarked empty 200 still fails frame validation.
The worker and server fetch path both check expiry and exhaustion first.
For a nonempty HTTP 200 labelled text/html the device sends only status,
`html: true` and an optional quota in the signed v2 result. In particular,
a profile-looking login page cannot be promoted as a provider response.
The server rejects combinations with empty, validators, other statuses or
a payload. It rechecks expiry at completion before reporting invalid content.
Older clients did not send the media type. Their raw bytes do not establish
whether the provider marked the response as HTML.
An empty response alone cannot replace the last usable snapshot or update
its validators. A 304 still requires the current conditional snapshot.
Upgrade the catalog worker and enrollment API together before deploying the
new Android client. Older servers reject the new frame without importing it.

The console uses `snapshot.quota.observedAt` for the time the provider reported
the counters. A later subscription fetch can update `snapshot.observedAt`
without refreshing those counters. An unknown quota omits `trafficBytes`.

Runtime files use `SYN443_CONTROL_CONFIG` / `SYN443_SOURCE_CONFIG`. Their schema is
the closed `catalog.RuntimeConfig`; verified remote PostgreSQL TLS is mandatory.
API listeners are loopback-bound and serve HTTPS behind an owner-configured ingress.
Fixture HTTP and literal-loopback provider access are separate owner-only process
settings, absent from all resource/source mutation DTOs. All binaries are built
and scanned in GitHub Actions. Actual service deployment and real users are not CI.

This is the catalog service stage of M2/M3. Dynamic compilation/signing, the full
web/native administrative UI, managed invitations/overlay and final physical
acceptance remain required. See [the completion map](m2-m3-completion.md).

## Signer selection boundary

`PrepareSelection` selects only requested normalized profiles for an independently
verified user/device target and one permitted network mode. Personal device-fetch
sources never become shared data. Only explicit user/device grants are consumed
at this stage; a supplied group name is not membership evidence. The returned
server-private data omits provider API credentials and subscription URLs. Stable
profile IDs are independently recomputed from each source salt and selected
outbound, in addition to schema, ciphertext and snapshot-integrity checks.

The dependency ticket binds source/head/hash/share/resource revisions and clamps
the publication lease to current source freshness, validity and quota expiry.
A signer must call `Lock` in its final SQL transaction. Revocation, new heads,
sharing changes, provider disable/rotation and deadline expiration then prevent
publication, while an authorized last-known-good snapshot survives a transient
refresh failure. The network compiler resolves static and adaptive references
through the catalog. It rejects a missing profile and checks the selection again
under lock before committing the publication.
No device/API caller may supply its own owner or inferred group membership.

The optional identity publisher role can read only compiler-required columns;
fetch URLs, provider tokens, source jobs and ACLs remain denied. A dedicated
non-authoritative integer column permits PostgreSQL SHARE row locks without
UPDATE rights on any real source/resource setting. The source worker and control
roles retain their existing boundaries. Actions tests exercise the restricted
role, actual SQL races/cancellation, expiry/quota, corruption and memory bounds.

## Private network drafts (acceptance pending)

configuration.draft.get and configuration.draft.put handle only the current
verified administrator's own proposal namespace. Each explicit target also needs
live configuration.drafts.read/write ACL. The response body is private authorized
editing data, not inventory/telemetry; profile credentials remain source references.
Saved proposals use encrypted SQL, CAS, actor/ID/revision AAD and stable-operation
receipts. SavedAt is server-owned (zero in a put request). The portable plan is
bounded to256KiB and its put envelope to270336 bytes. Unknown/native fields and
numeric/null substitutions cannot become active settings. There is no side effect
on active configuration, source assignments, signing or provisioning.

Draft save does not require fresh MFA because it has no publication authority.
Independent preview/approval/publication still requires its own current strong
assurance and immutable target/base/dependency/impact fences. Discard/retention,
inventory, complete supported settings and web/mobile editors remain open.

The initial [control console](control-console.md) now consumes source/profile metadata
and actor-private draft get/put through a separately scoped OAuth/DPoP BFF.
Its exact Actions acceptance is pending; publication and the full panel remain open.

## Terminal source input erasure (new source, acceptance pending)

Raw manual/device import bodies are temporary encrypted job input. A SQL trigger
erases that input and the execution lease when a job succeeds, fails permanently,
is cancelled or reaches its deadline/retry limit. Terminal phases cannot be
reopened in place. Operation identity, keyed body hash, outcome and audit remain
available for idempotent replay; an administrative retry must create a new job.
Transient queued retries retain the encrypted input and existing fencing rules.

Each ordinary claim also scrubs at most32 terminal input records left by older
workers, using an indexed predicate and row locks with SKIP LOCKED. It does not
delete snapshots, receipts or audit, change a live job or acquire additional SQL
privileges. PostgreSQL tests exercise each terminal path, replay, late leases,
attempted reintroduction, retry preservation and bounded legacy cleanup.
Broader snapshot/history/outbox retention remains a separate open requirement.

Deadline and exhausted-retry cleanup also runs in batches of at most 32 jobs
and skips rows locked by concurrent work. The worker can claim eligible work
in the same transaction. The periodic schedule adds a stable per-source offset
of up to 10 percent to the configured interval and never schedules past source
expiry. Transient retries add up to 20 percent to the existing exponential delay.
Offsets do not move a provider request earlier.

The control console reads the selected source's job history with `job.list`.
Each page contains up to 20 jobs in reverse creation order with a stable cursor.
The request requires the existing control session, body-bound proof and live
source-owner read permission. Cursor lookups are scoped to the same source.
Queue phase, attempt count, reason and the earliest retry are visible. The
response omits request bodies, provider credentials and worker lease secrets.
The console clears the visible history when the source or session changes.

## Reserve probe cooldown

For a signed internal Wi-Fi failover plan, the operator can enable
`network.routeFailover.probeCooldown` in a draft. With no rollout share,
the preview requires every selected recipient to have negotiated
`route.reserve-cooldown.v1`.
Existing approval, source checks and independent publication still apply.
The publisher signs the capability alongside the unchanged proxy graph,
with a device-key-bound policy. Shared account grant templates cannot
opt into the rollout. Turning off the option leaves the legacy behavior
in the next reviewed policy revision.

Saving the option in a private draft does not activate it. To publish to a
fraction of an approved group, set `probeCooldownRollout` to a stable
lowercase ID and a share in basis points (0 to 10,000). The publisher
hashes that ID with the enrolled device ID. Raising the share with the
same ID preserves existing members. Devices without support and devices
outside the share receive the legacy behavior with the same proxy graph.
A new approved publication with share 0 stops this rollout. No hashes or
recipient IDs are added to policy diagnostics. Independent decision
bundles, measurement gates and automated progression remain separate.

## Conservative failover algorithm

For an internal Wi-Fi selector, set `decisionRevision: "m4-confirmed-v1"`
to require three independent failure confirmations and 60 seconds between
switches. Omit it for the baseline (two confirmations, 30 seconds).
`decisionRollout: {"id":"synthetic-algorithm","basisPoints":2500}` selects 25%
of compatible devices already approved for the plan. An unchanged ID keeps
the cohort stable as the percentage grows. Set zero basis points to return
the cohort to baseline. The selection is independent of the reserve probe
cooldown cohort and changes neither routes nor access. With no percentage,
every targeted device must advertise `route.decision.v1` before publication.

## Signed failover thresholds

In the configuration draft, choose **Консервативный** under **Алгоритм переключения** for an internal Wi-Fi selector. Enter a positive program revision, choose 3 to 6 independent failed checks, and choose a minimum interval of 60000 to 300000 milliseconds between switches. Click **Применить пороги к черновику**, save the draft, then publish it to the intended devices. A switch also needs a fresh successful check of an authorized alternative.

For example, a program at revision 7 with four confirmations and a two-minute interval uses the following fields in the existing failover plan.

```json
{
  "decisionRevision": "m4-confirmed-v1",
  "decisionProgram": {
    "revision": 7,
    "confirmations": 4,
    "minSwitchIntervalMs": 120000
  },
  "decisionRollout": {
    "id": "example-pilot",
    "basisPoints": 2500
  }
}
```

The publisher selects eligible devices using the existing cohort assignment. Devices in treatment must advertise both `decision.bundle.v1` and `route.decision.v1`. With a percentage rollout, incompatible devices retain the baseline. An explicit assignment without a percentage requires both capabilities. The issuer signs the program against the enrolled device key, configuration hash and lease expiry, then includes it in that device's policy.

To restore the conservative defaults of three confirmations and 60 seconds, clear the program revision, apply the thresholds to the draft and publish a new policy. To send the percentage cohort back to the baseline algorithm, set its treatment share to zero and publish.

## Permanent control group

For example, `{"id":"synthetic-algorithm","basisPoints":5000,"controlBasisPoints":1000}`
reserves 10% of eligible devices on the baseline and selects half of the remainder
for treatment. At 100% treatment those same control devices still receive the baseline.
Existing plans without a control share retain their original assignments.
The authenticated device ID determines membership. Keep the rollout ID and reserved
share fixed while increasing or decreasing treatment. Changing either reassigns
some devices. Decision and cooldown rollouts can share a control group by using
the same ID and reserved share. Their treatment assignments remain independent.
A zero treatment share stops the rollout for the next approved policy.

### Pause a rollout

Select the pause control in the route draft for the algorithm or the reserve
probe setting, then apply it to the draft. The group preview accounts for the
pause before publication. A paused rollout sends the baseline configuration to
devices outside the permanent control group. The group ID and both percentages
stay in the draft. Clear the pause and publish a new approved revision to
resume using the same predefined groups. Devices apply the change when they
receive the approved policy. Existing publication and authorization checks
apply to both operations.

On the device card, an approved pause of the Wi-Fi decision experiment
shows the approved configuration, the issued baseline policy and the device
confirmation separately. The same readback applies to a treatment share of
zero. The issued policy must match the approved configuration and use the
baseline algorithm. The device confirms the pause with a current committed
receipt for that policy revision. A degraded application, a rollback, a
missing receipt and an expired receipt each have a separate status.
The card expires this evidence even when it stays open. The readback covers
the selected device. Cohort quality comparisons still require comparable
observations and exposure counts.

### Use the previous algorithm thresholds

Compare the two published versions on the device card and select **Черновик
отката алгоритма**. This option is available when both versions use the
confirmed decision program for the same Wi-Fi internal selector and the
thresholds changed. The console rechecks the current publication and prepares
a draft on its current revision and approval deadline. The draft takes the
confirmation count and switch interval from the previous version and advances
the program revision. Current routing, layers, rollout and cooldown settings
stay in the draft. Save it separately, review the preview and confirm
publication with the existing authorization flow.

In the route draft editor, enter the rollout percentages and a device ID, then
choose **Проверить группу**. Each configured feature reports its own treatment,
permanent control or unselected baseline assignment. The preview accepts
unsaved percentages and uses the publication allocator. An ID can be checked
before enrollment. The device card shows the policy actually issued after
eligibility and capability checks.

### Compare rollout observation coverage

In **Публикация**, check the result of the Wi-Fi group publication in the
same tab. When the published revisions match every reviewed recipient, the
**Покрытие выборки Wi-Fi** card appears. Enter the expected Android build
number and select **Загрузить наблюдения**. The table shows the two groups'
aggregate counts, the snapshot time and any coverage gaps. Changing the
build or leaving the section clears the displayed result. Editing the
proposal or its draft ID also clears the approved coverage context and
discards any delayed read. Completion of an earlier publication still
reports its mutation outcome without restoring that cleared context.
If both groups have enough comparable observations but the snapshot is not
ready, the card also shows the server's minimum time since approval as a
possible remaining condition.

Send version-one `configuration.rollout.preflight` to `/v1/control/action`
with `device`, `revision` and `hash` from a member's exact approved group
configuration and the expected Android `build` number. This read uses the
existing control session and the current read grants for the group, every
recipient and their layers. The approved proposal defines the fixed roster.
The read returns aggregate counts and leaves an audit record.

The report covers a single internal Wi-Fi decision rollout with identical
effective plans, a permanent control cohort and no separate probe-cooldown
rollout. Each arm counts eligible devices, confirmed issuances and reported
activation outcomes. Comparable runtime observations must follow the same
current policy's committed activation by server receipt order, be at most three minutes old, and
report Wi-Fi and the requested build. Older, missing or inactive observations
are unknown. A receipt in the activation second is also unknown because the
server cannot establish the order. The API cannot tell why a device did not send an observation.

`snapshot_ready` requires at least two comparable devices in each arm, no
coverage gaps among the eligible devices and approval at least 15 minutes
earlier. The age measures elapsed time since approval. The panel requests
`detail: "health"` to split comparable devices by online, recovering and
other phases. It also counts reports received within that same 15-minute
interval after device activation, using server timestamps for both receipts.
This last count overlaps the phase counts. A report received before activation
is unknown even when the device clock leads the server. Older callers omitting
the detail field retain the previous response shape. The panel warns about
non-online devices even when coverage is sufficient. Each runtime row gives
one point in time. `activation_failure` reports a degraded activation or a
rollback; `insufficient_coverage` means the coverage checks were unmet. These
states leave activation, rollout progression and policy unchanged. Rollout
quality requires measured exposure time, outcome data and controlled comparison
of any mutable downstream proxy resources.

## Replay the freshness of route evidence

Open the simulation in the drafts section before publishing. The baseline uses
the evidence TTL from each frame. The trial changes only that TTL, in
milliseconds. Both passes use the common route selection algorithm on exactly
the same measurements. The report counts identical routes, changed routes,
loss of a route, gain of a route, and frames with no route in either pass.
Expand a traffic class to see its outcomes and why the trial rejected candidates.
Outcomes count frames. Reasons count candidates, so one lost internal route
can have several rejected alternatives. Neither route identifiers nor raw
observations appear in the comparison. Requests from older clients keep the
original six aggregate counts.
A longer TTL can select older measurements; a gained route is a simulation
outcome and does not establish current reachability.

Run the bundled public contract scenarios or supply a JSON array of aggregate
decision requests matching `contracts/v1/decision-request.schema.json`.
To make a small synthetic trace, take the `input` objects of two cases in
`contracts/v1/decision-vectors.json` and put them in one array. Up to 64
frames and 64 candidates per frame are accepted. The file limit is 255 KiB.
The console returns aggregate counts, performs no live probes or writes, and
discards comparisons when the operator changes the inputs. This replay covers
snapshot ranking; on-device shadow observation and automatic rollout gates
remain separate requirements.

## Home Wi-Fi proof for adaptive routes

An adaptive network draft can assign one TLS service in `network.homeProof`.
Supply its DNS certificate name in `hostname`, its private IP literal in
`address`, the TCP `port`, and the SHA-256 digest of the leaf certificate's
SubjectPublicKeyInfo in unpadded base64url as `spkiSha256`. Choose a service
reachable over the intended home network. Use a private IPv4 or IPv6 ULA
address; the name is for SNI and certificate verification. The client needs
no DNS lookup of that name. Retain ordinary TLS certificate and hostname
verification when deploying or rotating the key.

Publication requires the authenticated target to advertise
`network.home-proof.v1` along with adaptive routing. This declaration scopes
a handshake to the named service. It grants no direct application traffic,
trust exception, location permission or access to additional endpoints.
An unreachable or changed service leaves the client on its ordinary Wi-Fi
policy. Previously enrolled clients retain their earlier configuration.

## Replacing a subscription profile in use

In **Настроить источник**, open **Профили в маршрутах**. With `sources.read`
for the source owner, you can see distinct profile IDs in groups of 32.
**Обновить зависимости** refreshes this list without discarding source edits.

The preview counts device/profile pairs and layer references separately.
For example, if two devices inherit the same profile from the same revision
of a template, the preview shows one profile, two device/profile pairs and
one layer reference. A second alias on the same device does not increase
these counts. Different contributing versions of the same layer count separately.

The publisher records the effective source and profile fields of static routes.
If different layers supplied those fields, each contributes a reference.
Adaptive candidates use the origin of the encoded bindings. Independent catalog
records contribute to the same counter. These older records omit the layer
kind, so an administrator cannot infer a unique number of layers from the total.

The preview omits recipient identities, layer names and configuration bodies.
It excludes drafts and superseded fields. Older servers can return the list
without counts. While the publisher verifies earlier configurations, both
counts are lower bounds. An unavailable preview leaves usage unknown even
if the previous list was empty. Check the recipient and effective plan before
disabling the source.

After a successful save, the source list retains the other rows and the
current page. The saved row shows its new revision. Closing the old profile
snapshot prevents it from being mistaken for the new version. If another
change superseded a disable receipt, reload the list for the current state.

### Replace a profile in a personal draft

1. Open a saved personal draft with a static plan. Save any edits first.
   Return to the source settings. **Замена в открытом черновике** requires
   complete dependencies and an exact source and profile match in the draft.
2. Select the old profile, enter the ID of a different source and its profile
   ID, then choose **Показать замену**. Review the draft revision and the
   affected outbound tags.
3. Choose **Заменить в открытом черновике**. The console reads the original
   source and dependencies again, checks the saved draft and verifies the new
   profile in the active snapshot. It checks the source revision, active
   snapshot ID and expiry deadlines again before editing the local plan.
4. Choose **К личному черновику** to review the plan. Only the matching
   references change. Tags, chains, balancers, routing rules and identical
   profile IDs in other sources remain intact. Save and publish separately.

These reads require `sources.read` for both owners and
`configuration.drafts.read` for the target in your own draft namespace.
Saving requires `configuration.drafts.write`. Publication checks recipient
access independently. The console does not rewrite other drafts, adaptive
plans, layers or issued settings.

### Stage a replacement for one assigned device

After saving the changed personal plan, open the current device card and
go to **Публикация**. In **Замена профиля**, compare the device and its
revision, both source/profile pairs and every affected tag. Choose
**Перенести замену профиля в слой**. Recheck the new layer proposal, save
it and request a preview. Publication still needs a separate confirmation.

The plan must be based on the displayed revision and hash. One device
layer must set the complete graph and both fields of every changed
reference. All occurrences of the same pair must change together. The
console checks every other field against the effective document, including
the network, activation checks, groups and chain order. It retains all
other layers, permissions, the network mode and the assignment deadline.
It advances only the device layer's proposed revision.

The button requests fresh reads of the draft, both source records, the
replacement snapshot and the assigned device. It checks the source mode,
expiry, age, quota and profile availability. Leaving the page cancels the
operation. A draft with unsaved edits cannot be overwritten. Access to a
source in the console does not prove a recipient grant. The publisher must
still validate that grant and the complete dependency set.

This transfer excludes inherited or split references, changes to several
different pairs, adaptive plans, group edits and bulk replacement.

### Disable a source

Clear **Включён**, review **Отключение источника**, select
**Подтверждаю отключение источника** and choose **Сохранить источник**.
The console warns about incomplete history and allows an explicit decision.
If dependencies are unknown, refresh them first. Before the initial write,
the console reads the binding, revision and dependency summary again.
A change cancels that submission. When a new device takes over the same
profile, the counters can stay the same. The API checks the recipients
and contributing layer revisions again inside the write transaction.

For an enabled source, copy `routeDependencies.impactHash` from `source.get`
to `payload.impactHash` in the disabling `source.put`. Include it even when
both counts are zero. Omit the field for creation, reactivation and ordinary
edits. The review belongs to one operator and source revision. It covers the
source status, provider availability, completeness and exact indexed set.
It exposes no recipient identity. If the server cannot provide a review,
the console still shows the information it has and blocks confirmation.

An HTTP 409 requires a new read and decision. If the reply was lost, repeat
the original request ID and payload with a new proof. A successful replay
returns the existing receipt after checking current rights. It does not
disable the source a second time. Before committing, the server checks the
locked grants, session, relevant MFA and review or receipt deadlines again.
A request that crosses a deadline while waiting for concurrent work cannot
leave a source change, receipt or successful audit entry behind.

Disabling requires `sources.read` and `sources.write` for the owner.
Device fetch also requires
`sources.receive` on the bound device. Removing a stored fetch credential
requires fresh MFA. Existing sources can be stopped after expiry without
renewal. A stopped Remnawave panel still requires `resources.bind` and allows
only the existing enabled source to be disabled with its binding, name,
format, refresh interval and network modes preserved. Keep the secret and
leave validity and maximum staleness unchanged or shorten them.

The server marks queued and running jobs as cancelled and blocks new
issuance from that source. Devices can keep previously issued settings until their
existing limits take effect. Replace or disable the affected routes separately.

### Published references

When a feed drops a profile in a published configuration, the worker quarantines
the candidate. Manual approval checks the same current references. Publish a
replacement route for each affected recipient, then review the candidate again.
The check includes static aliases and adaptive candidates from the effective
configuration. A preview or an unsuccessful publication leaves the references
on the current revision.

After upgrading the catalog and configuration schemas, the configuration worker
indexes one historical head on each idle iteration. It opens the stored proposal
and verifies the original signed preview. A pending device/profile index
keeps removals in quarantine. The publisher can still evaluate additions.
An older publication with verified device/profile pairs can lack layer origins.
In that case the removal check still uses the verified pairs, while the
console marks dependency counts as incomplete. The publisher replaces the
two indexes in one transaction. If it cannot verify the historical evidence,
it leaves the existing indexes in place and delays that configuration's next
attempt for 15 minutes. Reindexing preserves the device key,
configuration revision, approval time and offline lease.

## Refresh an existing subscription

Choose **Обновить профили** once. While the job is queued or running, use
**Проверить задание** to read its progress. The console enables a new
refresh after the selected job finishes. An unrelated history entry or an
older page cannot complete the operation.

If the source changed or another download was already pending, load the job
history or open the source again. If the reply was lost, **Повторить операцию**
sends the same request ID and payload. Discarding that retry leaves any accepted
server job running. Check the history before starting another download.

### Signed refresh events

Run the regular `source-worker` for scheduled downloads and queue processing.
A source can use a 3600 second refresh period. Scheduling adds a stable
per-source offset of up to a tenth of the period and honors the source deadline.
An administrator can still request a manual refresh from the panel.

Providers that support signed events can request an earlier refresh. The
optional receiver is a separate `source-worker receive-source-events` process.
Keep the regular worker running. The receiver only queues an existing server
source. It accepts no address, user credentials, profile, or policy. It never
publishes a configuration. The normal worker and review process handle each job.

Configure the worker role with `SYN443_SOURCE_CONFIG`. The receiver also needs
these four variables. It opens no listener unless explicitly started.

| Variable | Value |
| --- | --- |
| `SYN443_SOURCE_EVENTS_LISTEN` | Numeric loopback address and port |
| `SYN443_SOURCE_EVENTS_CERT` | TLS certificate chain in PEM format |
| `SYN443_SOURCE_EVENTS_TLS_KEY` | Matching private PEM key file with owner-only access |
| `SYN443_SOURCE_EVENTS_FILE` | Owner-only JSON file of up to 65536 bytes |

Set `version` to 1, `audience` to an identifier unique to this receiver
(16-64 ASCII letters, digits, underscores or hyphens) and `sources` to an
array of 1-128 bindings. Each source ID can occur once. Every binding has
five fields.

| Field | Required value |
| --- | --- |
| `sourceId`, `owner`, `revision` | Current catalog source ID, owner ID and positive revision |
| `publicKey` | Provider's 32-byte Ed25519 verification key, unpadded base64url |
| `minIntervalSeconds` | At least 60 seconds and at most the source's refresh period, up to 86400 seconds |

Reload by restarting the receiver after a binding or key change. A new
source revision needs an updated binding. Only active server-mode sources
with unknown or allowed provider access can queue work.

Deliver an HTTPS `POST /v1/source-events` to the loopback listener. A trusted
local ingress must preserve the exact body bytes, require TLS, bound traffic
and avoid recording bodies or signatures. This feature adds no public route.
Use `Content-Type: application/json` and one `X-SYN443-Signature` header
containing the 64-byte Ed25519 signature of the exact request body, encoded
as unpadded base64url. Omit query parameters, authorization, cookies, content
encoding and trailers.

The JSON body has exactly six fields and at most 1024 bytes. Use
`type` = `syn443.source.refresh.v1`, the configured `audience`, `sourceId`
and `revision`, a random 16-byte `nonce` as unpadded base64url and an
integer `issuedAt` in UTC Unix seconds. A delivery must be 0-90 seconds old
at verification and after waiting for the database locks. The issue time
must respect the interval since the last sync or job activity.

| HTTP status | Sender action |
| --- | --- |
| 202 | The job was accepted or the same signed event already has a receipt. Check job history for the download result. |
| 404 | Check transport, signature, freshness, current binding and access. |
| 409 | Check for another active job or a nonce reused for different content. |
| 429 | Wait for the minimum interval before creating a new event. |
| 503 | The receiver is busy or unavailable. Retry the identical signed bytes only while fresh. |

Responses have empty bodies and disable caching. The receipt, audit event
and next scheduled refresh commit together. The catalog retains only keyed
digests of event content and nonce with the job. A lost response can be
retried while the event and source are still valid.

## Device subscription retry history

Open the subscription source and select its job history. A device job reports
download attempts on the phone and parsing attempts on the server separately.
A phone can resume its current lease. The next time shown for a *new* download
respects that lease, the eight-attempt limit, the job deadline and source expiry.
Once the phone uploads the response, the history shows the server processing
stage and its own retry budget.

### Explain a connection with an unavailable hostname

In the draft route preview, enter the destination IP. If the connection was made
to a literal IP, leave the address context at its default. If DNS was encrypted
or only an IP was observed, choose the option for an unavailable domain. The
preview then stops at an earlier domain-dependent rule whose outcome could
change the route. A matching CIDR can still confirm that rule, and a conflicting
application, port or transport can rule it out. The same reasoning applies to
IPv4 and IPv6. An IP shared by several hostnames supplies no domain evidence.

The preview uses only the facts entered for this query. It performs no lookup
and retains no destination history. DNS is reported as unknown when the hostname
is unavailable. The DNS step is inapplicable to a connection made to a literal
IP. OWN-04 remains partial pending equivalent evidence across live packet
classification and portable rule sets.

## Address refresh for local plans

This opt-in path is independent of enrollment and catalog publication. A local
plan can follow server address changes for selected VLESS exits. No selector,
credential, port, TLS option, transport option or rule changes. Both the worker
and the Android client check the SHA-256 of each original ASCII URI with just the
authority host replaced by one underscore. Order in the provider feed is
irrelevant. A missing, duplicate or changed selected entry rejects the entire
update for that source. Unselected entries are ignored. Direct mode must be
chosen on the device. A panel failure never changes the selected mode.

The source worker has no extra listener by default. To enable it, prepare a
version 1 private document with a `sources` array of 1 to 32 entries. Each entry
has `credential` (HTTPS URL, optional approved clientId and explicit single-host
private network exceptions), `keys` (1 to 64 distinct lowercase hex fingerprints),
`readers` (1 to 64 distinct lowercase hex SHA-256 digests of independent random
32-byte capabilities) and `minutes` (60 through 10080). No user headers, custom
root or redirect origins are permitted. Generate the virtual UUID only once
per authorized source. It identifies the service. It must not be copied from
a phone, used to circumvent quotas or retried with another identity.

Supply the private document on stdin to `source-worker seal-local-feeds` with
the owner-only worker configuration. Protect stdout as an owner-only file and
mount it read-only at `SYN443_LOCAL_FEEDS_FILE`. The AES-GCM envelope is bound
to the source encryption key with a distinct derivation context. Never place
the input, capability values or sealed artifact in version control, shell
arguments, access logs or CI. Configure a loopback socket with
`SYN443_LOCAL_FEEDS_LISTEN` and TLS with `SYN443_LOCAL_FEEDS_CERT` and
`SYN443_LOCAL_FEEDS_TLS_KEY`. At the HTTPS gateway forward only the exact
`GET /v1/local/addresses` path to the TLS listener. Verify its certificate.
Do not log request headers, enable CORS or permit caching by intermediaries.

A reader uses the unpadded base64url capability as a Bearer token over HTTPS.
It permits read access to one configured projection. The request has no query,
origin, cookies or body. Invalid requests get 404 with no body. A successful
response is version 1 JSON with `exits`, each containing only `key` and `server`.
Transient errors, including upstream 401 and 403, produce an empty 503.
The next scheduled check uses the same service identity. Explicit provider
revocation (410) produces an empty 410 and stops polling this credential.
A reader cannot select a URL, download a full subscription, publish, or
obtain other platform rights.
Remove its digest, reseal and restart the worker to revoke access. Rotate
capabilities together with the local profile if the device is lost.

The first authorized reader populates the in-memory address cache. Concurrent
readers share one request. Revalidation after the interval uses the validated
response metadata of that source. Expiry and quota exhaustion stop distribution
immediately. A later scheduled refresh can prove renewal with a full valid
projection. A missing deadline cannot extend a known expiry. A missing quota
cannot clear a known exhaustion. A fresh worker must fetch again. There is no
stale serving on failed validation.

An authenticated response can carry one eligibility claim, for example
`SYN443-Feed-Access: v1;quota=ok;expires=0`. The quota is `ok`, `spent`
or `unknown`. Deadlines use canonical decimal Unix seconds in
0..9007199254740991. Zero means no explicit deadline was supplied.

A 200 includes the approved addresses and one `SYN443-Feed-Age-Ms` header.
It measures time since the start of the last successful provider request,
rounded up to milliseconds. A cache read preserves that age. If a provider
returns a 200 or 304 without an explicit positive expiry, the service keeps
any known deadline. In that case the response carries a positive ceiling,
for example `v1;quota=unknown;expires=0;ceiling=1750000000`. Only a 200
with `expires=0` may include this last field. A device with no deadline
adopts the ceiling. Otherwise it keeps the earlier of the two deadlines.
The ceiling cannot prove renewal. Age still refers to the address check.

A 204 has no body and announces exhaustion or a past deadline. An empty 503
may carry a positive deadline and an unknown quota. It can establish or
shorten a deadline even when a provider changes an exit. For 204 and 503
claims, `SYN443-Feed-Age-Ms` measures time since the provider request that
established the restriction. If exhaustion and a deadline are both present,
the age covers the older observation. Retrying a failed request or inheriting
a restriction preserves the original observation time. After seven days,
or if that time is unreliable, the service keeps the restriction and omits
the age. Missing age cannot establish freshness over a newer direct check.

A 204 that reports both exhausted quota and a positive expiry also includes
`SYN443-Feed-Bounds-Ms: v1;quota=250;expires=4000`. Each field is the
independent age in milliseconds rounded up from the start of the corresponding
provider request, or `unknown` when the clock or seven-day limit prevents a
comparison. The combined age remains the larger of the two, and is omitted
if either is unknown. A client with a more recent direct observation may
apply a demonstrably newer quota block or shorter deadline independently.
These fields never authorize an extension, a new address or a quota reset.
No other status or reader receives this header.

### Optional provider usage for the subscription owner

Address readers receive no byte counters by default, even with one reader.
The owner can set `usageReader` in one sealed source to the exact lowercase
SHA-256 digest of one of that source's existing readers. Use a distinct,
owner-held capability. The grant belongs to the bearer, so do not select
a capability shared with another person. Omission disables the feature.
Empty, null, foreign or duplicate grants fail validation. To withdraw
the grant, remove it, reseal and restart the worker. Previously issued
configurations need no change.

Only the selected reader can opt in by sending one `SYN443-Accept-Usage: v1`
on its normal authenticated GET. Forward the header only to the local
worker. Never log request or response headers. Older clients see the same
status, headers and address JSON. An absent, duplicate or unrecognized
negotiation value suppresses counters without relaxing any access decision.

A 200 or an exhaustion-only 204 may carry one independent header,
`SYN443-Feed-Usage: v1;used=300;total=1000;ageMs=24`. The provider reports
aggregate bytes for the source, potentially covering multiple devices.
`used` is the overflow-checked sum of upload and download. Both counters
are canonical decimal uint64. An explicit `total=0` means no stated limit.
A missing header means unknown. Preserve integer precision and clamp
remaining bytes to zero for an exceeded positive limit.

`ageMs` rounds up from the start of the provider request that established
the counters. It must remain below the source interval. A cache hit or
a revalidation without counters cannot renew this timestamp. An expired
subscription, unknown time, clock rollback, failure or revocation returns
no numeric usage. Counters are informational. They never clear restrictions,
renew a lease, identify individual devices or replace a route measurement.
The worker never forwards the original usage header or provider validators.
Invalid readers cannot observe these claims or trigger provider refreshes.

The worker derives wall and monotonic readings from a single clock sample.
It uses the longer elapsed duration for reported ages, wall time for the
provider's absolute expiry and monotonic time for the next provider check.
A backward step in either reading between requests suppresses successful
projections and all ages until both readings catch up. A backward step
during a request invalidates that response for renewal, preserves restrictions
and starts the full retry delay at completion. Moving wall time forward can
retire an expired grant or a counter. It cannot authorize an early request.

Changing the template or credential requires explicit review and a new local
import. Tests use synthetic responses and a loopback TLS listener.

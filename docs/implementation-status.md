# Implementation and acceptance snapshot

## Invitation, routing and support chat acceptance

[Android main e07b93fb](https://github.com/nd4y/syn443-android/actions/runs/51252756329)
and [Control Plane main da61aeb9](https://github.com/nd4y/syn443-control-plane/actions/runs/51235941405)
passed all eight jobs in each repository. Each emulator on API 29, 35 and
37.0 passed 1,357 distinct tests. The table identifies the checks behind
the register entries. All workloads used controlled fixtures.

| Case | Evidence and limits |
| --- | --- |
| AC34 | `BootstrapTrustTest` and `LoginControllerTest` reject link and account substitution. `TestSQLInvitationToPublisherToNormalSessionAndCancellation` covers role forgery, a first use exactly at expiry, replay, and an unchanged session owner. |
| AC36 | Three SQL tests exercise a real HTTP 503 response from the issuer, both before publication and during retrieval. The publisher already has its verification keys. `InvitationControllerTest` distinguishes a network interruption from an unavailable enrollment service and retries with the original key. A cold publisher without keys is outside this result. |
| AC47 | `PackagedSharedIngressTest` checks two groups through the native bridge, including NXDOMAIN from a local resolver. `ManagedFailoverTest` checks a failing shared target and independent paths. A DNS error category alone cannot identify a resolver. |
| AC48 | `DecisionTest`, `AdaptiveRuntimeTest`, `ManagedAdaptiveRoutesTest` and `FailoverAdmissionTest` check hard filters, stability history, estimated energy, latency bands, confidence, tie breaking and attempts to substitute a direct route. Physical battery use has separate criteria. |
| AC95 | `ChatStorageTest` checks rotated video and audio, cancellation after export starts and scratch-file cleanup. The composer tests cover cancellation with a blocked encoder and injected encoder and storage errors. Both [the PR](https://github.com/nd4y/syn443-android/actions/runs/51231332020) and main passed on all three APIs. Hardware codec coverage is separate. |
| AC97 | Android tests exercise hostile text and opaque files. The SQL and web suites check ownership on every part, inert download headers, safe names and credential exclusion. Playwright covers both web entry points. |
| AC98 | `enrolledChatRestoresMissingPartAcrossWifiLossWithoutRestartingVpn` verifies the interrupted queue across a background transition, Wi-Fi loss, a fresh tunnel exchange and foreground return. The first failed payload aborts the test. Separate SQL checks restore a message and attachment, resume a partial upload and replay after a database and API restart. |
| CHAT-03 | Real Keycloak fixtures cover PKCE, signed claims and DPoP. SQL tests withdraw privileges during upload and verify download authority per part. `TestChatAccessExpiryBlocksBufferedDownload` checks the deadline at one nanosecond before expiry, at expiry and after it for both login and refresh. |

The chat checks include all 15 required Playwright cases, each matched
to its source suite. The network and recovery results above concern their
specified fixtures. Carrier latency, provider access, battery life and
physical device coverage are tracked independently.

## Invitation and routing evidence

[Android 249](https://github.com/nd4y/syn443-android/actions/runs/51053644939)
and [Control Plane](https://github.com/nd4y/syn443-control-plane/actions/runs/51147451873)
verified AC35 with synthetic credentials. A lost claim reply and a lost
completion reply reuse the original key and request. The SQL test checks
one device and one session. The broker test checks a single reservation
and peer in a simulated provider. Live provider enrollment has its own
acceptance cases.

[Control Plane #485](https://github.com/nd4y/syn443-control-plane/actions/runs/51160927246)
checks AC37 with PostgreSQL. It revokes a first invitation, issues a
replacement for the same owner and verifies the key that receives the
signed policy. The test checks persisted records. It cannot attest to
camera input, process logs or a complete deployment.

The [archive status checks](https://github.com/nd4y/syn443-control-plane/actions/runs/51160781548)
cover a separate read grant, proof of the original request and a matching
receipt. A late response cannot replace the selected device or command.
Physical delivery, consent withdrawal during transfer and operational
enablement remain separate checks for AC74.

| Android check | JVM | Per emulator | Observations |
| --- | ---: | ---: | --- |
| AC47 | 2 | 10 | Shared entry, DNS and check service failures leave independent paths eligible. |
| CHK-08 | 9 | 4 | Check the entire 204 response, refuse redirects and require evidence beyond a status code for selection. |
| MOD-10 | 0 | 9 | Match the packaged engine, reject unknown versions and retire a frozen or crashed host before recovery. |

Each row counts selected tests in the Android 249 run above on API 29,
35 and 37.0. The [later run](https://github.com/nd4y/syn443-android/actions/runs/51128298106)
repeated these cases. The AC47 tests supplied controlled failure reports.
The later Android 279 checks above exercise the packaged native bridge.

[Android #545 on API 35](https://github.com/nd4y/syn443-android/actions/runs/51142482674/job/157976478967)
exposed a native codec crash during cancellation. The later Android 279 runs repeated cancellation and
cleanup on all three emulator APIs after that failure.

## Verified requirements and acceptance boundaries

The following evidence is tied to the tested revisions. These links do not
identify the revision deployed on any server.

| Scope | What ran |
| --- | --- |
| AC27 | [Control Plane](https://github.com/nd4y/syn443-control-plane/actions/runs/51095328216) rejected a stale publication when the web client and subscription changed together. The mobile client selected a DNS value, prepared a new preview and retained the web edit and new source. [Android](https://github.com/nd4y/syn443-android/actions/runs/51053644939) verified merge choices separately on the JVM and three emulator API levels. |
| AC60 | [Route checks and editor](https://github.com/nd4y/syn443-control-plane/actions/runs/51056369276) verified the exact HTTPS body digest through editing, publishing and issuance. A status code remains available for a diagnostic check. Automatic selection requires independent application evidence even for nested alternatives. Device-side endpoint attribution is evaluated separately. |
| AC96 | [PostgreSQL and browser tests](https://github.com/nd4y/syn443-control-plane/actions/runs/51056369276) rejected access after administrator revocation at upload and after completion, before send. Both web clients blocked stale prepared and resumed uploads. Device queue ownership is covered by Android tests. |
| AC97 | [SQL, HTTP and web tests](https://github.com/nd4y/syn443-control-plane/actions/runs/51056369276) exercised per-part ownership and revocation, fixed attachment headers and inert HTML/SVG downloads. Hostile text remained text. Synthetic credential sentinels stayed out of the checked SQL tables, responses and standard logs. |
| AUTH-05 | [PostgreSQL](https://github.com/nd4y/syn443-control-plane/actions/runs/50998906753) verified repeat revoke, fresh cleanup, restore fencing and revocation replay. [Android](https://github.com/nd4y/syn443-android/actions/runs/50870408963) verified local erasure, a frozen engine during logout and late completions on API 29, 35 and 37.0. Provider-side invalidation is tracked separately in AC22. |
| SUB-05, SUB-08 and SUB-09 | [Fetch and isolation](https://github.com/nd4y/syn443-control-plane/actions/runs/50865649890) and [imports and quarantine](https://github.com/nd4y/syn443-control-plane/actions/runs/50877531638) exercised five formats, response and time limits, unchanged validators, rejected local dial targets and profile loss boundaries. |
| AC02 | [Mixed sources](https://github.com/nd4y/syn443-control-plane/actions/runs/50537170881) covered three independently owned inputs and signed delivery in SQL. The fixtures used synthetic credentials. |
| ARC-05 and AC67 | [Graph bounds and UI preview](https://github.com/nd4y/syn443-control-plane/actions/runs/50903187782) and [Android traversal](https://github.com/nd4y/syn443-android/actions/runs/50870408963) exercised 500 profiles, complete finite search and continuation across a 64-state frontier. The planning clock was virtual. |
| AC24 | [SQL restore and rollback](https://github.com/nd4y/syn443-control-plane/actions/runs/50877531638), [historical APK](https://github.com/nd4y/syn443-android/actions/runs/50819794619) and [compatible rollback](https://github.com/nd4y/syn443-android/actions/runs/47724127120) covered migration, recovery and identity retention. No production database rollback or lower-version Android install was required. |
| AC70 | [SQL and identity tests](https://github.com/nd4y/syn443-control-plane/actions/runs/50877531638) and [emulator recovery](https://github.com/nd4y/syn443-android/actions/runs/50886627560) used disposable keys and exercised replay, competing claims, and loss of the original device key. |

[Group probe tests](https://github.com/nd4y/syn443-control-plane/actions/runs/50992193807)
check the URL authority, each effective exit and old-format TCP checks at
issuance. This is a subset of PROTO-01 and PROTO-03.

## Control Plane verification on 2026-12-22

[Main run 50946511938](https://github.com/nd4y/syn443-control-plane/actions/runs/50946511938)
passed all eight jobs for `82ca4dae`. The reviewed evidence includes
332 Playwright cases, of which 46 exercised the chat on the control surfaces.

- **Support chat.** A session change blocks both a prepared upload and a
  resumed upload before publication. Downloads require a fresh authorization
  decision for every part. The credential check covers the tested HTTP
  headers and bodies, eight SQL tables and the standard Go application log.
  It does not examine an external reverse proxy or a handset log.
- **Storage.** An owner can set pending and total byte limits, count limits
  and the expiry of new uploads. The default lifetime is 24 hours.
  Administrators must schedule the cleanup command. The limit change never
  rewrites existing reservations. Published messages have a separate
  [retention scope](support-chat.md#upload-capacity).
- **Route selection.** A status-only HTTPS result can be diagnostic.
  Automatic selection requires an independent application response on the
  same path. Review existing plans before issuing an updated policy.
- **Identity.** The isolated Keycloak tests exercise exact mobile redirects,
  S256, proof binding and refresh with the original key. Live connectivity
  and a new interactive login require separate evidence.

## Single overlay network

PROTO-04 was verified on the two main branches. The provider, resource,
network and device-local identity have separate scopes. Version 1 accepts
one active NetBird network. The additional provider names remain reserved.

- [Android 2a000c2e](https://github.com/nd4y/syn443-android/actions/runs/50870408963)
  passed all eight managed identity and assignment unit cases. API 29, 35
  and 37.0 each rejected both a second network behind a selector and a
  reserved provider with or without managed metadata.
- [Control Plane d5368621](https://github.com/nd4y/syn443-control-plane/actions/runs/50903187782)
  passed eight distinct Go and PostgreSQL cases across shared identity
  vectors, network preparation, signing, catalogue validation, malformed
  references and reservation.

Physical enrollment, handover and identity continuity during incompatible
upgrades remain separate checks. This result covers the one-network model.

The [bounded check-profile v2 component](route-check-profiles-v2.md) adds source
support for all/any/quorum and sequential stages while preserving legacy checks,
mandatory transport/exit gates and local proof/resource limits. Android advertises
the optional capability on new enrollment and can request it after an upgrade.
Assigning a profile requires a device with the approved capability. CHK-04 and
AC58 still require broader expression support and checks on an enrolled handset.
[Android capability negotiation](https://github.com/nd4y/syn443-android/pull/135)

Specification 0.9 contains 292 requirements and 98 acceptance
scenarios. Those numbers describe scope, not completed work or test counts.
This document supersedes repository-wide readiness claims in historical stage notes.

## Release evidence for Android 186

[Android 186](https://github.com/nd4y/syn443-android/actions/runs/50044569890)
passed all eight jobs, with 1,002 instrumented cases on each of API 29, 35 and
37. The final TCP group can wait for a verified alternative during a pending
scan. Its four-second confirmation budget includes the scan wait. This does
not establish a physical recovery percentile or acceptance on a second device.

[Control Plane](https://github.com/nd4y/syn443-control-plane/actions/runs/49653833044)
passed its eight checks. Attachment validation now preserves the support draft
and polling while a user corrects the selected file. The
[hourly comparison](telemetry-ingest.md) is separate from device handover
acceptance. Hourly summaries cannot establish a percentile for a union of
samples, and an empty hour cannot establish availability.

## Android 180 and mobile activation checks

[Android PR 406](https://github.com/nd4y/syn443-android/actions/runs/49519840383)
passed 990 instrumented tests per API on Android 29, 35 and 37. The
[merge](https://github.com/nd4y/syn443-android/commit/a82965c4a9e9fff6622a86e5b4a1ea675a685fe4)
has the same source tree. Network changes cancel stale physical DNS requests.
A Wi-Fi follow-up can align with the normal probe boundary. The emulator
waits for two ordinary checks on the original path before timing its first
DNS query. It neither retries that query nor extends its timeout.

[Control Plane main](https://github.com/nd4y/syn443-control-plane/actions/runs/49516283826)
passed eight jobs including 303 browser tests. AC12, AC13 and AC29 retain
separate physical acceptance requirements.

## Checking an assignment from a phone

After a single-device publication or a history restore, the panel checks
the returned device, revision and draft hash against the reviewed change.
It uses that receipt only in the same authenticated session. A newer
configuration on the same device cannot confirm the earlier operation.
If the publication response cannot be verified, the administrator can
still open the device card manually. An archived report describes the
device at the time it reported. Only a current matching activation
confirms application of the desired revision.

Browser checks use synthetic assignments. AC29 also requires a physical
administrator phone and a separate enrolled device on the deployed release.

## Private DNS answers in the route preview

For ROUTE-02, an operator can enter a domain and its resolved IP together.
The preview flags a private IPv4 or IPv6 answer when the draft selects a
named outbound. It distinguishes the system resolver from a configured DNS
path. An internal address can be intentional on a private network. The
preview does not look up the domain, test reachability, change the selected
route or suggest a public fallback. Compare each network separately.
A device probe is still required to establish reachability.

## Android 179 and network-specific DNS

[Android 179](https://github.com/nd4y/syn443-android/actions/runs/49444175214)
passed the native DNS tests with and without race detection. Each of API 29,
35 and 37 passed 986 instrumented tests. The
[merged source](https://github.com/nd4y/syn443-android/commit/38b045a94153419356029726d992a5f31df69001)
has the same tree. [Control Plane](https://github.com/nd4y/syn443-control-plane/actions/runs/49391072195)
passed all eight jobs.

The VPN resets its DNS router before acknowledging an underlay change.
Local replies keep the physical network as the cache boundary. Remote
resolvers retain caching on the current network. The emulator repeats
the same DNS question before the previous answer expires. Reaching an
internal address from a proxy still depends on the signed routing policy.
Multi-device and unplugged acceptance remain open.

## Android 178 and confirmation of network changes

[Android 178](https://github.com/nd4y/syn443-android/actions/runs/49364376855)
passed 986 instrumented tests on each of API 29, 35 and 37. The
[merged source](https://github.com/nd4y/syn443-android/commit/7cc53ab2a658695ccbeef71356ba91371570a7f2)
has the same tree. The controller waits for the current engine to confirm
the new path before admitting checks. The confirmation works without
diagnostic consent. Stale or late receipts cannot authorize a new path.
The mobile inventory distinguishes current activation problems from old
reports. Invitation review survives rotation and is revalidated on use.

[Control Plane](https://github.com/nd4y/syn443-control-plane/actions/runs/49371718142)
passed all eight jobs, including the PostgreSQL checks for rollout
observations and the [restore exercise](database-recovery.md). The
[rollout report](control-catalog.md) treats observations from the activation
second as unknown. The data cannot establish which arrived first.
AC12 and AC13 still require physical evidence.

## Android 177 and concurrent Wi-Fi

[Android 177](https://github.com/nd4y/syn443-android/actions/runs/49300623037)
passed the three named Wi-Fi selection tests and 973 emulator tests on
each of API 29, 35 and 37. The [merged source](https://github.com/nd4y/syn443-android/commit/e8522e189c8a30e33a37f0a1268aa829895e9911)
has the same tree. [Control Plane baseline](https://github.com/nd4y/syn443-control-plane/actions/runs/49279942493)
passed all eight jobs.

When two validated Wi-Fi paths coexist on API 31 or later, the client
uses Android's preferred physical network to break the tie. Missing or
ineligible hints leave the previous tie-break in place. An observation
still requires a verified VPN path over the expected active network
before and after the HTTPS response. AC12 and AC13 remain open.

## Android 176 and network handover

[Android 176](https://github.com/nd4y/syn443-android/actions/runs/49256967520)
passed 973 tests on each emulator API 29, 35 and 37, including a lost
refresh response followed by a pre-write failure, expiry, mobile DNS
draft recovery and the camera permission denial. The [merged source](https://github.com/nd4y/syn443-android/commit/e83bd65c7e899328e4b520a9ff38155cb282ca6a)
has the same tree as the tested pull request. The preceding
[Control Plane checks](https://github.com/nd4y/syn443-control-plane/actions/runs/49041010932)
provide the server baseline for this register.

An interrupted refresh may retry once on a different network in the same
VPN generation if waiting for the next ordinary retry would exhaust the
original replay window. The authorization deadline stays fixed. A validated
Wi-Fi path can use its existing early health confirmation after a TLS
handshake timeout. Each failed mandatory check must qualify independently.
The USB observer verifies the connected underlying network before and after
a response. It keeps the original start time even if the tunnel changes
networks later than Android's default route.

These results cover the Android components. AC12 requires a physical
two-device campaign. AC13 still requires the endurance and idle runs.

## Recovery and partial trial coverage

The [combined register](product-requirements.md) links source evidence
for all 292 requirements. Its component totals use the pinned revisions.
A component result alone does not prove end-to-end acceptance.

| Scenario | Component status | Remaining evidence |
| --- | --- | --- |
| AC13 | Planned | A physical 24-hour mixed workload and eight hours of idle or Doze with resource and restart evidence |
| AC31 | Partial | Lose panel access during a local trial and restore the authorized configuration without a publication |
| AC76 | Partial | Run deep diagnostics, peer checks, route search and telemetry during handover under shared limits, with cancellation acknowledged within two seconds |

[Android 173](https://github.com/nd4y/syn443-android/actions/runs/49028137663)
passed 960 tests per emulator on APIs 29, 35 and 37. Its source tree
matches the [merged commit](https://github.com/nd4y/syn443-android/commit/eb10f066c9d5b1a7b913fcbc0ed2b2eb5c3b075c).
The [protected run](https://github.com/nd4y/syn443-android/actions/runs/49039152132)
checks foreground expiry of an interrupted browser login, exact replay of a lost
refresh reply initiated from chat and recovery priority.
The contention fixture keeps prepaid charges after cancellation and gives
required checks priority over routine peer work. It uses a virtual clock.
Separate tests cover the one-use journal and the conservative trial deadline
on three emulator APIs. They do not activate a production trial.

[Control Plane](https://github.com/nd4y/syn443-control-plane/actions/runs/49031003327)
checks fresh authorization on a cold retry, original clock verification and
restricted storage of the first permit and issue audit. The PostgreSQL fixture
starts from the signed publication delivered by the ordinary Publisher. A change
to the live holder counter prevents replay. Android verifies
an actual Go-issued specimen independently from its own contract corpus.
The new authority has no production startup caller.

## Earlier test baselines

[Android 169](https://github.com/nd4y/syn443-android/actions/runs/48983962753)
passed 905 tests on each of API 29, 35 and 37 in the pull request.
The merged tree matches that test input. The [main run](https://github.com/nd4y/syn443-android/actions/runs/48995714213)
passed all eight jobs after retrying API 29. The first runner stopped
during emulator setup before APK installation.
The suite checks session replacement, cancellation of a peer check and a transient
pre-request TLS closure. The native test interrupts a separate TLS origin
behind a VLESS member and verifies the next transaction with a fresh request.
The Android health check can retry a qualifying closed handshake once within
its original deadline. Only the health check owns that retry.

Session renewal starts its replay clock just before the first possible HTTP
write. A connection failure before that point leaves the full replay window available.
Losing a reply or restarting the app preserves the original deadline. A
previously expired operation still requires interactive sign-in.

The cross-UID DNS and IPv6 test checks both apps and waits for two normal
health results in one network epoch. It sends each sample once.
An earlier API 35 run timed out on DNS A while AAAA and IPv6 succeeded.
The fixture recorded no matching A request. Reports now separate the stage,
outcomes and receipts without exposing challenge values. The observed
timeout does not establish where the packet was lost.

Manual checks of static routes in mixed policies now use routine slots.
The required recovery test fills 96 routine starts and confirms that an
unverified required route can still run. USB resource collection checks
both processes and the session. Its three-point trial cannot qualify for
endurance acceptance.

On an earlier physical build, a successful health check with a handshake retry
was followed by a separate application TLS failure on the same network.
A second control destination responded. Passing the automated checks does
not establish uninterrupted service, a cause for the failure, or the two-device
AC12 handover target. AC13 still requires real load and idle measurements.

[Control Plane](https://github.com/nd4y/syn443-control-plane/actions/runs/48979541945)
covers concurrent requests and a fresh process retrying after a lost
commit reply. The tests exercise [CONFIG approval](local-trial-config-retention.md) and
[verification by POLICY](local-trial-policy-reader.md), including the
[first permit and audit](local-trial-policy-custody.md). The hosted tests
use synthetic authority and a disposable database owner. Production installation, delivery and device recovery remain open for AC31.
The current client and server source pins identify automated test baselines.
The mobile pilot below used an earlier deployment.

## Mobile administration and history restore

On 11 December 2026 a physical administrator phone signed in through Keycloak
with fresh MFA and used the responsive panel to assign two policies to one
separate enrolled Android emulator. Restoring the original assignment through
History created a new revision. All three signed reports matched the active
configuration on the recipient. Each phase returned HTTP 204 through its VPN.
After restoration one interim check lacked a fresh result. The next check
succeeded without reconnecting. Continuous traffic was not measured.

The administrator phone retained its key, enrollment and VPN intent. Temporary
access was revoked after the run. This covers the browser workflow of AC29.
Native quick actions and acceptance across two physical clients remain open.
The later toolchain updates have their own hosted evidence.
[Android checks](https://github.com/nd4y/syn443-android/actions/runs/48768778888) ·
[Control Plane checks](https://github.com/nd4y/syn443-control-plane/actions/runs/48748950383)

## Adaptive XHTTP, legacy enrollment and database recovery

The protected Control Plane source compiles optional adaptive XHTTP XMUX and
requires the approved device capability and its policy-read opt-in. The
legacy enrollment path accepts the exact previously approved declaration
for the same device and key. A legacy login preserves the current approved
head and can still retrieve an eligible classic policy. The owner schema
widens the capability revision bound and adds count-only telemetry-erasure
receipts. The managed-configuration guard defaults to inactive for existing
devices. [Protected Control Plane checks](https://github.com/nd4y/syn443-control-plane/actions/runs/47716454266)

The restore drill starts from a backup taken before device withdrawal and
erasure. It replays the exact withdrawal and bounded erasure before request
admission and verifies that a sibling retains its technical telemetry and
signed policy. Live migration, activation of the optional transport on an
enrolled client, and production backup retention require their own evidence.
[Restore drill and Actions results](https://github.com/nd4y/syn443-control-plane/actions/runs/47718920857)

## Managed support source and physical Wi-Fi evidence

The reviewed Control Plane supports an exact-device reconnect suggestion from
the PatternFly console, with separate CONFIG approval and a first signed POLICY
permit. An enrolled client can acknowledge or dismiss the suggestion. Hosted
verification covers 51 named PostgreSQL outcomes including the complete
producer-to-device API path and an exact authorized retry. The owner can prune
expired records. The server also verifies stored ZIP framing and the typed
preview. Deployment and physical client acceptance remain open.
[Reconnect source and reviewed CI](https://github.com/nd4y/syn443-control-plane/actions/runs/46628501176) ·
[ZIP framing verification](https://github.com/nd4y/syn443-control-plane/actions/runs/46627369632)

The Android status request uses a foreground preview and an explicit send.
Its reviewed run passed 610 JVM and 778 cases on each of three Android APIs.
The earlier physical Wi-Fi test on installed version 161 kept the original
device enrollment, accepted a newer signed policy after Keycloak sign-in and
recovered app-tunnel traffic after Wi-Fi loss, native-process stop and reboot.
The measured case used Wi-Fi with USB connected. Physical acceptance of
managed support, cellular transitions and unplugged power behavior remains
open.
[Android status source](https://github.com/nd4y/syn443-android/actions/runs/46608641033) ·
[Android Wi-Fi build](https://github.com/nd4y/syn443-android/actions/runs/46496046356)

## Android VPN lifecycle and address families

The accepted Android source completed 817 instrumentation cases on each of
API 29, 35 and 37. The cases cover native host freezing and replacement,
interface changes, network loss, a newer Stop and the managed route checks.
The VPN routes both address families in the emulator. An explicit IPv6 deny
rule blocks IPv6 traffic while IPv4 stays available. The same test removes
the deny rule and checks IPv6 over the owned VPN.

These results cover the tested emulator routes and lifecycle events. The
release still needs acceptance on a physical dual-stack network and across
the cellular and background circumstances in the specification.
[Accepted Android test run](https://github.com/nd4y/syn443-android/actions/runs/46758324233) ·
[Android lifecycle and IPv6 cases](https://github.com/nd4y/syn443-android/blob/2aba5919627c604fd4b9d74a64d1c1584243510d/app/src/androidTest/kotlin/io/syn443/android/VpnLifecycleTest.kt)

## Embedded engine build identification (MOD-07)

The Devices workspace uses the reviewed Android v249 package metadata.
The catalogue lists sing-box and NetBird by their upstream source revisions.
A shortcut appears on the device card only when the client has reported
the matching build recently. An unknown or expired build cannot inherit
that shortcut. The revision labels describe the package. They do not prove
that either engine is running on a device.

The [Android main verification](https://github.com/nd4y/syn443-android/actions/runs/51053644939)
passed 1,194 instrumentation cases on each of API 29, 35 and 37.0.
The diagnostic screen test reads the packaged revisions before collection
and checks the displayed values. The diagnostic archive includes both full
hashes. The [Control Plane suite](https://github.com/nd4y/syn443-control-plane/actions/runs/50961942630)
checked the previous v227 catalogue and both shortcut states. A fresh matching report
opens the catalogue. An unknown build, an expired report or an absent report
leaves the shortcut hidden. Devices with reporting disabled can still receive
policies. Their last observation keeps its original timestamp.

Provisioning can select a packaged engine. The Android JVM suite rejected
links containing a module location or executable and enrollment with an
unknown module. A new binary requires a signed application update.
See [release admission](worker-and-release-acceptance.md) for the separate
upgrade and compatibility checks. Build labels alone cannot attest to the
contents of the installed APK.

## Personal policies (AC01)

Two independent test users signed in through Keycloak using authorization code flow with PKCE. They enrolled three devices and received distinct signed policies. Each device retrieved its own policy. The API rejected all six combinations that presented one device's token with another device's proof. This verifies the Control Plane scenario in hosted integration. Opening the pilot device from the deployed console uses a separate account and deployment. [Integration test](../integration/keycloak/personal_issuance_test.go) · [Protected run](https://github.com/nd4y/syn443-control-plane/actions/runs/45016543420)

## Managed reauthentication over Wi-Fi

An existing Android v158 installation repeated the normal Keycloak login
after the Android client received its default `syn443.enroll` scope. The
handset received a fresh signed policy and verified it for the original
device ID and key. The realm defaults and the web client's scopes were
preserved. The [hosted Keycloak check](https://github.com/nd4y/syn443-control-plane/actions/runs/45489898686)
also exercises scope issuance with a fresh login for each client.

During one physical Wi-Fi interruption, the Android client reported
`NoNetwork` and retained the same connection intent. It restored the VPN
automatically on Wi-Fi reattachment. A fresh IPv4 HTTPS request returned
`204` through the app-owned TUN before and after the interruption. The
first-launch user allow/deny matrix, captive portal, check-endpoint
failure and cellular recovery still require verification.

## Renewed policy acknowledgement on Xperia

The Android client reports a renewed signed policy after an owned VPN request
succeeds. A temporary installation on the enrolled Xperia recovered after all
five Wi-Fi disconnect and reconnect cycles. Fresh in-tunnel IPv4 HTTPS returned
204 after 14.265 to 15.579 seconds. The client kept the connection intent and the
original device binding throughout the test.

The same Actions APK subsequently passed 821 instrumented cases on each of
Android API 29, 35 and 37. After the final installation, the Xperia applied a
fresh signed policy, verified HTTPS through its VPN, and returned to its initial
disconnected state. Control Plane readback confirmed that policy as active. The
physical tests used USB debugging and Wi-Fi with airplane mode enabled.

A connected reboot restored in-tunnel HTTPS after 48.515 seconds, before the
first request to the app's control interface. After a test-induced crash of the
app's native process, its replacement served in-tunnel HTTPS after 8.969 seconds.
The VPN intent survived both tests. The phone returned to its initial Wi-Fi,
display and VPN settings.
[Android CI and artifacts](https://github.com/nd4y/syn443-android/actions/runs/46797547711)

## Policy publisher restart after grant expiry

The packaged worker starts with an expired grant and a valid grant for another
owner in the same private configuration file. It records the expiry diagnostic.
The fixture's API returns the eligible device's new signed policy over HTTP
and verified TLS. The startup tests also cover an entirely expired grant set,
duplicate owners and invalid active grants. [Operator procedure](enrollment-pilot.md#grant-expiry-and-cold-start) · [Protected process run](https://github.com/nd4y/syn443-control-plane/actions/runs/45474791888)

## Failed subscription refresh (AC03)

In the PostgreSQL integration test, an HTTPS provider returned an empty body, a malformed URI and an HTML document on consecutive refreshes. Each time the worker retained the last usable source snapshot and advanced a second provider independently. The publisher then issued a signed policy containing the retained profiles. In the mobile console, the source card offers review only for a distinct parsed candidate. It also reports a failed first download when there are no published profiles. [Worker and publisher test](../internal/deviceprovisioning/mixed_sources_postgres_test.go) · [Mobile console tests](../web-tests/source-review.spec.js) · [Protected run](https://github.com/nd4y/syn443-control-plane/actions/runs/45021785780)

## Subscription chain replacement (AC04)

The Control Plane verifies AC04 through the subscription worker, persisted source snapshots and the configuration publisher. When the first hop disappears from a six-profile feed, the previous snapshot remains active. Manual approval of the candidate conflicts while the published chain still uses the missing profile. After the administrator publishes a replacement, the same candidate can be promoted and the retained exit stays available. Four PostgreSQL cases passed on the reviewed source and again on protected main. [Integration fixture](../internal/deviceprovisioning/profile_dependencies_postgres_test.go) · [Source run](https://github.com/nd4y/syn443-control-plane/actions/runs/45008915397) · [Protected run](https://github.com/nd4y/syn443-control-plane/actions/runs/45011456943)

## Telemetry delivery after a lost acknowledgement (AC18)

The enrollment API accepted a newer batch before two older observations and deduplicated every replay. The standalone listener and its release container also committed an upload whose sender never read the response. After a restart and a newer upload, retrying the original batch returned the same ordered IDs. PostgreSQL retained the original observation times, versions and first server receipt. Seven integration cases passed on protected main. The Android delivery schedule and field deployment are tracked independently. [Database coverage](../internal/enrollment/telemetry_postgres_test.go) · [Listener and release container](../internal/enrollment/standalone_ingest_postgres_test.go) · [Protected run](https://github.com/nd4y/syn443-control-plane/actions/runs/45035206153)

## Resource-scoped external IDs (AC41)

Two synthetic API resources used the same external user ID. PostgreSQL retained distinct owner bindings, encrypted credentials, source assignments and health state. Changing which resource was active preserved both records. A second simultaneous activation was rejected. Three catalog cases passed on the reviewed and merged revisions. [Resource integration tests](../internal/catalog/resource_postgres_test.go) · [Protected run](https://github.com/nd4y/syn443-control-plane/actions/runs/45039968921)

## Enrollment and overlay evidence

The invitation link parser authenticates the service descriptor before discovery. The PostgreSQL tests follow an approved claim through publication into an ordinary device session. They also exercise an unavailable invitation database, prevent reassignment of an existing key and check that a revoked approval cannot complete publication. These tests cover the server portion of BOOT-02 and BOOT-03. Resolving the identity provider, reaching the enrollment API on a restricted network and fetching a usable first policy require separate network acceptance. [Invitation tests](../internal/invitation/boundaries_postgres_test.go) · [Publication tests](../internal/deviceprovisioning/invitations_postgres_test.go)

The NetBird broker issues credentials for a specific overlay and provider resource. Its management API updates and queries provider-side objects. Android separately verifies the embedded engine, route and traffic path. OVL-02 remains partial pending full lifecycle and device diagnostics acceptance. [Managed overlay](managed-overlay.md) · [Provider tests](../internal/netbirdapi/peers_test.go)

The earlier Android v135 checkpoint covered installation and proxy recovery. GitHub Actions passed 553 JVM tests and 641 tests on each of API 29, 35 and 37. The signed upgrade fixture exercised version 135 to 136. Six measured recoveries after an ingress or egress proxy failure ranged from 8.946 to 10.964 seconds. The normal release APK and the system package installer cancellation were verified separately. [Protected Android run](https://github.com/nd4y/syn443-android/actions/runs/45037062087)

An earlier physical installation used version 133. The source run passed 553 JVM tests and 622 cases on each of API 29, 35 and 37. It installed a signed higher-version fixture with ADB, checked the existing enrollment and sent real traffic through the restored VPN. An in-place update to version 133 preserved the enrolled test device's identity. Four on-device package and DNS diagnostic checks passed. The device subsequently requested a fresh account login, so that checkpoint did not include authenticated recovery. The version 161 checkpoint above covers reauthentication and physical Wi-Fi recovery. [Earlier Android source build and test evidence](https://github.com/nd4y/syn443-android/actions/runs/44990432637)

A separate Android 15 hosted emulator opened the signed update through DocumentsUI, cancelled in the system package installer and verified that the enrolled policy still worked. The check completed in the APK job. [System installer check](https://github.com/nd4y/syn443-android/actions/runs/44998526541/job/137139114860)

## Publication history and provider operations

The publication worker commits a revision and its content hash atomically. Authorized history reads identify a prior revision even after another edit takes effect. The inventory relates the issued policy to the exact desired revision. A separate authenticated device report supplies the activation or rollback observation. The AC32 PostgreSQL and HTTP scenario exercises a confirmed layer change, a new signed policy for the same device key, and an authenticated rollback report showing the prior active policy in the scoped device card. The web console can include a short publication comment. The publisher seals it to the exact immutable recipient revision, and an explicitly requested history read returns it after the existing device and layer checks. The register records partial coverage of EDIT-08, EDIT-09 and AC32. Verification on a provisioned Android device and attribution to the authenticated initiating device remain open. [SQL publication tests](../internal/deviceprovisioning/layer_publisher_postgres_test.go) · [Inventory and history](../internal/deviceprovisioning/layer_inventory_postgres_test.go) · [Activation reports](../internal/enrollment/activation_status_postgres_test.go) · [Publication and rollback HTTP scenario](../internal/deviceprovisioning/layer_http_postgres_test.go)

Apply the nullable publication-comment column before starting the updated control API or publisher. When reverting to a version that predates comments, stop new comment submissions and finish any admitted commented publication jobs before restarting the older publisher. Keep the added column so newer releases can still read the recorded comments.

The Remnawave adapter reads an assigned subscription. The NetBird adapter manages enrollment and revocation of objects whose ownership it can verify. Reserved x-ui, 3x-ui, Tailscale and ZeroTier resources stay inactive and cannot schedule provider work. The authenticated console rejects unsupported provider writes before contacting an upstream service. These checks provide server evidence for SRV-02, SRV-04 and AC42. Android capability display and unsupported chain selection have separate acceptance criteria. [Remnawave contract](../internal/remnawave/client_test.go) · [NetBird ownership](../internal/netbirdapi/peers_test.go) · [Reserved resources](../internal/catalog/resource_postgres_test.go) · [Console HTTP boundary](../internal/chatweb/control_test.go)

## Previously recorded control-plane checks




The accepted operation-reconciliation source adds an immutable SQL ledger, same-transaction native-effect guards and a fixed authenticated endpoint; see [the contract and limits](operation-outcome-reconciliation.md). Its28 new actual PostgreSQL/HTTP outcomes (23 provisioning,5 catalogue) and6 evidence-validator unit cases passed Actions43973718639 and resulting main43975423153. The separate safe Go-wire producer passed19 roots in43988560182 and resulting main43991701436; its public artifact contains only a bounded report, never signed specimens. No migration, live service activation, client reconciliation or restore/import acceptance is claimed. Shared IP/DPoP admission can still transiently throttle recovery.

The [service protocol eligibility source](operation-outcome-reconciliation.md#service-protocol-eligibility---source-and-main-accepted) adds only `configuration.protocol.get` with an empty payload and a closed two-field reply. Its optional owner declaration defaults to version1; explicit2 is a coordinated schema/consumer declaration, not proof of deployment or an authorization grant. Fourteen new outcomes (7 normal,4 provisioning PostgreSQL,3 catalogue HTTP/PostgreSQL) and6 validator unit cases passed Actions44006215112; resulting main44009146272 passed all8 mandatory jobs with the same source tree. No signed administrative metadata/bootstrap/device-key/session binding or old pending bytes/version is changed. No live enablement or full M3 acceptance is claimed.

## Current accepted checkpoint

### Android v154 route checks - 2026-11-23

The current named check can show a path as working only after the required
predicates have valid evidence. A missing, contradictory or prior-revision
result remains incomplete. Changes to the revision, method, exit predicate
or physical-network generation require a new observation. An ordinary HTTPS
success establishes reachability. The exit class requires its own result.

The Android test suite also rejects ICMP and UDP named checks on a concrete
TCP-only chain. After unexpected HTTP responses on every eligible route,
no path enters cooldown without a verified comparison. Once the permitted
reserve responds, repeated fresh comparisons permit a switch. All four
named outcomes passed on APIs 29, 35 and 37, at 672 instrumented cases each.
[Android v154 source CI](https://github.com/nd4y/syn443-android/actions/runs/45129640638).


### Android v153, group review and NekoBox migration - 2026-11-23

Android source verification passed eight jobs and 669 cases each on APIs 29,
35 and 37. On every emulator, a test application request received HTTP 204
on the primary route, HTTP 503 immediately after its failure and HTTP 204
after autonomous selection of the permitted reserve. An unassigned target
stayed unavailable. The nine cold starts with a known configuration took
1.624-2.011 seconds, and six two-hop recovery samples took 8.938-10.960 seconds.
[Exact Android source CI](https://github.com/nd4y/syn443-android/actions/runs/45118116822).

An enrolled emulator also lost access to the shared identity, policy and
telemetry endpoint. The application proved a TCP refusal from its own UID,
continued traffic after controller and engine replacement under the same
offline lease, and accepted a fresh signed revision after restoration. The
named test passed on all three APIs. The separate Control Plane process test
covers issuance from an already signed policy with the publisher stopped and
bounded retry advice for pending work.
[Android outage scenario](https://github.com/nd4y/syn443-android/blob/c8d3f2a97341cc4e82d3cbd546b8015db3e0faac/tools/run_enrolled_vpn.py) ·
[Control Plane protected CI](https://github.com/nd4y/syn443-control-plane/actions/runs/45124585220).

The console now compares effective NetBird, overlay DNS and home-network proof
for each group or template recipient before presenting publication confirmation.
The local NekoBox preview inventories portable exports and prints aggregate
categories without exposing values.
[Group review verification](https://github.com/nd4y/syn443-control-plane/pull/172) ·
[NekoBox preview](nekobox-migration.md) ·
[Protected migration CI](https://github.com/nd4y/syn443-control-plane/actions/runs/45128516329).


### Home-network policy, operator console and Android v120

An administrator can assign a TLS endpoint to a specific device's adaptive policy and edit or remove it from the console draft on a phone. Three named Go cases verify policy decoding, compilation and the target's separate capability. The two phone-sized browser cases preserve neighboring settings, reject invalid input and clear unfinished edits when changing target. The server policy passed the protected run. The console form passed its pull-request run. [Policy CI](https://github.com/nd4y/syn443-control-plane/actions/runs/44943758656) · [Console CI](https://github.com/nd4y/syn443-control-plane/actions/runs/44944162657)

The Android v120 integration passed 539 JVM cases and 592 instrumented cases on each of API 29, 35 and 37 before merge. Coverage includes editor capacity, per-route checks, retry expiry and preservation of chat drafts. Deployment, the physical handset's current VPN state and home/guest TLS verification have separate acceptance checks. [Android CI](https://github.com/nd4y/syn443-android/actions/runs/44937487103)

### Wi-Fi recovery and Control Plane rollout - 2026-11-21

On the same enrolled ARM64 phone, v107 established a fresh HTTPS connection
through its VPN and returned 204. Five subsequent Wi-Fi losses and recoveries
kept the user's VPN intent. Each recovery advanced the network epoch. The first
default-family and explicit IPv4 requests returned 204 in all five cycles.
Time from restoring Wi-Fi to Online was 4.09-11.17 seconds. A separate check
in every cycle confirmed that the requesting UID and destination used the
app-owned TUN. The phone finished on its original Wi-Fi with the VPN off.

A separate test triggered a native engine crash and disabled Wi-Fi during
recovery. Android recorded one native SIGABRT in that interval. The client
reported NoNetwork, retained the same intent generation and established a new
engine. It returned to Online 15.06 seconds after the fault. A fresh HTTPS
request through the replacement TUN returned 204.

The test network had no global IPv6 address or IPv6 default route. IPv6-only
connections failed both with the VPN off and during these recoveries. Internet
egress over IPv6 still needs a capable network. A single HTTPS failure just
after an earlier v105 handover was not reproduced. Its cause is open.
The live assignment for these measurements contained one direct route. Device
tests of reserve failover and decision comparison used separate fixtures.
[Android failover](https://github.com/nd4y/syn443-android/pull/111) and
[on-device decision comparison](https://github.com/nd4y/syn443-android/pull/112).

On the same phone, the packaged VLESS XHTTP client exchanged a payload with
an independent, loopback TLS/HTTP2 server in stream-one mode. The server
observed the correct VLESS destination and served its banner. A mismatched TLS
name was rejected before another HTTP request or target connection. Two more
packaged tests exercised HTTP CONNECT through a VLESS exit and a refused
entry. These fixtures used ephemeral test credentials. A provisioned external
provider path still has its own acceptance gate.
[Android XHTTP test](https://github.com/nd4y/syn443-android/pull/113).

| Control Plane change in main | Evidence |
| --- | --- |
| Keep a stable control group during a staged policy rollout | An authorized publisher prepared policies for devices on both sides of the cohort boundary. The mobile editor preserved the control percentage. [PR 93](https://github.com/nd4y/syn443-control-plane/pull/93) |
| Compare routing decisions against the same recorded observations | The web console runs the same ranking function with two evidence lifetimes and reports which decisions change. The replay sends no probes and publishes no policy. [PR 94](https://github.com/nd4y/syn443-control-plane/pull/94) |
| Check provider-worker readiness before taking a job | The executable verified role and catalog configuration against PostgreSQL, left queued work available and made no provider request. Starting the normal worker then processed the job once. [PR 95](https://github.com/nd4y/syn443-control-plane/pull/95) |

The production pilot's web deployment, activation of the provider worker and
external provider egress each have a separate acceptance gate.

### Android v104 on Wi-Fi - 2026-11-21

The first controller status read after an Android reboot used to report recovery
even when the VPN service had already restored traffic. On the updated ARM64
handset, a fresh HTTPS request returned 204 through the app-owned TUN after a real
OS reboot, before the first controller query. Subsequent status queries reported
Online and preserved the connection generation. [Android change and Actions checks](https://github.com/nd4y/syn443-android/pull/108)

| Physical check | Observed result |
| --- | --- |
| Move between two saved Wi-Fi networks, then return | Fresh tunneled HTTPS 204 after 13.88 s and 12.44 s, respectively |
| Terminate the native VPN process | New process and fresh tunneled HTTPS 204 after 37.36 s |
| Keep the screen off on Wi-Fi and USB power | 13 of 13 fresh HTTPS checks passed over 3,603.72 s, with the same engine process, connection generation and network epoch at every sample |
| Exercise the packaged transport | Four handset tests passed, including HTTP CONNECT through a VLESS exit on loopback, refused-entry handling and real Wi-Fi HTTPS GET/HEAD |

The original enrollment was retained. The handset finished on its original Wi-Fi
with the VPN off. Cellular access, unplugged battery life and a full day of
operation require separate measurements.

### Wi-Fi handover and support chat - 2026-11-21

On an enrolled ARM64 phone running v99, the VPN stayed on as the phone moved
between two saved Wi-Fi networks and returned to the first. On each of the
three connections a fresh HTTPS request returned 204. Android reported that
the actual remote address was covered by the application's TUN and that the
requesting UID used the VPN. Each handover changed the network epoch and
preserved the VPN intent generation. The phone finished on its original Wi-Fi
with the VPN off. Cellular and battery-powered endurance remain open.

A separate physical check found that the issuer could be reachable from one
Wi-Fi while public HTTPS through the VPN worked on both. Testing the public
discovery URL with the VPN off isolated the difference to the address returned
by the second network's resolver. Resolving the same approved hostname to its
published address returned HTTP 200 through ordinary certificate validation.
The acceptance test therefore measures authentication and VPN egress separately.

| Control Plane check in main | Observed result |
| --- | --- |
| Change support conversation while a history or attachment request is pending | Both web views clear the previous user's content. A late result cannot restore it. [PR 77 and browser checks](https://github.com/nd4y/syn443-control-plane/actions/runs/44840560646) |
| Read an inbox and history beyond 200 entries | Both views paged 212 conversations and 242 messages. Viewing an older page preserved its position and left new arrivals unread. [PR 78 and 84 browser cases](https://github.com/nd4y/syn443-control-plane/actions/runs/44843769521) |
| Resume a 25 MiB upload from a PostgreSQL backup | A separate restored database retained exactly 50 of 100 chunks. The authorized user completed the upload and downloaded matching bytes. Another account was denied. [PR 79 and PostgreSQL checks](https://github.com/nd4y/syn443-control-plane/actions/runs/44846515509) |

These three GitHub Actions runs validate the corresponding merged source.
The pilot web release and restoration of a deployed database have separate
acceptance checks.

### Physical Wi-Fi recovery and support - 2026-11-20

A pilot user signed back in through the system browser on Android v98. The
app verified the assigned policy and retained the device ID and key. After
installation of v99 over v98, the same policy authorized VPN use. The app
UID, policy revision, telemetry consent and radio settings matched their
pre-upgrade values. [Android PR101](https://github.com/nd4y/syn443-android/pull/101)

| Physical check on the USB-connected phone | Observed result |
| --- | --- |
| Disable Wi-Fi, observe network loss, then re-enable Wi-Fi in airplane mode | Both cycles recovered. A fresh HTTPS request through the app-owned VPN returned 204 after 16.25 s and 16.24 s. |
| End the app's native engine process while the VPN is on | A new process took over. HTTPS through the VPN returned 204 after 9.02 s. |
| End the UI process while the VPN is on | The native process and connection generation stayed the same. A new HTTPS request succeeded, and the UI reopened. |
| End the VPN controller process | Android started a new controller before the test queried the app. The engine was replaced, the connection generation stayed the same and HTTPS succeeded after 9.91 s. |
| Open support chat and export a local diagnostics ZIP | The user saw the connected conversation and an enabled composer. The Android document picker saved the ZIP. Its manifest listed all nine components and the available component hashes matched their contents. |

The traffic checks matched the request's resolved destination against the
VPN routes and checked that the requesting UID belonged to the app-owned
VPN. Timings include the verification request. The assigned policy used one
direct outbound. The test concluded with VPN off and Wi-Fi on, as found.
Cellular, autonomous battery life and current managed NetBird/VLESS assignments
require separate physical checks. The chat check covered opening the conversation.

On November 21 an administrator signed in to the pilot console through Keycloak,
selected the existing phone from the device list and opened its issued settings.
The signed configuration selected a direct outbound and the `m1-local-v1`
algorithm. The console marked the last runtime report as stale. USB readback
confirmed the installed v99 package and its existing registration. This check
covered read access to the device and its configuration. Administrative edits
and publication from the phone remain separate checks.

The server tests covered a concurrent chat send during orphan cleanup, a
backlog spanning multiple cleanup transactions and a retry after the queue
drained. PostgreSQL retained the attachment bytes after the send committed.
Separate process tests checked that API readiness follows database
availability. These changes reached the main branch. Their pilot rollout
remains open. [Chat cleanup](https://github.com/nd4y/syn443-control-plane/pull/70)
and [backlog tests](https://github.com/nd4y/syn443-control-plane/pull/72).
[API readiness tests](https://github.com/nd4y/syn443-control-plane/pull/71).

### Observability source and integration - 2026-11-18

| Component | Verified evidence |
| --- | --- |
| Android NetBird report | [PR97](https://github.com/nd4y/syn443-android/pull/97) and the [matching main tree's CI](https://github.com/nd4y/syn443-android/actions/runs/44180494937). The report pages bounded retained peer evidence and distinguishes direct, VLESS and unknown transport. |
| Android offline diagnostic ZIP | [PR99 CI](https://github.com/nd4y/syn443-android/actions/runs/44259756350) passed 522 JVM cases and 524 outcomes on each of API 29, 35 and 37, including a Provider/CLI collect, export and cancel check. The identical source tree passed [main CI](https://github.com/nd4y/syn443-android/actions/runs/44268019344). |
| Android encrypted local journal | [PR100 CI](https://github.com/nd4y/syn443-android/actions/runs/44268949079) passed 534 JVM cases and 536 outcomes on each emulator API, including 12 new JVM and 12 new device-side journal cases. The source merged into [main with its own CI run](https://github.com/nd4y/syn443-android/actions/runs/44276979024). |
| Control Plane telemetry administration | [PR65](https://github.com/nd4y/syn443-control-plane/pull/65) restored both UTC-hour CLI entry points. [PR66](https://github.com/nd4y/syn443-control-plane/pull/66) added the dedicated retention worker and isolated PostgreSQL tests. Their exact source trees passed eight jobs each on [PR65 main](https://github.com/nd4y/syn443-control-plane/actions/runs/44258666408) and [PR66 main](https://github.com/nd4y/syn443-control-plane/actions/runs/44264413839). |

The local ZIP has a manifest with hashes, explicit omissions and a preview.
Collection reads existing evidence without starting probes or changing VPN
state. The journal adds typed lifecycle and engine evidence with a 64 MiB
storage cap and up to seven days of readable history in the same boot. The
November 20 checkpoint above records the later physical Wi-Fi, identity
preservation and export checks. Full effective configuration, redacted native stacks, remote
support upload and download auditing remain open. The aggregation worker scans
settled UTC hours and resumes missed work after restart. Isolated PostgreSQL
tests exercise the executable with the restricted analysis role and verify its
commits through the reporting role. Pilot deployment, retention of backup copies
and per-device erasure remain open. [Aggregation worker](https://github.com/nd4y/syn443-control-plane/pull/74)

### Prior physical and deployment evidence

The [2026-11-17 checkpoint](non-lte-acceptance-20261117.md) records the accepted
v89 source/main, its68 scoped physical USB/Wi-Fi outcomes and the deployed
session-refresh boundary correction. Real native administrator SSO/editing/
publication and full adaptive routing remain open. The earlier
[v79 USB/Wi-Fi checkpoint](non-lte-acceptance-20261116.md) retains its historical
scope. The
[v77 chat/source checkpoint](chat-acceptance-20261115.md) retains its earlier scope.

See the [2026-11-15 source, CI and USB/Wi-Fi checkpoint](non-lte-acceptance-20261115.md)
for the earlier Android v73 and Control Plane snapshots, delivery provenance,
physical recovery, live console readback and remaining scope. This refresh does
not promote a broad requirement from a component test or merge status.
The [v75 runtime checkpoint](runtime-acceptance-20261115.md) supersedes its
runtime delivery and integration status without closing the remaining milestones.

## Historical foundation integration - 2026-11-01

The following table and counts document the earlier accepted foundation.
Current source and acceptance are pinned in the checkpoint above.



| Component | Accepted implementation | Integration into main |
| --- | --- | --- |
| Android | `e2291a71fa8491497f342fe26fbdf36788e2b59a`; [Actions41284851623](https://github.com/nd4y/syn443-android/actions/runs/41284851623) | [PR25](https://github.com/nd4y/syn443-android/pull/25), merge57038f4249b71766f5146af0d3298210192afab5 |
| Control plane | `c1fae966a2a0030a2d6e949b35716d767ea79e4c`; [Actions40510900456](https://github.com/nd4y/syn443-control-plane/actions/runs/40510900456) | [PR11](https://github.com/nd4y/syn443-control-plane/pull/11), merge3d7763ac39f445d52e8ae32c102143fae2d88d2e |

Each integration preserved the exact accepted source tree and commit ancestry.
Superseded stack PRs are closed with integration links; this does not turn a
historical failed/intermediate CI run into a passed run. Unverified side branches
and dependency updates are separate. Subsequent main/PR CI validates integration
and documentation commits independently. A merge is not a production deployment.

The accepted Android snapshot passed159 JVM methods and138 mandatory outcomes on
each API29/35/37, with zero skips/errors/failures. It retained the previous122 cases.
The exact Actions APK v26/0.7.0 also passed57 physical UI/storage/media/Keystore
checks on USB Xperia. Real public HTTPS, NetBird/internal SSH, independent optional
failure, visible route outcomes, Wi-Fi loss/return with fresh evidence, controller
death, reboot Off/On, update Off, Force stop/update/foreground and actual Android
Always-on/lockdown were checked. Newer Stop wins; a saved engineActive checkpoint
cannot claim a currently owned process. Configuration, two SDK identity fields
and original system/mobile-data settings were preserved/restored; main APK was
retained, test APK removed, Wi-Fi validated and VPN Off at final device readback.
Full status readiness after Wi-Fi return took73.12s including the probe interval;
this is not packet-outage latency. Device records/screenshots/configuration stay
private. This historical receipt covers the version installed at that test.

Control-plane acceptance includes Go/race, PostgreSQL process/role/transaction,
temporary Keycloak and browser support-chat checks. Prior isolated synthetic
deployment/phone evidence covers SQL history and complete25MiB files, user/admin
reply, role withdrawal and device image/video compression. Production deployment
and physical browser download persistence are not implied by browser CI.

## Milestone boundaries

| Milestone | Implemented scope | Remaining gate |
| --- | --- | --- |
| M0 | Shared bounded Go/Kotlin reference ranking, coordinator and contracts | Foundation only; not full route exploration |
| M1 | Real TUN/native host, durable intent, bounded recovery, direct/two-hop/NetBird paths, per-outbound evidence and reproducible Android lifecycle | LTE/restricted LTE, natural Doze, unplugged battery and endurance; full OS/routing predicate matrix |
| M2 | Keycloak/OIDC/PKCE/DPoP pilot, Keystore identities, SQL device sessions, signed assignments, refresh/cache/lease/revoke, transactional activation and rollback | Release invitations/QR/manual binding and live acceptance for full enrollment, managed overlays and root rotation |
| M3 | Embedded engines, a scoped Remnawave API resource, subscription normalization and addressed Wi-Fi fetch, separate API/worker/web processes | Live provider and complete protocol acceptance, native mobile edit/publish, all managed settings and administration workflows |
| M4 | Reference comparator, bounded graph planner, managed target checks, partial diagnostics, internal Wi-Fi failover candidate, [bounded technical telemetry ingestion](telemetry-ingest.md) and basic SQL support chat | Runtime graph exploration/quarantine across all four modes, cohort policy rollout, full telemetry/incident pipeline and retention controls |
| M5 | Reproducible CI and scoped physical evidence | Complete version1.0 security/reliability/update/migration/restore and production acceptance |

HTTP/SOCKS/VLESS/SSH/selector/url-test and NetBird are accepted configuration
types in the embedded adapter. Full physical protocol/transport/chain acceptance,
including XHTTP and restrictive-cellular emergency VLESS paths, is still separate.
NetBird direct mode attempts P2P before relay fallback; VLESS mode has a dedicated
detour with no hidden direct fallback. Direct home access was physically checked;
that is not restricted-LTE acceptance or managed overlay enrollment acceptance.

Android accepts signed route checks and managed NetBird assignments when the
device has the corresponding capabilities. New enrollment advertises
`route.health.v1` and `overlay.credentials.v1`. A managed NetBird publication
requires a permitted provider resource, the broker and an addressed grant.
The November 21 pilot card contained only a direct outbound. The earlier
managed Cloud enrollment and private-peer checks are documented in the
[Android acceptance record](https://github.com/nd4y/syn443-android/blob/4dfffe92c6dbf86f4be9b7b86c3473362f30d2d1/docs/managed-overlay.md#diagnostic-readiness-after-network-changes).
Multiple Remnawave resources, x-ui/3x-ui and Tailscale/ZeroTier remain extension
contracts by design, not implemented version1.0 requirements.

## Hosted assigned-route and support archive evidence

The private assigned-route HTTP adapter verifies a real enrolled PostgreSQL
session and the exact signed active publication. The test delivers only the
portable permit and records one closed result. An exact retry returns the
same receipt. Different bytes, wrong check counts and a stale final fence
are rejected. The locked device OpenAPI is checked against the Go transport.
Nine additional PostgreSQL cases exercise command custody, concurrent admission,
revocation, exact retry and audit rollback. Operator admission, device foreground
integration and a live assignment still require joined acceptance.
[Hosted Control Plane adapter evidence](https://github.com/nd4y/syn443-control-plane/actions/runs/46711439923)
[Device contract](https://github.com/nd4y/syn443-control-plane/pull/271)
[Route storage candidate](https://github.com/nd4y/syn443-control-plane/actions/runs/46723724182)

The isolated archive migration and service startup exercised repeated
installation, a late DDL rollback, and separate least-privilege roles.
In the joined PostgreSQL and HTTP case, a fresh operator downloaded the
actual first retained ZIP after the server wrote the audit. The protected browser
path requires an explicit action, checks fresh assurance and discards a reply
after the selected device changes. All 221 browser cases passed. Pilot enablement
and physical submission remain pending.
[Archive role and installation CI](https://github.com/nd4y/syn443-control-plane/actions/runs/46687107206)
[Joined HTTP and browser evidence](https://github.com/nd4y/syn443-control-plane/actions/runs/46723238779)

## Hosted device subscription transport

Restricted PostgreSQL tests verify device-bound lease claims and result uploads,
profile selection, and separate download and parser budgets. The Android
JVM tests verify whole-upload proof binding, conditional validators, and a
bounded fallback for older servers. Physical provider acceptance and end-to-end
source rollout remain open.
[Protected Control Plane evidence](https://github.com/nd4y/syn443-control-plane/actions/runs/46726911474)
[Android transport evidence](https://github.com/nd4y/syn443-android/actions/runs/46712367028)

## Hosted adaptive Android recovery and search

The API 29 candidate passed all 816 cases. This includes 21 VPN lifecycle cases,
33 adaptive route coordinator cases, six managed search status cases and nine
route status cases. The exact JVM report includes six cursor resume cases and
four attributable stability window cases. The fixtures cover finite local
search, active path confirmation, retained progress during budget limits,
and recovery after owner loss. The complete scenario matrix, rollout and
physical device checks remain open.
[Android candidate and raw reports](https://github.com/nd4y/syn443-android/actions/runs/46712367028)

## Evidence index and register semantics

The registers track product requirements, including cross-component contributions.
Evidence may point to this pinned cross-repository inventory when implementation
lives in the other component. Local evidence links are also retained. No register
text, ID, acceptance row or normative specification hash is changed by this update.

- `planned`: no accepted implementation contribution recorded for that row.
- `partial`: concrete code/tests cover a subset; the full requirement is open.
- `implemented`: all clauses are implemented, but required acceptance is incomplete.
- `verified`: every clause and its required acceptance are proved for the declared scope.

Test counts, line coverage and existing file paths alone never promote a broad
requirement. New partial rows contain implementationScope and remainingScope.
Existing partial evidence remains historical unless a new snapshot says otherwise.
No full M1-M5 or production-readiness claim is made by these statuses.

| Requirements | Concrete contribution | Unaccepted remainder |
| --- | --- | --- |
| ARC-02/03/04/07, REC-01..06, ENG-01/02/08, AC82..90 | Durable controller, Stop/generation fences, bounded crash/hang recovery, actual per-outbound target evidence and USB Wi-Fi/OS cases | Full cross-mode/admission/budget matrix, LTE, natural Doze, energy/endurance and every OS/routing predicate |
| MOD-01..10, ENG-05 | Isolated host/TUN adapter, source/patch/toolchain locks, built-in modules, native alignment and ordinary/race tests | Complete capability/version matrix, signed release inventory/SBOM, all update/retirement acceptance |
| NB-01/02/05/06/07 | Direct-first/deferred SDK, strict VLESS detour, local identity, bounded cached roster/diagnostics and home traffic proof | Managed account credential retirement, backend peer lifecycle, DNS/route conflict and full handover matrix |
| CHK-01..12, CHECK requirements | Bounded TCP/SSH/TLS/strictHTTPS all-of checks through selected outbound with fresh scoped samples and check/cancel/status | Full rule/class/template plan model, any/quorum/stages, exit attribution, scheduling/dedup and visual profile editor |
| LOG-01..06, ADB-01..04 | Bounded lifecycle/exit/resource snapshots, debug own-UID/shell controls, an offline diagnostic ZIP and a typed encrypted controller journal | Full channels, debug windows and retention policy, effective configuration and redacted native stacks, supported remote transfer, release opt-in, server audit and physical export |
| AUTH/PROV/SEC partial rows | Pilot protocol/Keystore/journals, signed device-key policy and SQL authorization/publication | Full release onboarding, invitation trust, rotation, managed overlays and operational acceptance |
| CHAT partial rows | SQL message/file integrity and atomicity, Android user/admin and web chat, compression/retry/withdrawal | Complete retention/quota administration, production operations and restricted-network acceptance |

Source/test inventories for review:
- [Android controller and UI](https://github.com/nd4y/syn443-android/tree/e2291a71fa8491497f342fe26fbdf36788e2b59a/app/src/main/kotlin/io/syn443/android/vpn)
- [Android acceptance drivers](https://github.com/nd4y/syn443-android/tree/e2291a71fa8491497f342fe26fbdf36788e2b59a/tools)
- [Native engine adapters and tests](https://github.com/nd4y/syn443-android/tree/e2291a71fa8491497f342fe26fbdf36788e2b59a/native)
- [Enrollment/SQL/worker/chat code](https://github.com/nd4y/syn443-control-plane/tree/c1fae966a2a0030a2d6e949b35716d767ea79e4c/internal)
- [Control-plane acceptance](https://github.com/nd4y/syn443-control-plane/tree/c1fae966a2a0030a2d6e949b35716d767ea79e4c/docs/TESTING.md)

An earlier isolated API29 policy-bootstrap unavailable/rollback event has no
proved root cause and did not recur in the final three-API snapshot. Bounded
DEBUG worker diagnostics remain available; unrelated changes are not called its fix.
All builds run in GitHub Actions. Physical USB/Wi-Fi and privacy/cleanup evidence
remain separate. No production secret, provider URL, identity file or raw device
log belongs in source, fixtures, Issues, Actions artifacts or releases.


## Default proxy transport

The network compiler appends a terminal UDP drop for a TCP-only default proxy.
A UDP-only VLESS default gets the corresponding TCP drop. Destination and
application exceptions keep their authored priority, including an explicit
alternate that carries UDP. A VLESS exit carrying UDP through an HTTP entry
supports both transports and needs no extra rule. The signed engine document
contains the drop, so the Android client can explain it using the issued rules.
The control panel draft preview evaluates the rules supplied by the editor
before outbound resolution.

The portable limit is 128 authored rules. At the 129th position the adaptive
reader accepts only the exact terminal drop implied by the final outbound.
Inputs issued using the earlier limit still work. Compiler fixtures exercise
both protocol directions and the full rule budget. The PostgreSQL publisher
test reads the terminal UDP rule from the verified device-bound envelope.
Full per-transport traffic and address-family checks on supported physical
devices remain open for AC08.

## Android v142 and the operator console

The [protected Android run](https://github.com/nd4y/syn443-android/actions/runs/45070035378)
passed 557 JVM cases and 654 cases on each of API 29, 35 and 37. In six
two-hop recovery trials, an independent payload succeeded after loss of either
the entry or exit proxy. Observed recovery took 8.9 to 10.3 seconds. Android
release packaging and the system installer cancellation path were also checked.
These measurements cover the hosted emulators. Physical-device and mobile-data tests have
separate acceptance records.

The [protected Control Plane run](https://github.com/nd4y/syn443-control-plane/actions/runs/45076320332)
covers ordered route previews with missing hostname evidence, keyboard
navigation and hourly telemetry report selection. Eight browser cases and eight
server cases verify those changes, including the PostgreSQL authorization and
ingestion paths. Pilot deployment and signed-in device readback are separate.

## Hourly telemetry and published configuration changes

The hourly report shows the 95th percentile of measured durations. Historical
buckets without duration observations keep an empty value. The SQL and browser
checks include a measured zero. [Protected telemetry run](https://github.com/nd4y/syn443-control-plane/actions/runs/45084255210)

On a device card, an authorized operator can compare a publication with its
recorded predecessor. The panel rechecks access to each version and lists
changed settings and inheritance paths. The hosted SQL and browser tests cover
a concurrent publication, expired rights and a switch to another device.
Acceptance in a deployed administrator session remains open. [Protected publication history run](https://github.com/nd4y/syn443-control-plane/actions/runs/45088340198)

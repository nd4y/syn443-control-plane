# Device runtime observations

This is a separate, bounded device observation. A historical activation report
keeps its original meaning and is never reused as a current-online heartbeat.

`POST /v1/device/runtime` uses the existing device DPoP session, nonce, body binding,
replay protection and locked live account/device/session checks. A report has
version1, a persistent per-key sequence, build, phase, active policy revision,
engine-known/active flags, the coarse network class and a sample timestamp from
the client's conservative server-time model. It contains no device
identifier, wall-clock timestamp, free text, address, profile name or credential.
The authenticated session supplies identity. The body limit is1024 bytes.

The console shows the reported engine state alongside the client phase.
During recovery, the engine may still be active. A blocked phase supplies
no reason code. The card labels an unknown engine explicitly and attributes
an expired report to its original timestamp.

SQL stores only the latest observation per device. An exact sequence/body retry
is acknowledged without changing receipt time. Changed or regressing sequences
conflict. New observations are limited to one per30 seconds. Server receipt time,
not the device wall clock, determines age. A sample older than120 seconds or more
than30 seconds ahead conflicts; a queued old body cannot become a fresh state by
merely obtaining a new proof. Freshness ends at the earlier of sample/receipt
plus180 seconds. The API cannot edit policy or ACLs and the
publisher cannot write observations. The active device key must match.

`configuration.runtime.get` uses the same live per-device read ACL as the card.
It locks and rechecks device/account/grant authority and audits the read. Responses
distinguish no observation, one received within180 seconds and an older observation.
The console labels this as **reported by the client**, with server receipt time;
it does not independently attest to current traffic or route health. The UI ages
the observation using elapsed time and removes it on a denied/changed selection.
Its [bounded foreground refresh](runtime-console-refresh.md) fetches later reports
while the selected card is visible. A read never renews the stored receipt.

The device card shows the algorithm in its issued policy, including the adaptive
graph evaluator. The runtime panel identifies the algorithm of the reported
policy while a fresh observation names that same revision and reports an active
engine. An older revision, a stopped engine, or an expired report leaves the
algorithm visible only in the issued settings.

The Android sender must reuse the existing supervisor and account transport,
send at most once per60 seconds, retain a single durable pending operation and
sequence, retry unchanged content with a fresh proof, and preserve Stop/account
generation fences. No new background timer, probe or wake lock is introduced.
Unsupported servers back off; missed reports become stale rather than implying
that a device is online. A stopped/background-suspended client need not emit a
final report. SQL retention is one latest row per registered device; revocation
is checked independently on every write/read.

Required acceptance: strict positive/negative/boundary wire tests, actual SQL
scope/replay/idempotency/rate/key/expiry/rollback/role tests, named browser
fresh/stale/unknown/substitution/denial cases, Android durable queue and cancellation
tests, exact Actions matrices and a private Xperia USB/Wi-Fi report/readback check.
The backend f05/Actions43663317952 and Android75 c32/Actions43670328240 passed
their exact suites and private end-to-end Xperia USB/Wi-Fi checks; see the
[dated runtime acceptance](runtime-acceptance-20261115.md). The foreground
console refresh has separate artifact and live rollout gates.
Rollback restores prior executables; the additional bounded table can remain
unused. The migration must not rewrite policy, account, session or activation data.


For a policy with separately signed failover thresholds, the issued-settings
section shows the numeric program revision. The runtime line can associate it
with a tunnel only while the client reports an online, active engine with that
same policy revision. As the observation expires, the program number stays in
issued settings. Older publications have no program number.

## Measured selector member

The optional version 2 report identifies one choice the native engine observed
during a successful route check. For example, two phones can run the same policy
while its regional selector uses a different member on each phone. The device
card identifies the selector and the member in the client's runtime section.
The issued-settings section continues to list all configured members.

A successful authenticated policy response advertises support with
`X-SYN443-Runtime-Observation: 2`. Clients use version 1 with older servers.
A version 2 body adds exactly one `selectedRoute` object to the original report.
Its `selectorIndex` and `memberIndex` refer to the outbound order in the
issued, credential-free settings for this exact device policy revision.
`observedAtMs` timestamps the engine observation. The upload contains integer
indexes only alongside the observation time. Sending this detail requires
technical telemetry consent and a current native result for the same configuration
and network. Missing evidence leaves the ordinary version 1 report available.

The server checks the current publication grant, revision, selector type and
membership. A fresh selection requires an online, active and known engine. The
choice expires 60 seconds after the earlier of native observation and server
receipt. The engine report has its own 180-second lifetime. A later sample,
duplicate delivery or an open browser tab cannot extend the lifetime of a
particular native observation. Each device retains its single latest report.

The current console requests `includeSelectedRoute: true` on the existing
device-scoped, audited read. Older consoles receive the version 1 view.
The browser resolves both indexes against the same issued revision and removes
the member name when its evidence expires. The `selectedRouteValidUntilMs`
readback can shorten that period to the remaining authorization or publication
lifetime. It is returned only alongside the extended report. The card can
still show the engine state within its own observation period.
A selector check describes the member that served that check. Other selectors,
application flows and individual overlay peer connections can take different
paths.

## Registration revocation

The console reads `configuration.revocation.get` for one exact device ID.
Enter the ID in the revocation view even after the device leaves the active
inventory. A current session, a device read grant, and an approved device
belonging to an enabled, unexpired account are required. A denied request
is not evidence of withdrawal. This audited view does not reactivate
configuration, runtime, history or draft reads for revoked devices.

The reply records the ID, observation time, SYN443 registration state,
NetBird broker outcome and the limit on external proxy revocation.
A revoked registration stops new control-plane access. It cannot immediately
erase an offline device or disable external provider credentials.
Removing a subscription from the control plane is not a provider receipt.

| NetBird outcome | Meaning within the broker records for this device |
| --- | --- |
| untracked | No operation is recorded. A manually connected peer may still exist. |
| never_issued | The recorded operations ended without evidence of peer registration. |
| managed | A managed peer was registered and is not awaiting withdrawal. |
| pending | Work remains, including reconciliation after a provider call. |
| blocked | An operation requires attention or its evidence is incomplete. |
| confirmed | Recorded peer retirement completed, with no unresolved operations. |

The broker result reflects persisted observations. It is not a live Cloud
query. Expiring or deleting a setup key does not itself remove an existing
peer. A single unresolved attempt prevents a combined confirmation. The
control API may execute only the scoped lookup function. It cannot read the
broker table or retrieve peer identifiers, keys or provider responses.
Apply the configuration and broker schemas and roles before starting the
updated API. Verify the owner, restricted grants and locked search path
as part of the normal migration and runtime checks.

### Block a lost device

Open the registration status view and check one exact device ID. Confirm
that the device is active. The operator must type that ID again and confirm
the warning. Leaving the view, changing the device or user, starting another
login, or exceeding the review window cancels confirmation. If the result
is uncertain, look up the registration again. The console never resubmits
a block automatically after login, a timeout or a lost response.

The status read needs `configuration.drafts.read` on the device.
`configuration.revocation.apply` additionally requires the same operator to
have an unexpired grant for that exact action, target kind `device` and the
specific device ID. A wildcard cannot authorize the change. The service
requires a new DPoP proof and fresh MFA for each attempt. The request names
the earlier committed status read in `reviewRequestId`. A first change needs
a matching read by that operator during the preceding 180 seconds and a
different `requestId`. The signed body is limited to 1024 bytes.

One database transaction deactivates the registration and its sessions,
removes stored broker delivery material, requests managed provider cleanup
and records a restricted receipt. The account and sibling devices keep
their existing access. The control API cannot edit registration state or
inspect receipts directly. On a lost response, an authenticated retry with
the same operator, request ID and identical body returns the original
timestamp. A different request for an already revoked device conflicts.
The mobile web view offers a fresh read instead of retrying the write.

Check the NetBird broker result separately. No outside provider request
is made inside the revocation transaction. Previously issued third-party
credentials and offline VPN state remain outside the scope of the receipt.
The migration enables the operation without granting any operator access.

# Durable managed-overlay broker (runtime integration in progress)

## Account checks and interrupted enrollment

A failed account read leaves the same reservation eligible for another
bounded attempt. Only the synchronous dispatch callback can authorize a
creation POST. It checks the current lease, withdrawal and expiry under the
broker row lock after the provider confirms the account. The provider timeout
includes both the account read and dispatch. A committed dispatch with an
ambiguous result still allows only reconciliation by operation name.

A phone may hold a reserved operation from HTTP 202 without having received
a credential. During renewal the publisher locks the same identity head and
replaces a confirmed unused, cleared reference with a new version. It keeps
a revoked address with no envelope for the old ACK if wrapping never occurred.
The immutable hash in that case is the digest of empty input. Publication also
repairs up to 32 missing older addresses for that identity, newest first.
Existing grant hashes and operations are preserved. No new SQL role, device
API write privilege or external request is needed.

An old fetch for this retired broker reference under a newer signed assignment
can return HTTP 409 so the device refreshes its policy without losing the base
session. It receives no replacement credential. The first valid abandonment
binds the old address to one operation and the exact request bytes. A duplicate
can only confirm consumption. A different operation or changed body conflicts.
A withdrawn device or a different identity cannot use this path.

The control console distinguishes active enrollment, incomplete provider
operations and confirmed retirement. Actual connectivity and traffic evidence
come from the device. Historical test results below apply to their cited
revisions. Live rollout and physical acceptance are tracked separately.

## Device revocation and pending dispatch

Revoking a device or removing it through owner cleanup sets both broker
withdrawal flags in the same database transaction. A rollback leaves the
reservation usable. A committed revocation before dispatch prevents a
leased worker from creating the key, even before the publisher's next sweep.
This also covers inactive devices during migration. The API role receives
no new write permission on broker rows.

A dispatch already committed can still reach the provider. Reconciliation
must inspect that operation, discard any returned secret and finish remote
cleanup using ownership evidence. A successful device revocation does not
prove removal of a peer or revocation of credentials from a read-only
subscription source.

## Worker readiness

Run `overlay-worker --check-ready` with the service's private
`SYN443_OVERLAY_BROKER_CONFIG` file, network and database user. Exit status
0 and `overlay_worker_ready` mean the process parsed its configuration, opened
the database and verified its broker role. In SQL catalog mode it additionally
verified the worker's catalog access. The database checks share a five-second
timeout. A configuration or database failure exits with status 1. An unknown
command-line option exits with status 2 before opening the configuration.

This command can run with a queued enrollment or an empty catalog. It exits
before advancing the broker clock, leasing work or contacting the provider.
Use it for the container readiness check and when preparing a deployment.
Successful key delivery and a reachable enrolled peer need separate checks.

### Running the container

The Actions artifact `overlay-worker-image-linux-amd64` contains a Docker
archive, its SHA-256 and the Git revision. In the extracted directory, run
`sha256sum -c SHA256SUMS` and `docker load -i overlay-worker.tar.gz`.
The resulting tag is `syn443-overlay-worker:<revision>`. The image contains
the same static executable as the Linux runtime artifact and public CA roots.
It runs as UID/GID 65532 and defines `--check-ready` as its health check.

On the host, provision a worker configuration readable only by UID 65532
(mode 0400). Mount it read-only at `/run/secrets/overlay-worker.json`.
Give the service access to its PostgreSQL database and configured provider
on the deployment network. It needs no published ports, writable root
filesystem or Linux capabilities. Check the actual role and configuration
before starting the polling loop. Set `SYN443_OVERLAY_CONFIG_FILE` to the
absolute file path and `SYN443_BACKEND_NETWORK` to the existing service
network. Run these commands from the release checkout with the image artifact
extracted in the current directory:

```sh
export SYN443_OVERLAY_IMAGE="syn443-overlay-worker:$(cat SOURCE.txt)"
docker compose -f deploy/overlay-worker/compose.yaml run --rm overlay-worker --check-ready
docker compose -f deploy/overlay-worker/compose.yaml up -d overlay-worker
```

The workflow exercises that image against disposable PostgreSQL with the
broker role and the API role. Both checks take place while a provider request
is queued. The fixture verifies that its lease, attempts and provider request
count are unchanged before continuing the separate delivery test.

`internal/enrollment/broker.go` adds a publisher-reserved SQL journal and a
separately restricted `syn443_overlay_worker` role. It is not enabled by the
existing enrollment runtime configuration. No live NetBird account is changed by tests.
M2/M3 remain incomplete until resource/policy/scheduler/API/UI/device integration
and the complete acceptance contract pass.

The SQL broker, role isolation, independently addressed wrapping and opt-in API
pending/withdrawal paths passed all eight mandatory jobs at
`8bcde91e02f2351283209a8084ea9a8dbaef7908`,
[Actions41472655185](https://github.com/nd4y/syn443-control-plane/actions/runs/41472655185),
including the separate80% broker coverage gate. This is component acceptance;
the newer worker bootstrap and complete resource/policy/UI wiring remain pending.

The publisher locks the actual SQL account/device, derives the owner tag and
checks an independent approval/resource fence before reserving an immutable
device/key/namespace/resource/account/group/reference/version/deadline scope.
Scopes and returned setup material use distinct authenticated encryption AADs.
Duplicate reservations keep the original opaque operation; changed input conflicts.
At most16 unfinished records are admitted per device. The API cannot reserve,
read a provider secret, mark work complete or grant publication authority.

The provider worker cannot read identity devices/sessions, insert requests, change
scope/retirement intent or sign policy. It claims a 45-second SQL lease with
`SKIP LOCKED` and resolves the pinned resource and account. The worker then locks
the same reservation and checks withdrawal, the lease and the request deadline
using the time after the lock wait. A request that expires under a live lease
is cleared locally. A stale worker leaves the row for its successor.

The worker commits `dispatched` before any provider POST and checks both time
limits again after commit. If the request has just expired, the worker clears it
without creating a key. If the lease has expired, the worker leaves the
committed dispatch for reconciliation. No SQL lock spans a provider call.
A resource outage before dispatch retains retry authority.
A process crash or lost POST reply only permits exact-operation reconciliation;
missing/multiple matches never mean create again. Unresolved creation becomes
blocked after 26 hours. Late replies cannot overwrite an expired/replaced lease
and do not independently revoke another worker's current provider key.

The attempt counter saturates at 10,000. At that point normal scheduling
stops. Withdrawal, expiry and retirement can still close a queued operation
locally or reconcile a previous dispatch. A failed cleanup at the limit
waits a minute before retrying. Leases, ownership checks and the ban on
replaying creation requests still apply.

Credential cleanup and peer retirement are separate. At the short SYN443
deadline or confirmed use, the worker disables the one-off provider key, retaining
its usage counter. It commits unused or registered evidence before deleting the
provider key record, so a lost DELETE reply remains safely retryable. After an
acknowledged DELETE, the worker rechecks the configured account and reads the
same object under the original request deadline. Only a missing object confirms
removal. A stale response, account change or unavailable provider preserves the
broker phase and ownership evidence. The next scheduled attempt checks the
object again before any mutation. This applies to both key cleanup and device
retirement.

Used keys require an account/resource-bound `peer.setupkey.add` receipt and the
current peer creation time. Missing evidence blocks cleanup.
The authenticated encrypted receipt is immutable once recorded. Established peer
retirement uses that receipt after audit retention, rechecking account and current
creation time before deletion. Expiring an enrollment key never retires the peer.

The independent publisher wraps issued values into addressed ES256 credentials
only after verifying the current signed policy, actual live account/device/JKT,
original grant and exact namespace/reference/epoch plus initial/final approval
fences. It preserves the original credential deadline. SQL ready state cannot
replace policy/signature/approval authority. A short polling loop must be wired
independently of the long policy refresh interval.

SQL tests use a real disposable PostgreSQL with owner/API/publisher/provider-worker
roles, covering dispatch commit before HTTP, response loss, crash before HTTP,
expiry, ownership, duplicate/conflicting reservations, quota, resource outage,
late lease callbacks, independent addressed installation, retained peer mapping
and retirement after audit retention. The broker has a separate required80%
coverage gate. Compiled tests run only in GitHub Actions.

Still required: accepted configured resource resolver/worker binary, approved portable
overlay materialization, independently scheduled
wrapping/retirement, bounded inventory/retention and controlled safe renewal.
Actual Cloud, root/capability upgrades, complete web/native administration and
final restored USB Xperia Wi-Fi acceptance remain open. LTE is not tested.

The new opt-in API path recognizes pending metadata only after current signed
policy and session validation. Absent/foreign/unconfigured grants remain denied;
owned live pending grants return202 with a2-second retry hint. An owned expired,
retired or otherwise unavailable enrollment value returns a credential conflict,
preserving the separately valid base policy. No pending response creates delivery
or consumption evidence. API column privileges omit encrypted scopes, provider
IDs/values and peer receipts. Actual account/device withdrawal is propagated by
the publisher to immutable retirement intent; changing an ordinary config hash
alone does not retire an established peer. Runtime scheduling/configuration and
acceptance of these new paths remain pending.

## Isolated provider process (acceptance pending)

`overlay-worker` reads the0600 owner file named by
`SYN443_OVERLAY_BROKER_CONFIG`: database/encryption key and at most16 pinned
resource revisions with API origin, account, management origin, logical network,
approved groups, root CA/network grants and management token. This is private
server bootstrap input; it is never a device body or a public sample containing
real values. Archived revisions must remain available until cleanup completes.
The SQL catalog-backed resource editor/rotation/retention remains required.

The resolver checks exact resource/revision/account/network/management origin and
group subset before constructing a normal TLS-validated adapter. It copies the
owner input, refuses redirects/environmental proxies through the adapter and
closes each admitted client. Its diagnostics redact the entire configuration.
The worker uses its own monotonic SQL scheduling clock, a40-second operation
deadline and a2-second polling interval; it cannot modify the identity clock.
SIGTERM cancels current work without forgetting durable dispatch. Actions builds
and scans the executable with the other runtime artifacts and a checksum manifest.
TLS resolver, malformed bootstrap, wrong scope and SQL-clock tests plus a separate
80% bootstrap coverage gate are required before accepting this new process.

The isolated worker passed all eight mandatory jobs at
`80a982dd628adabea519b4d050c8b2a9aebebbe7`,
[Actions41476009154](https://github.com/nd4y/syn443-control-plane/actions/runs/41476009154).

## Automatic reference materialization (acceptance pending)

The independent publisher can opt in using `overlayBrokerEnabled`, a service ID
and the0600 metadata file `SYN443_OVERLAY_POLICY_RESOURCES`. This file contains
resource/revision/account/management origin/network/group metadata, with no PAT;
unknown token fields are rejected. Each owner-authorized grant also explicitly
lists `overlayGroups` per resource. An app configuration referencing a resource
does not itself grant that resource or broaden the allowed auto-groups.

`BrokerPolicies` replaces caller setup-reference/version fields with a persisted
per-namespace head. Head identity is immutable; the reference can advance only
one version at a time. Policy signature, head CAS and broker reservation commit
in the same account/device-fenced transaction. Failed publication must not leave
a head or provider request. Ordinary refresh keeps the same reference and cannot
extend the original setup deadline. Only a confirmed unused/cleared key after its
deadline permits a new reference; registered and uncertain results preserve the
head. Per-identity auto-group changes are rejected rather than silently reenrolling.

The publisher's2-second loop independently schedules safe renewal, propagates
withdrawal and wraps ready addressed values. It does not wait for the long policy
refresh interval and has no management PAT. The API recognizes reserved pending
metadata only when explicitly enabled; default behavior remains unchanged.
Plain authorized devices do not require overlay capability or allocate a head.

The new source/SQL tests and an independent80% materializer coverage gate are
pending Actions acceptance. This bootstrap integration does not implement the
SQL resource editor, independent preview/MFA approval, portable overlay/layer UI,
obsolete namespace retirement after rollback leases, actual Cloud or final Xperia
acceptance. Those remain required by the full M2/M3 contract.

The initial materializer run compiled and passed its Go/SQL behavior checks at
`fc599079f797c90f3472c9a627508e96d2815cbe`, but
[Actions41483101909](https://github.com/nd4y/syn443-control-plane/actions/runs/41483101909)
failed its79% materializer coverage against the required80%. It is not accepted.
Additional malformed document/capability cases retain that gate and reject empty
or oversized outbound lists before reservation. A new disposable process fixture
also runs separate actual API, publisher and provider-worker executables with
independent SQL roles and TLS management service: pending grant, exactly one POST,
short-poll addressed delivery and no secret in process diagnostics. This is an
isolated provider fixture; it does not prove live Cloud registration or SDK traffic.

At`c61ed670db03400662fa4520ab0e9b07c3464c1e` the actual three-process fixture
passed, but the complete run failed a new positive materializer fixture that
omitted its activation gate. The next source keeps production validation intact
and supplies the complete test policy. That run remains unaccepted.

## Obsolete namespace and rollback lease (acceptance pending)

Each reference head tracks the maximum offline permit ever signed for that
namespace. Ordinary publication extends this bound without rotating its reference.
A new committed configuration that omits the namespace marks it obsolete, while
the peer remains available for a permitted previous-config rollback. Readding
that same namespace before retirement cancels obsolescence and extends its permit.
The publisher schedules owned provider retirement only after an obsolete head's
last permit expires. A still-assigned namespace is not retired merely because
policy refresh is temporarily unavailable. Actual device/account withdrawal
continues through the separate immediate cleanup intent.

Retired heads cannot return to active state under the same identity epoch. A new
explicit identity epoch is required; a routine refresh cannot silently reenroll a
known revoked peer. SQL guards prevent decreasing the last permit or clearing
retired state. Tests exercise a refreshed rollback lease, removal, the final
permitted millisecond, retirement and denial of implicit reactivation. The new
lease columns/fence/scheduler behavior awaits mandatory Actions acceptance.

The automatic materializer, actual three-process delivery and rollback-lease
retirement passed all eight mandatory jobs at
`d556a41cc7eb6f39b9272b2ef39d6f7e859c16ee`,
[Actions41487142571](https://github.com/nd4y/syn443-control-plane/actions/runs/41487142571).
This accepts isolated source/SQL/process behavior, not live Cloud or full M2/M3.
The new startup guards additionally reject an API role with setup-secret read
rights or a provider-worker role with reference-head mutation rights. Their new
real-SQL privilege-contamination test awaits the next Actions run.

## Credential-only withdrawal (acceptance pending)

A changed live owner grant now monotonically withdraws pending setup authority
without retiring an established peer. The publisher records a separate SQL flag;
the API cannot change it and the provider worker cannot reset it. A queued job
never dispatches after withdrawal. A late creation callback cannot retain or
deliver its setup value, including an already wrapped addressed copy. Cleanup
disables the key before checking its monotonic use count. If registration raced
withdrawal, ownership evidence is retained and the peer survives. Missing audit
evidence blocks destructive cleanup. Erasure acknowledgements remain possible.

Only a durable confirmed-unused cleared result permits a new reference, including
when withdrawal happened before the original short deadline. Permission refresh
and credential cleanup do not authorize peer deletion or silent re-enrollment of
a known registered identity. Actual account/device withdrawal and expired obsolete
namespace retirement remain separate. Actions add queued, late callback, wrapped
fetch/erasure, live-grant change, registration race, missing ownership and SQL-role
checks. Live Cloud and final physical acceptance remain open.

## Setup-key cleanup and device retirement

The worker records a verified positive usage count under its current SQL lease
before calling disable or looking up a peer. The broker row enters cleanup and
its encrypted setup value is erased. If disable fails or later metadata reports
zero uses, the operation remains in cleanup. Only confirmed unused keys qualify
for renewal. Discovery still requires an account-bound registration event and
matching peer creation time.

A prompt device ACK can skip the routine status check. The adapter therefore
also submits its own setup-key metadata read to the worker before sending a
disable request. The worker validates the operation, key, expiry, groups and
counter, then commits the count under its current lease. A stale lease or
regressing count stops that mutation. If registration races the request,
the worker also records the higher count from the disable response.

Once a new reference supersedes an unused, cleared key, the worker retires
the old row under a SQL lock and releases its place in the 16-record quota.
This includes older cleared rows at the retry limit. An active lease, recorded
use, peer evidence or retained setup value prevents this shortcut. A registered
peer still requires its stored receipt and an independent provider deletion.

Fetch checks the broker after locking the addressed grant. A closed broker
entry returns HTTP 409 even if a wrapped copy still exists or pending responses
are disabled. The original delivery operation can still acknowledge erasure.
The publisher processes up to 32 closed authorizations and 32 stale envelopes
per poll, skipping locked rows. Expiry, withdrawal and device retirement erase
the provider value locally and stop delivery even during a provider outage.
If an issued key disappears, the provider reports different ownership, access
to the account or key is refused (HTTP 401 or 403), or the pinned resource
no longer authorizes the job, the worker disables delivery in
the same transaction that removes the stored setup value. Existing wrapped
copies can only be acknowledged for erasure. The worker retains the operation
for reconciliation. A missing key alone cannot authorize replacement or peer
deletion. Temporary inspection failures such as HTTP 429 and 503 preserve
the original deadline and never trigger another create request.
An early ACK, including abandonment before first fetch, also withdraws the key.
The provider worker independently checks whether a registration raced cleanup.
Only a device or account withdrawal or a retired namespace requests peer deletion.

Apply the updated owner schema before upgrading the services. The existing
broker trigger clears withdrawn values on update and the migration removes
previously withdrawn copies. Two partial indexes cover outstanding issued
and wrapped keys. No runtime role gains new privileges. Rolling back
the binaries cannot recover erased material. Retain the provider resources and
encrypted ownership receipts for outstanding cleanup.

The [Actions checks](TESTING.md) exercise a synthetic TLS provider and actual
service executables with disposable PostgreSQL. Hosted acceptance for this
revision, live provider registration and Android identity continuity remain open.

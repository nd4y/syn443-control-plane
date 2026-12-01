# Assigned-route diagnostic Control admission

This source slice adds only `support.route-diagnostic.request` to the existing
authenticated `/v1/control/action` contract. `ConfigurationControl` remains off
for this action unless its optional `SupportRouteDiagnostic` backend is supplied.
There is no startup installer, deployment, CONFIG worker, POLICY issuer, device
delivery or diagnostic execution enabled here.

The payload is the existing closed assigned-route request. It names one device
and one complete v2 check profile from that device's current signed policy. It
cannot supply a URL, individual probes, a policy body, an execution instruction
or an arbitrary target kind. HTTP returns exactly seven metadata fields; current
authority cutoffs, original operator identity, receipt and policy bytes stay
private. The device transport contract is unchanged.

## Explicit owner upgrade

`enrollment-admin upgrade-support-route-diagnostic` installs only the current
owner storage, admission sidecar, three restricted Control entry points, then
the [three fixed CONFIG entries](support-route-diagnostic-config-worker.md) and
[three fixed POLICY entries](support-route-diagnostic-policy-worker.md), in
that order. It requires the existing protected owner configuration and an
already initialized Control Plane with runtime roles. The common owner/session
check and `syn443/control-plane-upgrade/v1` lock cover all definitions in one
transaction. A late DDL error rolls back the whole upgrade; repeat installation
preserves existing ACL incarnations, first custody bytes, deadlines and device
publication schedules. It grants no operator ACL or runtime table access.

The command does not install a Control backend, configure workers, supply a
publication decryption capability or expose a CONFIG/POLICY signing key. The
ordinary API/worker constructors remain unchanged and disabled for this action.
CONTROL's independent active-publication inspector and CONFIG/POLICY's exact-count
verifier have separate closed injected purposes. Their production transport and
installation remain explicit prerequisites. The current PostgreSQL fixture uses
layer key91 for CONTROL/CONFIG and independently owned publication key83.

## Authentication and current assignment

The existing catalog endpoint authenticates OIDC, exact method/URI/body DPoP,
proof replay and fresh MFA. The ConfigurationControl adapter independently
verifies the original receipt with the existing principal verifier. Its typed
scope binds the exact canonical envelope and payload hashes, actor, request ID,
device, route reference, accepted timestamp and shortest caller lifetime.

The SQL backend requires an actual `syn443_control_api` session, without role
membership or elevated attributes. It checks current enabled account, approved
device and immutable key, exact `support.route-diagnostic.request/device/ID` ACL,
its original incarnation, durable epoch and account/device floors. Wildcard ACLs
do not replace this exact grant. A separately provided trusted epoch head must
match the SQL epoch. No owner connection or signing key is a backend argument.

Current activation metadata is read under the same locks through projection-only
SQL wrappers. CONTROL receives no publication ciphertext and cannot reopen it
using its unrelated layer key. A typed independent Enrollment inspector retrieves
and opens its own publication, verifies POLICY signature/holder/epoch/floor,
matches the exact activation tuple and resolves the complete assigned profile.
Its first-admission evidence has no caller-supplied CheckCount; only the verified
1..4 count and bounded LiveBinding return. Established retries still compare the
persisted count exactly. CONFIG/POLICY's existing separate verifier continues to
require its exact independently locked count1..4; zero never becomes valid there.
CONTROL's Store codec is used only to authenticate the original sealed receipt.
The SQL runtime role is a trusted staging capability, not an OIDC or signature
verifier. A later restricted CONFIG worker must independently reopen and verify
the original encrypted receipt and current assigned profile before signing.

## Atomic first admission and retry

Explicit owner schema installation grants only three fixed SECURITY DEFINER
entries: candidate_projection, admit and fence_projection. Their fixed `search_path` is
`pg_catalog,pg_temp`; all data references are schema-qualified. Private helpers
and all route custody tables remain inaccessible to runtime roles. Owner reinstall
withdraws EXECUTE on both obsolete raw-publication wrappers, even if an earlier
owner definition had explicitly granted it to CONTROL. No table grants are added.

The shared lock order is account, device, exact request ACL, epoch/floors and
incarnation, publication/activation, per-device advisory lock, command advisory
lock, command row. The advisory namespaces match the existing owner store.
The READ COMMITTED count after the device lock admits at most one usable pending
request per device. Exact established retries bypass that count. Completed,
canceled or expired commands, obsolete binding/incarnation/policy, and expired
first approval/permit/admission windows do not occupy the usable slot.

Admission persists the canonical first command and payload, exact body hash,
original encrypted receipt hash, whole-second receipt accepted timestamp and
immutable admission cutoff. Ciphertext is a separate erasable proof row. The
cutoff is the earliest original principal/MFA/180-second proof window, account,
exact ACL, verified policy and command deadline. New writes require at least
60 seconds of original principal/account/grant/policy authority remaining both
before and after the required audit. The requested command window itself can
consume milliseconds during that transaction without renewal. Command TTL stays
the requested 60-900 seconds; retry never extends either deadline or replaces
the first proof. Runtime-created rows carry a non-null owner-store cutoff;
existing explicit owner fixtures keep their null legacy scope. Historical rows
without restricted admission lineage cannot be adopted through this path.

Each transaction takes one trusted caller time sample after BEGIN returns.
All nested SQL calls advance that same anchor from `transaction_timestamp()`,
including dispatch and lock waits; a fresh postcommit transaction gets a new
anchor. Current Go policy, assurance and response checks still use their
advancing local clock. A new command keeps a separate fresh caller request time
bounded between the anchor and the advancing SQL time. Its TTL starts at that
exact sample, preventing BEGIN latency from minting a future command or
extending its window. Reapplying the owner schema atomically retires the earlier
fourteen-argument admission entry; only the current three fixed functions are
executable by the Control role. No deployment or startup is added.

The first audit matches owner storage exactly: action, actor, device, original
request ID, creation second, input hash and command hash. Retry appends only its
retry audit and checks the original first audit. Deferred constraints require
command, admission, first proof and audit to commit in the same transaction.
Dropped, rewritten or failed audit and caller rollback leave no staged custody.

Before commit, the adapter rechecks current epoch, original authority, assignment
and cutoff. After durable commit it rechecks the external head and opens a fresh
restricted read transaction for the same checks. Late denial returns opaque
unavailable and releases no metadata; the committed original remains available
for a valid exact retry. The final check is an internal response fence, not a
claim that revocation can recall bytes already delivered to a client.

## Evidence and remaining integration

`TestControlRouteDiagnosticSchemaReusesClosedAssignedProfile` exercises the actual
catalog schema loader. Nine named roots in
`support_route_diagnostic_control_postgres_test.go` cover actual catalog HTTP and
restricted SQL, exact signed activation, immutable retry/conflict, withdrawn
authority, owner/Control concurrency, audit/caller rollback, role denial and
postcommit loss. The clock regression uses an actual PostgreSQL dispatch delay
before the fixed function entry, verifies unchanged first bytes, rejects
insufficient remaining authority and unbound time samples, and accepts TTL=60.
They use synthetic OIDC principals with real DPoP signatures,
real encrypted/signed policies and disposable PostgreSQL roles; no live issuer,
device or external network is involved. The hosted gate checks every root's
run/pass and package completion; its negative tests reject missing, skipped,
foreign, failed, duplicated or reordered evidence.

The additional owner-upgrade gates require
`TestRouteDiagnosticOwnerUpgradePreservesRowsAndRollsBackLateDDL` and
`TestRouteDiagnosticOwnerReinstallPreservesExactRestrictedReplay`. They exercise
the actual CLI transaction/upgrade lock and the existing signed Control fixture
before and after owner reinstallation. Runtime SQL denial is checked using the
disposable PostgreSQL fixture's exact session authorization; this is not a
separate LOGIN authentication claim. Invalid CLI arguments must fail before
opening configuration. All previous route/storage and HTTP gates remain required.

Go/PostgreSQL execution is required in hosted Actions. Local source checks do not
establish compilation or runtime acceptance. Existing owner-store tests remain
required independently.

Retention is an explicit backend constructor bound of 15 minutes to 30 days
after the immutable command deadline. The admission proof is unusable after its
shorter cutoff. The explicit [restricted CONFIG component](support-route-diagnostic-config-worker.md)
adds original-proof consumption and first approval; its independent production
activation verifier is not wired. Owner retention/pruning still needs its own
implementation and tests. No background cleanup or runtime activation is added.
Required next work includes restricted device integration,
explicit deployment configuration and full joined hosted acceptance.

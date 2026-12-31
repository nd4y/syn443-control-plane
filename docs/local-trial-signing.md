# Isolated local-trial CONFIG approval and POLICY issuance

This source stage extends the [CONFIG compilation owner](local-trial-config-approval.md)
with a distinct internal signature and an isolated POLICY owner. The
[POLICY custody component](local-trial-policy-custody.md) retains the first
permit. The private services require explicit installation. This change
leaves trial launch disabled in the pilot. EDIT-03/EDIT-11 and AC31 have
partial component coverage.

## Exact signed purposes

CONFIG approval uses ES256 `typ=syn443-local-trial-approval+jws`, audience
`syn443-local-trial-publisher` and scope `configuration.local-trial.v1`. Its eight
closed fields are schemaVersion, audience, scope, trialHash, admissionHash,
artifactHash, approvedAtMs and expiresAtMs. TrialHash covers the complete existing
canonical Trial. ArtifactHash is SHA256/base64url of the exact retained private
CONFIG plaintext; it is an integrity commitment, never standalone authority.
AdmissionHash covers a deterministic server-only JSON object with domain
`local-trial-admission/v1`, admissionId, actor, action, previewId/previewHash,
owner, grantHash, capabilitiesHash, grantIncarnation, trialHash, the original
trial and baseline authority cutoffs, and approvalUntilMs. Candidate content
remains exact-byte lower-hex SHA256 through the unchanged Trial contract.

The signed expiry is exactly the original minimum of preview expiry and trial
cutoff. Approval cannot renew any time or substitute a later original grant.
The complete current own-device/key/service/epoch/floor/baseline binding still
has to pass: trial authority strictly past trialUntil, independently ordinary
baseline authority/offline validity strictly past restoreUntil. Trusted intervals
and equality at the exclusive deadline are checked at every cryptographic phase.

POLICY verifies that CONFIG compact and independently current protected binding,
then signs the existing `syn443-local-trial+jws` / `syn443-local-trial` permit.
The Android schema, vectors, claims and fixed trial/restore deadlines do not
change. CONFIG/POLICY trust sets must have distinct key IDs and public points;
owned constructors copy roots and private scalar, validate P-256 and cap each
root set at eight. Ordinary configure/release, preview and LOG-07 purposes are
rejected. Signing reuses the canonical JWS primitive with local-trial's own
2048-byte document / 4096-byte compact limits. The shared valid trial permit is
larger than LOG-07's 1024-byte document bound.

## Actual CONFIG path and separate POLICY owner

`NewLocalTrialConfigSigner` wraps the actual compiler owner. A private optional
hook runs only after reopened retained plaintext matches complete compiler
output, inside existing source and current-authority transaction fences. The old
unsigned `Approve` path supplies no hook and is unchanged. No signer accepts its
public unsigned result. The hook loads the first approval, signs only if absent,
and requires its atomic first compact plus unique exact audit. The owner port
uses the supplied SQL transaction and may not commit separately. A fresh
post-commit authority transaction rereads exactly the same compact and audit.

`LocalTrialPolicyIssuer` receives only an independently authenticated typed
snapshot and first-record/audit port. It has no CONFIG opener, ciphertext,
candidate bytes, original requester credentials or production database handle.
`Current` must check original trial receipt, enrollment, grant incarnation,
epoch/floor, acknowledged signed baseline and exact first approval audit.
`CommitFirst` must acquire those same fences and actual restricted runtime role
in one bounded transaction, compare the expected snapshot, and retain/read back
one permit and one exact issue audit. These guarantees still depend on an
authenticated authority and restricted SQL privileges in production.

Audit metadata is checked against the exact admission/actor/device/action by the
owner. The component additionally requires count one, artifact-to-approval or
approval-to-permit digest links and exact raw compact hashes. Partial, absent or
substituted records fail closed. Existing compacts are cryptographically checked
against fresh authority without signing again; retry returns identical bytes and
timestamps. Post-commit authority/custody changes or unknown commit return
unavailable even if a first record became durable. A bounded explicit retry can
recover only that original record, while its original authority remains current.
CONFIG operations retain the 15-second bound; POLICY uses five seconds, both
advancing the trusted owner clock with local monotonic elapsed time.

## Mandatory hosted evidence and remaining boundaries

The signing gate checks 97 top-level Go tests across two stages.

| Scope | Ordinary | PostgreSQL |
| --- | ---: | ---: |
| Approval, signing, issuer, [reader](local-trial-policy-reader.md), [custody](local-trial-policy-custody.md), storage, clock, authority, interop, sources and owner upgrade | 27 | 30 |
| Private preparation owners, transport and SQL role checks | 15 | 7 |
| Private delivery startup | 9 | 3 |
| Mobile check and launch declarations | 3 | 3 |
| Total | 54 | 43 |

The deviceprovisioning package contributes seven ordinary test files and
nine PostgreSQL test files. The checker requires a single package pass plus
one run and pass for every required test in the relevant stage. Both pure
crypto files retain their separate 90 percent statement coverage thresholds.
Contract and CONFIG gates, race runs, role assertions and privacy checks
remain mandatory.

The 24 signing checker tests cover missing, duplicate, foreign, skipped,
failed, reordered and unbound outcomes, missing coverage, weakened workflow
invocations, changes to the launch declaration or the installed stages
and unexpected installation. The checker rejects references to
`NewLocalTrialPolicyCustody` in any non-test Go file outside
`internal/deviceprovisioning/local_trial_policy_custody.go`, including the
signer and reader implementations. The optional SQL store constructor
remains confined to its implementation and tests. The only other calls
to the store and clock definitions belong to the exact
[owner upgrade](local-trial-policy-custody.md#explicit-database-owner-upgrade).
The checker rejects missing, duplicated, moved or partial command bodies
and any additional installation reference.

The CONFIG PostgreSQL tests use the existing preview, compiler, restricted
publisher and disposable transaction tables. They pass the actual approval to
the POLICY issuer with an in-memory custody fixture. The reader tests check
the projected first approval against the original authority. The additional
custody tests require independent roots, reject incomplete permits and stale
inputs, and exercise first issuance and replay in PostgreSQL. They also cover
rollback on incomplete or revoked writes, damaged permits and changed
authority. Only hosted test results establish execution of these paths.

The [authenticated CONFIG authority](local-trial-config-approval.md#authenticated-config-authority)
checks the exact MFA/DPoP receipt, installed bootstrap and current acknowledged
baseline on a scoped admission. Its installation remains a deployment step.
Production retention and audit grants, current-authority and trusted clock
installation, production delivery, explicit Android consent, single-use execution, candidate
management-path checks and native rollback remain separate work. A signed permit
alone provides no evidence of a successful device trial or restored connectivity.

## Reviewing a trial before downloading its configuration

An enrolled device can POST the canonical v2 witness to
`/v1/device/local-trial/review`. It must prove possession for this exact
URL and body with the original session. A witness proof or a delivery proof
cannot be reused here. An unconfigured server does not expose this path.

The read uses the same approval, independent compiler, signature checks,
session recheck and deadline as delivery. Enrollment clears the candidate
buffer even when the proof of current authority fails. The response is a
compact, non-cacheable JSON object of at most 1024 bytes. It identifies the
admission, intent, preview, proposal, authorization binding and candidate
using commitments, and reports the original five absolute timestamps.
No endpoint, credential, policy document or permit is included.

A client must match this metadata against its own administrator action,
original preview and active device, then independently verify the signed
permit and candidate during delivery. An earlier review never authorizes
a later download. Existing clients can still request delivery directly.
Neither read publishes a revision or restarts a VPN.

## Reading an existing permit on its original device

The optional [delivery operation](../contracts/v1/local-trial-delivery-device-openapi.json)
is a POST to `/v1/device/local-trial/delivery`. Enrollment has to enable the
v2 witness and explicitly bind a delivery source before it starts serving.
The source is scoped to one admission. Production commands and gateways
do not enable this operation.

1. Repeat the exact canonical v2 witness body. Generate a fresh DPoP proof
   over the delivery URL, body and current access token. A delivery does not
   create a witness or accept an admission identifier from the caller.
2. Enrollment checks the same key, session generation, approved bootstrap,
   acknowledged baseline, security epoch and retained witness. It consumes
   the proof and releases its database locks before asking the source.
3. CONFIG reproduces the candidate from the reviewed preview. Both the
   complete artifact and the candidate have to match the first commitments.
   On each side of compilation, the read capability verifies the existing
   POLICY compact, approval, authority, sources and audit. No signing key
   or creation operation is required by the delivery method.
4. Enrollment verifies the permit signature and candidate hash. It checks
   the session, witness, installed service and epoch again after the source
   returns. A deadline also bounds the write. A successful response contains
   version 1, the first permit and the unpadded base64url candidate. The
   response is private to the caller and carries `Cache-Control: no-store`.

A lost response can be requested again with a fresh proof while the original
authority and time window remain valid. Receiving the bytes neither starts
a local experiment nor acknowledges a new assignment. The normal publication,
acknowledged VPN and original expiry remain unchanged. Production installation,
review on the device, explicit consent and physical rollback still require
separate acceptance.

## Discovering the mobile check

The editor uses the existing authenticated `configuration.protocol.get`
action. Send version 1 of the request envelope with an exact DPoP proof.
A version 2 configuration service can declare two different capabilities.

| Request payload | Optional response field | Mode | Client behavior |
| --- | --- | --- | --- |
| `{"includeLocalTrialPreflight":true}` | `localTrialPreflight` | `checkOnly` | Offer a route check without starting a temporary VPN. |
| `{"includeLocalTrialLaunch":true}` | `localTrialLaunch` | `confirmAfterReview` | Offer a separate confirmation step after a successful review. |

The launch request takes no other fields. Control rejects a mixed request,
a duplicate field or a value other than the boolean `true`. The original
preflight request still returns only `checkOnly` for the local trial, even
on a launch-enabled installation. An empty payload still returns only
`version` and `configurationRequestVersion`.

Both descriptors use `version: 1`, `witnessVersion: 2`, `admissionVersion: 1`,
`reviewVersion: 1`, `deliveryVersion: 1` and `targetKind: "ownDevice"`.
Clients must hide launch if the server rejects the request or the separate
response is absent, unverified or incompatible. An independently verified
`checkOnly` response can still offer the route check.

At startup, `EnableLocalTrialPreflight` checks the restricted role, admission
database, epoch source, public roots, verifier set and origin. Control then
installs the distinct CONFIG and POLICY preparation clients. Control calls
`EnableLocalTrialLaunch` only after both steps succeed and the operator
[explicitly opts in](#trial-admission-startup). Discovery checks the
original Control instance and the same preparation pair in memory. A copied
control, a replaced stage or a new preflight declaration cannot inherit the
launch declaration.

Reading the protocol grants no access, creates no admission and contacts
neither preparation service. It cannot establish current availability.
Admission still requires fresh MFA, an enrolled device proof, the original
preview and authorization for the same device. The device must independently
verify the review and delivery, obtain explicit foreground confirmation
and enforce bounded restoration. Discovery alone makes no VPN or publication
change.

## Finding a committed admission

Enrollment passes its authenticated witness to the installed router.
The Control reader uses the existing audit and admission fence to find
exactly one matching admission. It checks the device, administrator,
database owner, grant, security epoch and expiry. Duplicates, partial
CONFIG writes and an orphaned POLICY entry abort the lookup. The server
never accepts an admission locator supplied by a device.

A committed admission may precede the CONFIG transaction or POLICY
issuance. The router can wait for either owner for at most two seconds
with at most five further lookups. Each wait releases database locks.
A changed admission, changed cutoff, missing grant or failed read stops
the request. Opening the publisher and reading the candidate each happen
at most once within the original request budget.

The audit indicates readiness only. A matching reader still validates
the private proof, every device binding, independent signatures, the
first permit and the recompiled bytes. The router repeats the admission
check after the read and clears the original candidate on error. Enrollment
retains its own final session, signature and bootstrap checks.

Both the fixed reader and the router run in isolated HTTP journeys.
The [private delivery process](#private-delivery-process) installs the
router only after its own startup checks.

## Opening the first records without a signer

NewLocalTrialReaderFactory accepts a fixed service, clock policy and two
disjoint sets of public keys. Only the admission router chooses the ID.
The factory checks the original Control installation and the separate
publisher pool and pins the security epoch for each open. The storage and
catalog readers must be initialized for the same publisher pool.

The reader rechecks the original administrative proof, recompiles the
candidate and verifies the retained records. Its CONFIG retention port
always denies writes. No signing key enters the factory. A missing record,
wrong storage key, changed owner or late response cannot trigger issuance.
This is a constrained code path using the existing publisher role. It
does not create a new database role.

The source gate permits the reviewed bindings exactly once inside this
factory. It rejects a second constructor, a signer or automatic startup.
The private reader opens the factory only on explicit configuration.
The HTTP tests run in isolation.

## Optional preparation after admission

The application owner may install distinct CONFIG and POLICY handlers
before serving a preflight-enabled Control API. Neither handler is
installed by default. Control first commits the existing admission and
rechecks the original fence. The handlers receive a locator, the pinned
security epoch, the effective time limit, any previously observed approval
and permit hashes, and the current time. Cancellation and the shorter
deadline propagate. Request context values and credentials stay in Control.

Each handler opens only its own authenticated owner. CONFIG reconstructs
the original proof and verifies the device baseline before signing.
POLICY verifies the retained projection independently. The dispatcher
checks the database audit links, live epoch, time and original installation
before dispatch and again after each result. A callback cannot attest
its own work. The original delivery checks remain mandatory.

A timeout or uncertainty yields no successful response. The committed
admission remains available for an exact retry with a fresh proof.
A complete CONFIG projection skips the CONFIG writer. A previously
observed permit must match an independent read and cannot trigger issuance.
A partial projection or a missing original clock fails closed. These
checks assume the integrity of the owner database and its audit history.

The orchestrator spends at most ten seconds waiting for cooperative
handlers and applies a nine-second ceiling per call. The original request
deadline and admission lifetime can only shorten those limits. No goroutine
continues the operation after returning a response. Production still needs
an explicit binding to isolated signing services and their operational
limits. The local adapters are used in PostgreSQL tests only.

## Separate private listeners

The dispatcher connects to different pinned CONFIG and POLICY listeners
with a dedicated client certificate. Each listener serves one POST path
over mutually authenticated TLS 1.3. The server verifies both its private
CA chain and a permitted client public key. The client verifies the
server name, chain and role-specific public key on each connection.
Redirects and automatic retries are disabled.

Canonical requests contain a schema version, admission ID, epoch, short
deadline and commitments to any observed approval and permit. CONFIG
accepts only empty commitments. POLICY requires the approval hash.
Neither path accepts an administrative credential, destination, policy
body or untrusted time base. The owner uses its own clock and performs its
own authority checks. The dispatcher requires one empty no-store response
and still reads the original committed audit and current authority.

The listener limits concurrent work to four requests. A disconnect can
leave a committed result, so retries must return to the original admission
fence. The PostgreSQL journey tests both the complete path and a lost
response after projection. This library does not open a port at startup,
issue certificates or install signing keys.

## Read-only delivery to Enrollment

A separate private listener accepts one canonical projection of the
committed device witness. Both peers verify TLS 1.3, the private root
and a pinned public key on each request. The client sends no cookies,
device token, DPoP proof, client-selected admission or administrator
credentials. The router resolves the admission and rechecks its epoch
and authority before and after the readers run. Signing and preparation
stay on their separate channels.

The response has an exact length. A four-byte network-order size
precedes a canonical header of at most 8 KiB. That header binds the
request digest, retained permit, trial, review and effective deadline.
The remaining 1 to 262144 bytes are the compiled candidate. Both peers
verify the complete candidate. The listener clears its buffer on exit.
Enrollment owns the other copy only after a complete, timely read and
successful close. It independently checks the signature, witness,
authority and current device session before a public response.

One call is limited to ten seconds or the remaining authority, whichever
is shorter. Each listener accepts up to four concurrent calls. A lost
reply requires a new authenticated device request. No public endpoint,
service identity or deployment setting is enabled by this library.

## Per-admission preparation

Configure each owner with the authenticated verifier, the independent
epoch head, the signed clock policy, the pinned Enrollment baseline
client and the installation's public roots. Pass an unbound scope. The
restricted publisher's identity store and catalog must use the same
database pool. Control, Enrollment and the database owner cannot open
these ports using their own roles.

CONFIG receives its private key through its own constructor. It can
only open the projected signer. POLICY receives a distinct private key
and checks CONFIG's retained first approval through its authenticated
reader and SQL custody. Both constructors copy their verification keys.
The admission authority cannot use either signing key as a management
root. No private key travels in the preparation job or delivery response.

Each call opens a separate authority bound to the committed admission
and current epoch. The owner checks that epoch again inside the SQL
fence. Replacing the store, catalog pool, baseline client or verifier
entry invalidates the opening. A new opening still needs the original
proof and an active grant. A retry can only recover the first retained
result within its original deadline.

The integration fixture runs both preparation listeners and the reader
over mutually authenticated TLS. Production installation remains an
explicit follow-up. Neither constructor creates a listener, changes a
database role or starts a service.

## Private signature processes

Build the isolated owner with the same revision as Control and Enrollment.
Each process reads exactly one of these variables. With neither present it
exits without opening files or a listener. Setting both is an error.

- `SYN443_LOCAL_TRIAL_CONFIG_OWNER_FILE` selects `config`.
- `SYN443_LOCAL_TRIAL_POLICY_OWNER_FILE` selects `policy`.

Each variable names an owner-only document with `schemaVersion` 1, the
matching `role`, one `kid`, its PKCS#8 P-256 `keyFile` and a `node` object.
Mount only this role's key. Never reuse the administrative approval key.
The node requires the following inputs.

| Fields | Purpose |
| --- | --- |
| `listen` | Fixed private or loopback IP and port for this one method. |
| `apiOrigin`, `issuer`, `publisherFile` | Exact public identities and the separate publisher runtime file. Require version 2 and a live `supportStatusEpochFile`. |
| `server` | Inbound identity, client CA and the Control caller pin. |
| `baselineOrigin`, `baseline` | Distinct baseline service, outgoing client identity, server CA and server pin. |
| `serviceAuthority`, `clockVersion`, `trialMs`, `reserveMs` | Original installation digest and clock policy. For Android use whole seconds, 30-120 seconds of trial and 49-120 for restoration. |
| `configRoots`, `policyRoots` | Separate maps of key IDs to standard Base64 P-256 SPKIs. Neither map supplies a private key. |

Both TLS objects contain `caFile`, `certificateFile`, `keyFile` and
`peerPin`. Use distinct absolute file names. The pin is an unpadded
base64url SHA-256 digest of the peer SPKI. Do not mount another role's
credentials. The baseline verifier accepts a single caller pin, so deploy
a separate instance for each outgoing identity. Keep both owner listeners
off the public gateway. A shared client CA does not replace a pin.

Before binding, each owner checks the actual publisher login and the
restricted SQL functions for its stage. Both stages use the existing
publisher SQL role. Signing authority is separated by the key material
available to each process. No migration or grant runs at startup. A missing
grant, stale installation or ambiguous credential prevents serving.
Control calls the pinned endpoints in order and rechecks durable evidence.

Actions builds the private command and exercises disabled and conflicting
configurations. These checks do not deploy it or change the current API.
For rollback, disable the Control opt-in first, let in-flight calls finish
and stop the two private processes. Retain the original evidence and
database permissions for existing requests.

## Trial admission startup

Control loads trial admission only when `SYN443_LOCAL_TRIAL_CONTROL_CONFIG`
points to a separate private configuration file. Without this setting,
the service advertises neither trial mode. The original file format offers
only `checkOnly`. The optional launch flag adds a separate declaration.
Keep launch disabled in the pilot. This change supplies no deployment settings.

Require a matching, upgraded configuration service and version 2 requests.
Use independent mTLS client certificates for Control and Enrollment.
Provision the private preparation endpoints for CONFIG and POLICY before
enabling the client. A successful startup checks the configuration and the
admission database, but does not contact the two signers. A successful
trial request still requires their responses and the independent reader.

The private configuration uses an exact JSON object of at most 16384
bytes. Reject unknown or duplicate keys and fixture modes. Every file
path must be absolute, normalized, distinct and owner-only.

| Field | Required value |
| --- | --- |
| schemaVersion | Integer 1 |
| apiOrigin, issuer | Exact public origin and issuer of this Control installation |
| configOrigin, policyOrigin | Distinct private HTTPS origins separate from Control and the issuer |
| configPin, policyPin | Distinct unpadded base64url SHA-256 digests of the two server SPKIs |
| epochFile | Current admission epoch from the existing authority |
| caFile | One PEM CA certificate for both servers, up to 16384 bytes |
| certificateFile | One PEM client certificate with client authentication only, up to 32768 bytes |
| keyFile | One matching PEM PKCS#8 private key, up to 8192 bytes |
| `enableLocalTrialLaunch` | Optional JSON boolean. Omission or `false` keeps the check-only mode. Only `true` declares confirmation after review. |

Reject `null`, strings, numbers, duplicate flags and case variants. Control
uses its existing restricted database role and public verification roots.
It retains neither signer key. Any error during preparation or opt-in
aborts startup before the handlers become available. Enrollment needs
no additional permission or setting for this declaration.

To withdraw the launch declaration while preserving the original check,
omit the flag or set it to `false` and restart Control. To disable admission
entirely, remove the environment setting and restart Control. Preserve the
epoch and receipt history during rollback.

## Private delivery process

Build `cmd/local-trial-reader` from the same commit as the API services.
Set `SYN443_LOCAL_TRIAL_DELIVERY_FILE` only for this process. Without a file
the command exits successfully and serves nothing. With a file it requires
no arguments and rejects an incomplete installation before opening a port.

The owner-only document has four members. Use `schemaVersion` 1,
`purpose` equal to `delivery`, the shared `node` format described above and
a separate `controlFile`. That file contains only `database`, a DSN for
`syn443_control_api`. The node publisher must use `syn443_identity_publisher`.
The two connections must name the same database, host and port, including
fallbacks. They must use distinct files and pools. The control role resolves
the existing admission and checks audit entries. The publisher role reads
the existing CONFIG projection, clock and issued POLICY permit. The process
has no CONFIG or POLICY signing key, approval endpoint or grant installer.
The database roles retain their existing rights. Keep both credentials
private and mount only the inputs for this instance.

One baseline listener accepts one pinned client. Use separate baseline
listeners for CONFIG, POLICY and delivery when their client keys differ.
Keep the enrollment role and epoch aligned. The device descriptor and
Enrollment must both trust the independent POLICY public key. Keep all
service clocks synchronized. Availability of the two preparation stages
does not by itself prove delivery or restoration on Android.

Configure the inbound peer pin for Enrollment. The outgoing baseline client
uses its own identity and a separately pinned verifier. Use a private
listener and keep it outside the public gateway. A delivery still needs a
fresh authenticated request, a valid epoch and evidence from both owners.
There is no public management path on this port. A missing SQL privilege,
a mismatched root, an expired certificate or a revoked epoch prevents startup.

Actions builds the private command for checks only. Deployment needs the
matching runtime files and explicit opt-in on Enrollment and Control. To
stop new reads, disable the opt-in on those clients first and then stop
this listener. Keep the existing audit and recovery records.

## Trial reader startup

Enrollment keeps its existing API when SYN443_LOCAL_TRIAL_READER_CONFIG
is unset or empty. Setting it opts in to both the v2 witness and the
private reader. An incomplete configuration stops startup before the API
is exposed. This option creates no schema, grants, device assignments,
public gateway rules or trial approvals.

The value is an absolute path to a private JSON file of at most 16384
bytes. Use exactly the following members.

| Member | Required value |
| --- | --- |
| schemaVersion | Integer 1 |
| apiOrigin, issuer | Exact HTTPS installation values from Enrollment |
| readerOrigin | A different HTTPS origin without a path or query |
| serverPin | Unpadded base64url SHA-256 digest of the reader leaf SPKI |
| epochFile | Path to the existing independently maintained epoch head |
| caFile | One PEM CA certificate for the reader, at most 16384 bytes |
| certificateFile | One PEM client leaf for digital signatures and client authentication only, at most 32768 bytes |
| keyFile | Matching PKCS#8 private key in PEM, at most 8192 bytes |

Use distinct, normalized absolute paths to owner-only files. The
Enrollment client and reader have separate leaf keys. The reader CA
need not be the issuer of the client certificate. No system root,
redirect, public origin or device credential serves as a fallback.

Before enabling, complete the admission registry upgrade through its
existing owner command and bind the intended installation. The startup
check verifies the restricted API role, live epoch, bootstrap functions,
public roots and both handlers on a new API instance. Failure discards
that instance. Loading the configuration cannot prove reader availability.
The reader still has to authenticate a real enrolled request before the
end-to-end path is accepted.

To disable this client, remove only its opt-in setting and restart
Enrollment. Retain the admission history, epoch and original assignments.

## One device through both reads

The PostgreSQL journey installs a synthetic signed descriptor before the
device fetches its baseline. The device API, administrator and panel share
one origin. The installed roots cover both the ordinary assignment and the
separate test permit. The fixture verifies the enrolled device signature,
acknowledges the current assignment and requests a one-device preview through
the administrator API. A changed request ID must fail before the real
admission can proceed. A retry of the original request retains its expiry.

The fixture invokes the two signing owners explicitly. The device builds the
expected document from the preview, its confirmed assignment and the review,
then checks the permit against those independent values. The test removes
one unused profile alias and compares both compiled documents byte for byte.
The candidate matches Android's single HTTP hop with system DNS and a UDP
drop rule. The trial lasts 30 seconds with 60 seconds reserved for recovery.
The exact expiry must reject the permit and the reads must leave the ordinary
publication and signing audit unchanged.

This checks the server protocol with an in-process device. A live mobile
handover, the Android foreground confirmation and the native rollback still
need their own evidence.

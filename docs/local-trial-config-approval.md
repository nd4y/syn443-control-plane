# Local-trial CONFIG admission and retained approval

The separate [signed approval extension](local-trial-signing.md) reuses this
actual path through an explicit private transaction hook. The original unsigned
API below remains unchanged and is never accepted as POLICY authority.

This component recompiles one exact retained device preview and
retains a CONFIG-encrypted candidate under an independently supplied current
trial admission. It returns unsigned private metadata. It does not issue a
POLICY permit, publish an ordinary configuration, install an endpoint or run a
trial. Owners must explicitly install the storage and configure the
[authenticated authority](#authenticated-config-authority).

`NewLocalTrialConfigApprover` requires the actual restricted CONFIG publisher
login, existing CONFIG store/source reader, copied public preview roots and two
explicit owner capabilities. It holds no signing key. `Approve` accepts only an
opaque admission selector and a trusted `Store.Now` clock anchor; the bounded
15-second operation advances that anchor with local monotonic elapsed time.

## Independent authority and exact compilation

`LocalTrialConfigAuthority.Capture` must authenticate the original explicit
trial-action request, current administrative MFA/DPoP and its exact grant and
incarnation. Separately authenticated enrollment evidence must prove the own
device, key and current session. A browser principal is not an enrollment owner;
an ordinary wildcard preview grant is not a trial grant. The provider must bind
the same immutable actor, device, key, service authority, authorization digest,
epoch/floor, acknowledged ordinary baseline and fixed cutoffs on every capture.
It must validate the baseline signature, envelope/content/revision, independent
current ordinary authorization and offline validity beyond the restoration
reserve. These are provider obligations, not assertions reconstructed from the
preview or implied by this interface.

The component verifies the original CONFIG-signed preview, actor, exact retained
ticket digest and proposal bytes, one recipient and current capabilities. It
reuses the actual layer/source compiler and its current source locks, compares
the dependency/effective/draft digests and exact recipient set, then hashes the
compiled bytes. Caller engine bytes and caller-supplied candidate hashes are
not inputs. The private capture hook leaves ordinary preview/publication on
the existing nil-capture path. The new path clears prepared/captured engine
buffers, plaintext artifacts and owned ciphertext/readback buffers on exit.

The generic preview snapshot deliberately omits periodically renewed POLICY
revision. The trial component additionally checks the compiler's current policy
revision against the exact baseline; the authority provider must fence that
baseline and epoch/floor again in `LockExact`. A retained stale lookup is not a
current authority proof. `Capture` performs authentication I/O outside SQL locks;
`LockExact` performs bounded compatible checks in the supplied transaction and
must not acquire conflicting locks through another connection.

## First result and late cancellation

The CONFIG-owned artifact includes the immutable admission/preview identity,
original grant incarnation, exact compiler dependency/effective hashes, frozen
trial and compiled candidate. `LocalTrialConfigRetention.RetainFirst` receives
only sealed bytes and the owner tuple. Its eventual owner must atomically retain
or return the exact first ciphertext in the supplied transaction, reject foreign
owner/incarnation collisions, bound returned bytes, and never commit separately.
The component opens it with admission-specific AAD and compares the complete
plaintext bytes, so retry cannot change a candidate or renew cutoffs. No
plaintext candidate is returned by the public owner result.

Current source, baseline, grant and time fences run before and after retention
under the transaction. Both authority fences and custody use the same clock
anchor sampled after BEGIN, so SQL can count time spent waiting for locks once.
The readback transaction takes a new anchor after its own BEGIN. After commit,
a fresh capture and a fresh fenced
transaction precede any success projection. Cancellation, expiry or withdrawn
authority can therefore leave a durable first record while returning unavailable;
that is not permission to execute. A future consumer must revalidate current
authority before its separate signing, delivery and explicit foreground consent.
No check can promise that authority remains valid after this method returns.

Admission and result formatting are redacted; JSON serialization exposes no
trusted authority fields. Original preview/proposal arrays and retained buffers
are scoped to this component. An injected owner must not keep borrowed buffers;
copies it independently creates remain its cleanup responsibility.

## Mandatory evidence and open integration

Four ordinary roots cover an uninstalled owner, immutable authority, original
cutoffs/restoration headroom and redaction. Eight PostgreSQL roots use the actual
CONFIG preview, real compiler, actual restricted publisher login and a separate
ordinary signed baseline. They check exact retained bytes and repeated approval,
split encryption ownership, recipient/ticket/proposal substitution, grant
incarnation/epoch/floor and same-revision baseline drift, source/capability changes,
cancel/late fences, uncertain post-commit authority, foreign retained bytes and
unchanged ordinary heads/assignments/activation/publication.

The original isolated approver tests use a fixture authority with its own
exact-action row, separate from the preview ACL. The joined test below checks
the full authority including the original receipt and activation report. Only
disposable fixture tables receive test grants; runtime SQL and privilege checks
are unchanged. Seven Python checker tests require exact source roots and reject
missing, duplicate, foreign, reordered, failed/skipped or incomplete actual
outcomes. Existing race/coverage/role gates remain mandatory. Go/PostgreSQL
execution is required in Actions and is not established by local source checks.

## Authenticated CONFIG authority

`NewAuthenticatedLocalTrialConfigAuthority` in
`internal/deviceprovisioning/local_trial_config_authority.go` constructs an
authority for one admission. Its owner supplies the restricted CONFIG store,
admin verifier, local epoch head, preview roots, pinned Enrollment client,
expected installed service authority and versioned duration policy hash.
The constructor enables no listener, role or background worker.

Each capture reopens the original admin proof, checks current MFA and scope,
and verifies the v2 installed-bootstrap registry under the admission locks.
CONFIG checks its own signed single-device preview and exact retained proposal.
The locks are released before calling the pinned Enrollment service. Approval
and post-commit readback must agree on the original proof, holder, proposal,
clock and verified publication ciphertext. The first accepted capture is
immutable for the lifetime of this authority.

The private v2 Enrollment request carries one epoch and floor pair. It can
represent a baseline only when the signed epoch matches the deployment epoch
and the signed floor matches the maximum of the two holder floors. CONFIG
rejects all other combinations before requesting verification. The signed
policy, current deployment epoch and **each** original holder floor are still
checked independently. Supporting other combinations requires a versioned
private protocol that authenticates both domains.

The CONFIG transaction retains the first clock plan from the original request
time, compares the complete metadata, checks the verified ciphertext and locks
the same v2 bootstrap revision. Registry replacement or ACL withdrawal prevents
release of the retained approval. The joined PostgreSQL test
`TestLocalTrialConfigJoinsAdmittedV2WitnessAndSignedEnrollmentBaseline`
exercises these checks with the real authority, mTLS client, compiler, signer
and SQL retention in an isolated fixture. It also checks that a rejected first
approval leaves no durable clock and ordinary publication remains unchanged.

Production installation, independent POLICY custody and delivery, proof of
management reachability through the candidate, Android foreground consent,
one-shot apply and restoration, and physical acceptance remain open. EDIT-03
and EDIT-11 remain partial. AC31 remains planned.

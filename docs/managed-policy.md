# M1 signed policy and activation contract

The M1 publisher is a separate operator role. Its ES256/P-256 private key never
enters the API or APK. The pilot API serves one immutable device-scoped artifact
behind a separately provisioned bearer capability. Full Keycloak/device enrollment,
RBAC, signing-job authorization, root rotation and cohort publication remain M2+.
The API executable binds loopback only; external delivery requires authenticated
TLS termination. Android debug builds additionally allow a specifically provisioned
127.0.0.1 transport only on disposable emulators. Physical and release delivery
require HTTPS. A separately trusted operator CA may be installed in the initial
binding for a private pilot; normal chain/expiry and hostname checks remain enabled.

Compact JWS has exactly three protected header members: alg=ES256,
kid=<pinned publication key>, typ=syn443-policy+jws. Unknown headers, algorithms,
key URLs and roots are rejected. Signature is the 64-byte JOSE R||S representation.
Payload uses RFC8785 canonical JSON with a deliberately restricted safe-integer,
ASCII-metadata schema: policy-payload.schema.json. Engine configuration bytes are
opaque UTF-8 inside unpadded base64url with an independent SHA-256 dependency hash;
floating point in engine JSON therefore never depends on metadata canonicalization.
The verifier rejects duplicate/unknown fields, noncanonical encodings and unsupported
capabilities. Limits are local and a policy cannot disable Stop or watchdog budgets.

Initial debug pilot binding is explicit, once only, through owner-only private
operator-policy.json and policy-bind-file. It pins device audience, publication
public key, delivery origin/capability and an initial trusted time anchor. This is
not trust-on-first-use from a network response. Ordinary import is locked afterward.
The first signed policy must match the current imported config, establishing an
authorized baseline without quietly importing another user's credentials.

| Phase | Durable state and effect |
| --- | --- |
| prepared | Signature/schema/audience/lease/capabilities/config checked; highest revision, epoch and revocation floor persisted before effects |
| applying | Baseline checks saved; isolated native ownership retired before replacement; candidate checks fenced by intent/network/activation/session |
| committed | Required candidate checks passed; active and last-known-good pointers committed in one encrypted AtomicFile |
| degraded | Policy explicitly permits a required target also unavailable on baseline; last-known-good is retained |
| rolled_back | Native failure, regression or deadline; one return to an unexpired, nonrevoked last-known-good snapshot, never repeated candidate activation |
| rejected | Invalid incoming bytes do not replace active state; only redacted code is recorded |

The complete snapshot, raw signed bundles and delivery capability are encrypted
under Android Keystore in no-backup storage. Process interruption while applying
poisons that candidate and restores the authorized pointer, without resetting
intent/restart budgets or reenrolling NetBird. Stop cancels checks and closes their
sockets; late results cannot commit. Applying while Off never turns the VPN on.

Baseline and candidate use the same assigned HTTPS-204 and/or bounded TCP-banner
checks through the TUN, at most eight per job. TLS verification and redirect refusal
remain enabled. An HTTPS required check is mandatory. A failed endpoint alone is
not proof of an engine failure. A degraded activation is explicitly visible.

Offline lease is absolute, at most seven days from issuance. Same-boot time uses
an elapsed-realtime anchor, not a mutable wall clock. Reboot requires a fresh
authenticated delivery response/time before managed traffic resumes. Repeated
bytes, rollback and reboot do not extend expiry; increasing epoch/floor can forbid
rollback. An unavailable control plane within a valid same-boot lease preserves
the active path. An expired/uncertain/unauthorized policy holds a TUN blackhole
while user intent is On, rather than selecting direct. Device-wide protection
outside this app's VpnService still requires Android lockdown.

The shell status exposes only revisions, phase, reason and generation; bundles,
targets, bearer values and NetBird identities do not enter durable events.
policy-stage-file and policy-refresh use the same activation path as delivery.
No debug reset/unmanage operation is exposed on a physical phone.

An explicit signed operation=release uses the same recipient, watermark, lease and
activation gates. It must preserve the original local config exactly and pass all
required checks before atomically clearing the delivery capability. Identity and
user intent remain intact; epoch/revision floors survive a later explicit binding.
This permits reversible pilot testing and authorized transfer of management. It is
not logout or upstream credential revocation. The operator signer requires an
explicit operation grant; an unsigned ADB flag cannot release a managed device.

An Android Activity is not a Connect command. After OS Force stop, reopening the
UI requires explicit Connect; OS stopped state is never bypassed. Revoke/competing
VPN follows the OS permission path. Actual reboot/unlock, Always-on/lockdown,
Doze and energy observations must be reported separately from emulator evidence.

Managed bundles must require `tun.lease.v1`. A native CLOCK_BOOTTIME guard checks TUN reads (including after a blocking read), writes and batched I/O. Expiry permanently retires that TUN owner; a renewal needs a new owner. No wakeup alarm or Java timer is required to deny data packets after suspend. Delivery admission is persisted across controller death, with a five-second manual minimum and a bounded 30-300-second automatic interval.

Candidate activation time starts only after local restart admission is available. Expired/revoked access is closed immediately while its healthy replacement stays prepared; waiting does not poison the snapshot or consume starts. Native start authorization is rechecked under the durable intent fence immediately before IPC. The Force stop token is retained by one inexact ELAPSED_REALTIME (non-wakeup) alarm ten years ahead; Stop cancels it. It never reconnects VPN. ActivityManager weak references alone are not used as durable ownership.

A Connect without the Android VPN grant retains user intent and reports NeedsPermission before attempting a foreground service. Reopening the UI can request the ordinary OS consent; no app-op or permission bypass exists in the physical client path. The same permission preflight applies to background policy reconciliation and boot.
## Measurement history across fixed failover revisions

On an authenticated policy GET, clients can send a single `X-SYN443-Accept-Measurement-Scope` header with value `1`. An eligible response can include one `X-SYN443-Measurement-Scope` header. The policy body, ETag, activation rules and existing device capabilities keep their original wire format.

The publisher issues the optional header for a device that actually receives a signed confirmed failover program from an approved network configuration. Explicit assignments, named experiments and their approved layer origins have distinct scopes. The scope also binds the effective network plan, including probe definitions, rollout configuration and the served cooldown feature. A change to the program revision and confirmation count can retain the same scope. A device outside the treatment group receives its normal fallback policy. Device, grant or server key rotation starts a new measurement scope.

The header contains a compact ES256 JWS of at most 2048 ASCII bytes. Its protected header uses the outer policy's `kid` and type `syn443-measurement-scope+jws`. The canonical payload has exactly eight members. They are `schemaVersion` (1), `policySha256` (lowercase hexadecimal SHA-256 of the exact compact policy bytes), `scope` (64 lowercase hexadecimal characters), `targetDevice`, `keyThumbprint`, `policyRevision`, `notBeforeMs` and `expiresMs`. Identity, revision and times must match the verified policy, with expiry equal to its offline deadline. The publisher stores the encrypted document and policy in one transaction.

Clients treat a missing, duplicated, stale or invalid header as an unknown measurement scope. A matching scope allows comparison of diagnostic durations only after independent checks of the active program, link, route and probe result. Routing decisions, cooldowns and permission to send traffic still come from the current device policy and local observations.

For a cross-language test, set `SYN443_MEASUREMENT_INTEROP_OUTPUT` to an unused temporary file path and run `bash tools/test_enrollment.sh --measurement-scope`. The disposable PostgreSQL test writes the synthetic policy and witness from an authenticated HTTP response, the public verification key and the verification time. The Android verifier can consume these same bytes on the runner. CI keeps this file outside build artifacts.

## Reporting an expiry supplied by the subscription provider

The catalog may retain a conservative access limit across an incomplete refresh.
An inherited date still limits access. Only a positive expiry explicitly supplied
in this observation can support an expiry notice. A conditional refresh without
a date, a manual profile or a pending replacement cannot supply that evidence.
Existing rows without the internal marker stay usable under their current limits.

During publication the configuration compiler finds the earliest confirmed
deadline among the selected profiles. A shared recipient never learns a source
owner's deadlines. The recorded deadline must equal both the approved plan
boundary and the final policy cutoff. The publisher checks authorization again
under the normal locks. Losing authorization aborts publication. Losing only
the optional confirmation omits the label. An earlier grant or offline lease
is never presented as the provider's deadline.

A device opts in with a single `X-SYN443-Accept-Subscription-Expiry: 1` on
`GET /v1/device/policy`. A successful response may include one
`X-SYN443-Subscription-Expiry`. It is a compact ES256 document with type
`syn443-subscription-expiry+jws` signed by the same policy key. It binds the
digest of the exact signed response body, device, key thumbprint, revision
and whole-second cutoff. Its closed payload is defined in
`contracts/v1/enrollment-openapi.json`. The response body, ETag and other
opt-ins are unchanged. This receipt never grants access or extends the lease.

The publisher stores the encrypted receipt with the policy in one transaction.
A reader omits an obsolete, unreadable or unverifiable receipt, including one
left behind by an older publisher. A publication error suppresses delivery of
the label. A client accepts it only inside the confirmed time window. A later
delivery without a valid receipt clears that evidence. Display requires the
same committed assignment and trusted lower time bound reaching the deadline.
After a rollback, account change or loss of trusted time no notice is justified.
A failed connection alone is never evidence of expiry.

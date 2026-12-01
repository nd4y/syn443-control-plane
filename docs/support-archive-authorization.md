# Diagnostic archive authorization contract

This closed LOG-07 model describes one `diagnostic.archive.upload.v1` request
for one current device. It adds no endpoint, SQL grant, upload client, scheduler
or executable command. The JSON Schema and synthetic conformance vectors are
in `contracts/v1/support-archive-authorization.*` and
`support-archive-authorization-vectors.json`. No generic diagnostic settings,
URLs, destinations, paths, shell arguments or collection categories are accepted.

The operator needs the exact device-scoped `support.archive.request` grant.
An immutable command binds the original command ID, device, key thumbprint,
authorization binding, positive security epoch and revocation floor, and trusted
server request/expiry times. TTL reuses the existing LOG-07 bounds of 60..900
seconds. Every later window is contained in this original window. An exact
retry preserves the original command, first compact permit and expiry; it cannot
adopt a new key, grant incarnation, epoch or floor. Revoke and regrant require a
new authorized request. No policy/engine-active assumption replaces identity.

CONFIG approval and POLICY permit use distinct archive-only purposes:

| Assertion | JWS `typ` | Audience |
| --- | --- | --- |
| CONFIG approval | `syn443-support-archive-approval+jws` | `syn443-support-archive-publisher` |
| POLICY permit | `syn443-support-archive+jws` | `syn443-support-archive` |

CONFIG retains the exact original requester digest and request-grant incarnation
internally. POLICY revalidates that original grant and the current device binding
before signing. Every later server check must load the first retained CONFIG
approval and exact first compact permit. A newly signed approval cannot replace
that lineage to make a new requester or grant incarnation appear original.
The device permit contains no requester identity. Signature/key
trust, exact JWS type and canonical payload verification are independent of this
claims model. A parsed or model-valid object is never a trusted signed permit.
Status, reconnect and technical-counter permissions cannot substitute.

The signed request allows the client to present the request. It does not prove
foreground possession, local consent or permission to collect additional data.
The client must have the actual current foreground user review the exact bounded
allowlist archive preview and explicitly approve this upload. Generic settings,
prior approvals, background execution and a caller-supplied boolean do not establish
that gesture. Decline, cancellation, loss of foreground possession or stale local
identity invalidates the pending local confirmation. A new preview needs a new
explicit approval; changed bytes cannot inherit approval of an earlier preview.

`DeviceConfirmation` is only the authenticated client's declaration of that
gesture. Its fixed `decision: approved` binds the original command hash and
exact compact permit digest to the lowercase SHA-256 of the complete ZIP, the
SHA-256 of the exact manifest bytes, and the ZIP byte count (22..524288). It has
no client timestamp, retention deadline or configurable target. Confirmation
alone cannot establish current authority or prove a human gesture to the server.
Future transport must bind its exact raw bytes to the current device's proof.

| Phase | Required boundary | Expiry or retry rule |
| --- | --- | --- |
| Request admitted | Current scoped operator grant and exact current device/key | Persist the original command once; no receipt-time TTL reset |
| CONFIG approves | Reopened original request and exact current requester incarnation | Approval stays inside original command and grant deadline |
| POLICY issues | Trusted CONFIG signature, exact original grant and live device/epoch/floor | First issuance time equals trusted signing time; approval is at most 180 seconds old; no replacement permit |
| Foreground preview | Trusted archive permit, current local identity, explicit user review | Work uses the original remaining permit window; there is no new capture lease |
| User confirms | Same preview bytes, manifest and size, current foreground possession | Confirmation contains no asserted time and does not extend any window |
| Server verifies input | Current transport/device proof, original grant/incarnation, current epoch/floor, exact first permit and all confirmed hashes | Recheck trusted time after reading and verifying bytes; `now >= expiry` denies even exact retry |
| Encrypted storage accepts | Verified allowlist framing and projections, unchanged confirmation and separate bounded retention policy | Persist first exact raw confirmation/receipt transactionally with audit; storage integration is not implemented here |
| Cancel, revoke or expiry | Local capture/upload work loses authority | Discard pending work; no fallback to status, reconnect, telemetry or cached consent |

`ValidateConfirmedArchive` checks the supplied bytes with `VerifyRemoteFrame`,
including byte-for-byte equality of the embedded and approved manifests. The
local framing verifier still compares the parsed manifest. Trusted time must be
sampled after input read. The eventual asynchronous caller must revalidate the
same authority and strict deadline after verification and again at commit; the
pure function performs no clock I/O, locking or transport authorization.
Local foreground possession and consent are separate necessary client barriers.

The existing ciphertext codec uses a separate retention expiry in its AEAD
binding. That expiry is not an upload permit and never extends this command.
For stored readback it authenticates the ZIP, recovers the bounded embedded
manifest and checks it against the original receipt's SHA-256. It verifies the
entire remote projection before returning plaintext. The future readback
handler must authorize access. It needs no client-supplied replacement manifest.
No client field chooses retention. A future server admission must derive it from
the approved bounded retention policy only after upload authorization succeeds.
The current model supplies no storage mutation or perpetual idempotency claim.

Canonical command and confirmation digests use SHA-256 of the closed JSON object
with lexicographically sorted keys, no whitespace and decimal integer values,
encoded as unpadded base64url. All permitted strings are bounded ASCII. This
does not canonicalize arbitrary JSON. ZIP/manifest digests instead use lowercase
hex SHA-256 of the exact raw bytes. These purposes and representations are not
interchangeable. Exact raw proof-body equality remains a separate transport and
persistence requirement even when two documents have the same canonical hash.

Named Actions tests exercise the closed schema, canonical positive/negative
vectors, original authority and lifetime, exact preview bytes, and redacted log
representations. The vectors use an explicit all-zero thumbprint placeholder,
not a real key or a signed device identity. Model/source acceptance is not
signing, upload, foreground UI, database, deployed or physical user acceptance.

The policy package now supplies actual `IssueSupportArchiveApproval` and
`IssueSupportArchivePermit` signing functions using the existing canonical
ES256/P-256 primitives. POLICY verifies the original CONFIG assertion before
signing. Every configured root must be valid P-256, with separate CONFIG/POLICY
key IDs and public points, including unselected rotation roots. The exact
archive JWS type, audience and scope cannot be replaced by status, reconnect or
technical-counter purposes. Existing shared signing behavior is unchanged.

`VerifySupportArchivePermit` is a server-only proof-chain check. Its caller
supplies the first retained CONFIG and POLICY compacts and independently trusted
current device and original operator authority. Both signatures and canonical
headers/payloads are checked before the shared lifetime/binding model. The result
contains only permit claims and SHA-256/base64url digests of both exact compact
byte strings. It contains neither CONFIG token nor original requester proof.
No API response or Android interface exposing CONFIG material is introduced.

Canonical payloads are stable; ECDSA signatures retain their ordinary randomness.
Exact retry therefore reads the retained first compact and receipt rather than
calling a signer again. Signature verification alone cannot identify a newly
signed assertion as the original stored assertion; trusted immutable custody
and exact compact hashes remain mandatory. The server must still revalidate
authority after asynchronous work and at commit. Local possession and explicit
foreground consent are not supplied by a valid signature.

Seven additional named Actions roots cover real separate signatures, current
incarnation/holder, closed purposes, correctly signed noncanonical documents,
strict deadlines, malformed/foreign roots and exact redacted metadata. Their
gate is additive to the model and existing signing gates. This source adds no
store, HTTP handler, CLI, runtime grant, worker, upload activation or client change;
hosted execution and the full consent/upload integration remain separate stages.

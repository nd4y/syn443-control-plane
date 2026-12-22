# Diagnostic archive upload wire v1

This is the closed binary/receipt contract and a pure codec prerequisite.
It adds no HTTP route, runtime grant, storage write, consent coordinator or
active upload. LOG-07 remains partial. The existing archive authorization,
CONFIG/POLICY proof chain and exact remote ZIP verifier remain mandatory.

The descriptive media type is `application/vnd.syn443.support-archive.v1`.
Any future endpoint must select it explicitly for this one operation, require
the exact complete body length and reject compression, transfer extensions,
query parameters and alternate representations. This document does not register
a path or change ordinary JSON/device-fetch handling. There is no multipart,
base64 ZIP, resume offset, negotiated compression, destination or collection knob.

## Exact binary body

All integers are unsigned big-endian. There is one 24-byte header:

| Offset | Bytes | Value |
| --- | --- | --- |
| 0 | 8 | ASCII `SYN443UP` |
| 8 | 2 | Version 1 |
| 10 | 2 | Reserved 0 |
| 12 | 4 | Confirmation byte length C, 1..1024 |
| 16 | 4 | Manifest byte length M, 1..16384 |
| 20 | 4 | ZIP byte length Z, 22..524288 |

The body is exactly header || confirmation || manifest || ZIP, in that order.
Its length must equal `24+C+M+Z` and must not exceed 541720 bytes. No leading,
inter-segment or trailing padding, suffix, unknown version or flag is accepted.
Length arithmetic uses a wide unsigned value before narrowing; lengths do not
select unbounded allocations.

Confirmation is the existing closed nine-field `DeviceConfirmation`, encoded
as lexicographically sorted JSON keys, no whitespace/newline, decimal integers
and the validated ASCII values. Alternate equivalent JSON is invalid. Its
`archiveBytes` must equal Z; `zipSha256` and `manifestSha256` are lowercase
SHA-256 of the exact respective segments. Manifest is never parsed/reserialized
by this framing codec. The ZIP segment includes its originally emitted manifest;
the separate full `VerifyRemoteFrame` must still prove their exact agreement and
the content allowlist. Passing this codec alone does not establish a valid ZIP.

Upload contains no compact POLICY or CONFIG assertion. The preceding offer
supplies only command plus POLICY permit to Android. Confirmation binds the
command hash and exact first compact permit hash; the server must load and
verify its retained first CONFIG/POLICY chain and current original authority.

## Proof, ownership and retry

DPoP `req_hash` is existing unpadded base64url SHA-256 over the **entire exact
binary body**, including header and all segments. It is also `uploadHash` in the
receipt. It is distinct from the command's `requestHash`, the compact
`permitHash`, canonical confirmation hash and lowercase ZIP/manifest hashes.
The current device proof separately binds method, exact public URI, session
token, nonce and JTI. A new DPoP challenge/proof can cover the same body; it cannot
change the approved bytes or create a fresh permit/capture lease.

`ParseUpload` returns capacity-limited borrowed slices. The caller exclusively
owns and clears the input, prevents mutation throughout hashing, verification
and use, and does not treat the returned value as immutable or authenticated.
`WriteUpload` and `UploadHash` validate and write/hash the four segments without
assembling another ZIP-sized buffer. They make no network or storage call.
Full content checks, current identity/authority and the original strict deadline
must be repeated after body reading, verification and at commit. Client clock or
typed confirmation does not prove foreground possession or a human gesture.

After durable receipt+ciphertext+required audit commit, the first receipt bytes
and accepted time are immutable. Exact retry may return them only under current
authority within the same original permit window. A different body conflicts;
it cannot replace ciphertext or extend retention. At equality with expiry even
exact retry fails. Late/uncertain commit must not emit success or invent a new
acceptance time. These are future authenticated persistence obligations, not
effects performed by the codec.

## Closed receipt

Response is exactly canonical JSON with seven required fields:
`schemaVersion:1`, `action:"diagnostic.archive.upload.v1"`, `commandId`,
`requestHash`, `state:"stored"`, `uploadHash`, `acceptedAtMs`.
The JSON Schema is `contracts/v1/support-archive-upload-receipt.schema.json`;
canonical byte encoding is an additional normative rule. Maximum is 1024 bytes.
There is no newline, extension or null field. No target, operator, key ID,
archive locator, retention deadline or extra archive/content digest is echoed.

`stored` means the future server actually committed the authenticated archive
and required audit, not merely received or parsed it. Accepted time comes from
that first server transaction and satisfies verified permit issuedAt <= accepted
< expiry and accepted <= current trusted time. `ValidateUploadReceipt` checks
the exact submitted body and supplied independently trusted original window;
it neither authenticates the server nor supplies current session authority.

## Enrollment boundary

The source handles `POST /v1/device/support-archive/offer` with exactly `{}` and
`application/json`. Its response is `{command, permit}` (the POLICY permit),
or HTTP 204 if the current device has no offer. The CONFIG assertion and
requester authority stay on the server. `POST /v1/device/support-archive/upload`
accepts the exact binary frame. Both routes require an archive backend, CONFIG
roots and ciphertext codec. The default API returns 404. Each input needs its
exact media type and content length, with no Origin, compression, transfer
encoding or trailing bytes.
Enrollment binds the full frame to DPoP and an active device session before
opening the protected transaction. The handler verifies both original
signatures, the current authority, exact confirmed bytes and the projection.
It submits only authenticated ciphertext and bounded metadata to the backend.
An identical retry within the original window returns the first receipt.
New upload retention cannot end before the original command expires, so
purging an older archive cannot admit a second first receipt for that command.
Expiry and the external security head are checked around transaction commit.
The backend must hold the authority and command locks and persist the receipt,
ciphertext and audit together. Runtime backend and startup wiring are pending.

## Compatibility and evidence

Android `BoundedHttp.exchange` / `Identity.proof` currently cap ordinary requests
at 360448 bytes and `AuthProtocol.apiBytes` normally selects JSON. A future
dedicated typed operation must select this exact media type/541720 ceiling in
both proof and transport while preserving existing generic limits, captured
route, cancellation, finite timeout and session/foreground dispatch fences.
Current transport owns a body copy; this codec does not claim zero-copy HTTP.
ZIP bytes must never be converted to a base64 String to bypass those limits.

The fixed public vector has an empty synthetic ZIP and `{}` manifest: it proves
portable framing/hash/receipt bytes and deliberately fails full remote content
validation. Seven named ordinary Go roots cover this exact vector, wrong
endianness, overflow/truncation/trailing bytes, canonical substitution, maximum
boundaries, borrowed ownership, writer errors and exact live receipt correlation.
Actions requires each actual root and package completion through the existing
core JSON stream. Four validator negatives and fixed contract hashes prevent
missing/substituted evidence. No local Go execution or live acceptance is implied.

## Android projection interoperability

The shared `support-archive-android-vector.json` fixture is a deterministic
synthetic ZIP with one allowlisted health document and an exact manifest.
The phone JVM test compares the ZIP bytes to its own encoder. The Go test
checks the digest and manifest, calls the production remote projection
verifier and rejects even a whitespace change to the separately reviewed
manifest. This fixture does not grant device consent or activate upload.

The PostgreSQL invitation suite also drops committed claim and completion
responses across NetBird provisioning. It requires a single device, session,
key reservation and consumed peer observation after replay and policy renewal.
The provider is simulated. This test cannot establish live Cloud behavior.

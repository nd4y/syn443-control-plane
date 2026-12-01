# Confirmed diagnostic archive framing

The Control Plane framing checker uses the format produced by Android's
local allowlist archive writer. It matches the approved preview hash and the
typed manifest. The accepted ZIP subset has bounded stored
entries, fixed member names, an unambiguous local and central directory layout,
CRC checks and component hashes. It rejects compression, extra data, data
descriptors, duplicate entries, links, path traversal and oversized values.
It returns only aggregate framing metadata, leaving member bytes in caller
memory and doing no filesystem extraction.

`VerifyRemoteFrame` additionally checks Android's fixed member order and
validates the exact JSON projections in `versions.json`,
`capabilities.json`, `health.json`, `overlay.json` and `crashes.json`.
It checks bounded required and optional fields, enum values, counts and
the rules for observations withheld when metadata is unknown. Present
files must be marked as an available projection. The fixed manifest rows
for effective configuration, events, checks and native stacks must be
absent from the ZIP payload. The existing `VerifyFrame` entrypoint
continues to verify structural framing independently of content validation.

Remote intake still requires a signed device-scoped request, explicit
foreground preview and consent, restricted encrypted storage, retention and
audited readback. GitHub Actions requires the exact named framing and
projection outcomes.

`CiphertextCodec` accepts one configured key ID and derives a dedicated
AES-GCM key for that ID and the remote archive purpose. The header contains
`SYN443AR`, one byte for version 1, one byte for the key ID length and
the bounded key ID. A random 12-byte nonce and authenticated ciphertext follow.
It binds the original command, device, key thumbprint, approved ZIP digest
and envelope expiry. Both seal and open verify the exact approved manifest
and the remote projection. The caller must independently authorize the
upload or read and enforce its own deadline. No content is unpacked on disk.

The optional owner migration stores one immutable receipt per command and
the ciphertext in a separate foreign-key row. It requires the matching
envelope header, ciphertext digest and bounded size before committing a new
receipt. The receipt records the approved ZIP and manifest digests and the
original retention deadline, up to 30 days after acceptance.

`PurgeExpired` requires an explicitly supplied trusted cutoff and a bounded
batch of at most 64. It deletes expired receipts and their ciphertext and
records one scoped audit per receipt in the same transaction. Runtime roles
receive no table access. Storage schema and retention are owner-only source
prerequisites. A dedicated signed archive admission and local consent
handoff are still required before upload.

The owner CLI installs the optional archive objects with
`support-archive-migrate`. The command `support-archive-maintain --batch N`
uses the PostgreSQL clock, deletes up to 64 already expired rows and returns
only the committed count. Startup neither installs these objects nor
schedules maintenance.

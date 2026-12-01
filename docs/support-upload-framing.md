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

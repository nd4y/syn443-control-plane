# Opt-in private activation-verifier process

`cmd/route-activation-verifier` is a separate process for the existing closed
CONFIG/POLICY activation-verification method. Its default remains that exact
two-role method. A distinct optional [CONTROL inspection purpose](support-route-diagnostic-control-inspection.md)
has a separately pinned path. Neither path is attached to the public
Enrollment router or exposes device, browser or readiness routes.
No Compose entry, process scheduling, packaged-release inventory change,
credential or deployment is added. The existing nine-executable release package
remains unchanged. Hosted Go and PostgreSQL acceptance is still required.

An absent `SYN443_ROUTE_ACTIVATION_CONFIG` exits successfully without opening a
file, database or listener. A supplied value must identify an absolute, bounded,
regular owner-only JSON file. Unknown/duplicate fields or partial configuration
fail closed. The schema is fixed to these fields:

| Field | Required bound |
| --- | --- |
| `schemaVersion` | Exactly 1 |
| `listen` | Canonical literal address and nonzero port; loopback, RFC1918 or IPv6 ULA only |
| `databaseFile` | Absolute owner-only file, at most 8192 bytes; explicit PostgreSQL URL for `syn443_identity_api` |
| `enrollmentKeyFile` | Separate absolute owner-only file, at most 128 bytes; canonical padded base64 of the existing 32-byte Enrollment key |
| `epochFile` | Absolute independently owned epoch file, using the existing canonical bounded epoch reader |
| `policyRoots` | Existing bounded P-256 public-root format; no POLICY signing key |
| `tlsCaFile` | Absolute owner-only file, at most 32768 bytes; 1-8 current client CA certificates |
| `tlsCertificateFile` | Absolute owner-only file, at most 32768 bytes; bounded current server certificate chain |
| `tlsKeyFile` | Absolute owner-only file, at most 16384 bytes; exactly one matching TLS private key |
| `configClientSpkiSha256` | Exact nonzero lowercase SHA-256 of the permitted CONFIG client SPKI |
| `policyClientSpkiSha256` | Exact nonzero lowercase SHA-256 of the permitted POLICY client SPKI |
| `controlClientSpkiSha256` | Optional exact nonzero lowercase SHA-256 of the distinct CONTROL client SPKI; absent disables inspection, explicit empty/null is invalid |

The client pins must differ and none can reuse the server's public key.
The server key must also differ from every POLICY verification root. Files have
distinct canonical paths; symlinks and permissive secret-file modes are denied
by the existing `PrivateFile` parser. The nonsecret epoch retains its existing
no-group/other-write rule and is reread on each check, never copied from SQL.
No actual configuration, DSN, PEM key or operational address is committed here.

The DSN must name the exact Enrollment role, explicit password, host, port and
database. Only explicit `sslmode` and absolute TLS certificate-path query fields
are accepted; role/host/options overrides and ambient password selection are
rejected. `verify-full` is required except for literal `127.0.0.1`, where the
existing connection parser also permits explicit `disable`. Runtime role and
the [restricted read adapter](support-route-diagnostic-activation-reader.md)
preflight run before bind. The process never installs schema or grants and
cannot fall back to an owner connection.

Startup has a five-second context and bind has a separate two-second context.
The existing pool/connection bounds and the reader's 1500 ms operation context
and 1250 ms SQL timeout remain intact. Synchronous local-file reads are size
bounded and checked for cancellation on completion; they do not promise
interrupting an underlying filesystem syscall. Raw key/config/DSN/PEM buffers
are cleared after parsing/opening. Existing connection/TLS APIs retain their
necessary parsed secret material and transient strings; total heap erasure is
not claimed.

The process clock uses fresh wall time, rejects unsafe/backwards samples, and
does not mutate the database clock. SQL independently checks the committed
durable floor without a row lock; caller CONFIG/POLICY authority locks and
before-/after-commit fences remain required. Certificate lifetime is rechecked
by the request clock. Only TLS 1.3 with the existing pinned client authentication
serves the fixed private method. Unknown paths and plaintext never invoke the
verifier. HTTP handshake/error/panic details are discarded; process failures
emit only `route_activation_unavailable`.

The process owns its database and listener. SIGINT/SIGTERM cancel request
contexts, drain for at most three seconds, close remaining connections and join
the serving goroutine. Bind/preflight/serve failures also close owned resources.
No independent shutdown goroutine remains waiting after an early failure.

Eight ordinary test roots in the complete core race stream are mandatory via
`tools/check_route_diagnostic_activation_service.py`, whose five negative
checker tests also run in Actions. Synthetic private files, independent TLS
peers and actual loopback TLS exercise closed config/secret/pin rejection,
buffer cleanup, clock/epoch independence, preflight-before-bind ordering,
CONFIG/POLICY pins, missing/foreign client certificates, plaintext/other-route
denial, in-flight cancellation and fixed output/default-off behavior. Startup
tests inject the already separately tested verifier capability instead of a
database; the six actual-role PostgreSQL reader roots remain independently
required. This is not a deployed-process or complete production acceptance.

GitHub Actions publishes the separate `route-activation-verifier-linux-amd64`
artifact after the core tests and binary privacy scans. The artifact contains
the executable, the exact source commit and a verified SHA-256 inventory.
Its runtime configuration is supplied separately by the deployment owner.

The optional CONTROL pin also cannot reuse a POLICY verification root. Outer
mTLS accepts the configured union, but each inner method checks only its own
role pins: CONTROL cannot call CONFIG/POLICY verification, and neither worker
can call inspection. The default constructor and old wire remain unchanged.
The additional seven ordinary and three PostgreSQL cases are independently
mandatory through `tools/check_route_control_inspection.py`; hosted execution
of this additive source is still required.

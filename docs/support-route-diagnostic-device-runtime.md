# Restricted assigned-route device persistence

This source adds a real SQL backend to the existing closed device HTTP adapter.
It does not activate a deployment. `API.InstallSupportRouteDiagnostic` is an
explicit pre-serve opt-in with pinned CONFIG/POLICY public roots and a bounded
external epoch reader. It accepts only the existing `syn443_identity_api` login,
checks the exact four executable entries and denies raw route table, column,
sequence or private-helper access. The [separate paired-file startup](support-route-diagnostic-device-startup.md)
is explicitly opt-in and uses no owner DSN.
The sixth definition in the explicit owner upgrade installs these functions
atomically with the existing schema; ordinary startup migrations stay unchanged.

The fixed functions are `managed_support_route_device_candidate`, `_lock`,
`_deliver` and `_complete`. They reuse the private device-session and original
Control authority checks. Existing Control and publisher wrappers retain their
explicit role guards; the shared ungranted authority core also recognizes the
enrollment role only when reached through the new restricted wrappers.

The existing authenticated `WithDeviceSession` transaction holds the account,
device and session. Original exact request ACL/incarnation, external/database
epoch, revocation floors and current activation are checked before the existing
per-device/command serialization and immutable first signature rows. A retained
encrypted admission proof, missing first request/CONFIG/POLICY audit, changed
holder, grant, profile or activation cannot become a usable offer. Enrollment
uses its existing key to verify its own active publication; neither CONFIG nor
POLICY receives that ciphertext/key through this component.

First delivery stores the canonical offer and first permit digest. Acceptance
requires that delivery, the exact signed profile count and the closed coarse
result. The first original result bytes, raw SHA-256 and six-field canonical
receipt are immutable. An exact live retry returns the same receipt; another
encoding of the same JSON conflicts. First writes and their exact audits are
atomic; successful retries append separately named retry audits. Required first
audits remain checked on all subsequent reads. No historical expired result
replay or consent inferred from a signed permit is introduced.

One private caller sample immediately after BEGIN anchors all SQL elapsed time,
including dispatch before the first function. Separately bounded current samples
are used for first delivered/accepted timestamps, so conservative BEGIN latency
cannot produce future receipts. Every request has a five-second context. After
durable commit a fresh bounded transaction revalidates the original captured
session generation, command stage, signatures, active route, grant and epoch;
another head/deadline check follows that transaction's commit. Changed authority
returns an opaque failure while preserving the first committed bytes. An empty
204 is also fenced against session/epoch change and carries no route or command.

Eight named roots in `support_route_diagnostic_device_runtime_postgres_test.go`
are mandatory through `check_route_diagnostic_device.py`. They use actual
restricted database logins, the existing restricted admission/CONFIG/POLICY
producers, real current-publication crypto and actual HTTP DPoP. Identity/account
bootstrap and its opaque session are explicitly synthetic fixture setup; no
command, approval, permit, delivery, result or successful audit is owner-seeded.
Coverage includes first exact bytes, concurrent receipt/retry, altered raw body,
proof replay, original authority withdrawal, required audit damage/rollback,
pre-SQL delay/strict expiry, postcommit epoch/session/grant change, empty204,
owner-install replay and raw/foreign-role denial. Existing HTTP and owner gates
are retained. Static checks do not establish Go compilation or PostgreSQL
execution; the hosted roots provide that evidence.

Production deployment, actual foreground execution/consent and owner
retention/pruning remain separate acceptance gates. Expiry and retained authority
already restrict every read; this slice does not run cleanup or claim an
unbounded post-purge retry identity.

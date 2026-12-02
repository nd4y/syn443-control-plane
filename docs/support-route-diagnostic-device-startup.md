# Explicit Enrollment DEVICE startup

The existing Enrollment API can install the restricted assigned-route backend
only when both `SYN443_SUPPORT_ROUTE_DIAGNOSTIC_CONFIG` and
`SYN443_SUPPORT_ROUTE_DIAGNOSTIC_EPOCH_FILE` are explicitly supplied. Both absent
leave the route unregistered and require no new dependency. Partial input fails
before database opening. No deployment value, migration or startup grant is
added by this source.

The first path names an absolute canonical owner-only file of at most 8192
bytes. Its only JSON field is `configRoots`, in the existing P-256 public-root
encoding. Unknown or duplicate fields, invalid keys and shared CONFIG/POLICY
key IDs or points fail closed. POLICY public roots and the publication-opening
key remain in the existing Enrollment configuration/Store. The second path is
the independently owned canonical epoch file, reread on each authority check.
There is no CONFIG signing key, layer key, archive storage key, TLS client,
target, session or device-ID setting in this opt-in document.

Loading public trust happens before opening the existing Store. Installation
occurs after its ordinary `RuntimeRole` check and `NewAPI`, before serve. The
scoped installer repeats the restricted-role check and inspects catalog metadata
only: exactly the four DEVICE signatures must exist as owner SECURITY DEFINER
functions with the fixed search path, while private helpers and raw route table,
column and sequence access remain denied. The separately approved activation
reader may be present at its exact signature/owner/search path; it is optional
and no other route-function EXECUTE capability is accepted. The installer
changes no SQL privileges or schema, and never uses an owner DSN.

`API.InstallSupportRouteDiagnostic` still copies disjoint roots, verifies the
epoch reader and installs the first backend immutably. Subsequent installation
is rejected. Its existing WithDeviceSession/DPoP, exact device/key/generation,
command/signature/route, audit, expiry and after-commit fences are unchanged.
The active publication is verified by Enrollment's existing key. DEVICE startup
does not contact the private activation service, require CONTROL's mTLS identity
or enable the archive runtime. Ordinary device IDs and sessions are preserved.

Five ordinary and two PostgreSQL roots are mandatory through
`tools/check_route_diagnostic_startup.py`. The ordinary cases cover paired
defaults, public trust bounds/separation, current epoch/cleared input, missing
runtime/cancellation and unregistered routes. The tagged cases reuse the
existing first-in-job disposable startup fixture with real restricted logins.
They install the existing seven owner definitions in one fixture transaction,
verify default 404 versus installed unauthenticated 401, optional reader
presence/absence, duplicate-install refusal, unchanged device/session/command
state, raw/helper denial and privilege/signature/search-path drift. No success
command or signature is owner-seeded. The existing eight authenticated DEVICE
PostgreSQL roots remain required for actual offer/result behavior.

The startup fixture runs before other suites create their roles, creates only
fresh names and drops only its own database and roles. The existing archive
startup cases are retained in the expanded selection. Five checker tests enforce
exact package and root outcomes; source checks retain the two main startup
calls and their ordering. Go and PostgreSQL execution remain hosted acceptance,
separate from these local static checks and any deployment/device acceptance.

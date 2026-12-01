# Opt-in POLICY issuance in enrollment-worker

The ordinary enrollment worker can run the separate restricted support-status
POLICY issuer. The only opt-in is a nonempty
`SYN443_SUPPORT_STATUS_EPOCH_FILE`, configured independently for this container,
using the same absolute local deployment file and reader as the APIs. There is
no additional enable flag or database-derived epoch fallback. An absent/empty
value leaves support-status roots, epoch reads, issuer construction and periodic
clock/SQL/signing work off.

## Startup prerequisites

Preflight runs before enrollment database/provider initialization. Opt-in
requires an existing provisioning configuration and an absolute, canonical
epoch path. The shared `FileEpochHead` validates the actual bounded positive
safe-integer value at startup: at most17 bytes, stable regular non-symlink file,
with no group/world write permission. This retains the APIs' existing file
boundary; it adds no differing private-file mode or UID interpretation.

The issuer is installed only after the ordinary publisher role and existing
configuration runtime/authority have been installed. Embedded and external
configuration-queue modes may both supply that authority. This stage consumes
CONFIG public roots from the existing provisioning runtime and POLICY public
roots from the existing enrollment configuration, using the already loaded
ordinary POLICY key/key ID. It reads no second key or configuration credential.
The real issuer constructor verifies trusted matching POLICY key and distinct
CONFIG/POLICY authority. Missing/changed epoch, configuration, installed authority
or trust roots fails with a fixed startup error, never a path/token in output.

The independent issuer, immutable CONFIG approvals and its closed publisher SQL
projections must be integrated/migrated first. Its existing precise runtime-role
checks remain mandatory on every enabled iteration; no owner connection or new
SQL privileges are introduced by this command wiring. The command's existing
role checks are preserved. The startup tests prove wiring/model admission, not
the SQL identity of a fake unit-test database; that identity is covered by the
separate real PostgreSQL issuer tests.

## Loop and cancellation

One sequential support-status step runs after the existing device publication,
configuration, diagnostic approval/permit and diagnostic pruning work. It has a
separate five-second budget and obtains time from the existing `store.Now`
trusted publisher clock before invoking bounded `RunOnce`. It starts no thread,
poller, probe, telemetry or automatic retry. A no-work result is normal. It does
not replace the ordinary publication error or consume an earlier step's budget.

Parent cancellation prevents a new step and cancels a running one. An expired
or cancelled context cannot publish a late successful step. Clock/issuer errors
are mapped to a fixed unavailable category; the loop prints only
`support_status_policy_step_unavailable` and suppresses it during shutdown. The
existing enrollment/configuration/diagnostic behavior and cadence remain as
before when this optional input is absent. With it enabled, the extra sequential
work is bounded independently before the existing loop delay.

## Required hosted checks

Five new ordinary Go roots in
`cmd/enrollment-worker/support_status_policy_startup_test.go` exercise off/no-read
startup, exact path/prerequisite/epoch rejection, the actual shared file reader
and external epoch refresh, real issuer construction with existing distinct
keys, preservation of native authority/key, trusted-clock transfer, shorter
parent deadlines, one-step ownership and cancellation/failure without retry or
dependency error leakage. The file-permission check runs on the Linux Actions
host. No device or physical engine state is inferred.

These tests are included by the existing complete Go race suite once the
issuer symbol is integrated. No local build, SQL or live acceptance is claimed
by source formatting/privacy checks. Matching hosted tests, staged process
acceptance and production configuration remain separate. This patch changes
only enrollment-worker source/tests and this document, with no runtime deployment.

# Local-trial CONFIG custody

This source adds an explicit owner installation and an uninstalled CONFIG
retention provider. It does not enable a trial, authenticate a cross-realm
own-device request, install a signer/worker, issue a POLICY permit, or publish
an ordinary device configuration. The [authenticated CONFIG authority](local-trial-config-approval.md#authenticated-config-authority)
is a separate explicit capability. PostgreSQL fixtures use synthetic accounts.

`enrollment-admin upgrade-local-trial-config` installs only
`LocalTrialConfigOwnerDefinitions()` using the existing protected owner
transaction and `syn443/control-plane-upgrade/v1` lock. It is not part of normal
startup or `upgrade-control-plane`. Failed late DDL rolls back the whole install;
repeat installation preserves existing exact ACL incarnations and first records.
No grant is created in `catalog_acl`.

The existing `syn443_identity_publisher` has exactly three new EXECUTEs:
`managed_local_trial_config_retain(bytea,bytea,bigint)`,
`managed_local_trial_config_load(bytea,bigint)` and
`managed_local_trial_config_record(bytea,text,text,bigint)`.
The shared lock helper, tables and sequence remain private. There is no new
POLICY interface, enrollment ciphertext reader, owner DSN runtime or public API.
`NewSQLLocalTrialConfigRetention` checks the restricted role and raw-access
denials. No consumer calls this constructor by default.

The approver still captures original authenticated authority, verifies its
preview, compiles the exact candidate and calls `LockExact` in its own
transaction. The provider reuses held authority locks in account/device,
exact `configuration.local-trial.v1` device ACL/incarnation, preview and
admission order. A wildcard permission never supplies the exact grant.
Deleting/regranting or changing the original ACL produces a new incarnation;
it cannot adopt an old admission. Baseline signature/acknowledgement, external
epoch/floors, original MFA/DPoP and cross-realm ownership remain the authority
provider's responsibility, with no fallback to these SQL input arguments.

One trusted owner clock anchor is captured immediately after each BEGIN and
passed unchanged through both retention ports. SQL adds bounded, nonnegative
elapsed transaction time, including pre-dispatch and lock waits. Each operation
and readback remains before the minimum original trial, preview, current
account and exact-grant cutoff; the first cutoff is persisted and never renewed.
The surrounding approver also rechecks current authority before commit and in
a separate readback transaction, suppressing success after expiry or revocation.

The private canonical scope commits every original admission/binding field.
The trial identity and admission identity are unique. First sealed candidate
bytes and first CONFIG compact have separate immutable records and unique
required audit links. CONFIG opens the retained first ciphertext and compares
the complete compiled plaintext before signing. SQL records custody, not a
claim that caller-supplied ciphertext or compact is cryptographically authentic.
The signer verifies the exact retained compact before committing. Required
audit failure rolls back ciphertext, compact and both audit effects together.
Load/retry rechecks exact original audit custody and never signs again.

The immutable `restore_until_ms` is an absolute maximum visibility bound, not
a deletion job. The available read/sign ports are stricter and stop at the trial
cutoff. No restore-only plaintext API is introduced. A future restoration port
must disclose only the exact baseline needed to restore, under its separate
authority, and never read/issue a candidate past its original trial cutoff.
Physical garbage collection, retained tombstones, bounded storage quotas and
the production authority/consumer remain open release requirements. This slice
does not claim completed retention cleanup or an end-to-end M3 trial.

## Optional first-approval projection

After CONFIG custody, `enrollment-admin upgrade-local-trial-projection`
installs a separate owner migration under the same protected transaction.
It adds a private table keyed by the original approval ID and one
`managed_local_trial_project` EXECUTE for the existing restricted publisher.
No service receives table access, additional device grants or a POLICY key.
Ordinary startup and the original CONFIG upgrade leave this option disabled.

`NewProjectedLocalTrialConfigSigner` verifies the first compact in the
existing compiler transaction. The definer stores it with the candidate
content hash, trial hash, compact and artifact hashes, and original approval
deadline. A third required audit links the compact hash to the trial hash.
All three records and audits commit together on first issuance. Retry and
post-commit readback check the exact projection, its original audit and the
current CONFIG fences. Missing, replaced or expired projections fail closed.
No historical approval is backfilled. Removal of an approval cascades to
its projection under the same owner custody rules.

The PostgreSQL fixture reconstructs the signed trial from an independently
supplied admission and this projection without opening the CONFIG artifact.
A production POLICY reader still needs independent current authority, signature
verification and first-permit custody. This migration provides no such reader,
runtime signer, delivery path or permission to start a trial.

## Installed-bootstrap requirement

`enrollment-admin upgrade-local-trial-config-bootstrap-fence` installs the
optional CONFIG fence after `upgrade-local-trial-admission`. The existing
CONFIG approver can wrap its independent authority with
`NewLocalTrialConfigBootstrapAuthority`. Capture remains with that authority.
Every `LockExact` then requires the admission's original v2 device witness to
match the current owner-approved bootstrap profile for the same device, key and
service authority. The v2 link and registry row remain locked until the caller
finishes the transaction. A v1 witness, a changed profile or an expired cutoff
denies the operation before retention, commit or readback.

The publisher receives one Boolean check. Raw witnesses, descriptors and
anchors remain private. The optional installer adds no runtime consumer.

`tools/check_local_trial_retention.py` requires four ordinary roots and twelve
real PostgreSQL roots, including exact projection checks, restricted LOGINs, first-byte/no-resign,
collisions, revoke/regrant, exclusive deadlines, audit rollback/corruption,
concurrent first writers, elapsed pre-dispatch time and repeat/failed owner
installation. They run only in the existing hosted Go/PostgreSQL jobs. Source
and Python evidence checks do not establish that those runtime tests passed.


### Switching CONFIG writers

Use a single writer mode for each admission. Drain the existing signer before
enabling the projection writer for new admissions. A legacy writer can commit
a first approval without a projection. The projection signer will then reject
that admission, including after a retry. Finish existing trials with the
original flow or let them expire. Never derive a missing projection from an
unverified request. Installing the SQL extension alone does not switch writers.

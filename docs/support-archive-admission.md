# Owner-only archive admission prerequisite

This source step persists a real verified original Control receipt for the
closed `support.archive.request` / `diagnostic.archive.upload.v1` purpose.
The owner prerequisite keeps the device route, CONFIG/POLICY workers, capture,
upload, runtime grants and owner database connection disabled by default.
LOG-07 remains partial and the requirements-register statuses are unchanged.

`ArchiveAdmissionSchema` is an explicit additive owner prerequisite. Neither
constructing `ArchiveOwnerAdmission` nor importing its package installs it.
The existing bootstrap supplies identity, catalogue and shared status epoch /
account / device floors. Archive uses a separate exact-ACL incarnation sidecar;
installing that sidecar tracks current grants, without adopting historical
commands. Every constructor used by the new fixture is confined to test code.

The owner entry accepts the expected domain-derived command ID and an original
AEAD-protected `invitation.Receipt`, using
`support-archive/admission/v1/<commandID>` as associated data. It opens that
receipt and requires the existing version-1 Control envelope, exact archive
purpose, bounded canonical body, original URI/body-bound DPoP, verified OIDC
principal and current fresh MFA. Only this check constructs the private typed
admission value; callers cannot supply an actor, grant, approval boolean or
authority callback. The shared principal/proof verifier preserves the ordinary
Control receipt allowlist, which still rejects archive. OIDC verification
precedes SQL locks.

One five-second owner transaction locks current account, exact device, exact
archive requester ACL and shared epoch, then explicit shared floor/incarnation
locks, before the per-device admission advisory lock and the archive command
advisory/row lock. A bounded independent
`EpochHead` must agree with PostgreSQL; no fallback
to a wire or restored database value is permitted. After waits and audit the
same authority is checked again. A new command needs at least the model's
60-second remaining authority; the requested TTL stays the original 60..900
seconds, while later authority can be shorter. Metadata is withheld with an
opaque unavailable result if the epoch or original lifetime changes at commit,
including a newly admitted row's original proof deadline.

Each device can have one usable archive command window. Admission serializes
different commands for that device. The deadline index and current requester
grant, incarnation, key binding, epoch and floor restrict the check to useful
commands. Expired or invalidated authority frees capacity, and exact retries
return the first command without competing for another slot. The future
restricted CONTROL adapter must use the same lock order and capacity rule.

Command bytes, exact canonical payload hash, original requester incarnation,
original envelope-body hash and first ciphertext hash are immutable. A valid
fresh principal/proof over the exact same original body may retry. It returns
the first command and deadline without replacing ciphertext or renewing any
window. A changed body conflicts; revoked/regranted ACL, epoch, key, binding or
floor cannot adopt an existing command. Audit is required in the same
transaction, including a retry, and a silently dropped or rewritten audit fails
closed. No token or original encrypted proof is returned in the owner view.

The encrypted proof is a separate erasable row. Its first deadline is the
minimum of verified principal/MFA, exact account/ACL, the original receipt's
180-second window and command expiry. `PruneArchiveAdmissionProofs` requires an
explicit trusted millisecond cutoff, batch 1..64 and the actual owner. It locks
only bounded proof rows with `SKIP LOCKED`, atomically audits each removal,
and keeps immutable lineage. A retry cannot recreate a consumed/expired proof.
The insert guard requires both the original admission transaction ID and its
immutable ciphertext hash; later owner-level delete/reinsert also fails.
There is no scheduler or runtime maintenance grant. Configuration approval
consumption has its own [owner transaction](support-archive-owner-configuration.md).
Restricted runtime admission, complete command retention and eventual
ciphertext lineage joins remain separate stages before activation.

Nine named tagged PostgreSQL roots cover the original Control OIDC/DPoP/MFA
proof, verified-purpose admission, first bytes/TTL and concurrent retry, current authority changes, real audit and
deferred-constraint rollback, per-device capacity and expiry, restricted-role denial,
postcommit epoch uncertainty and unchanged disabled defaults. The existing
complete provisioning race stream must contain each root and package success;
`check_support_archive_admission.py` rejects missing, renamed, failed, skipped,
duplicate, foreign or late evidence. No additional test process, artifact or
privacy exception is introduced. Source review and static checks are not
PostgreSQL or actual remote archive acceptance.

The catalog contract defines a closed `support.archive.request` action and a
bounded pending response. Its optional Control adapter independently verifies
exact canonical body bytes, OIDC, DPoP and fresh MFA, seals the retained receipt
under the archive admission domain, and checks the epoch and authority at the
commit boundary. The restricted SQL backend must atomically preserve the first
receipt and exact audit under the archive locks. Default startup installs no
backend. The tagged original-proof test covers altered bytes, destination,
expiry and stale MFA, and the ordinary catalog test checks the closed schema.
Neither test is evidence of production runtime admission.

The existing archive CONFIG/POLICY full verifier and Android POLICY-only rule
are unchanged. This owner prerequisite creates no signed permit and proves no
foreground possession, human consent, preview, archive contents or upload.

## Browser forwarding

The existing Control console has an independent, default-off
`controlSupportArchive` setting. Only an authenticated Control session
receives the corresponding capability. The BFF accepts the single closed
archive action and forwards the exact canonical bytes with a fresh
body-bound DPoP proof. The original Control backend still decides grants
and MFA. The PatternFly device card shows the recipient and chosen lifetime,
requires a separate confirmation and displays bounded pending metadata. An
uncertain reply can only repeat the original canonical envelope by a further
explicit choice. Changing device or leaving the card drops its local state.
No archive contents come through the browser action. Exact hosted and physical
acceptance remain separate.

## Control API startup

Default startup leaves archive requests disabled. Setting
`SYN443_SUPPORT_ARCHIVE_EPOCH_FILE` explicitly selects the archive path and
requires the existing Control configuration service and an independently
owned epoch file. Before attaching the handler, the process checks the two
fixed SQL functions and verifies that its restricted session role has no
direct table or column access to archive custody. These startup checks are
read-only. This listener needs the separately installed worker and device
pipeline before a complete archive round trip can be offered.

## Worker startup

`SYN443_SUPPORT_ARCHIVE_EPOCH_FILE` enables a bounded archive step in the
configuration worker and in the separate policy worker. The CONFIG step
runs after existing approval steps and verifies the original receipt.
POLICY uses external configuration mode and its own signing key. It
publishes at most one permit per step through the restricted SQL functions.
Startup verifies the required SQL functions and table permissions. The
epoch file must independently identify the same current authority for
Control, CONFIG, policy issuance and device delivery.

## Owner schema upgrade

Run `enrollment-admin upgrade-support-archive` against an existing Control
Plane database through its owner connection. The command uses the same
advisory lock and transaction as the ordinary Control Plane upgrade. It
installs archive tables, functions and fixed grants in dependency order.
A failed definition rolls the entire archive upgrade back. Existing
revoked device binding and the original ACL are checked in the disposable
migration fixture.

The owner upgrade prepares storage and permissions. Individual processes
still need their explicit archive configuration before they offer the
workflow.

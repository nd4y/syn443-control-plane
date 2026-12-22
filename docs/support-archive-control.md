# Restricted archive Control admission

This source implements the previously optional `ArchiveOperatorBackend` behind
the existing authenticated catalog action `support.archive.request`. It adds no
startup caller, role account, automatic migration, signer or owner DSN to the
Control service. `ConfigurationControl.SupportArchive` remains nil by default.
An ordinary role cannot read or write archive command/proof tables directly.

## Read an existing command

Use `support.archive.get` in the Control console after selecting the device and
command. Each click sends a new request ID and an exact-body proof. The read
requires fresh MFA and a separate device-specific grant. The original operator
must still hold the same request authority. Granting this action does not
enable downloading, collecting, decrypting or uploading any archive.

The console accepts only a response for that exact device and command.
`pending` means the upload window is still open. A matching, audited receipt
within retention gives `stored`, even after the submission deadline. An
`expired` result does not imply the user refused consent. Unavailable or
unauthorized reads give no state. The result is withheld if the audit fails.
No new grant is assigned automatically. Archive support remains opt-in.

## Request admission

The operator boundary verifies the exact canonical envelope, current OIDC/MFA
principal and HTTP DPoP before creating `ArchiveOperatorScope`. The SQL adapter
opens the purpose-bound sealed receipt with the existing restricted Control
Store. It extracts the original payload bytes and verifies both payload and
whole-envelope hashes, action, request ID, device, TTL and accepted timestamp.
It does not replace these bytes by marshaling a new Request. SQL independently
checks the closed canonical payload and envelope digest before retaining the
first exact input and encrypted receipt. Current actor and external epoch come
from the trusted service boundary, never from the request payload.

Only this archive action preserves the catalog's original wall subsecond and
monotonic elapsed body-read/verification time for millisecond admission. The
original wall second must match the durable catalog clock floor; an advanced
floor denies admission opaquely. Ordinary actions and HTTP DPoP still use the
existing durable second. Two different proofs for identical canonical bytes in
one second keep the first command, receipt and deadlines unchanged.

## Fixed database operations

Explicit owner installation of `ArchiveControlSchema`, after the original
admission schema, defines three functions. A private authority helper has no
runtime EXECUTE grant. Only `managed_support_archive_control_admit` and
`managed_support_archive_control_revalidate` are granted to the existing
`syn443_control_api`. All SQL uses qualified objects and fixed
`search_path=pg_catalog,pg_temp`; the helper checks the exact session role,
noninherited/nonprivileged membership and definer ownership.

The transaction locks account, device, exact original archive ACL, durable epoch
and explicit shared account/device floors and archive incarnation. It then uses
the same `support-archive/device/<device>` and `support-archive/<command>`
advisory locks as owner admission, before locking the command row. Both ingress
paths count the same one usable original authority window per device under READ
COMMITTED. An existing exact retry is checked before capacity; expiry or an
obsolete original incarnation/binding/epoch/floor cannot hold a usable slot.
The existing device/deadline index is reused. No mutable capacity setting or
general-purpose command permission is introduced.

A new request needs at least 60 seconds of current principal/account/ACL
authority. This minimum is distinct from the newly started command's lifetime:
a 60-second command is valid. Command TTL is unchanged at 60..900 seconds. The
original proof deadline is the minimum of principal, account, ACL, original
accepted time plus 180 seconds, and command expiry. Exact retries preserve the
original command, ciphertext, hashes, admission timestamp and proof deadline;
they may use a fresh authenticated HTTP proof but cannot reinsert a consumed or
purged original receipt. A changed body conflicts. Revoke/regrant or current
binding/epoch/floor changes deny adoption of the old request.

Each successful request or exact retry records the same closed request audit
shape in that caller-owned transaction. Dropped, rewritten and deferred-failing
audit are rollback failures. The adapter then revalidates exact authority and
external epoch before commit. A private cutoff returned with metadata captures
the earlier current authority deadline (including the original proof deadline
for a new admission). It is checked before and after commit; the public JSON
still has exactly seven fields. A cutoff or epoch failure observed after commit
returns opaque unavailable and does not pretend the durable first request was
rolled back. No receipt or CONFIG bytes are returned to the operator.

## Independent trust and evidence

The Control SQL role is a trusted service capability. SQL cannot prove the
original OIDC/DPoP signature or decrypt its opaque receipt. Independent CONFIG
verification of the first retained proof remains mandatory before approval,
followed by the separate POLICY signer. Neither this role grant nor a typed
confirmation establishes device possession, UI consent or upload authority.
The joined fixture invokes the actual catalog HTTP boundary and restricted SQL,
then the existing real owner CONFIG/POLICY implementations with separate keys;
it does not use owner admission to seed a successful Control request. Owner
operations appear separately as a competing cap path and as independent signers.

Nine named PostgreSQL roots cover that chain, first ciphertext/byte/TTL replay,
same-second fresh-proof retry and backward-clock denial,
scope and role denial, revoked and expired authority, owner-versus-Control cap,
caller/audit rollback, pre/postcommit epoch and an actual deferred commit beyond
the original ACL cutoff. The exact Actions checker requires every named root
and completed package; negative checker cases prevent synthetic/missing passes.
Local checks are syntax and privacy only. Hosted Go/PostgreSQL, production
installation, joined Android foreground consent and live upload remain separate
acceptance. Restricted CONFIG/POLICY worker activation and full admission
lineage retention remain outside this slice; no background work is enabled.

## Replacing an operator request

The operator console clears the prior download selection before each new
archive request or request retry. A failure, challenge or response for a
previous selection must leave it empty. Only an authenticated response for
the device and request still selected may populate the field. A populated
command ID does not prove upload or authorize download. The download action
continues to require its own device-scoped permission, current MFA and audit.

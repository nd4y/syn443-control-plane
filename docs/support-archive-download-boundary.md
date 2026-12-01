# Retained archive read and audit boundary

This source slice adds no HTTP route, BFF forwarding, UI, startup installer,
operator grant or deployment. `NewSupportArchiveDownloader` is an explicit
internal opt-in over the existing restricted `syn443_identity_api` Store.
`SupportArchiveDownloadSchema` is a separate owner prerequisite; imports do not
install it. LOG-06/LOG-07 and TEL-12 product acceptance remains open until the
dedicated transport and operator workflow are integrated and verified.

The fixed future proof URI is `POST /v1/admin/support-archive/download`. The
private request is canonical JSON, at most 1024 bytes, with exactly this shape:

```json
{"action":"support.archive.download","payload":{"commandId":"<digest>","targetDevice":"<device>"},"requestId":"<request>","version":1}
```

Only a pinned Control OIDC verifier may construct the reader. It must enforce
issuer, audience and client. Each attempt requires `syn443.control`, exact
token-bound method/URI/raw-body DPoP, signed fresh MFA at the configured ACR, and
a separate current `support.archive.download` grant for the exact device.
Wildcard, chat and status grants are insufficient. The stored DPoP replay mark
lives for 180 seconds, independently of the five-second maximum release budget.
An exact request retry needs a fresh proof and current permission; it produces a
new read-attempt audit and never changes the upload receipt or ciphertext.

Three closed SECURITY DEFINER operations (`download_open`, `download_audit`,
`download_fence`) are granted only to the existing identity role. Their private
lock helper has no runtime EXECUTE grant. There are no direct archive, ACL,
proof, audit or sequence grants. SQL arguments come only from the trusted Go
OIDC/DPoP boundary, not from an unauthenticated caller. As with the existing
device service, compromise of that trusted service role is outside the client
authorization boundary. Constructors reject owner/sibling roles and privilege
drift; no owner connection or encryption key is added to Control/BFF.

Locks follow account, device, exact reader download ACL, original requester
archive-request ACL, epoch/floors/original incarnation, the existing command
advisory namespace, command, admission/approval/permit, receipt/ciphertext and
exact first audits. All authority/custody row locks are shared. Purging uses
its existing receipt lock and `SKIP LOCKED`, with no reverse authority lookup.
The private reader ACL row-version stamp is preserved across both transactions;
revoke/regrant during the commit gap cannot adopt the new permission in the same
attempt. It is neither a wire field nor a durable authorization credential.

Historical upload evidence and current read authority have different clocks.
The first immutable server acceptance time must be inside the original command,
CONFIG and POLICY windows. Both original signatures, original requester
incarnation, command/body hashes, exact confirmation/receipt bytes and the
approve/issue/upload-accept audit chain are reverified. The original encrypted
operator proof must already have been consumed. Original signer roots must still
be present in the configured trusted keyring; an embedded public key is never a
replacement. Current account, device key/binding, epoch, revocation floors and
original request grant must still match. Removing/regranting that original
permission prevents revival of a retained archive.

An expired upload permit alone does not forbid a retained read. The new read
deadline is the minimum of current token/MFA, reader ACL, original requester ACL,
account, immutable retention and the five-second server budget. No old lifetime
is extended. `OpenConfirmedStored` uses the existing authenticated `OpenStored`
envelope, verifies exact ZIP/embedded manifest and reconstructs the original
upload hash with a streaming writer. It returns one decrypted ZIP buffer; no
full upload-frame or second ZIP-sized plaintext buffer is constructed.

Before any callback, the first transaction writes and commits an exact
`support.archive.download` allowed audit: reader actor, archive target, fresh
request ID, server time, first ciphertext digest and first canonical receipt
digest. Failed/deleted/rewritten audit insertion rolls back the proof mark and
releases no bytes. A new transaction then reacquires current authority, verifies
the committed audit and first storage and rereads the independent external
epoch. A revoke or expiry in this gap can leave a durable allowed-attempt audit
with no release. It is explicitly not evidence that a browser received a ZIP.
Preauthorization failures disclose no archive and do not create allowed audits.

The callback is a trusted bounded transport seam, called with borrowed ZIP bytes
and immutable length/deadline values while the second read locks are held. It
must obey cancellation and a write deadline, must not recursively access these
rows, log or retain the bytes. The buffer is cleared on every exit. Authority is
fenced before invoking it; an independent epoch change during an already-started
write cannot retract previously delivered bytes. The return check suppresses a
false complete-success result. A future endpoint must enforce these constraints,
send a bounded binary ZIP without base64/range/cache/presigned URLs, and keep
CONFIG/operator proof data out of responses and logs.

Actions gates require four retained-byte unit roots and eight actual-role
PostgreSQL roots. The positive fixture runs restricted CONTROL admission, real
CONFIG approval, distinct real POLICY issuance, device-session DPoP upload and
then the read boundary. Negatives cover exact permission/fresh MFA, original
regrant/device/epoch/floor, broken first audit/key, audit rollback, deadline under
lock, commit-visible revoke/regrant/expiry, DPoP replay and owner purge exclusion.
Local preparation only formats/parses source and checks the evidence verifier;
Go/PostgreSQL execution and HTTP/operator acceptance are separate gates.

## Enrollment API

Owner upgrade `enrollment-admin upgrade-support-archive` installs the
download functions in the same transaction as the archive roles and upload
schema. The HTTP path stays disabled unless enrollment also receives an
owner-private `SYN443_SUPPORT_ARCHIVE_DOWNLOAD_OIDC_CONFIG` path along with
the archive configuration and epoch file. This closed file contains only
`issuer`, `audience`, `clientId`, and `mfaAcr`. The issuer must use HTTPS.
The Control client and audience differ from device enrollment. Runtime
cryptographic custody continues to use the installed archive codec and trust
roots.

`POST /v1/admin/support-archive/download` accepts a canonical JSON request of
at most 1,024 bytes with a known length. Range requests, encoded bodies,
browser Origin headers, alternate methods and query parameters are rejected.
A successful response uses `application/zip`, `no-store`, and the fixed
attachment filename `syn443-support.zip`. The server flushes the bounded
original archive through the authorized callback under its deadline. Retrying
with the same DPoP proof is denied. Control web opts in separately with `controlArchiveDownloadOrigin` in its
owner configuration, alongside its existing fresh-login ACR. The pinned
origin serves the same fixed Enrollment API route. Control derives the
proof from the current server-side Keycloak session and proxies one bounded
attachment. It never exposes access tokens, DPoP keys, archive encryption
keys or a download URL to the browser.

In the selected device card, open «Запросить диагностический архив». The
request ID fills the download field after a newly confirmed request. When
returning to a retained archive, enter its request ID in that device card.
Click «Скачать архив». An expired MFA session asks for fresh confirmation
and keeps the previously selected ID available for another explicit click.
Switching devices, closing the card or logging out cancels the pending local
download and clears its selection.

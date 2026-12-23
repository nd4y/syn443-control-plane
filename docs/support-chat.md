# SQL support chat

The device API now supports one conversation per enrolled user account. A live
owner-issued SQL grant enables an administrator to read the inbox and reply from
Android or the separate `support-chat-web` frontend service. Device registration
alone never grants this role. Every content request checks current account,
device/session or web token, DPoP and conversation authority in a transaction.

PostgreSQL holds conversations, messages, read cursors, upload reservations and
all attachment bytes. No public object URL or external file store is used.
Messages allow 4,096 Unicode code points / 16,384 UTF-8 bytes and four attachments.
Each file is at most 25 MiB (26,214,400 bytes), split into 256 KiB SQL bytea parts.
The API validates part and whole-file SHA-256, MIME signatures, quotas, immutable
client IDs and publication atomicity. Expired unlinked uploads are deleted after
24 hours by the bounded owner cleanup command. The full retention editor is not
implemented. SQL backup/access controls must cover chat BLOBs as sensitive data.

Retrying a draft after its unlinked upload expires starts a fresh upload with
the same client ID, even if the owner cleanup has not run yet. Previously linked
uploads keep their attachment ID so an already published message can replay the
original receipt.

The standalone web chat and the administrative console retain a pending reply
until its receipt matches the conversation, client ID, text and every uploaded
file. Retrying sends the same message and file IDs. A valid receipt confirms
delivery; the read cursor records when the other party reads the message.
When the browser reports an offline network, both web surfaces stop network
requests and retain the current compose text, attachments and exact pending
attempt. A returned network allows normal reads within the existing backoff.
An unconfirmed message still needs the administrator's explicit retry. Pending
web content lives on that page until the session or page ends.

## Cancel attachments before publication

In both the console and standalone web chat, **Убрать файлы** clears the
selected files while keeping the reply text. **Отменить загрузку** stops
the entire unsent batch, including any remaining chunks and publication.
The browser tries to cancel each known, unlinked reservation through the
current authenticated session within one shared five-second deadline. If
the initial reservation response was lost, the connection is down or cleanup
cannot be confirmed, the browser reports that limitation. The existing
owner cleanup command handles expired unlinked uploads. Revoked access
ends cleanup and clears the conversation and draft.

Once the browser dispatches the message, cancellation is unavailable even
if the response is lost. An explicit retry uses the original client IDs.
The browser suite checks both surfaces with a pending chunk response, revoked
access and a lost publication receipt. No API or SQL migration is required.

## Attachment previews

An administrator can preview static PNG and baseline JPEG attachments up to
1 MiB. PNG is limited to 1024 pixels on each side. JPEG accepts the Android
photo encoder's 1600-pixel limit and displays at up to 1024 pixels per side.
Both web surfaces verify every part and the full file digest and omit metadata
in the preview. Downloads use the original bytes. The preview closes when the
administrator changes the conversation or leaves the chat, and when the chat
loses its session or network. Other attachments remain available through the
authenticated download action.

On a browser with a compatible AVC decoder, an MP4 up to 1 MiB can also show
one still frame. The preview requires a conventional H.264 MP4 with a single
video track, a bounded frame and a first sample containing one IDR NAL unit.
The browser decodes that frame alone after verifying the full file. Sound and
the remaining frames stay in the downloadable original.

`contracts/v1/chat-openapi.json` defines device and administrator routes. The
device routes use existing DPoP-bound device sessions. Administrator routes use
a separate Keycloak client/audience plus `chat_admins.enabled`; API runtime roles
cannot create or enable their own administrative grants. Publisher roles cannot
read chat data. An existing account can be granted/revoked by the database owner
with `enrollment-admin chat-admin` and an owner-only JSON grant file supplied in
`SYN443_CHAT_ADMIN_GRANT` (`issuer`, `subject`, `enabled`). Never put that file in
source control. Run existing schema migration before enabling chat.

The web session and login cookies use Secure, HttpOnly, SameSite=Lax and the
__Host- prefix for every HTTPS origin. Only a loopback HTTP browser fixture
uses unprefixed cookies without Secure. A test issuer does not change the
browser origin. The relay checks that the same session is still active after
reading the request, before forwarding and before returning the response.
A login replacement or expiry ends the old session. An interrupted request
alone leaves the session available for retry.

For both login and refresh, the relay limits access to the earlier of the
verified JWT expiry and the provider's reported lifetime. Time spent verifying
the token counts against this budget. An absent or expired signed deadline
prevents the new credentials from being installed. A download buffered while
the token was valid still needs valid access before the response is released.

The visible web chat pauses requests after HTTP 429 for at least 60 seconds.
Repeated failures increase this interval up to five minutes. A longer valid
Retry-After in seconds takes precedence. Returning to the tab or using manual
refresh does not shorten this delay. Retrying an unconfirmed send keeps the
same message and upload identifiers.

Enrollment config adds `chatEnabled`, `chatWebOrigin`, `chatWebClientId` and
`chatWebAudience`, with an optional `chatWebIssuer`. Omit all web fields when
only Android is enabled. The optional issuer pins a separate administrator realm;
when absent the existing enrollment issuer is used. Each deployment accepts one
pinned web issuer, its separate client/audience and a live SQL grant keyed by both
issuer and subject. A same-named device account or a device session grants no web
authority. Only the explicit fixture flag allows loopback HTTP. Issuer discovery
and JWKS use the same pinned provider and bounded cache as device authentication;
there is no fallback to another realm after a failed token.
`enrollment-admin chat-cleanup` drains expired orphan uploads in committed
batches of up to 128. One invocation uses one expiry cutoff. It skips rows
locked by a sender and checks eligibility again before deletion. Linked
attachment chunks remain available for download. A command that reaches its
deadline reports an error and can be retried. The next invocation also
reconsiders previously locked rows.

### Upload capacity

Run the owner migration and role grants with the previous writers stopped
before enabling these limits. All writers must use the same admission logic.
The database owner can inspect the current revision and limits with
`enrollment-admin chat-limits`. To change them, point `SYN443_CHAT_LIMITS`
at a private owner-readable file and run `enrollment-admin set-chat-limits`.
The following example shows the initial values.

```json
{
  "expectedRevision": 1,
  "limits": {
    "pendingCount": 8,
    "pendingBytes": 104857600,
    "totalBytes": 1073741824,
    "sharedCount": 512,
    "sharedBytes": 1073741824,
    "lifetimeHours": 24
  }
}
```

Choose a positive pending count up to 64 per sender and a shared count up
to 65,536. Choose each byte limit between one byte and 1 TiB, with the
sender total at least as large as that sender's pending allowance. Lifetime
is between 1 and 168 whole hours. The 25 MiB per-file cap stays fixed.
The shared allowance covers every incomplete or unlinked file across all
senders. Sender totals also include published files. The reservation is
for the declared payload size. Allow additional space for indexes, metadata,
transaction logs and backups.

Every new reservation serializes on one database row until commit under
PostgreSQL READ COMMITTED. A repeated begin for an existing upload consumes
no new capacity. Cancellation, publication or removal by cleanup frees
shared capacity. An expired orphan of a different sender still occupies
space until cleanup removes it. Schedule the cleanup command above regularly.

The revision must match. An unchanged value is a no-op. A change records
the database role, time and previous and new numerical limits atomically.
It applies to new reservations only. Lower limits can block new uploads
until capacity is freed. For rollback, submit the saved previous limits
with the current revision. No change removes published history, rewrites
an expiry or grants a runtime role permission to modify the policy.
Management of the target 365-day published history is still pending.


The console BFF may explicitly set `chatApiOrigin` when the control and chat APIs
have different HTTPS origins. Chat DPoP proofs bind the exact chat origin, while
control proofs keep their original target. Nonces are cached separately, so
alternating chat/control calls neither borrow a nonce nor cause repeated
challenges. In console mode chat forwarding stays disabled unless this origin
is configured. It grants no administrator authority. The PatternFly console adds
a support workspace with its own conversation list, text/file controls, explicit
retry and an empty state. It shares the standalone transfer controller; upload
identities, chunk hashes, final download verification and immutable send retries
are preserved. Workspace hiding cancels owned requests and polling; logout clears
the chat state and revokes prepared download URLs. Failure polling backs off to
60/120/240/300 seconds, with one owned attempt and a manual refresh floor.
Exact-head browser and live acceptance remain separate gates.

An owner can provision an account used only for web support through
`enrollment-admin chat-web-admin`, using the owner-only
`SYN443_CHAT_WEB_ADMIN_GRANT` file. It contains the pinned `issuer`, `subject`,
explicit `enabled`, a future `until` no more than30 days away, and
`expectedGrantHash` (empty for creation). The command returns `grantHash`; a
changed grant must name the previous hash. Repeating an already committed grant
is idempotent. A stale grant cannot restore withdrawn authority or overwrite an
existing VPN account. Account, chat role and owner audit commit atomically.
The new account has `device_limit=0`; real enrollment is denied even with a valid
OIDC token. Normal device grants still require1..16. Run the owner-only migration
before using this command on an older installation. Runtime roles cannot create
these accounts, enable administrator roles or edit their audit. Existing VPN
accounts can instead receive the separate explicit `chat-admin` role, retaining
their device limit and entitlements. No live grant is enabled by source changes.

The separate frontend/BFF executable reads an owner-only config from
`SYN443_CHAT_WEB_CONFIG`, with `listen`, `origin`, `apiOrigin`, `issuer`, `clientId`,
`audience`, `certificate`, `certificateKey`, and `fixtureHttp`, with optional
`chatApiOrigin` for the console. Production origins
must be HTTPS; the listener is loopback-bound, with normal certificate validation
for outbound requests. The explicit fixture flag permits loopback HTTP only.
Example public placeholders (certificate paths must be supplied at deployment):

```json
{"listen":"127.0.0.1:17849","origin":"https://support.example.invalid","apiOrigin":"https://api.example.invalid","issuer":"https://id.example.invalid/realms/syn443-test","clientId":"syn443-support-web","audience":"syn443-support-api","certificate":"/run/tls/cert.pem","certificateKey":"/run/tls/key.pem","fixtureHttp":false}
```

Register exactly `https://support.example.invalid/callback` in the separate
Keycloak public client, with S256 PKCE, DPoP-bound access tokens, a maximum
600-second access-token lifetime and the dedicated API audience mapper. No
wildcard redirect or password grant is required. OAuth code exchange verifies the
signed access-token identity against issuer, audience, client and proof key; an
unverified ID token is never used. The frontend holds tokens/keys only in bounded
one-hour RAM sessions (32 sessions and 32 pending logins). Restart requires login
again and does not lose SQL history. Browser JavaScript receives no OAuth tokens.
Cookies use HttpOnly, Secure, host-only scope and SameSite=Lax. State/cookie and
PKCE bind the callback; all browser mutations require the exact Origin and CSRF
header. CSP prevents inline scripts, frames and external connections.

Both support surfaces obtain an opaque `chatContext` from `POST /session`.
The controller keeps it in page memory and sends it only on `/chat/*` as
`X-Syn443-Chat-Context`. This value is independent of the login cookie. It
cannot authorize a request. Refreshing an access token preserves the value.
A fresh browser login replaces it, even for the same operator. If another
tab changes the login, the next stale chat request returns 401 before the
server reads or forwards the body. The old tab clears its draft and pending
files. The operator must reopen the conversation and choose any files again.
Already submitted messages retain their original author. Incomplete uploads
remain subject to the SQL expiration policy.

Configuration and signed-token tests cover both the default and explicit web
issuer, fixture-only HTTP, unsafe/partial/duplicate fields, foreign signatures,
issuer/client/audience rejection and bounded discovery. A PostgreSQL HTTP case
checks that equal subjects across two issuers cannot share administrator rights,
and that withdrawal leaves the ordinary device conversation intact.

SQL tests cover account/device ownership, live administrator withdrawal including
pending uploads, concurrent idempotent sends/replay, a complete 25 MiB transfer,
quotas/expiry/MIME/hash and separate web authority. HTTP tests cover browser-bound
OAuth callbacks, proof binding, refresh, nonce, session expiry/logout, CSRF,
request bounds and capacity. Independent chat SQL and authenticated HTTP coverage
gates are part of the existing enrollment Actions job.

Actions checks include real PostgreSQL process/role tests over HTTP and pinned
HTTPS, real temporary Keycloak web-client conformance, and five browser cases.
Browser cases validate actual 25 MiB download bytes, upload bounds, role withdrawal
and clearing an authorized save link on logout. A verified Blob link is explicit
and expires after 120 seconds. Physical Edge download persistence is not confirmed
by the automation tool; Android SAF download was checked against the source hash.

The inbox shows 50 conversations per page. The next page uses the last
conversation's update time and ID, including when several updates share a
timestamp. Administrators can return to the first page from any depth.
The conversation view follows new arrivals while keeping up to 200 messages.
Its history controls navigate older and newer pages of 20 and can jump back
to the newest messages. Polling an archived page retains the current position
and leaves the read cursor alone. These controls are available in both web views.

Selecting another conversation clears the previous history and revokes its
prepared file link before the first request for the new conversation. This
also applies when the new history is slow or unavailable. Leaving the support
view during file verification invalidates the pending save link.

A disposable deployment of the Actions binaries preserved SQL history and file
bytes across runtime replacement. Private USB Xperia checks exercised ordinary
user and administrator replies, live role withdrawal, complete 25 MiB files and
actual H264/AAC 720p video produced on the phone. Only synthetic test content was
used; device data and raw logs are not public artifacts.

This is a draft implementation. Permanent production deployment, the full
retention editor and the complete control-panel milestone remain separate. LTE,
natural Doze, unplugged energy and long endurance are not accepted by these tests.

## Physical media processing

On an ARM64 Android 14 phone, the v100 client rotated a synthetic 640×480 JPEG
to 480×640, compressed it within the upload limit and removed its GPS tag.
The video test produced a smaller MP4 with AVC video and AAC audio, at most
1280×720 and 25 MiB. The output contained no location metadata. A third test
cancelled an active conversion and compared the temporary files before and after.
All three cases passed using local fixtures. [Android media tests](https://github.com/nd4y/syn443-android/blob/59435db187d782766ef99e5b7dc8ceef65bb42dd/app/src/androidTest/kotlin/io/syn443/android/ChatStorageTest.kt)

[Android run 50640177433](https://github.com/nd4y/syn443-android/actions/runs/50640177433)
covers the AC94 JPEG, PNG and WebP cases on all three emulator versions.
It verifies orientation, metadata removal, the 64 megapixel input limit,
the 1600-pixel output bound, the upload cap and preservation of the source.
The bounds test does not measure peak resident memory. Video failure and
storage limits belong to AC95.

Both web chat surfaces send only when the user activates the send button. Enter while composing or an implicit form submission leaves the draft editable. Invalid Unicode stays in the draft for correction before upload. Keyboard users can focus the send button and activate it with Enter or Space.

## Find a support incident

In the administrator inbox, enter the full short reference from the phone and
select **Найти обращение**. The standalone inbox and the mobile control console
show the received report and receipt time. Editing the reference or leaving
the authenticated workspace clears the result.

The SQL operation locks the current administrator grant and matches the exact
reference in the sender's own conversation. An indexed 12-digit client-key
prefix and the report header must agree. If two reports share the prefix, the
response contains only the ambiguity status. Lookup does not advance the
conversation's read cursor.

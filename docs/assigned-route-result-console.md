# Retained assigned-route result console

This UI source composes the accepted profile picker with the independently
opt-in retained-result BFF. It adds one explicit read button in the selected
device card. The existing admission flow supplies the only command reference:
there is no manual hash/route reference, guessed ID, generic result action,
previous-session discovery, automatic polling, network retry or device probe.
The reader's separate backend grant and current authorization remain mandatory.
`supportRouteDiagnosticResults` is parsed independently of the request feature.

## Reference and rendering

A successful closed admission reply creates one immutable in-memory reference
bound to its selected card, inventory/session epoch, original route reference
and declared check count. The profile-choice TTL and original command TTL are
separate from result retention. Expiring or refreshing choices disables new
admission without destroying the confirmed reference. A new explicit request
replaces that reference; an unconfirmed/lost reply creates no result reference.
Closing, ordinary backgrounding, card/navigation/session changes clear it.
No IDs or results are retained in browser storage or the address bar.

Only the fixed `/control/route-diagnostic/result` path receives the canonical
closed four-field payload inside its exact envelope. The original bytes are
sent once through the BFF, with the existing cookie/CSRF/session/abort machinery.
Request and success JSON are capped at4096 UTF-8 bytes; the dedicated MFA
challenge uses a streaming128-byte limit before parsing. Ordinary403 read-grant
denials keep the console session and card;401 uses the existing session-erasure
path. The result requires
exact device/command/original reference and original check count, completed
retained state, safe timestamps and the closed outcome/code vocabulary. Fixed
labels show one to four checks in their declared order, overall outcome,
policy/profile revision, server acceptance and retention expiry. Raw JSON,
targets, endpoint names, content hashes, permits and arbitrary server text are
not rendered or logged.

`acceptedAtMs` is server acceptance, not a measurement timestamp or route RTT.
The retained wire contains no route latency; this UI makes no latency or live
route-health claim. Retention expiry is advanced conservatively using HTTP Date
and monotonic/wall elapsed age; a backwards local clock cannot extend display.
Expiry clears the view and disables that expired reference without a new read.
An unavailable response cannot distinguish waiting, unknown or denied custody.
Errors therefore use fixed neutral text, not an inferred device state.

## Foreground and fresh MFA

Each read owns its exact reference, selected object, epochs and AbortController.
Every async response and final render checks that ownership. Switching device,
loading a new card, logout/session loss, navigation, panel close, pagehide or
ordinary hidden state aborts the request and discards the projection. A late
200/403 cannot restore an older card or trigger MFA in a newer session.

Only the existing exact server MFA challenge can pause an opaque same-card read
intent while opening the verified Keycloak flow. No result or network job is
kept while hidden. The existing server callback verifies the same owner; after
its fresh `/session` check, the UI still requires a separate explicit read with
a new request ID/current session. Logout, foreign ownership and context loss
clear the reference. A successful MFA check never automatically submits.
The separate read button and cancel button use existing PatternFly controls;
fixed status text is polite and does not steal focus. The new list avoids a
wide table and the controls wrap on a narrow viewport.

## Required hosted evidence and limits

Eight mandatory browser roots cover: actual confirmed ID and exact canonical
path; bounded fixed historical projection; malformed/foreign/oversized/invalid
UTF-8 results; verified MFA and another explicit click; delayed device/session
responses; navigation/background/collapse; profile/command/retention separation
including backwards wall time; mobile/keyboard/cancel behavior. Five negative
Python evidence cases require each real outcome once and retain owner/wire/
body-bound/closed-code source checks. The prior eight picker browser roots and
all existing BFF, private HTTP and role/coverage gates remain unchanged.

This is source-only until hosted Actions builds and browser tests finish.
Local syntax, metadata and source checks do not establish real Keycloak,
production startup, operator or physical phone acceptance. The BFF feature
remains disabled by default. Command discovery/history and actual route RTT
need separate backend contracts. LOG-07 remains partial; no production change
or account action is part of this patch.

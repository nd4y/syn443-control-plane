# Assigned-route diagnostic owner persistence

This source stage persists only `runtime.diagnostics.route.v1`. It does not
install a schema at startup, enable a route, authorize a remote check, or grant
runtime database access. The existing HTTP contract remains independently
disabled without its private backend. Device confirmation, foreground execution
and route ownership are not established by storing a command.

`internal/supportdiagnosticstore` requires an actual owner connection, an
explicit 15-minute to 30-day retention measured from command expiry, disjoint
CONFIG/POLICY public roots, the existing identity publication AEAD opener, a
finite external epoch reader and a trusted transaction-bound Guard. The Guard
must authenticate protected original admission/MFA for issuance and exact
device session/DPoP body authority for delivery/results. Its typed fields are
not self-authenticating credentials. No deployed constructor supplies this
Guard or an owner connection.

The store independently locks the account, device, exact original
`support.route-diagnostic.request/device` ACL, durable ACL incarnation and
current epoch/floors. It decrypts the stored publication with its fixed AAD and
checks the authentic bound policy, matching activation record and exact signed
route reference/profile. Mere revision equality, an unsigned engine document,
wildcard ACL or a newly granted incarnation cannot substitute. Authority rows
precede the per-device admission advisory lock, command advisory lock and row
lock. Later guard checks must retain the same subjects and already-held rows.

One usable pending diagnostic is allowed per device. This follows the existing
single pending support-command limit and avoids overlapping user-visible
checks. The indexed count runs in a new READ COMMITTED statement after the
device lock. Exact established retries bypass capacity; completed/canceled,
expired first assertions, obsolete policy/binding and withdrawn original
incarnations do not occupy a usable slot. An uncommitted concurrent revoke or
cancel may conservatively produce a retryable conflict.

The closed stages are `Create`, `Approve`, `Issue`, `Deliver`, `Accept` and
original-requester `Cancel`. Canonical original request/command/route bytes,
first CONFIG compact, first POLICY compact and first portable offer are
immutable. Only POLICY leaves the server boundary. An exact valid issue retry
needs no signing key and returns the stored bytes; it never adopts a new grant,
signs again or extends any first deadline. The result keeps its exact submitted
bytes and raw-body digest, not just an equivalent decoded value. A differently
encoded retry conflicts. Its six-field canonical receipt correlates that exact
body to the first command/permit. Expired historical result replay is denied.

Each successful stage and retry has its own closed audit action. First audit
hashes/timestamps are checked on every subsequent load. Missing or altered
first audit evidence fails closed. Required audit insertion, immutable stage
writes and terminal state change commit atomically. After a durable commit, an
external-head check and fresh owner transaction revalidate original authority
before returning metadata/first bytes. A late loss of authority returns opaque
unavailable while retaining the committed operation for a still-authorized
exact retry. No error logs contain command, signature, result or key material.

The schema is additive and owner-only. All table, sequence and private trigger
function access is revoked from PUBLIC and existing runtime roles. The schema
is deliberately absent from ordinary migration/startup exports. Role fixtures
install it explicitly in the disposable owned database; no existing status or
reconnect behavior is changed.

The nine required roots in `tools/check_route_diagnostic_store.py` cover the
real PostgreSQL stage chain with real distinct CONFIG/POLICY signatures and
encrypted active publication, exact no-signer replay, wrong assignment and
authority, cap/concurrent terminal serialization, real audit-trigger rollback,
runtime-role denial, lost reply/commit-time regrant and strict expiry. The
fixture's original admission/MFA and device session/DPoP Guard are synthetic;
it does not claim HTTP authentication or protected receipt integration. Actions
must pass the exact named roots and package completion. Local static checks do
not substitute for that hosted result.

Remaining integration gates are a protected CONTROL admission receipt, narrow
restricted CONFIG/POLICY/device transactions, startup/admin installation and
joined authenticated HTTP evidence. Bounded owner expiry/purge with audited
cascades is also pending. No current accessor releases data beyond live
authority or retention, but retained rows are not automatically deleted in
this stage. Before enabling runtime, implement and test that maintenance path
and define the post-purge idempotency horizon; do not claim infinite retry
identity or silently recreate a purged lifecycle.

# Read-only device policy scope for status results

`Store.VerifySupportStatusPolicy` is a reusable LOG-07 validator for a future
same-transaction device backend. It enables no HTTP path, backend, signing
worker, actor grant, new SQL privilege or production configuration. The private
device backend remains nil. Existing authentication and activation reporting are
unchanged.

## Caller and observation boundary

Call only inside the existing `Store.WithDeviceSession` callback with its current
`DeviceAuthority` and SQL transaction, before acquiring command locks. That
wrapper owns account/device/session authentication, DPoP replay and row locks.
The validator neither starts a transaction nor authenticates caller-supplied
claims. Original operator authority, command/permit bindings, local consent,
capture freshness, first upload versus exact historical retry, and audit remain
the device backend's separate responsibilities.

The validator accepts the closed typed `supportstatus.Snapshot`. Invalid or
contradictory fields fail. A declared inactive or unknown engine needs no signed
VPN policy or activation row, and performs no publication/activation query. Its
deadline is the current account deadline; the caller still carries it into
`DeviceResult`, whose ordinary session/account checks apply before commit.

This is scoped validation of a device-reported observation. A false active flag
does not independently prove that the device engine is off; a true flag plus
prior confirmation does not attest to current traffic. The helper must not be
used as cryptographic proof of either physical state or a wider permission.

## Active-engine path

An active snapshot requires a positive exact policy revision. Under the same
transaction the query binds the current device, owner, key and account grant,
active/approved state and exact desired publication revision. It reads only a
bounded encrypted publication and small activation metadata. Oversized
ciphertext is not transferred to the caller process; the bound is the existing
`policy.MaxBundle` plus this store's authenticated-encryption nonce/tag overhead.
The lookup has a three-second cap while preserving a shorter caller deadline.

The first activation report must match that exact revision and signed envelope
hash, have a valid generation and server receive time, and report `committed` or
`degraded` with that same active revision. Missing, future, prepublication,
rolled-back or differently bound confirmation fails closed. Evidence is held
with `FOR SHARE OF d,r` until the caller transaction ends. There is no write,
new collection, telemetry, network probe, publication or receipt renewal.

Decryption uses the existing device/revision-associated storage scope.
`policy.VerifyBound` then checks the existing trusted POLICY roots, canonical
signed document, exact device key and signed validity. Only `configure` with
the exact reported revision is eligible. The stored `offline_until` seconds
must equal the signed `OfflineUntilMs / 1000`, which is the publisher's existing
representation. The returned finite deadline is the minimum of current account,
signed offline expiry and stored whole-second expiry, with elapsed query/crypto
time checked before returning. Subsecond signed time can never extend the SQL
deadline. The outer wrapper must recheck this deadline again before commit.

Only the current confirmed publication is covered. A rollback to a previous
revision whose signed envelope is no longer current is not silently accepted as
this scope. Supporting such a historical active publication would require a
separately specified, key/grant-bound retained publication reader.

## Existing rights and required evidence

The restricted `syn443_identity_api` role already has SELECT on
`identity_devices` and `identity_policy_activation`, and the existing narrow
UPDATE-column privileges required for row locks. No role, SQL function, table
grant, owner credential or schema change is added. The helper returns only a
deadline or fixed existing errors, never config, ciphertext, identity or a raw
database/crypto message.

Five exact synthetic PostgreSQL roots in
`internal/enrollment/support_status_policy_postgres_test.go` run under the
existing restricted API transaction. They cover actual DPoP/session admission,
missing and exact committed/degraded confirmation, read-only row versions,
foreign bindings, signed/key/root/operation/revision mismatches, precise lease
and account bounds, actual activation-row lock waits and policy-less Off/unknown
observations. No hardware or airplane-mode state is inferred from these tests.

The existing enrollment race job requires their exact source-bound run/pass
outcomes and package completion through
`tools/check_support_status_policy_evidence.py`, together with nonempty source
coverage of at least 80%. Four validator unit cases run in the documents job.
Existing jobs, race/timeout/coverage/privacy gates and uploads remain intact.
Source and lightweight validator checks do not establish hosted SQL execution,
production device-backend wiring, physical behavior or full LOG-07 acceptance.

# Inactive support-status device HTTP layer

The two closed device POST paths use the existing token/proof lookup and
`Store.WithDeviceSession`. A private backend is nil by default and has no owner,
environment, constructor or command wiring. Both paths remain404 in production.
This is transport/test preparation, not LOG-07 enablement.

The backend receives current typed device/account authority and the same SQL
transaction. It may perform bounded SQL/cryptographic work only. Offer delivery
independently checks exact device/key/current grant binding and POLICY signature;
the signed permit and backend's finite current grant deadline bound commit.
The latter is never serialized. Empty offers commit as204 with no body.

Result passes both the closed typed result and a copy of its exact DPoP-bound raw
bytes under the same transaction; the callback buffer is checked then cleared.
Backend must lock/revalidate its
original command, current operator grant/epoch/floor and exact stored signed
permit, and distinguish first acceptance from a historically completed exact
retry. The transport validates the correlated completed receipt and a finite
current-authorization deadline, capture lower bound,120second age and30second
future bound. It has no caller-provided historical bypass flag.
Account/session expiry and callback deadline are checked again before commit.

The future backend can use the separate [read-only policy-scope validator](support-status-policy-scope.md)
for exact current signed publication and activation evidence. A declared inactive
snapshot needs no policy query. This helper does not wire or enable the backend.

Requests are bounded to1024bytes and reject Origin, duplicate content types,
non-JSON content, unknown/omitted/null/duplicate payload members and mismatched
method/URI/token/key/body proofs. Malformed payloads use400; oversize uses413.
Existing nonce/replay, Date/no-store and sparse errors are preserved. Canonical
success bodies are bounded to4096bytes for offer and1024bytes for receipt.

Five exact synthetic PostgreSQL test roots run in the existing enrollment job.
They inject a fake backend with the existing restricted API-role transaction and
prove commit/rollback by transaction ID and row version, without adding tables,
roles, grants, connections or service configuration. A named evidence gate rejects
missing, foreign, skipped, failed, duplicate and source-substituted outcomes.
Actual signing workers, durable command storage, administrator HTTP actions,
production backend wiring and Android consent/collection remain separate work.

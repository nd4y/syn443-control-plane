# Operator support status actions

The generic `POST /v1/control/action` endpoint recognizes four exact LOG-07
actions at envelope version 1. Each requires fresh MFA, the existing
body-bound administrative DPoP and a current ACL for the named action and
exact approved device. The adapter has no default backend. Until a backend is
configured, these actions deny access without reading command data.

| Action | Payload | Successful projection |
| --- | --- | --- |
| `support.status.request` | Status request v1 with the exact device and requested TTL | Command metadata |
| `support.status.get` | Exact device and command ID | Command metadata |
| `support.status.cancel` | Exact device and command ID | Canceled command metadata |
| `support.status.result.read` | Exact device and command ID | The accepted coarse observation |

Only request admission passes the sealed original OIDC/DPoP receipt to the
private backend. It is bound to the derived command ID and preserves the exact
authorized bytes for independent CONFIG verification. The metadata and
result paths verify the backend result belongs to the caller's exact device
and command. Metadata has no result fields. Result readback has the coarse
snapshot and original timestamps, with no permit or proof material. An
operator who needs fresh MFA receives the same challenge for any command ID
within their live exact action and device scope, without a backend lookup.

The adapter locks the account, device and exact actor ACL before calling the
backend in the same restricted transaction. The backend must verify current
original authority and retention before accessing or changing the record.
After mandatory audit, it rechecks original authority with advancing server
time before commit. Expired authorization or an audit failure prevents a
successful transaction. The adapter checks its own ACL/session/MFA deadline
after the backend and audit before disclosing any authorized projection.

The hosted PostgreSQL tests exercise actual control routing, exact-body DPoP,
negative grants, MFA non-enumeration, closed projections, retries and rollback
with a synthetic backend. Production data access, capability enablement and
operator UI integration remain separate.

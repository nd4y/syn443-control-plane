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
For a successful request/cancel that already committed, expiry detected only
after commit returns unavailable (opaque HTTP503), preserving an exact retryable
operation. It discloses no late projection. Precommit expiry and read expiry
remain denial paths.

The opt-in [SQL request admission](support-status-runtime-admission.md) stages
the original encrypted receipt in that same runtime transaction. Request now
returns closed Metadata directly, so a terminal retry never needs to expose a
result hash merely to construct its metadata. The adapter passes the exact
verified payload hash and original accepted/server-observed timestamps as trusted
scope; they are not additional wire inputs. No service enables this backend by
default, and its metadata/cancel/result methods remain unavailable.

The hosted PostgreSQL tests exercise actual control routing, exact-body DPoP,
negative grants, MFA non-enumeration, closed projections, retries and rollback
with a synthetic backend. Additional restricted-role fixtures cover the staged
SQL request branch. Remaining production data access, proof lifecycle/caps,
capability enablement and operator UI integration remain separate.

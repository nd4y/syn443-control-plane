# Trust boundaries and release evidence

A signed policy authorizes a bounded set of actions for one recipient. It
cannot establish the health of an exit, assign an operator role to the device,
or make a subscription safe to execute. The controller must reject policy
outside its local capabilities and safety limits. A network outage is possible
even when authentication succeeds.

## Decisions at each boundary

| Input and threat | Decision and failure handling | Regression evidence |
| --- | --- | --- |
| A copied invitation or pairing code | Treat the link as a short-lived capability. Bind consumption to one device key. Reject substitution, seat overrun and a conflicting retry. Retain the original decision on a repeated operation. | [Invitation claims](../internal/invitation/boundaries_postgres_test.go) |
| A stolen bearer token, replay or wrong identity provider | Constrain provider discovery, issuer, audience, proof key and request. A signed identity alone cannot authorize a write. Check current scope and administrative assurance on the requested resource. | [Proof and provider checks](../internal/identity/crypto_test.go), [HTTP replay tests](../internal/catalog/http_postgres_test.go) |
| Hostile Wi-Fi or a misleading check endpoint | Treat SSID, BSSID and reachability as observations. They cannot increase the trust level. Require a current, authenticated response for the requested purpose. A check result cannot authorize another recipient or a different operation. | [Delivery](../internal/policy/delivery_test.go), [activation checks](../internal/deviceprovisioning/support_route_diagnostic_control_activation.go). Physical evil-twin and leak acceptance remains open. |
| A redirected or malicious provider feed | Bound both transmitted and decoded data. Isolate credentials and validators by origin. Reject invalid responses and quarantine risky changes before using a new snapshot. Keep provider secrets out of failure messages. | [Subscription transport](../internal/subscriptions/fetch_test.go), [quarantine](../internal/subscriptions/quarantine_test.go) |
| Hostile telemetry or diagnostic data from a legitimate client | Accept only the fields and sizes of the specific contract. Require live per-device access and fresh MFA before releasing protected archives. A device report cannot grant additional rights or prove fleet health. | [Event decoder](../internal/telemetry/event_test.go), [archive readback](../internal/deviceprovisioning/support_archive_download_postgres_test.go) |
| A compromised parser, worker or queued request | Separate input processing from signing authority. Verify its role, key ownership and the original user decision. Recheck source access and revocation at publication. Invalidate pending work when authority changes. | [Worker startup](../internal/deviceprovisioning/configuration_worker_runtime_test.go), [signing](../internal/invitation/publication_postgres_test.go), [publisher](../internal/deviceprovisioning/adaptive_network_postgres_test.go) |
| A stale administrator or conflicting restore | Validate scope again on the current head. Save a separate draft. Require a new preview and authorization for publication. A restore creates a new revision and cannot restore obsolete grants. | [Restore](../internal/deviceprovisioning/historical_restore_postgres_test.go), [layer workflow](layered-configuration.md) |

## Key ownership and containment

The device signing key proves possession for one enrollment. Losing a session
requires fresh authentication of that same owner. A different subject cannot
inherit the binding. If the key itself is lost, require a separately authorized
replacement. Keep the device key, the release signing keys, server policy
signers and recovery material in separate custody. A recovery operator must
verify restored revocation state before admitting writers or clients. Follow
the [database recovery procedure](database-recovery.md).

A rooted or fully compromised endpoint, or its owner, may extract credentials
available to the VPN engine. Revoke the enrollment and active sessions, stop
further delivery, then revoke the upstream credentials or peer with the
provider. Record provider confirmation separately. When the upstream is
unreachable, keep revocation pending. Rotate a shared credential for every
affected recipient. After worker compromise, suspend its grants, quarantine
queued output, replace exposed keys, and verify a clean deployment against
known releases and signed records before resuming publication.

## What blocks acceptance

The [evidence checker](../tools/check_trust_boundaries.py) reads the actual
Go race and PostgreSQL test streams. Twelve core and seven persistence tests
must each run and pass once in the expected package. Skips in a required case,
truncated streams or duplicate results fail the job. This protects a subset
of SEC-01. It cannot prove production key custody, successful upstream
revocation, containment of a compromised runtime or device behavior.

For NFR-06 a confirmed native crash, ANR, deadlock, DNS or IPv6 leak, exposed
secret, foreign profile delivery or uncontrolled reconnect loop blocks the
release. The same applies to incorrect exit selection, unstable priority
inversion, routing loops, starvation of eligible candidates and false success
for unsupported checks. Preserve a failing observation even when a retry
succeeds. Attribute an external outage separately only with evidence of
correct degradation and recovery. Missing physical evidence remains open.

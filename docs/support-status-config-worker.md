# CONFIG worker for device status requests

The configuration worker can verify the original enrollment-bound administrator request and write a signed CONFIG approval. A POLICY permit remains separate. A role that serves the device, the Source Worker or the Control API cannot call the CONFIG queue or write an approval.

The worker reads an optional `supportStatusEpochFile` from its existing private process configuration. When omitted, the status step is disabled and the scheduler makes no additional clock call. The value is an absolute path to the external restore epoch. Mount its containing directory read-only so an atomic replacement is visible. The step uses the same trusted time as publication, runs after publication and diagnostics and shares its four-second scheduling budget with the clock read.

The worker reads at most four eligible candidates per tick and verifies the original encrypted OIDC and DPoP receipt outside the write transaction. It checks exact actor, request ID, action, payload bytes, target, TTL and original proof lifetime. Its SQL functions are scoped to the publisher role, with live account, device key, grant, request ACL incarnation, revocation floor and external epoch verified again inside the transaction. The worker rechecks them before and after signing and verifies its own signature before saving. A lost epoch or elapsed deadline before commit discards the approval.

The first CONFIG approval, proof removal and audit commit together. The current audit trigger records the SQL function owner as service actor. The narrow function separately verifies the publisher session role. A retry preserves the first exact signature and existing admission identity. Expired proof bytes are deleted at most 16 per tick in a separate bounded step. Payload and ciphertext digests, command identity and its audit remain under their existing retention rules. Signed access tokens, device identifiers and snapshots are absent from the worker's process logs.

The worker is designed for the existing restricted publisher role. It has only the scoped SQL functions for this feature and uses the pinned CONFIG signing key. The independent POLICY process must verify each CONFIG assertion against the pinned CONFIG roots before issuing a device permit. The external epoch check is still required at device delivery and result acceptance.

This stage requires its named GitHub Actions scheduler and PostgreSQL outcomes. Enabling the operator interface, serving permits to devices and a real deployment require the remaining signed POLICY and device integration.

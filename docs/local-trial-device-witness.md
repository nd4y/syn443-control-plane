# Enrolled-device proof for local trial admission

The enrollment store verifies the device half of an own-device trial.
The device signs the trial identifier, exact administrative intent digest,
its device selector, and the revision, envelope digest and generation of the
acknowledged baseline. The body is closed and bounded to 1024 bytes. DPoP binds
the exact original bytes and the private witness purpose to the active access
session and its enrolled device key.

The store uses the existing account, device and session locks and replay check.
The current publication must still match the enrolled grant and the exact
acknowledged activation. The existing verifier opens the bounded sealed
publication and verifies its signature, recipient, revision and current
deadline. The witness adds a requirement for v2 and the exact generation.
Its validity ends by the earliest session, account, signed policy or
three-minute capture cutoff. The response carries internal metadata only.

Trial authorization still requires independent verification of the admin
Keycloak receipt and exact trial ACL, an atomic join against the witnessed
activation and the retained preview, and a fresh check before issuance.
The enrollment service and the Control Plane may use distinct Keycloak
realms and distinct DPoP keys. Their proofs can meet at the exact admin intent
digest; a matching name or subject alone conveys no enrollment authority.
Transport registration and durable witness association are pending.

Four named PostgreSQL roots exercise the real enrollment role and signed
publication. They cover exact acknowledged state and replay, foreign purpose,
different key, request substitution, a foreign device selector, missing or
changed activation, expiration and withdrawal. The same fixture also checks
the current response for an unregistered witness path.

The database owner can provision the [expected bootstrap association](local-trial-expected-bootstrap.md) separately. Witness v1 does not read it.

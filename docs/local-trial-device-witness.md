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
digest. Enrollment authority still comes from the current authenticated holder.

Four named PostgreSQL roots exercise the real enrollment role and signed
publication. They cover exact acknowledged state and replay, foreign purpose,
different key, request substitution, a foreign device selector, missing or
changed activation, expiration and withdrawal. The same fixture also checks
the current response for an unregistered witness path.

The database owner can provision the [expected bootstrap association](local-trial-expected-bootstrap.md) separately. Witness v1 does not read it.

## Installed bootstrap evidence

The same POST accepts schema version 2 when Enrollment explicitly installs
the bootstrap-aware witness runtime. The original v1 request, response and
expiry behavior stay available. V1 alone cannot produce a bootstrap link.

V2 uses the seven existing fields and one closed `installedBootstrap` object.
The object has `serviceId`, `descriptorRevision`, `descriptorHash`,
`anchorHash` and `serviceAuthority`. The descriptor hash is the committed
floor's SHA-256 of the canonical signed payload. The anchor hash covers
canonical `id`, `spki`, `epoch` and `lastTransition`, including an empty
`lastTransition`. The service authority uses the ordinary installed
bootstrap projection. Hashes use unpadded base64url SHA-256.

The entire v2 body is canonical UTF-8 JSON, limited to 1024 bytes. Object keys
are lexicographic and there is no whitespace outside values. The existing
DPoP body claim signs the hash of those exact bytes. The method, URI, token,
current device key and session use the existing authenticated Enrollment
boundary. The successful HTTP 200 response has exactly `schemaVersion`
equal to 2, `witnessId` and `expiresAtMs`. The shared
[synthetic vector](../contracts/v1/local-trial-bootstrap-witness-v2.json)
covers the canonical hash and closed reply shape.

Only the restricted Enrollment role can request a fixed registry projection
for the current enrolled holder. The verifier uses the owner-approved
signed descriptor, anchor and exact floor and checks the issuer and Enrollment
origin. No trust material is taken from the device assertion. The witness
expires by the original device, account, baseline and signed descriptor
deadlines. PostgreSQL reconstructs the canonical body and v2 ID before it
retains the exact registry revision with the fresh witness. The current
holder and registry are checked again before responding. A retry returns
the first record while it is still valid. Replacing the approved registry
invalidates the old v2 proof immediately. The existing per-device capacity
rule can keep its slot occupied until the original witness expires, which
takes at most three minutes from the first request. After expiry a new
trial can request a fresh witness against the new registry.

## Enrollment startup

The database owner runs `upgrade-local-trial-admission` separately to install
the restricted functions and immutable link table. The operator aligns the
database epoch with the trusted deployment epoch through the existing
[epoch alignment command](support-status-authority.md#restores).

With `SYN443_LOCAL_TRIAL_WITNESS_EPOCH_FILE` unset or empty, the path returns
HTTP 404. To enable v1 and v2 together, set it to the absolute path of the
operator-managed epoch file, mounted read-only for Enrollment. The shared
epoch reader requires a regular file with canonical decimal content and
rejects group- or world-writable files. Startup aborts on invalid epoch input
or missing or excessive privileges. Every witness request still requires the
independent file and database epochs to agree. Startup only checks existing
privileges and does not run migrations or issue grants.

The assertion proves that the current enrolled key signed the installed-profile
claim and that the claim matches the approved registry. Physical installation,
the administrative admission entry point, CONFIG signing, delivery and VPN
execution have separate acceptance gates.

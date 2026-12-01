# CONFIG verification of an original reconnect request

The CONFIG proof helper reopens the original purpose-bound sealed Control API
receipt and verifies OIDC, fresh MFA and exact DPoP request bytes using the
existing configuration receipt verifier. It correlates the authenticated actor,
request ID, recipient, payload hash, original TTL, accepted time and the
immutable stored command before the publisher takes row locks.

The caller provides a transaction-bound live authority fence for the same
command, ciphertext hash, device binding, epoch and original grant
incarnation. The helper checks that original grant before and after signing,
uses the current CONFIG root, and takes the earliest applicable deadline.
The resulting approval has the independent reconnect CONFIG purpose.

The three hosted tests cover an original signed request, rebound and expired
proofs, and authority changes during signing. Worker selection and first
immutable approval storage require the restricted publisher repository. POLICY
issuance and enrolled delivery have their own authenticated paths.

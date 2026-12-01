# Serving status offers and receipts to devices

Trusted application initialization can install the SQL backend for the existing status endpoints. The API remains disabled by default. Installation uses the existing restricted enrollment connection, the configured POLICY roots and the external restore epoch. No separate SQL connection is used for an offer or result.

On every request the enrollment service verifies DPoP, the session token, the exact request bytes and current device binding. The backend keeps those locks and checks the device and account, exact session, original administrator's request grant, grant incarnation, floor and external epoch. Only the enrollment SQL role has execution rights on the scoped device projections. The status tables remain private.

A device can fetch one eligible pending offer. Its stored POLICY permit is verified before returning it. A result with an active VPN snapshot must match the current signed, confirmed publication. A declared inactive snapshot does not need a policy lookup.

The first result records the exact bytes, canonical digest and acceptance time with the state transition and audit in the same transaction. An exact retry under current authority returns the original receipt, even after its collection deadline. Another encoding of those bytes conflicts. The caller receives no response body containing an expired offer or receipt if authority runs out during commit. A potentially committed result can be reconciled through an exact retry after re-establishing authority.

The hosted device scenarios use real restricted-role DPoP transactions, original CONFIG admission and independent POLICY issuance before delivery. They also read the accepted snapshot through the scoped operator API. Enabled production startup and physical Xperia acceptance are separate checks.

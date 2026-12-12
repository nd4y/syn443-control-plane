# Independent verification of a projected trial approval

`NewLocalTrialPolicyReader` binds one admission ID to POLICY's own copy of the
CONFIG public verification keys. Its input ports provide independent current
authority and a transaction over the [first approval projection](local-trial-config-retention.md#optional-first-approval-projection).
The constructor accepts no CONFIG store, private key, candidate body, bearer
credential or externally supplied approval hash.

`ReadApproval` has a five-second budget, including the initial capture. Every
attempt must obtain live evidence of the original authenticated admission and
the acknowledged signed baseline. A policy-specific authority port must lock
the current enrollment, original grant incarnation, clock, bootstrap, security
epoch and revocation floors before reading custody and again before commit.
Both checks and the projection read use one transaction and one clock anchor.
The authority port must perform any network authentication before taking locks.

The store must validate the actual restricted caller and owner of each audit,
all links between the retained artifact, approval and projection, the original
preview and the hashes of the protected scope and ciphertext inside its trust
boundary. Only bounded metadata, audit links and one CONFIG compact cross the
port. The existing retention and approval counts cover their request and action.
Projection counts additionally select the original owner service.

The verifier reconstructs the trial and admission binding, checks all three
unique audits and matches the original approval deadline to the earlier of
preview expiry and trial expiry. It verifies the exact CONFIG compact with
`policy.VerifyLocalTrialApproval` before commit and after commit. A changed
first record, absent row, uncertain commit, canceled check or expired authority
returns no snapshot. A successful first observation pins evidence solely for
comparison on subsequent reads. Database immutability remains necessary across
reader instances.

The PostgreSQL tests use the projected CONFIG signer, a disposable owner
transaction and synthetic independent authority. They disable the producer's
private signing scalars and detach its compiler store before calling the reader.
Tests cover withdrawal during a read, changes to the original grant and floor,
damaged audit links and missing projections. These fixtures exercise the
verifier and do not establish production role isolation or live admission.

No migration, runtime installer, production authority provider, restricted
POLICY database login or endpoint is included. The returned snapshot omits
permit custody. A separate
[POLICY owner](local-trial-policy-custody.md) locks any existing first permit
and checks fresh authority in the same transaction before committing a new
record. The reader alone cannot issue a permit, publish a policy, start a
trial or restore a running VPN.

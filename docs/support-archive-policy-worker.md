# Restricted archive POLICY issuance

`SupportArchivePolicyIssuer` is an explicit operation over the existing
restricted publisher connection. The enrollment worker schedules it only with
an explicit archive epoch setting and the external CONFIG signer. `RunOnce`
processes at most one pending command in a five-second budget. A later pass does not select an already issued
command. This bounds the step and reply, not every possible database index scan.

The explicit owner prerequisite grants the existing
`syn443_identity_publisher` EXECUTE only on
`managed_support_archive_policy_candidate`,
`managed_support_archive_policy_fence` and
`managed_support_archive_policy_record`. It adds no table, ordinary table grant,
role account, owner connection or authority mutation. Existing immutable permit
storage and deferred consistency triggers remain in force.

The constructor validates the P-256 private scalar/public point, selected
POLICY root, every configured root and distinct CONFIG/POLICY key IDs and public
points, then copies the key and root maps. It receives CONFIG public roots, not
a CONFIG signer. The issuer code reads the first CONFIG compact and retained
original ciphertext digest/lineage; it never selects receipt bytes, invokes an
original OIDC verifier or calls AEAD Open. SQL requires that no original
encrypted proof remains. It deliberately does not reuse CONFIG's proof-reading
fence. Both services still use the existing publisher SQL role; this source
does not claim deployed process isolation or separate production key custody.

The fixed fence locks account, device, exact original archive ACL, durable epoch,
floors/incarnation, then command advisory/row, first CONFIG and any first permit.
It checks current holder/key/binding/epoch/floor, exact canonical command/input,
immutable original admission and deadlines. The exact CONFIG audit must bind
the first ciphertext digest to the first approval digest. Existing first permit
and POLICY audit are also checked under locks. Audit rows use shared row locks.

Go verifies the first CONFIG signature against those current original bounds,
then signs only if there is no first permit. Full CONFIG/POLICY verification
precedes the fixed record call. That call reuses the same fence and atomically
inserts the immutable first permit with the exact approvalHash-to-permitHash
audit. Silent audit drop/rewrite or deferred failure rolls back. Retries verify
and return the saved first bytes internally without a signer, new audit or TTL.
No CONFIG compact or operator proof becomes a device payload; the ordinary
worker result is only whether a new permit was recorded.

Before commit, SQL authority, exact bytes/audits, independent epoch and the
shortest original deadline are checked again. After durable commit, the issuer
uses a fresh bounded SQL transaction to reacquire the same current original
authority and check the exact first bytes and both audit links. A final
independent epoch/time check precedes success. A revoked/regranted original,
changed audit, expired deadline or unavailable check returns opaque unavailable
without a permit; the first committed record remains. A lost reply never
authorizes replacement or renewed issuance.

Eight named PostgreSQL roots cover the actual restricted Control -> CONFIG ->
POLICY chain, no decryption dependency, concurrent/exact retry with the signer
removed, missing CONFIG/remaining encrypted proof, pinned/distinct roots,
current authority/expiry, atomic audit failure, postcommit SQL regrant/audit
changes with an unchanged epoch, and restricted role/table access. The impossible
remaining-proof state is injected only by the disposable fixture owner, with
the proof-insert guard restored in the same transaction; production constraints
and runtime permissions are unchanged.

The Actions evidence gate requires every actual root and successful package
completion; source checks reject startup use and credential-proof access in
this issuer. Local checks are syntax/static/privacy only. Hosted Go/PostgreSQL,
explicit installation/activation, full lineage retention, device-session
delivery, foreground consent and live upload remain separate acceptance.

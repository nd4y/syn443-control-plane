# Short-lived local-trial admission proof

An enabled CONTROL admission stores the first successfully authenticated action
receipt in the same PostgreSQL transaction as the admission, required audits
and DPoP replay marker. The CONFIG layer encryption key seals the exact bytes
using the existing AEAD implementation with a distinct purpose and the immutable admission ID, receipt digest,
acceptance time and principal/MFA cutoff as associated data. The private
ciphertext table stores the first bytes until the original, potentially shorter
admission deadline. A fresh proof retry neither replaces nor extends custody.
Pre-existing admissions remain readable through their original fences where
applicable, but an admission without its first sealed proof cannot be adopted
by the new writer or reopened by CONFIG.

Only CONTROL may record the first proof. Its legacy record-only SQL function
remains available for older callers. It cannot add ciphertext later. The
publisher role may read ciphertext through one exact SQL function behind the
same current device, witness, preview, privilege, lineage and epoch fence.
That function rechecks its cutoff after the last row lock. Neither role has
direct access to the private table. The reopen operation releases SQL locks
before independently checking the original OIDC, MFA and DPoP receipt. It
checks the epoch and expiry again after authentication. The CONFIG evidence
reader then obtains the current restricted SQL projection and compares the
original receipt hash, actor, request, payload, witness, preview, epoch and
cutoffs. A changed session or grant during authentication denies the request.
The reader returns private metadata only. CONFIG still needs the independent
signed baseline and the final authority fence in its signing transaction.

The owner may invoke `local-trial-admission-proof-purge --batch 64`. The command
uses the database clock and locks only expired ciphertext rows. It preserves
first admission lineage, replay barriers and audits. Logical access expires
even if the purge job is delayed. Before enabling admission, configure
owner-only scheduling and backup retention appropriate for short-lived
ciphertexts. Deleting the live row does not rewrite existing backups or WAL.
The explicit owner migration is reusable and ordinary startup installs no
admission handler, timer, CONFIG authority or trial executor.

One ordinary and four real PostgreSQL cases are mandatory in GitHub Actions.
They cover AEAD metadata/tamper substitution, first proof preservation and
restricted reopen, atomic rollback, expiry/read-lock timing, and owner purge.

GitHub Actions also requires the exact-proof comparison and a PostgreSQL
regression that advances the device session during OIDC verification and
confirms the original admission stays unchanged.

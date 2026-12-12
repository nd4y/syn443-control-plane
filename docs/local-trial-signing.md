# Isolated local-trial CONFIG approval and POLICY issuance

This source stage extends the [CONFIG compilation owner](local-trial-config-approval.md)
with a distinct internal signature and an uninstalled POLICY owner. It does not
install authority/retention providers, production SQL, startup, delivery, an
Android endpoint or a native runner. EDIT-03/EDIT-11 remain partial, AC31 planned.

## Exact signed purposes

CONFIG approval uses ES256 `typ=syn443-local-trial-approval+jws`, audience
`syn443-local-trial-publisher` and scope `configuration.local-trial.v1`. Its eight
closed fields are schemaVersion, audience, scope, trialHash, admissionHash,
artifactHash, approvedAtMs and expiresAtMs. TrialHash covers the complete existing
canonical Trial. ArtifactHash is SHA256/base64url of the exact retained private
CONFIG plaintext; it is an integrity commitment, never standalone authority.
AdmissionHash covers a deterministic server-only JSON object with domain
`local-trial-admission/v1`, admissionId, actor, action, previewId/previewHash,
owner, grantHash, capabilitiesHash, grantIncarnation, trialHash, the original
trial and baseline authority cutoffs, and approvalUntilMs. Candidate content
remains exact-byte lower-hex SHA256 through the unchanged Trial contract.

The signed expiry is exactly the original minimum of preview expiry and trial
cutoff. Approval cannot renew any time or substitute a later original grant.
The complete current own-device/key/service/epoch/floor/baseline binding still
has to pass: trial authority strictly past trialUntil, independently ordinary
baseline authority/offline validity strictly past restoreUntil. Trusted intervals
and equality at the exclusive deadline are checked at every cryptographic phase.

POLICY verifies that CONFIG compact and independently current protected binding,
then signs the existing `syn443-local-trial+jws` / `syn443-local-trial` permit.
The Android schema, vectors, claims and fixed trial/restore deadlines do not
change. CONFIG/POLICY trust sets must have distinct key IDs and public points;
owned constructors copy roots and private scalar, validate P-256 and cap each
root set at eight. Ordinary configure/release, preview and LOG-07 purposes are
rejected. Signing reuses the canonical JWS primitive with local-trial's own
2048-byte document / 4096-byte compact limits. The shared valid trial permit is
larger than LOG-07's 1024-byte document bound.

## Actual CONFIG path and separate POLICY owner

`NewLocalTrialConfigSigner` wraps the actual compiler owner. A private optional
hook runs only after reopened retained plaintext matches complete compiler
output, inside existing source and current-authority transaction fences. The old
unsigned `Approve` path supplies no hook and is unchanged. No signer accepts its
public unsigned result. The hook loads the first approval, signs only if absent,
and requires its atomic first compact plus unique exact audit. The owner port
uses the supplied SQL transaction and may not commit separately. A fresh
post-commit authority transaction rereads exactly the same compact and audit.

`LocalTrialPolicyIssuer` receives only an independently authenticated typed
snapshot and first-record/audit port. It has no CONFIG opener, ciphertext,
candidate bytes, original requester credentials or production database handle.
`Current` must check original trial receipt, enrollment, grant incarnation,
epoch/floor, acknowledged signed baseline and exact first approval audit.
`CommitFirst` must acquire those same fences and actual restricted runtime role
in one bounded transaction, compare the expected snapshot, and retain/read back
one permit and one exact issue audit. This is an explicit trusted-owner contract,
not an implemented SQL privilege boundary or a replacement for authentication.

Audit metadata is checked against the exact admission/actor/device/action by the
owner. The component additionally requires count one, artifact-to-approval or
approval-to-permit digest links and exact raw compact hashes. Partial, absent or
substituted records fail closed. Existing compacts are cryptographically checked
against fresh authority without signing again; retry returns identical bytes and
timestamps. Post-commit authority/custody changes or unknown commit return
unavailable even if a first record became durable. A bounded explicit retry can
recover only that original record, while its original authority remains current.
CONFIG operations retain the 15-second bound; POLICY uses five seconds, both
advancing the trusted owner clock with local monotonic elapsed time.

## Mandatory hosted evidence and remaining boundaries

The additive gate requires 17 ordinary roots (four approval model, five crypto,
five POLICY owner and three [POLICY reader](local-trial-policy-reader.md)) and
seven PostgreSQL roots (four CONFIG signer and three reader). The reader
and signer share a package. Its single package pass requires every root in
both source files. The two pure crypto files each
require at least 90 percent statement coverage. All prior contract/CONFIG gates,
race runs, role assertions and privacy checks remain mandatory. Six Python
checker tests reject missing, duplicate, foreign, skipped/failed, reordered and
unbound evidence, missing coverage, weakened invocations or an installed caller.

The PostgreSQL roots run the real existing CONFIG preview/compiler/restricted
publisher and disposable same-transaction artifact/approval/audit tables. They
join its actual signed result to the POLICY component using an explicit in-memory
custody stand-in, check atomic rollback, lost-response retry, audit substitution
and unchanged ordinary publications/activation. Both owners' no-resign cases
invalidate the private scalar after the first successful record and require the
same compact. This proves the source path's intended retry behavior only after
the actual hosted tests pass; no local Go/PostgreSQL execution is claimed.

The [authenticated CONFIG authority](local-trial-config-approval.md#authenticated-config-authority)
checks the exact MFA/DPoP receipt, installed bootstrap and current acknowledged
baseline on a scoped admission. Its installation remains a deployment step.
Production retention/audit grants, POLICY current-authority owner, trusted clock
installation, delivery, explicit Android consent, single-use execution, candidate
management-path checks and native rollback are separate unimplemented boundaries.
A signature authenticates this scoped assertion; it does not establish those
missing providers or prove that a local experiment ran or restored connectivity.

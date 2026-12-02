# Closed local-trial contract v1

This EDIT-03/EDIT-11 source slice supplies only closed data validation and
verification of a distinct signed shape. It adds no issuer/API, key storage,
CONFIG approval, publication, database, Android command, native execution,
local confirmation, one-shot journal, restoration or deployment. AC31 remains
open. A successful model/signature check cannot start or restore a VPN.

`contracts/v1/local-trial.schema.json` and its byte-locked synthetic vectors are
the wire reference. The two document types are an immutable `trial` and
`permit` claims containing that exact trial. Both reject missing, null,
duplicate, unknown and wrongly typed fields. Integers use the existing safe
0..9007199254740991 domain; timestamps and baseline revisions are positive.
Documents are at most2048 UTF-8 bytes, compact signatures4096 bytes and exact
compiled candidate bytes262144 bytes. These caps are specific to this contract.

## Purpose and immutable scope

The only action/scope is `configuration.local-trial.v1`; the only completion is
`restore_baseline`. ES256 signatures require exact
`typ=syn443-local-trial+jws`, audience `syn443-local-trial`, canonical header
and claims, an existing trusted P-256 root and a matching key ID. No ordinary
`syn443-policy+jws`, configuration preview, support status/reconnect, unsigned
draft, UI flag or permit for a different action can substitute. Every supplied
root is checked for a valid identifier, curve and point; an orphan, foreign,
malformed or mismatched key fails closed. At most8 current roots are accepted.
No signing function is added by this slice; tests generate private synthetic
roots in RAM only.

The trial binds one exact own device/key, service authority, opaque current
local-test authorization binding, security epoch/revocation floor, baseline
signed policy revision/envelope/content hashes, original immutable scoped
proposal hash and exact server-compiled candidate content hash. The baseline
revision cannot be below the revocation floor. It is a **policy** revision,
independent of a configuration/draft revision. There is no recipient list,
arbitrary command, remote text, URL, script, publication option or Keep action.

Hash domains preserve existing formats:

| Field | Representation and input |
| --- | --- |
| `baselineContentHash`, `candidateContentHash` | Lowercase64-hex SHA-256 of exact original engine UTF-8 bytes, as in the ordinary policy/compiler |
| `baselineEnvelopeHash` | Canonical43-character base64url SHA-256 of exact compact baseline envelope bytes |
| `proposalHash` | Canonical43-character base64url SHA-256 of exact immutable scoped proposal bytes, distinct from a preview draft hash |
| `trialHash` | Canonical43-character base64url SHA-256 of the complete closed trial JSON: recursive ASCII key order, integral decimal numbers, no whitespace/newline |
| Other digest fields | Existing canonical32-byte base64url binding/subject format |

`MatchCompiledCandidate` compares bounded UTF-8 bytes to the signed hash only.
It takes no ownership and does not compile or validate an engine configuration.
The future trusted compiler must provide the bytes and validate all source,
inheritance, credential, recipient and capability permissions independently.

## Fixed timing and independent authority

All three trial times are signed absolute milliseconds. `trialUntilMs` minus
`createdAtMs` is a whole30..120 seconds. `restoreUntilMs` minus `trialUntilMs`
is a whole10..120 seconds. The total is at most240 seconds. Issuance may consume
that original window; `issuedAtMs` is at/after creation and strictly before
trial expiry. No verification, retry, refresh or caller timestamp recalculates
either cutoff. A late response never promises a new full test duration.

The caller supplies `CurrentBinding` and conservative `Window` separately from
wire data. They have no JSON fields and cannot be populated by decoding a
request. The complete window must have positive safe bounds in order, its lower
bound at/after signature issuance and its upper bound strictly before
`trialUntilMs`. Both current grant and baseline not-before times must cover
creation and the window's lower bound. Current local-test authority must end
strictly after trial expiry. Independently verified ordinary baseline offline
lease and current device/account authority must both end strictly after the
fixed restoration cutoff. Equality at any exclusive end fails closed.

The caller must obtain these values from the current exact authenticated own
device/key, original administrative grant and verified still-authorized
baseline. A historical installed config or last-good metadata is insufficient.
The signature only authenticates these data; it does not prove caller-supplied
currentness, an active/last-good native owner, consent, single use or a future
effect. Those must remain fenced and revalidated by the eventual controller.
Restoration time is a reserve, never permission to run the candidate after
trial expiry or to restore an expired/revoked/floor-excluded baseline. Stop,
logout, revocation and a newer policy must win. The future runtime must retain
these original cutoffs and abandon a trial after process/boot recovery.

The ordinary policy schema, configuration revisions, assignment journal,
activation receipts and signing/verification behavior remain unchanged. A local
trial cannot be promoted by passing it to ordinary policy verification.

## Mandatory synthetic evidence and remaining work

The separate [CONFIG owner component](local-trial-config-approval.md) recompiles
an existing exact preview and retains the first encrypted candidate behind
explicit, default-uninstalled current-authority and storage capabilities. Its
unsigned metadata is not this signed permit and adds no device execution path.

Six `internal/localtrial` and four verification-only `internal/policy` roots run
in the existing race-enabled Actions core job. The additional gate requires
exact run/pass/package completion, source inventories and at least90% statement
coverage independently for both new production files. Five Python meta-tests
reject missing/foreign/duplicate/reordered/failed/skipped outcomes, changed
source/lock/schema/hash domains and absent/low/duplicate coverage. All previous
gates remain. The shared corpus contains36 schema/model cases; real test roots
sign those synthetic claims with temporary P-256 keys and check wrong purpose,
scope, root/subject, byte/hash substitution, expiry and both trusted bounds.

Local Python/static checks do not prove Go compilation or execution. The exact
GitHub Actions run remains required. Issuance/API, owner-only storage, real
local test permission/MFA and source grants, candidate-specific management-path
proof, separate encrypted trial journal, controller/native handoff, rollback,
privacy diagnostics and Android/device acceptance are future slices. This
contract alone does not implement EDIT-03/11 or close M3/AC31.

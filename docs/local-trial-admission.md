# Local trial admission boundary

This source adds an opt-in, two-party admission record. It does not deliver a
candidate, approve CONFIG/POLICY issuance, start a trial, change a VPN or prove
foreground possession. The normal default remains disabled. Installation and
runtime wiring are separate operator decisions. This change leaves the pilot
configuration unchanged.

Control can [declare a confirmation step after review](local-trial-signing.md#discovering-the-mobile-check)
only when explicitly configured. The existing `checkOnly` response never
enables launch. The separate `confirmAfterReview` descriptor carries no
admission, authorization or candidate bytes. Both admission legs below
remain mandatory. The descriptors specify the
[version 2 bootstrap witness](local-trial-device-witness.md#installed-bootstrap-evidence).
Discovery reads no witness. The original seven-field witness alone cannot
establish that binding for admission.

The explicit owner command `upgrade-local-trial-admission` installs the existing
trial ACL-incarnation source and two new immutable sidecars in one protected
upgrade transaction. The existing owner advisory lock, recognized database
checks and rollback apply. It creates no administrative ACL. Enrollment and
Control retain their existing restricted LOGINs and no raw sidecar privileges.

## Closed two-leg protocol

1. The user reviews an existing server-signed configuration preview for one
   device. An administrative intent is SHA-256/base64url over canonical UTF-8
   JSON with exactly `domain`, `origin`, `actor`, `action`, `requestId`, `trialId`,
   `previewId`, `previewHash`. The domain is `syn443.local-trial-intent/v1`, action
   is `configuration.local-trial.v1`, origin is the fixed HTTPS Control origin,
   and actor is the existing hash of the authenticated admin issuer and subject.
   Canonical object keys are sorted, with no whitespace. All referenced hashes
   are canonical SHA-256/base64url. Witness ID is excluded to avoid circularity.
2. Explicit `API.InstallLocalTrialWitness` enables only
   `POST /v1/device/local-trial/witness` on the existing enrollment handler.
   Its JSON body has exactly the seven fields from the prior device witness:
   `schemaVersion`, `trialId`, `targetDevice`, `adminIntentHash`,
   `baselinePolicyRevision`, `baselineEnvelopeHash`,
   `baselineActivationGeneration`. Body limit is 1024 bytes; no URL, timeout,
   consent boolean or executable argument exists. Exact method/URI/body DPoP,
   current enrolled session and a verified signed, acknowledged baseline are
   required. The existing request pool/rate remains unchanged. The reply has
   exactly `schemaVersion`, `witnessId`, `expiresAtMs` and `no-store`.
3. The fixed Control action's canonical envelope is at most 2048 bytes; its
   closed 1024-byte payload has exactly `schemaVersion`, `trialId`, `previewId`,
   `previewHash`, `witnessId`. It has no caller-selected target. Current OIDC,
   exact DPoP and fresh MFA are independently verified. A distinct exact-device
   `configuration.local-trial.v1` ACL is mandatory; wildcard preview/publish
   authority is insufficient. The trusted CONFIG public key verifies the first
   immutable preview ticket and its single recipient against the device witness.
   A reply contains only `schemaVersion`, `admissionId`, `expiresAtMs`.

Both classifiers use `DecodeAdmissionEnvelope`; duplicate/unknown/case-alias
keys, alternate encoding, wrong action or version cannot change replay ownership.
The one canonical action delegates proof consumption to its own transaction;
all previous catalog actions preserve their existing replay path. A missing
opt-in refuses the canonical action without creating a proof or admission.

The dual proof binds an authenticated admin subject's exact intent to possession
of this enrolled device's key. The admin actor and enrolled owner remain distinct
fields and may belong to different realms. It does not infer that equal subject
strings identify the same person, or establish organizational ownership policy.
Physical foreground confirmation and explicit native user review remain Android
requirements. A server witness is not proof of those UI conditions.

## Atomic authority and custody

Each leg uses one mutation transaction and a separate post-commit read fence.
Lock ordering is account, device, device session, exact admin ACL/incarnation
when applicable, shared authority epoch/floors and current activation, immutable
preview, per-device advisory and first record. Read locators are not authority.
Device session generation zero is valid; every later comparison is exact.
The SQL time derives from one trusted after-BEGIN anchor plus bounded,
nonnegative transaction elapsed time, including SQL dispatch and row waits.
Original account/session/policy/MFA/ACL/preview deadlines can only shorten a
usable reply window. Neither successful retry nor uncertain commit extends it.

The witness preserves its exact body hash, intent, holder, session generation,
signed baseline revision/envelope/content/activation generation, and the first
deadline (at most three minutes). The independent deployment authority epoch
and account/device incarnation floors are separate from the signed baseline's
policy epoch and policy revocation floor. No equality between unrelated epoch
domains is inferred. Fresh external head checks surround both transaction legs.

One currently usable pending witness is allowed per device. Exact established
retries bypass the capacity count but retain first metadata. Changed session,
baseline, external epoch or account/device floor cannot revive old authority.
The admission consumes a witness once, binds the original trial ACL incarnation,
and retains exact actor/request/body/preview references. Revoke and regrant cannot
adopt an existing admission. A required audit failure rolls back proof consumption
and all sidecar writes. Later reads require the exact original audit lineage.

The only runtime SQL grants are witness record/fence to `syn443_identity_api`
and admission record/fence to `syn443_control_api`. Helpers and sidecars remain
owner-private. SQL inputs originate from the verified Go boundary; the definer
does not independently authenticate an OIDC token or cryptographic DPoP proof.
No raw token, compact DPoP, candidate, CONFIG artifact or signing key is retained
in the sidecars, logs or response. Reply writers require a usable deadline; a
late commit or unavailable writer yields an opaque unavailable response while
the first record remains available to an exact, freshly authenticated retry.

The [original lineage extension](local-trial-admission-lineage.md) records only
the first authenticated receipt digest and original accepted/principal times,
bound to a separate mandatory audit in that transaction. It never replaces them
on a new DPoP proof. Historical rows without this lineage remain unbound and are
denied by replay/readback; installation does not backfill a guessed proof.

## Remaining release dependencies

This record is not `LocalTrialConfigAuthority`. A later reviewed provider must
revalidate actual own-device admission provenance and current preview dependencies,
base revision/hash and capabilities inside the CONFIG transaction. Existing
CONFIG/POLICY first-record/signature custody and candidate delivery remain
unconnected. Merely possessing an admission reference/hash cannot authorize them.

Expired entries become unusable and free the pending slot. The separate
[owner-only compaction](local-trial-admission-compaction.md) preserves permanent
identity tombstones and first audits while removing eligible expired sidecars.
There is no runtime DELETE grant, background task or automatic retention default.
Hosted compaction acceptance, explicit installation, permanent-tombstone quotas
and separate CONFIG ciphertext cleanup remain release dependencies.
Source fixtures use disposable databases and synthetic keys only; actual hosted
outcomes, deployment and physical Android acceptance are separate evidence.

The mandatory gate `tools/check_local_trial_admission.py` requires 23 ordinary
and 41 PostgreSQL tests, including the Control and Enrollment startup checks.
The Control cases require a strict boolean launch flag and verify the
declaration only after both preparation clients are installed. The original
admission cases cover actual Enrollment and catalog HTTP calls,
fresh generation-zero sessions, immutable retry, atomic audit/replay rollback,
ambiguous action rejection, scope/MFA/regrant/epoch/expiry denial, concurrent
pending capacity, opaque late replies, exact role grants and repeatable owner
installation. Local source checks do not substitute for these hosted runs.

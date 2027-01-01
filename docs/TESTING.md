# Testing and release gates

## Lost-device revocation

Actions requires three named Go tests for the request, console and receipt
boundaries. Five PostgreSQL cases cover exact authorization and review,
session withdrawal, concurrent and repeated requests, role separation and
expiry while a session write is blocked. The owner upgrade test checks the first and
repeated migration. Six additional browser cases cover explicit mobile
confirmation, expired or changed targets, cancellation on navigation,
MFA and denial, uncertain replies and late writes. Fixtures use synthetic
devices and local broker rows. No external account or registered phone
is revoked during these tests.

See [registration revocation](device-runtime-observations.md#block-a-lost-device)
for access requirements and the limits of the confirmation.

## Replace an assigned device profile

Require the phone-sized publication tests in the browser evidence. Save a
personal plan and stage one replacement across both references owned by
the target device. Compare the entire proposed layer document with the
expected change. Record the six authorized reads and require zero new
server writes. Exercise incomplete dependencies, a missing or inherited
field, a different owner, stale revisions, source validity, quota, network
mode, revoked access, unsaved edits and a delayed response after leaving.
Inspect the synthetic 320-pixel preview in `profile.png`.

## Device filters and rollback receipts

Required phone-sized Playwright cases combine favorites with the application
filter, search and pagination. They check focus when the last visible row
expires or a favorite is removed, and clear both controls on access loss.
Time changes, page restoration and old replies without a deadline cannot
promote an archived observation. The suite compares a rollback to a prior
policy with a rollback to no active policy. A separate case rejects inconsistent
active revisions in both the catalog and the card before any publication.
A fourth synthetic preview shows both active filters at 320 by 740 pixels
with keyboard focus on the favorite control. The narrow card preview checks
the VPN state independently of the most recent policy activation.

## DNS bootstrap and adaptive routing

Before publication, both the network compiler and the independent issued
document verifier reject DNS paths that need an adaptive group to start.
The phone needs its resolvers before it can verify a group. This applies to
literal resolvers, unused resolvers, selector alternatives and separate XHTTP
download paths. An independent resolver keeps its requested detour. The
compiler never silently routes it directly.

The core evidence requires every positive and negative DNS case under
`TestAdaptiveDNSRejectsManagedBootstrapAcrossRoutesAndIssue` and
`TestAdaptiveDNSChecksSeparateXHTTPDownload`. The latter exercises an emitted
graph. It does not expand the supported subscription format. A compiled
policy is only one part of acceptance. The device still needs end-to-end
checks for overlay name resolution, route selection and network changes.

## Private probe destinations in publication review

The core suite requires 27 outcomes for activation, URLTest and all eight
route check methods. Controls include a private IP in a URL path, an expected
IP that is not the destination and an override that removes a group probe.
The session tests compare complete response bodies with and without the new
field, reject stale input and require the control scope.

The browser tests reverse the order of the recipients, associate each warning
with its device and reject missing or malformed indicators. The last retry
after a failed review must reuse the original preview without publishing or
creating a second draft. This suite uses synthetic inputs only.

## Internal routes in publication review

The core suite requires 16 package-bound outcomes for the internal route
indicator. They cover adaptive and fixed routing, inheritance, a recipient
override, stale hashes, the old projection, the new projection and session
checks. The browser suite verifies a user with two devices and rejects a
recipient owned by another user. Reversing the device order must not move
the warning. Missing flags block publication and a fresh review can retry.

## Network plan contract

The core report must contain all 81 outcomes of the full-plan contract test.
The test validates the raw first-device examples and their Go round trips
against the OpenAPI schema and the actual policy compiler. It also checks
the adaptive fallback, home verification, permitted manual modes and both
valid and invalid private resolvers across the six network transports. They
include rules that select only query types, empty selectors, reserved DNS
names, invalid addresses and an unconditional routing rule.
Empty and repeated host conditions fail. A leading dot on a suffix is
separate from its 253-character limit. Tests also cover a direct graph
with omitted maps, explicit nulls, invalid collection types and attempts to
supply an empty or null detour for a direct NetBird node.
Missing cases and outcomes from a different package fail the evidence check.

## Numeric DNS through NetBird selectors

An explicit domain on a DNS rule needs private coverage if any selection
can reach the mesh. To prove that coverage, every leaf in its resolver
path must lead to the same NetBird exit. A numeric server behind a
one-member alias qualifies. A mixed selector can choose a physical exit,
even if it starts on the mesh. Native SDK DNS still requires a direct
reference to the NetBird outbound.

The core gate checks 155 outcomes for this distinction. Source compilation,
static issuance and adaptive validation must agree. Cases include query-type
limits, a public HTTPS exception before the private zone, an independent
control, default resolvers, hostname bootstrap and nested alternatives.
Accepted static engine bytes must remain identical. These checks cover
resolver selection. They do not prove numeric application traffic after
the response or a real device handover.

A legacy direct wrapper inherits the capabilities of its carrier. It can
put a route on the mesh, but cannot own a DNS assignment. A proxy carried
by the same peer still has a separate exit. Issuance rejects duplicate
members, conflicting defaults and a tag made entirely of whitespace even
when it belongs to a different outbound. A malformed unrelated tag would
otherwise prevent the client from associating the valid DNS server with
its owner. Positive controls keep the accepted policy bytes unchanged.

Group review follows each effective DNS path, including aliases, intermediate
hops and a possible mesh branch in a mixed group. The API test keeps the same
overlay on two devices and overrides only the resolver outbound on one. It
rejects a stale preview and checks that no private address is in either reply.
Static issuance covers UDP, TCP, TLS, HTTPS, QUIC and HTTP/3. It rejects
untrusted TLS options and unexpected bootstrap paths before publication.

## Managed NetBird recovery

The enrollment release gate requires the actual SQL roles and a TLS provider
fixture for account failure and retry, withdrawal, request expiry, lease
replacement during the account read and an ambiguous creation response.
It also requires renewal after queued, issued, wrapped and delivered stages,
including late reads and abandonment with the original operation. A successful
renewal leaves one current reference and never overwrites an earlier grant.

The device card suite checks active and revoked access separately. Playwright
covers the six peer summaries on narrow and desktop screens, clearing the old
result after a device switch and distinguishing registration from live traffic.
The PostgreSQL status test includes pending enrollment on an active device
despite an earlier confirmed removal. Pending operations on a revoked device
can also predate registration. A linked inventory 403 ends the session and
clears that login target. Playwright checks explicit status lookup by ID
after signing back in, and preserves the original card across a 401.

## NetBird fallback in the device card

The policy tests use the signing path's TCP exit check and verify that
the projection exposes only the fallback tag. The enrollment test binds
that projection to the publication revision and envelope digest in
PostgreSQL. Three required browser cases exercise the ordered fallback,
selector choices and contradictory or incomplete graphs on a phone-sized
screen. A configured fallback does not establish a running connection.

## UDP checks in issued URLTest groups

An explicit `udp_url` requests a DNS A question through the selected path.
The destination is a literal IPv4 or bracketed IPv6 resolver address with
an optional port and an optional `name` question. An absent or empty field
disables this probe. When enabled, it requires a usable UDP member and
every member scheduled to receive it must support the destination family.
URLTest always runs its HTTP check over TCP, including when `udp_url` is
absent or empty. Every selectable exit must carry TCP, including SOCKS
exits behind direct aliases or selectors. Unrelated UDP-only exits remain valid.
An already assembled static URLTest without active DNS probes or explicit
route checks can use up to 63 distinct members within Android's 64-node graph.
The compiler, selectors, active DNS probes and explicit check plans retain
their 16-member limit.
HTTP CONNECT can carry a VLESS stream even though it cannot carry the DNS
datagram as a standalone exit.

The enrollment tests exercise issued configuration, preparation, signing
and verification. Invalid inputs must leave the earlier assignment intact
and must still fail signing with a recomputed content digest. IPv4-only
overlay checks use a synthetic configuration. Actual DNS delivery through
the native engine is tested in the Android repository.

## Provider and subscription acceptance

The [pull request](https://github.com/nd4y/syn443-control-plane/actions/runs/50818532433)
and [main](https://github.com/nd4y/syn443-control-plane/actions/runs/50822168547)
reports for the same source tree each contain a run and a pass for all
57 selected tests and subtests. These results cover a read-only adapter
and synthetic assignments.

- SUB-06. The [Go tests](https://github.com/nd4y/syn443-control-plane/actions/runs/50822168547/job/156847896461) compare the exact output of full
  sing-box, Xray and Mihomo imports with a standalone profile. Source-level
  routing and DNS have no authority. A forbidden control inside a profile
  rejects the entire input. The importer cannot approve route changes.
- EXT-03. The worker checks the capability set, the authorized source,
  the assigned user and the full-read checkpoint. Test cases include
  wrong IDs, changed revisions, a missing adapter and ambiguous failures.
  The [PostgreSQL tests](https://github.com/nd4y/syn443-control-plane/actions/runs/50822168547/job/156847896508) verify the two-request read
  and the revisions saved on success. Credential failure cannot revoke
  a user's assignment.
- EXT-05. Two Remnawave records and two disabled panel types share a
  synthetic catalog. Tests verify the assignment and credential boundaries
  after switching instances. Type or version substitution is rejected.

EXT-06 and EXT-10 defer running a second panel and implementing any new
adapter. These results do not certify a live provider or a deployed release.

### Source retirement (SUB-12, partial)

The [source editor](control-catalog.md#replacing-a-subscription-profile-in-use)
has separate checks for dependency visibility, local replacement and disablement.

- `TestSQLSourceReadBoundsDependencyPreviewToAuthorizedSource` checks the
  source read grant, 5,000 distinct IDs, repeated layer references, an empty
  result and rejection of a 5,001st distinct ID without a partial response.
- `TestSQLPublishedReferencesProtectSourceUntilRouteReplacement` follows a
  published chain through replacement and candidate approval. It checks a
  shared profile on two devices, independent catalog references, incomplete
  indexing and omission of recipient and layer identifiers.
- Static and adaptive origin tests cover split field ownership, repeated
  aliases, swapped recipients and layer revision mismatches.
  `TestSQLRecoversLegacyConfigurationReferencesWithoutRenewal` also exercises
  origin recovery on a previously indexed device without changing approval.
- `TestSQLProfileOriginAccessIsLimitedToPublisher` checks unexpected API
  column reads, publisher updates and missing index privileges. The SQL
  publication test injects an error on origin insertion and checks that no
  partial indexes, approvals or assignments survive. The owner upgrade test
  checks rollback and a second application of the schema.
- `TestSQLResourceBindingBelongsToItsSourceOwner` covers stopping a bound
  source after its panel stops, including expiry, revision conflicts, replay,
  job cancellation, missing grants, credential changes and attempted renewal.
  `TestSQLWithdrawFetchCredentialWithoutRenewingSource` covers server and
  device fetch credentials.
- `web-tests/source-review.spec.js` uses 320 px and 390 px viewports and a
  fixed clock. The replacement cases compare the entire draft, check the exact
  read sequence and reject unsolicited writes. They cover changed drafts,
  incomplete dependencies, stale profile IDs and revisions, expiry boundaries,
  delayed replies, obsolete clicks and loss of access.
- `web-tests/control.spec.js` checks that disabling a source requires explicit
  confirmation even with zero known dependencies. The credential removal
  request must omit the abandoned replacement value.

These cases use synthetic data. CI results for this change, deployed behavior
and the Android user's expiry message require separate evidence.

### Source profile identity

For SUB-07, the [pull request](https://github.com/nd4y/syn443-control-plane/actions/runs/50849790837)
and [main](https://github.com/nd4y/syn443-control-plane/actions/runs/50853831679)
ran the same tree. The source tests cover three distinct effects.

- Distinct sources, private salts and changed credentials yield distinct IDs.
  Equal upstream IDs on separate resources retain separate assignments.
- `TestSQLPublishedReferencesSurviveProfileRenameAndReorder` renews a
  device policy from one approved graph. The feed reverses and renames both
  hops. The two references survive, the signed engine bytes are identical
  and the entry still precedes the exit.
- `TestSQLDuplicateProfileReasonReachesJobAndHistory` imports one working
  profile through the HTTP handler, then two names for the same endpoint.
  Both job endpoints report ambiguity and the working snapshot survives.
  Two mobile browser cases check the nested receipt and the history label.
  A stale or substituted response cannot be displayed for the current job.

These tests use isolated databases and browser fixtures. They do not change
an operator's live subscriptions.

[Trust boundaries](trust-boundaries.md) lists the required security outcomes for
both race-test streams and the remaining release checks.

The web DNS copy checks the BFF allowlist and complete request size in
`internal/chatweb/control_test.go`. Eight mandatory Playwright outcomes in
`web-tests/control-promotion.spec.js` cover the UTF-8 byte boundary and
repeat preparation after expiry using the same browser and fixture clock.
`web-tests/control-layer.spec.js` checks short, one-hour, longer, expired
and first-assignment draft deadlines. The web evidence gate checks both
destination kinds, explicit preview and publication, an exact lost-response
retry, missing capability, invalid or expired reviews, selection changes,
navigation, access denial and conflicts. The fixture supplies synthetic
phone drafts and advisory replies. The SQL, MFA and DPoP boundaries remain
covered by the independent server tests below. Actual phone acceptance is
separate.

Guarded scalar draft creation adds four ordinary provisioning roots, two closed
contract roots, five actual API-role PostgreSQL provisioning roots and one catalog
HTTP proof/replay root. Run the existing ordinary/race and restricted PostgreSQL
suites on the exact source. New group/template positives save/read an ordinary
private snapshot and use the existing signed preview and publication. Negatives
cover source edits, changed cohort, proposal/review tampering and permissions/MFA
without destination/receipt effects. Actual SQL row waits prove same-transaction
source checking and shared publisher locking. Lost-response replay and operation
reconciliation retain the original copied snapshot after a source edit. No new
SQL grant, production policy, Android workflow or device acceptance is supplied.

The bounded scalar promotion preparation adds five ordinary provisioning roots,
two closed contract roots, nine actual API-role PostgreSQL provisioning roots
and one catalog HTTP proof/replay root. Run both ordinary/race Go suites and the
existing restricted PostgreSQL suites on the exact source. Positive cases use
ordinary draft, signed preview and independent group/template publication.
Negative cases preserve hidden recipients, source row freshness, publisher lock
ordering, original draft expiry, approval horizons, overrides and complete cohort
CAS. These tests supply no Android workflow or full AC28 acceptance.

The detector-marked recovery hint extends the three real PostgreSQL policy
delivery roots for detector, XMUX and combined markings. They require the
exact single `18/15` header on verified marked 200/409 responses, its absence
on classic/XMUX-only or invalid-auth/method/signature outcomes, and unchanged
body, validators, trusted date and publication. The additional mandatory
`TestSQLCellularRecoveryHintRequiresCurrentVerifiedPublication` checks pending
and unrelated reauthentication denials and exact signed expiry. These hosted
route tests do not approve capabilities, deploy the API or activate a client.

The [dedicated baseline startup](local-trial-baseline.md#dedicated-owner-startup)
adds eight exact executable-package roots through the existing baseline checker
(`--stage startup`). Synthetic private files and ephemeral mTLS listeners cover
purpose/pin isolation, dual-opt-in denial, bounded startup, owned cleanup and
clock expiry. The previous route startup and baseline verification/SQL gates
remain mandatory. These source tests require hosted execution; no listener or
deployment is enabled by this change.

The [Enrollment-owned local-trial baseline verifier](local-trial-baseline.md)
adds five ordinary and four restricted PostgreSQL roots, required by
`tools/check_local_trial_baseline.py`. This is separate from final CONFIG
`LockExact`, a deployed baseline channel and actual runtime trial/restore.

The [local-trial admission boundary](local-trial-admission.md) is disabled by
default. Across admission, witness, lineage and startup,
`tools/check_local_trial_admission.py` requires 23 ordinary and 41 PostgreSQL
tests. The original three ordinary and twelve PostgreSQL tests include
restricted Enrollment and catalog HTTP fixtures for the one-use own-device
and admin join, atomic audit and replay. CONFIG authority, candidate delivery
and native trial execution require separate evidence.

The [original admission lineage](local-trial-admission-lineage.md) adds two
ordinary and seven real-role PostgreSQL roots to that same mandatory exact gate.
They preserve original timing/receipt hashes on fresh-proof retries, reject
historical unbound rows, and require audit rollback, dispatch-clock boundaries,
private role limits and compaction lineage.

The [sealed original admission proof](local-trial-admission-proof.md) adds one
ordinary and four PostgreSQL roots to the admission gate. They verify the
purpose-bound AEAD, real OIDC and DPoP reopen, atomic first retention,
post-lock expiry and bounded owner purge. CONFIG still needs current signed
baseline verification and an authority fence before trial delivery.

The [current CONFIG admission metadata](local-trial-config-admission-metadata.md)
adds three ordinary and seven PostgreSQL roots to the same mandatory admission gate.
It returns no ciphertext and installs no CONFIG authority or delivery path.

The explicit [owner compaction](local-trial-admission-compaction.md) adds three
ordinary and seven PostgreSQL roots through `tools/check_local_trial_compaction.py`.
They require durable tombstones, real HTTP replay denial after observed row waits,
atomic audit rollback, exact retention and unchanged runtime privileges.
Permanent-tombstone quotas and CONFIG custody cleanup remain separate.

The [retained-route result console](assigned-route-result-console.md) adds eight
mandatory browser roots and five evidence-validator cases. The existing eight
picker roots remain mandatory and unchanged. It reads only a confirmed
current-card command through the dedicated BFF; browser/MFA/physical acceptance
remain separate from local syntax and source checks.

The source-pending [route-check definition preview](route-check-conditions-preview.md)
adds three exact Go and three exact browser roots, preserving the original
valid-only profile endpoint and existing editor gates. Four checker tests
require actual complete outcomes and reject failure, skip, duplicate and foreign
evidence. Its phone/keyboard and stale-read behavior requires hosted execution;
it does not establish network availability or change CHK-12 from partial.

The [local-trial device witness](local-trial-device-witness.md) adds four
required PostgreSQL roots to the actual enrollment suite. They verify the
purpose-bound device proof against an existing signed and acknowledged
publication. Joined administrative admission and native trial acceptance
still have separate gates.

The source-pending [CONFIG custody provider](local-trial-config-retention.md)
adds 3 ordinary and 9 PostgreSQL roots required by
`tools/check_local_trial_retention.py`. The existing hosted provisioning suite
uses actual restricted LOGINs; the owner CLI suite adds repeat installation and
late DDL rollback. Original own-device/MFA authority remains an explicit
synthetic capability, not M3 acceptance. No consumer, worker, POLICY owner or
physical cleanup is installed.

Three ordinary checks and three PostgreSQL checks cover
[mobile trial discovery](local-trial-signing.md#discovering-the-mobile-check).
The signing gate requires each to run and pass exactly once in device
provisioning. The workflow checks the same names against the package events.

- `TestLocalTrialProtocolClosedOptIn` and `TestLocalTrialProtocolRequiresExplicitOwner`
  check the existing request grammar and the owner's explicit declaration.
- `TestLocalTrialLaunchProtocolClosedOptIn` rejects ambiguous flags and mixed
  requests. A service without the explicit opt-in omits `localTrialLaunch`.
- `TestLocalTrialProtocolAuthenticatedReadHasNoEffects` and `TestLocalTrialProtocolBindsExactInstallation`
  check the authenticated response, rejection of foreign proofs and unchanged
  business records. Replacing the admission owner hides the descriptor.
- `TestLocalTrialLaunchProtocolBindsInstalledStages` requires the original
  Control instance and preparation pair. It checks expiry, cancellation and
  stale MFA. Reading the declaration cannot call either preparation service
  or create an admission.

These checks leave launch disabled in the pilot. Foreground consent and
restoration of the acknowledged VPN still require separate Android evidence.

The admission router has three ordinary and seven PostgreSQL requirements.
A controlled monotonic clock covers the complete waiting schedule. The SQL
fixtures independently revoke access after a successful read, require the
original candidate buffer to be cleared, and route both device HTTP reads.

- `TestLocalTrialRouterRejectsInvalidInputsBeforeLookup`
- `TestLocalTrialRouterWaitsOnlyForTheOriginalCommittedStages`
- `TestLocalTrialRouterDropsPartialResponsesWithoutRetry`
- `TestLocalTrialReadyTracksCommittedStagesWithoutEffects`
- `TestLocalTrialReadyRejectsAmbiguousOrForeignAudit`
- `TestLocalTrialReadyRechecksOwnerEpochAndDeadline`
- `TestLocalTrialRouterDeliversExactFirstApprovalWithoutEffects`
- `TestLocalTrialRouterRechecksHiddenBindingsAndRejectsForeignReader`
- `TestLocalTrialRouterDropsCandidateOnLateAuthorityChange`
- `TestLocalTrialJourneyWithCommittedAdmissionRouter`

A separate journey opens two readers after the writers have withdrawn.
The hosted gates require the following tests of the store, the independent
reader and the device calls. A missing first approval must stay missing.

- `TestLocalTrialReaderRequiresInitializedStoreAndExactPool`
- `TestLocalTrialReaderFactoryRequiresUnboundScopeAndSeparateRoots`
- `TestLocalTrialReaderFactoryDeniesRetention`
- `TestLocalTrialReaderFactoryServesRetainedPermitWithoutWriters`
- `TestLocalTrialReaderFactoryRejectsChangedOwnersAndEpoch`
- `TestLocalTrialReaderFactoryNeverCreatesClockOrPermit`
- `TestLocalTrialJourneyWithIndependentReaders`

The isolated journey can finish both signing steps during admission.
Control releases the original transaction first. It verifies committed
evidence and live authority after each owner, including after a lost reply.
The following names are mandatory in the corresponding ordinary and
PostgreSQL jobs.

- `TestLocalTrialPreparationRequiresDistinctInstalledOwners`
- `TestLocalTrialPreparationDropsCredentialsAndPropagatesCancellation`
- `TestLocalTrialPreparationRejectsLateSuccessAndOwnerDetails`
- `TestLocalTrialPreparationOwnersRejectInvalidJobsBeforeOpening`
- `TestLocalTrialPreparationOwnersRejectUntrustedFactories`
- `TestLocalTrialPreparationNeverTrustsAnOwnerCallback`
- `TestLocalTrialPreparationResumesAtPolicyAfterLostConfigReply`
- `TestLocalTrialPreparationStopsAtChangedEpochOrInstallation`
- `TestLocalTrialPreparationOwnersIssueAndReplayWithoutSigning`
- `TestLocalTrialPreparationOwnersRejectForeignScopeAndLateAuthority`
- `TestLocalTrialPreparationOwnersCannotFillMissingEvidence`
- `TestLocalTrialJourneyWithPreparedOwners`

Private owner transport tests use disposable certificates and listeners.
A lost CONFIG response must leave the projection intact. An exact retry
uses the retained approval and contacts only POLICY. The required tests are

- `TestLocalTrialPreparationWirePinsRoleVersionAndWindow`
- `TestLocalTrialPreparationWireRejectsExtraInput`
- `TestLocalTrialPreparationTransportRequiresDistinctPinnedPeers`
- `TestLocalTrialPreparationTransportChecksEachCredentialAndRole`
- `TestLocalTrialPreparationTransportRevokesLateOrCancelledReplies`
- `TestLocalTrialPreparationTransportRequiresOneEmptyNoStoreResponse`
- `TestLocalTrialPreparationTransportRecoversCommittedProjection`
- `TestLocalTrialJourneyWithMutuallyAuthenticatedOwners`

A separate Enrollment reader uses its own private CA and pinned key. The
database journey runs all three channels and interrupts delivery after
verification. Reusing the consumed device proof must fail. A fresh proof
can recover the same retained permit. A later epoch change suppresses
the response. The required checks are

- `TestLocalTrialDeliveryQueryRequiresExactWitnessProjection`
- `TestLocalTrialDeliveryHeaderBindsQueryAndTrial`
- `TestLocalTrialDeliveryReplyTransfersOnlyVerifiedCandidateBytes`
- `TestLocalTrialDeliveryReplyRejectsMalformedFramesAndClearsBuffers`
- `TestLocalTrialDeliveryReplyRejectsUnexpectedHTTPMetadata`
- `TestLocalTrialDeliveryReplyStopsOnCancellationAndExpiry`
- `TestLocalTrialDeliveryTransportRequiresDistinctPinnedPeers`
- `TestLocalTrialDeliveryTransportChecksEachCredentialAndRole`
- `TestLocalTrialDeliveryTransportRejectsForwardedRequests`
- `TestLocalTrialDeliveryTransportRechecksReaderClockAndErasesCandidate`
- `TestLocalTrialDeliveryTransportForbidsRedirectsAndReplay`
- `TestLocalTrialDeliveryTransportRevokesAfterBodyClose`
- `TestLocalTrialJourneyWithMutuallyAuthenticatedDelivery`
- `TestLocalTrialDeliveryTransportRequiresFreshProofAfterLostResponse`

Each preparation service also opens a new owner for the requested
admission. The test passes live CONFIG and POLICY factories through both
preparation channels and the separate delivery channel. It verifies
post-commit withdrawal, a changed epoch, invalid publisher roles, changed
adapters and independence from mutable caller keys. The following
outcomes are required in addition to the pre-bound tests.

- `TestLocalTrialOwnerFactoriesRejectIncompleteOrReboundInstallation`
- `TestLocalTrialOwnerFactoriesRefuseCrossRoleKeysBeforeStorage`
- `TestLocalTrialOwnerFactoryPinsAdaptersAndRejectsLateSubstitution`
- `TestLocalTrialOwnerFactoryRejectsUnboundRequestAndRedactsInputs`
- `TestLocalTrialJourneyWithOwnerFactories`
- `TestLocalTrialJourneyWithPrivateProcesses`
- `TestLocalTrialOwnerFactoriesOwnKeysRootsAndAdmissionScopes`
- `TestLocalTrialOwnerFactoriesRequirePublisherRoleAndLiveInstallation`
- `TestLocalTrialOwnerFactoriesRecheckRevocationAndEpoch`

The private process journey builds three commands from this checkout.
In the invitation job only, it starts isolated CONFIG and POLICY owners,
a delivery reader and one baseline verifier per client certificate. It
uses a temporary HTTPS issuer, fresh TLS identities and restricted roles
in the disposable PostgreSQL instance. The control and enrolled device
handlers stay in the test process. No deployment input is used.

The test stops both signers, then requires two independent rounds of
the same reviewed bytes and permit with fresh device proofs. Both reads
must fail closed after the reader exits. No ordinary policy may change.

Enrollment runs six startup tests for the optional reader and four more
under the restricted PostgreSQL role. The default and partial
installations must not expose any new route. A complete installation
must reject anonymous requests without writing to the registry.

- `TestEnrollmentLocalTrialStartupDisabledWithoutExplicitFile`
- `TestEnrollmentLocalTrialStartupKeepsLiveEpochAndClearsKey`
- `TestEnrollmentLocalTrialStartupRequiresExactConfigAndOrigins`
- `TestEnrollmentLocalTrialStartupBoundsPrivateFilesAndPaths`
- `TestEnrollmentLocalTrialStartupRejectsInvalidPinsAndCredentials`
- `TestEnrollmentLocalTrialStartupRejectsUnavailableOrCancelledAuthority`
- `TestEnrollmentLocalTrialStartupRequiresExplicitUpgradePostgres`
- `TestEnrollmentLocalTrialStartupExposesOnlyAuthenticatedRoutesPostgres`
- `TestEnrollmentLocalTrialStartupDiscardsPartialInstallationPostgres`
- `TestEnrollmentLocalTrialStartupRejectsPrivilegeDriftPostgres`

Control runs seven client setup checks and four isolated PostgreSQL startup
checks. They exercise explicit migration and reject a partial installation
before the public listener starts. The optional `enableLocalTrialLaunch`
flag accepts only a JSON boolean. Omitting it or setting it to `false`
keeps the existing check-only behavior. A true value requires both CONFIG
and POLICY clients before the service advertises `confirmAfterReview`.

- `TestControlLocalTrialStartupDisabledWithoutExplicitFile`
- `TestControlLocalTrialStartupKeepsLiveEpochAndClearsKey`
- `TestControlLocalTrialStartupRequiresExactConfigAndOrigins`
- `TestControlLocalTrialStartupBoundsPrivateFilesAndPaths`
- `TestControlLocalTrialStartupRejectsInvalidPinsAndCredentials`
- `TestControlLocalTrialStartupRejectsUnavailableOrCancelledAuthority`
- `TestControlLocalTrialStartupRequiresBooleanLaunchOptIn`
- `TestControlLocalTrialStartupRequiresExplicitUpgradePostgres`
- `TestControlLocalTrialStartupAdvertisesOnlyInstalledPairPostgres`
- `TestControlLocalTrialStartupRejectsPartialInstallationPostgres`
- `TestControlLocalTrialStartupAdvertisesLaunchOnlyAfterOptInPostgres`

The isolated preparation command only accepts one role per process.
The signing inventory checks the exact constructor, the separate keys
and the gate before binding. Fifteen ordinary and seven PostgreSQL cases
cover failed startup, independent TLS identities and real SQL grants.
The private binary is built and its disabled default exercised in Actions.

- `TestTrialOwnerCommandRequiresOneExplicitFile`
- `TestTrialOwnerCommandLoadsOnlyDeclaredKeyAndLiveEpoch`
- `TestTrialOwnerCommandRefusesWrongScopeAndInstallations`
- `TestTrialOwnerCommandRejectsMixedSigningMaterial`
- `TestTrialOwnerCommandRefusesLateOrPartialStartup`
- `TestTrialRuntimeClockBoundsAndCancellation`
- `TestTrialRuntimePrivateListenRequiresCanonicalLiteral`
- `TestTrialRuntimeRejectsIncompleteMTLSBeforeBind`
- `TestTrialRuntimeRejectsInvalidOrLateListener`
- `TestTrialRuntimeClosesOwnedListenerOnCancellation`
- `TestTrialServerTLSSeparatesPeerTrustAndEndpointRoles`
- `TestTrialServerTLSRejectsAmbiguousPinsAndPaths`
- `TestTrialServerTLSRejectsInvalidCertificatesAndMissingSAN`
- `TestTrialServerTLSRejectsMalformedOrMismatchedKeys`
- `TestTrialServerTLSBoundsReadsAndClearsBuffersOnCancellation`
- `TestLocalTrialOwnerStartupRequiresExplicitUpgradePostgres`
- `TestLocalTrialOwnerStartupBindsPrivateRolesPostgres`
- `TestLocalTrialOwnerStartupRejectsInvalidInputsPostgres`
- `TestLocalTrialPublisherPreflightRequiresRealPublisher`
- `TestLocalTrialPublisherPreflightVerifiesStageGrants`
- `TestLocalTrialPublisherPreflightRejectsPublicAndForeignExecution`
- `TestLocalTrialPublisherPreflightRejectsDirectStorageAccess`

The hosted provisioning job also requires
`TestLocalTrialJourneyFromConfirmedDeviceToBoundReviewAndDelivery`. It
follows one device, administrator and signed service installation through the
ordinary acknowledgement, proposal preview, witness, admission, independent
review and byte-exact delivery. The temporary PostgreSQL database and all
signing keys belong to that test. See the [checks at each step](local-trial-signing.md#one-device-through-both-reads).

The [local-trial signing owners](local-trial-signing.md) require 54 ordinary
tests and 43 PostgreSQL tests, including [first POLICY permit and issue
audit](local-trial-policy-custody.md) and four restricted store cases.
Five further cases cover the original clock plan, missing or replaced clocks,
deadline expiry while waiting for a lock and database permissions.
Six authority cases cover fresh capture and cold replay. One cross-client
fixture exercises real issuance with ephemeral keys in the ordinary Go suite.
Two ordinary cases check the source owner and its restricted dependency
snapshot. Four PostgreSQL cases cover withdrawal after approval, loss before
commit, changed dependencies and stale replay. The checker tests protect the evidence.
The owner command refuses extra arguments. A separate disposable database
exercises missing prerequisites, a late failure after the first part of the
upgrade, serialization, repeat installation, existing data and scoped roles.
Require both `TestLocalTrialPolicyOwnerCLIRequiresExactExplicitCommand` and
`TestLocalTrialPolicyOwnerUpgradeIsAtomicRepeatableAndNarrow`. Both pure cryptography files require at least 90 percent statement
coverage. The production authority and runtime installer remain separate.

The [private delivery process](local-trial-signing.md#private-delivery-process)
adds nine ordinary startup checks and three cases with actual SQL roles.
The workflow builds a private executable, exercises disabled startup and
rejects missing input and extra arguments. It adds no release artifact.

- `TestLocalTrialReaderStartupLoadsSeparatedReadOnlyInputs`
- `TestLocalTrialReaderStartupRejectsMixedDatabaseTargets`
- `TestLocalTrialReaderStartupRejectsDuplicateAndExtraFields`
- `TestLocalTrialReaderStartupRejectsSharedPathsAndKeys`
- `TestLocalTrialReaderStartupClearsFailedReadsAndStopsOnCancellation`
- `TestLocalTrialReaderStartupCommandIsExplicitAndRedacted`
- `TestLocalTrialReaderStartupStopsBeforeOpenOnInvalidInput`
- `TestLocalTrialReaderStartupRechecksTrustBeforeListening`
- `TestLocalTrialReaderStartupReleasesAfterListenerShutdown`
- `TestLocalTrialReaderStartupRequiresBothRolesPostgres`
- `TestLocalTrialReaderStartupRejectsReboundInstallationPostgres`
- `TestLocalTrialReaderStartupServesOnlyPrivateReadsPostgres`

The archive POLICY clock regression adds
`TestSupportArchivePolicyWorkerClockCoversDispatchAndNestedFenceOnce` to the
mandatory restricted POLICY inventory. It checks delayed SQL entry against an
existing first permit, expiry during that delay, and a nested record fence that
counts transaction elapsed exactly once. Go signature time and every authority
check stay strict; no global timeout is changed. Source-only until hosted Go
and PostgreSQL run on this exact revision.

The source-pending [local-trial CONFIG owner](local-trial-config-approval.md)
adds four ordinary and eight actual PostgreSQL roots to the existing jobs,
with exact source-bound outcome gates and seven checker tests. It retains no
production-installed authority or storage provider and claims no trial execution.

The source-pending [local-trial contract](local-trial-contract.md) adds36 shared
closed synthetic cases, six pure-model and four signed-shape verification roots
to the existing core job. A named gate requires each actual outcome and at
least90% statement coverage for both new files. It does not add an issuer,
runtime command or Android acceptance; ordinary policy gates remain unchanged.

The independently opt-in [retained-result BFF](support-route-diagnostic-result-bff.md)
adds eight ordinary authenticated-relay roots and two private budget/writer roots.
A named gate requires all ten actual outcomes and both package completions;
five negative checker cases are mandatory. A real TLS/buffered-hop fixture
checks the conservative monotonic deadline without implying live operator
acceptance. The original private PostgreSQL transport gates remain unchanged.

The [private retained-result HTTP transport](support-route-diagnostic-result-http.md)
adds three ordinary handler/codec roots and six actual-producer PostgreSQL HTTP
roots, with exact named evidence validation. Installation remains explicit and
absent from startup; neither local formatting nor handler fixtures are deployment.

The [retained route result reader](support-route-diagnostic-result-reader.md)
adds three closed contract/schema roots and eight actual-role PostgreSQL roots.
The source remains unregistered in HTTP/BFF/startup; historical first-custody
verification, separate current read grants and exclusive retention are required.
Five evidence-validator cases reject omitted, substituted or failed hosted roots.
Go/PostgreSQL and deployed operator acceptance remain separate from local checks.

The [paired-file DEVICE startup](support-route-diagnostic-device-startup.md)
adds five ordinary and two actual-login PostgreSQL roots, plus five evidence
checker cases. The first-in-job startup selection retains both original archive
roots. Exact four DEVICE functions and the optional named activation reader are
checked without any raw grants or mTLS/CONTROL dependency. Deployment remains
separate from this source and hosted evidence.

The optional [assigned profile snapshot](assigned-route-profile-options.md)
adds five named core and three actual-role PostgreSQL outcomes plus five
evidence-checker tests. It preserves the ordinary settings/wire and all prior
route admission gates. No UI or hosted runtime acceptance is inferred from
source/static checks.

The [assigned diagnostic profile picker](assigned-route-profile-picker.md)
adds eight exact browser outcomes and five negative evidence-checker tests.
`tools/check_assigned_route_picker.py` requires every actual outcome alongside
the existing full web gate. Source checks do not claim browser or live acceptance;
result readback and physical consent remain separate.

The optional [CONTROL inspection](support-route-diagnostic-control-inspection.md)
adds seven named ordinary and three actual-role PostgreSQL outcomes, enforced
separately by `tools/check_route_control_inspection.py`. Its five negative
checker tests are mandatory. Existing CONFIG/POLICY, reader and service roots
are unchanged; source/static checks do not replace hosted TLS/SQL execution.

The [opt-in private activation service](support-route-diagnostic-activation-service.md)
adds eight mandatory ordinary startup/TLS/lifecycle roots plus five evidence
checker tests. They retain the separate six actual-role reader PostgreSQL roots;
the listener fixtures inject a verifier and do not claim a production database
process. No package/deployment or public Enrollment route is added.

The [restricted activation reader](support-route-diagnostic-activation-reader.md)
adds six mandatory actual-role PostgreSQL roots and five evidence-checker tests.
The joined fixture connects both pinned CONFIG/POLICY clients to Enrollment's
real bounded SQL/AEAD reader; authority-lock, clock, epoch, cancellation and
role/upgrade failure paths remain required. This source adds no startup and
does not claim hosted execution or deployment.

The [enrollment activation verifier](support-route-diagnostic-activation-verifier.md)
adds ten mandatory ordinary crypto/ownership roots to the existing core stream,
including purpose-separated CONTROL count discovery. The nine actual restricted
CONTROL roots also require split-key receipt/publication ownership, metadata-only
SQL projection and removal of raw-wrapper EXECUTE after owner reinstall.
The seven CONFIG and eight POLICY PostgreSQL roots now reuse that component with
the existing split-key fixture. No deployment or runtime installation is implied;
hosted Go/PostgreSQL acceptance for this new component remains pending.

The [native MFA/publication trace](native-publication-conformance.md) is a new
source-pending hosted gate in the existing Keycloak job. A separate temporary
realm and database execute real native-contract PKCE/DPoP and OTP, scoped draft
and preview HTTP requests, an independent SQL publication, an actual lost TLS
reply and explicit original-byte LOOKUP with one desired revision. The named
root and four cases must each run/pass exactly once; eight checker unit tests
cover missing, duplicate, reordered, foreign, failed and skipped evidence.
Only the checked public names are retained. This does not prove the Android
coordinator or a deployed/packaged Control API and does not close M3.

The enrollment Actions job runs the five process executables directly from its
same-run `control-plane-linux-amd64` artifact. It verifies the exact checkout
revision, closed nine-binary checksum manifest and payload hashes before the
campaign, then compares them with the preparation receipt afterward. The small
`enrollment-release-acceptance` artifact binds the tested hashes to the source
revision, workflow revision, run/attempt and required process/role outcomes.
`runAttempt` identifies the observing enrollment job; on a rerun, the same-run
artifact may come from a successful build job in an earlier attempt.
It contains no raw process output or fixture configuration. Local fixture builds
remain available outside Actions. This proves synthetic PostgreSQL process
acceptance of the released bytes; it does not provide a complete enrollment
container/stack, target migration, operational rollback or live acceptance.

The managed process test continues through provider-reported registration,
a lost disable response, worker restart, key deletion, replay rejection,
late ACK, device revocation and receipt-based peer retirement. The disposable
TLS provider commits the first disable, then drops the response. The test
checks durable use before that request and rejects another fetch both before
and after restart. A new overlay worker reads the revoked key, recovers the
peer receipt and completes cleanup. The campaign requires exactly one create
and one disable, including after device retirement. The fixture advances
only the provider retry timer in SQL. The binaries own every lease and state
transition. The release evidence gate requires this subtest and the PostgreSQL
cases for lost replies, regressing usage, expiry, withdrawal, retirement,
abandonment, locked grants, stale leases and retirement of superseded unused
references at the retry limit. The ordinary Go race suite exercises the TLS
adapter before disable, including rejected observations and a failed reply.
See [overlay key cleanup](overlay-broker.md#setup-key-cleanup-and-device-retirement).

The Android engine catalogue in the Devices workspace uses the same source
revision as the combined requirements register. When updating that pin, run
`python3 tools/android_engine_build.py /path/to/pinned/android --write`.
The documents job compares the bundled JSON with the Android Gradle metadata
and native engine lock. The authenticated console test opens the catalogue
at phone width and checks the package version and both exact engine revisions.

The [read-only native owner-grant fingerprint command](owner-grant-fingerprint.md)
adds six exact CLI roots to the existing complete Go race JSON stream. The
source-bound gate requires every run/pass and one CLI-package completion without
failure, skip, substitution or duplicate roots. Five validator negative unit
cases run in the existing documents job. The existing Go log scans, artifact,
eight runtime binaries and all limits are unchanged. Source and resulting main
passed Actions44010317494 and44013627735 respectively. A separate operator
preflight remains unverified; the command never authorizes accounts or runs migrations.

The [refresh-family boundary correction](session-refresh-boundary.md) requires seven
mandatory PostgreSQL roots in the existing enrollment job. Its actual Go JSON
stream must contain each exact enrollment-package run and pass once, one package
completion, and no failure, skip or error. Eight validator unit cases run in the
existing documents job. JSON and coverage evidence retain the privacy/secret
scans before upload. The hosted suite allows 180 seconds per package.
The verifier requires a reported duration below 120 seconds for every top-level
enrollment and support chat test. Race detection, coverage and SQL roles stay
unchanged.
The [previous checkpoint](non-lte-acceptance-20261117.md) covers the original
six cases, deployment and scheduled phone refresh. The seventh case checks
receipt binding and requires its own run on the current source.
The final-family boundary has PostgreSQL evidence, not a physical24-hour wait.

Operation reconciliation: the existing disposable catalogue and provisioning PostgreSQL jobs provide all28 named outcomes (5 catalogue,23 provisioning), checked by `tools/check_operation_reconcile_evidence.py`. Its6 validator unit cases run in the existing documents job. These source gates passed Actions43973718639 and resulting main43975423153. Existing race, coverage, privacy, quota, HTTP and worker checks remain mandatory; no live database or client activation runs in CI. See [operation outcome reconciliation](operation-outcome-reconciliation.md).

Protocol eligibility: `tools/check_operation_version_evidence.py` requires14 exact package/source-bound outcomes:7 normal roots from the existing complete Go race JSON,4 provisioning PostgreSQL roots and3 catalogue HTTP/PostgreSQL roots from their existing JSON streams. Each root needs one `run` then one `pass`, and its package must complete successfully once; failure, skip, error, missing/renamed/duplicate/late outcome or foreign package cannot substitute. Six validator unit cases run in the existing documents job, including source-name drift and malformed evidence negatives. No job, product test command, runtime limit, upload or privacy/coverage guard is relaxed. All14 actual outcomes and validator cases passed Actions44006215112; resulting main44009146272 passed all8 mandatory jobs. The read's owner declaration is eligibility only, never deployment proof or permission; retained pending versions stay immutable. See [service protocol eligibility](operation-outcome-reconciliation.md#service-protocol-eligibility---source-and-main-accepted).

The [public Go layer-wire fixture](layer-wire-fixture.md) adds six mandatory
source-bound race outcomes before generating a separate synthetic artifact.
Actual Go Marshal/production hash and merge/decode/compile results preserve raw
parent layer bytes for native-editor interoperability; no live API, user rights
or configuration changes are included. New fixture execution is pending Actions.

The optional [public signed-service discovery](service-discovery.md) source adds
five bootstrap and two enrollment-API roots. Both the complete race JSON stream
and a separate ordinary targeted JSON stream must contain each exact package/test
run and pass once, both package completions, and no failure or skip in either
package. The checker locks its required names to the two source files; negative
checker cases run in the documents job. Both evidence payloads retain the
existing always scan/archive flow, and the bootstrap85% coverage gate remains
unchanged. Source is pending Actions, deployment and Android integration; these
tests do not establish production root custody, native SSO, MFA or role grants.

The [independent configuration worker](configuration-worker.md) adds eleven named
core/runtime outcomes and two actual PostgreSQL roots to the mandatory adaptive
evidence gate. PostgreSQL checks exercise original TLS/OIDC/DPoP/MFA receipts,
wrong SQL roles, live source/ACL fences, unchanged approved-device lease renewal
and separate desired-head publication. The separate worker binary has its own
Actions artifact, source/hash manifest and privacy/secret payload gates. Synthetic
tests do not establish a deployed administrator session or phone activation.

The PatternFly support workspace adds seven mandatory browser cases, bringing
the required floor to79 without dropping any of the original72. They cover
hostile text, a full25MiB upload/verified download, lost send acknowledgement,
separate chat-role withdrawal, late response cancellation on logout, visible-only
failure backoff and a narrow empty/oversize-file state. The standalone chat runs
through the same controller and retains all five original transfer/access cases.
Only syntax/diff inspection is local; executable suites and builds run in Actions.

Console/chat integration adds actual proof/nonce HTTP boundaries for two pinned
API origins and default-disabled chat forwarding. A separate80% owner-grant gate
covers owner-only web accounts, zero-device enrollment denial, idempotent grant
replay, CAS races, live withdrawal and transaction rollback on audit failure.
The original1..16 database constraint is migrated in the real PostgreSQL test;
normal device grants remain1..16. Console chat UI and actual deployment remain
open until their own browser/live acceptance.

Separate chat administrator issuers are covered by three required configuration
and signed-token cases in `internal/enrollment/chat_provider_test.go` and the
PostgreSQL `TestChatAdminAuthorityCannotCrossIssuersWithTheSameSubject` case.
They retain single-issuer discovery, separate client/audience, DPoP and live SQL
authority. Exact-head Actions and live pilot integration remain required.

User discovery requires seven PostgreSQL outcomes for the two grants,
inactive or invalid accounts, literal prefixes and pagination, device
filtering, audit failures and expiry before or after selection. An eighth
checks draft ordering across clients. If an ACL expires before selection,
the authorized page has no rows. To test later expiry, both restricted
connections first select one row. The test waits for both database backends
to be blocked on the audit table by its own transaction before advancing
the test clock to the exact grant, account or session cutoff. Both reads
must fail with zero responses and leave no successful audit entry. The user and device queries each have a separate 80% statement
coverage gate. Catalog and console tests check exact action names and
canonical owner IDs. Three browser scenarios cover explicit user search on
narrow screens, rejection of malformed pages, cancellation and logout.
The [discovery contract](device-inventory.md) describes the user filter.

Device discovery adds required PostgreSQL scope/expiry, pagination, redacted
metadata, activation-versus-connectivity, audit failure and authority expiry
under a real row lock. Four mandatory browser cases cover ordinary selection,
explicit pagination on a narrow screen, atomic rejection of invalid responses
and state erasure on withdrawal/expiry with manual-lookup fallback. See
[the discovery contract](device-inventory.md). These do not close full M2/M3.
All automatable implemented behavior must run on pull requests and main in GitHub Actions.
- Documents: source hashes, 292 unique requirements, 98 unique sequential scenarios, traceability/evidence integrity.
- Contracts: strict schema validation, shared fixtures, unsupported fields/versions and bounded numeric inputs.
- Go: unit, property/permutation, fuzz seed/smoke, race detector, vet, coverage and HTTP boundary tests.
- Android: same fixtures on JVM, lifecycle/state tests, lint, APK build and connected instrumentation on emulator API 29 and 35.
- Cross-platform: identical fixture bytes and SHA lock; server/client expected route and explanation agree.
- Later: Postgres migrations/transaction races, job retries, provider fixtures, browser UI/API E2E, fault/load/security checks as components arrive.

Physical-only release gates: real restricted LTE, RF handover, vendor power management, measured idle energy, external-provider availability and long endurance.
CI must list these as pending rather than skip them and report success.
Coverage applies to implemented code; line coverage alone is not behavioral coverage.

## Backend executable SBOM

The `control-plane-sbom` Actions artifact contains a CycloneDX 1.6 JSON BOM for
the exact nine executables in that run's scanned `control-plane-linux-amd64`
package. The runtime package remains nine executables plus `SOURCE.txt` and
`SHA256SUMS`. The existing whole-module `dependency-inventory.json` is retained.

`tools/release-sbom` reads each bounded regular file once. The SHA-256, static
ELF64 AMD64 check and Go `debug/buildinfo` inspection use the same bytes. It
requires canonical source/checksums, exact command/module identity, the pinned
Go toolchain, Linux/AMD64 without CGO, and VCS revision matching the workflow's
explicit checkout revision. Local or versioned module replacements, missing
build information and modules outside the exact `go.mod` version/`go.sum`
checksum allowlist are rejected. Extra files and redirected inputs are rejected.
Tracked source changes and untracked Go/module inputs fail before runtime builds.
An evidence-induced `vcs.modified=true` is valid and does not establish a clean
source tree. Raw settings, compiler flags, file paths and environment values are
never copied into the BOM or error messages.

The BOM uses the standard `post-build` lifecycle and explicitly marks its
composition `incomplete`. Executable components have actual SHA-256 hashes;
linked modules have their observed version and `h1` checksum in a named property.
The Go `h1` value is a module-content checksum, not the executable or archive
SHA-256. Binary-to-module edges are the flat set reported by Go, not a claimed
transitive dependency graph. The Go runtime version is represented separately.
All license statuses remain `unknown`: module names are not license evidence.
The existing font/QR license texts do not establish Go module or project licenses.
Embedded frontend assets, container CA layers, other separately packaged tools,
Android/native modules, license compatibility and complete product release
acceptance remain outside this bounded artifact.

The regular race suite runs the generator's positive, substitution, malformed,
size and symlink tests. The generator validates the actual output against pinned
official CycloneDX schemas with no network schema resolution; schema integrity
and negative conformance cases are tested in Actions. The real post-build step
must then inspect all nine scanned executables and pass the existing public-data
and Gitleaks gates before publishing the separate BOM. This is artifact evidence,
not an installed-version or deployment acceptance result. Schema provenance and
the upstream license are in [the schema directory](../tools/release-sbom/schema/README.md).

### Observed Go module license evidence

The separate `control-plane-license-evidence` artifact exports authenticated
upstream documents for the eight linked Go modules in the same job's SBOM. The
[reviewed recipe](../tools/release-licenses.json) pins each module/version/full
`h1`, the eleven exact root filenames (`LICENSE`, YAML `NOTICE`, Go extension
module `PATENTS`), their raw SHA-256 and byte counts. This is a checked release
scope, not a promise that all later dependency sets contain eight modules.

The exporter first checks the source-bound CycloneDX component/dependency set,
the exact recipe and `go.sum`. Only those public pinned module arguments reach
`go mod download -json`. Download JSON and diagnostic files stay in
`RUNNER_TEMP`; cache paths, origin metadata and environment are never exported.
Python's standard library then reads each bounded regular ZIP and recomputes
the canonical Go directory hash over every filename and file body. A cached
`.ziphash`, the ZIP's byte SHA-256 or a `/go.mod` checksum cannot replace this
check. No module code or build command is executed by the exporter.

Every exported document must match its reviewed raw hash and size. Additional
license/notice candidates, including nested documents and license directories,
fail closed. Missing files, unknown modules, substitutions, unsafe ZIP names,
duplicates, symlinks, malformed content and size limits also fail. A protocol
source such as `pgproto3/notice_response.go` is not treated as a license notice.
Candidate discovery is a reviewed filename heuristic, not a legal analysis of
every source header. Dependency/recipe changes require reviewing the complete
new archive; new scope is never silently omitted.

The manifest binds source SHA, exact SBOM and recipe hashes, module/version/h1
and each exported file's relative name, byte count and SHA-256. It labels the
documents `observed` and conclusions `unknown`. Original text and attribution
are preserved. YAML's upstream text assigns MIT and Apache terms to different
files; it is not interpreted as a modulewide SPDX choice. Existing SBOM license
statuses remain unknown. Full standard license texts, if supplied separately,
need their own reviewed source and digest, without claiming module-h1 provenance.

The Python suite exercises valid full exports, canonical-hash invariance and
negative source/module/document/ZIP/metadata cases. Actions exports the real
same-run inputs twice, compares the results, checks unchanged `go.mod`/`go.sum`,
and runs public-data and Gitleaks before upload. The expected artifact has eleven
documents plus its manifest. A successful export establishes observed materials
for these eight modules only. License compatibility, applicable notices for the
actual distribution, source delivery, project and Go runtime licenses, embedded
frontend assets, containers and Android/native modules remain separate acceptance
work. ENG-05 remains partial.

Primary format details: [Go module checksums](https://go.dev/ref/mod#go-sum-files),
[canonical module ZIP hashing](https://pkg.go.dev/golang.org/x/mod/sumdb/dirhash#HashZip),
[inherited root LICENSE](https://go.dev/ref/mod#special-case-for-license-files)
and [CycloneDX observed license evidence](https://cyclonedx.org/docs/1.6/json/).

Portable managed NetBird adds required Go compilation and PostgreSQL publication
cases described in [its scope and limits](portable-netbird.md). The regular race,
fuzz and configuration85% gates remain unchanged. These cases exercise direct and
VLESS composition, internal DNS, invalid branches/authority fields, missing broker
retention and stable addressed enrollment reference across transport changes.
All fixtures use synthetic endpoints, identifiers and secrets. No real provider credentials are needed in CI.
Every later feature PR updates requirements-register with scope and concrete evidence.

The mandatory `keycloak` Actions job uses a digest-pinned temporary IdP and generated fixture credentials. It validates the isolated test-realm representation and real authorization-code/PKCE, token verification, disabled grants and refresh-replay behavior. See [scope and limits](keycloak-test-realm.md); it does not close Android enrollment, API authorization or the M2 provisioning gate.

M1 recovery gates (REC-01-06 / AC82-AC90) have partial cross-repository implementation and scoped acceptance; see [current evidence](implementation-status.md). Implemented paths require deterministic model/trace tests and Android fault injection must cover durable intent/config, exponential backoff/jitter and flapping, Stop/stale effects, optional-outbound partial startup without private leaks, full native hang and controller/service death, truthful status with detailed logs disabled, and persisted budgets across restart/reboot/clock changes. Physical Pixel evidence separately covers Wi-Fi/LTE/restricted LTE, actual OS restart/Force stop/revoke/Always-on behavior, Doze and energy. A live control looper, a JVM timeout, or process isolation alone does not prove these gates.

M2 identity/enrollment pilot: see [scope and evidence](enrollment-pilot.md). Actions must run strict OIDC/DPoP crypto and schema tests, real temporary PostgreSQL role/transaction races, Keycloak code/key/refresh conformance, and the Android identity JVM suite with its 90% protocol-class line gate. These do not establish Android browser enrollment or physical policy activation. Raw operator identity/device evidence is never an upload payload.

The enrollment job includes the [isolated PostgreSQL restore drill](database-recovery.md).
Its dump is temporary and must not be uploaded.

The telemetry web console requires PostgreSQL tests for exact grant, wildcard
denial, revocation and read audit, a BFF scope test, and Playwright tests for
populated/empty/mismatched reports, session expiry and preservation of unrelated
drafts on a scoped denial. The browser fixture contains only synthetic counts.

The control console uses the pinned PatternFly React and React packages in
[console-ui](../console-ui/package-lock.json). GitHub Actions installs the lock
and runs the console bundle before embedding it in support-chat-web and before
the Chromium suite. The control-console-ui artifact records the exact source
revision and SHA-256 checksums of the embedded JS, CSS, fonts and images. The
browser gate covers same-origin resources, isolated sections, browser history,
focus and preservation of unsaved drafts across navigation.

The [control reauthentication recovery](control-session-reauthentication.md)
requires scoped PostgreSQL no-mutation/withdrawal tests, owner-bound callback and
logout-race checks, and five named browser outcomes. All59 existing and new
browser cases must pass without skips. A fresh-MFA challenge preserves an exact
pending operation; explicit retry still passes all live authority checks.

[Runtime observations](device-runtime-observations.md) add mandatory strict wire/fuzz,
actual device-session/SQL rollback/idempotency/rate/role and scoped-reader expiry
checks. All64 browser outcomes must pass, including five named runtime cases.
The [foreground refresh follow-up](runtime-console-refresh.md) adds five required
clock-driven cases plus three shared-request timeout cases (72 total), including immutable receipts, hidden/section/session
fences, timeout and late-selection response rejection. Ingestion and the new reader each require80% coverage. No phone heartbeat or
independent traffic attestation is established by these synthetic server/UI tests.

## Bounded check-profile v2 component

The [closed profile contract](route-check-profiles-v2.md) retains legacy all-of
checks and adds source support for four-leaf all/any/quorum and sequential stages.
The common locked fixture has9 valid,37 invalid,6 malformed/raw and51 truth cases
plus a legacy hash golden. Each consuming codec and the actual native evaluator
must execute its applicable cases in Actions, with exact required outcome gates.
The control-plane core and PostgreSQL streams exercise addressed capabilities,
real publication and independent raw issued-program validation. Native ordinary
and race streams also require real two-hop checks, per-leaf failure attribution,
whole-plan substitution rejection, budget/cancellation and current-owner fences.

For a new install, check that enrollment advertises `route.check-plan.v2`.
For an upgrade, check that the capability proposal references the device's
current approved revision and that a repeated request has the same identity.
Before a handset trial, confirm capability approval, publish its signed profile
and exercise the configured checks on that handset.
[Android negotiation tests](https://github.com/nd4y/syn443-android/blob/bc8a6d4cf62d0b640c6444c18a86bffe5a3f6649/core/identity/src/test/kotlin/io/syn443/identity/CapabilityNegotiationTest.kt)

## Small service reference load

The enrollment job starts a second disposable PostgreSQL instance (half a CPU
and 256 MiB). The production policy handler and separate telemetry handler serve
loopback TLS. A synthetic identity verifier is used for setup. The actual
publisher prepares a signed, device-key-bound revision for each of 300 devices
across 100 accounts. Every revision contains the output of the 500-profile
adaptive compiler fixture. The report counts approved publications in SQL.

One authenticated client per account is active. The 100 clients start at
fixed 200 ms intervals. Each reads the complete prepared policy and sends an
eight-event telemetry batch. A response counts only with the correct device
signature and content hash or all eight durable event receipts. The final SQL
count must be 800. Each endpoint must have 100 eligible results and nearest-rank
p95 at most 500 ms. The response interval includes the TLS request and all
response bytes, before client-side signature verification. A missing or
incorrect response leaves p95 unavailable. The separate capacity artifact
contains counts and durations. Production traffic patterns and simultaneous
reconnect bursts are outside this reference load.

The report's closed `http503Phases` counts distinguish the existing admission
and backend response branches. This diagnostic extension keeps every scheduled
outcome and all success/latency targets unchanged; it does not retry a failed
request or establish its root cause. See the [capacity evidence contract](capacity-reference-evidence.md)
for exact response recognition, privacy bounds and older-artifact limits.

## Immutable local-trial CONFIG clock plan

The source-only private storage port requires three ordinary and seven actual-role PostgreSQL roots through `tools/check_local_trial_clock.py`. Its four checker tests preserve the exact inventory and fail closed on missing, foreign, skipped, duplicate or incomplete outcomes. No local Go/PG execution is acceptance. See [scope and invariants](local-trial-clock.md); independent signed baseline and final CONFIG authority remain separate prerequisites.

## Transport capabilities and direct ICE

The portable NetBird node accepts optional `directIceTimeoutSeconds` from 2
to 30 for direct mode. Omission preserves the existing eight-second default.
The emitted engine spelling is `direct_ice_timeout_seconds`. Configure this
option only on compatible clients. It never changes the managed identity and
cannot authorize a physical path in VLESS mode.

Both the personal setup form and the existing plan editor expose this
choice. Clearing the input omits the timeout. The graph and portable plan
decoders reject an explicit zero, null, a noninteger value, or a timeout
on a VLESS node before normalizing the JSON. The editor only remembers a
direct timeout while switching modes in the current local draft. Reloading
a VLESS draft cannot recover a previously omitted timeout.

The browser suite checks the two forms at phone width. Selecting VLESS
requires an exit in the plan. The server resolves profile contents and
validates every candidate at compilation. Editing does not publish the
change, alter the overlay identity or automatically select a path when
the physical network changes.

The compiler distinguishes VLESS datagrams inside a TCP stream from the UDP
carrier of XHTTP with HTTP/3. The first TLS ALPN selects the carrier unless
REALITY selects HTTP/2. A selector must satisfy the carrier on every branch.
Explicit IPv6 DNS servers, IPv6 route prefixes and next-hop addresses cannot
target a known IPv4-only path. See `internal/configuration/carrier_test.go`.
The suites in `internal/configuration/group_probe_test.go` check autonomous
URL tests after chain expansion and again in the issued engine. Every selectable
exit must carry TCP and support the target address family. The latter applies
to literal hosts, including IPv4-mapped IPv6. A prefix that only dials a
subsequent IPv4 proxy does not limit the final destination. The issued-engine
check also covers legacy TCP probes through selectors and direct aliases.
Explicit group URLs require HTTPS with a host, no credentials or fragment
and an optional port between 1 and 65535.
Protocol reachability and external provider approval require separate evidence.

## Transport validation and configuration review

The AC08 SSH import tests require one to sixteen host keys. Each array
entry is limited to 8192 UTF-8 bytes, including trailing whitespace. A
terminal CRLF is accepted. Empty entries, NUL and additional lines are
rejected before publication. Private keys can span multiple lines.

For AC42, submit a manual source and a chain that cannot carry its next
hop. The compiler distinguishes an unsupported transport from a missing
profile. The SQL and HTTP test checks the absence of a preview, provider
refresh or publication. An authorized job review can report `unsupported`
when the original action is still allowed. The web test checks how that
reason is displayed. Readers without the original grant, legacy requests,
replays, reconciliation and rows created before the migration keep
`configuration_denied`. The database stores a boolean with the rejected
request and keeps the result empty.

## Reading a retained local trial

Three ordinary Go tests cover the disabled endpoint, logging boundary and
closed witness shape. The PostgreSQL job must also report six delivery tests
and 18 named subtests. They use the actual signed baseline, preview, CONFIG
and POLICY owners. A response lost after successful delivery can be fetched
again using fresh proof. Replaying a proof, substituting a candidate, changing
the signature, withdrawing a grant, updating a source or rotating the session
after the source read must fail. The fixture checks the first permit and audit
counts and observes that no ordinary policy was published.

Three additional ordinary checks verify the closed review projection, time
bounds and redaction. Four PostgreSQL checks use a separate device proof
for each review. They reject cross-operation and replayed proofs, stale
identity, changed approval evidence and candidate substitution. They check
that every captured candidate is cleared. One case provisions a 30-second
trial and a 60-second restore reserve before approval. Both HTTP responses
must preserve the original database clock. This is a server-side timing
check. Physical VPN recovery still requires handset evidence.

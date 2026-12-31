"""Exact trial signing and owner outcomes with an isolated Enrollment reader."""
import argparse
import json
from pathlib import Path
import re

from check_local_trial_admission import (
    CONTROL_ENTRY, DELIVERY_CLIENT_DECLARATION, PREPARATION_CLIENT_DECLARATION, PREPARATION_INSTALL_DECLARATION,
    PROTOCOL_OWNER, PROTOCOL_REPLY, READER_COMMAND, STARTUP_ENTRY, verify_startup_files, verify_startup_wiring,
)
from check_local_trial_retention import FACTORY_ENTRY, FACTORY_RETENTION, verify_retention_wiring

PREFIX = 'github.com/nd4y/syn443-control-plane/'
OWNER_ENTRY = 'cmd/enrollment-admin/main.go'
OWNER_DDL = (
    '\tif command == "upgrade-local-trial-policy" {\n'
    '\t\tctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)\n'
    '\t\tdefer cancel()\n'
    '\t\tdefinitions := append(deviceprovisioning.LocalTrialPolicyStoreOwnerDefinitions(), deviceprovisioning.LocalTrialPolicyClockOwnerDefinitions()...)\n'
    '\t\treturn upgradeControlPlaneDefinitions(ctx, store.DB, definitions)\n'
    '\t}\n'
)
READER_ENTRY = 'internal/deviceprovisioning/local_trial_reader.go'
READER_BINDINGS = (
    '\tretained, err := NewSQLLocalTrialPolicyStore(start, publisher.DB)\n',
    '\t\tauth, err := NewAuthenticatedLocalTrialConfigAuthority(step, &publisher, verifier, head, owner.origin, owner.acr,\n\t\t\towner.roots, &client, bound)\n',
    '\t\tcompiler, err := NewLocalTrialConfigApprover(step, &publisher, &catalogReader, owner.origin, owner.roots, auth, localTrialReadOnlyRetention{})\n',
    '\t\tauthority, err := NewAuthenticatedLocalTrialPolicyAuthority(auth, &catalogReader)\n',
    '\t\treader, err := NewLocalTrialPolicyReader(id, authority, retained, config)\n',
    '\t\tcustody, err := NewLocalTrialPolicyCustody(reader, policy)\n',
    '\t\tdelivery, err := NewLocalTrialDelivery(compiler, custody)\n',
)
FACTORY_BINDINGS = (
    '\treturn NewAuthenticatedLocalTrialConfigAuthority(ctx, o.Store, o.Verifier, head, o.Origin, o.AssuranceACR, o.AdmissionRoots, o.Baseline, bound)\n',
    '// NewLocalTrialConfigSignerFactory prepares fresh authenticated CONFIG\n'
    '// authority on every opening. No raw or unprojected fallback is available.\n'
    'func NewLocalTrialConfigSignerFactory(ctx context.Context, in LocalTrialOwnerInputs, kid string, key *ecdsa.PrivateKey) (LocalTrialConfigSignerFactory, error) {\n',
    FACTORY_RETENTION,
    '\t\tapprover, err := NewLocalTrialConfigApprover(step, o.Store, o.Sources, o.Origin, o.AdmissionRoots, auth, retained)\n',
    '\t\tsigner, err := NewProjectedLocalTrialConfigSigner(step, approver, kid, signing, o.ConfigRoots)\n',
    '// NewLocalTrialPolicyIssuerFactory reopens retained CONFIG evidence with\n'
    '// independent POLICY custody. It accepts no CONFIG signing capability.\n'
    'func NewLocalTrialPolicyIssuerFactory(ctx context.Context, in LocalTrialOwnerInputs, kid string, key *ecdsa.PrivateKey) (LocalTrialPolicyIssuerFactory, error) {\n',
    '\tretained, err := NewSQLLocalTrialPolicyStore(start, o.Store.DB)\n',
    '\t\tauthority, err := NewAuthenticatedLocalTrialPolicyAuthority(auth, o.Sources)\n',
    '\t\treader, err := NewLocalTrialPolicyReader(id, authority, retained, o.ConfigRoots)\n',
    '\t\tcustody, err := NewLocalTrialPolicyCustody(reader, o.PolicyRoots)\n',
    '\t\tissuer, err := NewLocalTrialPolicyIssuer(custody, kid, signing, o.ConfigRoots, o.PolicyRoots)\n',
)
REQUIRED = {
    'ordinary': {
        'cmd/local-trial-reader/config_test.go': frozenset((
            'TestLocalTrialReaderStartupLoadsSeparatedReadOnlyInputs',
            'TestLocalTrialReaderStartupRejectsMixedDatabaseTargets',
            'TestLocalTrialReaderStartupRejectsDuplicateAndExtraFields',
            'TestLocalTrialReaderStartupRejectsSharedPathsAndKeys',
            'TestLocalTrialReaderStartupClearsFailedReadsAndStopsOnCancellation',
        )),
        'cmd/local-trial-reader/main_test.go': frozenset((
            'TestLocalTrialReaderStartupCommandIsExplicitAndRedacted',
            'TestLocalTrialReaderStartupStopsBeforeOpenOnInvalidInput',
            'TestLocalTrialReaderStartupRechecksTrustBeforeListening',
            'TestLocalTrialReaderStartupReleasesAfterListenerShutdown',
        )),
        'cmd/local-trial-owner/main_test.go': frozenset((
            'TestTrialOwnerCommandRequiresOneExplicitFile',
            'TestTrialOwnerCommandLoadsOnlyDeclaredKeyAndLiveEpoch',
            'TestTrialOwnerCommandRefusesWrongScopeAndInstallations',
            'TestTrialOwnerCommandRejectsMixedSigningMaterial',
            'TestTrialOwnerCommandRefusesLateOrPartialStartup',
        )),
        'internal/trialtransport/runtime_test.go': frozenset((
            'TestTrialRuntimeClockBoundsAndCancellation',
            'TestTrialRuntimePrivateListenRequiresCanonicalLiteral',
            'TestTrialRuntimeRejectsIncompleteMTLSBeforeBind',
            'TestTrialRuntimeRejectsInvalidOrLateListener',
            'TestTrialRuntimeClosesOwnedListenerOnCancellation',
        )),
        'internal/trialtransport/server_test.go': frozenset((
            'TestTrialServerTLSSeparatesPeerTrustAndEndpointRoles',
            'TestTrialServerTLSRejectsAmbiguousPinsAndPaths',
            'TestTrialServerTLSRejectsInvalidCertificatesAndMissingSAN',
            'TestTrialServerTLSRejectsMalformedOrMismatchedKeys',
            'TestTrialServerTLSBoundsReadsAndClearsBuffersOnCancellation',
        )),
        'cmd/enrollment-admin/local_trial_policy_owner_install_test.go': frozenset((
            'TestLocalTrialPolicyOwnerCLIRequiresExactExplicitCommand',
        )),
        'internal/catalog/local_trial_policy_sources_test.go': frozenset((
            'TestLocalTrialSelectionFenceDropsProfilesAndPreservesDependencies',
        )),
        'internal/policy/local_trial_interop_test.go': frozenset((
            'TestLocalTrialGoInteropSpecimen',
        )),
        'internal/deviceprovisioning/local_trial_protocol_test.go': frozenset((
            'TestLocalTrialProtocolClosedOptIn',
            'TestLocalTrialProtocolRequiresExplicitOwner',
            'TestLocalTrialLaunchProtocolClosedOptIn',
        )),
        'internal/deviceprovisioning/local_trial_policy_sources_test.go': frozenset((
            'TestLocalTrialPolicySourcesRequireAuthenticatedOwner',
        )),
        'internal/deviceprovisioning/local_trial_policy_authority_test.go': frozenset((
            'TestLocalTrialPolicyAuthorityRequiresAuthenticCaptureAndOwnedFence',
            'TestLocalTrialPolicyAuthorityReopensAndPinsEveryCapture',
        )),
        'internal/deviceprovisioning/local_trial_policy_clock_test.go': frozenset((
            'TestLocalTrialPolicyClockRequiresExactOriginalSnapshotAndPlan',
        )),
        'internal/localtrial/approval_test.go': frozenset((
            'TestLocalTrialApprovalBindsExactRetainedArtifactAndAdmission',
            'TestLocalTrialApprovalRejectsRenewalAndEveryCutoffEquality',
            'TestLocalTrialApprovalClosedDecoderRejectsUnsignedAndMalformedClaims',
            'TestLocalTrialApprovalPrivateBindingAndFormattingExposeNoAuthority',
        )),
        'internal/policy/local_trial_signing_test.go': frozenset((
            'TestLocalTrialSeparateConfigApprovalIssuesExistingDevicePermit',
            'TestLocalTrialIssuerRejectsUnsignedHashAndAllForeignPurposes',
            'TestLocalTrialIssuerRejectsRootOverlapAndMalformedPrivateKeys',
            'TestLocalTrialIssuerRejectsChangedAuthorityAndExpiredFirstApproval',
            'TestLocalTrialSigningRejectsMalformedDocumentsAndEveryIncompleteChain',
        )),
        'internal/deviceprovisioning/local_trial_signing_test.go': frozenset((
            'TestLocalTrialPolicyOwnerRetainsFirstCompactAndAuditWithoutResigning',
            'TestLocalTrialPolicyOwnerSuppressesUncertainAndLateAuthorityResults',
            'TestLocalTrialPolicyOwnerRejectsSubstitutedAdmissionAndAuditAssertions',
            'TestLocalTrialPolicyConcurrentFirstWritersReturnOneAuditedCompact',
            'TestLocalTrialOwnersCopyKeysRejectMissingCapabilitiesAndRedact',
        )),
        'internal/deviceprovisioning/local_trial_policy_custody_test.go': frozenset((
            'TestLocalTrialPolicyCustodyPinsIndependentRoots',
            'TestLocalTrialPolicyCustodyRejectsForeignOrIncompletePermit',
            'TestLocalTrialPolicyCustodyRejectsUnobservedAndStaleInputs',
        )),
        'internal/deviceprovisioning/local_trial_policy_reader_test.go': frozenset((
            'TestLocalTrialPolicyReaderRequiresPinnedPublicRootsAndPrivateInputs',
            'TestLocalTrialPolicyReaderRejectsEverySubstitutedBindingAndAudit',
            'TestLocalTrialPolicyReaderRejectsExpiredAndReplacedFirst',
        )),
    },
    'postgres': {
        'cmd/local-trial-reader/main_postgres_test.go': frozenset((
            'TestLocalTrialReaderStartupRequiresBothRolesPostgres',
            'TestLocalTrialReaderStartupRejectsReboundInstallationPostgres',
            'TestLocalTrialReaderStartupServesOnlyPrivateReadsPostgres',
        )),
        'cmd/local-trial-owner/main_postgres_test.go': frozenset((
            'TestLocalTrialOwnerStartupRequiresExplicitUpgradePostgres',
            'TestLocalTrialOwnerStartupBindsPrivateRolesPostgres',
            'TestLocalTrialOwnerStartupRejectsInvalidInputsPostgres',
        )),
        'internal/deviceprovisioning/local_trial_owner_preflight_postgres_test.go': frozenset((
            'TestLocalTrialPublisherPreflightRequiresRealPublisher',
            'TestLocalTrialPublisherPreflightVerifiesStageGrants',
            'TestLocalTrialPublisherPreflightRejectsPublicAndForeignExecution',
            'TestLocalTrialPublisherPreflightRejectsDirectStorageAccess',
        )),
        'cmd/enrollment-admin/local_trial_policy_owner_install_postgres_test.go': frozenset((
            'TestLocalTrialPolicyOwnerUpgradeIsAtomicRepeatableAndNarrow',
        )),
        'internal/deviceprovisioning/local_trial_protocol_postgres_test.go': frozenset((
            'TestLocalTrialProtocolAuthenticatedReadHasNoEffects',
            'TestLocalTrialProtocolBindsExactInstallation',
            'TestLocalTrialLaunchProtocolBindsInstalledStages',
        )),
        'internal/deviceprovisioning/local_trial_policy_sources_postgres_test.go': frozenset((
            'TestLocalTrialPolicySourcesRejectWithdrawalAfterApproval',
            'TestLocalTrialPolicySourcesRejectWithdrawalBeforeCommitFirst',
            'TestLocalTrialPolicySourcesFenceCapturedDependencies',
            'TestLocalTrialPolicySourcesRejectStaleReplay',
        )),
        'internal/deviceprovisioning/local_trial_policy_authority_postgres_test.go': frozenset((
            'TestLocalTrialPolicyAuthorityIssuesFromAuthenticatedV2AndReplaysCold',
            'TestLocalTrialPolicyAuthorityOrdinaryPublisherReplaysUntilHolderFloorAdvances',
            'TestLocalTrialPolicyAuthorityNeverCreatesOrRepairsClock',
            'TestLocalTrialPolicyAuthorityRechecksHolderAfterCapture',
            'TestLocalTrialPolicyAuthorityRejectsLostProofOrStaleBaseline',
        )),
        'internal/deviceprovisioning/local_trial_policy_clock_postgres_test.go': frozenset((
            'TestLocalTrialPolicyClockRejectsMissingWithoutBackfill',
            'TestLocalTrialPolicyClockDetectsChangedAdmissionOrCeilings',
            'TestLocalTrialPolicyClockRechecksDeadlineAfterRowLock',
            'TestLocalTrialPolicyClockOnlyGrantsPublisherVerification',
        )),
        'internal/deviceprovisioning/local_trial_policy_store_postgres_test.go': frozenset((
            'TestLocalTrialPolicyStoreRestrictsPublisherAndRawPrivileges',
            'TestLocalTrialPolicyStoreIssuesAndReplaysOriginalPermit',
            'TestLocalTrialPolicyStoreRejectsStaleScopeAndCorruptAudits',
            'TestLocalTrialPolicyStoreRollsBackMissingAuditAndLateAuthority',
        )),
        'internal/deviceprovisioning/local_trial_policy_custody_postgres_test.go': frozenset((
            'TestLocalTrialPolicyCustodyIssuesOnceAndReplaysFirst',
            'TestLocalTrialPolicyCustodyRollsBackIncompleteOrRevokedWrite',
            'TestLocalTrialPolicyCustodyRejectsDamagedPermitAndChangedAuthority',
            'TestLocalTrialPolicyCustodyReplaysAfterLostCommitReply',
            'TestLocalTrialPolicyCustodySerializesConcurrentFirstIssues',
        )),
        'internal/deviceprovisioning/local_trial_policy_reader_postgres_test.go': frozenset((
            'TestLocalTrialPolicyReaderVerifiesProjectedFirstWithoutConfigKeys',
            'TestLocalTrialPolicyReaderRequiresCurrentOriginalAuthority',
            'TestLocalTrialPolicyReaderRejectsMissingOrDamagedCustody',
        )),
        'internal/deviceprovisioning/local_trial_signing_postgres_test.go': frozenset((
            'TestLocalTrialSignedConfigActualCompilerAndPolicyUseDistinctFirstCompacts',
            'TestLocalTrialSignedConfigRollbackKeepsArtifactApprovalAndAuditAtomic',
            'TestLocalTrialSignedConfigSuppressesLateCommitAndRetriesExactOriginal',
            'TestLocalTrialSignedConfigRejectsMissingForeignAndChangedAuditCustody',
        )),
    },
}
COVERAGE = {PREFIX + name for name in ('internal/localtrial/approval.go', 'internal/policy/local_trial_signing.go')}


def pairs(items):
    out = {}
    for key, value in items:
        assert key not in out, 'Duplicate trial signing outcome member'
        out[key] = value
    return out


def verify_read_wiring(relative, source):
    """Only Enrollment may install the reader alongside the v2 witness."""
    source = verify_startup_wiring(relative, source)
    if relative in (PROTOCOL_OWNER, PROTOCOL_REPLY):
        # A declaration cannot call a preparation owner or acquire a writer.
        assert not re.search(r'\b(?:PrepareLocalTrial|DeliverLocalTrial|InstallLocalTrialPreparation|Dispatch|'
                             r'Sign|SignCompact|Approve|Publish|Issue|RetainFirst|Seal|ExecContext)\b',
                             source), 'Unexpected trial protocol effect'
    if relative == 'internal/deviceprovisioning/local_trial_delivery.go':
        source = source.replace('func NewLocalTrialDelivery(', '', 1)
    if relative == READER_ENTRY:
        binding = '\t\tdelivery, err := NewLocalTrialDelivery(compiler, custody)\n'
        assert binding in READER_BINDINGS and source.splitlines(keepends=True).count(binding) == 1, 'Expected one exact reader binding'
        source = source.replace(binding, '', 1)
    assert not re.search(r'\b(?:Install|New)LocalTrial(?:Delivery|Review)\b', source), 'Unexpected trial read wiring'


PREPARATION = {
    'internal/deviceprovisioning/local_trial_delivery_transport.go': (
        'func NewLocalTrialDeliveryServer(router *LocalTrialRouter, clock func(context.Context) (time.Time, error), clientRoots *x509.CertPool, certificate tls.Certificate, clientPins ...[sha256.Size]byte) (*http.Server, error) {',
        DELIVERY_CLIENT_DECLARATION,
    ),
    'internal/deviceprovisioning/local_trial_prepare_transport.go': (
        'func NewLocalTrialPreparationServer(stage LocalTrialPreparationStage, clock func(context.Context) (time.Time, error), clientRoots *x509.CertPool, certificate tls.Certificate, clientPins ...[sha256.Size]byte) (*http.Server, error) {',
        PREPARATION_CLIENT_DECLARATION,
    ),
    'internal/deviceprovisioning/local_trial_prepare.go': (
        PREPARATION_INSTALL_DECLARATION,
    ),
    'internal/deviceprovisioning/local_trial_prepare_owners.go': (
        'func NewLocalTrialConfigPreparation(open LocalTrialConfigSignerFactory) (LocalTrialPreparationStage, error) {',
        'func NewLocalTrialPolicyPreparation(open LocalTrialPolicyIssuerFactory) (LocalTrialPreparationStage, error) {',
    ),
}


PREPARATION_COMMAND = 'cmd/local-trial-owner/main.go'
OWNER_SERVER = (
    "func newOwnerServer(ctx context.Context, role, kid string, key *ecdsa.PrivateKey, in deviceprovisioning.LocalTrialOwnerInputs, clock func(context.Context) (time.Time, error), roots *x509.CertPool, cert tls.Certificate, clientPin [sha256.Size]byte) (*http.Server, error) {\n"
    "\tif ctx == nil || ctx.Err() != nil || key == nil || clock == nil || in.Store == nil ||\n"
    "\t\t(role != \"config\" && role != \"policy\") || deviceprovisioning.LocalTrialPublisherPreflight(ctx, in.Store.DB, role) != nil {\n"
    "\t\treturn nil, enrollment.ErrDenied\n"
    "\t}\n"
    "\tvar stage deviceprovisioning.LocalTrialPreparationStage\n"
    "\tvar err error\n"
    "\tswitch role {\n"
    "\tcase \"config\":\n"
    "\t\tsign, openErr := deviceprovisioning.NewLocalTrialConfigSignerFactory(ctx, in, kid, key)\n"
    "\t\tif openErr != nil {\n"
    "\t\t\treturn nil, enrollment.ErrDenied\n"
    "\t\t}\n"
    "\t\tstage, err = deviceprovisioning.NewLocalTrialConfigPreparation(sign)\n"
    "\tcase \"policy\":\n"
    "\t\tissue, openErr := deviceprovisioning.NewLocalTrialPolicyIssuerFactory(ctx, in, kid, key)\n"
    "\t\tif openErr != nil {\n"
    "\t\t\treturn nil, enrollment.ErrDenied\n"
    "\t\t}\n"
    "\t\tstage, err = deviceprovisioning.NewLocalTrialPolicyPreparation(issue)\n"
    "\tdefault:\n"
    "\t\treturn nil, enrollment.ErrDenied\n"
    "\t}\n"
    "\tif err != nil || ctx.Err() != nil {\n"
    "\t\treturn nil, enrollment.ErrDenied\n"
    "\t}\n"
    "\treturn deviceprovisioning.NewLocalTrialPreparationServer(stage, clock, roots, cert, clientPin)\n"
    "}\n"
)
COMMAND_WIRING = (
    "\tserver, err := newOwnerServer(ctx, o.role, o.kid, o.signing, in, clock, i.ClientRoots, i.Server, i.ClientPin)",
    "\trole, path, err := selectOwner(getenv)",
    "\to, err := loadOwner(start, role, path, read, at)",
    "\treturn trialtransport.ServePrivate(ctx, i.Listen, server, listen)",
    "\tif runOwner(ctx, getenv, enrollment.PrivateFile, time.Now, openOwner, (&net.ListenConfig{}).Listen) != nil {",
)


def verify_preparation_command(relative, source):
    """Only this exact, grant-checked owner may expose the private prepare method."""
    if relative == PREPARATION_COMMAND:
        assert source.count('\n' + OWNER_SERVER) == 1, 'Expected one role-specific owner constructor'
        source = source.replace(OWNER_SERVER, '', 1)
        for line in COMMAND_WIRING:
            assert source.splitlines().count(line) == 1 and source.count(line) == 1, 'Missing owner boundary'
            source = source.replace(line, '', 1)
        assert not re.search(r'\b(?:init|Sign|SignCompact|Publish|Approve|Issue|ExecContext|ServePrivate|ServeTLS|ListenAndServe)\s*\(',
                             source), 'Unexpected owner effect'
    assert not re.search(r'\bnewOwnerServer\b', source), 'Unexpected trial owner binding'
    return source


def verify_source(root):
    for group in REQUIRED.values():
        for path, expected in group.items():
            names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / path).read_text(encoding='utf-8'), re.M)
            assert len(names) == len(set(names)) == len(expected) and set(names) == expected, 'Trial signing source roots changed'
    assert (root / OWNER_ENTRY).read_text(encoding='utf-8').count(OWNER_DDL) == 1, 'Expected one explicit POLICY owner upgrade'
    assert (root / 'tools/test_invitations.sh').read_text(encoding='utf-8').count(
        'LocalTrialPolicyOwnerUpgradeIsAtomicRepeatableAndNarrow') == 1, 'Missing POLICY owner upgrade test'
    assert (root / 'tools/test_invitations.sh').read_text(encoding='utf-8').count(
        "-run '^TestLocalTrialReaderStartup.*Postgres$' ./cmd/local-trial-reader") == 1, 'Missing delivery process role checks'
    assert (root / READER_ENTRY).is_file(), 'Missing independent trial reader'
    assert (root / FACTORY_ENTRY).is_file(), 'Missing trial owner factories'
    assert (root / PREPARATION_COMMAND).is_file(), 'Missing private owner process'
    verify_startup_files(root)
    assert all((root / p).is_file() for p in PREPARATION), 'Missing preparation stage'
    allowed = {'internal/deviceprovisioning/local_trial_signing.go', 'internal/deviceprovisioning/local_trial_policy.go'}
    for path in root.rglob('*.go'):
        if path.name.endswith('_test.go'):
            continue
        relative = path.relative_to(root).as_posix()
        source = verify_preparation_command(relative, path.read_text(encoding='utf-8'))
        # Exempt only the verified blocks, retaining every other owner and listener check.
        preparation = verify_startup_wiring(relative, source) if relative in (STARTUP_ENTRY, CONTROL_ENTRY, READER_COMMAND) else source
        for binding in PREPARATION.get(relative, ()):
            assert source.splitlines().count(binding) == 1, 'Expected one exact preparation declaration'
            preparation = preparation.replace(binding, '', 1)
        if relative in PREPARATION:
            preparation = re.sub(r'^// InstallLocalTrialPreparation must be called during configuration of one$', '',
                                 preparation, count=1, flags=re.M)
        assert not re.search(r'\b(?:InstallLocalTrialPreparation|NewLocalTrial(?:Config|Policy)Preparation|NewLocalTrialPreparation(?:Server|Clients)|NewLocalTrialDelivery(?:Server|Client))\b',
                             preparation), 'Trial preparation unexpectedly installed'
        verify_read_wiring(relative, source)
        if relative == READER_COMMAND:
            # Remove only the startup blocks whose exact order was checked above.
            source = preparation
        # Only the reviewed, explicit owner command can install both definitions.
        # All other references in the same file remain subject to every check.
        if relative == OWNER_ENTRY:
            source = source.replace(OWNER_DDL, '', 1)
        if relative == READER_ENTRY:
            # Remove only the reviewed calls. No writer, owner DDL or second
            # constructor may be introduced in this file or other packages.
            for binding in READER_BINDINGS:
                assert source.count('\n' + binding) == 1 and source.count(binding) == 1, 'Expected one exact reader binding'
                source = source.replace(binding, '', 1)
            assert not re.search(r'\b(?:NewAuthenticatedLocalTrialConfigAuthority|NewLocalTrialConfigApprover|NewLocalTrialDelivery)\b',
                                 source), 'Extra trial reader binding'
            assert not re.search(r'\b(?:init|Sign|SignCompact|Issue|Approve|Publish|Seal|ExecContext)\s*\(',
                                 source), 'A trial reader cannot invoke a writer'
            assert source.count('NewLocalTrialReaderFactory') == 2, 'Unexpected trial reader reference'
            assert 'func NewLocalTrialReaderFactory(' in source, 'Missing reader constructor'
        else:
            assert not re.search(r'\bNewLocalTrialReaderFactory\b', source), 'Trial reader factory unexpectedly installed'
        if relative == FACTORY_ENTRY:
            # Keep the shared authority, CONFIG owner and POLICY owner in that order.
            previous = -1
            for binding in FACTORY_BINDINGS:
                assert source.count('\n' + binding) == 1 and source.count(binding) == 1, 'Expected one exact owner binding'
                position = source.index(binding)
                assert position > previous, 'Trial owner binding order changed'
                previous = position
            for binding in FACTORY_BINDINGS:
                source = source.replace(binding, '', 1)
            assert not re.search(r'\b(?:init|Sign|SignCompact|Issue|Approve|Publish|Seal|ExecContext)\s*\(',
                                 source), 'A trial owner factory cannot invoke a writer'
            assert not re.search(r'\bNewSQLLocalTrialConfigRetention\b', source), 'Extra trial retention binding'
        else:
            verify_retention_wiring(relative, source)
        assert not re.search(r'\bNewLocalTrial(?:ConfigSigner|PolicyIssuer)Factory\b',
                             source), 'Trial owner factory unexpectedly installed'
        # The two CONFIG declarations and their explanatory comments remain local.
        config = source
        if relative == 'internal/deviceprovisioning/local_trial_config_authority.go':
            config = config.replace('func NewAuthenticatedLocalTrialConfigAuthority(', '', 1)
        if relative == 'internal/deviceprovisioning/local_trial_config.go':
            config = config.replace('func NewLocalTrialConfigApprover(', '', 1)
        config = re.sub(r'(?m)^[ \t]*//[^\n]*', '', config)
        assert not re.search(r'\b(?:NewAuthenticatedLocalTrialConfigAuthority|NewLocalTrialConfigApprover)\b',
                             config), 'Extra trial CONFIG binding'
        # The signer and reader exemptions below do not authorize custody wiring.
        clock = 'internal/deviceprovisioning/local_trial_policy_clock.go'
        authority = 'internal/deviceprovisioning/local_trial_policy_authority.go'
        if relative != clock:
            assert not re.search(r'\bLocalTrialPolicyClockOwnerDefinitions\b', source), 'Trial policy clock unexpectedly installed'
        if relative not in (clock, authority):
            assert not re.search(r'\blockLocalTrialPolicyClockPlan\b', source), 'Trial policy clock unexpectedly installed'
        if relative != authority:
            assert not re.search(r'\bNewAuthenticatedLocalTrialPolicyAuthority\b', source), 'Trial authority unexpectedly installed'
        else:
            assert not re.search(r'\bretainLocalTrialClockPlan\b|\.\s*(?:LockExact|Open)\s*\(', source), 'POLICY acquired CONFIG operations'
        if relative != 'internal/deviceprovisioning/local_trial_policy_store.go':
            assert not re.search(r'\b(?:NewSQLLocalTrialPolicyStore|LocalTrialPolicyStoreOwnerDefinitions)\b', source), 'Trial policy store unexpectedly installed'
        if relative != 'internal/deviceprovisioning/local_trial_policy_custody.go':
            assert not re.search(r'\bNewLocalTrialPolicyCustody\b', source), 'Trial policy custody unexpectedly installed'
        if relative != 'internal/deviceprovisioning/local_trial_policy_reader.go':
            assert not re.search(r'\bNewLocalTrialPolicyReader\b', source), 'Trial reader unexpectedly installed'
        if relative not in allowed:
            assert not re.search(r'\bNew(?:ProjectedLocalTrialConfigSigner|LocalTrialConfigSigner|LocalTrialPolicyIssuer)\b', source), 'Trial signing unexpectedly installed'
    workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    for marker in (
        'python3 tools/check_local_trial_signing.py exit-country-core-tests.jsonl --stage ordinary --coverage coverage.out',
        'go build -trimpath -ldflags=\'-s -w -buildid=\' -o "$reader" ./cmd/local-trial-reader',
        'python3 tools/check_local_trial_signing.py exit-country-postgres-tests.jsonl --stage postgres',
        "python3 -m unittest discover -s tools -p 'test_local_trial_signing.py'",
        'python3 tools/check_local_trial_config.py exit-country-core-tests.jsonl --stage ordinary',
        'python3 tools/check_local_trial_config.py exit-country-postgres-tests.jsonl --stage postgres',
        'python3 tools/check_local_trial_contract.py exit-country-core-tests.jsonl --coverage coverage.out',
    ):
        assert workflow.count(marker) == 1, 'Missing or duplicated mandatory trial gate'


def verify(lines, stage):
    assert stage in REQUIRED, 'Unknown trial signing stage'
    expected = {}
    for path, names in REQUIRED[stage].items():
        package = PREFIX + Path(path).parent.as_posix()
        roots = expected.setdefault(package, set())
        assert not roots.intersection(names), 'Repeated trial signing root'
        roots.update(names)
    all_owners = {name: PREFIX + str(Path(path).parent).replace('\\', '/') for group in REQUIRED.values() for path, names in group.items() for name in names}
    assert len(all_owners) == sum(len(names) for group in REQUIRED.values() for names in group.values()), 'Ambiguous trial signing root'
    states = {package: {name: [] for name in names} for package, names in expected.items()}
    completed = {package: [] for package in expected}
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid trial signing row'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound trial signing row'
        if name in all_owners:
            assert package == all_owners[name], 'Foreign trial signing outcome'
        if package not in expected:
            continue
        assert action not in {'fail', 'skip', 'error'}, 'Unsuccessful trial signing package'
        if name in expected[package] and action in {'run', 'pass'}:
            assert not completed[package], 'Trial signing root after completion'
            states[package][name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states[package].values()), 'Missing trial signing root'
            completed[package].append(action)
    assert all(value == ['pass'] for value in completed.values()), 'Missing exact trial signing package completion'
    assert all(value == ['run', 'pass'] for package in states.values() for value in package.values()), 'Incomplete trial signing roots'
    return sum(map(len, expected.values()))


def verify_coverage(text):
    lines = text.splitlines()
    assert lines and lines[0] in {'mode: set', 'mode: count', 'mode: atomic'}, 'Invalid trial signing coverage'
    blocks = {}
    for line in lines[1:]:
        match = re.fullmatch(r'([^\s:]+\.go):([0-9]+)\.([0-9]+),([0-9]+)\.([0-9]+) ([0-9]+) ([0-9]+)', line)
        assert match, 'Invalid trial signing coverage block'
        if match[1] not in COVERAGE:
            continue
        identity = match.groups()[:5]
        assert identity not in blocks, 'Duplicate trial signing coverage block'
        blocks[identity] = int(match[6]), int(match[7])
    for name in COVERAGE:
        selected = [(count, hits) for identity, (count, hits) in blocks.items() if identity[0] == name]
        total = sum(count for count, _ in selected)
        covered = sum(count for count, hits in selected if hits > 0)
        assert total > 0 and covered * 100 >= total * 90, 'Insufficient trial signing file coverage'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('outcomes', nargs='?', type=Path)
    parser.add_argument('--stage', choices=tuple(REQUIRED))
    parser.add_argument('--coverage', type=Path)
    args = parser.parse_args()
    verify_source(Path(__file__).resolve().parent.parent)
    if args.outcomes is None:
        assert args.stage is None and args.coverage is None, 'Outcome stage requires actual report'
        counts = {stage: sum(map(len, group.values())) for stage, group in REQUIRED.items()}
        print(f"Trial signing: {sum(counts.values())} exact source roots "
              f"({counts['ordinary']} ordinary, {counts['postgres']} PostgreSQL). Go/PostgreSQL execution not checked")
    else:
        assert args.stage is not None and 0 < args.outcomes.stat().st_size <= 64 * 1024 * 1024, 'Unbounded or unstaged signing evidence'
        count = verify(args.outcomes.read_text(encoding='utf-8').splitlines(), args.stage)
        if args.stage == 'ordinary':
            assert args.coverage is not None, 'Actual signing coverage required'
            verify_coverage(args.coverage.read_text(encoding='utf-8'))
        else:
            assert args.coverage is None, 'PostgreSQL scope does not replace core crypto coverage'
        print(f'Trial signing: {count} actual {args.stage} roots passed')

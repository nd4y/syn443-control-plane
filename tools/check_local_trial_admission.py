"""Closed admission evidence and the explicit Enrollment startup boundary."""
import argparse
import json
from pathlib import Path
import re

PREFIX = 'github.com/nd4y/syn443-control-plane/'
REQUIRED = {
    'ordinary': {
        'cmd/control-api/local_trial_startup_test.go': (
            'TestControlLocalTrialStartupDisabledWithoutExplicitFile',
            'TestControlLocalTrialStartupKeepsLiveEpochAndClearsKey',
            'TestControlLocalTrialStartupRequiresExactConfigAndOrigins',
            'TestControlLocalTrialStartupBoundsPrivateFilesAndPaths',
            'TestControlLocalTrialStartupRejectsInvalidPinsAndCredentials',
            'TestControlLocalTrialStartupRejectsUnavailableOrCancelledAuthority',
        ),
        'cmd/enrollment-api/local_trial_startup_test.go': (
            'TestEnrollmentLocalTrialStartupDisabledWithoutExplicitFile',
            'TestEnrollmentLocalTrialStartupKeepsLiveEpochAndClearsKey',
            'TestEnrollmentLocalTrialStartupRequiresExactConfigAndOrigins',
            'TestEnrollmentLocalTrialStartupBoundsPrivateFilesAndPaths',
            'TestEnrollmentLocalTrialStartupRejectsInvalidPinsAndCredentials',
            'TestEnrollmentLocalTrialStartupRejectsUnavailableOrCancelledAuthority',
        ),
        'internal/enrollment/local_trial_bootstrap_witness_test.go': (
            'TestLocalTrialBootstrapWitnessV2SharedCanonicalWire',
        ),
        'internal/localtrial/admission_test.go': (
            'TestLocalTrialAdmissionUsesOneCanonicalReplayClassification',
            'TestLocalTrialAdmissionIntentBindsAdminOriginAndExactReview',
        ),
        'cmd/enrollment-admin/local_trial_admission_owner_install_test.go': (
            'TestLocalTrialAdmissionOwnerCLIRequiresExactExplicitCommand',
        ),
        'internal/deviceprovisioning/local_trial_admission_lineage_test.go': (
            'TestLocalTrialAdmissionOriginalCommitmentBindsExactReceipt',
            'TestLocalTrialAdmissionOriginalCommitmentRejectsUnboundedInput',
            'TestLocalTrialAdmissionProofBindsSealedBytesToOriginalAuthority',
        ),
        'internal/deviceprovisioning/local_trial_admission_metadata_test.go': (
            'TestLocalTrialAdmissionMetadataValidatesClosedCurrentProjection',
            'TestLocalTrialAdmissionMetadataHasNoWireOrFormattingAuthority',
            'TestAuthenticatedLocalTrialAdmissionRequiresExactOriginalProof',
        ),
    },
    'postgres': {
        'cmd/control-api/local_trial_startup_postgres_test.go': (
            'TestControlLocalTrialStartupRequiresExplicitUpgradePostgres',
            'TestControlLocalTrialStartupAdvertisesOnlyInstalledPairPostgres',
            'TestControlLocalTrialStartupRejectsPartialInstallationPostgres',
        ),
        'cmd/enrollment-api/local_trial_startup_postgres_test.go': (
            'TestEnrollmentLocalTrialStartupRequiresExplicitUpgradePostgres',
            'TestEnrollmentLocalTrialStartupExposesOnlyAuthenticatedRoutesPostgres',
            'TestEnrollmentLocalTrialStartupDiscardsPartialInstallationPostgres',
            'TestEnrollmentLocalTrialStartupRejectsPrivilegeDriftPostgres',
        ),
        'internal/deviceprovisioning/local_trial_bootstrap_witness_postgres_test.go': (
            'TestLocalTrialBootstrapWitnessJoinsExactDPoPAndFirstRegistryVersion',
            'TestLocalTrialBootstrapWitnessDeniesForeignOrUnsignedInstalledEvidence',
            'TestLocalTrialBootstrapWitnessKeepsV1AndDeniesBackfill',
        ),
        'internal/deviceprovisioning/local_trial_admission_postgres_test.go': (
            'TestLocalTrialAdmissionJoinsRealDeviceAndExactAdminHTTP',
            'TestLocalTrialAdmissionRejectsForeignIntentRecipientAndFreshMFAGaps',
            'TestLocalTrialAdmissionConsumesProofOnlyWithAtomicAudit',
            'TestLocalTrialAdmissionPreservesDefaultAndOrdinaryReplayOwnership',
            'TestLocalTrialAdmissionAmbiguousActionCannotBypassGlobalReplay',
            'TestLocalTrialAdmissionRejectsRevokedRegrantedAndExpiredAuthority',
            'TestLocalTrialAdmissionWithholdsLateCommittedReplyAndRetainsFirst',
            'TestLocalTrialWitnessBoundsConcurrentPendingAndCannotRenewExpiredIdentity',
            'TestLocalTrialWitnessWithholdsPostCommitReplyWithoutWriteDeadline',
            'TestLocalTrialWitnessRollsBackRequiredAuditAndExactDPoP',
            'TestLocalTrialAdmissionExposesOnlyExactRoleCalls',
        ),
        'cmd/enrollment-admin/local_trial_admission_owner_install_postgres_test.go': (
            'TestLocalTrialAdmissionOwnerUpgradeIsAtomicRepeatableAndNarrow',
        ),
        'internal/deviceprovisioning/local_trial_admission_lineage_postgres_test.go': (
            'TestLocalTrialAdmissionLineagePreservesFirstReceiptOnFreshProofRetry',
            'TestLocalTrialAdmissionLineageRejectsExpiredAndHistoricalUnboundRows',
            'TestLocalTrialAdmissionLineageAuditFailureRollsBackExactProof',
            'TestLocalTrialAdmissionLineageUsesOneAnchorAcrossSQLDispatchDelay',
            'TestLocalTrialAdmissionLineageRejectsCounterfactualSQLBounds',
            'TestLocalTrialAdmissionLineagePreservesPrivateRolesAndCompactionCommitment',
            'TestLocalTrialAdmissionLineageDeniesChangedOriginalAudit',
        ),
        'internal/deviceprovisioning/local_trial_admission_proof_postgres_test.go': (
            'TestLocalTrialAdmissionProofReopensOnlyFirstOriginalReceipt',
            'TestLocalTrialAdmissionProofWriteFailureRollsBackAdmission',
            'TestLocalTrialAdmissionProofPurgesOnlyExpiredCiphertext',
            'TestLocalTrialAdmissionProofRechecksExpiryAfterRowLock',
        ),
        'internal/deviceprovisioning/local_trial_admission_metadata_postgres_test.go': (
            'TestLocalTrialAdmissionMetadataJoinsFirstProofAndAcknowledgedWitness',
            'TestAuthenticatedLocalTrialAdmissionRechecksAuthorityAfterOIDC',
            'TestLocalTrialAdmissionMetadataRejectsCurrentAuthorityDrift',
            'TestLocalTrialAdmissionMetadataDeniesProoflessAndBrokenLineage',
            'TestLocalTrialAdmissionMetadataCountsDispatchAndFinalProofLockWait',
            'TestLocalTrialAdmissionMetadataWithholdsChangedPostCommitEpoch',
            'TestLocalTrialAdmissionMetadataExposesOnlyPublisherProjection',
        ),
    },
}
MARKERS = (
    'python3 tools/check_local_trial_admission.py exit-country-core-tests.jsonl --stage ordinary',
    'python3 tools/check_local_trial_admission.py exit-country-postgres-tests.jsonl --stage postgres',
    "python3 -m unittest discover -s tools -p 'test_local_trial_admission.py'",
    'python3 tools/check_local_trial_retention.py exit-country-core-tests.jsonl --stage ordinary',
    'python3 tools/check_local_trial_retention.py exit-country-postgres-tests.jsonl --stage postgres',
)


STARTUP_ENTRY = 'cmd/enrollment-api/local_trial_startup.go'
STARTUP_BINDINGS = (
    '\tsource, err := deviceprovisioning.NewLocalTrialDeliveryClient(cfg.ReaderOrigin, trust, cert, pin)\n',
    '\tif api.InstallLocalTrialBootstrapWitness(check, trial.head) != nil || check.Err() != nil {\n',
    '\tif api.InstallLocalTrialDelivery(check, trial.source) != nil || check.Err() != nil {\n',
)
ENROLLMENT_MAIN = 'cmd/enrollment-api/main.go'
CONTROL_MAIN = 'cmd/control-api/main.go'
CONTROL_ENTRY = 'cmd/control-api/local_trial_startup.go'
CONTROL_BINDINGS = (
    '\tconfig, policy, err := deviceprovisioning.NewLocalTrialPreparationClients(cfg.ConfigOrigin, cfg.PolicyOrigin, trust, cert, configPin, policyPin)\n',
    '\tadmission, err := deviceprovisioning.NewLocalTrialAdmissionControl(check, layers.DB, trial.head, roots)\n',
    '\tservice.LocalTrialAdmission = admission\n',
    '\tif service.EnableLocalTrialPreflight(check) != nil ||\n',
    '\t\tservice.InstallLocalTrialPreparation(trial.config, trial.policy) != nil || check.Err() != nil {\n',
)
STARTUP_BLOCKS = {
    CONTROL_MAIN: (
        '\tconfigurationPath := os.Getenv("SYN443_CONFIGURATION_CONFIG")\n'
        '\ttrial, e := loadControlTrial(ctx, os.Getenv(controlTrialEnvironment), configurationPath, c, enrollment.PrivateFile, time.Now())\n'
        '\tif e != nil {\n\t\treturn identity.ErrInvalid\n\t}\n',
        '\tif configurationPath != "" {\n'
        '\t\tcc, err := deviceprovisioning.ReadConfigurationRuntime(configurationPath)\n'
        '\t\tif err != nil || !sameConfigurationPolicy(c, cc) {\n\t\t\treturn identity.ErrInvalid\n\t\t}\n'
        '\t\tcheck, cancel := context.WithTimeout(ctx, 5*time.Second)\n'
        '\t\tlayers, err := cc.LayerStore(check, store.DB, false)\n'
        '\t\tcancel()\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n'
        '\t\tservice, err := newConfigurationWithLocalTrial(ctx, layers, providers, c, cc, trial)\n'
        '\t\tif err != nil {\n\t\t\treturn identity.ErrInvalid\n\t\t}\n',
        '\t\tapi.Configurations = service.ControlAction\n',
    ),
    CONTROL_ENTRY: (
        'const controlTrialEnvironment = "SYN443_LOCAL_TRIAL_CONTROL_CONFIG"\n',
        'func loadControlTrial(ctx context.Context, path, configurationPath string, c catalog.RuntimeConfig, read func(string, int64) ([]byte, error), now time.Time) (*controlTrialStartup, error) {\n'
        '\tif path == "" {\n\t\treturn nil, nil\n\t}\n'
        '\tissuerOrigin, err := trialtransport.IssuerOrigin(c.Origin, c.Issuer, c.FixtureHTTP || c.FixtureLoopback)\n'
        '\tif err != nil || now.IsZero() || !trialtransport.Paths(path, configurationPath) {\n'
        '\t\treturn nil, identity.ErrInvalid\n\t}\n',
        '\thead, err := loadControlSupportStatusEpoch(ctx, configurationPath, cfg.EpochFile)\n'
        '\tif err != nil || head == nil || ctx.Err() != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\ttrust, cert, err := trialtransport.ClientTLS(ctx, read, cfg.CAFile, cfg.CertificateFile, cfg.KeyFile, now, configPin, policyPin)\n'
        '\tif err != nil || ctx.Err() != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n' +
        CONTROL_BINDINGS[0] +
        '\tif err != nil || config == nil || policy == nil || ctx.Err() != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\treturn &controlTrialStartup{origin: cfg.Origin, issuer: cfg.Issuer, head: head, config: config, policy: policy}, nil\n'
        '}\n',
        'func newConfigurationWithLocalTrial(ctx context.Context, layers *enrollment.Store, providers catalog.VerifierGroup, c catalog.RuntimeConfig,\n'
        '\tcc deviceprovisioning.ConfigurationRuntimeConfig, trial *controlTrialStartup) (*deviceprovisioning.ConfigurationControl, error) {\n'
        '\tservice := &deviceprovisioning.ConfigurationControl{Store: layers, Verifier: providers, Origin: c.Origin, AssuranceACR: c.AssuranceACR, ConfigurationRequestVersion: cc.ConfigurationRequestVersion}\n'
        '\tif trial == nil {\n\t\treturn service, nil\n\t}\n'
        '\tif _, err := trialtransport.IssuerOrigin(c.Origin, c.Issuer, c.FixtureHTTP || c.FixtureLoopback); err != nil || ctx == nil || ctx.Err() != nil ||\n'
        '\t\ttrial.origin != c.Origin || trial.issuer != c.Issuer || trial.head == nil || trial.config == nil || trial.policy == nil ||\n'
        '\t\t!sameConfigurationPolicy(c, cc) || cc.ConfigurationRequestVersion != 2 || layers == nil || layers.DB == nil {\n'
        '\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\troots, err := cc.PublicRoots()\n\tif err != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\tcheck, cancel := context.WithTimeout(ctx, 5*time.Second)\n\tdefer cancel()\n' +
        CONTROL_BINDINGS[1] +
        '\tif err != nil || admission == nil || check.Err() != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n' +
        CONTROL_BINDINGS[2] + CONTROL_BINDINGS[3] + CONTROL_BINDINGS[4] +
        '\t\treturn nil, identity.ErrInvalid\n\t}\n\treturn service, nil\n}\n',
    ),
    ENROLLMENT_MAIN: (
        '\ttrial, e := loadEnrollmentTrial(ctx, os.Getenv(enrollmentTrialEnvironment), c, enrollment.PrivateFile, time.Now())\n'
        '\tif e != nil {\n\t\treturn e\n\t}\n',
        '\tapi, e := newEnrollmentAPIWithLocalTrial(ctx, store, deviceVerifier, c, roots, trial)\n'
        '\tif e != nil {\n\t\treturn e\n\t}\n',
    ),
    STARTUP_ENTRY: (
        'const enrollmentTrialEnvironment = "SYN443_LOCAL_TRIAL_READER_CONFIG"\n',
        'func loadEnrollmentTrial(ctx context.Context, path string, c enrollment.Config, read func(string, int64) ([]byte, error), now time.Time) (*enrollmentTrialStartup, error) {\n'
        '\tif path == "" {\n\t\treturn nil, nil\n\t}\n',
        STARTUP_BINDINGS[0] +
        '\tif err != nil || source == nil || ctx.Err() != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\treturn &enrollmentTrialStartup{origin: cfg.Origin, issuer: cfg.Issuer, head: head, source: source}, nil\n'
        '}\n',
        'func newEnrollmentAPIWithLocalTrial(ctx context.Context, store *enrollment.Store, verifier enrollment.Verifier, c enrollment.Config,\n'
        '\troots map[string]*ecdsa.PublicKey, trial *enrollmentTrialStartup) (*enrollment.API, error) {\n'
        '\tif trial == nil {\n\t\treturn enrollment.NewAPI(store, verifier, c.Origin, roots, c.FixtureHTTP)\n\t}\n',
        '\tapi, err := enrollment.NewAPI(store, verifier, c.Origin, roots, false)\n'
        '\tif err != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n' +
        STARTUP_BINDINGS[1] + '\t\treturn nil, identity.ErrInvalid\n\t}\n' +
        STARTUP_BINDINGS[2] + '\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\treturn api, nil\n}\n',
    ),
}
DELIVERY_CLIENT_DECLARATION = 'func NewLocalTrialDeliveryClient(origin string, serverRoots *x509.CertPool, certificate tls.Certificate, serverPin [sha256.Size]byte) (enrollment.LocalTrialDeliverySource, error) {'
PREPARATION_CLIENT_DECLARATION = 'func NewLocalTrialPreparationClients(configOrigin, policyOrigin string, serverRoots *x509.CertPool, certificate tls.Certificate, configPin, policyPin [sha256.Size]byte) (LocalTrialPreparationStage, LocalTrialPreparationStage, error) {'
PREPARATION_INSTALL_DECLARATION = 'func (c *ConfigurationControl) InstallLocalTrialPreparation(config, policy LocalTrialPreparationStage) error {'
STARTUP_DECLARATIONS = {
    'internal/deviceprovisioning/local_trial_prepare_transport.go': (PREPARATION_CLIENT_DECLARATION,),
    'internal/deviceprovisioning/local_trial_prepare.go': (PREPARATION_INSTALL_DECLARATION,),
    'internal/deviceprovisioning/local_trial_protocol.go': (
        'func (c *ConfigurationControl) EnableLocalTrialPreflight(ctx context.Context) error {',
    ),
    'internal/enrollment/local_trial_device_admission.go': (
        'func (a *API) InstallLocalTrialWitness(ctx context.Context, head supportstatusauthority.EpochHead) error {',
        'func (a *API) InstallLocalTrialBootstrapWitness(ctx context.Context, head supportstatusauthority.EpochHead) error {',
    ),
    'internal/enrollment/local_trial_delivery.go': (
        'func (a *API) InstallLocalTrialDelivery(ctx context.Context, source LocalTrialDeliverySource) error {',
    ),
    'internal/deviceprovisioning/local_trial_admission.go': (
        'func NewLocalTrialAdmissionControl(ctx context.Context, db *sql.DB, head supportstatusauthority.EpochHead, roots map[string]*ecdsa.PublicKey) (*LocalTrialAdmissionControl, error) {',
    ),
    'internal/deviceprovisioning/local_trial_delivery_transport.go': (DELIVERY_CLIENT_DECLARATION,),
}


def verify_startup_wiring(relative, source):
    """Only the explicit, complete Enrollment and Control startup paths may install a trial."""
    control = relative in (CONTROL_MAIN, CONTROL_ENTRY)
    if relative in (STARTUP_ENTRY, CONTROL_ENTRY):
        lines = source.splitlines(keepends=True)
        previous = -1
        for binding in (CONTROL_BINDINGS if control else STARTUP_BINDINGS):
            assert lines.count(binding) == 1 and source.count(binding) == 1, 'Expected one exact trial startup binding'
            position = lines.index(binding)
            assert position > previous, 'Trial startup order changed'
            previous = position
    blocks = STARTUP_BLOCKS.get(relative, ())
    previous = -1
    owner = 'Control' if control else 'Enrollment'
    for block in blocks:
        assert source.count('\n' + block) == 1 and source.count(block) == 1, f'Expected one exact {owner} startup block'
        position = source.index(block)
        assert position > previous, f'{owner} startup blocks reordered'
        previous = position
    for block in blocks:
        source = source.replace(block, '', 1)
    for declaration in STARTUP_DECLARATIONS.get(relative, ()):
        source = source.replace('\n' + declaration + '\n', '\n', 1)
    source = re.sub(r'(?m)^[ \t]*//[^\n]*', '', source)
    assert not re.search(r'\b(?:loadEnrollmentTrial|newEnrollmentAPIWithLocalTrial|enrollmentTrialEnvironment|SYN443_LOCAL_TRIAL_READER_CONFIG)\b',
                         source), 'Unexpected Enrollment startup reference'
    assert not re.search(r'\b(?:loadControlTrial|newConfigurationWithLocalTrial|controlTrialEnvironment|SYN443_LOCAL_TRIAL_CONTROL_CONFIG)\b',
                         source), 'Unexpected Control startup reference'
    assert not re.search(r'\b(?:InstallLocalTrial(?:BootstrapWitness|Witness|Delivery|Preparation)|NewLocalTrial(?:AdmissionControl|DeliveryClient|PreparationClients)|EnableLocalTrialPreflight)\b',
                         source), 'Unexpected runtime installation'
    assert not re.search(r'\bLocalTrialAdmission\s*(?:[,:]|=(?!=))', source), 'Unexpected trial admission assignment'
    if relative.startswith('cmd/'):
        assert not re.search(r'\bLocalTrialAdmission\b|\.\s*ControlAction\b|\bConfigurationControl\s*\{|\bapi\s*\.\s*Configurations\s*=(?!=)', source), 'Unexpected Control service wiring'
    if relative == CONTROL_ENTRY:
        assert not re.search(r'\breturn\s+service\b|\bfunc\s+init\s*\(', source), 'Unexpected trial service exposure'
    return source


def verify_startup_files(root):
    for path in STARTUP_BLOCKS:
        owner = 'Control' if path in (CONTROL_MAIN, CONTROL_ENTRY) else 'Enrollment'
        assert (root / path).is_file(), f'Missing trial {owner} startup'


def verify_source(root):
    for paths in REQUIRED.values():
        for path, expected in paths.items():
            names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / path).read_text(encoding='utf-8'), re.M)
            assert len(names) == len(set(names)) == len(expected) and set(names) == set(expected), 'Admission roots changed'
    workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert all(workflow.count(marker) == 1 for marker in MARKERS), 'Admission or prior gate missing'
    assert (root / 'tools/test_invitations.sh').read_text(encoding='utf-8').count('LocalTrialAdmissionOwnerUpgradeIsAtomicRepeatableAndNarrow') == 1
    verify_startup_files(root)
    for path in root.rglob('*.go'):
        if not path.name.endswith('_test.go'):
            verify_startup_wiring(path.relative_to(root).as_posix(), path.read_text(encoding='utf-8'))


def pairs(items):
    result = {}
    for key, value in items:
        assert key not in result, 'Duplicate evidence key'
        result[key] = value
    return result


def verify(lines, stage):
    expected = {}
    for path, names in REQUIRED[stage].items():
        expected.setdefault(PREFIX + Path(path).parent.as_posix(), {}).update((name, []) for name in names)
    completed = {p: [] for p in expected}
    owners = {name: PREFIX + Path(path).parent.as_posix() for group in REQUIRED.values() for path, names in group.items() for name in names}
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict)
        package, action, name = row.get('Package'), row.get('Action'), row.get('Test')
        assert isinstance(package, str) and isinstance(action, str), 'Unbound evidence'
        if name in owners:
            assert owners[name] == package, 'Wrong package'
        if package not in expected:
            continue
        assert action not in {'fail', 'skip', 'error'}, 'Required package unsuccessful'
        if name in expected[package] and action in {'run', 'pass'}:
            assert not completed[package]
            expected[package][name].append(action)
        if name is None and action == 'pass':
            assert all(v == ['run', 'pass'] for v in expected[package].values())
            completed[package].append(action)
    assert all(v == ['pass'] for v in completed.values())
    assert all(v == ['run', 'pass'] for p in expected.values() for v in p.values())
    return sum(map(len, expected.values()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('outcomes', nargs='?', type=Path)
    parser.add_argument('--stage', choices=tuple(REQUIRED))
    args = parser.parse_args()
    verify_source(Path(__file__).resolve().parent.parent)
    if args.outcomes is None:
        assert args.stage is None
        print(f'Trial admission: {sum(len(names) for group in REQUIRED.values() for names in group.values())} exact source roots; runtime evidence not checked')
    else:
        assert args.stage is not None
        with args.outcomes.open(encoding='utf-8') as stream:
            count = verify(stream, args.stage)
        print(f'Trial admission: {count} exact hosted roots passed ({args.stage})')

"""Closed admission evidence only; no CONFIG authority, delivery or execution."""
import argparse
import json
from pathlib import Path
import re

PREFIX = 'github.com/nd4y/syn443-control-plane/'
REQUIRED = {
    'ordinary': {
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
        'cmd/enrollment-api/local_trial_witness_startup_postgres_test.go': (
            'TestEnrollmentLocalTrialWitnessStartupPostgres',
        ),
        'internal/deviceprovisioning/local_trial_bootstrap_witness_postgres_test.go': (
            'TestLocalTrialBootstrapWitnessJoinsExactDPoPAndFirstRegistryVersion',
            'TestLocalTrialBootstrapWitnessDeniesForeignOrUnsignedInstalledEvidence',
            'TestLocalTrialBootstrapWitnessKeepsV1AndDeniesBackfill',
        ),
        'internal/deviceprovisioning/local_trial_witness_clock_diagnostic_postgres_test.go': (
            'TestLocalTrialWitnessClockDiagnosticPostgres',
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
ENROLLMENT_STARTUP = Path('cmd/enrollment-api/local_trial_witness_startup.go')
ENROLLMENT_MAIN = Path('cmd/enrollment-api/main.go')
WITNESS_INSTALLER = re.compile(r'\b(InstallLocalTrialWitness|InstallLocalTrialBootstrapWitness|NewLocalTrialAdmissionControl)\s*\(')
ENROLLMENT_ENTRY = re.compile(r'\binstallEnrollmentLocalTrialWitness\s*\(')


def verify_startup(root):
    main = (root / ENROLLMENT_MAIN).read_text(encoding='utf-8')
    entry = 'installEnrollmentLocalTrialWitness(ctx, api, os.Getenv(localTrialWitnessEpochEnvironment))'
    assert len(ENROLLMENT_ENTRY.findall(main)) == main.count(entry) == 1, 'Missing exact Enrollment entry point'
    assert main.index(entry) < main.index('server := &http.Server'), 'Late Enrollment entry point'
    startup = (root / ENROLLMENT_STARTUP).read_text(encoding='utf-8')
    markers = (
        'const localTrialWitnessEpochEnvironment = "SYN443_LOCAL_TRIAL_WITNESS_EPOCH_FILE"',
        'if epochPath == "" {\n\t\treturn nil\n\t}',
        'head, err := supportstatusauthority.FileEpochHead(epochPath)',
        'context.WithTimeout(ctx, 5*time.Second)',
        'if err := api.InstallLocalTrialBootstrapWitness(check, head); err != nil {',
    )
    assert all(startup.count(marker) == 1 for marker in markers), 'Enrollment startup lost an opt-in guard'
    assert [startup.index(marker) for marker in markers] == sorted(startup.index(marker) for marker in markers)
    assert WITNESS_INSTALLER.findall(startup) == ['InstallLocalTrialBootstrapWitness'], 'Unexpected Enrollment startup authority'
    for folder in ('internal', 'cmd'):
        for path in (root / folder).rglob('*.go'):
            if path.name.endswith('_test.go') or path.name in {'local_trial_device_admission.go', 'local_trial_admission.go'}:
                continue
            relative = path.relative_to(root)
            if relative == ENROLLMENT_STARTUP:
                continue
            text = path.read_text(encoding='utf-8')
            assert not WITNESS_INSTALLER.search(text), 'Unexpected runtime installation'
            if relative != ENROLLMENT_MAIN:
                assert not ENROLLMENT_ENTRY.search(text), 'Unexpected Enrollment entry point'


def verify_source(root):
    for paths in REQUIRED.values():
        for path, expected in paths.items():
            names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / path).read_text(encoding='utf-8'), re.M)
            assert len(names) == len(set(names)) == len(expected) and set(names) == set(expected), 'Admission roots changed'
    workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert all(workflow.count(marker) == 1 for marker in MARKERS), 'Admission or prior gate missing'
    invitations = (root / 'tools/test_invitations.sh').read_text(encoding='utf-8')
    assert invitations.count('LocalTrialAdmissionOwnerUpgradeIsAtomicRepeatableAndNarrow') == 1
    assert invitations.count('TestEnrollment(Archive|RouteDiagnostic|LocalTrialWitness)Startup.*Postgres$') == 1
    verify_startup(root)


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

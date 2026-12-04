"""Exact signed-baseline evidence; final CONFIG LockExact remains separate."""
import argparse
import json
from pathlib import Path
import re

from check_support_archive_authorization import pairs

REQUIRED = {
    'ordinary': ('github.com/nd4y/syn443-control-plane/internal/enrollment', 'internal/enrollment/local_trial_baseline_test.go', (
        'TestLocalTrialBaselineVerifiesSignedMinimalPolicyWithoutRouteSemantics',
        'TestLocalTrialBaselineRejectsForeignAuthorityAndAcknowledgement',
        'TestLocalTrialBaselineRequiresExactSignedPurposePayloadAndRestoreReserve',
        'TestLocalTrialBaselineBoundsCancelledReadsAndClearsErrorBuffers',
        'TestLocalTrialBaselineRejectsMissingRootsInputAndRedactsMetadata',
    )),
    'transport': ('github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'internal/deviceprovisioning/local_trial_baseline_transport_test.go', (
        'TestLocalTrialBaselineTransportRoundTripOnlyReturnsCutoff',
        'TestLocalTrialBaselineTransportRejectsWrongPeerAndPurpose',
        'TestLocalTrialBaselineTransportRejectsNoncanonicalEvidenceAndExpiredCutoff',
        'TestLocalTrialBaselineTransportRequiresCanonicalSnapshotHash',
    )),
    'startup': ('github.com/nd4y/syn443-control-plane/cmd/route-activation-verifier', 'cmd/route-activation-verifier/baseline_test.go', (
        'TestLocalTrialBaselineStartupRequiresClosedPurposeAndOneIndependentPin',
        'TestLocalTrialBaselineStartupDefaultsOffAndRejectsBothOptIns',
        'TestLocalTrialBaselineStartupSharesPrivateFilesAndClearsOwnedBuffers',
        'TestLocalTrialBaselineStartupPreflightsAndRejectsLateOpen',
        'TestLocalTrialBaselineStartupClosesLateAndForeignListeners',
        'TestLocalTrialBaselineStartupServesOnlyPinnedConfigAndDedicatedPurpose',
        'TestLocalTrialBaselineStartupCancellationDrainsOnlyOwnedRequests',
        'TestLocalTrialBaselineStartupClockCannotOutliveOwnCertificate',
    )),
    'postgres': ('github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'internal/deviceprovisioning/local_trial_baseline_postgres_test.go', (
        'TestLocalTrialBaselineSQLUsesExistingRestrictedEnrollmentOwner',
        'TestLocalTrialBaselineSQLRejectsChangedActivationFloorAndHolder',
        'TestLocalTrialBaselineSQLUsesUnlockedSnapshotAndLeavesFinalConfigFenceSeparate',
        'TestLocalTrialBaselineSQLRechecksClockEpochCancellationAndRole',
        'TestLocalTrialBaselineSQLFencesVerifiedCiphertextInCallerTransaction',
        'TestLocalTrialBaselineSQLFenceRejectsChangedClockAndRestoreAuthority',
    )),
}


def verify_source(root):
    workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert "python3 -m unittest discover -s tools -p 'test_local_trial_baseline.py'" in workflow, 'Baseline checker meta-tests missing from Actions'
    assert workflow.count('python3 tools/check_local_trial_baseline.py exit-country-core-tests.jsonl --stage transport') == 1, 'Baseline transport gate missing from Actions'
    assert workflow.count('python3 tools/check_local_trial_baseline.py exit-country-core-tests.jsonl --stage startup') == 1, 'Baseline startup gate missing from Actions'
    assert 'timeout 2s env -u SYN443_ROUTE_ACTIVATION_CONFIG -u SYN443_LOCAL_TRIAL_BASELINE_CONFIG "$verifier"' in workflow, 'No-option executable smoke must clear both opt-ins'
    for _, source, expected in REQUIRED.values():
        names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / source).read_text(encoding='utf-8'), re.M)
        assert names == list(expected), 'Baseline source inventory changed'
    stored = (root / 'internal/enrollment/local_trial_baseline_sql.go').read_text(encoding='utf-8')
    assert 'NewStoredRouteDiagnosticActivationVerifier(' in stored and 'owner.read, owner.open' in stored
    assert all(value not in stored for value in ('.Query', '.Exec', '.BeginTx', '.Seal(', 'Store.Now(', 'ListenAndServe', 'ServeTLS'))
    core = (root / 'internal/enrollment/local_trial_baseline.go').read_text(encoding='utf-8')
    assert 'policy.VerifyBound(' in core and 'until <= e.RestoreUntilMs' in core
    assert all(value not in core for value in ('RouteRef', 'CheckCount', 'Sign(', 'QueryContext', 'ExecContext'))


def verify(lines, stage):
    assert stage in REQUIRED, 'Unknown baseline stage'
    package, _, expected = REQUIRED[stage]
    all_names = {name: group[0] for group in REQUIRED.values() for name in group[2]}
    states, completed = {name: [] for name in expected}, []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict) and isinstance(row.get('Package'), str) and isinstance(row.get('Action'), str), 'Invalid baseline outcome'
        action, actual, name = row['Action'], row['Package'], row.get('Test')
        base = name.split('/', 1)[0] if isinstance(name, str) else None
        if base in all_names:
            assert actual == all_names[base], 'Foreign baseline outcome'
        if actual != package:
            continue
        assert action not in ('fail', 'error'), 'Baseline package failed'
        assert action != 'skip' or name is not None and base not in expected, 'Required baseline case skipped'
        if name in states and action in ('run', 'pass'):
            assert not completed, 'Baseline outcome after completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual baseline root'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete baseline evidence'
    return len(states)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('outcomes', nargs='?', type=Path)
    parser.add_argument('--stage', choices=tuple(REQUIRED))
    args = parser.parse_args()
    verify_source(Path(__file__).resolve().parent.parent)
    if args.outcomes:
        assert args.stage and args.outcomes.is_file() and 0 < args.outcomes.stat().st_size <= 64 * 1024 * 1024
        print(f'{verify(args.outcomes.read_text(encoding="utf-8").splitlines(), args.stage)} exact {args.stage} baseline roots passed; installing the CONFIG authority remains separate')

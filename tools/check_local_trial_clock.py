"""Immutable first CONFIG clock storage; independent baseline authority remains separate."""
import argparse
import json
from pathlib import Path
import re

from check_support_archive_authorization import pairs

REQUIRED = {
    'ordinary': ('github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'internal/deviceprovisioning/local_trial_clock_test.go', (
        'TestLocalTrialClockRequiresExplicitWholeSecondPolicyAndExactHash',
        'TestLocalTrialClockProjectionKeepsOriginalOriginAndIndependentRestoreCeilings',
        'TestLocalTrialClockStorageCannotRunWithoutOwnedTransactionAndMetadata',
    )),
    'postgres': ('github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'internal/deviceprovisioning/local_trial_clock_postgres_test.go', (
        'TestLocalTrialClockSQLRetainsFirstExactAuthenticatedPlanWithoutRefresh',
        'TestLocalTrialClockSQLSerializesConcurrentFirstWithoutShareUpgrade',
        'TestLocalTrialClockSQLRejectsForeignProofLineagePreviewAndCurrentHolder',
        'TestLocalTrialClockSQLSeparatesShortTrialAndOrdinaryRestoreCutoffs',
        'TestLocalTrialClockSQLRechecksOriginalAnchorAfterContendedInsert',
        'TestLocalTrialClockSQLCancellationRollsBackUncommittedFirst',
        'TestLocalTrialClockSQLExposesOnlyFixedPublisherPortAndOwnerUpgrade',
    )),
}


def verify_source(root):
    workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert "python3 -m unittest discover -s tools -p 'test_local_trial_clock.py'" in workflow
    for stage, outcomes in (('ordinary', 'core'), ('postgres', 'postgres')):
        assert workflow.count(f'python3 tools/check_local_trial_clock.py exit-country-{outcomes}-tests.jsonl --stage {stage}') == 1
    for _, source, expected in REQUIRED.values():
        names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / source).read_text(encoding='utf-8'), re.M)
        assert names == list(expected), 'Clock source inventory changed'
    sql = (root / 'internal/deviceprovisioning/local_trial_clock.sql').read_text(encoding='utf-8')
    assert 'managed_local_trial_admission_metadata(expected_id,p_epoch,p_anchor)' in sql
    assert 'ON CONFLICT(admission_id) DO NOTHING' in sql and 'DO UPDATE' not in sql
    assert sql.count('at_ms:=public.managed_local_trial_admission_clock(p_anchor);') == 2
    assert 'FOR UPDATE' not in sql and 'pg_advisory' not in sql
    assert 'restore_end>=account_end OR restore_end>=m.baseline_offline_until_ms' in sql
    go = (root / 'internal/deviceprovisioning/local_trial_clock.go').read_text(encoding='utf-8')
    assert 'm.requestedAt' in go and 'policy.hash' in go
    assert all(x not in go for x in ('.Commit(', '.BeginTx(', 'http.', 'Sign(', 'VerifyLocalTrialBaseline('))
    owner = (root / 'internal/deviceprovisioning/local_trial_admission.go').read_text(encoding='utf-8')
    assert 'localtrial.AdmissionSchema, localTrialClockSchema' in owner


def verify(lines, stage):
    assert stage in REQUIRED, 'Unknown clock stage'
    package, _, expected = REQUIRED[stage]
    all_names = {name: group[0] for group in REQUIRED.values() for name in group[2]}
    states, completed = {name: [] for name in expected}, []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict) and isinstance(row.get('Package'), str) and isinstance(row.get('Action'), str), 'Invalid clock outcome'
        action, actual, name = row['Action'], row['Package'], row.get('Test')
        base = name.split('/', 1)[0] if isinstance(name, str) else None
        if base in all_names:
            assert actual == all_names[base], 'Foreign clock outcome'
        if actual != package:
            continue
        assert action not in ('fail', 'error'), 'Clock package failed'
        assert action != 'skip' or name is not None and base not in expected, 'Required clock case skipped'
        if name in states and action in ('run', 'pass'):
            assert not completed, 'Clock outcome after completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual clock root'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete clock evidence'
    return len(states)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('outcomes', nargs='?', type=Path)
    parser.add_argument('--stage', choices=tuple(REQUIRED))
    args = parser.parse_args()
    verify_source(Path(__file__).resolve().parent.parent)
    if args.outcomes:
        assert args.stage and args.outcomes.is_file() and 0 < args.outcomes.stat().st_size <= 64 * 1024 * 1024
        print(f'{verify(args.outcomes.read_text(encoding="utf-8").splitlines(), args.stage)} exact {args.stage} clock roots passed; independent signed baseline and final authority remain separate')

"""Exact source-bound CONFIG local-trial evidence; no runtime admission claim."""
import argparse
import json
from pathlib import Path
import re

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'
REQUIRED = {
    'ordinary': ('internal/deviceprovisioning/local_trial_config_test.go', frozenset((
        'TestLocalTrialConfigRejectsUninstalledOwner',
        'TestLocalTrialConfigPreservesExactImmutableAuthority',
        'TestLocalTrialConfigRequiresOriginalCutoffsAndRestoreHeadroom',
        'TestLocalTrialConfigRedactsAuthorityAndUnsignedApproval',
    ))),
    'postgres': ('internal/deviceprovisioning/local_trial_config_postgres_test.go', frozenset((
        'TestLocalTrialConfigCompilesAndRetainsWithoutOrdinaryPublication',
        'TestLocalTrialConfigRetainsExactFirstApprovalWithoutRenewal',
        'TestLocalTrialConfigRejectsPreviewAndRecipientSubstitution',
        'TestLocalTrialConfigRejectsCurrentGrantEpochFloorAndBaselineDrift',
        'TestLocalTrialConfigRejectsChangedSourcesCapabilitiesAndPolicyRevision',
        'TestLocalTrialConfigRollsBackCancellationAndLateAuthorityFence',
        'TestLocalTrialConfigSuppressesLateCommitAndForeignRetainedBytes',
        'TestLocalTrialConfigRequiresRestrictedRoleAndIndependentTrialGrant',
    ))),
}


def pairs(items):
    result = {}
    for key, value in items:
        assert key not in result, 'Duplicate trial CONFIG evidence field'
        result[key] = value
    return result


def verify_source(root):
    for path, expected in REQUIRED.values():
        names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / path).read_text(encoding='utf-8'), re.M)
        assert len(names) == len(set(names)) == len(expected) and set(names) == expected, 'Trial CONFIG test inventory drift'


def verify(lines, stage):
    assert stage in REQUIRED, 'Unknown trial CONFIG stage'
    expected = REQUIRED[stage][1]
    all_names = set().union(*(row[1] for row in REQUIRED.values()))
    states = {name: [] for name in expected}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid trial CONFIG row'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound trial CONFIG row'
        if name in all_names:
            assert package == PACKAGE, 'Foreign trial CONFIG root'
        if package != PACKAGE:
            continue
        assert action not in {'fail', 'skip', 'error'}, 'Unsuccessful trial CONFIG package'
        if name in expected and action in {'run', 'pass'}:
            assert not completed, 'Trial CONFIG root after completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing trial CONFIG root'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete trial CONFIG evidence'
    return len(states)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('outcomes', nargs='?', type=Path)
    parser.add_argument('--stage', choices=tuple(REQUIRED))
    args = parser.parse_args()
    verify_source(Path(__file__).resolve().parent.parent)
    if args.outcomes is None:
        assert args.stage is None, 'Stage requires actual outcomes'
        print('Trial CONFIG: 12 exact source roots; Go/PostgreSQL execution not checked')
    else:
        assert args.stage is not None and 0 < args.outcomes.stat().st_size <= 64 * 1024 * 1024, 'Unbounded or unstaged trial CONFIG evidence'
        count = verify(args.outcomes.read_text(encoding='utf-8').splitlines(), args.stage)
        print(f'Trial CONFIG: {count} actual {args.stage} roots passed')

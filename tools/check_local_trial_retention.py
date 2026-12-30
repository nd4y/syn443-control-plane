"""Exact hosted CONFIG custody evidence; no M3 authority or deployment claim."""
import argparse
import json
from pathlib import Path
import re

PREFIX = 'github.com/nd4y/syn443-control-plane/'
REQUIRED = {
    'ordinary': {
        'internal/deviceprovisioning/local_trial_config_authority_test.go': (
            'TestAuthenticatedTrialScopePreservesOriginalDeadlinesAndIndependentBounds',
        ),
        'internal/deviceprovisioning/local_trial_config_retention_test.go': (
            'TestLocalTrialRetentionScopeBindsEveryOriginalField',
            'TestLocalTrialRetentionPortsRejectMissingTransactionAndClock',
        ),
        'cmd/enrollment-admin/local_trial_config_owner_install_test.go': (
            'TestLocalTrialConfigOwnerCLIRejectsImplicitOrExtraArguments',
        ),
    },
    'postgres': {
        'internal/deviceprovisioning/local_trial_projection_postgres_test.go': (
            'TestLocalTrialProjectionRollsBackAuditFailureAndChecksExactFirst',
            'TestLocalTrialProjectionNeverBackfillsExistingApproval',
            'TestLocalTrialProjectionConfinesNewCapabilityToPublisher',
        ),
        'internal/deviceprovisioning/local_trial_config_retention_postgres_test.go': (
            'TestLocalTrialSQLRetentionJoinsActualCompilerAndKeepsFirstWithoutResigning',
            'TestLocalTrialSQLRetentionRejectsScopeAndIdentityCollisions',
            'TestLocalTrialSQLRetentionDoesNotAdoptDroppedAndRegrantedACL',
            'TestLocalTrialSQLRetentionEnforcesOriginalTrialPreviewAndRestoreCutoffs',
            'TestLocalTrialSQLRetentionRollsBackRequiredAuditAndRejectsBrokenCustody',
            'TestLocalTrialSQLRetentionSerializesConcurrentFirstAndPreservesRollback',
            'TestLocalTrialSQLRetentionCountsDispatchDelayFromTransactionAnchor',
            'TestLocalTrialSQLRetentionExposesOnlyThreePublisherCalls',
        ),
        'cmd/enrollment-admin/local_trial_config_owner_install_postgres_test.go': (
            'TestLocalTrialConfigOwnerUpgradePreservesAuthorityAndRollsBackLateDDL',
        ),
    },
}
MARKERS = (
    'python3 tools/check_local_trial_retention.py exit-country-core-tests.jsonl --stage ordinary',
    'python3 tools/check_local_trial_retention.py exit-country-postgres-tests.jsonl --stage postgres',
    "python3 -m unittest discover -s tools -p 'test_local_trial_retention.py'",
    'python3 tools/check_local_trial_signing.py exit-country-core-tests.jsonl --stage ordinary --coverage coverage.out',
    'python3 tools/check_local_trial_signing.py exit-country-postgres-tests.jsonl --stage postgres',
)


FACTORY_ENTRY = 'internal/deviceprovisioning/local_trial_owner_factories.go'
FACTORY_RETENTION = '\tretained, err := NewSQLLocalTrialConfigRetention(start, o.Store.DB)\n'
RETENTION_BINDINGS = {
    'internal/deviceprovisioning/local_trial_config_retention.go': (
        'func NewSQLLocalTrialConfigRetention(ctx context.Context, db *sql.DB) (*SQLLocalTrialConfigRetention, error) {\n',
        '\tif _, err := NewSQLLocalTrialConfigRetention(ctx, db); err != nil || !localTrialProjectionAvailable(ctx, db) {\n',
    ),
    FACTORY_ENTRY: (FACTORY_RETENTION,),
}


def verify_retention_wiring(relative, source):
    for binding in RETENTION_BINDINGS.get(relative, ()):
        assert source.count('\n' + binding) == 1 and source.count(binding) == 1, 'Expected one exact retention binding'
        source = source.replace(binding, '', 1)
    assert not re.search(r'\bNewSQLLocalTrialConfigRetention\b', source), 'Custody consumer unexpectedly installed'


def verify_source(root):
    for stage in REQUIRED.values():
        for path, expected in stage.items():
            names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / path).read_text(encoding='utf-8'), re.M)
            assert len(names) == len(set(names)) == len(expected) and set(names) == set(expected), 'Custody source roots changed'
    workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert all(workflow.count(marker) == 1 for marker in MARKERS), 'Missing or duplicate custody gate'
    script = (root / 'tools/test_invitations.sh').read_text(encoding='utf-8')
    assert script.count('LocalTrialConfigOwnerUpgradePreservesAuthorityAndRollsBackLateDDL') == 1, 'Owner upgrade is not executed'
    assert all((root / p).is_file() for p in RETENTION_BINDINGS), 'Missing retention source'
    for path in root.rglob('*.go'):
        if not path.name.endswith('_test.go'):
            verify_retention_wiring(path.relative_to(root).as_posix(), path.read_text(encoding='utf-8'))


def pairs(items):
    row = {}
    for key, value in items:
        assert key not in row, 'Duplicate evidence member'
        row[key] = value
    return row


def verify(lines, stage):
    assert stage in REQUIRED, 'Unknown custody stage'
    expected = {}
    owners = {}
    for group in REQUIRED.values():
        for path, names in group.items():
            package = PREFIX + Path(path).parent.as_posix()
            owners.update((name, package) for name in names)
    for path, names in REQUIRED[stage].items():
        package = PREFIX + Path(path).parent.as_posix()
        expected.setdefault(package, {}).update((name, []) for name in names)
    completed = {package: [] for package in expected}
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid custody evidence'
        package, action, name = row.get('Package'), row.get('Action'), row.get('Test')
        assert isinstance(package, str) and isinstance(action, str), 'Unbound custody evidence'
        if name in owners:
            assert owners[name] == package, 'Foreign custody root'
        if package not in expected:
            continue
        assert action not in {'fail', 'skip', 'error'}, 'Unsuccessful required package'
        if name in expected[package] and action in {'run', 'pass'}:
            assert not completed[package], 'Root after package completion'
            expected[package][name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in expected[package].values()), 'Missing custody root'
            completed[package].append(action)
    assert all(value == ['pass'] for value in completed.values()), 'Missing or duplicate package completion'
    assert all(value == ['run', 'pass'] for group in expected.values() for value in group.values()), 'Incomplete custody roots'
    return sum(map(len, expected.values()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('outcomes', nargs='?', type=Path)
    parser.add_argument('--stage', choices=tuple(REQUIRED))
    args = parser.parse_args()
    verify_source(Path(__file__).resolve().parent.parent)
    if args.outcomes is None:
        assert args.stage is None, 'Stage requires real outcomes'
        print('Local trial custody: 16 exact source roots; Go/PostgreSQL execution not checked')
    else:
        assert args.stage is not None and 0 < args.outcomes.stat().st_size <= 64 * 1024 * 1024, 'Unbounded evidence'
        count = verify(args.outcomes.read_text(encoding='utf-8').splitlines(), args.stage)
        print(f'Local trial custody: {count} actual {args.stage} roots passed')

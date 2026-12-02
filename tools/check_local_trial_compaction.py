"""Owner-only compaction evidence; no runtime activation or CONFIG GC."""
import argparse
import json
from pathlib import Path
import re

PREFIX = 'github.com/nd4y/syn443-control-plane/'
REQUIRED = {
    'ordinary': {
        'internal/localtrial/admission_maintenance_test.go': (
            'TestLocalTrialAdmissionMaintenanceRejectsUnsafeBoundsBeforeDatabase',
            'TestLocalTrialAdmissionCompactionLineageCannotSwapOriginalIdentity',
        ),
        'cmd/enrollment-admin/local_trial_admission_maintenance_test.go': (
            'TestLocalTrialAdmissionMaintenanceCLIRequiresExplicitBoundedArguments',
        ),
    },
    'postgres': {
        'internal/deviceprovisioning/local_trial_admission_maintenance_postgres_test.go': (
            'TestLocalTrialAdmissionCompactionPreservesLiveRowsAndExactRetentionBoundary',
            'TestLocalTrialAdmissionCompactionRetainsFirstHashesAndRejectsFreshDPoPReuse',
            'TestLocalTrialAdmissionCompactionRollsBackTombstonesAndDeletesOnAuditFailure',
            'TestLocalTrialAdmissionCompactionSerializesExpiredWitnessAndPairedRetries',
            'TestLocalTrialAdmissionCompactionSkipsLockedRowsAndBoundsEachBatch',
            'TestLocalTrialAdmissionCompactionRequiresActualOwnerAndImmutablePrivateTombstones',
            'TestLocalTrialAdmissionCompactionDoesNotTouchCONFIGCustodyOrRepairOriginalAudit',
        ),
    },
}
MARKERS = (
    'python3 tools/check_local_trial_compaction.py exit-country-core-tests.jsonl --stage ordinary',
    'python3 tools/check_local_trial_compaction.py exit-country-postgres-tests.jsonl --stage postgres',
    "python3 -m unittest discover -s tools -p 'test_local_trial_compaction.py'",
)


def verify_source(root):
    from check_local_trial_admission import verify_source as admission_source
    admission_source(root)
    for paths in REQUIRED.values():
        for path, expected in paths.items():
            names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / path).read_text(encoding='utf-8'), re.M)
            assert len(names) == len(set(names)) == len(expected) and set(names) == set(expected), 'Compaction roots changed'
    workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert all(workflow.count(marker) == 1 for marker in MARKERS), 'Compaction gate missing'
    sql = (root / 'internal/localtrial/admission_schema.sql').read_text(encoding='utf-8')
    assert sql.index('SELECT * INTO old FROM public.managed_local_trial_witnesses') < sql.index('IF EXISTS(SELECT 1 FROM public.managed_local_trial_witness_tombstones')
    assert sql.index('SELECT * INTO old FROM public.managed_local_trial_admissions') < sql.index('IF EXISTS(SELECT 1 FROM public.managed_local_trial_admission_tombstones')
    grants = re.findall(r'^GRANT EXECUTE ON FUNCTION (.*?);', sql, re.M | re.S)
    assert [' '.join(g.split()) for g in grants] == [
        'public.managed_local_trial_witness_record(bytea,text,bigint), public.managed_local_trial_witness_fence(text,text,text,bigint,bigint) TO syn443_identity_api',
        'public.managed_local_trial_admission_record(bytea,bigint), public.managed_local_trial_admission_record_custodied(bytea,bigint,bytea), public.managed_local_trial_admission_fence(text,text,bigint,bigint) TO syn443_control_api',
        'public.managed_local_trial_admission_proof(text,bigint,bigint) TO syn443_identity_publisher',
        'public.managed_local_trial_admission_metadata(text,bigint,bigint) TO syn443_identity_publisher',
    ], 'Runtime function grants changed'
    for folder in ('internal', 'cmd'):
        for path in (root / folder).rglob('*.go'):
            if path.name.endswith('_test.go') or path.name in {'admission_maintenance.go', 'local_trial_admission_maintenance.go'}:
                continue
            assert not re.search(r'\bMaintainAdmissions\s*\(', path.read_text(encoding='utf-8')), 'Unexpected maintenance caller'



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
        print('Trial compaction: 10 exact source roots; runtime evidence not checked')
    else:
        assert args.stage is not None
        with args.outcomes.open(encoding='utf-8') as stream:
            count = verify(stream, args.stage)
        print(f'Trial compaction: {count} exact hosted roots passed ({args.stage})')

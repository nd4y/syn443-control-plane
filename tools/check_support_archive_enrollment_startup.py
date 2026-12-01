"""Require actual bounded archive startup outcomes, separately for Go and PostgreSQL."""
import argparse
import json
from pathlib import Path
import re

from check_support_archive_authorization import pairs

PACKAGE = 'github.com/nd4y/syn443-control-plane/cmd/enrollment-api'
SOURCES = {
    'ordinary': 'cmd/enrollment-api/support_archive_startup_test.go',
    'postgres': 'cmd/enrollment-api/support_archive_startup_postgres_test.go',
}
REQUIRED = {
    'ordinary': frozenset((
        'TestEnrollmentArchiveStartupRequiresPairedExplicitFiles',
        'TestEnrollmentArchiveStartupBoundsPrivateConfigAndTrust',
        'TestEnrollmentArchiveStartupRequiresSeparateCanonicalStorageKey',
        'TestEnrollmentArchiveStartupReloadsEpochAndClearsTemporaryBytes',
        'TestEnrollmentArchiveStartupRejectsMissingAPIAndCancellation',
    )),
    'postgres': frozenset((
        'TestEnrollmentArchiveStartupInstallsOnlyRestrictedRuntimePostgres',
        'TestEnrollmentArchiveStartupRejectsPrivilegeDriftPostgres',
    )),
}


def verify_source(root):
    for stage, source in SOURCES.items():
        names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / source).read_text(encoding='utf-8'), re.M)
        assert len(names) == len(REQUIRED[stage]) and set(names) == REQUIRED[stage], 'Startup test inventory drift'


def verify(lines, stage):
    required = REQUIRED[stage]
    states = {name: [] for name in required}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid startup outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound startup outcome'
        if name in required:
            assert package == PACKAGE, 'Foreign startup outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful startup package'
        if name in required and action in ('run', 'pass'):
            assert not completed, 'Startup test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual startup root'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete startup evidence'
    return len(required)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('stream', type=Path)
    parser.add_argument('--stage', required=True, choices=REQUIRED)
    args = parser.parse_args()
    assert args.stream.is_file() and 0 < args.stream.stat().st_size <= 64 * 1024 * 1024, 'Unbounded startup evidence'
    verify_source(Path(__file__).resolve().parent.parent)
    print(f'{verify(args.stream.read_text(encoding="utf-8").splitlines(), args.stage)} actual archive startup {args.stage} roots passed')

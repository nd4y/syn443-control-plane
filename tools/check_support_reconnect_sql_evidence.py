"""Require actual restricted reconnect device SQL/HTTP PostgreSQL roots and scoped coverage."""
import argparse
import json
from pathlib import Path
import re

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'
SOURCE = 'internal/deviceprovisioning/support_reconnect_device_runtime_postgres_test.go'
COVERAGE = 'github.com/nd4y/syn443-control-plane/internal/enrollment/support_reconnect_device_sql.go:'
REQUIRED = frozenset((
    'TestSupportReconnectDeviceSQLDeliversOnlyApprovedFirstPermit',
    'TestSupportReconnectDeviceSQLSettlesBothDispositionsAndExactLiveRetry',
    'TestSupportReconnectDeviceSQLRejectsRotatedAuthorityAndForeignRoles',
    'TestSupportReconnectDeviceSQLAuditFailureAndExpiryRollBack',
    'TestSupportReconnectDeviceSQLConcurrentExactResponsesHaveOneReceipt',
    'TestSupportReconnectDeviceSQLCommitEpochChangeWithholdsProjection',
))


def pairs(items):
    value = {}
    for key, item in items:
        assert key not in value, 'Duplicate outcome member'
        value[key] = item
    return value


def verify_source(root):
    methods = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / SOURCE).read_text(encoding='utf-8'), re.M)
    assert len(methods) == len(set(methods)) == len(REQUIRED) and set(methods) == REQUIRED, 'Maintenance source inventory drift'


def verify(lines):
    states = {name: [] for name in REQUIRED}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound outcome'
        if name in REQUIRED:
            assert package == PACKAGE, 'Foreign device SQL test outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful device SQL package'
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'Maintenance test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual device SQL test'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete device SQL evidence'
    return len(REQUIRED)


def verify_coverage(text):
    lines = text.splitlines()
    assert lines and lines[0] in ('mode: set', 'mode: count', 'mode: atomic'), 'Invalid device SQL coverage profile'
    blocks = {}
    for line in lines[1:]:
        if not line.startswith(COVERAGE):
            continue
        location, count, hits = line.split()
        assert re.fullmatch(re.escape(COVERAGE) + r'\d+\.\d+,\d+\.\d+', location), 'Invalid device SQL source block'
        assert location not in blocks, 'Duplicate device SQL source block'
        count, hits = int(count), int(hits)
        assert count >= 0 and hits >= 0, 'Invalid device SQL coverage count'
        blocks[location] = (count, hits)
    total = sum(count for count, _ in blocks.values())
    covered = sum(count for count, hits in blocks.values() if hits)
    assert total > 0, 'Missing nonempty device SQL source coverage'
    assert covered * 5 >= total * 4, 'Maintenance source coverage below80%'
    return 100 * covered / total


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('--coverage', type=Path, required=True)
    args = parser.parse_args()
    for path in (args.evidence, args.coverage):
        assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Invalid device SQL evidence file'
    verify_source(Path(__file__).resolve().parent.parent)
    count = verify(args.evidence.read_text(encoding='utf-8').splitlines())
    coverage = verify_coverage(args.coverage.read_text(encoding='utf-8'))
    print(f'{count} actual support reconnect device SQL PostgreSQL roots passed; scoped coverage{coverage:.1f}% (minimum80%)')

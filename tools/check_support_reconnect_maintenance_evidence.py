"""Require actual owner-maintenance PostgreSQL roots and scoped coverage."""
import argparse
import json
from pathlib import Path
import re

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'
SOURCE = 'internal/deviceprovisioning/support_reconnect_maintenance_postgres_test.go'
COVERAGE = 'github.com/nd4y/syn443-control-plane/internal/supportreconnectstore/maintenance.go:'
REQUIRED = frozenset((
    'TestSupportReconnectMaintenanceExpiresRevokedRequestsAtTheExactDeadline',
    'TestSupportReconnectMaintenanceRetainsHistoricalReceiptsUntilOriginalExpiryPlusRetention',
    'TestSupportReconnectMaintenanceSkipsLockedCommandsAndConcurrentBatchesDoNotOverlap',
    'TestSupportReconnectMaintenanceAuditFailureRollsBackTheWholeBatchAndChildren',
    'TestSupportReconnectMaintenanceRejectsRuntimeRolesAndUnboundedOrInexactArguments',
    'TestSupportReconnectMaintenanceCascadesRestrictedAdmissionProofsWithAuditRollback',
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
            assert package == PACKAGE, 'Foreign maintenance test outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful maintenance package'
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'Maintenance test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual maintenance test'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete maintenance evidence'
    return len(REQUIRED)


def verify_coverage(text):
    lines = text.splitlines()
    assert lines and lines[0] in ('mode: set', 'mode: count', 'mode: atomic'), 'Invalid maintenance coverage profile'
    blocks = {}
    for line in lines[1:]:
        if not line.startswith(COVERAGE):
            continue
        location, count, hits = line.split()
        assert re.fullmatch(re.escape(COVERAGE) + r'\d+\.\d+,\d+\.\d+', location), 'Invalid maintenance source block'
        assert location not in blocks, 'Duplicate maintenance source block'
        count, hits = int(count), int(hits)
        assert count >= 0 and hits >= 0, 'Invalid maintenance coverage count'
        blocks[location] = (count, hits)
    total = sum(count for count, _ in blocks.values())
    covered = sum(count for count, hits in blocks.values() if hits)
    assert total > 0, 'Missing nonempty maintenance source coverage'
    assert covered * 5 >= total * 4, 'Maintenance source coverage below80%'
    return 100 * covered / total


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('--coverage', type=Path, required=True)
    args = parser.parse_args()
    for path in (args.evidence, args.coverage):
        assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Invalid maintenance evidence file'
    verify_source(Path(__file__).resolve().parent.parent)
    count = verify(args.evidence.read_text(encoding='utf-8').splitlines())
    coverage = verify_coverage(args.coverage.read_text(encoding='utf-8'))
    print(f'{count} actual support reconnect maintenance PostgreSQL roots passed; scoped coverage{coverage:.1f}% (minimum80%)')

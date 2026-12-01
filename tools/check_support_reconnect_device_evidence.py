"""Require actual exact-source PostgreSQL reconnect device transport outcomes."""
import json
from pathlib import Path
import re
import sys

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/enrollment'
SOURCE = 'internal/enrollment/support_reconnect_device_postgres_test.go'
REQUIRED = frozenset((
    'TestSupportReconnectDeviceDefaultsPrivateAndUsesProofTransaction',
    'TestSupportReconnectDeviceOfferRequiresSignedCurrentBinding',
    'TestSupportReconnectDeviceClosedBodiesAndExactProofBinding',
    'TestSupportReconnectDeviceResultPreservesExactReceiptWithinPermit',
    'TestSupportReconnectDeviceRejectsUncorrelatedOrExpiredBackendReceipt',
    'TestSupportReconnectDeviceDeadlineIncludesRequestBodyRead',
    'TestSupportReconnectDeviceCommitPastPermitWithholdsReceipt',
))


def pairs(items):
    value = {}
    for key, item in items:
        assert key not in value, 'Duplicate outcome member'
        value[key] = item
    return value


def verify_source(root):
    methods = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / SOURCE).read_text(encoding='utf-8'), re.M)
    assert len(methods) == len(set(methods)) == len(REQUIRED) and set(methods) == REQUIRED, 'Reconnect source inventory drift'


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
            assert package == PACKAGE, 'Foreign reconnect test outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful reconnect package'
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'Reconnect test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual reconnect test'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete reconnect evidence'
    return len(REQUIRED)


if __name__ == '__main__':
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Invalid evidence file'
    verify_source(Path(__file__).resolve().parent.parent)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines())} actual reconnect device PostgreSQL roots passed')

"""Require actual Control/CONFIG/POLICY/device PostgreSQL reconnect outcomes."""
import json
from pathlib import Path
import re
import sys

from check_support_reconnect_sql_evidence import PACKAGE, pairs

SOURCE = 'internal/deviceprovisioning/support_reconnect_producer_e2e_postgres_test.go'
ROOT = 'TestSupportReconnectDeviceSQLRunsRestrictedProducerToDisposition'
DISPOSITIONS = frozenset(('acknowledged', 'dismissed'))
REQUIRED = frozenset((ROOT, *(ROOT + '/' + name for name in DISPOSITIONS)))


def verify_source(root):
    text = (root / SOURCE).read_text(encoding='utf-8')
    methods = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', text, re.M)
    assert methods == [ROOT], 'Reconnect producer root inventory drift'
    cases = re.findall(r't\.Run\("([^"]+)"', text)
    assert len(cases) == len(DISPOSITIONS) and set(cases) == DISPOSITIONS, 'Reconnect producer disposition inventory drift'


def verify(lines):
    states = {name: [] for name in REQUIRED}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid producer outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound producer outcome'
        if name in REQUIRED:
            assert package == PACKAGE, 'Foreign producer outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful producer package'
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'Producer test after package completion'
            if name != ROOT:
                assert states[ROOT] == ['run'], 'Disposition outside producer root'
            elif action == 'pass':
                assert all(states[ROOT + '/' + item] == ['run', 'pass'] for item in DISPOSITIONS), 'Missing actual disposition'
            states[name].append(action)
            assert states[name] in (['run'], ['run', 'pass']), 'Duplicate or unordered producer outcome'
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual producer root'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete producer evidence'
    return len(REQUIRED)


if __name__ == '__main__':
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Invalid producer evidence file'
    verify_source(Path(__file__).resolve().parent.parent)
    count = verify(path.read_text(encoding='utf-8').splitlines())
    print(f'Actual restricted reconnect producer root and both dispositions passed ({count} outcomes)')

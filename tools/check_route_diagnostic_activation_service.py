"""Require actual standalone activation service roots, never synthetic pass totals."""
import json
from pathlib import Path
import re
import sys

from check_support_archive_authorization import pairs

PACKAGE = 'github.com/nd4y/syn443-control-plane/cmd/route-activation-verifier'
SOURCE = 'cmd/route-activation-verifier/main_test.go'
REQUIRED = frozenset((
    'TestRouteActivationServiceRequiresClosedOwnerConfigAndPrivateLiteral',
    'TestRouteActivationServiceRejectsSecretFileAndMaterialSubstitution',
    'TestRouteActivationServiceOwnsBuffersAndRequiresDistinctExactPins',
    'TestRouteActivationServiceClockAndEpochRemainIndependent',
    'TestRouteActivationServicePreflightsBeforeOpeningAnyListener',
    'TestRouteActivationServiceServesOnlyPinnedPrivateTLS',
    'TestRouteActivationServiceCancellationStopsInFlightWork',
    'TestRouteActivationServiceDefaultsOffAndOutputsOnlyClosedErrors',
))


def verify_source(root):
    names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / SOURCE).read_text(encoding='utf-8'), re.M)
    assert len(names) == len(REQUIRED) and set(names) == REQUIRED, 'Route activation service root inventory drift'


def verify(lines):
    states = {name: [] for name in REQUIRED}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid route activation service outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound route activation service outcome'
        root = name.split('/', 1)[0] if isinstance(name, str) else None
        if root in REQUIRED:
            assert package == PACKAGE, 'Foreign route activation service outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'error'), 'Failed activation-service package'
        if action == 'skip' and (name is None or root in REQUIRED):
            raise AssertionError('Required route activation service case skipped')
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'Route activation service test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual route activation service test'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete route activation service evidence'
    return len(REQUIRED)


if __name__ == '__main__':
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded route activation service evidence'
    verify_source(Path(__file__).resolve().parent.parent)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines())} actual standalone activation service roots passed')

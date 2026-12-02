"""Require actual retained-result BFF and private-hop safety outcomes."""
import json
from pathlib import Path
import re
import sys

from check_support_archive_authorization import pairs

SOURCES = {
    'internal/chatweb/support_route_diagnostic_result_test.go': (
        'TestConsoleRouteResultOptInAndPurposeAreSeparate',
        'TestConsoleRouteResultSignsExactPrivateURIAndOriginalBodyOnce',
        'TestConsoleRouteResultRequiresFreshMFAAndRelaysOnlyVerifiedChallenge',
        'TestConsoleRouteResultRejectsMalformedAndUncorrelatedViews',
        'TestConsoleRouteResultBudgetIsCanonicalAndNeverForwarded',
        'TestConsoleRouteResultStopsOnSessionOrOriginalWindowLoss',
        'TestConsoleRouteResultPreservesMonotonicBudgetAcrossBufferedHop',
        'TestConsoleRouteResultRejectsUnsupportedWriterBeforeRelease',
    ),
    'internal/catalog/http_route_diagnostic_result_budget_test.go': (
        'TestRouteResultHTTPBudgetIsVersionedCanonicalAndFinite',
        'TestRouteResultHTTPBudgetUsesActualWriteDeadlineAndRejectsUnsupportedWriter',
    ),
}
PREFIX = 'github.com/nd4y/syn443-control-plane/'
PACKAGES = {PREFIX + str(Path(source).parent).replace('\\', '/'): frozenset(names) for source, names in SOURCES.items()}


def verify_source(root):
    for source, expected in SOURCES.items():
        raw = (root / source).read_text(encoding='utf-8')
        names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', raw, re.M)
        assert len(names) == len(expected) and set(names) == set(expected), 'Retained-result source inventory drift'
        assert 't.Skip' not in raw, 'Required retained-result outcome cannot skip'


def verify(lines):
    states = {package: {name: [] for name in names} for package, names in PACKAGES.items()}
    completed = {package: [] for package in PACKAGES}
    required = set().union(*PACKAGES.values())
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Malformed retained-result evidence'
        package, action, name = row.get('Package'), row.get('Action'), row.get('Test')
        root = name.split('/', 1)[0] if isinstance(name, str) else None
        if root in required:
            assert package in PACKAGES and root in PACKAGES[package], 'Foreign retained-result outcome'
        if package not in PACKAGES:
            continue
        assert action not in ('fail', 'error'), 'Failed retained-result package'
        if action == 'skip' and (name is None or root in required):
            raise AssertionError('Required retained-result outcome skipped')
        if name in PACKAGES[package] and action in ('run', 'pass'):
            assert not completed[package], 'Late retained-result outcome'
            states[package][name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states[package].values()), 'Missing retained-result outcome'
            completed[package].append(action)
    assert all(value == ['pass'] for value in completed.values()), 'Retained-result package did not complete exactly once'
    assert all(value == ['run', 'pass'] for package in states.values() for value in package.values()), 'Incomplete retained-result outcomes'
    return sum(map(len, PACKAGES.values()))


if __name__ == '__main__':
    path = Path(sys.argv[1])
    assert len(sys.argv) == 2 and path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded retained-result evidence'
    verify_source(Path(__file__).resolve().parent.parent)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines())} actual retained-result BFF/private-hop outcomes passed')

"""Require device policy, refresh and recovery evidence and bound each PostgreSQL root test."""
import json
from pathlib import Path
import re
import sys

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/enrollment'
SUPPORT_CHAT = 'github.com/nd4y/syn443-control-plane/internal/supportchat'
SOURCE = 'internal/enrollment/session_boundary_postgres_test.go'
CLEANUP_SOURCE = 'internal/enrollment/cleanup_postgres_test.go'
REFRESH_REQUIRED = frozenset({
    'TestRefreshBoundaryReceiptRequiresOriginalRotation',
    'TestRefreshBoundaryLastTenMinutesCapsAccessAtAbsoluteFamilyDeadline',
    'TestRefreshBoundaryUsesCurrentLockedDeadlineAfterLookupSnapshotBecomesStale',
    'TestRefreshBoundaryShorterCurrentAccountStillCapsAccessWithoutRenewingFamily',
    'TestRefreshBoundaryAtOrPastRefreshOrAccountDeadlineDeniesWithoutRotation',
    'TestRefreshBoundaryEarlyAndLateCachedReplaysKeepExactSessionAndGeneration',
    'TestRefreshBoundaryRepeatedFreshRotationsNeverExtendAbsoluteFamily',
})
CLEANUP_REQUIRED = frozenset({
    'TestFreshIdentityCanRevokeLostOutcomeWithoutOldPrivateKey',
    'TestFreshEnrollmentRejectsRevokedAndForeignDeviceIDs',
})
POLICY_SOURCE = 'internal/enrollment/store_postgres_test.go'
POLICY_REQUIRED = frozenset({
    'TestDevicePolicyRejectsBearerWithOtherwiseValidProof',
    'TestDeviceAccessExpiresExactlyAtTenMinutes',
    'TestDeviceSessionRefreshPreservesSignedOfflineDeadline',
})
REQUIRED = REFRESH_REQUIRED | CLEANUP_REQUIRED | POLICY_REQUIRED


def source_names(path):
    source = path.read_text(encoding='utf-8')
    assert re.search(r'^//go:build postgres$', source, re.M), 'PostgreSQL source guard missing'
    assert re.search(r'^package enrollment$', source, re.M), 'Substituted enrollment source package'
    names = re.findall(r'^func (Test[A-Za-z0-9_]+)\(t \*testing\.T\) \{', source, re.M)
    assert len(names) == len(set(names)), 'Repeated enrollment source root'
    return set(names)


def verify_source_names(root):
    refresh = source_names(Path(root)/SOURCE)
    assert len(refresh) == 7 and refresh == REFRESH_REQUIRED, 'Refresh-boundary source/evidence name mismatch'
    # Cleanup also contains unrelated admission tests. Require the two exact
    # recovery roots here without changing the closed refresh-boundary set.
    assert len(CLEANUP_REQUIRED) == 2 and len(POLICY_REQUIRED) == 3 and len(REQUIRED) == 12
    for path, expected in ((CLEANUP_SOURCE, CLEANUP_REQUIRED), (POLICY_SOURCE, POLICY_REQUIRED)):
        names = source_names(Path(root)/path)
        assert names & REQUIRED == expected, 'Device policy or recovery source/evidence name mismatch'


def closed_pairs(pairs):
    result = {}
    for key, value in pairs:
        assert key not in result, 'Duplicate evidence field'
        result[key] = value
    return result


def invalid_constant(_value):
    raise AssertionError('Non-JSON evidence number')


def verify(lines):
    states = {name: [] for name in REQUIRED}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=closed_pairs, parse_constant=invalid_constant)
        assert isinstance(row, dict), 'Invalid refresh-boundary outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and action and isinstance(package, str) and package, 'Unbound refresh-boundary outcome'
        assert 'Test' not in row or isinstance(name, str) and name, 'Invalid refresh-boundary test identity'
        assert action not in ('fail', 'skip', 'error', 'build-fail'), 'Failed/skipped/error enrollment evidence'
        assert row.get('Error') in (None, ''), 'Error in enrollment evidence'
        # Go reports Elapsed in seconds on pass. Package completion covers the
        # whole suite, and subtest durations are already included in their root.
        if action == 'pass' and package in (PACKAGE, SUPPORT_CHAT) and name and '/' not in name:
            elapsed = row.get('Elapsed')
            assert type(elapsed) in (int, float) and 0 <= elapsed < 120, \
                'PostgreSQL root test requires a duration in [0, 120) seconds'
        if name in REQUIRED:
            assert package == PACKAGE, 'Substituted enrollment package'
        if package != PACKAGE:
            continue
        if isinstance(name, str) and name.startswith('TestRefreshBoundary') and '/' not in name:
            assert name in REFRESH_REQUIRED, 'Unregistered refresh-boundary root'
        if name in states and action in ('run', 'pass'):
            assert not completed, 'Enrollment outcome after package completion'
            states[name].append(action)
        elif name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Incomplete enrollment package'
            completed.append(action)
    assert all(value == ['run', 'pass'] for value in states.values()), 'Missing/repeated/out-of-order enrollment root'
    assert completed == ['pass'], 'Enrollment package did not complete exactly once'
    return len(states)


if __name__ == '__main__':
    assert len(sys.argv) == 2, 'One actual Go JSON evidence file is required'
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64*1024*1024, 'Invalid refresh-boundary evidence file'
    verify_source_names(Path(__file__).resolve().parent.parent)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines())} actual PostgreSQL policy, refresh and device recovery roots passed')

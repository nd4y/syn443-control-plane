"""Require actual restricted-device policy-scope PostgreSQL roots and coverage."""
import argparse
import json
from pathlib import Path
import re

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/enrollment'
SOURCE = 'internal/enrollment/support_status_policy_postgres_test.go'
COVERAGE_FILE = PACKAGE + '/support_status_policy.go'
COVERAGE = COVERAGE_FILE + ':'
COVERAGE_BLOCK = re.compile(
    r'([^:\s\\]+[.]go):([0-9]+)[.]([0-9]+),([0-9]+)[.]([0-9]+) ([0-9]+) ([0-9]+)'
)
REQUIRED = frozenset((
    'TestSupportStatusPolicyRequiresExactConfirmedPublicationWithoutWritingEvidence',
    'TestSupportStatusPolicyRejectsForeignScopeAndUnconfirmedActivation',
    'TestSupportStatusPolicyVerifiesSignatureOperationAndPreciseLeaseBounds',
    'TestSupportStatusPolicyLocksConfirmedEvidenceThroughTheCallerTransaction',
    'TestSupportStatusPolicyInactiveAndUnknownSnapshotsNeedNoPublication',
))


def pairs(items):
    value = {}
    for key, item in items:
        assert key not in value, 'Duplicate outcome member'
        value[key] = item
    return value


def verify_source(root):
    methods = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / SOURCE).read_text(encoding='utf-8'), re.M)
    assert len(methods) == len(set(methods)) == len(REQUIRED) and set(methods) == REQUIRED, 'Policy scope source inventory drift'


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
            assert package == PACKAGE, 'Foreign policy scope test outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful policy scope package'
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'Policy scope test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual policy scope test'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete policy scope evidence'
    return len(REQUIRED)


def verify_coverage(text):
    lines = text.splitlines()
    assert lines and lines[0] in ('mode: set', 'mode: count', 'mode: atomic'), 'Invalid policy scope coverage profile'
    blocks = {}
    for line in lines[1:]:
        if not line.strip():
            continue
        match = COVERAGE_BLOCK.fullmatch(line)
        assert match, 'Invalid policy scope coverage block'
        path, *numbers = match.groups()
        assert all(part not in ('', '.', '..') for part in path.split('/')), 'Malformed coverage source path'
        if path != COVERAGE_FILE:
            assert path.rsplit('/', 1)[-1] != 'support_status_policy.go', 'Unbound policy scope source path'
            continue
        start_line, start_col, end_line, end_col, count, hits = map(int, numbers)
        start, end = (start_line, start_col), (end_line, end_col)
        assert min(*start, *end) > 0 and start <= end, 'Invalid policy scope source coordinates'
        location = (start, end)
        weight, covered = blocks.get(location, (count, False))
        # Combined coverpkg output can report the same block once per test binary.
        # Count its statements once and retain coverage if any counter is positive.
        assert weight == count, 'Inconsistent policy scope source statement count'
        blocks[location] = (count, covered or hits > 0)
    total = sum(count for count, _ in blocks.values())
    covered = sum(count for count, hit in blocks.values() if hit)
    assert total > 0, 'Missing nonempty policy scope source coverage'
    assert covered * 5 >= total * 4, 'Policy scope source coverage below80%'
    return 100 * covered / total


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('--coverage', type=Path, required=True)
    args = parser.parse_args()
    for path in (args.evidence, args.coverage):
        assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Invalid policy scope evidence file'
    verify_source(Path(__file__).resolve().parent.parent)
    count = verify(args.evidence.read_text(encoding='utf-8').splitlines())
    coverage = verify_coverage(args.coverage.read_text(encoding='utf-8'))
    print(f'{count} actual support status policy scope PostgreSQL roots passed; scoped coverage{coverage:.1f}% (minimum80%)')

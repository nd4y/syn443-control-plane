"""Require the actual restricted archive CONFIG PostgreSQL roots and disabled startup."""
import json
from pathlib import Path
import re
import sys

from check_support_archive_authorization import pairs

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'
SOURCE = 'internal/deviceprovisioning/support_archive_config_worker_postgres_test.go'
WORKER = 'internal/deviceprovisioning/support_archive_config_worker.go'
REQUIRED = frozenset((
    'TestSupportArchiveConfigWorkerJoinsRestrictedControlAndRealPolicy',
    'TestSupportArchiveConfigWorkerReopensOnlyExactOriginalProof',
    'TestSupportArchiveConfigWorkerPreservesFirstRetryAndSerializesWorkers',
    'TestSupportArchiveConfigWorkerRejectsExpiredAndRotatedAuthority',
    'TestSupportArchiveConfigWorkerAuditAndProofDeletionRollbackTogether',
    'TestSupportArchiveConfigWorkerFencesEpochAndDeadlineAcrossCommit',
    'TestSupportArchiveConfigWorkerRestrictsRolesAndSkipsExpiredCandidates',
    'TestSupportArchiveConfigWorkerSeparatesConfigAndPolicySigners',
))


def verify_source(root):
    names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / SOURCE).read_text(encoding='utf-8'), re.M)
    assert len(names) == len(REQUIRED) and set(names) == REQUIRED, 'Archive CONFIG test inventory drift'
    for source in (root / 'internal').rglob('*.go'):
        if source.name.endswith('_test.go'):
            continue
        text = source.read_text(encoding='utf-8')
        uses = re.findall(r'\brunSupportArchiveApproval\s*\(', text)
        assert len(uses) == (1 if source == root / WORKER else 0), 'Archive CONFIG startup is not enabled in this slice'


def verify(lines):
    states = {name: [] for name in REQUIRED}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid CONFIG outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound CONFIG outcome'
        if name in REQUIRED:
            assert package == PACKAGE, 'Foreign CONFIG outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful CONFIG package'
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'CONFIG test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual CONFIG root'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete CONFIG evidence'
    return len(REQUIRED)


if __name__ == '__main__':
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded CONFIG evidence'
    verify_source(Path(__file__).resolve().parent.parent)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines())} actual restricted archive CONFIG roots passed')

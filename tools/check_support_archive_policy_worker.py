"""Require actual restricted archive POLICY outcomes and the source-only custody boundary."""
import json
from pathlib import Path
import re
import sys

from check_support_archive_authorization import pairs

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'
SOURCE = 'internal/deviceprovisioning/support_archive_policy_worker_postgres_test.go'
WORKER = 'internal/deviceprovisioning/support_archive_policy_worker.go'
SQL = 'internal/deviceprovisioning/support_archive_policy_worker.sql'
REQUIRED = frozenset((
    'TestSupportArchivePolicyWorkerJoinsRestrictedProducersWithoutProofAccess',
    'TestSupportArchivePolicyWorkerPreservesFirstRetryAndSerializesIssuers',
    'TestSupportArchivePolicyWorkerRejectsMissingConfigAndRemainingProof',
    'TestSupportArchivePolicyWorkerPinsDistinctRootsAndRejectsSubstitution',
    'TestSupportArchivePolicyWorkerRejectsCurrentAuthorityAndExpiry',
    'TestSupportArchivePolicyWorkerAuditAndConstraintFailuresRollback',
    'TestSupportArchivePolicyWorkerRechecksSQLAuthorityAfterCommit',
    'TestSupportArchivePolicyWorkerRestrictsRuntimeRolesAndRawAccess',
    'TestSupportArchivePolicyWorkerClockCoversDispatchAndNestedFenceOnce',
))


def verify_source(root):
    names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / SOURCE).read_text(encoding='utf-8'), re.M)
    assert len(names) == len(REQUIRED) and set(names) == REQUIRED, 'Archive POLICY test inventory drift'
    worker = (root / WORKER).read_text(encoding='utf-8')
    sql = re.sub(r'--[^\n]*', '', (root / SQL).read_text(encoding='utf-8'))
    assert not re.search(r'\b(?:verifyArchiveAdmission|NewArchiveOwner\w*)\s*\(|\.Open\s*\(', worker), 'POLICY cannot reopen original credentials'
    assert not re.search(r'\breceipt\b|managed_support_archive_config_\w+', sql, re.I), 'POLICY SQL cannot read original credentials'
    for source in (root / 'internal').rglob('*.go'):
        if source.name.endswith('_test.go'):
            continue
        uses = re.findall(r'\bNewSupportArchivePolicyIssuer\s*\(', source.read_text(encoding='utf-8'))
        assert len(uses) == (1 if source == root / WORKER else 0), 'Archive POLICY startup is not enabled in this slice'


def verify(lines):
    states = {name: [] for name in REQUIRED}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid POLICY outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound POLICY outcome'
        if name in REQUIRED:
            assert package == PACKAGE, 'Foreign POLICY outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful POLICY package'
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'POLICY test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual POLICY root'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete POLICY evidence'
    return len(REQUIRED)


if __name__ == '__main__':
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded POLICY evidence'
    verify_source(Path(__file__).resolve().parent.parent)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines())} actual restricted archive POLICY roots passed')

"""Require actual named archive owner admission tests in the complete provisioning PostgreSQL stream."""
import json
from pathlib import Path
import re
import sys

from check_support_archive_authorization import pairs

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'
SOURCE = 'internal/deviceprovisioning/support_archive_admission_postgres_test.go'
REQUIRED = frozenset((
    'TestSupportArchiveOwnerAdmissionPreservesFirstCanonicalRequest',
    'TestSupportArchiveOwnerAdmissionAuthenticatesOriginalPurpose',
    'TestSupportArchiveOwnerAdmissionRevalidatesOriginalGrant',
    'TestSupportArchiveOwnerAdmissionAuditFailureRollsBack',
    'TestSupportArchiveOwnerAdmissionProofExpiryKeepsLineage',
    'TestSupportArchiveOwnerAdmissionConcurrentRetryAndLateEpoch',
    'TestSupportArchiveOwnerAdmissionBoundsConcurrentCommandsPerDevice',
    'TestSupportArchiveOperatorBindsOriginalMFAProofAndScope',
    'TestSupportArchiveOwnerAdmissionLeavesRuntimeDisabled',
))

def verify_source(root):
    names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / SOURCE).read_text(encoding='utf-8'), re.M)
    assert len(names) == len(REQUIRED) and set(names) == REQUIRED, 'Archive admission test inventory drift'


def verify(lines):
    states = {name: [] for name in REQUIRED}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid archive admission outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound archive admission outcome'
        if name in REQUIRED:
            assert package == PACKAGE, 'Foreign archive admission outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful admission package'
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'Admission test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual archive admission test'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete archive admission evidence'
    return len(REQUIRED)


if __name__ == '__main__':
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded admission evidence'
    verify_source(Path(__file__).resolve().parent.parent)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines())} actual archive owner admission roots passed')

"""Require actual named archive owner device store tests in the complete provisioning PostgreSQL stream."""
import json
from pathlib import Path
import re
import sys

from check_support_archive_authorization import pairs

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'
SOURCE = 'internal/deviceprovisioning/support_archive_device_store_postgres_test.go'
REQUIRED = frozenset((
    'TestSupportArchiveDeviceStoreJoinsRealSignersDPoPAndCiphertext',
    'TestSupportArchiveDeviceStoreRejectsHiddenSecretBeforePersistence',
    'TestSupportArchiveDeviceStoreRejectsUnconfirmedUploadsWithValidDPoP',
    'TestSupportArchiveDeviceStoreRejectsUnknownVersions',
    'TestSupportArchiveDeviceStoreReadsIndependentSessionAuthority',
    'TestSupportArchiveDeviceStoreRejectsUnboundSessionAuthority',
    'TestSupportArchiveDeviceStoreWithholdsObsoleteSessionAuthority',
    'TestSupportArchiveDeviceStorePreservesExactRetryAndRejectsSubstitution',
    'TestSupportArchiveDeviceStoreRollsBackAuditAndCiphertextMutation',
    'TestSupportArchiveDeviceStoreRejectsRevokedRegrantedAndExpiredAuthority',
    'TestSupportArchiveDeviceStoreSerializesConcurrentExactUploads',
    'TestSupportArchiveDeviceStoreRequiresFirstAcceptanceAudit',
    'TestSupportArchiveDeviceStoreWithholdsPostCommitEpochFailure',
    'TestSupportArchiveDeviceStorePinsInstallAndRestrictsRole',
))


def verify_source(root):
    names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / SOURCE).read_text(encoding='utf-8'), re.M)
    assert len(names) == len(REQUIRED) and set(names) == REQUIRED, 'Archive device store test inventory drift'


def verify(lines):
    states = {name: [] for name in REQUIRED}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid archive device store outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound archive device store outcome'
        if name in REQUIRED:
            assert package == PACKAGE, 'Foreign archive device store outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful device store package'
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'DeviceStore test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual archive device store test'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete archive device store evidence'
    return len(REQUIRED)


if __name__ == '__main__':
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded device store evidence'
    verify_source(Path(__file__).resolve().parent.parent)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines())} actual archive owner device store roots passed')

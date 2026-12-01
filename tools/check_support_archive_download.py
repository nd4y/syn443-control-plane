"""Require exact retained-byte and actual-role download boundary outcomes."""
import argparse
import json
from pathlib import Path
import re

from check_support_archive_authorization import pairs

REQUIRED = {
    'ordinary': frozenset((
        'TestRetainedArchivePreservesExactConfirmedZIPAndOriginalUploadFrame',
        'TestRetainedArchiveRejectsCanonicalAndReceiptSubstitutions',
        'TestRetainedArchiveRechecksAEADBindingAndExclusiveRetention',
        'TestRetainedArchiveClearsDecryptedZIPAfterPostOpenMismatch',
    )),
    'postgres': frozenset((
        'TestSupportArchiveDownloadJoinsRealUploadAndAuditsExactReleasedZIP',
        'TestSupportArchiveDownloadRequiresExactDeviceGrantAndFreshMFA',
        'TestSupportArchiveDownloadRetainedReadPreservesFirstBytesWithoutRenewingUpload',
        'TestSupportArchiveDownloadRejectsRevokedRegrantedDeviceAndEpoch',
        'TestSupportArchiveDownloadRejectsBrokenFirstLineageAndCiphertext',
        'TestSupportArchiveDownloadAuditFailureWithholdsAllPlaintext',
        'TestSupportArchiveDownloadDeadlineAndRevocationFenceAfterLocksAndCommit',
        'TestSupportArchiveDownloadSerializesPurgeAndKeepsRawRuntimeDenied',
    )),
}
PACKAGES = {stage: 'github.com/nd4y/syn443-control-plane/internal/' + name
            for stage, name in (('ordinary', 'supportarchive'), ('postgres', 'deviceprovisioning'))}
SOURCES = {
    'ordinary': 'internal/supportarchive/retained_test.go',
    'postgres': 'internal/deviceprovisioning/support_archive_download_postgres_test.go',
}


def verify_source(root):
    for stage, source in SOURCES.items():
        names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / source).read_text(encoding='utf-8'), re.M)
        assert len(names) == len(REQUIRED[stage]) and set(names) == REQUIRED[stage], 'Download test inventory drift'


def verify(lines, stage):
    states = {name: [] for name in REQUIRED[stage]}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid download outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound download outcome'
        root = name.split('/')[0] if isinstance(name, str) else None
        if root in states:
            assert package == PACKAGES[stage], 'Foreign download outcome'
            assert action not in ('fail', 'skip', 'error'), 'Unsuccessful download root or child'
        if package != PACKAGES[stage]:
            continue
        assert action not in ('fail', 'error'), 'Unsuccessful download package'
        if name in states and action in ('run', 'pass'):
            assert not completed, 'Download test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual download root'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete download evidence'
    return len(states)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('stream', type=Path)
    parser.add_argument('--stage', choices=REQUIRED, required=True)
    args = parser.parse_args()
    assert args.stream.is_file() and 0 < args.stream.stat().st_size <= 64 * 1024 * 1024, 'Unbounded download evidence'
    verify_source(Path(__file__).resolve().parent.parent)
    print(f'{verify(args.stream.read_text(encoding="utf-8").splitlines(), args.stage)} actual archive download {args.stage} roots passed')

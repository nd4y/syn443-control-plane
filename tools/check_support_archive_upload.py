"""Require actual named archive upload codec tests in the core stream."""
import base64
import hashlib
import struct
import json
from pathlib import Path
import re
import sys

from check_support_archive_authorization import pairs

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/supportarchive'
SOURCE = 'internal/supportarchive/upload_wire_test.go'
REQUIRED = frozenset((
    'TestArchiveUploadWireMatchesFixedPortableVector',
    'TestArchiveUploadWireRejectsAmbiguousFraming',
    'TestArchiveUploadWireRequiresExactCanonicalConfirmation',
    'TestArchiveUploadWireBoundsAndBorrowedOwnership',
    'TestArchiveUploadReceiptClosedCanonicalCorrelation',
    'TestArchiveUploadWirePreservesFirstReceiptOnExactRetry',
    'TestArchiveUploadWriterRejectsPartialAndUnvalidatedInput',
))

def verify_source(root):
    names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / SOURCE).read_text(encoding='utf-8'), re.M)
    assert len(names) == len(REQUIRED) and set(names) == REQUIRED, 'Archive upload test inventory drift'


SCHEMA = 'support-archive-upload-receipt.schema.json'
VECTORS = 'support-archive-upload-vectors.json'


def verify_contract(root):
    lock = json.loads((root / 'contracts/lock.json').read_text(), object_pairs_hook=pairs)
    for name in (SCHEMA, VECTORS):
        raw = (root / 'contracts/v1' / name).read_bytes()
        assert 0 < len(raw) <= 16 * 1024 and hashlib.sha256(raw).hexdigest() == lock['files'][name], 'Upload contract hash drift'
    schema = json.loads((root / 'contracts/v1' / SCHEMA).read_text(), object_pairs_hook=pairs)
    fields = {'schemaVersion', 'action', 'commandId', 'requestHash', 'state', 'uploadHash', 'acceptedAtMs'}
    assert schema['$schema'] == 'https://json-schema.org/draft/2020-12/schema'
    assert schema['type'] == 'object' and schema['additionalProperties'] is False
    assert set(schema['properties']) == set(schema['required']) == fields and len(schema['required']) == len(fields)
    assert schema['properties']['action'] == {'const': 'diagnostic.archive.upload.v1'}
    assert schema['properties']['state'] == {'const': 'stored'}
    assert schema['properties']['acceptedAtMs'] == {'type': 'integer', 'minimum': 1, 'maximum': 9007199254740991}
    vector = json.loads((root / 'contracts/v1' / VECTORS).read_text(), object_pairs_hook=pairs)
    assert vector['schemaVersion'] == 1 and vector['purpose'] == 'synthetic-framing-only-not-a-valid-remote-archive'
    canonical = lambda value: json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    digest = lambda raw: base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
    confirmation = canonical(vector['confirmation'])
    manifest, archive = bytes.fromhex(vector['manifestHex']), bytes.fromhex(vector['zipHex'])
    assert vector['confirmationUtf8'].encode() == confirmation and manifest == b'{}'
    assert archive == bytes.fromhex('504b0506000000000000000000000000000000000000')
    header = b'SYN443UP' + struct.pack('>HHIII', 1, 0, len(confirmation), len(manifest), len(archive))
    body = header + confirmation + manifest + archive
    assert header.hex() == vector['headerHex'] and body.hex() == vector['frameHex'] and len(body) == 487
    assert digest(body) == vector['uploadHash'] == vector['receipt']['uploadHash']
    assert vector['confirmation']['archiveBytes'] == len(archive)
    assert vector['confirmation']['zipSha256'] == hashlib.sha256(archive).hexdigest()
    assert vector['confirmation']['manifestSha256'] == hashlib.sha256(manifest).hexdigest()
    assert set(vector['receipt']) == fields and vector['receiptUtf8'].encode() == canonical(vector['receipt'])
    assert vector['receipt']['commandId'] == vector['confirmation']['commandId']
    assert vector['receipt']['requestHash'] == vector['confirmation']['requestHash']
    assert vector['issuedAtMs'] <= vector['receipt']['acceptedAtMs'] <= vector['nowMs'] < vector['expiresAtMs']


def verify(lines):
    states = {name: [] for name in REQUIRED}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid archive upload outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound archive upload outcome'
        if name in REQUIRED:
            assert package == PACKAGE, 'Foreign archive upload outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful upload package'
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'Upload test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual archive upload test'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete archive upload evidence'
    return len(REQUIRED)


if __name__ == '__main__':
    verify_contract(Path(__file__).resolve().parent.parent)
    verify_source(Path(__file__).resolve().parent.parent)
    if len(sys.argv) == 1:
        print('Archive upload contract and source inventory passed')
        raise SystemExit(0)
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded upload evidence'
    verify_source(Path(__file__).resolve().parent.parent)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines())} actual archive upload codec roots passed')

"""Check the closed archive contract and actual named Go model outcomes."""
import base64
import hashlib
import json
from pathlib import Path
import re
import sys

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/supportarchive'
SOURCE = 'internal/supportarchive/authorization_test.go'
SCHEMA = 'support-archive-authorization.schema.json'
VECTORS = 'support-archive-authorization-vectors.json'
REQUIRED = frozenset((
    'TestArchiveAuthorizationClosedSchemaAndCanonicalVectors',
    'TestArchiveAuthorizationRejectsOpenMissingNullAndOversizedWire',
    'TestArchiveAuthorizationRequiresOriginalOperatorAndCurrentDevice',
    'TestArchiveAuthorizationPreservesOriginalWindowAndStrictExpiry',
    'TestArchiveConfirmationRequiresExactPreviewBytesAndRemoteAllowlist',
    'TestArchiveAuthorizationPurposesAndLogValuesRemainSeparate',
))


def pairs(items):
    value = {}
    for key, item in items:
        assert key not in value, 'Duplicate document member'
        value[key] = item
    return value


def verify_source(root):
    names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / SOURCE).read_text(encoding='utf-8'), re.M)
    assert len(names) == len(REQUIRED) and set(names) == REQUIRED, 'Archive model test inventory drift'


def verify_contract(root):
    lock = json.loads((root / 'contracts/lock.json').read_text(encoding='utf-8'), object_pairs_hook=pairs)
    for name in (SCHEMA, VECTORS):
        raw = (root / 'contracts/v1' / name).read_bytes()
        assert 0 < len(raw) <= 128 * 1024, 'Unbounded archive contract'
        assert hashlib.sha256(raw).hexdigest() == lock['files'][name], 'Archive contract hash drift'
    schema = json.loads((root / 'contracts/v1' / SCHEMA).read_text(encoding='utf-8'), object_pairs_hook=pairs)
    vectors = json.loads((root / 'contracts/v1' / VECTORS).read_text(encoding='utf-8'), object_pairs_hook=pairs)
    kinds = ('request', 'command', 'approval', 'permit', 'confirmation')
    assert schema['$schema'] == 'https://json-schema.org/draft/2020-12/schema'
    assert schema['oneOf'] == [{'$ref': '#/$defs/' + kind} for kind in kinds]
    defs = schema['$defs']
    for kind in kinds:
        shape = defs[kind]
        assert shape['type'] == 'object' and shape['additionalProperties'] is False
        assert set(shape['required']) == set(shape['properties']) and len(shape['required']) == len(set(shape['required']))
    assert defs['action'] == {'const': 'diagnostic.archive.upload.v1'}
    assert defs['approval']['properties']['audience'] == {'const': 'syn443-support-archive-publisher'}
    assert defs['permit']['properties']['audience'] == {'const': 'syn443-support-archive'}
    assert defs['request']['properties']['ttlSeconds'] == {'type': 'integer', 'minimum': 60, 'maximum': 900}
    confirmation = defs['confirmation']['properties']
    assert set(confirmation) == {'schemaVersion', 'action', 'commandId', 'requestHash', 'permitHash', 'decision', 'zipSha256', 'manifestSha256', 'archiveBytes'}
    assert confirmation['decision'] == {'const': 'approved'}
    assert confirmation['archiveBytes'] == {'type': 'integer', 'minimum': 22, 'maximum': 524288}
    assert confirmation['zipSha256'] == confirmation['manifestSha256'] == {'$ref': '#/$defs/sha256'}
    assert set(vectors) == {'schemaVersion', 'documents', 'hashes', 'checks'} and vectors['schemaVersion'] == 1
    assert set(vectors['documents']) == set(kinds) and set(vectors['hashes']) == {'command', 'confirmation'}
    for kind in ('command', 'confirmation'):
        raw = json.dumps(vectors['documents'][kind], sort_keys=True, separators=(',', ':')).encode()
        assert base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=') == vectors['hashes'][kind]
    names = [case['name'] for case in vectors['checks']]
    assert len(names) == len(set(names)) == 38, 'Archive conformance inventory drift'
    assert {'new-incarnation', 'different-key', 'different-epoch', 'different-floor', 'new-client-time',
            'permit-exact-expiry', 'exact-retry-after-expiry', 'duplicate-confirmation-field'} <= set(names)
    assert sum(case['valid'] is True for case in vectors['checks']) == 5
    for case in vectors['checks']:
        assert set(case) == {'name', 'kind', 'wire', 'nowMs', 'valid'} and case['kind'] in kinds
        assert type(case['valid']) is bool and type(case['nowMs']) is int and 0 < case['nowMs'] <= 9007199254740991
        assert isinstance(case['wire'], str) and 0 < len(case['wire'].encode()) <= 1024
        if case['name'] == 'duplicate-confirmation-field':
            assert not case['valid'] and case['kind'] == 'confirmation'
            try:
                json.loads(case['wire'], object_pairs_hook=pairs)
            except AssertionError:
                continue
            raise AssertionError('Duplicate-member negative lost its meaning')
        document = json.loads(case['wire'], object_pairs_hook=pairs)
        if case['name'] == 'null-confirmation':
            assert document is None and not case['valid']
        else:
            assert isinstance(document, dict)
        assert json.dumps(document, sort_keys=True, separators=(',', ':')) == case['wire'], 'Noncanonical conformance document'


def verify(lines):
    states = {name: [] for name in REQUIRED}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid archive outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound archive outcome'
        if name in REQUIRED:
            assert package == PACKAGE, 'Foreign archive model outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'skip', 'error'), 'Unsuccessful archive package'
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'Archive model test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual archive model test'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete archive model evidence'
    return len(REQUIRED)


if __name__ == '__main__':
    root = Path(__file__).resolve().parent.parent
    verify_source(root)
    verify_contract(root)
    if len(sys.argv) == 2:
        path = Path(sys.argv[1])
        assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded archive evidence'
        print(f'{verify(path.read_text(encoding="utf-8").splitlines())} actual archive authorization Go roots passed')
    else:
        assert len(sys.argv) == 1, 'Unexpected arguments'
        print('Closed archive schema, canonical vectors, hashes and source inventory verified')

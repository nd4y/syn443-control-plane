"""Closed local-trial data/signature conformance, not runtime acceptance."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re

PREFIX = 'github.com/nd4y/syn443-control-plane/'
REQUIRED = {
    PREFIX + 'internal/localtrial': (
        'internal/localtrial/model_test.go', frozenset((
            'TestLocalTrialSharedVectorsMatchClosedSchemaAndModel',
            'TestLocalTrialExactCurrentBindingsAndWholeWindow',
            'TestLocalTrialFixedCutoffsAndRestorationHeadroomCannotRenew',
            'TestLocalTrialDecodeRejectsMalformedMissingNullAndOversizedDocuments',
            'TestLocalTrialHashAndCompiledBytesAreExact',
            'TestLocalTrialModelsNeverExposeOrDecodeTrustedAuthority',
        ))),
    PREFIX + 'internal/policy': (
        'internal/policy/local_trial_verify_test.go', frozenset((
            'TestLocalTrialSignedPurposeBindsExactOwnDeviceAndSnapshot',
            'TestLocalTrialRejectsOrdinaryPreviewAndOtherPermitPurposes',
            'TestLocalTrialRejectsMalformedOrForeignRootsAndCompacts',
            'TestLocalTrialSignatureAndBothTrustedBoundsCannotBeSubstituted',
        ))),
}
FILES = ('local-trial.schema.json', 'local-trial-vectors.json')
COVERAGE = frozenset((PREFIX + 'internal/localtrial/model.go', PREFIX + 'internal/policy/local_trial_verify.go'))
CASES = frozenset((
    'trial-original', 'permit-original', 'trial-minimum-cutoffs', 'trial-maximum-cutoffs',
    'trial-identical-content-still-explicit', 'trial-configure-substitution', 'trial-status-substitution',
    'trial-keep-is-not-completion', 'trial-missing-own-key', 'trial-null-baseline', 'trial-noncanonical-digest',
    'trial-string-revision', 'trial-fractional-revision', 'trial-negative-epoch', 'trial-unsafe-revision',
    'trial-floor-excludes-baseline', 'trial-too-short', 'trial-too-long', 'trial-nonintegral-second',
    'trial-reserve-too-short', 'trial-reserve-too-long', 'trial-reserve-nonintegral-second',
    'trial-zero-created', 'trial-reversed-cutoff', 'trial-reversed-restore', 'permit-ordinary-audience',
    'permit-ordinary-scope', 'permit-wrong-trial-hash', 'permit-issued-before-created',
    'permit-issued-at-expiry', 'permit-unknown-field', 'permit-missing-issued', 'permit-null-trial',
    'permit-nested-unknown-field', 'permit-nested-candidate-substitution', 'trial-arbitrary-commands-rejected',
))


def pairs(items):
    out = {}
    for key, value in items:
        assert key not in out, 'Duplicate local trial member'
        out[key] = value
    return out


def load(path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=pairs)


def verify_contract(root):
    lock = load(root / 'contracts/lock.json')['files']
    for name in FILES:
        assert hashlib.sha256((root / 'contracts/v1' / name).read_bytes()).hexdigest() == lock[name], 'Local trial lock mismatch'
    schema, vectors = (load(root / 'contracts/v1' / name) for name in FILES)
    assert set(schema['$defs']) == {'digest', 'contentHash', 'device', 'integer', 'timestamp', 'trial', 'permit'}
    assert schema['$defs']['contentHash'] == {'type': 'string', 'pattern': '^[0-9a-f]{64}$'}
    assert set(vectors) == {'schemaVersion', 'documents', 'compiledCandidate', 'hashes', 'window', 'cases'}
    assert vectors['schemaVersion'] == 1 and set(vectors['documents']) == {'trial', 'permit'}
    assert set(vectors['window']) == {'lowerMs', 'upperMs'}
    cases = vectors['cases']
    assert len(cases) == len(CASES) and {row['name'] for row in cases} == CASES, 'Local trial vector inventory drift'
    for row in cases:
        assert set(row) == {'name', 'document', 'patch', 'schemaValid', 'modelValid'}
        assert row['document'] in {'trial', 'permit'} and type(row['schemaValid']) is type(row['modelValid']) is bool
        for patch in row['patch']:
            assert patch['op'] in {'add', 'replace', 'remove'} and patch['path'].startswith('/')
            assert set(patch) == ({'op', 'path'} if patch['op'] == 'remove' else {'op', 'path', 'value'})
    model = (root / 'internal/localtrial/model.go').read_text(encoding='utf-8')
    for kind, owner in (('trial', 'Trial'), ('permit', 'PermitClaims')):
        shape = schema['$defs'][kind]
        assert shape['type'] == 'object' and shape['additionalProperties'] is False
        assert len(shape['required']) == len(set(shape['required'])) and set(shape['required']) == set(shape['properties'])
        body, = re.findall(r'type ' + owner + r' struct \{(.*?)\n\}', model, re.S)
        assert set(re.findall(r'`json:"([A-Za-z]+)"`', body)) == set(shape['required']), 'Local trial Go/schema field drift'
    properties = schema['$defs']['trial']['properties']
    assert properties['action'] == {'const': 'configuration.local-trial.v1'}
    assert properties['completion'] == {'const': 'restore_baseline'}
    assert properties['baselineContentHash'] == properties['candidateContentHash'] == {'$ref': '#/$defs/contentHash'}
    assert schema['$defs']['permit']['properties']['scope'] == properties['action']
    assert schema['$defs']['permit']['properties']['audience'] == {'const': 'syn443-local-trial'}
    for constant, value in (('MaxDocumentBytes', 2048), ('MaxSignedBytes', 4096), ('MaxCandidateBytes', 262144),
                            ('MinTrialMs', 30000), ('MaxTrialMs', 120000), ('MinReserveMs', 10000), ('MaxReserveMs', 120000)):
        assert re.search(r'\b' + constant + r'\s+(?:int64\s+)?=\s*' + str(value) + r'\b', model), 'Local trial bound drift'
    trial = vectors['documents']['trial']
    canonical = json.dumps(trial, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    trial_hash = base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).decode().rstrip('=')
    candidate = vectors['compiledCandidate'].encode('utf-8')
    assert len(candidate) in range(1, 262145) and vectors['hashes'] == {'trial': trial_hash, 'compiledCandidate': hashlib.sha256(candidate).hexdigest()}
    assert trial['candidateContentHash'] == vectors['hashes']['compiledCandidate']
    permit = vectors['documents']['permit']
    assert permit['trial'] == trial and permit['trialHash'] == trial_hash
    assert all(len(json.dumps(doc, separators=(',', ':')).encode()) <= 2048 for doc in vectors['documents'].values())
    return len(CASES)


def verify_source(root):
    for _, (source, expected) in REQUIRED.items():
        methods = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / source).read_text(encoding='utf-8'), re.M)
        assert len(methods) == len(set(methods)) == len(expected) and set(methods) == expected, 'Local trial test source inventory drift'


def verify(lines):
    states = {package: {name: [] for name in names} for package, (_, names) in REQUIRED.items()}
    completed = {package: [] for package in REQUIRED}
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid local trial outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound local trial outcome'
        if any(name in names for _, names in REQUIRED.values()):
            assert package in REQUIRED and name in REQUIRED[package][1], 'Foreign local trial outcome'
        if package not in REQUIRED:
            continue
        assert action not in {'fail', 'skip', 'error'}, 'Unsuccessful local trial package'
        if name in states[package] and action in {'run', 'pass'}:
            assert not completed[package], 'Local trial root after package completion'
            states[package][name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states[package].values()), 'Missing local trial root'
            completed[package].append(action)
    assert all(value == ['pass'] for value in completed.values()), 'Missing local trial package completion'
    assert all(value == ['run', 'pass'] for package in states.values() for value in package.values()), 'Incomplete local trial outcome'
    return sum(len(names) for _, names in REQUIRED.values())


def verify_coverage(text):
    lines = text.splitlines()
    assert lines and lines[0] in {'mode: set', 'mode: count', 'mode: atomic'}, 'Invalid local trial coverage'
    blocks = {}
    for line in lines[1:]:
        match = re.fullmatch(r'([^\s:]+\.go):([0-9]+)\.([0-9]+),([0-9]+)\.([0-9]+) ([0-9]+) ([0-9]+)', line)
        assert match, 'Invalid coverage block'
        if match[1] not in COVERAGE:
            continue
        identity = match.groups()[:5]
        assert identity not in blocks, 'Duplicate local trial coverage block'
        blocks[identity] = int(match[6]), int(match[7])
    totals = {}
    for name in COVERAGE:
        selected = [(statements, hits) for identity, (statements, hits) in blocks.items() if identity[0] == name]
        total = sum(statements for statements, _ in selected)
        covered = sum(statements for statements, hits in selected if hits > 0)
        assert total > 0 and covered * 100 >= total * 90, 'Insufficient local trial file coverage'
        totals[name] = covered * 100 / total
    return totals


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('outcomes', nargs='?', type=Path)
    parser.add_argument('--coverage', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    count = verify_contract(root)
    verify_source(root)
    if args.outcomes is not None:
        assert 0 < args.outcomes.stat().st_size <= 64 * 1024 * 1024, 'Unbounded local trial evidence'
        count = verify(args.outcomes.read_text(encoding='utf-8').splitlines())
        print(f'{count} actual local trial contract/signature roots passed')
    else:
        assert args.coverage is None, 'Coverage requires actual local trial outcomes'
        print(f'Local trial v1: {count} closed synthetic vector cases locked; execution not checked')
    if args.coverage is not None:
        verify_coverage(args.coverage.read_text(encoding='utf-8'))
        print('Both new local trial files have at least90% statement coverage')

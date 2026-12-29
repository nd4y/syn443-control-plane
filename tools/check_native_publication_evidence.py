"""Require the isolated native Keycloak/HTTP/SQL trace; retain no raw output."""
import json
from pathlib import Path
import re
import sys

PACKAGE = 'github.com/nd4y/syn443-control-plane/integration/keycloak'
SOURCE = 'integration/keycloak/native_publication_test.go'
ROOT = 'TestNativeKeycloakMFAScopedPublicationLostReplyReconcilesOnce'
CASES = (
    'password_only_native_token_cannot_queue_or_publish',
    'committed_publication_reply_is_lost_on_actual_tls_socket',
    'explicit_lookup_returns_original_published_head_without_republication',
    'native_refresh_rotates_same_dpop_key_and_reads_scoped_inventory',
    'changed_original_and_revoked_scope_cannot_reconcile',
)
REQUIRED = (ROOT, *(ROOT+'/'+case for case in CASES))
STAGES = frozenset(('password_only', 'draft_save', 'preview_queue', 'preview_read', 'lookup', 'refresh_read', 'revoked_lookup'))
CODES = frozenset(('http_200', 'http_400', 'http_401', 'http_403', 'http_404', 'http_409',
                   'http_429', 'http_500', 'http_503', 'http_other'))
CHECKPOINT = re.compile(
    r'^\s*native_publication(?:_fixture|_refresh)?_test\.go:[0-9]{1,5}: '
    r'SYN443_NATIVE_PUBLICATION stage=([a-z_]{1,32}) code=([a-z0-9_]{1,32})\n?$')


def verify_source(root):
    source = (Path(root)/SOURCE).read_text(encoding='utf-8')
    assert re.findall(r'^func (Test\w+)\(t \*testing\.T\) \{', source, re.M) == [ROOT], 'Native publication root changed'
    assert tuple(re.findall(r't\.Run\("([a-z_]+)"', source)) == CASES, 'Native publication cases changed'


def closed_pairs(pairs):
    value = {}
    for key, item in pairs:
        assert key not in value, 'Duplicate native evidence field'
        value[key] = item
    return value


def report(lines):
    states = {name: [] for name in REQUIRED}
    package = []
    location = 'unspecified source'
    checkpoints = {}
    source_line = re.compile(r'^\s*(native_publication(?:_fixture|_refresh)?_test\.go:[0-9]{1,5}):')
    for line in lines:
        # Container startup messages are not evidence. Never echo them.
        if not line.strip() or not line.startswith('{'):
            continue
        event = json.loads(line, object_pairs_hook=closed_pairs)
        assert isinstance(event, dict), 'Invalid native evidence object'
        action, owner, name = event.get('Action'), event.get('Package'), event.get('Test')
        assert isinstance(action, str) and isinstance(owner, str), 'Unbound native evidence'
        assert 'Test' not in event or isinstance(name, str) and name, 'Invalid native evidence test'
        if name in states:
            assert owner == PACKAGE, 'Substituted native evidence package'
        if owner != PACKAGE:
            continue
        if action in ('fail', 'skip', 'error'):
            detail = (' root='+name) if name in states else ''
            if name in checkpoints:
                stage, code = checkpoints[name]
                detail += ' stage='+stage+' code='+code
            raise AssertionError('Native fixture failed/skipped at '+location+detail)
        if action == 'output':
            output = event.get('Output', '')
            assert isinstance(output, str), 'Invalid native output field'
            match = source_line.match(output)
            if match:
                location = match[1]
            checkpoint = CHECKPOINT.fullmatch(output)
            if name in states and states[name] == ['run'] and checkpoint is not None:
                stage, code = checkpoint.groups()
                if stage in STAGES and code in CODES:
                    checkpoints[name] = (stage, code)
            continue
        if name is None:
            assert action in ('start', 'pass'), 'Unexpected native package outcome'
            if action == 'pass':
                assert all(state == ['run', 'pass'] for state in states.values()), 'Incomplete native trace'
            package.append(action)
            assert package in (['start'], ['start', 'pass']), 'Repeated native package outcome'
        else:
            assert name in states and action in ('run', 'pass'), 'Unexpected native test outcome'
            assert package == ['start'], 'Native outcome outside package lifetime'
            if name != ROOT:
                assert states[ROOT] == ['run'], 'Native case outside root lifetime'
            elif action == 'pass':
                assert all(states[child] == ['run', 'pass'] for child in REQUIRED[1:]), 'Incomplete native cases'
            states[name].append(action)
            assert states[name] in (['run'], ['run', 'pass']), 'Repeated or unordered native outcome'
    assert package == ['start', 'pass'] and all(state == ['run', 'pass'] for state in states.values()), 'Missing native publication outcomes'
    return {'schemaVersion': 1, 'package': PACKAGE, 'passed': list(REQUIRED)}


if __name__ == '__main__':
    try:
        verify_source(Path(__file__).resolve().parent.parent)
        result = report(sys.stdin)
        with Path(sys.argv[1]).open('x', encoding='utf-8') as output:
            json.dump(result, output, indent=2)
        print('Verified native Keycloak MFA, scoped SQL publication, explicit lookup and DPoP refresh')
    except AssertionError as error:
        # Every assertion is a fixed local label, optionally a public source line.
        sys.exit(str(error))
    except (ValueError, OSError, IndexError):
        # Do not expose malformed JSON, HTTP bodies, callbacks or fixture secrets.
        sys.exit('Native publication evidence rejected; exact successful trace required')

"""One-off owner verifier source and synthetic hosted evidence, never Cloud proof."""
import argparse
import hashlib
import json
from pathlib import Path
import re

from check_support_archive_authorization import pairs

PACKAGE = 'github.com/nd4y/syn443-control-plane/tools/netbird-verify'
REQUIRED = (
    'TestOwnerVerifierCreatesOnceAndCleansOnlyTheFreshOwnedPeerAndKey',
    'TestOwnerVerifierStopsForeignOwnershipAndLatchesUnknownMutations',
    'TestOwnerVerifierRejectsOpenFramesAndKeepsSecretsOutOfErrors',
    'TestOwnerVerifierRequiresActualPipeHandles',
    'TestOwnerVerifierCancellationAndOutputLossNeverStartCleanup',
    'TestOwnerVerifierActualAdapterUsesBoundAccountTLSAndOwnership',
    'TestOwnerVerifierResumesOnlyTheIssuedFixtureWithoutCreatingOrReturningASecret',
    'TestOwnerVerifierRejectsOpenStaleForeignAndDivergentFixtureRecovery',
    'TestOwnerVerifierReproducesSubmicrosecondCreateReadMismatchWithoutMutation',
)
BROKER_PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/enrollment'
BROKER_REQUIRED = ('TestBrokerProviderExpiryPersistencePreservesTheExactMillisecondFence',)
ADAPTER = {
    'internal/netbirdapi/client.go': '1a0f6dd581858f966fa77edc1df5e921861d51eb9a10c5c6a496ff3ab4353da8',
    'internal/netbirdapi/peers.go': '09eb6dc583d8c028ec4124fbc5013ece78680fcb7444faa8331051c980368869',
}


def verify_source(root):
    for name, digest in ADAPTER.items():
        assert hashlib.sha256((root / name).read_bytes().replace(b'\r\n', b'\n')).hexdigest() == digest, 'Accepted adapter changed'
    tests = '\n'.join(path.read_text(encoding='utf-8') for path in sorted((root / 'tools/netbird-verify').glob('*_test.go')))
    assert re.findall(r'^func (Test\w+)\(t \*testing\.T\)', tests, re.M) == list(REQUIRED), 'Verifier source inventory changed'
    broker_test = (root / 'internal/enrollment/broker_precision_test.go').read_text(encoding='utf-8')
    assert re.findall(r'^func (Test\w+)\(t \*testing\.T\)', broker_test, re.M) == list(BROKER_REQUIRED), 'Broker precision source inventory changed'
    main = (root / 'tools/netbird-verify/main.go').read_text(encoding='utf-8')
    session = (root / 'tools/netbird-verify/session.go').read_text(encoding='utf-8')
    assert '"https://api.netbird.io"' in main and 'APIOrigin: cloudOrigin' in main
    assert main.count('os.Getenv') == 1 and 'os.Getenv("GITHUB_ACTIONS")' in main and 'return nil, errHostedRuntime' in main
    assert 'FixtureLoopback' not in main and 'RootCA' not in main
    assert '!privatePipe(os.Stdin) || !privatePipe(os.Stdout)' in main and 'maxCommands' in main and 'sessionLifetime' in main
    assert 'defer clear(raw)' in main and '<-stopped' in main and 'case <-ctx.Done():' in main
    assert session.count('s.client.CreateOneOff(') == 1 and 's.attempted = true' in session
    assert 'stage != "reconcile"' in session and 's.client.RevokeVerifiedPeer(ctx, proof)' in session
    assert 'sameProof(proof, s.proof)' in session and 'key.Secret = ""' in session
    recovery = (root / 'tools/netbird-verify/resume.go').read_text(encoding='utf-8')
    assert 'CreateOneOff(' not in recovery and 'sameCurrentKey(keys[0], key)' in recovery and 's.start.Add(23*time.Hour)' in recovery and 's.start.Add(25*time.Hour)' in recovery
    assert 'fixture_prepare_forbidden' in session and 'fixture_resume_expired' in session
    workflow = (root / '.github/workflows/netbird-owner-verifier.yml').read_text(encoding='utf-8')
    assert '${{ secrets.' not in workflow and 'GOOS: linux' in workflow and "CGO_ENABLED: '0'" in workflow
    assert 'verifier-tests.jsonl' in workflow and 'linux-private-pipes:' in workflow and '"{}\\n"' in workflow
    assert "-run '^TestBrokerProviderExpiryPersistencePreservesTheExactMillisecondFence$' ./internal/enrollment" in workflow


def verify(lines):
    expected = {**dict.fromkeys(REQUIRED, PACKAGE), **dict.fromkeys(BROKER_REQUIRED, BROKER_PACKAGE)}
    states = {name: [] for name in expected}
    completion = {PACKAGE: [], BROKER_PACKAGE: []}
    for line in lines:
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict) and isinstance(row.get('Action'), str) and isinstance(row.get('Package'), str), 'Invalid verifier outcome'
        name, package, action = row.get('Test'), row['Package'], row['Action']
        base = name.split('/', 1)[0] if isinstance(name, str) else None
        if base in states:
            assert package == expected[base], 'Foreign verifier outcome'
        if package not in completion:
            continue
        assert action not in ('fail', 'error'), 'Verifier package failed'
        assert action != 'skip' or name is not None and base not in states, 'Verifier root skipped'
        if name in states and action in ('run', 'pass'):
            assert not completion[package], 'Verifier outcome after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for name, value in states.items() if expected[name] == package), 'Missing actual verifier root'
            completion[package].append(action)
    assert all(value == ['pass'] for value in completion.values()) and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete verifier evidence'
    return len(states)


def verify_coverage(text):
    totals = {'adapter': [0, 0], 'session': [0, 0]}
    assert text.splitlines()[0] in ('mode: atomic', 'mode: count', 'mode: set')
    for line in text.splitlines()[1:]:
        place, statements, hits = line.split()
        name = place.rsplit(':', 1)[0]
        kind = 'adapter' if '/internal/netbirdapi/' in name else 'session' if name.endswith(('/tools/netbird-verify/session.go', '/tools/netbird-verify/resume.go')) else None
        if kind:
            statements, hits = int(statements), int(hits)
            totals[kind][0] += statements if hits else 0
            totals[kind][1] += statements
    assert all(total > 0 and covered * 100 >= total * 80 for covered, total in totals.values()), 'Insufficient adapter/session coverage'
    return totals


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('outcomes', nargs='?', type=Path)
    parser.add_argument('--coverage', type=Path)
    args = parser.parse_args()
    verify_source(Path(__file__).resolve().parent.parent)
    if args.outcomes:
        assert 0 < args.outcomes.stat().st_size <= 32 * 1024 * 1024
        count = verify(args.outcomes.read_text(encoding='utf-8').splitlines())
        assert args.coverage and 0 < args.coverage.stat().st_size <= 16 * 1024 * 1024
        verify_coverage(args.coverage.read_text(encoding='utf-8'))
        print(f'{count} synthetic verifier roots and adapter/session 80% coverage passed; no Cloud acceptance')
    else:
        print('Pinned adapter and one-off verifier source boundaries checked; execution not checked')

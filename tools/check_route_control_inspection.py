"""Require actual purpose-separated CONTROL inspection roots, not aggregate counts."""
import json
from pathlib import Path
import re
import sys

from check_support_archive_authorization import pairs

PREFIX = 'github.com/nd4y/syn443-control-plane/'
CORE = {
    'internal/deviceprovisioning/support_route_activation_inspection_transport_test.go': (
        'TestRouteControlInspectionReturnsOnlyExactMetadata',
        'TestRouteControlInspectionSeparatesEveryPinnedPeerPurpose',
        'TestRouteControlInspectionRejectsClosedWireAndExclusiveCutoffs',
        'TestRouteControlRuntimeDefaultsOffAndNarrowsOwnedFiles',
    ),
    'cmd/route-activation-verifier/control_inspection_test.go': (
        'TestRouteActivationServiceControlPinIsOptionalDistinctAndClosed',
        'TestRouteActivationServiceControlInspectionRequiresOwnedPreflight',
    ),
    'cmd/control-api/support_route_startup_test.go': (
        'TestControlRouteDiagnosticStartupIsExplicitAndRejectsIncompleteAuthority',
    ),
}
POSTGRES = {
    'internal/deviceprovisioning/support_route_control_inspection_postgres_test.go': (
        'TestRouteControlInspectionJoinsRestrictedAdmissionAcrossSeparateTLSOwner',
        'TestRouteControlInspectionSQLUsesOwnedClockEpochAndCommandCutoff',
        'TestRouteControlInspectionStartupRejectsRawAndAlteredSQLCapabilities',
    ),
}


def inventory(postgres=False):
    return POSTGRES if postgres else CORE


def verify_source(root, postgres=False):
    for source, required in inventory(postgres).items():
        names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / source).read_text(encoding='utf-8'), re.M)
        assert len(names) == len(required) and set(names) == set(required), 'Control inspection source inventory drift'


def verify_boundary(root):
    transport = (root / 'internal/deviceprovisioning/support_route_activation_inspection_transport.go').read_text(encoding='utf-8')
    runtime = (root / 'internal/deviceprovisioning/support_route_diagnostic_control_runtime.go').read_text(encoding='utf-8')
    startup = (root / 'cmd/control-api/main.go').read_text(encoding='utf-8')
    owner = (root / 'internal/enrollment/support_route_diagnostic_activation_sql.go').read_text(encoding='utf-8')
    for marker in ('syn443/control-route-activation-inspection/v1', 'controlPeer(*r.TLS)', 'oldPeer(*r.TLS)', 'now < c.ExpiresAtMs', 'routeActivationInspectionReplyLimit = 128'):
        assert marker in transport, 'Control purpose or exclusive wire bound changed'
    assert 'CheckCount' not in transport.split('type routeActivationInspectionRequest struct {', 1)[1].split('}', 1)[0], 'Inspection accepted a claimed count'
    assert 'json.Marshal(response)' in transport and 'untilMs' in transport and 'checkCount' in transport, 'Inspection reply changed'
    assert 'SYN443_SUPPORT_ROUTE_DIAGNOSTIC_CONTROL_CONFIG' in runtime and '4096' in runtime, 'Control opt-in changed'
    assert '.Exec' not in runtime and 'publication bytea' not in runtime and 'SELECT publication' not in runtime, 'Startup installed or obtained raw custody'
    for marker in ('p.prosecdef', 'p.proowner=d.datdba', 'p.proargnames', 'p.proallargtypes', 'has_any_column_privilege', 'pg_auth_members'):
        assert marker in runtime, 'Metadata preflight weakened'
    assert 'routePath != "" && configurationPath == ""' in startup and 'installControlSupportRouteDiagnostic(ctx, service, routeRuntime)' in startup, 'Control runtime bypassed existing configuration'
    assert 'cutoff := min(result.UntilMs, e.Command.ExpiresAtMs)' in owner and 'settled.UnixMilli() >= cutoff' in owner, 'Owned command cutoff lost'


def verify(lines, postgres=False):
    required = {name: PREFIX + str(Path(source).parent).replace('\\', '/') for source, names in inventory(postgres).items() for name in names}
    states = {name: [] for name in required}
    completed = {package: [] for package in required.values()}
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid inspection outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound inspection outcome'
        root = name.split('/', 1)[0] if isinstance(name, str) else None
        if root in required:
            assert package == required[root], 'Foreign inspection outcome'
        if package not in completed:
            continue
        assert action not in ('fail', 'error'), 'Failed inspection package'
        assert action != 'skip' or name is not None and root not in required, 'Required inspection case skipped'
        if name in required and action in ('run', 'pass'):
            assert not completed[package], 'Inspection test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(states[n] == ['run', 'pass'] for n, p in required.items() if p == package), 'Missing actual inspection test'
            completed[package].append(action)
    assert all(v == ['pass'] for v in completed.values()) and all(v == ['run', 'pass'] for v in states.values()), 'Incomplete inspection evidence'
    return len(required)


if __name__ == '__main__':
    postgres = len(sys.argv) == 3 and sys.argv[2] == '--postgres'
    assert len(sys.argv) == 2 or postgres, 'Invalid inspection evidence mode'
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded inspection evidence'
    root = Path(__file__).resolve().parent.parent
    verify_source(root, postgres)
    verify_boundary(root)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines(), postgres)} actual purpose-separated CONTROL inspection roots passed')

"""Require named signed-profile projection and actual-role inventory outcomes."""
import json
from pathlib import Path
import re
import sys
from check_support_archive_authorization import pairs

CORE = {'internal/supportdiagnostic/route_options_test.go': (
    'TestAssignedRouteOptionsProjectOnlyExactSignedTargetFreeProfiles',
    'TestAssignedRouteOptionsRejectForeignExpiredAndUnsupportedSignedPolicies',
    'TestAssignedRouteOptionsStoredShapeAndSourceBindingAreClosed',
    'TestAssignedRouteOptionsBoundedPrefixNeverClaimsCompleteInventory',
    'TestAssignedRouteOptionsRedactAndPreserveOriginalLease',
)}
POSTGRES = {'internal/deviceprovisioning/route_options_inventory_postgres_test.go': (
    'TestAssignedRouteOptionsInventoryUsesActualPublisherAndAuthenticatedActivation',
    'TestAssignedRouteOptionsInventoryRequiresExactRequestAndInventoryGrants',
    'TestAssignedRouteOptionsInventoryHidesRollbackStaleAndExpiredSnapshots',
)}
PREFIX = 'github.com/nd4y/syn443-control-plane/'


def verify_source(root, postgres=False):
    for source, required in (POSTGRES if postgres else CORE).items():
        names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / source).read_text(encoding='utf-8'), re.M)
        assert len(names) == len(required) and set(names) == set(required), 'Assigned profile source inventory drift'


def verify_boundary(root):
    project = (root / 'internal/supportdiagnostic/route_options.go').read_text(encoding='utf-8')
    publisher = (root / 'internal/enrollment/publisher.go').read_text(encoding='utf-8')
    read = (root / 'internal/deviceprovisioning/route_options_inventory.go').read_text(encoding='utf-8')
    inventory = (root / 'internal/deviceprovisioning/layer_inventory.go').read_text(encoding='utf-8')
    request = (root / 'internal/deviceprovisioning/layer_requests.go').read_text(encoding='utf-8')
    settings = (root / 'internal/policy/issued_settings.go').read_text(encoding='utf-8')
    assert 'routeDiagnosticOptions' not in settings, 'Ordinary IssuedSettings widened'
    assert project.index('policy.VerifyBound(') < project.index('base64.RawURLEncoding.Strict().DecodeString(p.EngineConfigB64)'), 'Projection bypassed signed source'
    for marker in ('configuration.ValidateIssuedCheckPlans(engine)', 'routecheck.DecodePlans(shape.Checks)',
                   'MaxRouteOptionsSnapshotBytes = 8192', 'MaxRouteOptionsViewBytes     = 4096',
                   'EligibleCount', 'Complete', 'v.State = "bounded"'):
        assert marker in project, 'Signed profile bound weakened'
    assert publisher.index('policy.Sign(') < publisher.index('supportdiagnostic.ProjectSignedRouteOptions('), 'Projection precedes signed issuance'
    assert "'routeDiagnosticOptions',$12::jsonb" in publisher, 'Snapshot not in original publication transaction'
    assert "action=$2 AND target_kind='device' AND target_id=$3" in read and "OR action='*'" not in read, 'Exact request scope weakened'
    assert 'archiveControlRole(ctx, tx)' in read and 'FOR SHARE' in read, 'Inventory role/authority lock lost'
    assert inventory.count('routeOptionsGrantUntil(ctx, tx, actor, device, current())') == 2, 'Inventory grant not rechecked'
    assert "octet_length((d.publication_view->'routeDiagnosticOptions')::text) BETWEEN 1 AND 8192" in inventory, 'SQL projection unbounded'
    assert 'includeRouteOptions' in inventory and 'false, authorityUntil, now)' in inventory, 'Default view changed'
    assert 'string(input.IncludeRouteDiagnosticOptions) != "true"' in request and 'c.SupportRouteDiagnostic == nil' in request, 'Optional input lost strict opt-in'


def verify(lines, postgres=False):
    cases = POSTGRES if postgres else CORE
    required = {name: PREFIX + str(Path(source).parent).replace('\\', '/') for source, names in cases.items() for name in names}
    states = {name: [] for name in required}
    done = {package: [] for package in required.values()}
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid assigned profile evidence'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound assigned profile evidence'
        root = name.split('/', 1)[0] if isinstance(name, str) else None
        if root in required:
            assert package == required[root], 'Foreign assigned profile evidence'
        if package not in done:
            continue
        assert action not in ('fail', 'error'), 'Assigned profile package failed'
        assert action != 'skip' or name is not None and root not in required, 'Assigned profile required root skipped'
        if name in required and action in ('run', 'pass'):
            assert not done[package], 'Assigned profile root after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(states[n] == ['run', 'pass'] for n, p in required.items() if p == package), 'Missing actual assigned profile root'
            done[package].append(action)
    assert all(v == ['pass'] for v in done.values()) and all(v == ['run', 'pass'] for v in states.values()), 'Incomplete assigned profile evidence'
    return len(required)


if __name__ == '__main__':
    postgres = len(sys.argv) == 3 and sys.argv[2] == '--postgres'
    assert len(sys.argv) == 2 or postgres, 'Invalid assigned profile mode'
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded assigned profile evidence'
    root = Path(__file__).resolve().parent.parent
    verify_source(root, postgres)
    verify_boundary(root)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines(), postgres)} actual signed profile projection roots passed')

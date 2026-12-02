"""Require actual restricted Control route-diagnostic PostgreSQL roots, never synthetic pass totals."""
import json
from pathlib import Path
import re
import sys

from check_support_archive_authorization import pairs

PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'
SOURCE = 'internal/deviceprovisioning/support_route_diagnostic_control_postgres_test.go'
REQUIRED = frozenset((
    'TestRouteDiagnosticControlPersistsAuthenticatedFirstProof',
    'TestRouteDiagnosticControlClockCoversDelayBeforeSQLInvocation',
    'TestRouteDiagnosticControlRejectsProofMFAAndScopeSubstitution',
    'TestRouteDiagnosticControlRequiresCurrentSignedActivation',
    'TestRouteDiagnosticControlKeepsSameSecondRetryAndConflict',
    'TestRouteDiagnosticControlRejectsWithdrawnOriginalAuthority',
    'TestRouteDiagnosticControlSerializesOneUsableDeviceSlot',
    'TestRouteDiagnosticControlRollsBackAuditAndCallerTransactions',
    'TestRouteDiagnosticControlEnforcesRolesAndPostCommitFences',
))


def verify_source(root):
    names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / SOURCE).read_text(encoding='utf-8'), re.M)
    assert len(names) == len(REQUIRED) and set(names) == REQUIRED, 'Route Control root inventory drift'


def verify_boundary(root):
    directory = root / 'internal/deviceprovisioning'
    caller = (directory / 'support_route_diagnostic_control.go').read_text(encoding='utf-8')
    sql = (directory / 'support_route_diagnostic_control.sql').read_text(encoding='utf-8')
    owner = (root / 'internal/enrollment/support_route_diagnostic_activation.go').read_text(encoding='utf-8')
    assert 'publication/v1/' not in caller and 'v.encrypted' not in caller and 'Ciphertext' not in caller, 'CONTROL retained publication capability'
    assert caller.count('s.store.Open(') == 1 and 'routeDiagnosticAdmissionAAD(scope.CommandID)' in caller, 'CONTROL receipt codec boundary changed'
    assert '_projection($1,$2,$3,$4,$5,$6,$7,$8,$9)' in caller, 'CONTROL bypassed metadata projections'
    grants = re.findall(r'^GRANT EXECUTE ON FUNCTION (.+) TO syn443_control_api;', sql, re.M)
    names = [name for grant in grants for name in re.findall(r'public\.(managed_support_route_control_\w+)\(', grant)]
    assert len(names) == 3 and set(names) == {'managed_support_route_control_candidate_projection', 'managed_support_route_control_fence_projection', 'managed_support_route_control_admit'}, 'CONTROL executable allowlist widened'
    for purpose in ('candidate', 'fence'):
        name = 'managed_support_route_control_' + purpose + '_projection'
        header = re.search(r'CREATE OR REPLACE FUNCTION public\.' + name + r'\(.*?RETURNS TABLE\((.*?)\)\s*LANGUAGE', sql, re.S)
        assert header and 'publication' not in header[1].lower(), 'CONTROL projection exposed ciphertext column'
        raw = 'public.managed_support_route_control_' + purpose + '(text,text,text,bytea,text,bigint,bigint,bigint,bigint)'
        assert sql.count(raw) == 2 and 'REVOKE ALL ON FUNCTION' in sql, 'Raw callable wrapper withdrawal missing'
    known = owner.split('func (v *RouteDiagnosticActivationVerifier) verify(', 1)[1].split('func (v *RouteDiagnosticActivationVerifier) Inspect', 1)[0]
    assert 'e.CheckCount < 1 || e.CheckCount > 4' in known, 'CONFIG/POLICY count requirement weakened'
    inspected = owner.split('type RouteDiagnosticActivationInspectionEvidence struct {', 1)[1].split('}', 1)[0]
    assert 'CheckCount' not in inspected, 'CONTROL can supply an unknown/guessed count'


def verify(lines):
    states = {name: [] for name in REQUIRED}
    completed = []
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid route Control outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound route Control outcome'
        root = name.split('/', 1)[0] if isinstance(name, str) else None
        if root in REQUIRED:
            assert package == PACKAGE, 'Foreign route Control outcome'
        if package != PACKAGE:
            continue
        assert action not in ('fail', 'error'), 'Failed provisioning package'
        if action == 'skip' and (name is None or root in REQUIRED):
            raise AssertionError('Required route Control case skipped')
        if name in REQUIRED and action in ('run', 'pass'):
            assert not completed, 'Route Control test after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(value == ['run', 'pass'] for value in states.values()), 'Missing actual route Control test'
            completed.append(action)
    assert completed == ['pass'] and all(value == ['run', 'pass'] for value in states.values()), 'Incomplete route Control evidence'
    return len(REQUIRED)


if __name__ == '__main__':
    path = Path(sys.argv[1])
    assert path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded route Control evidence'
    verify_source(Path(__file__).resolve().parent.parent)
    verify_boundary(Path(__file__).resolve().parent.parent)
    print(f'{verify(path.read_text(encoding="utf-8").splitlines())} actual restricted Control route-diagnostic PostgreSQL roots passed')

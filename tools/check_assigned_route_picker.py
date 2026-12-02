"""Require each exact assigned-route picker browser outcome and scoped source."""
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

SOURCE = 'web-tests/control-support-route-diagnostic.spec.js'
REQUIRED = frozenset((
    'assigned route picker stays hidden without its authenticated capability',
    'assigned route picker loads real references and submits only the explicit selected option',
    'assigned route picker distinguishes unavailable and an explicitly bounded prefix',
    'assigned route picker aborts an older read before an explicit refresh and ignores its late body',
    'assigned route picker fences late reads and submissions after changing the device',
    'assigned route picker resumes only the exact frozen request after explicit verified MFA',
    'assigned route picker erases navigation and expired session data without automatic work',
    'assigned route picker rejects malformed references expires locally and never retries a network outcome',
))


def verify_source(root):
    tests = (root / SOURCE).read_text(encoding='utf-8')
    names = re.findall(r"^test\('([^']+)'", tests, re.M)
    assert len(names) == len(REQUIRED) and set(names) == REQUIRED, 'Picker root inventory drift'
    ui = (root / 'console-ui/workspace.jsx').read_text(encoding='utf-8')
    app = (root / 'internal/chatweb/assets/control/app.js').read_text(encoding='utf-8')
    block = app.split('const assignedRouteField=', 1)[1].split('const archiveField=', 1)[0]
    for name in ('device','load','cancel-read','coverage','profile','duration','confirm','request','retry','notice','metadata','state','command','expires-at'):
        assert f'id="device-assigned-route-{name}"' in ui, 'Picker control missing'
    for marker in ('foregroundSupportDevice(assignedRouteActions)===selected', 'inventoryEpoch===epoch', 'sessionEpoch===session',
                   "$('device-assigned-route').open", '!document.hidden',
                   'assignedRouteRead===owner', 'assignedRouteSubmit===owner', 'assignedRouteView===operation.view',
                   'selected.policyRevision===owner.policyRevision', 'performance.now()-view.startMono',
                   'view.validUntilMs>view.observedAtMs', 'assignedRouteAge(view)<180000', 'owner.controller.signal', 'prior?.controller.abort()'):
        assert marker in block, 'Picker owner or time fence weakened'
    assert 'Object.keys(option.routeRef).sort().map(key=>[key,option.routeRef[key]])' in block, 'Picker generated a new internal reference'
    assert "body:assignedRouteRequestBody(selected.device,ttl,option)" in block, 'Explicit backend option not used'
    assert "if(error.message==='reauth')" in block and block.count('assignedRouteRetry=operation') == 1, 'Non-MFA retry added'
    assert "state==='bounded'" in block and 'Это не весь список.' in block and "state==='unavailable'" in block, 'Partial or unavailable source hidden'
    for forbidden in ('localStorage', 'sessionStorage', 'innerHTML', 'eval(', 'console.', 'setInterval(', 'fetch('):
        assert forbidden not in block, 'Picker introduced storage, raw output or another transport'
    assert 'includeRouteDiagnosticOptions:true' in block and 'JSON.stringify(projection)).length>4096' in block, 'Picker read shape unbounded'
    assert 'assignedRouteActions=value.supportRouteDiagnosticActions===true' in app, 'Picker capability inferred'
    assert "if(!document.hidden){assignedRouteControls();return;}" in app, 'Hidden picker can run work'
    assert "assignedRouteRetry&&assignedRouteView===assignedRouteRetry.view&&!assignedRouteRead&&!assignedRouteSubmit" in app, 'MFA-only hidden ownership weakened'
    assert "}else clearAssignedRoute();" in app, 'Ordinary hidden picker retained data'


def verify(root):
    cases = list(root.iter('testcase'))
    for name in REQUIRED:
        found = [case for case in cases if case.get('name') == name]
        assert len(found) == 1, 'Missing or repeated assigned-route browser root'
        assert not any(found[0].find(tag) is not None for tag in ('failure','error','skipped')), 'Failed assigned-route browser root'
    return len(REQUIRED)


if __name__ == '__main__':
    root = Path(__file__).resolve().parent.parent
    path = Path(sys.argv[1]) if len(sys.argv) == 2 else root / 'web-tests/results.xml'
    assert len(sys.argv) <= 2 and path.is_file() and 0 < path.stat().st_size <= 64 * 1024 * 1024, 'Unbounded picker evidence'
    verify_source(root)
    print(f'{verify(ET.parse(path).getroot())} actual assigned-route picker browser outcomes passed')

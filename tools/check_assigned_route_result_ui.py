"""Require exact scoped retained-route result browser outcomes and source fences."""
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

SOURCE='web-tests/control-assigned-route-result.spec.js'
REQUIRED=frozenset((
 'retained route result uses only the accepted command and dedicated explicit read',
 'retained route result renders only closed historical facts and bounded checks',
 'retained route result rejects foreign or malformed projections',
 'retained route result requires fresh MFA and a separate explicit read',
 'retained route result discards late replies after device or session changes',
 'retained route result clears on navigation hide and panel close',
 'retained route result outlives profile options without extending retention',
 'retained route result stays readable and keyboard operable on mobile',
))

def verify_source(root):
 tests=(root/SOURCE).read_text(encoding='utf-8')
 names=re.findall(r"^test\('([^']+)'",tests,re.M)
 assert len(names)==len(REQUIRED) and set(names)==REQUIRED,'Retained-result browser inventory drift'
 assert all(marker not in tests for marker in ('test.skip','test.fixme','describe.skip')),'Required result outcome cannot skip'
 app=(root/'internal/chatweb/assets/control/app.js').read_text(encoding='utf-8')
 ui=(root/'console-ui/workspace.jsx').read_text(encoding='utf-8')
 block=app.split('// A confirmed command reference is retained only in this owned card, not as authority.',1)[1].split('const assignedRouteField=',1)[0]
 for name in ('section','load','cancel','notice','view','outcome','policy','profile','accepted','until','checks'):
  assert f'id="device-assigned-route-result-{name}"' in ui,'Retained-result control missing'
 for marker in ('foregroundSupportDevice(assignedRouteResults)===receipt.selected','inventoryEpoch===receipt.epoch','sessionEpoch===receipt.session',
                "$('device-assigned-route').open&&!document.hidden",'assignedRouteResultRequest===owner','assignedRouteReceipt===receipt',
                'owner.selected===layerInventory','inventoryEpoch===owner.epoch','sessionEpoch===owner.session','owner.controller.signal',
                'prior?.controller.abort()','Math.max(0,performance.now()-clock.mono,Date.now()-clock.wall)',
                'value.checks.length<1||value.checks.length>4','value.checks.length!==receipt.checkCount',"value.observation!=='retained'",'value.commandId!==receipt.command',
                'value.targetDevice!==receipt.device','value.routeRef[key]!==receipt.routeRef[key]',
                'Object.hasOwn(assignedRouteResultCodes[check.outcome],check.code)'):
  assert marker in block,'Retained-result owner, time or projection fence weakened'
 assert block.count('if(!current())return;')>=2,'Final read/render fence missing'
 assert "request(assignedRouteResultPath,assignedRouteResultBody(receipt),owner.controller.signal" in block,'Dedicated result path not used'
 assert "JSON.stringify({action:'support.route-diagnostic.result.read',payload:{action:assignedRoutePurpose,commandId:receipt.command," in block,'Canonical result envelope missing'
 assert 'schemaVersion:1,targetDevice:receipt.device},requestId:crypto.randomUUID(),version:1}' in block,'Canonical payload changed'
 for forbidden in ('localStorage','sessionStorage','innerHTML','eval(','console.','setInterval(','fetch(',"action('"):
  assert forbidden not in block,'Result introduced raw output, storage or another dispatcher'
 assert "const assignedRouteResultPath='/control/route-diagnostic/result'" in app,'Result endpoint widened'
 assert 'assignedRouteResults=value.supportRouteDiagnosticResults===true' in app,'Read capability inferred'
 assert 'path===sourceImportPath||path===assignedRouteResultPath' in app,'Dedicated MFA path missing'
 assert 'bytes>4096' in app and "new TextDecoder('utf-8',{fatal:true})" in app,'JSON body bound weakened'
 assert 'path===assignedRouteResultPath)challenge=await readAssignedRouteResultJSON(response,controller.signal,128)' in app,'Challenge response unbounded'
 assert "if(response.status===403&&path===assignedRouteResultPath)throw Error('result_unavailable')" in app,'Result denial erased console session'
 assert "if(error.message==='reauth'){\n   assignedRouteResultReauth={receipt}" in block,'Opaque MFA intent created without exact challenge'
 resume=block.split('function resumeAssignedRouteResultAfterMFA(){',1)[1].split('const assignedRouteResultOutcomes=',1)[0]
 assert 'request(' not in resume and 'loadAssignedRouteResult(' not in resume,'MFA automatically resubmitted'
 assert 'assignedRouteResultReauth&&assignedRouteReceipt===assignedRouteResultReauth.receipt&&assignedRouteReceiptCurrent()&&!assignedRouteResultRequest' in app,'Hidden MFA ownership weakened'
 assert 'clearAssignedRouteResult({forgetReceipt:true})' in app,'Context data retained'

def verify(root):
 cases=list(root.iter('testcase'))
 for name in REQUIRED:
  found=[case for case in cases if case.get('name')==name]
  assert len(found)==1,'Missing or repeated retained-result browser root'
  assert not any(found[0].find(tag) is not None for tag in ('failure','error','skipped')),'Failed retained-result browser root'
 return len(REQUIRED)

if __name__=='__main__':
 root=Path(__file__).resolve().parent.parent
 path=Path(sys.argv[1]) if len(sys.argv)==2 else root/'web-tests/results.xml'
 assert len(sys.argv)<=2 and path.is_file() and 0<path.stat().st_size<=64*1024*1024,'Unbounded retained-result evidence'
 verify_source(root)
 print(f'{verify(ET.parse(path).getroot())} actual retained-route result browser outcomes passed')

from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET
from check_assigned_route_result_ui import REQUIRED,SOURCE,verify,verify_source

class RetainedRouteResultEvidenceTest(unittest.TestCase):
 def report(self):
  root=ET.Element('testsuites');suite=ET.SubElement(root,'testsuite')
  for name in REQUIRED:ET.SubElement(suite,'testcase',name=name)
  return root
 def test_each_named_outcome_is_required_once(self):
  self.assertEqual(8,verify(self.report()))
  for name in REQUIRED:
   root=self.report();suite=root.find('testsuite');suite.remove(next(c for c in suite if c.get('name')==name))
   with self.assertRaises(AssertionError):verify(root)
   root=self.report();ET.SubElement(root.find('testsuite'),'testcase',name=name)
   with self.assertRaises(AssertionError):verify(root)
 def test_failures_errors_skips_and_substitutions_cannot_pass(self):
  for name in REQUIRED:
   for tag in ('failure','error','skipped'):
    root=self.report();ET.SubElement(next(c for c in root.iter('testcase') if c.get('name')==name),tag)
    with self.assertRaises(AssertionError):verify(root)
  root=self.report();next(root.iter('testcase')).set('name','unrelated outcome')
  with self.assertRaises(AssertionError):verify(root)
 def test_aggregate_counts_do_not_replace_cases(self):
  root=ET.Element('testsuites',tests='99999',failures='0')
  with self.assertRaises(AssertionError):verify(root)
  root=self.report();ET.SubElement(ET.SubElement(root,'testsuite'),'testcase',name='unrelated')
  self.assertEqual(8,verify(root))
 def test_closed_real_source_and_no_skip_inventory(self):
  root=Path(__file__).resolve().parent.parent;verify_source(root)
  with tempfile.TemporaryDirectory() as directory:
   target=Path(directory)
   for name in (SOURCE,'internal/chatweb/assets/control/app.js','console-ui/workspace.jsx'):
    f=target/name;f.parent.mkdir(parents=True,exist_ok=True);f.write_text((root/name).read_text(encoding='utf-8'),encoding='utf-8')
   file=target/SOURCE;raw=file.read_text(encoding='utf-8')
   for changed in (raw.replace(next(iter(REQUIRED)),'changed root'),raw.replace("test('","test.skip('",1)):
    file.write_text(changed,encoding='utf-8')
    with self.assertRaises(AssertionError):verify_source(target)
 def test_owner_wire_bounds_mfa_and_render_mutants_are_rejected(self):
  root=Path(__file__).resolve().parent.parent
  with tempfile.TemporaryDirectory() as directory:
   target=Path(directory)
   for name in (SOURCE,'internal/chatweb/assets/control/app.js','console-ui/workspace.jsx'):
    f=target/name;f.parent.mkdir(parents=True,exist_ok=True);f.write_text((root/name).read_text(encoding='utf-8'),encoding='utf-8')
   file=target/'internal/chatweb/assets/control/app.js';raw=file.read_text(encoding='utf-8')
   for before,after in [('assignedRouteReceipt===receipt','true'),('owner.selected===layerInventory','true'),('bytes>4096','bytes>999999'),('response,controller.signal,128','response,controller.signal,999999'),("throw Error('result_unavailable')","erase();throw Error('denied')"),('||path===assignedRouteResultPath',''),('assignedRouteResults=value.supportRouteDiagnosticResults===true','assignedRouteResults=true'),('value.checks.length>4','value.checks.length>999'),('prior?.controller.abort()',''),("action:'support.route-diagnostic.result.read'","action:'support.status.result.read'")]:
    self.assertIn(before,raw);file.write_text(raw.replace(before,after),encoding='utf-8')
    with self.assertRaises(AssertionError):verify_source(target)

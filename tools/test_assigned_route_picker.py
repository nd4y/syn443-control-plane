from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET
from check_assigned_route_picker import REQUIRED, SOURCE, verify, verify_source


class AssignedRoutePickerEvidenceTest(unittest.TestCase):
    def report(self):
        root = ET.Element('testsuite')
        for name in sorted(REQUIRED):
            ET.SubElement(root, 'testcase', name=name, classname='synthetic assigned route')
        return root

    def test_every_exact_root_is_required(self):
        self.assertEqual(8, verify(self.report()))
        for index in range(len(REQUIRED)):
            root = self.report();root.remove(root[index])
            with self.assertRaises(AssertionError):
                verify(root)

    def test_failed_skipped_or_repeated_roots_cannot_pass(self):
        for tag in ('failure','error','skipped'):
            root = self.report();ET.SubElement(root[0], tag)
            with self.assertRaises(AssertionError):
                verify(root)
        root = self.report();ET.SubElement(root, 'testcase', name=sorted(REQUIRED)[0])
        with self.assertRaises(AssertionError):
            verify(root)

    def test_foreign_outcomes_and_aggregate_pass_do_not_replace_exact_cases(self):
        root = self.report();root[0].set('name', 'another accepted browser scenario')
        root.set('tests', '10000');root.set('failures', '0')
        with self.assertRaises(AssertionError):
            verify(root)

    def test_source_roots_and_owned_context_are_required(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        paths = (SOURCE, 'console-ui/workspace.jsx', 'internal/chatweb/assets/control/app.js')
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for name in paths:
                path = target / name;path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text((root / name).read_text(encoding='utf-8'), encoding='utf-8')
            test = target / SOURCE
            test.write_text(test.read_text(encoding='utf-8').replace(sorted(REQUIRED)[0], 'renamed scenario'), encoding='utf-8')
            with self.assertRaises(AssertionError):
                verify_source(target)
            test.write_text((root / SOURCE).read_text(encoding='utf-8'), encoding='utf-8')
            app = target / paths[2]
            app.write_text(app.read_text(encoding='utf-8').replace('sessionEpoch===session','true'), encoding='utf-8')
            with self.assertRaises(AssertionError):
                verify_source(target)

    def test_no_manual_reference_input_or_result_transport_is_introduced(self):
        root = Path(__file__).resolve().parent.parent
        ui = (root / 'console-ui/workspace.jsx').read_text(encoding='utf-8').split('<details id="device-assigned-route"',1)[1].split('</details>',1)[0]
        self.assertNotIn('contentHash', ui);self.assertNotIn('routeRef', ui)
        self.assertIn('readOnlyVariant="default"', ui)
        app = (root / 'internal/chatweb/assets/control/app.js').read_text(encoding='utf-8').split('const assignedRouteField=',1)[1].split('const archiveField=',1)[0]
        self.assertNotIn('result.read', app);self.assertNotIn('result-read', app)
        self.assertIn("Состояние запуска неизвестно; повтора не будет.", app)

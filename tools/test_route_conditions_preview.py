import json
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

from check_route_conditions_preview import BROWSER, PREFIX, REQUIRED, verify, verify_source, verify_web


class RouteConditionsPreviewEvidenceTest(unittest.TestCase):
    def rows(self):
        rows = []
        for source, names in REQUIRED.items():
            package = PREFIX + str(Path(source).parent).replace('\\', '/')
            rows.extend(dict(Action=action, Package=package, Test=name) for name in names for action in ('run', 'pass'))
            rows.append(dict(Action='pass', Package=package))
        return rows

    def check(self, rows):
        return verify([json.dumps(row) for row in rows])

    def test_go_requires_every_exact_run_pass_and_package_completion(self):
        rows = self.rows()
        self.assertEqual(3, self.check(rows))
        for index in range(len(rows)):
            with self.assertRaises(AssertionError):
                self.check(rows[:index] + rows[index + 1:])

    def test_go_rejects_failure_skip_duplicates_foreign_and_malformed(self):
        rows = self.rows()
        for changed in (
            [dict(rows[0], Action=action)] + rows for action in ('fail', 'error', 'skip')
        ):
            with self.assertRaises(AssertionError):
                self.check(changed)
        for changed in (rows + rows[:2], rows + rows[-1:], [dict(rows[0], Package='foreign')] + rows[1:]):
            with self.assertRaises(AssertionError):
                self.check(changed)
        for raw in ('[]', '{"Action":"run","Action":"pass","Package":"foreign"}'):
            with self.assertRaises(AssertionError):
                verify([raw])

    def test_browser_requires_unique_success_without_skips(self):
        def document():
            suite = ET.Element('testsuite')
            for name in BROWSER:
                ET.SubElement(suite, 'testcase', name=name)
            return suite
        self.assertEqual(3, verify_web(document()))
        for tag in ('failure', 'error', 'skipped'):
            suite = document()
            ET.SubElement(suite[0], tag)
            with self.assertRaises(AssertionError):
                verify_web(suite)
        for duplicate in (False, True):
            suite = document()
            if duplicate:
                ET.SubElement(suite, 'testcase', name=BROWSER[0])
            else:
                suite.remove(suite[0])
            with self.assertRaises(AssertionError):
                verify_web(suite)

    def test_source_and_additive_workflow_gates_are_exact(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        for command in (
            "python3 -m unittest discover -s tools -p 'test_route_conditions_preview.py'",
            'python3 tools/check_route_conditions_preview.py exit-country-core-tests.jsonl',
            'python3 tools/check_route_conditions_preview.py web-tests/results.xml --web',
            'python3 tools/check_web_evidence.py',
        ):
            self.assertIn(command, workflow)
        global_web = (root / 'tools/check_web_evidence.py').read_text(encoding='utf-8')
        for name in BROWSER:
            self.assertIn(name, global_web)
        server = (root / 'internal/chatweb/server.go').read_text(encoding='utf-8')
        read = server.index('raw, e := io.ReadAll(io.LimitReader(r.Body, limit+1))')
        cleanup = server.index('if profileCheck && r.URL.Path == routeProfileConditionsPath {\n\t\tdefer clear(raw)', read)
        reject = server.index('if e != nil || int64(len(raw)) > limit', read)
        self.assertLess(read, cleanup)
        self.assertLess(cleanup, reject)
        self.assertIn('if explain || groupImpact {\n\t\tdefer clear(raw)', server)

import json
import ast
import contextlib
import io
from pathlib import Path
import tempfile
import unittest

from check_support_status_device_evidence import PACKAGE, REQUIRED, SOURCE, verify, verify_source


class SupportStatusDeviceEvidenceTest(unittest.TestCase):
    def rows(self):
        rows = []
        for name in sorted(REQUIRED):
            rows += [dict(Action=action, Package=PACKAGE, Test=name) for action in ('run', 'pass')]
        return rows + [dict(Action='pass', Package=PACKAGE)]

    def check(self, rows):
        return verify([json.dumps(value) for value in rows])

    def test_every_actual_root_and_one_package_completion_are_required(self):
        rows = self.rows()
        self.assertEqual(5, self.check(rows))
        for index in range(len(rows)):
            with self.assertRaises(AssertionError):
                self.check(rows[:index] + rows[index + 1:])
        for index, item in enumerate(rows):
            if 'Test' not in item:
                continue
            for replacement in (dict(item, Package='foreign/status'), dict(item, Test='TestUnrelatedStatusCase')):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + [replacement] + rows[index + 1:])

    def test_failed_skipped_duplicate_or_late_evidence_cannot_pass(self):
        rows = self.rows()
        for action in ('fail', 'skip', 'error'):
            with self.assertRaises(AssertionError):
                self.check(rows[:-1] + [dict(Action=action, Package=PACKAGE)] + rows[-1:])
        for invalid in (rows + rows[-1:], rows[:2] + rows[1:2] + rows[2:], rows + rows[:2]):
            with self.assertRaises(AssertionError):
                self.check(invalid)
        with self.assertRaises(AssertionError):
            verify(['{"Action":"run","Action":"pass","Package":"foreign"}'])

    def test_required_names_bind_the_exact_source_inventory(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        original = (root / SOURCE).read_text(encoding='utf-8')
        first, other = sorted(REQUIRED)[:2]
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            path = temporary / SOURCE
            path.parent.mkdir(parents=True)
            for changed in (original.replace(first, 'TestRenamedStatusCase'), original.replace(first, other),
                            original.replace('func ' + first, 'func ignored' + first),
                            original + '\nfunc TestExtraStatusCase(t *testing.T) {}\n'):
                path.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(temporary)

    def test_transport_coverage_requires_its_actual_nonempty_eighty_percent_source(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_enrollment_coverage.py').read_text(encoding='utf-8'))
        indexes = [i for i, node in enumerate(tree.body) if isinstance(node, ast.Assign) and
                   any(isinstance(target, ast.Name) and target.id == 'support_status' for target in node.targets)]
        self.assertEqual(1, len(indexes))
        code = compile(ast.Module(body=tree.body[indexes[0]:indexes[0] + 7], type_ignores=[]), '<support-status-coverage-gate>', 'exec')
        location = 'github.com/nd4y/syn443-control-plane/internal/enrollment/support_status_device.go:'
        valid = {location + '1.1,2.1': (4, 1), location + '3.1,4.1': (1, 0)}
        with contextlib.redirect_stdout(io.StringIO()):
            exec(code, {'blocks': valid})
            for blocks in ({}, {'foreign.go:1': (100, 1)}, {location + '1': (0, 0)},
                           {location + '1': (3, 1), location + '2': (1, 0)}):
                with self.assertRaises(AssertionError):
                    exec(code, {'blocks': blocks})

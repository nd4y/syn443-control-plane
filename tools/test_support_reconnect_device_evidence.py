import ast
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from check_support_reconnect_device_evidence import PACKAGE, REQUIRED, SOURCE, verify, verify_source


class SupportReconnectDeviceEvidenceTest(unittest.TestCase):
    def rows(self):
        rows = []
        for name in sorted(REQUIRED):
            rows += [dict(Action=action, Package=PACKAGE, Test=name) for action in ('run', 'pass')]
        return rows + [dict(Action='pass', Package=PACKAGE)]

    def check(self, rows):
        return verify([json.dumps(value) for value in rows])

    def test_exact_actual_roots_and_package_completion_are_required(self):
        rows = self.rows()
        self.assertEqual(7, self.check(rows))
        for index in range(len(rows)):
            with self.assertRaises(AssertionError):
                self.check(rows[:index] + rows[index + 1:])
        for index, item in enumerate(rows):
            if 'Test' not in item:
                continue
            for replacement in (dict(item, Package='foreign/reconnect'), dict(item, Test='TestUnrelatedReconnectCase')):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + [replacement] + rows[index + 1:])

    def test_failure_skip_duplicate_and_late_outcomes_cannot_pass(self):
        rows = self.rows()
        for action in ('fail', 'skip', 'error'):
            with self.assertRaises(AssertionError):
                self.check(rows[:-1] + [dict(Action=action, Package=PACKAGE)] + rows[-1:])
        for invalid in (rows + rows[-1:], rows[:2] + rows[1:2] + rows[2:], rows + rows[:2]):
            with self.assertRaises(AssertionError):
                self.check(invalid)
        with self.assertRaises(AssertionError):
            verify(['{"Action":"run","Action":"pass","Package":"foreign"}'])
        for invalid in ('[]', '{}', '{"Action":"pass"}'):
            with self.assertRaises(AssertionError):
                verify([invalid])

    def test_names_bind_the_current_source_inventory(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        original = (root / SOURCE).read_text(encoding='utf-8')
        first, other = sorted(REQUIRED)[:2]
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            path = temporary / SOURCE
            path.parent.mkdir(parents=True)
            for changed in (original.replace(first, 'TestRenamedReconnectCase'), original.replace(first, other),
                            original.replace('func ' + first, 'func ignored' + first),
                            original + '\nfunc TestExtraReconnectCase(t *testing.T) {}\n'):
                path.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(temporary)

    def test_coverage_requires_nonempty_actual_source_at_eighty_percent(self):
        root = Path(__file__).resolve().parent.parent
        tree = ast.parse((root / 'tools/check_enrollment_coverage.py').read_text(encoding='utf-8'))
        indexes = [i for i, node in enumerate(tree.body) if isinstance(node, ast.Assign) and
                   any(isinstance(target, ast.Name) and target.id == 'support_reconnect' for target in node.targets)]
        self.assertEqual(1, len(indexes))
        code = compile(ast.Module(body=tree.body[indexes[0]:indexes[0] + 7], type_ignores=[]), '<reconnect-coverage-gate>', 'exec')
        location = 'github.com/nd4y/syn443-control-plane/internal/enrollment/support_reconnect_device.go:'
        with contextlib.redirect_stdout(io.StringIO()):
            exec(code, {'blocks': {location + '1.1,2.1': (4, 1), location + '3.1,4.1': (1, 0)}})
            for blocks in ({}, {'foreign.go:1': (100, 1)}, {location + '1': (0, 0)},
                           {location + '1': (3, 1), location + '2': (1, 0)}):
                with self.assertRaises(AssertionError):
                    exec(code, {'blocks': blocks})

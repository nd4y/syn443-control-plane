import json
from pathlib import Path
import tempfile
import unittest

from check_route_diagnostic_activation_service import PACKAGE, REQUIRED, SOURCE, verify, verify_source


class RouteDiagnosticActivationServiceEvidenceTest(unittest.TestCase):
    def rows(self):
        return [dict(Action=action, Package=PACKAGE, Test=name) for name in sorted(REQUIRED)
                for action in ('run', 'pass')] + [dict(Action='pass', Package=PACKAGE)]

    def check(self, rows):
        return verify([json.dumps(row) for row in rows])

    def test_every_root_and_actual_package_completion_are_required(self):
        rows = self.rows()
        self.assertEqual(8, self.check(rows))
        for index in range(len(rows)):
            with self.assertRaises(AssertionError):
                self.check(rows[:index] + rows[index + 1:])
        for index, item in enumerate(rows[:-1]):
            for replacement in (dict(item, Package='foreign/route'), dict(item, Test='TestExistingStatus')):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + [replacement] + rows[index + 1:])

    def test_failure_required_skip_duplicates_and_late_evidence_are_rejected(self):
        rows = self.rows()
        first = sorted(REQUIRED)[0]
        for action in ('fail', 'skip', 'error'):
            for name in (None, first, first + '/negative'):
                with self.assertRaises(AssertionError):
                    self.check(rows[:-1] + [dict(Action=action, Package=PACKAGE, Test=name)] + rows[-1:])
        for changed in (rows + rows[-1:], rows[:2] + rows[1:2] + rows[2:], rows + rows[:2], rows[1:2] + rows[:1] + rows[2:]):
            with self.assertRaises(AssertionError):
                self.check(changed)
        with self.assertRaises(AssertionError):
            self.check(rows[:-1] + [dict(Action='pass', Package='foreign/route', Test=first + '/negative')] + rows[-1:])

    def test_optional_unrelated_skip_does_not_replace_required_evidence(self):
        extra = dict(Action='skip', Package=PACKAGE, Test='TestOptionalUnrelatedCapability')
        self.assertEqual(8, self.check([extra] + self.rows()))

    def test_malformed_or_duplicate_members_are_rejected(self):
        for value in ('[]', '{"Action":"pass"}', '{"Action":"run","Action":"pass","Package":"foreign"}'):
            with self.assertRaises(AssertionError):
                verify([value])
        with self.assertRaises(json.JSONDecodeError):
            verify(['{'])

    def test_source_inventory_cannot_drift(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        source = (root / SOURCE).read_text(encoding='utf-8')
        first, other = sorted(REQUIRED)[:2]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / SOURCE
            path.parent.mkdir(parents=True)
            for changed in (source.replace(first, 'TestRenamedRoute'), source.replace(first, other),
                            source + '\nfunc TestExtraRoute(t *testing.T) {}\n'):
                path.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(Path(directory))

import json
from pathlib import Path
import tempfile
import unittest

from check_route_diagnostic_startup import CALLER, PACKAGE, REQUIRED, SOURCES, verify, verify_source


class RouteDiagnosticStartupEvidenceTest(unittest.TestCase):
    def rows(self, stage):
        return [dict(Action=action, Package=PACKAGE, Test=name) for name in sorted(REQUIRED[stage])
                for action in ('run', 'pass')] + [dict(Action='pass', Package=PACKAGE)]

    def check(self, rows, stage):
        return verify([json.dumps(row) for row in rows], stage)

    def test_each_actual_root_and_package_are_required_separately(self):
        for stage in REQUIRED:
            rows = self.rows(stage)
            self.assertEqual(len(REQUIRED[stage]), self.check(rows, stage))
            for index in range(len(rows)):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + rows[index + 1:], stage)
            for other in REQUIRED:
                if other != stage:
                    with self.assertRaises(AssertionError):
                        self.check(self.rows(other), stage)

    def test_failure_skip_duplicate_foreign_late_and_reordered_are_rejected(self):
        for stage in REQUIRED:
            rows = self.rows(stage)
            for action in ('fail', 'skip', 'error'):
                with self.assertRaises(AssertionError):
                    self.check(rows[:-1] + [dict(Action=action, Package=PACKAGE)] + rows[-1:], stage)
            for changed in (rows + rows[-1:], rows[:2] + rows[1:2] + rows[2:], rows + rows[:2],
                            rows[1:2] + rows[:1] + rows[2:], [dict(rows[0], Package='foreign/startup')] + rows[1:]):
                with self.assertRaises(AssertionError):
                    self.check(changed, stage)

    def test_malformed_and_unbound_rows_are_rejected(self):
        for value in ('[]', '{"Action":"pass"}', '{"Action":"run","Action":"pass","Package":"foreign"}'):
            with self.assertRaises(AssertionError):
                verify([value], 'ordinary')
        with self.assertRaises(json.JSONDecodeError):
            verify(['{'], 'postgres')

    def test_both_source_inventories_are_exact(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for source in [*SOURCES.values(), CALLER]:
                path = target / source
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((root / source).read_bytes())
            for stage, source in SOURCES.items():
                raw = (root / source).read_text(encoding='utf-8')
                first, second = sorted(REQUIRED[stage])[:2]
                for changed in (raw.replace(first, 'TestRenamedStartup'), raw.replace(first, second),
                                raw + '\nfunc TestUnexpectedStartup(t *testing.T) {}\n'):
                    (target / source).write_text(changed, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        verify_source(target)
                (target / source).write_text(raw, encoding='utf-8')
            caller = (root / CALLER).read_text(encoding='utf-8')
            for name in ('loadEnrollmentRouteDiagnostic', 'newEnrollmentAPIWithLocalTrial', 'installEnrollmentRouteDiagnostic'):
                (target / CALLER).write_text(caller.replace(name, 'removedStartupCall'), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target)
            (target / CALLER).write_text(caller, encoding='utf-8')

    def test_required_subtests_are_closed_and_unrelated_optional_skip_is_allowed(self):
        for stage in REQUIRED:
            rows = self.rows(stage)
            first = sorted(REQUIRED[stage])[0]
            self.assertEqual(len(REQUIRED[stage]), self.check([dict(Action='skip', Package=PACKAGE, Test='TestUnrelatedOptional')] + rows, stage))
            with self.assertRaises(AssertionError):
                self.check(rows[:-1] + [dict(Action='skip', Package=PACKAGE, Test=first + '/negative')] + rows[-1:], stage)
            with self.assertRaises(AssertionError):
                self.check(rows[:-1] + [dict(Action='pass', Package='foreign/startup', Test=first + '/negative')] + rows[-1:], stage)

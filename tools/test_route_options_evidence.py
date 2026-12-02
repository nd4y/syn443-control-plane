import json
from pathlib import Path
import tempfile
import unittest
from check_route_options_evidence import CORE, POSTGRES, PREFIX, verify, verify_boundary, verify_source


class RouteOptionsEvidenceTest(unittest.TestCase):
    def rows(self, postgres):
        cases = POSTGRES if postgres else CORE
        return [dict(Action=a, Package=PREFIX + str(Path(source).parent).replace('\\', '/'), Test=n)
                for source, names in cases.items() for n in names for a in ('run', 'pass')] + [
                    dict(Action='pass', Package=PREFIX + str(Path(source).parent).replace('\\', '/')) for source in cases]

    def check(self, rows, postgres):
        return verify([json.dumps(row) for row in rows], postgres)

    def test_exact_roots_and_package_completion_are_required(self):
        for postgres, count in ((False, 5), (True, 3)):
            rows = self.rows(postgres)
            self.assertEqual(count, self.check(rows, postgres))
            for index in range(len(rows)):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + rows[index + 1:], postgres)

    def test_failed_skipped_foreign_duplicate_and_late_outcomes_fail(self):
        for postgres in (False, True):
            rows = self.rows(postgres)
            for action in ('fail', 'error', 'skip'):
                for name in (None, rows[0]['Test'], rows[0]['Test'] + '/negative'):
                    with self.assertRaises(AssertionError):
                        self.check([dict(rows[0], Action=action, Test=name)] + rows, postgres)
            for changed in ([dict(rows[0], Package='foreign')] + rows[1:], rows[:1] + rows, rows + rows[:2], rows + rows[-1:]):
                with self.assertRaises(AssertionError):
                    self.check(changed, postgres)

    def test_optional_unrelated_skip_does_not_replace_evidence(self):
        for postgres, count in ((False, 5), (True, 3)):
            rows = self.rows(postgres)
            self.assertEqual(count, self.check([dict(rows[0], Action='skip', Test='TestOptionalUnrelated')] + rows, postgres))

    def test_duplicate_and_unbound_json_are_rejected(self):
        for value in ('[]', '{"Action":"pass"}', '{"Action":"run","Action":"pass","Package":"foreign"}'):
            with self.assertRaises(AssertionError):
                verify([value])

    def test_source_inventory_and_preserved_default_boundaries(self):
        root = Path(__file__).resolve().parent.parent
        verify_boundary(root)
        for postgres, cases in ((False, CORE), (True, POSTGRES)):
            verify_source(root, postgres)
            source, names = next(iter(cases.items()))
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / source
                path.parent.mkdir(parents=True)
                path.write_text((root / source).read_text(encoding='utf-8').replace(names[0], 'TestRenamed'), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(Path(directory), postgres)

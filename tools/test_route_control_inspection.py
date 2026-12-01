import json
from pathlib import Path
import tempfile
import unittest

from check_route_control_inspection import PREFIX, inventory, verify, verify_boundary, verify_source


class RouteControlInspectionEvidenceTest(unittest.TestCase):
    def rows(self, postgres):
        result = []
        packages = {}
        for source, names in inventory(postgres).items():
            package = PREFIX + str(Path(source).parent).replace('\\', '/')
            packages.setdefault(package, []).extend(names)
        for package, names in packages.items():
            result.extend(dict(Action=a, Package=package, Test=n) for n in names for a in ('run', 'pass'))
            result.append(dict(Action='pass', Package=package))
        return result

    def check(self, rows, postgres):
        return verify([json.dumps(row) for row in rows], postgres)

    def test_exact_roots_and_each_package_completion_are_required(self):
        for postgres, count in ((False, 7), (True, 3)):
            rows = self.rows(postgres)
            self.assertEqual(count, self.check(rows, postgres))
            for index in range(len(rows)):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + rows[index + 1:], postgres)

    def test_failure_skip_foreign_duplicates_and_late_outcomes_fail(self):
        for postgres in (False, True):
            rows = self.rows(postgres)
            for action in ('fail', 'error', 'skip'):
                for name in (None, rows[0]['Test'], rows[0]['Test'] + '/negative'):
                    with self.assertRaises(AssertionError):
                        self.check([dict(rows[0], Action=action, Test=name)] + rows, postgres)
            for changed in ([dict(rows[0], Package='foreign')] + rows[1:], rows[:1] + rows, rows + rows[:2], rows + rows[-1:]):
                with self.assertRaises(AssertionError):
                    self.check(changed, postgres)

    def test_unrelated_optional_skip_does_not_replace_evidence(self):
        for postgres, count in ((False, 7), (True, 3)):
            rows = self.rows(postgres)
            self.assertEqual(count, self.check([dict(rows[0], Action='skip', Test='TestUnrelatedOptional')] + rows, postgres))

    def test_duplicate_or_unbound_json_fails(self):
        for value in ('[]', '{"Action":"pass"}', '{"Action":"run","Action":"pass","Package":"foreign"}'):
            with self.assertRaises(AssertionError):
                verify([value])

    def test_source_and_closed_boundaries_match(self):
        root = Path(__file__).resolve().parent.parent
        verify_boundary(root)
        runtime = (root / 'internal/deviceprovisioning/support_route_diagnostic_control_runtime.go').read_text(encoding='utf-8')
        fixture = (root / 'internal/deviceprovisioning/support_route_control_inspection_postgres_test.go').read_text(encoding='utf-8')
        roles = (root / 'internal/deviceprovisioning/layer_roles.sql').read_text(encoding='utf-8')
        self.assertIn('GRANT SELECT,UPDATE(configuration_guard) ON identity_devices TO syn443_control_api;', roles)
        self.assertNotIn("has_column_privilege(current_user,'public.identity_devices','publication','SELECT')", runtime)
        self.assertIn('GRANT SELECT(floor) ON managed_support_status_device_floors TO syn443_control_api', fixture)
        self.assertNotIn('GRANT SELECT(publication)', fixture)
        for postgres in (False, True):
            verify_source(root, postgres)
            with tempfile.TemporaryDirectory() as directory:
                target = Path(directory)
                for source in inventory(postgres):
                    path = target / source
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text((root / source).read_text(encoding='utf-8'), encoding='utf-8')
                source, names = next(iter(inventory(postgres).items()))
                path = target / source
                path.write_text(path.read_text(encoding='utf-8').replace(names[0], 'TestForeign'), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target, postgres)

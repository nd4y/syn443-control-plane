import json
from pathlib import Path
import tempfile
import shutil
import unittest

from check_route_diagnostic_control import PACKAGE, REQUIRED, SOURCE, verify, verify_source, verify_boundary


class RouteDiagnosticControlEvidenceTest(unittest.TestCase):
    def rows(self):
        return [dict(Action=action, Package=PACKAGE, Test=name) for name in sorted(REQUIRED)
                for action in ('run', 'pass')] + [dict(Action='pass', Package=PACKAGE)]

    def check(self, rows):
        return verify([json.dumps(row) for row in rows])

    def test_every_root_and_actual_package_completion_are_required(self):
        rows = self.rows()
        self.assertEqual(9, self.check(rows))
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
        self.assertEqual(9, self.check([extra] + self.rows()))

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

    def test_control_capabilities_and_strict_known_count_are_source_guarded(self):
        root = Path(__file__).resolve().parent.parent
        verify_boundary(root)
        paths = ('internal/deviceprovisioning/support_route_diagnostic_control.go',
                 'internal/deviceprovisioning/support_route_diagnostic_control.sql',
                 'internal/enrollment/support_route_diagnostic_activation.go')
        with tempfile.TemporaryDirectory() as directory:
            copy = Path(directory)
            for name in paths:
                target = copy / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root / name, target)
            changes = ((paths[0], 'routeDiagnosticAdmissionAAD(scope.CommandID)', '"publication/v1/foreign"'),
                       (paths[0], '_projection($1,$2,$3,$4,$5,$6,$7,$8,$9)', '($1,$2,$3,$4,$5,$6,$7,$8,$9)'),
                       (paths[1], 'GRANT EXECUTE ON FUNCTION public.managed_support_route_control_candidate_projection', 'GRANT EXECUTE ON FUNCTION public.managed_support_route_control_candidate'),
                       (paths[2], 'e.CheckCount < 1 || e.CheckCount > 4', 'e.CheckCount < 0 || e.CheckCount > 4'),
                       (paths[2], 'type RouteDiagnosticActivationInspectionEvidence struct {', 'type RouteDiagnosticActivationInspectionEvidence struct {\n CheckCount int'))
            for name, old, new in changes:
                target = copy / name
                original = target.read_text(encoding='utf-8')
                self.assertIn(old, original)
                target.write_text(original.replace(old, new, 1), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_boundary(copy)
                target.write_text(original, encoding='utf-8')

    def test_actual_role_and_split_key_fixture_assertions_remain_required(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / SOURCE).read_text(encoding='utf-8')
        for marker in ('bytes.Repeat([]byte{91}, 32)', 'raw publication wrapper executable after owner reinstall',
                       'CONTROL read a raw publication wrapper', 'CONTROL projection exposed ciphertext',
                       'fixture accidentally shared layer and enrollment keys'):
            self.assertIn(marker, source)
        self.assertIn('verify_boundary(Path(__file__).resolve().parent.parent)',
                      (root / 'tools/check_route_diagnostic_control.py').read_text(encoding='utf-8'))

import json
from pathlib import Path
import tempfile
import unittest

from check_route_result_bff import PACKAGES, SOURCES, verify, verify_source


class RetainedResultBFFEvidenceTest(unittest.TestCase):
    def rows(self):
        result = []
        for package, names in PACKAGES.items():
            result.extend(dict(Action=action, Package=package, Test=name) for name in sorted(names) for action in ('run', 'pass'))
            result.append(dict(Action='pass', Package=package))
        return result

    def check(self, rows):
        return verify([json.dumps(row) for row in rows])

    def test_every_named_root_and_real_package_completion_is_required(self):
        rows = self.rows()
        self.assertEqual(10, self.check(rows))
        for index in range(len(rows)):
            with self.assertRaises(AssertionError):
                self.check(rows[:index] + rows[index + 1:])

    def test_failure_skip_duplicates_reordering_and_late_roots_are_rejected(self):
        rows = self.rows()
        for index, row in enumerate(rows):
            if 'Test' not in row:
                continue
            for action in ('fail', 'error', 'skip'):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + [dict(row, Action=action)] + rows[index + 1:])
        for changed in (rows + rows[-1:], rows[:2] + rows[1:2] + rows[2:], rows[1:2] + rows[:1] + rows[2:], rows + rows[:2]):
            with self.assertRaises(AssertionError):
                self.check(changed)

    def test_foreign_and_aggregate_evidence_cannot_replace_exact_roots(self):
        rows = self.rows()
        for changed in (dict(rows[0], Package='foreign/route'), dict(rows[0], Test='TestAnotherAcceptedCase'), dict(Action='pass', Package=rows[0]['Package'], tests=10000)):
            with self.assertRaises(AssertionError):
                self.check([changed] + rows[1:])
        extra = dict(Action='skip', Package=rows[0]['Package'], Test='TestOptionalFixture')
        self.assertEqual(10, self.check([extra] + rows))

    def test_malformed_and_duplicate_json_members_are_rejected(self):
        for value in ('[]', '{"Action":"pass"}', '{"Action":"run","Action":"pass","Package":"foreign"}'):
            with self.assertRaises(AssertionError):
                verify([value])
        with self.assertRaises(json.JSONDecodeError):
            verify(['{'])

    def test_actual_source_inventory_is_closed_and_cannot_skip(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for name in SOURCES:
                file = target / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text((root / name).read_text(encoding='utf-8'), encoding='utf-8')
            name = next(iter(SOURCES));source = target / name
            raw = source.read_text(encoding='utf-8');first = SOURCES[name][0]
            for changed in (raw.replace(first, 'TestRenamedCase'), raw + '\nfunc TestExtra(t *testing.T) {}\n', raw.replace('t.Helper()', 't.Skip()', 1)):
                source.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target)

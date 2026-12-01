import json
from pathlib import Path
import tempfile
import unittest

from check_support_archive_authorization import PACKAGE, REQUIRED, SCHEMA, SOURCE, VECTORS, verify, verify_contract, verify_source


class ArchiveAuthorizationGateTest(unittest.TestCase):
    def rows(self):
        return [dict(Action=action, Package=PACKAGE, Test=name) for name in sorted(REQUIRED)
                for action in ('run', 'pass')] + [dict(Action='pass', Package=PACKAGE)]

    def check(self, rows):
        return verify([json.dumps(row) for row in rows])

    def test_exact_roots_package_and_order_cannot_be_substituted(self):
        rows = self.rows()
        self.assertEqual(6, self.check(rows))
        for index in range(len(rows)):
            with self.assertRaises(AssertionError):
                self.check(rows[:index] + rows[index + 1:])
        for index, row in enumerate(rows[:-1]):
            for changed in (dict(row, Package='foreign/archive'), dict(row, Test='TestUnrelatedArchive')):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + [changed] + rows[index + 1:])

    def test_failed_skipped_duplicate_late_or_malformed_outcomes_fail(self):
        rows = self.rows()
        for action in ('fail', 'skip', 'error'):
            with self.assertRaises(AssertionError):
                self.check(rows[:-1] + [dict(Action=action, Package=PACKAGE)] + rows[-1:])
        for changed in (rows + rows[-1:], rows[:2] + rows[1:2] + rows[2:], rows + rows[:2]):
            with self.assertRaises(AssertionError):
                self.check(changed)
        for line in ('[]', '{"Action":"pass"}', '{"Action":"run","Action":"pass","Package":"foreign"}'):
            with self.assertRaises(AssertionError):
                verify([line])

    def test_exact_test_source_inventory_cannot_drift(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        original = (root / SOURCE).read_text(encoding='utf-8')
        first, other = sorted(REQUIRED)[:2]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / SOURCE
            path.parent.mkdir(parents=True)
            for changed in (original.replace(first, 'TestRenamedArchive'), original.replace(first, other),
                            original + '\nfunc TestExtraArchive(t *testing.T) {}\n'):
                path.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(Path(directory))

    def test_contract_bytes_and_closed_preview_schema_are_pinned(self):
        root = Path(__file__).resolve().parent.parent
        verify_contract(root)
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            for name in ('contracts/lock.json', 'contracts/v1/' + SCHEMA, 'contracts/v1/' + VECTORS):
                path = temporary / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((root / name).read_bytes())
            path = temporary / 'contracts/v1' / SCHEMA
            original = path.read_bytes()
            path.write_bytes(original + b' ')
            with self.assertRaises(AssertionError):
                verify_contract(temporary)
            path.write_bytes(original)
            lock = temporary / 'contracts/lock.json'
            value = json.loads(lock.read_text(encoding='utf-8'))
            del value['files'][VECTORS]
            lock.write_text(json.dumps(value), encoding='utf-8')
            with self.assertRaises(KeyError):
                verify_contract(temporary)

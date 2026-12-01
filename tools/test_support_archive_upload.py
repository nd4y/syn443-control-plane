import json
from pathlib import Path
import tempfile
import unittest

from check_support_archive_upload import PACKAGE, REQUIRED, SOURCE, verify, verify_source, verify_contract, SCHEMA, VECTORS


class ArchiveUploadEvidenceTest(unittest.TestCase):
    def rows(self):
        return [dict(Action=action, Package=PACKAGE, Test=name) for name in sorted(REQUIRED)
                for action in ('run', 'pass')] + [dict(Action='pass', Package=PACKAGE)]

    def check(self, rows):
        return verify([json.dumps(row) for row in rows])

    def test_every_actual_upload_root_and_package_completion_are_required(self):
        rows = self.rows()
        self.assertEqual(7, self.check(rows))
        for index in range(len(rows)):
            with self.assertRaises(AssertionError):
                self.check(rows[:index] + rows[index + 1:])
        for index, item in enumerate(rows[:-1]):
            for replacement in (dict(item, Package='foreign/archive'), dict(item, Test='TestSupportReconnectSigningSeparatesRolesAndClampsAuthority')):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + [replacement] + rows[index + 1:])

    def test_failed_skipped_duplicate_late_and_reordered_evidence_is_rejected(self):
        rows = self.rows()
        for action in ('fail', 'skip', 'error'):
            with self.assertRaises(AssertionError):
                self.check(rows[:-1] + [dict(Action=action, Package=PACKAGE)] + rows[-1:])
        for changed in (rows + rows[-1:], rows[:2] + rows[1:2] + rows[2:], rows + rows[:2], rows[1:2] + rows[:1] + rows[2:]):
            with self.assertRaises(AssertionError):
                self.check(changed)

    def test_malformed_or_duplicate_member_outcomes_are_rejected(self):
        for value in ('[]', '{"Action":"pass"}', '{"Action":"run","Action":"pass","Package":"foreign"}'):
            with self.assertRaises(AssertionError):
                verify([value])
        with self.assertRaises(json.JSONDecodeError):
            verify(['{'])

    def test_source_root_inventory_cannot_drift(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        verify_contract(root)
        source = (root / SOURCE).read_text(encoding='utf-8')
        first, other = sorted(REQUIRED)[:2]
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            (temporary / 'contracts/v1').mkdir(parents=True)
            for name in (SCHEMA, VECTORS):
                (temporary / 'contracts/v1' / name).write_bytes((root / 'contracts/v1' / name).read_bytes())
            (temporary / 'contracts/lock.json').write_bytes((root / 'contracts/lock.json').read_bytes())
            for name in (SCHEMA, VECTORS):
                path = temporary / 'contracts/v1' / name
                original = path.read_bytes()
                path.write_bytes(original + b' ')
                with self.assertRaises(AssertionError):
                    verify_contract(temporary)
                path.write_bytes(original)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / SOURCE
            path.parent.mkdir(parents=True)
            for changed in (source.replace(first, 'TestRenamedSigning'), source.replace(first, other),
                            source + '\nfunc TestExtraSigning(t *testing.T) {}\n'):
                path.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(Path(directory))

import json
from pathlib import Path
import tempfile
import unittest

from check_support_archive_policy_worker import PACKAGE, REQUIRED, SOURCE, SQL, WORKER, verify, verify_source


class ArchivePolicyWorkerEvidenceTest(unittest.TestCase):
    def rows(self):
        return [dict(Action=action, Package=PACKAGE, Test=name) for name in sorted(REQUIRED)
                for action in ('run', 'pass')] + [dict(Action='pass', Package=PACKAGE)]

    def check(self, rows):
        return verify([json.dumps(row) for row in rows])

    def test_every_actual_root_and_package_completion_are_required(self):
        rows = self.rows()
        self.assertEqual(8, self.check(rows))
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

    def test_source_inventory_disabled_startup_and_no_proof_loader_are_required(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        source = (root / SOURCE).read_text(encoding='utf-8')
        first, other = sorted(REQUIRED)[:2]
        with tempfile.TemporaryDirectory() as directory:
            tree = Path(directory)
            path = tree / SOURCE
            path.parent.mkdir(parents=True)
            worker = 'func NewSupportArchivePolicyIssuer() {}'
            (tree / WORKER).write_text(worker, encoding='utf-8')
            (tree / SQL).write_text('SELECT receipt_hash;', encoding='utf-8')
            for changed in (source.replace(first, 'TestRenamedSigning'), source.replace(first, other), source + '\nfunc TestExtraSigning(t *testing.T) {}\n'):
                path.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(tree)
            path.write_text(source, encoding='utf-8')
            for body in ('SELECT p.receipt FROM original p;', 'SELECT managed_support_archive_config_fence();'):
                (tree / SQL).write_text(body, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(tree)
            (tree / SQL).write_text('SELECT receipt_hash;', encoding='utf-8')
            for body in ('s.Open(raw, aad)', 'verifyArchiveAdmission(ctx)', 'NewArchiveOwnerPolicy(store)'):
                (tree / WORKER).write_text(worker + '\nfunc bad() { ' + body + ' }', encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(tree)
            (tree / WORKER).write_text(worker, encoding='utf-8')
            (path.parent / 'unexpected_startup.go').write_text('func start() { NewSupportArchivePolicyIssuer() }', encoding='utf-8')
            with self.assertRaises(AssertionError):
                verify_source(tree)

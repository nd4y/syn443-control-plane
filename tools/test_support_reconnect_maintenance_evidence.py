import json
from pathlib import Path
import tempfile
import unittest

from check_support_reconnect_maintenance_evidence import COVERAGE, PACKAGE, REQUIRED, SOURCE, verify, verify_coverage, verify_source


class SupportReconnectMaintenanceEvidenceTest(unittest.TestCase):
    def rows(self):
        return [dict(Action=action, Package=PACKAGE, Test=name) for name in sorted(REQUIRED)
                for action in ('run', 'pass')] + [dict(Action='pass', Package=PACKAGE)]

    def check(self, rows):
        return verify([json.dumps(row) for row in rows])

    def test_each_actual_root_and_its_package_completion_are_required(self):
        rows = self.rows()
        self.assertEqual(6, self.check(rows))
        for index in range(len(rows)):
            with self.assertRaises(AssertionError):
                self.check(rows[:index] + rows[index + 1:])
        for index, item in enumerate(rows):
            if 'Test' not in item:
                continue
            for replacement in (dict(item, Package='foreign/status'), dict(item, Test='TestUnrelatedMaintenance')):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + [replacement] + rows[index + 1:])

    def test_failed_skipped_duplicate_late_and_duplicate_member_evidence_is_rejected(self):
        rows = self.rows()
        for action in ('fail', 'skip', 'error'):
            with self.assertRaises(AssertionError):
                self.check(rows[:-1] + [dict(Action=action, Package=PACKAGE)] + rows[-1:])
        for invalid in (rows + rows[-1:], rows[:2] + rows[1:2] + rows[2:], rows + rows[:2]):
            with self.assertRaises(AssertionError):
                self.check(invalid)
        with self.assertRaises(AssertionError):
            verify(['{"Action":"run","Action":"pass","Package":"foreign"}'])

    def test_source_inventory_cannot_be_renamed_duplicated_or_extended(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        original = (root / SOURCE).read_text(encoding='utf-8')
        first, other = sorted(REQUIRED)[:2]
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            path = temporary / SOURCE
            path.parent.mkdir(parents=True)
            for changed in (original.replace(first, 'TestRenamedMaintenance'), original.replace(first, other),
                            original.replace('func ' + first, 'func ignored' + first),
                            original + '\nfunc TestExtraMaintenance(t *testing.T) {}\n'):
                path.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(temporary)

    def test_only_actual_nonempty_maintenance_blocks_can_satisfy_eighty_percent(self):
        valid = f'mode: atomic\n{COVERAGE}1.1,2.1 4 1\n{COVERAGE}3.1,4.1 1 0\n'
        self.assertEqual(80, verify_coverage(valid))
        for invalid in ('', 'mode: atomic\n', valid.replace(COVERAGE, 'foreign.go:'),
                        valid.replace('4 1', '3 1'), valid.replace('4 1', '0 1').replace('1 0', '0 0'),
                        valid + f'{COVERAGE}1.1,2.1 4 1\n', valid.replace('4 1', '4 -1')):
            with self.assertRaises(AssertionError):
                verify_coverage(invalid)

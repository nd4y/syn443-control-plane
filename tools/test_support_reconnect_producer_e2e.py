import json
from pathlib import Path
import tempfile
import unittest

from check_support_reconnect_producer_e2e import DISPOSITIONS, PACKAGE, ROOT, SOURCE, verify, verify_source


class ReconnectProducerEvidenceTest(unittest.TestCase):
    def rows(self):
        return ([dict(Action='run', Package=PACKAGE, Test=ROOT)] +
                [dict(Action=action, Package=PACKAGE, Test=ROOT + '/' + name)
                 for name in sorted(DISPOSITIONS) for action in ('run', 'pass')] +
                [dict(Action='pass', Package=PACKAGE, Test=ROOT), dict(Action='pass', Package=PACKAGE)])

    def check(self, rows):
        return verify([json.dumps(row) for row in rows])

    def test_actual_root_both_dispositions_and_package_are_mandatory(self):
        rows = self.rows()
        self.assertEqual(3, self.check(rows))
        for index in range(len(rows)):
            with self.assertRaises(AssertionError):
                self.check(rows[:index] + rows[index + 1:])
        for index, item in enumerate(rows[:-1]):
            for replacement in (dict(item, Package='foreign/producer'),
                                dict(item, Test='TestSupportReconnectDeviceSQLDeliversOnlyApprovedFirstPermit')):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + [replacement] + rows[index + 1:])

    def test_fail_skip_duplicate_out_of_order_and_late_outcomes_are_rejected(self):
        rows = self.rows()
        for action in ('fail', 'skip', 'error'):
            with self.assertRaises(AssertionError):
                self.check(rows[:-1] + [dict(Action=action, Package=PACKAGE)] + rows[-1:])
        for invalid in (rows + rows[-1:], rows[:2] + rows[1:2] + rows[2:], rows + rows[:2],
                        rows[1:3] + rows[:1] + rows[3:], rows[:1] + rows[-2:-1] + rows[1:-2] + rows[-1:]):
            with self.assertRaises(AssertionError):
                self.check(invalid)

    def test_malformed_unbound_and_duplicate_members_are_rejected(self):
        for line in ('[]', '{"Action":"pass"}', '{"Action":0,"Package":"foreign"}',
                     '{"Action":"run","Action":"pass","Package":"foreign"}'):
            with self.assertRaises(AssertionError):
                verify([line])
        with self.assertRaises(json.JSONDecodeError):
            verify(['{'])

    def test_exact_source_root_and_disposition_inventory_cannot_drift(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        original = (root / SOURCE).read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            path = temporary / SOURCE
            path.parent.mkdir(parents=True)
            for changed in (original.replace(ROOT, 'TestRenamedProducer'),
                            original.replace('t.Run("dismissed"', 't.Run("acknowledged"'),
                            original.replace('t.Run("dismissed"', 't.Run("other"'),
                            original + '\nfunc TestExtraProducer(t *testing.T) {}\n'):
                path.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(temporary)

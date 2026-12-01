import json
from pathlib import Path
import unittest

import check_support_archive_download as gate


def evidence(stage):
    package = gate.PACKAGES[stage]
    rows = []
    for name in sorted(gate.REQUIRED[stage]):
        rows += [{'Package': package, 'Test': name, 'Action': action} for action in ('run', 'pass')]
    rows.append({'Package': package, 'Action': 'pass'})
    return rows


def encode(rows):
    return [json.dumps(row) for row in rows]


class DownloadEvidence(unittest.TestCase):
    def test_exact_source_and_success(self):
        gate.verify_source(Path(__file__).resolve().parent.parent)
        for stage in gate.REQUIRED:
            self.assertEqual(gate.verify(encode(evidence(stage)), stage), len(gate.REQUIRED[stage]))

    def test_missing_duplicate_skipped_and_foreign(self):
        for stage in gate.REQUIRED:
            for defect in ('missing', 'duplicate', 'skip', 'foreign', 'no-package-pass', 'early-package-pass'):
                with self.subTest(stage=stage, defect=defect):
                    rows = evidence(stage)
                    if defect == 'missing': del rows[1]
                    if defect == 'duplicate': rows.insert(2, dict(rows[1]))
                    if defect == 'skip': rows[1]['Action'] = 'skip'
                    if defect == 'foreign': rows[1]['Package'] = 'foreign'
                    if defect == 'no-package-pass': rows.pop()
                    if defect == 'early-package-pass': rows.insert(0, rows.pop())
                    with self.assertRaises(AssertionError): gate.verify(encode(rows), stage)

    def test_required_child_and_package_failure(self):
        for stage in gate.REQUIRED:
            for action in ('fail', 'skip', 'error'):
                rows = evidence(stage)
                rows.insert(1, {**rows[0], 'Test': rows[0]['Test'] + '/negative', 'Action': action})
                with self.assertRaises(AssertionError): gate.verify(encode(rows), stage)
            rows = evidence(stage)
            rows.append({'Package': gate.PACKAGES[stage], 'Action': 'fail'})
            with self.assertRaises(AssertionError): gate.verify(encode(rows), stage)

    def test_malformed_and_unrelated_optional(self):
        for stage in gate.REQUIRED:
            with self.assertRaises((AssertionError, ValueError)):
                gate.verify(['{"Package":"a","Package":"b","Action":"pass"}'], stage)
            rows = evidence(stage)
            rows.insert(0, {'Package': gate.PACKAGES[stage], 'Test': 'TestUnrelatedOptional', 'Action': 'skip'})
            self.assertEqual(gate.verify(encode(rows), stage), len(gate.REQUIRED[stage]))


if __name__ == '__main__':
    unittest.main()

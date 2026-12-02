import json
from pathlib import Path
import unittest

from check_netbird_verifier import BROKER_PACKAGE, BROKER_REQUIRED, PACKAGE, REQUIRED, verify, verify_coverage, verify_source


class NetBirdOwnerVerifierEvidenceTest(unittest.TestCase):
    def rows(self):
        return [dict(Package=package, Test=name, Action=action) for package, names in ((PACKAGE, REQUIRED), (BROKER_PACKAGE, BROKER_REQUIRED)) for name in names for action in ('run', 'pass')] + [dict(Package=package, Action='pass') for package in (PACKAGE, BROKER_PACKAGE)]

    def check(self, rows):
        return verify([json.dumps(row) for row in rows])

    def test_each_actual_root_and_package_completion_is_required(self):
        rows = self.rows()
        self.assertEqual(10, self.check(rows))
        for index in range(len(rows)):
            with self.assertRaises(AssertionError):
                self.check(rows[:index] + rows[index + 1:])

    def test_fail_skip_foreign_duplicate_and_malformed_evidence_fail(self):
        rows = self.rows()
        for action in ('fail', 'error', 'skip'):
            with self.assertRaises(AssertionError):
                self.check([dict(rows[0], Action=action)] + rows)
        for changed in ([dict(rows[0], Package='foreign')] + rows[1:], rows + rows[:2], rows + rows[-1:]):
            with self.assertRaises(AssertionError):
                self.check(changed)
        for value in ('[]', '{"Action":"run","Action":"pass","Package":"foreign"}'):
            with self.assertRaises(AssertionError):
                verify([value])

    def test_adapter_and_session_coverage_must_be_real_and_at_least_eighty(self):
        prefix = 'github.com/nd4y/syn443-control-plane/'
        valid = 'mode: atomic\n' + ''.join(prefix + name + ':1.1,2.1 8 1\n' + prefix + name + ':3.1,4.1 2 0\n' for name in ('internal/netbirdapi/client.go', 'tools/netbird-verify/session.go'))
        self.assertEqual({'adapter': [8, 10], 'session': [8, 10]}, verify_coverage(valid))
        for invalid in ('mode: atomic\n', valid.replace(' 8 1', ' 7 1'), valid.replace(' 8 1', ' 8 0')):
            with self.assertRaises(AssertionError):
                verify_coverage(invalid)

    def test_exact_adapter_and_fixed_isolated_workflow_boundaries(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        workflow = (root / '.github/workflows/netbird-owner-verifier.yml').read_text(encoding='utf-8')
        self.assertIn('branches: [codex/netbird-reconciliation-source-20261202]', workflow)
        self.assertNotIn('workflow_dispatch', workflow)
        self.assertNotIn('${{ secrets.', workflow)
        self.assertIn('go test -race -count=1 -json', workflow)
        self.assertIn('python3 tools/check_netbird_verifier.py verifier-tests.jsonl --coverage verifier-coverage.out', workflow)
        self.assertIn("'hosted_execution_refused'", workflow)

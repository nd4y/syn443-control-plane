import json
from pathlib import Path
import tempfile
import unittest

from check_local_trial_baseline import REQUIRED, verify, verify_source


class LocalTrialBaselineEvidenceTest(unittest.TestCase):
    def rows(self, stage):
        package, _, names = REQUIRED[stage]
        return [dict(Package=package, Test=name, Action=action) for name in names for action in ('run', 'pass')] + [dict(Package=package, Action='pass')]

    def check(self, rows, stage):
        return verify([json.dumps(row) for row in rows], stage)

    def test_actual_roots_and_completion_are_mandatory(self):
        for stage in REQUIRED:
            rows = self.rows(stage)
            self.assertEqual(len(REQUIRED[stage][2]), self.check(rows, stage))
            for index in range(len(rows)):
                with self.assertRaises(AssertionError):
                    self.check(rows[:index] + rows[index + 1:], stage)

    def test_foreign_failed_skipped_duplicate_and_late_roots_fail(self):
        for stage in REQUIRED:
            rows = self.rows(stage)
            for action in ('fail', 'error', 'skip'):
                with self.assertRaises(AssertionError):
                    self.check([dict(rows[0], Action=action)] + rows, stage)
            for changed in ([dict(rows[0], Package='foreign')] + rows[1:], rows + rows[:2], rows + rows[-1:]):
                with self.assertRaises(AssertionError):
                    self.check(changed, stage)

    def test_malformed_and_cross_stage_evidence_is_not_acceptance(self):
        for stage in REQUIRED:
            for bad in ('[]', '{}', '{"Action":"run","Action":"pass","Package":"x"}'):
                with self.assertRaises(AssertionError):
                    verify([bad], stage)
            other = next(name for name in REQUIRED if name != stage)
            with self.assertRaises(AssertionError):
                self.check(self.rows(other), stage)

    def test_exact_source_and_additive_workflow_gates(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        self.assertIn('python3 tools/check_local_trial_baseline.py exit-country-core-tests.jsonl --stage ordinary', workflow)
        self.assertIn('python3 tools/check_local_trial_baseline.py exit-country-postgres-tests.jsonl --stage postgres', workflow)

    def test_startup_inventory_gate_and_no_option_smoke_cannot_be_removed(self):
        root = Path(__file__).resolve().parent.parent
        paths = {row[1] for row in REQUIRED.values()} | {
            '.github/workflows/ci.yml', 'internal/enrollment/local_trial_baseline_sql.go',
            'internal/enrollment/local_trial_baseline.go'}
        originals = {name: (root / name).read_text(encoding='utf-8') for name in paths}
        source = REQUIRED['startup'][1]
        first = REQUIRED['startup'][2][0]
        workflow = '.github/workflows/ci.yml'
        mutations = [
            (source, originals[source].replace(first, 'TestForeignStartup')),
            (source, originals[source] + '\nfunc TestExtraStartup(t *testing.T) {}\n'),
            (workflow, originals[workflow].replace('python3 tools/check_local_trial_baseline.py exit-country-core-tests.jsonl --stage startup', 'true')),
            (workflow, originals[workflow].replace('-u SYN443_LOCAL_TRIAL_BASELINE_CONFIG', '')),
        ]
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for name, text in originals.items():
                path = target / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding='utf-8')
            verify_source(target)
            for name, text in mutations:
                (target / name).write_text(text, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target)
                (target / name).write_text(originals[name], encoding='utf-8')


if __name__ == '__main__':
    unittest.main()

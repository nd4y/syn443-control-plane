import json
from pathlib import Path
import tempfile
import unittest

from check_local_trial_config import PACKAGE, REQUIRED, verify, verify_source


def rows(stage):
    result = []
    for name in sorted(REQUIRED[stage][1]):
        result.extend({'Package': PACKAGE, 'Test': name, 'Action': action} for action in ('run', 'pass'))
    result.append({'Package': PACKAGE, 'Action': 'pass'})
    return result


def evidence(value):
    return [json.dumps(row) for row in value]


class TrialConfigEvidenceTest(unittest.TestCase):
    def test_each_actual_stage(self):
        for stage in REQUIRED:
            self.assertEqual(len(REQUIRED[stage][1]), verify(evidence(rows(stage)), stage))

    def test_missing_or_duplicate_root(self):
        for stage in REQUIRED:
            original = rows(stage)
            for changed in (original[2:], original[:2] + original):
                with self.assertRaises(AssertionError):
                    verify(evidence(changed), stage)

    def test_failure_skip_or_error_even_in_unrelated_package_case(self):
        for stage in REQUIRED:
            for action in ('fail', 'skip', 'error'):
                changed = rows(stage)
                changed.insert(-1, {'Package': PACKAGE, 'Test': 'TestOtherExistingGuard', 'Action': action})
                with self.assertRaises(AssertionError):
                    verify(evidence(changed), stage)

    def test_foreign_or_renamed_root(self):
        for stage in REQUIRED:
            for field, value in (('Package', PACKAGE + '/foreign'), ('Test', 'TestRenamed')):
                changed = rows(stage)
                changed[0][field] = value
                with self.assertRaises(AssertionError):
                    verify(evidence(changed), stage)

    def test_package_completion_is_exact_and_after_roots(self):
        for stage in REQUIRED:
            original = rows(stage)
            for changed in (original[:-1], original + [original[-1]], [original[-1]] + original[:-1], original[1:2] + original[:1] + original[2:]):
                with self.assertRaises(AssertionError):
                    verify(evidence(changed), stage)

    def test_duplicate_json_or_unbound_stage(self):
        with self.assertRaises(AssertionError):
            verify(['{"Action":"pass","Action":"fail","Package":"x"}'], 'ordinary')
        with self.assertRaises(AssertionError):
            verify(evidence(rows('ordinary')), 'future')
        with self.assertRaises(AssertionError):
            verify(evidence(rows('ordinary')), 'postgres')

    def test_both_source_inventories_are_exact(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for source, _ in REQUIRED.values():
                path = target / source
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((root / source).read_bytes())
            verify_source(target)
            for source, names in REQUIRED.values():
                path = target / source
                original = path.read_text(encoding='utf-8')
                name = sorted(names)[0]
                for changed in (original.replace(name, 'TestRenamed'), original + '\nfunc ' + name + '(t *testing.T) {}\n', original + '\nfunc TestExtra(t *testing.T) {}\n'):
                    path.write_text(changed, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        verify_source(target)
                path.write_text(original, encoding='utf-8')


if __name__ == '__main__':
    unittest.main()

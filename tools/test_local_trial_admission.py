import json
from pathlib import Path
import unittest

from check_local_trial_admission import PREFIX, REQUIRED, verify, verify_source


def rows(stage):
    result = []
    packages = {}
    for path, names in REQUIRED[stage].items():
        package = PREFIX + Path(path).parent.as_posix()
        packages.setdefault(package, []).extend(names)
    for package, names in packages.items():
        result.extend(dict(Package=package, Test=name, Action=action) for name in names for action in ('run', 'pass'))
        result.append(dict(Package=package, Action='pass'))
    return result


class TrialAdmissionEvidenceTest(unittest.TestCase):
    def check(self, values, stage):
        return verify(map(json.dumps, values), stage)

    def test_exact_required_roots_and_package_completion(self):
        for stage in REQUIRED:
            values = rows(stage)
            self.assertEqual(sum(map(len, REQUIRED[stage].values())), self.check(values, stage))
            for i in range(len(values)):
                with self.assertRaises(AssertionError):
                    self.check(values[:i] + values[i + 1:], stage)
            with self.assertRaises(AssertionError):
                self.check(values + values[-1:], stage)

    def test_failed_skipped_foreign_and_duplicate_evidence(self):
        for stage in REQUIRED:
            for field, value in (('Package', 'foreign'), ('Test', 'TestOther'), ('Action', 'fail'), ('Action', 'skip')):
                records = rows(stage)
                records[0][field] = value
                with self.assertRaises(AssertionError):
                    self.check(records, stage)
        with self.assertRaises(AssertionError):
            verify(['{"Package":"x","Action":"pass","Action":"fail"}'], 'ordinary')

    def test_source_and_existing_roots_are_preserved(self):
        verify_source(Path(__file__).resolve().parent.parent)


if __name__ == '__main__':
    unittest.main()

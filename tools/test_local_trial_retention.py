import json
from pathlib import Path
import tempfile
import unittest

from check_local_trial_retention import MARKERS, PREFIX, REQUIRED, verify, verify_source


def rows(stage):
    result = []
    packages = {}
    for path, names in REQUIRED[stage].items():
        package = PREFIX + Path(path).parent.as_posix()
        result.extend(dict(Package=package, Test=name, Action=action) for name in names for action in ('run', 'pass'))
        packages[package] = None
    for package in packages:
        result.append(dict(Package=package, Action='pass'))
    return result


class TrialRetentionEvidenceTest(unittest.TestCase):
    def check(self, records, stage):
        return verify((json.dumps(row) for row in records), stage)

    def test_a_package_cannot_finish_between_source_files(self):
        for stage in REQUIRED:
            records = rows(stage)
            first = next(iter(REQUIRED[stage].values()))
            cut = 2 * len(first)
            self.assertEqual(records[0]["Package"], records[cut]["Package"])
            early = dict(Package=records[0]["Package"], Action="pass")
            with self.assertRaisesRegex(AssertionError, "Missing custody root"):
                self.check(records[:cut] + [early] + records[cut:], stage)

    def test_required_exact_roots_and_completion(self):
        for stage in REQUIRED:
            records = rows(stage)
            self.assertEqual(sum(map(len, REQUIRED[stage].values())), self.check(records, stage))
            for i in range(len(records)):
                with self.assertRaises(AssertionError):
                    self.check(records[:i] + records[i + 1:], stage)
            for bad in (records + records[-1:], records[1:2] + records[:1] + records[2:]):
                with self.assertRaises(AssertionError):
                    self.check(bad, stage)

    def test_foreign_failed_skipped_and_duplicate_records(self):
        for stage in REQUIRED:
            for field, value in (('Package', 'foreign'), ('Test', 'TestRenamed'), ('Action', 'fail'), ('Action', 'skip')):
                records = rows(stage)
                records[0][field] = value
                with self.assertRaises(AssertionError):
                    self.check(records, stage)
            for action in ('fail', 'skip', 'error'):
                records = rows(stage)
                with self.assertRaises(AssertionError):
                    self.check(records + [dict(Action=action, Package=records[0]['Package'])], stage)
        with self.assertRaises(AssertionError):
            verify(['{"Action":"pass","Action":"fail","Package":"x"}'], 'ordinary')

    def test_source_and_existing_gates_remain_mandatory(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            paths = [name for group in REQUIRED.values() for name in group] + ['.github/workflows/ci.yml', 'tools/test_invitations.sh']
            for name in paths:
                path = target / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((root / name).read_bytes())
            verify_source(target)
            path = target / '.github/workflows/ci.yml'
            original = path.read_text(encoding='utf-8')
            for marker in MARKERS:
                path.write_text(original.replace(marker, 'removed', 1), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target)
            path.write_text(original, encoding='utf-8')
            injected = target / 'internal/unexpected.go'
            injected.write_text('package unexpected\nfunc install(){NewSQLLocalTrialConfigRetention()}\n', encoding='utf-8')
            with self.assertRaises(AssertionError):
                verify_source(target)


if __name__ == '__main__':
    unittest.main()

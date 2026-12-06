import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from check_local_trial_admission import ENROLLMENT_MAIN, ENROLLMENT_STARTUP, PREFIX, REQUIRED, verify, verify_source, verify_startup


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

    def test_source_rejects_ambient_or_duplicate_startup(self):
        source = Path(__file__).resolve().parent.parent
        with TemporaryDirectory() as directory:
            root = Path(directory)
            main = root / ENROLLMENT_MAIN
            main.parent.mkdir(parents=True)
            entry = (source / ENROLLMENT_MAIN).read_text(encoding='utf-8')
            main.write_text(entry, encoding='utf-8')
            startup = root / ENROLLMENT_STARTUP
            explicit = (source / ENROLLMENT_STARTUP).read_text(encoding='utf-8')
            startup.write_text(explicit, encoding='utf-8')
            verify_startup(root)
            for expected, substitute in (
                ('if epochPath == ""', 'if epochPath == "automatic"'),
                ('FileEpochHead(epochPath)', 'FileEpochHead("ambient")'),
                ('api.InstallLocalTrialBootstrapWitness(check, head)', 'api.InstallLocalTrialWitness(check, head)'),
            ):
                with self.subTest(expected=expected), self.assertRaises(AssertionError):
                    startup.write_text(explicit.replace(expected, substitute), encoding='utf-8')
                    verify_startup(root)
            startup.write_text(explicit, encoding='utf-8')
            with self.assertRaises(AssertionError):
                main.write_text(entry.replace('os.Getenv(localTrialWitnessEpochEnvironment)', '""'), encoding='utf-8')
                verify_startup(root)
            main.write_text(entry, encoding='utf-8')
            with self.assertRaises(AssertionError):
                (main.parent / 'additional.go').write_text('api.InstallLocalTrialBootstrapWitness(ctx, head)', encoding='utf-8')
                verify_startup(root)


if __name__ == '__main__':
    unittest.main()

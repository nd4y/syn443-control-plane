import json
from pathlib import Path
import tempfile
import unittest

from check_local_trial_admission import PREFIX, REQUIRED, STARTUP_BINDINGS, STARTUP_BLOCKS, STARTUP_DECLARATIONS, STARTUP_ENTRY, verify, verify_source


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

    def copy_sources(self, target):
        root = Path(__file__).resolve().parent.parent
        paths = [name for group in REQUIRED.values() for name in group] + list(STARTUP_DECLARATIONS)
        for name in paths + list(STARTUP_BLOCKS) + ['.github/workflows/ci.yml', 'tools/test_invitations.sh']:
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((root / name).read_bytes())

    def test_trial_startup_requires_one_complete_ordered_enrollment_path(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            verify_source(target)
            startup = target / STARTUP_ENTRY
            source = startup.read_text(encoding='utf-8')
            startup.unlink()
            with self.assertRaisesRegex(AssertionError, 'Missing trial Enrollment startup'):
                verify_source(target)
            for binding in STARTUP_BINDINGS:
                for changed in (source.replace(binding, ''), source + binding,
                                source.replace(binding, '//' + binding),
                                source.replace(binding, binding.replace('(', '(other, ', 1))):
                    startup.write_text(changed, encoding='utf-8')
                    with self.subTest(binding=binding), self.assertRaisesRegex(
                            AssertionError, 'Expected one exact trial startup binding'):
                        verify_source(target)
            for binding in STARTUP_BINDINGS[:-1]:
                startup.write_text(source.replace(binding, '') + binding, encoding='utf-8')
                with self.assertRaisesRegex(AssertionError, 'Trial startup order changed'):
                    verify_source(target)

    def test_trial_startup_requires_private_opt_in_and_discards_partial_api(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            for name, blocks in STARTUP_BLOCKS.items():
                path = target / name
                original = path.read_text(encoding='utf-8')
                for block in blocks:
                    for changed in (original.replace(block, ''), original + block):
                        path.write_text(changed, encoding='utf-8')
                        with self.subTest(name=name, block=block), self.assertRaises(AssertionError):
                            verify_source(target)
                path.write_text(original, encoding='utf-8')
            path = target / STARTUP_ENTRY
            source = path.read_text(encoding='utf-8')
            for before, after in (('if path == ""', 'if path != ""'), ('if trial == nil', 'if trial != nil'),
                                  (STARTUP_BINDINGS[2] + '\t\treturn nil, identity.ErrInvalid',
                                   STARTUP_BINDINGS[2] + '\t\treturn api, nil')):
                path.write_text(source.replace(before, after), encoding='utf-8')
                with self.subTest(before=before), self.assertRaisesRegex(AssertionError, 'Expected one exact Enrollment startup block'):
                    verify_source(target)

    def test_trial_startup_does_not_allow_extra_calls_or_method_values(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            for name in (STARTUP_ENTRY, 'cmd/other/local_trial_startup.go', 'internal/misplaced.go',
                         'tools/local_trial_device_admission.go', 'cmd/local_trial_admission.go',
                         *STARTUP_DECLARATIONS):
                path = target / name
                path.parent.mkdir(parents=True, exist_ok=True)
                original = path.read_text(encoding='utf-8') if path.exists() else 'package other\n'
                for ref in ('api.InstallLocalTrialWitness', 'api.InstallLocalTrialBootstrapWitness',
                            'api.InstallLocalTrialDelivery', 'owner.NewLocalTrialAdmissionControl',
                            'owner.NewLocalTrialDeliveryClient'):
                    for suffix in ('', '()'):
                        path.write_text(original + f'\nvar extra = {ref}{suffix}\n', encoding='utf-8')
                        with self.subTest(name=name, ref=ref, suffix=suffix), self.assertRaisesRegex(
                                AssertionError, 'Unexpected runtime installation'):
                            verify_source(target)
                path.write_text(original, encoding='utf-8')
            verify_source(target)


if __name__ == '__main__':
    unittest.main()

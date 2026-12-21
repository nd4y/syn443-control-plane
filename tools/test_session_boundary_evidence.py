import json
from pathlib import Path
import tempfile
import unittest

from check_session_boundary_evidence import (
    CLEANUP_REQUIRED, CLEANUP_SOURCE, PACKAGE, POLICY_REQUIRED, POLICY_SOURCE, REFRESH_REQUIRED,
    REQUIRED, SOURCE, SUPPORT_CHAT, verify, verify_source_names,
)


class SessionBoundaryEvidenceTest(unittest.TestCase):
    def event(self, action, name, package=PACKAGE):
        row = dict(Action=action, Package=package, Test=name)
        if action == 'pass':
            row['Elapsed'] = 0
        return row

    def rows(self):
        return [self.event(action, name)
                for name in sorted(REQUIRED) for action in ('run', 'pass')] + [dict(Action='pass', Package=PACKAGE)]

    def run_rows(self, rows):
        return verify([json.dumps(row) for row in rows])

    def test_all_twelve_exact_roots_need_run_pass_and_one_complete_enrollment_package(self):
        self.assertEqual(12, self.run_rows(self.rows()))
        for name in REQUIRED:
            for action in ('run', 'pass'):
                event = self.event(action, name)
                with self.subTest(name=name, action=action), self.assertRaises(AssertionError):
                    self.run_rows([row for row in self.rows() if row != event])
        completion = dict(Action='pass', Package=PACKAGE)
        for rows in ([], [completion], self.rows()[:-1], self.rows()+[completion], [completion]+self.rows()[:-1]):
            with self.assertRaises(AssertionError):
                self.run_rows(rows)

    def test_policy_and_key_recovery_roots_cannot_be_omitted_or_replaced_by_a_subtest(self):
        self.assertEqual(CLEANUP_REQUIRED, {
            'TestFreshIdentityCanRevokeLostOutcomeWithoutOldPrivateKey',
            'TestFreshEnrollmentRejectsRevokedAndForeignDeviceIDs',
        })
        self.assertEqual(POLICY_REQUIRED, {
            'TestDevicePolicyRejectsBearerWithOtherwiseValidProof',
            'TestDeviceAccessExpiresExactlyAtTenMinutes',
            'TestDeviceSessionRefreshPreservesSignedOfflineDeadline',
        })
        for missing in CLEANUP_REQUIRED | POLICY_REQUIRED:
            rows = [row for row in self.rows() if row.get('Test') != missing]
            with self.subTest(missing=missing), self.assertRaises(AssertionError):
                self.run_rows(rows)
            rows[-1:-1] = [self.event(action, missing+'/only_child') for action in ('run', 'pass')]
            with self.subTest(child=missing), self.assertRaises(AssertionError):
                self.run_rows(rows)

    def test_root_durations_allow_zero_and_fractional_seconds_without_run_timestamps(self):
        self.assertEqual('github.com/nd4y/syn443-control-plane/internal/enrollment', PACKAGE)
        self.assertEqual('github.com/nd4y/syn443-control-plane/internal/supportchat', SUPPORT_CHAT)
        rows = self.rows()[:-1]
        for package in (PACKAGE, SUPPORT_CHAT):
            for i, elapsed in enumerate((0, 0.0, 0.01, 119, 119.99)):
                name = f'TestAnotherPostgresCase{i}'
                rows += [self.event('run', name, package),
                         dict(self.event('pass', name, package), Elapsed=elapsed)]
            rows.append(dict(Action='pass', Package=package, Elapsed=149.52))
        self.assertEqual(12, self.run_rows(rows))

    def test_missing_invalid_or_slow_duration_fails_every_enrollment_and_supportchat_root(self):
        for package, name in ((PACKAGE, sorted(REQUIRED)[0]), (PACKAGE, 'TestOtherEnrollment'),
                              (SUPPORT_CHAT, 'TestOtherChat')):
            rows = self.rows()
            if name not in REQUIRED:
                rows[-1:-1] = [self.event('run', name, package), self.event('pass', name, package)]
            self.assertEqual(12, self.run_rows(rows))
            passed = next(row for row in rows if row.get('Test') == name and row['Action'] == 'pass')
            del passed['Elapsed']
            with self.assertRaises(AssertionError):
                self.run_rows(rows)
            for elapsed in (None, False, True, '0', [], {}, -1, -0.01, 120, 120.0, 120.01, 10**100,
                            float('nan'), float('inf'), float('-inf')):
                with self.subTest(package=package, name=name, elapsed=elapsed), self.assertRaises(AssertionError):
                    passed['Elapsed'] = elapsed
                    self.run_rows(rows)
            # A legal JSON exponent can also overflow a Python float.
            passed['Elapsed'] = 'overflow'
            with self.assertRaises(AssertionError):
                verify([json.dumps(row).replace('"overflow"', '1e999') for row in rows])

    def test_duration_applies_only_to_root_pass_in_the_two_postgres_packages(self):
        rows = [dict(Action='output', Package=PACKAGE, Test='TestOtherEnrollment'),
                dict(Action='pass', Package=SUPPORT_CHAT, Test='TestOtherChat/subcase'),
                dict(Action='pass', Package=PACKAGE + '/other', Test='TestOtherPackage', Elapsed=130),
                dict(Action='pass', Package=SUPPORT_CHAT)]
        self.assertEqual(12, self.run_rows(rows + self.rows()))

    def test_foreign_package_subtest_failure_skip_and_error_cannot_establish_acceptance(self):
        for name in REQUIRED:
            for action in ('run', 'pass'):
                replaced = [dict(row, Package=PACKAGE+'/foreign')
                            if row == self.event(action, name) else row
                            for row in self.rows()]
                with self.assertRaises(AssertionError):
                    self.run_rows(replaced)
        for package in (PACKAGE, 'github.com/nd4y/syn443-control-plane/internal/supportchat'):
            for action in ('fail', 'skip', 'error', 'build-fail'):
                for name in (None, sorted(REQUIRED)[0], sorted(REQUIRED)[0]+'/late_boundary', 'TestExistingEnrollmentCase'):
                    event = dict(Action=action, Package=package)
                    if name is not None:
                        event['Test'] = name
                    with self.assertRaises(AssertionError):
                        self.run_rows(self.rows()+[event])
        with self.assertRaises(AssertionError):
            self.run_rows(self.rows()+[dict(Action='output', Package=PACKAGE, Error='synthetic fixture error')])

    def test_repeated_reversed_late_and_unregistered_roots_never_replace_actual_execution(self):
        for name in REQUIRED:
            for action in ('run', 'pass'):
                event = self.event(action, name)
                for rows in (self.rows()[:-1]+[event]+self.rows()[-1:], self.rows()+[event]):
                    with self.assertRaises(AssertionError):
                        self.run_rows(rows)
            reversed_root = [self.event('pass' if row['Action'] == 'run' else 'run', name)
                             if row.get('Test') == name else row for row in self.rows()]
            with self.assertRaises(AssertionError):
                self.run_rows(reversed_root)
        with self.assertRaises(AssertionError):
            self.run_rows(self.rows()+[dict(Action='run', Package=PACKAGE, Test='TestRefreshBoundaryUnregistered')])
        name = sorted(REQUIRED)[0]
        harmless = [dict(Action='output', Package=PACKAGE, Output='synthetic public output'),
                    dict(Action='run', Package=PACKAGE, Test=name+'/remaining_1_seconds'),
                    dict(Action='pass', Package=PACKAGE, Test=name+'/remaining_1_seconds')]
        self.assertEqual(12, self.run_rows(harmless+self.rows()))

    def test_malformed_duplicate_unbound_and_non_json_metadata_is_rejected(self):
        for raw in ('[]', 'null', '{}', 'not JSON',
                    '{"Action":"run","Action":"pass","Package":"synthetic"}',
                    '{"Action":"output","Package":"synthetic","Elapsed":NaN}',
                    json.dumps(dict(Action=1, Package=PACKAGE)),
                    json.dumps(dict(Action='pass', Package=[])),
                    json.dumps(dict(Action='pass', Package=PACKAGE, Test=None)),
                    json.dumps(dict(Action='pass', Package=PACKAGE, Test=[])),
                    json.dumps(dict(Action='pass', Package=PACKAGE, Test=''))):
            with self.assertRaises((AssertionError, ValueError)):
                verify([raw])

    def test_actual_postgres_source_names_cannot_be_missing_renamed_duplicated_or_added(self):
        verify_source_names(Path(__file__).resolve().parent.parent)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/SOURCE).parent.mkdir(parents=True)
            sources = {SOURCE: REFRESH_REQUIRED, CLEANUP_SOURCE: CLEANUP_REQUIRED, POLICY_SOURCE: POLICY_REQUIRED}
            for path, names in sources.items():
                (root/path).write_text('//go:build postgres\n\npackage enrollment\n\n' + '\n'.join(
                    f'func {name}(t *testing.T) {{}}' for name in sorted(names)), encoding='utf-8')
            verify_source_names(root)
            for path, names in sources.items():
                target = root/path
                original = target.read_text(encoding='utf-8')
                first = sorted(names)[0]
                extra = 'TestRefreshBoundaryAdded' if path == SOURCE else sorted(REFRESH_REQUIRED)[0]
                for changed in (original.replace(first, 'TestRenamedBoundary', 1),
                                original.replace(f'func {first}(t *testing.T) {{}}', '', 1),
                                original+f'\nfunc {first}(t *testing.T) {{}}',
                                original+f'\nfunc {extra}(t *testing.T) {{}}',
                                original.replace('package enrollment', 'package foreign'),
                                original.replace('//go:build postgres', '//go:build unrelated')):
                    target.write_text(changed, encoding='utf-8')
                    with self.subTest(source=path), self.assertRaises(AssertionError):
                        verify_source_names(root)
                target.write_text(original, encoding='utf-8')


if __name__ == '__main__':
    unittest.main()

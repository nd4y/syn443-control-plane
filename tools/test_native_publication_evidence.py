import json
from pathlib import Path
import tempfile
import unittest

from check_native_publication_evidence import CASES, CODES, PACKAGE, REQUIRED, ROOT, SOURCE, STAGES, report, verify_source


class NativePublicationEvidenceTest(unittest.TestCase):
    def rows(self):
        rows = [dict(Action='start', Package=PACKAGE), dict(Action='run', Package=PACKAGE, Test=ROOT)]
        rows += [dict(Action=action, Package=PACKAGE, Test=name) for name in REQUIRED[1:] for action in ('run', 'pass')]
        return rows + [dict(Action='pass', Package=PACKAGE, Test=ROOT), dict(Action='pass', Package=PACKAGE)]

    def verify(self, rows):
        return report(json.dumps(row) for row in rows)

    def test_complete_trace_retains_only_six_public_names(self):
        rows = self.rows()
        rows.insert(4, dict(Action='output', Package=PACKAGE, Test=ROOT, Output='synthetic-private-value'))
        result = self.verify(rows)
        self.assertEqual(6, len(REQUIRED))
        self.assertIn("native_refresh_rotates_same_dpop_key_and_reads_scoped_inventory", CASES)
        self.assertEqual({'schemaVersion': 1, 'package': PACKAGE, 'passed': list(REQUIRED)}, result)
        self.assertNotIn('synthetic-private-value', json.dumps(result))

    def test_every_root_case_and_package_event_is_required_once(self):
        rows = self.rows()
        for index, row in enumerate(rows):
            with self.assertRaises(AssertionError):
                self.verify(rows[:index] + rows[index+1:])
            with self.assertRaises(AssertionError):
                self.verify(rows[:index] + [row] + rows[index:])

    def test_order_parent_lifetime_and_early_package_completion_are_enforced(self):
        rows = self.rows()
        for a, b in ((0, 1), (1, 2), (2, 3), (3, len(rows)-2), (len(rows)-1, 2)):
            changed = rows.copy()
            changed[a], changed[b] = changed[b], changed[a]
            with self.assertRaises(AssertionError):
                self.verify(changed)

    def test_fail_skip_error_and_unrelated_root_cannot_pass(self):
        for action in ('fail', 'skip', 'error'):
            for name in (None, ROOT, REQUIRED[1], 'TestOther'):
                event = dict(Action=action, Package=PACKAGE)
                if name:
                    event['Test'] = name
                with self.assertRaises(AssertionError):
                    self.verify(self.rows()+[event])
        with self.assertRaises(AssertionError):
            self.verify(self.rows()+[dict(Action='pass', Package=PACKAGE, Test='TestOther')])

    def test_foreign_package_or_renamed_case_never_substitutes(self):
        rows = self.rows()
        for index, event in enumerate(rows):
            if 'Test' not in event:
                continue
            for changed in (dict(event, Package='other/package'), dict(event, Test='TestRenamed')):
                with self.assertRaises(AssertionError):
                    self.verify(rows[:index]+[changed]+rows[index+1:])

    def test_malformed_duplicate_unbound_and_empty_stream_rejected(self):
        for bad in ('{"Action":"run","Action":"pass"}', '{}', '{bad', '{"Package":1,"Action":"pass"}'):
            with self.assertRaises((AssertionError, ValueError)):
                report([bad])
        for rows in ([], [dict(Action='pass', Package=PACKAGE)], [dict(Action='pass', Package='other')]):
            with self.assertRaises(AssertionError):
                self.verify(rows)
        with self.assertRaises(AssertionError):
            self.verify(self.rows()+[dict(Action='output', Package=PACKAGE, Test=None)])

    def test_source_names_and_count_cannot_drift(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/SOURCE
            path.parent.mkdir(parents=True)
            text = (root/SOURCE).read_text(encoding='utf-8')
            for old, new in ((ROOT, ROOT+'Other'), (CASES[0], CASES[0]+'_other')):
                path.write_text(text.replace(old, new), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(directory)

    def test_harness_mode_is_hosted_only_separate_and_exact(self):
        root = Path(__file__).resolve().parent.parent
        keycloak = (root/'tools/test_keycloak.sh').read_text(encoding='utf-8')
        enrollment = (root/'tools/test_enrollment.sh').read_text(encoding='utf-8')
        self.assertIn('mode=keycloak\n', keycloak)
        self.assertLess(keycloak.index('${GITHUB_ACTIONS:-}'), keycloak.index('docker run'))
        self.assertLess(enrollment.index('${GITHUB_ACTIONS:-}'), enrollment.index('docker run'))
        self.assertIn('-tags keycloak,nativepublication -race -count=1 -timeout=4m', enrollment)
        self.assertIn("-run '^"+ROOT+"$' ./integration/keycloak", enrollment)
        self.assertIn('go test -tags keycloak -race -count=1 -timeout=4m -v ./integration/keycloak', enrollment)

    def failed_trace(self, output, name=ROOT, owner=PACKAGE, before_run=False):
        event = dict(Action='output', Package=owner, Test=name, Output=output)
        rows = self.rows()[:2]
        rows.insert(1 if before_run else 2, event)
        rows.append(dict(Action='fail', Package=PACKAGE, Test=ROOT))
        with self.assertRaises(AssertionError) as caught:
            self.verify(rows)
        return str(caught.exception)

    def test_failure_exposes_only_exact_root_finite_stage_and_status(self):
        for stage in STAGES:
            for code in CODES:
                diagnostic = self.failed_trace('    native_publication_test.go:192: '
                    f'SYN443_NATIVE_PUBLICATION stage={stage} code={code}\n')
                self.assertEqual('Native fixture failed/skipped at native_publication_test.go:192 root='+ROOT+
                                 f' stage={stage} code={code}', diagnostic)

    def test_unknown_trailing_multiline_and_private_output_never_reflects(self):
        marker = '    native_publication_test.go:192: SYN443_NATIVE_PUBLICATION stage=draft_save code=http_403'
        for output in (
            marker+' synthetic-private-value', marker+'\nsynthetic-private-value',
            marker.replace('draft_save', 'synthetic_private_value'), marker.replace('http_403', 'http_599'),
            marker.replace('native_publication_test.go', 'synthetic-private-value'),
            marker.replace(':192:', ':123456:'), marker+' stage=lookup',
            'synthetic-private-value', marker.replace('SYN443_NATIVE_PUBLICATION', 'OTHER_MARKER'),
        ):
            diagnostic = self.failed_trace(output)
            self.assertNotIn(' stage=', diagnostic)
            self.assertNotIn(' code=', diagnostic)
            self.assertNotIn('synthetic', diagnostic)

    def test_markers_require_the_active_exact_root_and_never_substitute_outcomes(self):
        marker = '    native_publication_fixture_test.go:270: SYN443_NATIVE_PUBLICATION stage=draft_save code=http_403\n'
        for name, owner, before in (('TestForeign', PACKAGE, False), (ROOT, PACKAGE, True),
                                    (REQUIRED[1], PACKAGE, False), ('TestForeign', 'foreign/package', False)):
            diagnostic = self.failed_trace(marker, name, owner, before)
            self.assertNotIn(' stage=', diagnostic)
            self.assertNotIn('TestForeign', diagnostic)
        diagnostic = self.failed_trace(marker, ROOT, 'foreign/package')
        self.assertEqual('Substituted native evidence package', diagnostic)
        rows = self.rows()[:2]+[dict(Action='output', Package=PACKAGE, Test=ROOT, Output=marker)]
        with self.assertRaisesRegex(AssertionError, 'Missing native publication outcomes'):
            self.verify(rows)


if __name__ == '__main__':
    unittest.main()

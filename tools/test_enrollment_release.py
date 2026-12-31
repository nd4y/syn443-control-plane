import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import check_enrollment_release as gate


class EnrollmentReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.release = self.root/'release'
        self.release.mkdir()
        self.source = 'a'*40
        self.env = {'GITHUB_ACTIONS': 'true', 'GITHUB_SHA': self.source,
                    'SYN443_RELEASE_SOURCE_SHA': self.source,
                    'GITHUB_REPOSITORY': 'nd4y/syn443-control-plane',
                    'GITHUB_RUN_ID': '12345', 'GITHUB_RUN_ATTEMPT': '2'}
        (self.release/'SOURCE.txt').write_bytes((self.source+'\n').encode())
        for name in gate.RELEASE_BINARIES:
            (self.release/name).write_bytes(('synthetic executable fixture '+name).encode())
        self.write_sums()
        self.receipt = self.root/'input.json'
        self.output = self.root/'acceptance.json'
        self.evidence = self.root/'events.jsonl'

    def write_sums(self):
        lines = [hashlib.sha256((self.release/name).read_bytes()).hexdigest()+'  '+name+'\n'
                 for name in gate.RELEASE_BINARIES]
        (self.release/'SHA256SUMS').write_bytes(''.join(lines).encode())

    def events(self):
        result = [{'Action': 'start', 'Package': gate.PACKAGE}]
        for name in gate.REQUIRED:
            result += [{'Action': action, 'Package': gate.PACKAGE, 'Test': name}
                       for action in ('run', 'pass')]
        result.append({'Action': 'pass', 'Package': gate.PACKAGE})
        return result

    def verify_events(self, events):
        return gate.outcomes(json.dumps(row) for row in events)

    def prepare(self):
        return gate.prepare(self.release, self.receipt, self.source, self.env)

    def report(self, events=None):
        self.evidence.write_text(''.join(json.dumps(row)+'\n' for row in
                                        (self.events() if events is None else events)), encoding='utf-8')
        return gate.report(self.release, self.receipt, self.evidence, self.output, self.source, self.env)

    def test_exact_release_and_process_outcomes_produce_only_closed_metadata(self):
        before = self.prepare()
        events = self.events()
        events.insert(1, {'Action': 'output', 'Package': gate.PACKAGE,
                          'Output': 'synthetic private fixture value must not be retained'})
        result = self.report(events)
        self.assertEqual(result['binaries'], before['binaries'])
        self.assertEqual({row['name'] for row in result['binaries']}, set(gate.TESTED_BINARIES))
        self.assertTrue(all(set(row) == {'name', 'sha256'} for row in result['binaries']))
        self.assertEqual(result['sourceSha'], self.source)
        self.assertEqual(result['runAttempt'], '2')
        self.assertEqual(result['passed'], list(gate.REQUIRED))
        self.assertNotIn('private fixture value', self.output.read_text())
        self.assertNotIn(str(self.release), self.output.read_text())
        self.assertLess(self.output.stat().st_size, 16384)

    def test_prepare_cli_does_not_contaminate_the_go_json_pipeline(self):
        command = [sys.executable, str(Path(gate.__file__)), 'prepare',
                   str(self.release), str(self.receipt), self.source]
        result = subprocess.run(command, env=dict(os.environ, **self.env),
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr.strip(), 'Exact scanned enrollment release verified')
        rejected = subprocess.run(command, env=dict(os.environ, **self.env),
                                  capture_output=True, text=True, check=False)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertEqual(rejected.stdout, '')
        self.assertNotIn(str(self.release), rejected.stderr)

    def test_missing_extra_and_redirected_release_files_rejected(self):
        binary = self.release/'enrollment-api'
        original = binary.read_bytes()
        binary.unlink()
        with self.assertRaises(ValueError): self.prepare()
        binary.write_bytes(original)
        extra = self.release/'fixture.json'
        extra.write_text('{}')
        with self.assertRaises(ValueError): self.prepare()
        extra.unlink()
        # Directory substitution is portable; symlink handling is checked separately.
        binary.unlink()
        binary.mkdir()
        with self.assertRaises(ValueError): self.prepare()

    def test_symbolic_link_payload_is_not_a_release_file(self):
        binary = self.release/'enrollment-api'
        target = self.root/'outside'
        target.write_bytes(binary.read_bytes())
        binary.unlink()
        try:
            binary.symlink_to(target)
        except OSError:
            self.skipTest('Symlink creation unavailable on this host; covered on Linux Actions')
        with self.assertRaises(ValueError): self.prepare()

    def test_source_and_actions_context_must_be_canonical(self):
        for key, value in [('SYN443_RELEASE_SOURCE_SHA', 'b'*40), ('GITHUB_SHA', 'invalid'), ('GITHUB_ACTIONS', 'false'),
                           ('GITHUB_RUN_ID', '001'), ('GITHUB_RUN_ATTEMPT', '0'),
                           ('GITHUB_REPOSITORY', 'other/repository')]:
            with self.subTest(key=key):
                env = dict(self.env, **{key: value})
                with self.assertRaises(ValueError): gate.release_receipt(self.release, self.source, env)
        for raw in (self.source.encode(), (self.source+'\r\n').encode(), ('b'*40+'\n').encode()):
            (self.release/'SOURCE.txt').write_bytes(raw)
            with self.assertRaises(ValueError): self.prepare()

    def test_manifest_rejects_duplicate_traversal_missing_and_noncanonical_lines(self):
        path = self.release/'SHA256SUMS'
        original = path.read_bytes()
        cases = [original+original.splitlines(keepends=True)[0],
                 original.replace(b'  enrollment-api\n', b'  ../enrollment-api\n'),
                 original.replace(b'  enrollment-api\n', b' *enrollment-api\n'),
                 original.split(b'\n', 1)[1], original.replace(b'\n', b'\r\n')]
        for raw in cases:
            with self.subTest(raw_length=len(raw)):
                path.write_bytes(raw)
                with self.assertRaises(ValueError): self.prepare()

    def test_binary_changes_are_rejected_even_with_rewritten_manifest(self):
        self.prepare()
        (self.release/'enrollment-api').write_bytes(b'fixture substitution')
        with self.assertRaises(ValueError): self.report()
        self.write_sums()
        with self.assertRaises(ValueError): self.report()
        self.assertFalse(self.output.exists())

    def test_old_attempt_receipt_and_overwrite_are_rejected(self):
        self.prepare()
        with self.assertRaises(FileExistsError): self.prepare()
        self.env['GITHUB_RUN_ATTEMPT'] = '3'
        with self.assertRaises(ValueError): self.report()

    def test_pull_request_head_is_distinct_from_workflow_merge_revision(self):
        self.env['GITHUB_SHA'] = 'b'*40
        result = self.prepare()
        self.assertEqual(result['sourceSha'], self.source)
        self.assertEqual(result['workflowSha'], 'b'*40)
        self.assertEqual(self.report()['sourceSha'], self.source)

    def test_unrelated_optional_skip_does_not_replace_required_outcomes(self):
        rows = self.events()
        rows.insert(1, {'Action': 'skip', 'Package': gate.PACKAGE, 'Test': 'TestOptionalUnrelatedFixture'})
        self.assertEqual(self.verify_events(rows), list(gate.REQUIRED))

    def test_missing_skipped_failed_and_duplicate_required_outcomes_rejected(self):
        for action in ('skip', 'fail', 'error', 'build-fail'):
            rows = self.events()
            rows[2]['Action'] = action
            with self.subTest(action=action):
                with self.assertRaises(ValueError): self.verify_events(rows)
        rows = self.events()
        for changed in (rows[:-1], rows[1:], rows[:1]+rows[3:], rows+[rows[-1]],
                        rows[:2]+[rows[1]]+rows[2:], rows[:1]+[rows[2], rows[1]]+rows[3:]):
            with self.assertRaises(ValueError): self.verify_events(changed)

    def test_cleanup_without_lost_disable_and_restart_is_not_release_evidence(self):
        parent = gate.MANAGED + '/registered_key_cleanup_and_device_retirement'
        lost = parent + '/lost_disable_reply_and_worker_restart'
        rows = self.events()
        self.assertIn(parent, gate.REQUIRED)
        self.assertIn(lost, gate.REQUIRED)
        for missing in (parent, lost):
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                self.verify_events([row for row in rows if row.get('Test') != missing])
        for row in rows:
            if row.get('Test') == lost and row.get('Action') == 'pass':
                row['Action'] = 'skip'
        with self.assertRaises(ValueError):
            self.verify_events(rows)

    def test_wrong_package_after_completion_and_malformed_json_rejected(self):
        rows = self.events()
        rows[1]['Package'] = 'substituted/package'
        with self.assertRaises(ValueError): self.verify_events(rows)
        rows = self.events()+[self.events()[1]]
        with self.assertRaises(ValueError): self.verify_events(rows)
        for raw in ('{"Action":"start","Action":"pass"}', '{',
                    '{"Action":"output","Package":"x","Elapsed":NaN}', '[]'):
            with self.assertRaises(ValueError): gate.outcomes([raw])

    def test_limits_and_duplicate_receipt_fields_fail_closed(self):
        self.prepare()
        self.receipt.write_bytes(b'{}'*3000)
        with self.assertRaises(ValueError): self.report()
        with self.assertRaises(ValueError): gate.outcomes([' '* (1024*1024+1)])
        self.receipt.write_bytes(b'{"schemaVersion":1,"schemaVersion":1}')
        with self.assertRaises(ValueError): self.report()

    def test_required_roots_exist_in_postgres_source(self):
        root = Path(__file__).resolve().parent.parent/'internal/enrollment'
        sources = '\n'.join(path.read_text(encoding='utf-8') for path in root.glob('*_test.go'))
        for name in gate.REQUIRED:
            self.assertIn('func '+name.split('/')[0]+'(t *testing.T)', sources)


if __name__ == '__main__':
    unittest.main()

import json
from pathlib import Path
import unittest

from check_trust_boundaries import PREFIX, STAGES, verify


def event(pkg, test, action):
    return json.dumps(dict(Package=PREFIX + pkg, Test=test, Action=action))


def fixture(stage):
    lines = ['fixture ready']
    for pkg, tests in STAGES[stage].items():
        for test in tests:
            for action in ('run', 'output', 'pass'):
                lines.append(event(pkg, test, action))
        lines.append(event(pkg, None, 'pass'))
    return lines


class TrustEvidenceTest(unittest.TestCase):
    def test_catalog_and_both_logs(self):
        for stage, count in [('core', 12), ('postgres', 7)]:
            self.assertEqual(verify(fixture(stage), stage), count)
            for pkg, tests in STAGES[stage].items():
                directory = Path(__file__).resolve().parents[1] / 'internal' / pkg
                sources = ''.join(p.read_text(encoding='utf-8') for p in directory.glob('*_test.go'))
                for name in tests:
                    self.assertEqual(sources.count('func ' + name + '('), 1, name)

    def test_every_test_and_package_must_complete(self):
        for stage in STAGES:
            lines = fixture(stage)
            for i in range(1, len(lines)):
                if json.loads(lines[i])['Action'] == 'output':
                    continue
                with self.assertRaises(ValueError):
                    verify(lines[:i] + lines[i + 1:], stage)

    def test_no_ambiguous_or_substituted_result(self):
        lines = fixture('core')
        for item in (lines[1], lines[3], event('identity', 'TestProofBinding/token', 'skip'),
                     event('identity', 'TestProofBinding', 'fail'), '{truncated'):
            with self.assertRaises(ValueError):
                verify(lines[:4] + [item] + lines[4:], 'core')
        for pkg, name in [('identity', 'TestProofBinding/child'), ('other', 'TestProofBinding')]:
            with self.assertRaises(ValueError):
                verify(lines[:3] + [event(pkg, name, 'pass')] + lines[4:], 'core')
        with self.assertRaises(ValueError):
            verify(fixture('postgres'), 'core')
        with self.assertRaises(ValueError):
            verify(lines + [lines[1]], 'core')

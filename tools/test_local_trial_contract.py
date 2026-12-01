import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from check_local_trial_contract import COVERAGE, FILES, REQUIRED, verify, verify_contract, verify_coverage, verify_source


class LocalTrialContractEvidenceTest(unittest.TestCase):
    def rows(self):
        rows = []
        for package, (_, names) in REQUIRED.items():
            rows += [dict(Action=action, Package=package, Test=name) for name in sorted(names) for action in ('run', 'pass')]
            rows.append(dict(Action='pass', Package=package))
        return rows

    def check(self, rows):
        return verify(json.dumps(row) for row in rows)

    def test_every_root_requires_real_ordered_completion_in_the_exact_package(self):
        rows = self.rows()
        self.assertEqual(10, self.check(rows))
        for i in range(len(rows)):
            with self.assertRaises(AssertionError):
                self.check(rows[:i] + rows[i+1:])
        for i, row in enumerate(rows):
            if 'Test' not in row:
                continue
            for changed in (dict(row, Package='foreign/localtrial'), dict(row, Test='TestForeignRoot')):
                with self.assertRaises(AssertionError):
                    self.check(rows[:i] + [changed] + rows[i+1:])

    def test_fail_skip_duplicate_late_reordered_and_unbound_outcomes_fail_closed(self):
        rows = self.rows()
        first_package = next(iter(REQUIRED))
        for action in ('fail', 'skip', 'error'):
            with self.assertRaises(AssertionError):
                self.check(rows + [dict(Action=action, Package=first_package)])
        for changed in (rows + rows[-1:], rows[:2] + rows[:1] + rows[2:], rows + rows[:2], rows[1:2] + rows[:1] + rows[2:],
                        rows + [dict(Package=first_package)], rows + [dict(Action='output')]):
            with self.assertRaises(AssertionError):
                self.check(changed)
        with self.assertRaises(AssertionError):
            verify(['{"Action":"pass","Action":"pass","Package":"foreign"}'])

    def test_all_exact_sources_are_required_without_renaming_duplicate_or_extra_roots(self):
        root = Path(__file__).resolve().parent.parent
        verify_source(root)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for _, (source, _) in REQUIRED.items():
                path = target / source
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text((root / source).read_text(encoding='utf-8'), encoding='utf-8')
            verify_source(target)
            for _, (source, names) in REQUIRED.items():
                path = target / source
                original = path.read_text(encoding='utf-8')
                method = sorted(names)[0]
                for changed in (original.replace(method, 'TestRenamedLocalTrialRoot'),
                                original.replace('func ' + method, 'func skipped' + method),
                                original + '\nfunc ' + method + '(t *testing.T) {}\n',
                                original + '\nfunc TestExtraLocalTrialRoot(t *testing.T) {}\n'):
                    path.write_text(changed, encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        verify_source(target)
                path.write_text(original, encoding='utf-8')

    def test_locked_public_contract_has_both_hash_domains_and_all36_vectors(self):
        root = Path(__file__).resolve().parent.parent
        self.assertEqual(36, verify_contract(root))
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for source in ('contracts/lock.json', 'internal/localtrial/model.go', *('contracts/v1/' + n for n in FILES)):
                path = target / source
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((root / source).read_bytes())
            self.assertEqual(36, verify_contract(target))
            lock = target / 'contracts/lock.json'
            original = json.loads(lock.read_text(encoding='utf-8'))
            for name in FILES:
                changed = copy.deepcopy(original)
                changed['files'][name] = '0' * 64
                lock.write_text(json.dumps(changed), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_contract(target)
            lock.write_text(json.dumps(original), encoding='utf-8')
            schema = target / 'contracts/v1/local-trial.schema.json'
            vectors = target / 'contracts/v1/local-trial-vectors.json'
            baseline = {schema: schema.read_bytes(), vectors: vectors.read_bytes()}
            for path, transform in (
                (schema, lambda value: value['$defs']['trial'].update(additionalProperties=True)),
                (schema, lambda value: value['$defs']['trial']['properties'].update(candidateContentHash={'$ref': '#/$defs/digest'})),
                (vectors, lambda value: value['cases'].pop()),
                (vectors, lambda value: value['documents']['trial'].update(candidateContentHash='0' * 64)),
            ):
                value = json.loads(baseline[path])
                transform(value)
                path.write_text(json.dumps(value), encoding='utf-8')
                changed = copy.deepcopy(original)
                changed['files'][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
                lock.write_text(json.dumps(changed), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_contract(target)
                path.write_bytes(baseline[path])
                lock.write_text(json.dumps(original), encoding='utf-8')

    def test_both_real_new_files_need_at_least90_percent_statement_coverage(self):
        names = sorted(COVERAGE)
        full = 'mode: atomic\n' + ''.join(name + ':1.1,2.1 10 1\n' for name in names)
        self.assertEqual({100.0}, set(verify_coverage(full).values()))
        for changed in ('', 'mode: atomic\n', full + full.splitlines()[1] + '\n', full.replace('10 1', '10 0', 1),
                        full.replace(names[0], 'foreign/' + names[0]), full.replace('10 1', 'bad 1', 1)):
            with self.assertRaises(AssertionError):
                verify_coverage(changed)
        boundary = 'mode: atomic\n' + ''.join(name + ':1.1,2.1 9 1\n' + name + ':3.1,4.1 1 0\n' for name in names)
        self.assertEqual({90.0}, set(verify_coverage(boundary).values()))
        with self.assertRaises(AssertionError):
            verify_coverage(boundary.replace('9 1', '8 1', 1))


if __name__ == '__main__':
    unittest.main()

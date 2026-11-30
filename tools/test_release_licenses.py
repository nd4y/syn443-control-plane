import base64
import copy
import hashlib
import io
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

import export_release_licenses as gate


ROOT = Path(__file__).resolve().parent
SOURCE = 'a' * 40
MODULE = 'github.com/jackc/pgx/v5'
VERSION = 'v5.11.0'


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def module_sum(members):
    # Independent Go Hash1 oracle: names and contents, not the ZIP encoding.
    summary = ''.join(sha256(raw) + '  ' + name + '\n'
                      for name, raw in sorted(members)).encode('utf-8')
    return 'h1:' + base64.b64encode(hashlib.sha256(summary).digest()).decode('ascii')


def archive(members, *, compression=zipfile.ZIP_STORED, symlink=None):
    output = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', UserWarning)
        with zipfile.ZipFile(output, 'w', compression=compression) as bundle:
            for name, raw in members:
                info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
                info.create_system = 3
                mode = stat.S_IFLNK if name == symlink else stat.S_IFREG
                info.external_attr = (mode | 0o644) << 16
                info.compress_type = compression
                bundle.writestr(info, raw)
    return output.getvalue()


class ReleaseLicenseZipTests(unittest.TestCase):
    def setUp(self):
        self.prefix = MODULE + '@' + VERSION + '/'
        self.legal = {
            'LICENSE': b'Synthetic upstream license fixture.\n',
            'NOTICE': b'Synthetic attribution fixture.\n',
            'PATENTS': b'Synthetic patent notice fixture.\n',
        }
        self.files = dict(self.legal)
        self.files['pgproto3/notice_response.go'] = b'package pgproto3\n// A message type, not a legal notice.\n'
        self.members = [(self.prefix + name, raw) for name, raw in self.files.items()]
        self.entry = {
            'module': MODULE, 'version': VERSION, 'h1': module_sum(self.members),
            'files': [{'name': name, 'sha256': sha256(raw), 'bytes': len(raw)}
                      for name, raw in sorted(self.legal.items())],
        }

    def rejected(self, raw, entry=None):
        with self.assertRaises(ValueError) as caught:
            gate.inspect_zip(raw, self.entry if entry is None else entry)
        self.assertNotIn('sentinel-private', str(caught.exception))

    def test_verified_zip_exports_only_exact_recipe_files(self):
        self.assertEqual(gate.inspect_zip(archive(self.members), self.entry), self.legal)

    def test_module_hash_is_independent_of_zip_order_compression_and_metadata(self):
        plain = archive(self.members)
        compressed = archive(list(reversed(self.members)), compression=zipfile.ZIP_DEFLATED)
        self.assertNotEqual(sha256(plain), sha256(compressed))
        self.assertEqual(gate.inspect_zip(plain, self.entry), self.legal)
        self.assertEqual(gate.inspect_zip(compressed, self.entry), self.legal)

    def test_full_module_hash_covers_non_license_files(self):
        members = list(self.members)
        name, raw = members[-1]
        members[-1] = (name, raw + b'// changed source\n')
        self.rejected(archive(members))

    def test_go_mod_only_or_other_module_checksum_is_not_full_module_evidence(self):
        for checksum in (
            module_sum([(self.prefix + 'go.mod', b'module ' + MODULE.encode() + b'\n')]),
            'h1:' + base64.b64encode(bytes(32)).decode('ascii'),
            'h1:AA==',
        ):
            with self.subTest(checksum_length=len(checksum)):
                entry = copy.deepcopy(self.entry)
                entry['h1'] = checksum
                self.rejected(archive(self.members), entry)

    def test_missing_modified_or_mis_sized_recipe_file_is_rejected_after_authentication(self):
        for mode in ('missing', 'modified', 'declared-size'):
            with self.subTest(mode=mode):
                members = list(self.members)
                entry = copy.deepcopy(self.entry)
                if mode == 'missing':
                    members = [(name, raw) for name, raw in members if name != self.prefix + 'LICENSE']
                elif mode == 'modified':
                    members = [(name, raw + b'changed\n' if name == self.prefix + 'LICENSE' else raw)
                               for name, raw in members]
                else:
                    entry['files'][0]['bytes'] += 1
                entry['h1'] = module_sum(members)
                self.rejected(archive(members), entry)

    def test_new_nested_license_or_notice_requires_explicit_recipe_review(self):
        for name in ('nested/LICENSE', 'nested/NOTICE.txt', 'COPYING', 'licenses/Apache-2.0.txt'):
            with self.subTest(name=name):
                members = self.members + [(self.prefix + name, b'Synthetic newly observed notice.\n')]
                entry = dict(self.entry, h1=module_sum(members))
                self.rejected(archive(members), entry)

    def test_zip_member_names_duplicates_and_symlinks_fail_closed(self):
        for name in (
            'other.invalid/module@v1.0.0/sentinel-private',
            self.prefix + '../sentinel-private',
            self.prefix + '/sentinel-private',
            '/sentinel-private',
            self.prefix + 'nested\\sentinel-private',
        ):
            with self.subTest(name_shape=len(name)):
                members = self.members + [(name, b'x')]
                self.rejected(archive(members), dict(self.entry, h1=module_sum(members)))
        duplicate = self.members + [self.members[0]]
        self.rejected(archive(duplicate), dict(self.entry, h1=module_sum(duplicate)))
        link_name = self.prefix + 'redirected'
        links = self.members + [(link_name, b'LICENSE')]
        self.rejected(archive(links, symlink=link_name), dict(self.entry, h1=module_sum(links)))

    def test_zip_limits_accept_exact_boundary_and_reject_one_less(self):
        raw = archive(self.members)
        limits = {
            'MAX_ZIP_BYTES': len(raw),
            'MAX_ZIP_CONTENT': sum(len(data) for _, data in self.members),
            'MAX_ZIP_FILES': len(self.members),
            'MAX_FILE_BYTES': max(len(data) for _, data in self.members),
            'MAX_LICENSE_BYTES': max(map(len, self.legal.values())),
        }
        for constant, boundary in limits.items():
            with self.subTest(limit=constant):
                with patch.object(gate, constant, boundary):
                    self.assertEqual(gate.inspect_zip(raw, self.entry), self.legal)
                with patch.object(gate, constant, boundary - 1):
                    self.rejected(raw)

    def test_invalid_truncated_or_forged_size_archive_returns_generic_failure(self):
        raw = archive(self.members)
        forged = bytearray(raw)
        central = forged.index(b'PK\x01\x02')
        struct.pack_into('<I', forged, central + 24, gate.MAX_FILE_BYTES + 1)
        for invalid in (b'sentinel-private', raw[:-12], bytes(forged)):
            with self.subTest(length=len(invalid)):
                self.rejected(invalid)


class ReleaseLicenseCandidateTests(unittest.TestCase):
    def test_nested_legal_candidates_and_ordinary_go_message_source_are_distinct(self):
        for name in ('LICENSE', 'LICENCE', 'NOTICE', 'NOTICE.txt', 'PATENTS', 'COPYING',
                     'nested/LICENSE', 'nested/NOTICE.txt', 'nested/COPYING',
                     'licenses/Apache-2.0.txt', 'third_party/licenses/custom.txt'):
            with self.subTest(candidate=name):
                self.assertTrue(gate.candidate(name))
        for name in ('pgproto3/notice_response.go', 'reader.go', 'README.md', 'go.mod'):
            with self.subTest(ordinary=name):
                self.assertFalse(gate.candidate(name))


def sbom_fixture(recipe):
    names = ('enrollment-api', 'enrollment-worker', 'enrollment-admin', 'support-chat-web',
             'resource-inspect', 'control-api', 'source-worker', 'overlay-worker', 'telemetry-ingest')
    root_ref, tool_ref = 'release:' + SOURCE, 'toolchain:go1.27.4'
    unknown = [{'name': 'syn443:license-status', 'value': 'unknown'}]
    libraries = [
        {'type': 'library', 'bom-ref': 'module:' + entry['module'] + '@' + entry['version'],
         'name': entry['module'], 'version': entry['version'],
         'properties': [{'name': 'syn443:go-module-sum', 'value': entry['h1']}] + copy.deepcopy(unknown)}
        for entry in recipe
    ]
    library_refs = [entry['bom-ref'] for entry in libraries]
    applications = [
        {'type': 'application', 'bom-ref': 'binary:' + name, 'name': name, 'version': SOURCE,
         'hashes': [{'alg': 'SHA-256', 'content': sha256(name.encode())}],
         'properties': copy.deepcopy(unknown)}
        for name in names
    ]
    application_refs = [entry['bom-ref'] for entry in applications]
    all_refs = [root_ref, tool_ref] + application_refs + library_refs
    return {
        '$schema': 'http://cyclonedx.org/schema/bom-1.6.schema.json',
        'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
        'metadata': {
            'lifecycles': [{'phase': 'post-build'}],
            'component': {
                'type': 'application', 'bom-ref': root_ref, 'name': 'control-plane-linux-amd64',
                'version': SOURCE, 'properties': [
                    {'name': 'syn443:source-module', 'value': 'github.com/nd4y/syn443-control-plane'},
                    {'name': 'syn443:release-manifest-sha256', 'value': 'b' * 64},
                ] + copy.deepcopy(unknown),
            },
        },
        'components': [
            {'type': 'framework', 'bom-ref': tool_ref, 'name': 'Go', 'version': 'go1.27.4',
             'properties': copy.deepcopy(unknown)},
        ] + applications + libraries,
        'dependencies': [{'ref': root_ref, 'dependsOn': application_refs}] + [
            {'ref': entry['bom-ref'], 'dependsOn': [tool_ref] + (
                [] if entry['name'] == 'resource-inspect' else library_refs)}
            for entry in applications
        ],
        'compositions': [{'aggregate': 'incomplete', 'assemblies': all_refs, 'dependencies': all_refs}],
    }


class ReleaseLicenseSBOMTests(unittest.TestCase):
    def setUp(self):
        self.recipe = gate.load_recipe(ROOT / 'release-licenses.json')
        self.assertEqual(len(self.recipe), 8)
        self.bom = sbom_fixture(self.recipe)
        self.sums = ''.join(entry['module'] + ' ' + entry['version'] + ' ' + entry['h1'] + '\n'
                            for entry in self.recipe).encode('ascii')

    def encoded(self):
        return (json.dumps(self.bom, indent=2) + '\n').encode('utf-8')

    def rejected(self, *, raw=None, source=SOURCE, sums=None):
        with self.assertRaises(ValueError) as caught:
            gate.validate_bom(self.encoded() if raw is None else raw, source,
                              self.sums if sums is None else sums, self.recipe)
        self.assertNotIn('sentinel-private', str(caught.exception))

    def first_library(self):
        return next(item for item in self.bom['components'] if item['type'] == 'library')

    def test_exact_eight_modules_allow_a_stdlib_only_binary(self):
        raw = self.encoded()
        result = gate.validate_bom(raw, SOURCE, self.sums, self.recipe)
        self.assertIsInstance(result, dict)
        self.assertEqual(result['sourceSbomSha256'], sha256(raw))
        resource = next(item for item in self.bom['dependencies'] if item['ref'] == 'binary:resource-inspect')
        self.assertEqual(resource['dependsOn'], ['toolchain:go1.27.4'])

    def test_wrong_source_root_and_incomplete_global_module_set_are_rejected(self):
        self.rejected(source='c' * 40)
        original = copy.deepcopy(self.bom)
        for mutation in (
            lambda: self.bom['metadata']['component'].update(version='c' * 40),
            lambda: self.bom['metadata']['component'].update(name='other-release'),
            lambda: self.bom['components'].remove(self.first_library()),
            lambda: self.bom['components'].append(copy.deepcopy(self.first_library())),
        ):
            self.bom = copy.deepcopy(original)
            mutation()
            self.rejected()

    def test_module_identity_version_and_checksum_must_match_recipe(self):
        original = copy.deepcopy(self.bom)
        for mutation in (
            lambda item: item.update(name='sentinel-private.invalid/module'),
            lambda item: item.update(version='v99.0.0'),
            lambda item: item['properties'][0].update(value='h1:' + base64.b64encode(bytes(32)).decode()),
            lambda item: item['properties'].append(copy.deepcopy(item['properties'][0])),
        ):
            self.bom = copy.deepcopy(original)
            mutation(self.first_library())
            self.rejected()

    def test_module_hash_requires_the_protected_full_go_sum_entry(self):
        self.rejected(sums=b'')
        mod_only = ''.join(entry['module'] + ' ' + entry['version'] + '/go.mod ' + entry['h1'] + '\n'
                           for entry in self.recipe).encode('ascii')
        self.rejected(sums=mod_only)
        changed = self.sums.replace(self.recipe[0]['h1'].encode(),
                                   ('h1:' + base64.b64encode(bytes(32)).decode()).encode(), 1)
        self.rejected(sums=changed)

    def test_graph_must_bind_every_library_to_known_release_binaries(self):
        original = copy.deepcopy(self.bom)
        self.bom['dependencies'][1]['dependsOn'].append('module:sentinel-private.invalid/module@v1.0.0')
        self.rejected()
        self.bom = copy.deepcopy(original)
        missing = self.first_library()['bom-ref']
        for row in self.bom['dependencies']:
            row['dependsOn'] = [ref for ref in row['dependsOn'] if ref != missing]
        self.rejected()
        self.bom = copy.deepcopy(original)
        self.bom['dependencies'][0]['dependsOn'].pop()
        self.rejected()

    def test_malformed_duplicated_and_oversized_sbom_are_rejected_without_values(self):
        raw = self.encoded()
        duplicate = raw.replace(b'"bomFormat": "CycloneDX"',
                                b'"bomFormat": "CycloneDX", "bomFormat": "CycloneDX"', 1)
        for bad in (b'{"sentinel-private":', b'[]', duplicate,
                    b' ' * (gate.MAX_JSON_BYTES + 1)):
            with self.subTest(length=len(bad)):
                self.rejected(raw=bad)


class ReleaseLicenseExportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='sentinel-private-license-tests-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.recipe = gate.load_recipe(ROOT / 'release-licenses.json')
        self.records = []
        self.expected_documents = {}
        for index, entry in enumerate(self.recipe):
            prefix = entry['module'] + '@' + entry['version'] + '/'
            members = [(prefix + 'source.go', b'package synthetic\n')]
            for row in entry['files']:
                body = ('Synthetic observed ' + row['name'] + ' for ' + entry['module'] + '.\n').encode('ascii')
                row.update(sha256=sha256(body), bytes=len(body))
                members.append((prefix + row['name'], body))
                self.expected_documents['licenses/' + prefix + row['name']] = body
            entry['h1'] = module_sum(members)
            location = self.directory / ('module-' + str(index) + '.zip')
            location.write_bytes(archive(members))
            self.records.append({
                'Path': entry['module'], 'Version': entry['version'], 'Sum': entry['h1'],
                'Zip': str(location), 'Dir': str(self.directory / 'sentinel-private-cache'),
                'GoMod': str(self.directory / 'sentinel-private.mod'),
                'Origin': {'URL': 'https://sentinel-private.invalid/cache'},
            })
        self.recipe_path = self.directory / 'release-licenses.json'
        self.recipe_document = {'schemaVersion': 1, 'scope': gate.SCOPE, 'modules': self.recipe}
        self.recipe_path.write_bytes(self.json_bytes(self.recipe_document))
        self.bom_path = self.directory / 'release.cdx.json'
        self.bom_path.write_bytes(self.json_bytes(sbom_fixture(self.recipe)))
        self.sum_path = self.directory / 'go.sum'
        self.sum_path.write_bytes(''.join(
            entry['module'] + ' ' + entry['version'] + ' ' + entry['h1'] + '\n'
            for entry in self.recipe).encode('ascii'))
        self.records_path = self.directory / 'downloads.json'
        self.records_path.write_bytes(self.record_bytes())
        self.output = self.directory / 'evidence'

    @staticmethod
    def json_bytes(value):
        return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode('ascii')

    def record_bytes(self, records=None):
        return b''.join(self.json_bytes(row) for row in (self.records if records is None else records))

    def export(self, output=None):
        gate.export_evidence(self.bom_path, SOURCE, self.sum_path, self.records_path,
                             self.output if output is None else output, self.recipe_path)

    @staticmethod
    def output_bytes(directory):
        return {path.relative_to(directory).as_posix(): path.read_bytes()
                for path in directory.rglob('*') if path.is_file()}

    def test_export_has_exact_authenticated_documents_and_deterministic_public_manifest(self):
        self.export()
        files = self.output_bytes(self.output)
        self.assertEqual(set(files), set(self.expected_documents) | {'manifest.json'})
        self.assertEqual({name: raw for name, raw in files.items() if name != 'manifest.json'},
                         self.expected_documents)
        manifest = json.loads(files['manifest.json'])
        self.assertEqual(set(manifest), {
            'schemaVersion', 'scope', 'sourceSha', 'sourceSbomSha256', 'recipeSha256',
            'licenseEvidence', 'licenseConclusions', 'modules',
        })
        self.assertEqual(manifest['sourceSha'], SOURCE)
        self.assertEqual(manifest['sourceSbomSha256'], sha256(self.bom_path.read_bytes()))
        self.assertEqual(manifest['recipeSha256'], sha256(self.recipe_path.read_bytes()))
        self.assertEqual(manifest['licenseEvidence'], 'observed')
        self.assertEqual(manifest['licenseConclusions'], 'unknown')
        self.assertEqual(len(manifest['modules']), 8)
        self.assertEqual(sum(len(row['files']) for row in manifest['modules']), 11)
        for entry in manifest['modules']:
            self.assertEqual(set(entry), {'module', 'version', 'h1', 'files'})
            for row in entry['files']:
                self.assertEqual(set(row), {'name', 'file', 'bytes', 'sha256'})
                self.assertEqual(row['bytes'], len(files[row['file']]))
                self.assertEqual(row['sha256'], sha256(files[row['file']]))
        self.assertNotIn(b'sentinel-private', b''.join(files.values()))
        second = self.directory / 'second-evidence'
        self.export(second)
        self.assertEqual(files, self.output_bytes(second))

    def test_last_module_failure_creates_no_output_and_existing_output_is_preserved(self):
        location = Path(self.records[-1]['Zip'])
        original = location.read_bytes()
        location.write_bytes(b'sentinel-private corrupt archive')
        with self.assertRaises(ValueError):
            self.export()
        self.assertFalse(self.output.exists())
        location.write_bytes(original)
        self.output.mkdir()
        marker = self.output / 'keep-existing.txt'
        marker.write_bytes(b'keep existing output')
        with self.assertRaises(ValueError):
            self.export()
        self.assertEqual(self.output_bytes(self.output), {'keep-existing.txt': b'keep existing output'})

    def test_download_records_require_exact_modules_hashes_and_absolute_local_zip_paths(self):
        accepted = gate.downloads(self.record_bytes(), self.recipe)
        self.assertEqual(accepted, {row['Path']: row['Zip'] for row in self.records})
        variants = [self.records[:-1], self.records + [self.records[0]]]
        for update in (
            {'Path': 'sentinel-private.invalid/module'}, {'Version': 'v99.0.0'},
            {'Sum': 'h1:' + base64.b64encode(bytes(32)).decode('ascii')},
            {'Zip': 'relative/sentinel-private.zip'},
            {'Zip': '//sentinel-private.invalid/module.zip'},
            {'Error': 'sentinel-private download failed'},
        ):
            rows = copy.deepcopy(self.records)
            rows[0].update(update)
            variants.append(rows)
        for index, rows in enumerate(variants):
            with self.subTest(case=index):
                with self.assertRaises(ValueError) as caught:
                    gate.downloads(self.record_bytes(rows), self.recipe)
                self.assertEqual(str(caught.exception), gate.FAILURE)

    def test_recipe_rejects_unreviewed_identity_document_and_pin_shapes(self):
        for mutation in (
            lambda value: value.update(extra='sentinel-private'),
            lambda value: value['modules'].pop(),
            lambda value: value['modules'].__setitem__(1, copy.deepcopy(value['modules'][0])),
            lambda value: value['modules'][0].update(module='sentinel-private.invalid/module'),
            lambda value: value['modules'][0].update(version='../sentinel-private'),
            lambda value: value['modules'][0].update(h1='h1:invalid'),
            lambda value: value['modules'][0]['files'][0].update(name='../sentinel-private'),
            lambda value: value['modules'][0]['files'][0].update(sha256='0' * 63),
            lambda value: value['modules'][0]['files'][0].update(bytes=True),
            lambda value: value['modules'][0]['files'][0].update(bytes=gate.MAX_LICENSE_BYTES + 1),
        ):
            value = copy.deepcopy(self.recipe_document)
            mutation(value)
            self.recipe_path.write_bytes(self.json_bytes(value))
            with self.assertRaises(ValueError) as caught:
                gate.load_recipe(self.recipe_path)
            self.assertEqual(str(caught.exception), gate.FAILURE)

    def cli(self, *args):
        # Run the real CLI bytes beside the synthetic recipe, without downloads.
        program = self.directory / 'export_release_licenses.py'
        program.write_bytes((ROOT / 'export_release_licenses.py').read_bytes())
        return subprocess.run([sys.executable, str(program), *map(str, args)],
                              capture_output=True, text=True, timeout=15, check=False)

    def test_cli_modules_emits_only_the_eight_verified_public_tuples(self):
        result = self.cli('modules', self.bom_path, SOURCE, self.sum_path)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, '')
        self.assertEqual(result.stdout, ''.join(
            row['module'] + '@' + row['version'] + '\n' for row in self.recipe))

    def test_cli_export_succeeds_and_never_serializes_private_download_fields(self):
        result = self.cli('export', self.bom_path, SOURCE, self.sum_path, self.records_path, self.output)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, 'Release license evidence verified\n')
        self.assertEqual(result.stderr, '')
        files = self.output_bytes(self.output)
        self.assertEqual(set(files), set(self.expected_documents) | {'manifest.json'})
        self.assertNotIn(b'sentinel-private', b''.join(files.values()))

    def test_cli_rejects_private_path_and_download_errors_without_echoing_inputs(self):
        missing = self.directory / 'sentinel-private-missing.json'
        result = self.cli('modules', missing, SOURCE, self.sum_path)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, gate.FAILURE + '\n')
        self.records[0]['Error'] = 'sentinel-private credential or cache failure'
        self.records_path.write_bytes(self.record_bytes())
        result = self.cli('export', self.bom_path, SOURCE, self.sum_path, self.records_path, self.output)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, gate.FAILURE + '\n')
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()

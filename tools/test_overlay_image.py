import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from verify_overlay_image import CERTS, OCI_CONFIG, OCI_INDEX, OCI_LAYERS, OCI_MANIFEST, check_layer, verify

WORKER = b'tested worker'
TAG = 'syn443-overlay-worker:fixture'


def inspect(name, payload, seen, mode=0o555, kind=tarfile.REGTYPE):
    content = io.BytesIO()
    with tarfile.open(fileobj=content, mode='w') as archive:
        entry = tarfile.TarInfo(name)
        entry.mode, entry.type, entry.size = mode, kind, len(payload)
        archive.addfile(entry, io.BytesIO(payload))
    content.seek(0)
    with tarfile.open(fileobj=content, mode='r|*') as layer:
        check_layer(layer, seen, hashlib.sha256(WORKER).digest())


def archive_bytes(files, mode, link=None):
    content = io.BytesIO()
    with tarfile.open(fileobj=content, mode=mode) as archive:
        for name, (data, permissions) in files.items():
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(data), permissions
            if name == '.':
                entry.type = tarfile.DIRTYPE
            archive.addfile(entry, io.BytesIO(data))
        if link is not None:
            name, target = link
            entry = tarfile.TarInfo(name)
            entry.type, entry.linkname = tarfile.SYMTYPE, target
            archive.addfile(entry)
    return content.getvalue()


def docker_save(with_oci, substitute_layer=False):
    certs = b'-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n'
    roots = archive_bytes({CERTS: (certs, 0o444)}, 'w')
    worker = archive_bytes({'overlay-worker': (WORKER, 0o555)}, 'w')
    files = {}

    def member_path(descriptor):
        return 'blobs/sha256/' + descriptor['digest'].removeprefix('sha256:')

    def blob(media_type, data):
        descriptor = {'mediaType': media_type, 'digest': 'sha256:' + hashlib.sha256(data).hexdigest(), 'size': len(data)}
        files[member_path(descriptor)] = (data, 0o444)
        return descriptor

    def write_metadata(name, value):
        files[name] = (json.dumps(value).encode(), 0o444)

    if not with_oci:
        files.update({'.': (b'', 0o755), 'config.json': (b'{}', 0o444),
                      'roots/layer.tar': (roots, 0o444), 'worker/layer.tar': (worker, 0o444)})
        write_metadata('manifest.json', [{'RepoTags': [TAG], 'Config': 'config.json', 'Layers': ['roots/layer.tar', 'worker/layer.tar']}])
        return files
    config = blob(OCI_CONFIG, b'{}')
    layers = [blob(OCI_LAYERS[0], data) for data in (roots, worker)]
    write_metadata('manifest.json', [{'RepoTags': [TAG], 'Config': member_path(config), 'Layers': [member_path(layer) for layer in layers]}])
    if substitute_layer:
        alternate = archive_bytes({'overlay-worker': (b'alternate test fixture', 0o555)}, 'w')
        layers = [layers[0], blob(OCI_LAYERS[0], alternate)]
    manifest = {'schemaVersion': 2, 'mediaType': OCI_MANIFEST, 'config': config, 'layers': layers}
    image = blob(OCI_MANIFEST, json.dumps(manifest).encode())
    image['annotations'] = {'org.opencontainers.image.ref.name': 'fixture'}
    write_metadata('index.json', {'schemaVersion': 2, 'mediaType': OCI_INDEX, 'manifests': [image]})
    write_metadata('oci-layout', {'imageLayoutVersion': '1.0.0'})
    return files


class OverlayImageTest(unittest.TestCase):
    def test_exact_release_is_read_only_and_cannot_be_replaced_in_a_later_layer(self):
        seen = set()
        inspect('overlay-worker', b'tested worker', seen)
        self.assertEqual(seen, {'overlay-worker'})
        with self.assertRaises(ValueError):
            inspect('overlay-worker', b'tested worker', seen)
        for payload, mode in [(b'other binary', 0o555), (b'tested worker', 0o755)]:
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                inspect('overlay-worker', payload, set(), mode)

    def test_unknown_files_links_whiteouts_and_noncertificate_bytes_fail(self):
        for name, kind in [('private.json', tarfile.REGTYPE), ('.wh.private.json', tarfile.REGTYPE),
                           ('overlay-worker', tarfile.SYMTYPE), (CERTS, tarfile.REGTYPE)]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                inspect(name, b'unexpected', set(), kind=kind)

    def verify_saved_archive(self, files, link=None):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'fixture.tar.gz'
            archive.write_bytes(archive_bytes(files, 'w:gz', link))
            worker = Path(directory) / 'worker'
            worker.write_bytes(WORKER)
            with patch('verify_overlay_image.ssl.SSLContext'):
                verify(archive, worker, TAG)

    def test_saved_archive_accepts_matching_oci_and_legacy_docker_layouts(self):
        for with_oci in (True, False):
            with self.subTest(with_oci=with_oci):
                self.verify_saved_archive(docker_save(with_oci))

    def test_saved_archive_rejects_different_oci_layer_even_with_matching_blob_hash(self):
        with self.assertRaisesRegex(ValueError, 'OCI image differs from the Docker manifest'):
            self.verify_saved_archive(docker_save(with_oci=True, substitute_layer=True))

    def test_saved_archive_checks_contents_and_size_of_referenced_oci_blobs(self):
        for contents in (b'[]', b'{}\n'):
            with self.subTest(contents=contents):
                files = docker_save(with_oci=True)
                manifest, = json.loads(files['manifest.json'][0])
                files[manifest['Config']] = (contents, 0o444)
                with self.assertRaisesRegex(ValueError, 'OCI descriptor does not match its archive blob'):
                    self.verify_saved_archive(files)

    def test_saved_archive_rejects_incomplete_or_multi_image_oci_metadata(self):
        files = docker_save(with_oci=True)
        layout = files.pop('oci-layout')
        with self.assertRaisesRegex(ValueError, 'Missing release archive entry'):
            self.verify_saved_archive(files)
        files['oci-layout'] = layout
        index = json.loads(files['index.json'][0])
        index['manifests'] *= 2
        files['index.json'] = (json.dumps(index).encode(), 0o444)
        with self.assertRaisesRegex(ValueError, 'Expected exactly one OCI image'):
            self.verify_saved_archive(files)

    def test_saved_archive_rejects_aliases_of_metadata_and_blob_paths(self):
        original = docker_save(with_oci=True)
        manifest, = json.loads(original['manifest.json'][0])
        blob_name = manifest['Layers'][0]
        aliases = (
            ('./index.json', 'index.json'),
            ('meta/../oci-layout', 'oci-layout'),
            (blob_name.replace('blobs/', 'blobs//', 1), blob_name),
        )
        for alias, source in aliases:
            with self.subTest(alias=alias):
                files = {**original, alias: original[source]}
                with self.assertRaisesRegex(ValueError, 'Noncanonical image archive path'):
                    self.verify_saved_archive(files)

    def test_saved_archive_rejects_a_link_in_place_of_an_outer_directory(self):
        files = docker_save(with_oci=True)
        with self.assertRaisesRegex(ValueError, 'Unexpected image archive entry type'):
            self.verify_saved_archive(files, link=('blobs/sha256', 'fixture-directory'))

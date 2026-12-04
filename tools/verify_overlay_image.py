"""Check every shipped filesystem layer, including files hidden by later layers."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import ssl
import sys
import tarfile

CERTS = 'etc/ssl/certs/ca-certificates.crt'
DIRECTORIES = {'.', 'etc', 'etc/ssl', 'etc/ssl/certs'}
OCI_INDEX = 'application/vnd.oci.image.index.v1+json'
OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
OCI_CONFIG = 'application/vnd.oci.image.config.v1+json'
OCI_LAYERS = ('application/vnd.oci.image.layer.v1.tar', 'application/vnd.oci.image.layer.v1.tar+gzip')
MAX_METADATA_BYTES = 64 * 1024
MAX_BLOB_BYTES = 128 * 1024 * 1024


def regular_member(image, name, maximum):
    try:
        member = image.getmember(name)
    except KeyError:
        raise ValueError('Missing release archive entry') from None
    if not member.isfile() or member.issparse() or not 0 < member.size <= maximum:
        raise ValueError('Invalid release archive entry type or size')
    return member


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('Repeated release metadata field')
    return obj


def metadata(image, name):
    member = regular_member(image, name, MAX_METADATA_BYTES)
    with image.extractfile(member) as stream:
        return json.load(stream, object_pairs_hook=unique_object)


def verified_blob(image, descriptor, media_types, maximum=MAX_BLOB_BYTES):
    if not isinstance(descriptor, dict) or descriptor.get('mediaType') not in media_types:
        raise ValueError('Unexpected OCI descriptor media type')
    digest = descriptor.get('digest')
    size = descriptor.get('size')
    if not isinstance(digest, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', digest) or type(size) is not int:
        raise ValueError('Invalid OCI descriptor')
    name = 'blobs/sha256/' + digest.removeprefix('sha256:')
    member = regular_member(image, name, maximum)
    with image.extractfile(member) as stream:
        if size != member.size or 'sha256:' + hashlib.file_digest(stream, 'sha256').hexdigest() != digest:
            raise ValueError('OCI descriptor does not match its archive blob')
    return name


def verify_oci(image, names, docker, tag):
    if 'index.json' not in names and 'oci-layout' not in names:
        return
    if metadata(image, 'oci-layout') != {'imageLayoutVersion': '1.0.0'}:
        raise ValueError('Unsupported OCI layout')
    index = metadata(image, 'index.json')
    if not isinstance(index, dict) or index.get('schemaVersion') != 2 or index.get('mediaType') != OCI_INDEX:
        raise ValueError('Invalid OCI index')
    descriptors = index.get('manifests')
    if not isinstance(descriptors, list) or len(descriptors) != 1:
        raise ValueError('Expected exactly one OCI image')
    descriptor = descriptors[0]
    manifest = metadata(image, verified_blob(image, descriptor, (OCI_MANIFEST,), MAX_METADATA_BYTES))
    annotations = descriptor.get('annotations')
    if not isinstance(annotations, dict) or annotations.get('org.opencontainers.image.ref.name') != tag.rpartition(':')[2]:
        raise ValueError('Unexpected OCI tag')
    if not isinstance(manifest, dict) or manifest.get('schemaVersion') != 2 or manifest.get('mediaType') != OCI_MANIFEST:
        raise ValueError('Invalid OCI image manifest')
    layers = manifest.get('layers')
    if not isinstance(layers, list) or len(layers) != 2:
        raise ValueError('Unexpected OCI layer count')
    config_name = verified_blob(image, manifest.get('config'), (OCI_CONFIG,), MAX_METADATA_BYTES)
    layer_names = [verified_blob(image, layer, OCI_LAYERS) for layer in layers]
    if config_name != docker.get('Config') or layer_names != docker['Layers']:
        raise ValueError('OCI image differs from the Docker manifest')


def check_layer(layer, seen, expected, service='overlay-worker'):
    for item in layer:
        name = str(PurePosixPath(item.name))
        if item.isdir() and name in DIRECTORIES:
            continue
        if not item.isreg() or name not in (service, CERTS) or name in seen:
            raise ValueError('Unexpected or repeated image layer entry')
        seen.add(name)
        with layer.extractfile(item) as data:
            if name == service:
                if item.mode & 0o7777 != 0o555 or hashlib.file_digest(data, 'sha256').digest() != expected:
                    raise ValueError('Image binary differs from the scanned release')
            else:
                if not 0 < item.size <= 1024 * 1024:
                    raise ValueError('Invalid certificate bundle size')
                pem = data.read().decode('ascii').strip()
                block = r'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----'
                if not re.fullmatch(r'(?:' + block + r'\s*)+', pem):
                    raise ValueError('Unexpected data accompanying public CA roots')
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=pem)


def verify(archive, binary, tag, service='overlay-worker'):
    if service not in ('overlay-worker', 'telemetry-ingest', 'support-chat-web'):
        raise ValueError('Unknown service image')
    with binary.open('rb') as data:
        expected = hashlib.file_digest(data, 'sha256').digest()
    with tarfile.open(archive, 'r:gz') as image:
        names = set()
        for member in image.getmembers():
            name = member.name
            path = PurePosixPath(name)
            if (name != str(path) or path.is_absolute() or '..' in path.parts
                    or '\\' in name or (name == '.' and not member.isdir())):
                raise ValueError('Noncanonical image archive path')
            if name in names:
                raise ValueError('Duplicate image archive entries')
            if not (member.isdir() or member.isfile() and not member.issparse()):
                raise ValueError('Unexpected image archive entry type')
            names.add(name)
        manifests = metadata(image, 'manifest.json')
        if not isinstance(manifests, list) or len(manifests) != 1 or not isinstance(manifests[0], dict):
            raise ValueError('Expected exactly one Docker image')
        manifest = manifests[0]
        layers = manifest.get('Layers')
        if manifest.get('RepoTags') != [tag] or not isinstance(layers, list) or len(layers) != 2:
            raise ValueError('Unexpected image tag or layer count')
        if not all(isinstance(layer, str) for layer in layers):
            raise ValueError('Invalid Docker layer name')
        verify_oci(image, names, manifest, tag)
        seen = set()
        for name in layers:
            member = regular_member(image, name, MAX_BLOB_BYTES)
            with image.extractfile(member) as raw, tarfile.open(fileobj=raw, mode='r|*') as layer:
                check_layer(layer, seen, expected, service)
        if seen != {service, CERTS}:
            raise ValueError('Incomplete release root filesystem')


if __name__ == '__main__':
    verify(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], *sys.argv[4:])

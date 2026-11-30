"""Export observed public module license bytes, not SPDX/legal conclusions.

The reviewed recipe is intentionally limited to the current eight linked Go
modules. Downloads stay private runner inputs; only closed identities and the
eleven authenticated license/notice/patent documents leave this tool.
"""
import base64
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import zipfile

MAX_ZIP_BYTES = 32 * 1024 * 1024
MAX_ZIP_CONTENT = 128 * 1024 * 1024
MAX_ZIP_FILES = 10000
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_LICENSE_BYTES = 65536
MAX_JSON_BYTES = 262144
MAIN_MODULE = 'github.com/nd4y/syn443-control-plane'
SCOPE = 'control-plane-linux-amd64-linked-go-modules'
BINARIES = ('enrollment-api', 'enrollment-worker', 'enrollment-admin',
            'support-chat-web', 'resource-inspect', 'control-api',
            'source-worker', 'overlay-worker', 'telemetry-ingest')
PUBLIC_MODULES = (
    'github.com/jackc/pgpassfile', 'github.com/jackc/pgservicefile',
    'github.com/jackc/pgx/v5', 'github.com/jackc/puddle/v2',
    'github.com/santhosh-tekuri/jsonschema/v6', 'go.yaml.in/yaml/v3',
    'golang.org/x/sync', 'golang.org/x/text',
)
RECIPE = Path(__file__).with_name('release-licenses.json')
FAILURE = 'Release license evidence validation failed'


def require(condition):
    if not condition:
        raise ValueError(FAILURE)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result)
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError(FAILURE)


def decode(raw):
    require(0 < len(raw) <= MAX_JSON_BYTES)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject_constant)


def exact(value, keys):
    require(type(value) is dict and set(value) == set(keys))


def hex_digest(value, length=64):
    return type(value) is str and re.fullmatch('[0-9a-f]{'+str(length)+'}', value) is not None


def module_sum(value):
    if type(value) is not str or not value.startswith('h1:'):
        return False
    try:
        raw = base64.b64decode(value[3:], validate=True)
    except ValueError:
        return False
    return len(raw) == 32 and 'h1:'+base64.b64encode(raw).decode() == value


def regular_bytes(path, maximum):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= maximum)
    with path.open('rb') as stream:
        after = os.fstat(stream.fileno())
        require(os.path.samestat(before, after))
        raw = stream.read(maximum+1)
    require(len(raw) == before.st_size)
    return raw


def parse_recipe(raw):
    recipe = decode(raw)
    exact(recipe, ('schemaVersion', 'scope', 'modules'))
    require(type(recipe['schemaVersion']) is int and recipe['schemaVersion'] == 1 and recipe['scope'] == SCOPE)
    entries = recipe['modules']
    require(type(entries) is list and len(entries) == len(PUBLIC_MODULES))
    seen = set()
    for entry in entries:
        exact(entry, ('module', 'version', 'h1', 'files'))
        name = entry['module']
        require(type(name) is str and name in PUBLIC_MODULES and name not in seen)
        seen.add(name)
        require(type(entry['version']) is str and len(entry['version']) <= 128
                and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?', entry['version']) is not None)
        require(module_sum(entry['h1']))
        expected = {'LICENSE'}
        if name == 'go.yaml.in/yaml/v3':
            expected.add('NOTICE')
        if name in ('golang.org/x/sync', 'golang.org/x/text'):
            expected.add('PATENTS')
        require(type(entry['files']) is list and len(entry['files']) == len(expected))
        found = set()
        for document in entry['files']:
            exact(document, ('name', 'sha256', 'bytes'))
            require(type(document['name']) is str and document['name'] in expected and document['name'] not in found)
            require(hex_digest(document['sha256']) and type(document['bytes']) is int
                    and 0 < document['bytes'] <= MAX_LICENSE_BYTES)
            found.add(document['name'])
    require(seen == set(PUBLIC_MODULES))
    return sorted(entries, key=lambda entry: entry['module'])


def load_recipe(path=RECIPE):
    return parse_recipe(regular_bytes(path, MAX_JSON_BYTES))


def properties(value):
    require(type(value) is list and len(value) <= 8)
    rows = []
    for row in value:
        exact(row, ('name', 'value'))
        require(type(row['name']) is str and type(row['value']) is str
                and len(row['name']) <= 128 and len(row['value']) <= 4096)
        rows.append((row['name'], row['value']))
    return pairs(rows)


def unique_strings(value):
    require(type(value) is list and all(type(item) is str for item in value))
    require(len(value) == len(set(value)))
    return set(value)


def validate_bom(raw, source, go_sum_raw, recipe):
    require(hex_digest(source, 40) and len(go_sum_raw) <= MAX_JSON_BYTES)
    bom = decode(raw)
    exact(bom, ('$schema', 'bomFormat', 'specVersion', 'version', 'metadata', 'components', 'dependencies', 'compositions'))
    require(bom['$schema'] == 'http://cyclonedx.org/schema/bom-1.6.schema.json'
            and bom['bomFormat'] == 'CycloneDX' and bom['specVersion'] == '1.6'
            and type(bom['version']) is int and bom['version'] == 1)
    exact(bom['metadata'], ('lifecycles', 'component'))
    require(bom['metadata']['lifecycles'] == [{'phase': 'post-build'}])
    root = bom['metadata']['component']
    exact(root, ('type', 'bom-ref', 'name', 'version', 'properties'))
    root_ref = 'release:'+source
    require(root['type'] == 'application' and root['bom-ref'] == root_ref
            and root['name'] == 'control-plane-linux-amd64' and root['version'] == source)
    root_properties = properties(root['properties'])
    require(set(root_properties) == {'syn443:source-module', 'syn443:release-manifest-sha256', 'syn443:license-status'}
            and root_properties['syn443:source-module'] == MAIN_MODULE
            and hex_digest(root_properties['syn443:release-manifest-sha256'])
            and root_properties['syn443:license-status'] == 'unknown')
    lock = {}
    for line in go_sum_raw.decode('ascii').splitlines():
        fields = line.split()
        require(len(fields) == 3)
        key = (fields[0], fields[1])
        require(key not in lock)
        lock[key] = fields[2]
    modules = {entry['module']: entry for entry in recipe}
    require(len(recipe) == len(PUBLIC_MODULES) and set(modules) == set(PUBLIC_MODULES))
    for entry in recipe:
        require(lock.get((entry['module'], entry['version'])) == entry['h1'])
    components = bom['components']
    require(type(components) is list and len(components) == len(BINARIES)+1+len(modules))
    refs, libraries, applications = {root_ref}, set(), set()
    tool_ref = None
    for component in components:
        require(type(component) is dict)
        kind = component.get('type')
        keys = ('type', 'bom-ref', 'name', 'version', 'properties')
        exact(component, keys+('hashes',) if kind == 'application' else keys)
        ref = component['bom-ref']
        require(type(ref) is str and ref not in refs)
        refs.add(ref)
        props = properties(component['properties'])
        if kind == 'library':
            require(type(component['name']) is str and component['name'] in modules)
            entry = modules[component['name']]
            require(component['version'] == entry['version'] and ref == 'module:'+entry['module']+'@'+entry['version']
                    and props == {'syn443:go-module-sum': entry['h1'], 'syn443:license-status': 'unknown'})
            libraries.add(ref)
        elif kind == 'application':
            require(component['name'] in BINARIES and ref == 'binary:'+component['name']
                    and component['version'] == source and props == {'syn443:license-status': 'unknown'})
            require(type(component['hashes']) is list and len(component['hashes']) == 1)
            exact(component['hashes'][0], ('alg', 'content'))
            require(component['hashes'][0]['alg'] == 'SHA-256' and hex_digest(component['hashes'][0]['content']))
            applications.add(ref)
        else:
            require(kind == 'framework' and tool_ref is None and component['name'] == 'Go'
                    and type(component['version']) is str and re.fullmatch(r'go1\.[0-9]+\.[0-9]+', component['version'])
                    and ref == 'toolchain:'+component['version'] and props == {'syn443:license-status': 'unknown'})
            tool_ref = ref
    require(len(libraries) == len(modules) and applications == {'binary:'+name for name in BINARIES} and tool_ref is not None)
    dependencies = bom['dependencies']
    require(type(dependencies) is list and len(dependencies) == len(BINARIES)+1)
    edges = {}
    for edge in dependencies:
        exact(edge, ('ref', 'dependsOn'))
        require(type(edge['ref']) is str and edge['ref'] not in edges)
        edges[edge['ref']] = unique_strings(edge['dependsOn'])
    require(set(edges) == applications | {root_ref} and edges[root_ref] == applications)
    observed = set()
    for ref in applications:
        require(tool_ref in edges[ref] and edges[ref] <= libraries | {tool_ref})
        observed.update(edges[ref] & libraries)
    require(observed == libraries)
    require(type(bom['compositions']) is list and len(bom['compositions']) == 1)
    composition = bom['compositions'][0]
    exact(composition, ('aggregate', 'assemblies', 'dependencies'))
    require(composition['aggregate'] == 'incomplete' and unique_strings(composition['assemblies']) == refs
            and unique_strings(composition['dependencies']) == refs)
    return {'sourceSha': source, 'sourceSbomSha256': sha256(raw), 'modules': recipe}


def candidate(name):
    """Detect new documentation candidates; a protocol notice_response.go is code."""
    parts = PurePosixPath(name).parts
    if any(part.lower() in ('license', 'licenses', 'licence', 'licences') for part in parts[:-1]):
        return True
    leaf = parts[-1].upper() if parts else ''
    if PurePosixPath(leaf).suffix.lower() in ('.go', '.c', '.h', '.java', '.js', '.py', '.rs'):
        return False
    return re.fullmatch(r'(?:(?:MIT|APACHE|BSD)[-_])?(?:LICEN[CS]E|COPYING|NOTICE|COPYRIGHT|PATENTS|AUTHORS|UNLICEN[CS]E)(?:[._-].*)?', leaf) is not None


def _inspect_zip(raw, entry):
    require(0 < len(raw) <= MAX_ZIP_BYTES)
    prefix = entry['module']+'@'+entry['version']+'/'
    wanted = {document['name']: document for document in entry['files']}
    found = {}
    total = 0
    aggregate = hashlib.sha256()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        files = archive.infolist()
        require(0 < len(files) <= MAX_ZIP_FILES)
        names = [item.filename for item in files]
        require(len(set(names)) == len(names) and len({name.casefold() for name in names}) == len(names))
        for item in sorted(files, key=lambda value: value.filename):
            name = item.filename
            require(name.startswith(prefix) and len(name) <= 1024 and item.orig_filename == name)
            relative = name[len(prefix):]
            require(relative and not relative.startswith('/') and not relative.endswith('/')
                    and '\\' not in relative and ':' not in relative
                    and all(part not in ('', '.', '..') for part in relative.split('/'))
                    and all(ord(char) >= 32 and ord(char) != 127 for char in relative))
            mode = item.external_attr >> 16
            require(not stat.S_ISLNK(mode) and not item.is_dir()
                    and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                    and not item.flag_bits & 1
                    and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
            require(0 <= item.file_size <= MAX_FILE_BYTES)
            total += item.file_size
            require(total <= MAX_ZIP_CONTENT)
            if candidate(relative):
                require(relative in wanted)
            with archive.open(item) as stream:
                body = stream.read(MAX_FILE_BYTES+1)
            require(len(body) == item.file_size)
            # Go dirhash.Hash1 hashes canonical names and per-file content sums,
            # not ZIP compression, ordering, timestamps or /go.mod-only hashes.
            aggregate.update((sha256(body)+'  '+name+'\n').encode('utf-8'))
            if relative in wanted:
                document = wanted[relative]
                require(len(body) == document['bytes'] and len(body) <= MAX_LICENSE_BYTES
                        and sha256(body) == document['sha256'])
                text = body.decode('utf-8')
                require(all(ord(char) >= 32 or char in '\n\r\t' for char in text))
                found[relative] = body
    require(set(found) == set(wanted))
    require('h1:'+base64.b64encode(aggregate.digest()).decode('ascii') == entry['h1'])
    return found


def inspect_zip(raw, entry):
    try:
        return _inspect_zip(raw, entry)
    except Exception:
        # Corrupt ZIP/codec errors must not surface filenames or raw fragments.
        raise ValueError(FAILURE) from None


def downloads(raw, recipe):
    require(0 < len(raw) <= MAX_JSON_BYTES)
    decoder = json.JSONDecoder(object_pairs_hook=pairs, parse_constant=reject_constant)
    text = raw.decode('utf-8')
    position, records = 0, {}
    wanted = {entry['module']: entry for entry in recipe}
    while position < len(text):
        if text[position].isspace():
            position += 1
            continue
        row, position = decoder.raw_decode(text, position)
        require(type(row) is dict and not row.get('Error'))
        name = row.get('Path')
        require(type(name) is str and name in wanted and name not in records)
        entry = wanted[name]
        require(row.get('Version') == entry['version'] and row.get('Sum') == entry['h1']
                and type(row.get('Zip')) is str and 0 < len(row['Zip']) <= 4096)
        require(Path(row['Zip']).is_absolute() and not row['Zip'].startswith(('\\\\', '//')))
        # All other Go fields are untrusted private input and never serialized.
        records[name] = row['Zip']
    require(set(records) == set(wanted))
    return records


def export_evidence(bom_path, source, sum_path, download_records_path, output_dir, recipe_path=RECIPE):
    recipe_raw = regular_bytes(recipe_path, MAX_JSON_BYTES)
    recipe = parse_recipe(recipe_raw)
    bom_raw = regular_bytes(bom_path, MAX_JSON_BYTES)
    sum_raw = regular_bytes(sum_path, MAX_JSON_BYTES)
    receipt = validate_bom(bom_raw, source, sum_raw, recipe)
    locations = downloads(regular_bytes(download_records_path, MAX_JSON_BYTES), recipe)
    documents, modules = {}, []
    for entry in recipe:
        extracted = inspect_zip(regular_bytes(locations[entry['module']], MAX_ZIP_BYTES), entry)
        output_rows = []
        for name, body in sorted(extracted.items()):
            relative = 'licenses/'+entry['module']+'@'+entry['version']+'/'+name
            documents[relative] = body
            output_rows.append({'name': name, 'file': relative, 'bytes': len(body), 'sha256': sha256(body)})
        modules.append({'module': entry['module'], 'version': entry['version'], 'h1': entry['h1'], 'files': output_rows})
    manifest = {'schemaVersion': 1, 'scope': SCOPE, 'sourceSha': receipt['sourceSha'],
                'sourceSbomSha256': receipt['sourceSbomSha256'], 'recipeSha256': sha256(recipe_raw),
                'licenseEvidence': 'observed', 'licenseConclusions': 'unknown', 'modules': modules}
    raw = (json.dumps(manifest, sort_keys=True, indent=2)+'\n').encode('ascii')
    require(len(raw) <= MAX_JSON_BYTES)
    documents['manifest.json'] = raw
    output = Path(output_dir)
    require(not output.exists() and not output.is_symlink())
    # No output is created until every module, raw document and h1 has passed.
    output.mkdir()
    for relative, body in sorted(documents.items()):
        destination = output/relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open('xb') as stream:
            stream.write(body)
        require(regular_bytes(destination, MAX_JSON_BYTES) == body)
    require({str(path.relative_to(output)).replace('\\', '/') for path in output.rglob('*') if path.is_file()} == set(documents))
    require(regular_bytes(bom_path, MAX_JSON_BYTES) == bom_raw)
    require(regular_bytes(recipe_path, MAX_JSON_BYTES) == recipe_raw and regular_bytes(sum_path, MAX_JSON_BYTES) == sum_raw)


def main(args):
    try:
        if len(args) == 4 and args[0] == 'modules':
            recipe = load_recipe()
            validate_bom(regular_bytes(args[1], MAX_JSON_BYTES), args[2], regular_bytes(args[3], MAX_JSON_BYTES), recipe)
            for entry in recipe:
                print(entry['module']+'@'+entry['version'])
        elif len(args) == 6 and args[0] == 'export':
            export_evidence(args[1], args[2], args[3], args[4], args[5])
            print('Release license evidence verified')
        else:
            raise ValueError(FAILURE)
    except Exception:
        print(FAILURE, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

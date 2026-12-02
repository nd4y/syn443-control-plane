"""Require named definition-only preview outcomes; never network acceptance."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from check_support_archive_authorization import pairs

PREFIX = 'github.com/nd4y/syn443-control-plane/'
REQUIRED = {
    'internal/routecheck/conditions_test.go': (
        'TestRouteCheckConditionsPreviewPreservesCanonicalOrdinalsAndMandatoryOrder',
        'TestRouteCheckConditionsPreviewRejectsInvalidAndNeverReturnsDefinition',
    ),
    'internal/chatweb/route_profile_test.go': (
        'TestConsoleConditionsPreviewSharesStrictAuthAndNeverDispatches',
    ),
}
BROWSER = (
    'route conditions preview explains a nested definition without applying or publishing',
    'route conditions preview discards late candidate target and session replies',
    'route conditions preview keeps mobile focus and rejects mismatched or oversized summaries',
)


def verify_source(root):
    for source, required in REQUIRED.items():
        names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / source).read_text(encoding='utf-8'), re.M)
        assert all(names.count(name) == 1 for name in required), 'Preview Go source inventory drift'
    text = (root / 'web-tests/control-route-conditions-preview.spec.js').read_text(encoding='utf-8')
    assert re.findall(r"^test\('([^']+)'", text, re.M) == list(BROWSER), 'Preview browser source inventory drift'
    schema = 'route-check-conditions-preview.schema.json'
    lock = json.loads((root / 'contracts/lock.json').read_text(encoding='utf-8'), object_pairs_hook=pairs)
    assert hashlib.sha256((root / 'contracts/v1' / schema).read_bytes()).hexdigest() == lock['files'][schema], 'Preview contract hash drift'


def verify(lines):
    required = {name: PREFIX + str(Path(source).parent).replace('\\', '/') for source, names in REQUIRED.items() for name in names}
    states = {name: [] for name in required}
    packages = {package: [] for package in required.values()}
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict), 'Invalid preview outcome'
        action, package, name = row.get('Action'), row.get('Package'), row.get('Test')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound preview outcome'
        base = name.split('/', 1)[0] if isinstance(name, str) else None
        if base in required:
            assert package == required[base], 'Foreign preview outcome'
        if package not in packages:
            continue
        assert action not in ('fail', 'error'), 'Failed preview package'
        assert action != 'skip' or name is not None and base not in required, 'Required preview skipped'
        if name in required and action in ('run', 'pass'):
            assert not packages[package], 'Preview outcome after package completion'
            states[name].append(action)
        if name is None and action == 'pass':
            assert all(states[n] == ['run', 'pass'] for n, p in required.items() if p == package), 'Missing actual preview root'
            packages[package].append(action)
    assert all(value == ['run', 'pass'] for value in states.values()) and all(value == ['pass'] for value in packages.values()), 'Incomplete preview evidence'
    return len(required)


def verify_web(root):
    cases = list(root.iter('testcase'))
    for name in BROWSER:
        found = [case for case in cases if case.get('name') == name]
        assert len(found) == 1 and not any(found[0].find(tag) is not None for tag in ('skipped', 'failure', 'error')), 'Missing or failed preview browser root'
    return len(BROWSER)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('--web', action='store_true')
    args = parser.parse_args()
    assert args.evidence.is_file() and 0 < args.evidence.stat().st_size <= 64 * 1024 * 1024, 'Unbounded preview evidence'
    verify_source(Path(__file__).resolve().parent.parent)
    count = verify_web(ET.parse(args.evidence).getroot()) if args.web else verify(args.evidence.read_text(encoding='utf-8').splitlines())
    print(f'{count} actual definition-only preview {"browser" if args.web else "Go"} roots passed')

"""Check exact release CLI output with one ephemeral, synthetic, signed profile."""

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def decode(raw):
    return base64.b64decode(raw + '=' * (-len(raw) % 4), altchars=b'-_', validate=True)


def require(ok):
    if not ok:
        raise ValueError('invalid_service_fixture')


def main():
    require(os.environ.get('GITHUB_ACTIONS') == 'true')
    binary = Path('dist/control-plane/enrollment-admin')
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    lines = (binary.parent / 'SHA256SUMS').read_text(encoding='ascii').splitlines()
    require(lines.count(digest + '  enrollment-admin') == 1)
    raw = sys.stdin.buffer.read(16385)
    require(0 < len(raw) <= 16384)
    doc = json.loads(raw)
    require(doc['purpose'] == 'administrator' and doc['serviceId'] == 'fixture-admin-service')
    profile = json.loads(decode(doc['profile']))
    require(profile['anchor'] == doc['anchor'] and profile['schemaVersion'] == doc['schemaVersion'] == 1)
    jws = profile['service']
    payload = json.loads(decode(jws.split('.')[1]))
    require(payload['serviceId'] == doc['serviceId'] and payload['revision'] == doc['floor']['revision'] == 1)
    require(payload['controlPanelOrigin'] == 'https://console.example.invalid')
    require(payload['adminBootstrap'] == {
        'apiOrigin': 'https://admin-api.example.invalid', 'clientId': 'syn443-control-mobile',
        'issuer': 'https://admin-id.example.invalid/realms/control',
        'audience': 'syn443-control-api', 'assuranceAcr': 'urn:syn443:loa:2',
    })

    def export(request, *extra):
        # The offline path must work without environment secrets or any database.
        return subprocess.run([str(binary), 'export-service', *extra], input=request,
                              capture_output=True, timeout=10, env={})

    expected = b'syn443://service/v1#' + jws.encode('ascii')
    for _ in range(2):
        result = export(raw)
        require(result.returncode == 0 and result.stdout == expected and not result.stderr)
    for field, value in [('serviceId', 'another-service'), ('purpose', 'other'),
                         ('floor', dict(doc['floor'], revision=2)),
                         ('anchor', dict(doc['anchor'], epoch=2))]:
        denied = export(json.dumps(dict(doc, **{field: value})).encode('utf-8'))
        require(denied.returncode != 0 and not denied.stdout and len(denied.stderr) < 256)
    denied = export(raw, 'extra')
    require(denied.returncode != 0 and not denied.stdout)
    print('Exact offline service export, stable retry and refusal cases passed')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        sys.exit('offline_service_export_failed')

"""Bind the PostgreSQL process campaign to the current run's scanned release.

Only public source/run identities, executable digests and allowlisted test names
leave the fixture. This is not a container-stack, migration or live rollout receipt.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ARTIFACT = 'control-plane-linux-amd64'
PACKAGE = 'github.com/nd4y/syn443-control-plane/internal/enrollment'
RELEASE_BINARIES = (
    'enrollment-api', 'enrollment-worker', 'enrollment-admin', 'support-chat-web',
    'resource-inspect', 'control-api', 'source-worker', 'overlay-worker', 'telemetry-ingest',
)
TESTED_BINARIES = ('enrollment-api', 'enrollment-worker', 'enrollment-admin',
                   'overlay-worker', 'telemetry-ingest')
PROCESS = 'TestActualAPIPublisherProcessesAndRestart'
MANAGED = 'TestActualManagedAPIPublisherAndProviderWorkerProcesses'
TLS = 'TestTelemetryAnalysisProcessRequiresVerifiedPostgresTLS'
REQUIRED = (
    PROCESS, PROCESS+'/http', PROCESS+'/https-with-loopback-identity-fixture',
    PROCESS+'/http/ready_delivery_survives_publisher_outage_and_api_restart',
    PROCESS+'/https-with-loopback-identity-fixture/ready_delivery_survives_publisher_outage_and_api_restart',
    MANAGED, MANAGED+'/readiness_preserves_pending_provider_work',
    MANAGED+'/readiness_preserves_pending_provider_work/container_role_checks',
    MANAGED+'/registered_key_cleanup_and_device_retirement',
    MANAGED+'/registered_key_cleanup_and_device_retirement/lost_disable_reply_and_worker_restart',
    'TestSQLBrokerDispatchAfterAccountCheck',
    'TestSQLBrokerDispatchAfterAccountCheck/account-retry',
    'TestSQLBrokerDispatchAfterAccountCheck/device-revoked',
    'TestSQLBrokerDispatchAfterAccountCheck/request-expired',
    'TestSQLBrokerDispatchAfterAccountCheck/lease-replaced',
    'TestSQLBrokerDispatchAfterAccountCheck/post-uncertain',
    'TestSQLBrokerRenewalClosesPendingOperationWithoutReplay',
    'TestSQLBrokerRenewalClosesPendingOperationWithoutReplay/queued',
    'TestSQLBrokerRenewalClosesPendingOperationWithoutReplay/issued',
    'TestSQLBrokerRenewalPreservesExistingGrantAndOperation',
    'TestSQLBrokerRenewalPreservesExistingGrantAndOperation/wrapped',
    'TestSQLBrokerRenewalPreservesExistingGrantAndOperation/delivered',
    'TestSQLBrokerRenewalPreservesExistingGrantAndOperation/non-broker',
    'TestSQLBrokerObservedUseSurvivesLostDisableAndRegressingCounter',
    'TestSQLBrokerProviderLossClosesIssuedKeyWithoutRenewal',
    *('TestSQLBrokerProviderLossClosesIssuedKeyWithoutRenewal/'+reason
      for reason in ('ownership_mismatch', 'account_mismatch', 'access_denied', 'not_found',
                     'resource_mismatch', 'resource_denied')),
    'TestSQLBrokerTransientInspectionKeepsSameIssuedCredential',
    *('TestSQLBrokerTransientInspectionKeepsSameIssuedCredential/'+reason
      for reason in ('provider_unavailable', 'rate_limited')),
    'TestSQLBrokerPolicyRenewsOnlyConfirmedUnusedClearedKeyAndRetainsNamespace',
    'TestSQLBrokerDeviceRetirementRetriesAfterAttemptCap',
    'TestSQLBrokerSaturatedCounterOnlyPermitsCleanup',
    *('TestSQLBrokerSaturatedCounterOnlyPermitsCleanup/'+scenario
      for scenario in ('expired', 'withdrawn', 'queued', 'queued-retirement')),
    'TestSQLBrokerClearedRetirementHonorsLeaseAndPeerEvidence',
    *('TestSQLBrokerClearedRetirementHonorsLeaseAndPeerEvidence/'+scenario
      for scenario in ('attempt-cap', 'used', 'peer-receipt')),
    'TestSQLBrokerEarlyACKPreservesUseBeforeFailedDisable',
    'TestSQLBrokerObservationRejectsForeignKeyOrLostLeaseBeforeMutation',
    'TestSQLBrokerPersistsPeerBeforeRemovingKeyAndRetiresAfterAuditRetention',
    'TestSQLBrokerCleanupSkipsBusyGrantAndPreventsLateSecretRestore',
    'TestSQLBrokerErasesClosedSetupCopiesWithoutProviderOrPhone',
    *('TestSQLBrokerErasesClosedSetupCopiesWithoutProviderOrPhone/'+reason
      for reason in ('deadline', 'withdrawal', 'retirement', 'abandonment')),
    'TestPublisherScopeAndDatabaseRoles',
    'TestSQLBrokerRuntimeRolesAndImmutableScopeCannotBeBorrowed',
    'TestSQLBrokerStartupRejectsAccidentallyBroadenedApiAndWorkerPrivileges',
    'TestSQLBrokerPublisherReservationPrivilegesSurviveUpgrade',
    'TestTelemetryAggregateWorkerProcessCommitsStopsAndResumes',
    'TestTelemetryManualPruneProcessUsesDatabaseAuthorityAndWorkerLock',
    TLS, TLS+'/trusted_name', TLS+'/wrong_name', TLS+'/unknown_ca',
    'TestStandaloneTelemetryProcessReceivesBoundEvents',
    'TestStandaloneTelemetryProcessReceivesBoundEvents/unread_receipt_survives_restart_and_newer_batch',
    'TestStandaloneTelemetryRejectsPrivilegeDrift',
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def regular_file(path, maximum):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum,
            'Missing, redirected or oversized release input')
    return info


def digest(path):
    regular_file(path, 64*1024*1024)
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def context(source, environ):
    require(re.fullmatch('[0-9a-f]{40}', source) is not None, 'Invalid source revision')
    require(environ.get('GITHUB_ACTIONS') == 'true' and environ.get('SYN443_RELEASE_SOURCE_SHA') == source,
            'Release source does not match the current Actions checkout')
    require(re.fullmatch('[0-9a-f]{40}', environ.get('GITHUB_SHA', '')) is not None,
            'Invalid workflow revision')
    require(environ.get('GITHUB_REPOSITORY') == 'nd4y/syn443-control-plane', 'Unexpected release repository')
    for field in ('GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT'):
        require(re.fullmatch('[1-9][0-9]{0,19}', environ.get(field, '')) is not None,
                'Invalid Actions run identity')
    return {'schemaVersion': 1, 'repository': 'nd4y/syn443-control-plane',
            'sourceSha': source, 'workflowSha': environ['GITHUB_SHA'], 'sourceArtifact': ARTIFACT,
            'runId': environ['GITHUB_RUN_ID'], 'runAttempt': environ['GITHUB_RUN_ATTEMPT']}


def release_receipt(directory, source, environ):
    directory = Path(directory)
    require(stat.S_ISDIR(directory.lstat().st_mode), 'Redirected release directory')
    require({p.name for p in directory.iterdir()} == set(RELEASE_BINARIES) | {'SOURCE.txt', 'SHA256SUMS'},
            'Unexpected release file set')
    result = context(source, environ)
    regular_file(directory/'SOURCE.txt', 41)
    require((directory/'SOURCE.txt').read_bytes() == (source+'\n').encode('ascii'),
            'Noncanonical or substituted release source')
    regular_file(directory/'SHA256SUMS', 4096)
    raw = (directory/'SHA256SUMS').read_bytes()
    sums = {}
    for line in raw.decode('ascii').splitlines(keepends=True):
        match = re.fullmatch(r'([0-9a-f]{64})  ([a-z-]+)\n', line)
        require(match is not None, 'Noncanonical release checksum line')
        checksum, name = match.groups()
        require(name in RELEASE_BINARIES and name not in sums, 'Unexpected or repeated release filename')
        sums[name] = checksum
    require(set(sums) == set(RELEASE_BINARIES), 'Incomplete release checksum set')
    for name in RELEASE_BINARIES:
        require(digest(directory/name) == sums[name], 'Release binary checksum mismatch')
    result['releaseManifestSha256'] = hashlib.sha256(raw).hexdigest()
    result['binaries'] = [{'name': name, 'sha256': sums[name]} for name in TESTED_BINARIES]
    return result


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2)+'\n').encode('ascii')


def prepare(directory, receipt, source, environ):
    result = release_receipt(directory, source, environ)
    for name in TESTED_BINARIES:
        path = Path(directory)/name
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    with Path(receipt).open('xb') as output:
        output.write(encoded(result))
    return result


def closed_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate outcome field')
        result[key] = value
    return result


def invalid_constant(_value):
    raise ValueError('Non-JSON outcome number')


def outcomes(lines):
    states = {name: [] for name in REQUIRED}
    package = []
    for line in lines:
        require(len(line) <= 1024*1024, 'Oversized outcome line')
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=closed_pairs, parse_constant=invalid_constant)
        require(isinstance(row, dict), 'Invalid outcome')
        action, owner, name = row.get('Action'), row.get('Package'), row.get('Test')
        require(isinstance(action, str) and action and isinstance(owner, str) and owner,
                'Unbound process outcome')
        require('Test' not in row or isinstance(name, str) and name, 'Invalid process test identity')
        require(action not in ('fail', 'error', 'build-fail') and row.get('Error') in (None, ''),
                'Failed process campaign')
        require(action != 'skip' or not (name in states or owner == PACKAGE and name is None),
                'Skipped required process outcome')
        if name in states:
            require(owner == PACKAGE, 'Substituted process package')
        if owner != PACKAGE:
            continue
        require(package != ['start', 'pass'], 'Outcome after package completion')
        if name is None and action == 'start':
            require(not package, 'Repeated package start')
            package.append('start')
        elif name is None and action == 'pass':
            require(package == ['start'] and all(v == ['run', 'pass'] for v in states.values()),
                    'Incomplete process campaign')
            package.append('pass')
        elif name in states and action in ('run', 'pass'):
            require(package == ['start'], 'Process outcome outside package lifetime')
            states[name].append(action)
            require(states[name] in (['run'], ['run', 'pass']), 'Repeated or unordered process outcome')
    require(package == ['start', 'pass'] and all(v == ['run', 'pass'] for v in states.values()),
            'Missing process campaign outcomes')
    return list(REQUIRED)


def report(directory, receipt, evidence, output, source, environ):
    result = release_receipt(directory, source, environ)
    regular_file(Path(receipt), 4096)
    require(Path(receipt).read_bytes() == encoded(result), 'Release changed after campaign preparation')
    regular_file(Path(evidence), 64*1024*1024)
    with Path(evidence).open(encoding='utf-8') as lines:
        passed = outcomes(lines)
    result.update(scope='synthetic-postgresql-release-processes', package=PACKAGE, passed=passed)
    payload = encoded(result)
    require(len(payload) <= 16384, 'Oversized acceptance manifest')
    with Path(output).open('xb') as target:
        target.write(payload)
    return result


def main(args):
    if len(args) == 5 and args[1] == 'prepare':
        prepare(*args[2:], os.environ)
    elif len(args) == 7 and args[1] == 'report':
        report(*args[2:], os.environ)
    else:
        raise ValueError('Invalid release verifier arguments')


if __name__ == '__main__':
    try:
        main(sys.argv)
    except Exception:
        # Never echo a path, raw Go Output, JSON parse fragment or credential.
        raise SystemExit('Enrollment release acceptance verification failed')
    # prepare runs inside the Go JSON pipeline; stdout must stay JSON-only.
    print('Exact scanned enrollment release verified', file=sys.stderr)

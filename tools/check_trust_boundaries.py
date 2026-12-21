"""Require executed security regression cases from the actual Go race logs."""
import argparse
import json
from pathlib import Path

PREFIX = 'github.com/nd4y/syn443-control-plane/internal/'
STAGES = {
    'core': {
        'identity': ('TestProofBinding', 'TestOIDCBindings', 'TestSignedAdministrativeAssuranceAndScope',
                     'TestProviderPinnedDiscoveryAndCache'),
        'policy': ('TestDeliveryAuthorizationAndRecipient', 'TestActivationHTTPSPortPreservesExactTarget'),
        'catalog': ('TestVersionedDeviceProviderExplicitEmptyResponse',),
        'subscriptions': ('TestFetchFailuresNeverReturnBodyOrURL', 'TestSourceSizeAndCompressedBombAreBounded',
                          'TestRedirectValidationAndNoCrossOriginCredentialOrCache',
                          'TestQuarantineAssessReferencedRemovalWinsLocal',
                          'TestEmptySourceChecksRestrictionsBeforeQuarantineWithoutReplacingValidators'),
        'telemetry': ('TestClosedBatchRejectsPrivateFieldsAndUnboundedEvidence',),
        'deviceprovisioning': ('TestConfigurationWorkerRuntimeOwnerOnlyFileAndSigningKeyMatch',
                               'TestConfigurationWorkerRuntimeRejectsWrongRoleAndCancellationBeforeAdminDiscovery'),
    },
    'postgres': {
        'invitation': ('TestSQLClaimSeatQuotaKeySubstitutionAndStatusBoundaries',
                       'TestSQLInvitationRuntimeConfigClosedTrustAndOrigins',
                       'TestSQLSignerIndependentlyVerifiesReceiptsAndFinalRevocation'),
        'deviceprovisioning': ('TestSQLAdaptivePublisherWaitsForSourceLockAndCannotPublishAfterConcurrentRevoke',
                               'TestSupportArchiveDownloadRequiresExactDeviceGrantAndFreshMFA',
                               'TestSupportArchiveDownloadRejectsRevokedRegrantedDeviceAndEpoch',
                               'TestHistoricalConfigurationRestorePreservesDraftReplayAndFencesOldWriter'),
    },
}


def verify(lines, stage):
    required = {(PREFIX + pkg, test) for pkg, tests in STAGES[stage].items() for test in tests}
    packages = {p for p, _ in required}
    runs, passes, complete = set(), set(), set()
    for line in lines:
        if not line.lstrip().startswith('{'):
            continue  # PostgreSQL fixture setup messages
        try:
            event = json.loads(line)
        except ValueError:
            raise ValueError('invalid Go test event') from None
        pkg, test, action = event.get('Package'), event.get('Test'), event.get('Action')
        if pkg not in packages or action == 'output':
            continue
        if pkg in complete or action in ('fail', 'build-fail'):
            raise ValueError('failed package or event after package completion')
        if not test:
            if action == 'pass':
                complete.add(pkg)
            continue
        key = (pkg, test.split('/')[0])
        if key not in required:
            continue
        if action == 'skip':
            raise ValueError('required test or subtest skipped')
        if test != key[1]:
            continue
        if action == 'run':
            if key in runs:
                raise ValueError('repeated run')
            runs.add(key)
        elif action == 'pass':
            if key not in runs or key in passes:
                raise ValueError('unmatched pass')
            passes.add(key)
    if passes != required or complete != packages:
        raise ValueError('required trust boundary results missing')
    return len(passes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('stage', choices=STAGES)
    parser.add_argument('log', type=Path)
    args = parser.parse_args()
    with args.log.open(encoding='utf-8') as source:
        print('Trust boundary checks passed', args.stage, verify(source, args.stage))

"""Require package-bound actual managed adaptive outcomes from full CI suites."""
import argparse
import json
from pathlib import Path

REQUIRED = {'core': {'TestAdaptiveCompilerEmitsRealOwnedClosedWireAndResolvesSharedSourcesOnce': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveCompilerSamePublicCandidateCanServeTwoMatchingExitClasses': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveCompilerKeepsAllNormalizedProtocolTLSAndTransportRequirements': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveCompilerRejectsMissingCrossBoundUnsupportedAndConflictingChecks': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveCompilerRejectsNativeInvalidProfilesAndPreservesOwnedCancellation': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveCompilerRetains500CandidatesAndRejectsWireAndWholeEngineOverflow': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveGraphKeepsOwnedPrefixesHopNodeAndNetBirdUnderlayBoundaries': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveIssuedVerifierAcceptsActualCompilerAndAllFiveHundredBindings': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveIssuedVerifierRejectsClosedWireAndUnsafeProfileForgeries': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveIssuedVerifierFencesActualGroupsChecksAndDependencies': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveIssuedVerifierEnforcesIndependentByteAndParserLimits': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptivePlanOwns500BindingsWithoutWideningOrdinaryJSONLimits': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptivePlanRequiresCanonicalBase64AndExactBoundedBindingJSON': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptivePlanRequiresClosedMetadataExactGroupMappingAndStaticTagIsolation': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveDraftLayersRemainClosedAndRequireManagedCheckBindings': 'github.com/nd4y/syn443-control-plane/internal/configuration', 'TestAdaptiveSelectionBoundsKeepOrdinary64AndUnion532Distinct': 'github.com/nd4y/syn443-control-plane/internal/catalog', 'TestAdaptiveSelectionRetainsSourceIdentityModeExpiryAndDuplicateFences': 'github.com/nd4y/syn443-control-plane/internal/catalog', 'TestAdaptiveNetworkReferenceUnionOwnsSortsAndDeduplicates500Plus32': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'TestAdaptiveNetworkRequiresActualPrimitiveDecisionKeyAndProbeAvailability': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'TestLayerPublisherDependencyFingerprintBindsAlgorithmWithEqualEngineBytes': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'TestPreparedAdaptiveConfigurationUsesActualCompilerAndPreservesDeviceKeyAndLease': 'github.com/nd4y/syn443-control-plane/internal/enrollment', 'TestPreparedAdaptiveConfigurationCannotBypassIndependentWireAndSourceFences': 'github.com/nd4y/syn443-control-plane/internal/enrollment', 'TestPreparedAdaptiveConfigurationNeedsNegotiationAndCannotBecomeSharedGrant': 'github.com/nd4y/syn443-control-plane/internal/enrollment', 'TestAdaptivePolicyBindsActualCompilerAlgorithmCapabilityAndDeviceKey': 'github.com/nd4y/syn443-control-plane/internal/policy', 'TestAdaptivePolicyRequiresExactEnvelopeCapabilitySchemaAndConfigureScope': 'github.com/nd4y/syn443-control-plane/internal/policy', 'TestPublicCandidateSeparatesDeclaredExitFromGroupIntent': 'github.com/nd4y/syn443-control-plane/internal/routegraph'}, 'postgres': {'TestSQLAdaptiveAuthoritySignsActualDeviceWithIndependentAvailabilityAndBothFences': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'TestSQLAdaptiveAuthoritySelectsTheEntire500Plus32UnionWithoutFallback': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'TestSQLAdaptiveAuthorityRejectsDowngradesForeignKeysAndLateSourceChanges': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'TestSQLAdaptivePublisherWaitsForSourceLockAndCannotPublishAfterConcurrentRevoke': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'TestSQLAdaptiveLayerPreviewPublishAndRefreshBindTheRealAlgorithmAndDevice': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'}, 'catalog': {'TestSQLAdaptiveSelectionOwns500Plus32AndPreservesOrdinaryLimit': 'github.com/nd4y/syn443-control-plane/internal/catalog', 'TestSQLAdaptiveSelectionRepeatsSharesModeExpiryAndRevocationAtFinalFence': 'github.com/nd4y/syn443-control-plane/internal/catalog'}}


REQUIRED['core']['TestConfigurationAdminVerifierPinsIndependentTLSIssuer'] = 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'
REQUIRED['postgres']['TestConfigurationPublisherCrossRealmAdminPreservesDeviceIdentity'] = 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'


# Independent administrative bootstrap worker keeps ordinary renewal separate.
REQUIRED['core'].update({'TestConfigurationWorkerLoopUsesOnlyBoundedDatabaseClockAndSerialTicks': 'github.com/nd4y/syn443-control-plane/cmd/configuration-worker', 'TestConfigurationWorkerClockAndPublicationFailuresStayFiniteAndNeverFallBack': 'github.com/nd4y/syn443-control-plane/cmd/configuration-worker', 'TestConfigurationWorkerLoopCancellationJoinsActualStepAndWait': 'github.com/nd4y/syn443-control-plane/cmd/configuration-worker', 'TestConfigurationWorkerCLIReadsNoEnrollmentOrFallbackInputs': 'github.com/nd4y/syn443-control-plane/cmd/configuration-worker', 'TestConfigurationWorkerRuntimeClosedKeysAndExistingDSNGuards': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'TestConfigurationWorkerRuntimeOwnerOnlyFileAndSigningKeyMatch': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'TestConfigurationWorkerRuntimeRejectsWrongRoleAndCancellationBeforeAdminDiscovery': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'TestConfigurationWorkerRuntimeUsesLayerOnlyStoreAndPinnedAdminTLSProvider': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'})
REQUIRED['postgres'].update({'TestConfigurationWorkerPostgresActualQueueAndUnassignedRenewalRemainIndependent': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning', 'TestConfigurationWorkerPostgresOriginalReceiptsRequireLiveSourceACLAndMFA': 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'})


for name in (
    'TestConfigurationWorkerClockPreservesSubsecondWallAndRapidPreviewOrdering',
    'TestConfigurationWorkerClockAnchorsFutureFloorAndContinuesAcrossWallAndDBRollback',
    'TestConfigurationWorkerClockNegativeElapsedSealsAndCancelledDBNowDoesNotUpdate',
):
    REQUIRED['core'][name] = 'github.com/nd4y/syn443-control-plane/internal/deviceprovisioning'


DNS_BASE = 'TestAdaptiveDNSRejectsManagedBootstrapAcrossRoutesAndIssue'
DNS_SPLIT = 'TestAdaptiveDNSChecksSeparateXHTTPDownload'
DNS_CASES = [DNS_BASE, DNS_SPLIT]
for kind in ('selected_https', 'unused_named_tcp', 'selected_udp'):
    DNS_CASES.append(f'{DNS_BASE}/{kind}')
    for target in ('adaptive-foreign', 'behind', 'alias', 'mixed', 'outer'):
        DNS_CASES.append(f'{DNS_BASE}/{kind}/{target}')
for path in ('independent', 'download_only', 'upload_only'):
    DNS_CASES.append(f'{DNS_SPLIT}/{path}')
for name in (*DNS_CASES, 'TestAdaptiveCompilerRejectsExplicitIPv6RoutesThroughReachableSOCKS4Exit'):
    REQUIRED['core'][name] = 'github.com/nd4y/syn443-control-plane/internal/configuration'


# A DNS declaration can reach a mesh peer through a chain alias. Require
# both the source and the actual issuance path, including every negative.
MESH_NUMERIC = 'TestMeshDNSNumericResolverSelectorCoverage'
MESH_PREPARED = 'TestPreparedStaticMeshDNSFollowsNumericResolverSelectors'
MESH_ADAPTIVE = 'TestAdaptiveIssuedMeshDNSNumericSelector'
MESH_RESOLVER_PATHS = 'TestStaticMeshDNSResolverPaths'
MESH_GROUP_BOUNDS = 'TestStaticMeshDNSGroupAndTagBounds'
MESH_OWNER_INTEGRITY = 'TestPreparedStaticMeshDNSOwnerIntegrity'
for root, package, paths in (
    (MESH_NUMERIC, 'configuration', (
            'alias_all_types',
            'alias_A_only',
            'alias_A_private_final',
            'nested_all_mesh',
            'nested_A_AAAA_only',
            'nested_private_final',
            'nested_public_HTTPS_first',
            'alias_system_bootstrap',
            'mixed_direct_mesh_default',
            'nested_mixed_exit_default',
            'mixed_A_private_final',
    )),
    (MESH_PREPARED, 'enrollment', (
            'physical_A_only',
            'alias_all_types',
            'alias_A_only',
            'pool_A_only',
            'pool_A_with_private_final',
            'pool_private_first',
            'pool_public_HTTPS_first',
            'mixed_all_types',
            'nested_mixed_all_types',
            'named_private_pool',
            'named_private_final',
            'named_mixed_final',
            'native_exact_peer',
            'native_alias',
            'native_private_pool',
    )),
    (MESH_ADAPTIVE, 'configuration', ()),
    (MESH_RESOLVER_PATHS, 'configuration', (
            'physical',
            'wrapped_public',
            'wrapped_private',
            'wrapped_mixed_public',
            'wrapped_mixed_private',
            'outer_public',
            'pool_public',
            'pool_private',
            'separate_exit',
            'wrapped_dns_only',
            'nested_dns_only',
            'pool_dns_only',
            'mixed_dns_only',
            'separate_dns_only',
    )),
    (MESH_GROUP_BOUNDS, 'configuration', (
            'urltest',
            'urltest_duplicate',
            'urltest_default',
            'selector_empty_default',
            'selector_null_default',
            'selector_detour',
            'direct_non_text_detour',
            'max_tag_bytes',
            'excess_tag_bytes',
    )),
    (MESH_OWNER_INTEGRITY, 'enrollment', (
            'pool',
            'alias_no_default',
            'alias_duplicate',
            'alias_foreign_default',
            'alias_case_first',
            'alias_case_last',
            'unrelated_tag',
            'unrelated_blank',
            'unrelated_go_space',
            'unrelated_jvm_space',
            'unrelated_mixed_space',
            'physical_dns_only',
            'wrapped_private',
            'wrapped_public',
            'wrapped_case',
    )),
):
    for name in (root, *(root + '/' + child for child in paths)):
        REQUIRED['core'][name] = 'github.com/nd4y/syn443-control-plane/internal/' + package


def verify(lines, stage):
    assert stage in REQUIRED, 'Unknown evidence stage'
    required = REQUIRED[stage]
    states = {name: [] for name in required}
    packages = {package: [] for package in required.values()}
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line)
        assert isinstance(row, dict), 'Invalid test record'
        action, name, package = row.get('Action'), row.get('Test'), row.get('Package')
        assert isinstance(action, str) and isinstance(package, str), 'Unbound test record'
        assert name is None or isinstance(name, str), 'Invalid test identity'
        if name in required:
            assert package == required[name], 'Substituted test package'
        if package not in packages:
            continue
        assert action not in ('fail', 'skip'), 'Failed or skipped adaptive package outcome'
        if name in states and action in ('run', 'pass'):
            states[name].append(action)
        elif not name and action == 'pass':
            packages[package].append(action)
    assert all(state == ['run', 'pass'] for state in states.values()), 'Missing, repeated or out-of-order adaptive outcome'
    assert all(state == ['pass'] for state in packages.values()), 'Missing or repeated successful package completion'
    return len(states)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', type=Path)
    parser.add_argument('--stage', required=True, choices=tuple(REQUIRED))
    args = parser.parse_args()
    print(f'{verify(args.path.read_text().splitlines(), args.stage)} required adaptive runtime {args.stage} cases passed')

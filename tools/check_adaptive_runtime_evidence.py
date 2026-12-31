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
MESH_RESOLVER_WIRE = 'TestPreparedStaticMeshDNSResolverWire'
MESH_DNS_PREVIEW = 'TestGroupReviewMeshDNSPaths'
MESH_DNS_RECIPIENT = 'TestGroupReviewNumericMeshResolverPerRecipient'
PORTABLE_NETWORK_CONTRACT = 'TestNetworkPlanOpenAPIReferencePlans'
for root, package, paths in (
    (PORTABLE_NETWORK_CONTRACT, 'configuration', (
            'raw_invited',
            'normalized_invited',
            'raw_personal',
            'normalized_personal',
            'restricted',
            'restricted_without_detection',
            'restricted_without_adaptive',
            'home_mode',
            'home_mode_without_proof',
            'home_proof_without_adaptive',
            'empty_modes_with_ttl',
            'invalid_cellular_path',
            'invalid_pin',
            'netbird_without_tag',
            'netbird_without_overlay_id',
            'netbird_without_mode',
            'direct_with_detour',
            'vless',
            'vless_without_detour',
            'netbird_dns_without_outbound',
            'netbird_dns_with_address',
            'netbird_dns_with_port',
            'tls_without_port',
            'ip_route_without_match',
            'https_204_without_port_or_expected',
            'tcp_banner',
            'tcp_banner_without_expected',
            'unknown_plan_field',
            'unknown_netbird_field',
            'unknown_dns_field',
            'resolver_udp',
            'resolver_udp_invalid',
            'resolver_tcp',
            'resolver_tcp_invalid',
            'resolver_tls',
            'resolver_tls_invalid',
            'resolver_quic',
            'resolver_quic_invalid',
            'resolver_https',
            'resolver_https_invalid',
            'resolver_h3',
            'resolver_h3_invalid',
            'query_only',
            'query_empty',
            'query_blank_suffix',
            'dns_system',
            'dns_direct',
            'dns_internal',
            'dns_local',
            'dns_url_address',
            'dns_uppercase',
            'dns_numeric_name',
            'route_empty',
            'route_unconditional',
            'match_blank',
            'match_repeat',
            'match_upper',
            'match_ip',
            'match_empty_suffix',
            'match_ip_suffix',
            'match_repeated_suffix',
            'match_long_suffix',
            'match_long_domain',
            'match_too_long_domain',
            'match_too_long_suffix',
            'match_empty_keyword',
            'match_keyword_repeat',
            'match_keyword_upper',
            'match_keywords',
            'match_regex_repeat',
            'match_regex_empty',
            'match_regex',
            'direct_with_empty_detour',
            'direct_with_null_detour',
            'missing_collections',
            'null_collections',
            'null_profiles',
            'null_chains',
            'null_balancers',
            'invalid_collection',
    )),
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
    (MESH_RESOLVER_WIRE, 'enrollment', (
            'udp_alias',
            'udp_final',
            'udp_mixed',
            'udp_ipv6',
            'udp_bootstrap',
            'udp_physical_ipv6',
            'udp_unexpected_tls',
            'tcp_alias',
            'tcp_final',
            'tcp_mixed',
            'tcp_ipv6',
            'tcp_bootstrap',
            'tcp_physical_ipv6',
            'tcp_unexpected_tls',
            'tls_alias',
            'tls_final',
            'tls_mixed',
            'tls_ipv6',
            'tls_bootstrap',
            'tls_physical_ipv6',
            'tls_insecure',
            'tls_disabled',
            'tls_certificate',
            'tls_certificate_path',
            'tls_disable_sni',
            'tls_missing_tls',
            'https_alias',
            'https_final',
            'https_mixed',
            'https_ipv6',
            'https_bootstrap',
            'https_physical_ipv6',
            'https_insecure',
            'https_disabled',
            'https_certificate',
            'https_certificate_path',
            'https_disable_sni',
            'https_missing_tls',
            'https_missing_path',
            'https_query_path',
            'quic_alias',
            'quic_final',
            'quic_mixed',
            'quic_ipv6',
            'quic_bootstrap',
            'quic_physical_ipv6',
            'quic_insecure',
            'quic_disabled',
            'quic_certificate',
            'quic_certificate_path',
            'quic_disable_sni',
            'quic_missing_tls',
            'h3_alias',
            'h3_final',
            'h3_mixed',
            'h3_ipv6',
            'h3_bootstrap',
            'h3_physical_ipv6',
            'h3_insecure',
            'h3_disabled',
            'h3_certificate',
            'h3_certificate_path',
            'h3_disable_sni',
            'h3_missing_tls',
            'h3_missing_path',
            'h3_query_path',
    )),
    (MESH_DNS_PREVIEW, 'configuration', (
            'tcp',
            'udp',
            'tls',
            'https',
            'quic',
            'h3',
            'sdk_tag',
            'single_hop',
            'intermediate',
            'cycle',
            'cycle_with_exit',
            'physical',
            'explicit_direct',
            'unknown',
            'builtin',
            'absent',
    )),
    (MESH_DNS_RECIPIENT, 'chatweb', ()),
    ('TestGroupReviewInternalRoutes', 'configuration', (
            'adaptive_internal',
            'adaptive_public',
            'selector_internal',
            'misleading_name',
            'personal_mesh',
            'group_override',
            'device_override',
            'removed_failover',
            'internal_only',
            'opt_out',
            'legacy',
            'legacy_literals',
            'wrong_hash',
            'changed_recipient',
    )),
    ('TestGroupReviewInternalRoutesPerRecipient', 'chatweb', ()),
    ('TestPrivateProbeTargets', 'configuration', (
        'empty', 'activation_https', 'activation_banner', 'activation_path_only',
        'activation_expected_only', 'route_tcp', 'route_ssh', 'route_tls',
        'route_https_204', 'route_exit_ip', 'route_exit_country', 'route_status',
        'route_body', 'route_expected_ip_only', 'route_path_only', 'route_later_check',
        'route_padded_ipv4', 'route_numeric_domain', 'route_profile_stage', 'route_profile_path_only',
        'urltest_mapped', 'urltest_path_only', 'urltest_nonprivate', 'other_categories',
    )),
    ('TestGroupReviewPrivateProbeTargetsPerDevice', 'configuration', ()),
    ('TestGroupReviewProbeTargetsPerRecipient', 'chatweb', ()),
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

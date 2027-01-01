import unittest
from check_adaptive_runtime_evidence import REQUIRED, verify
import json

class AdaptiveEvidenceTest(unittest.TestCase):
    def rows(self,stage):
        rows=[]
        for name,package in REQUIRED[stage].items():
            rows += [dict(Action=a,Package=package,Test=name)for a in ('run','pass')]
        rows += [dict(Action='pass',Package=p)for p in set(REQUIRED[stage].values())]
        return rows
    def check(self,rows,stage):return verify([json.dumps(r)for r in rows],stage)
    def test_all_stages_require_every_actual_package_bound_outcome(self):
        for stage in REQUIRED:self.assertEqual(len(REQUIRED[stage]),self.check(self.rows(stage),stage))
    def test_missing_skipped_duplicate_or_foreign_cases_cannot_be_green(self):
        for stage in REQUIRED:
            original=self.rows(stage)
            for rows in (original[1:],original+[original[0]],
                [dict(r,Action='skip')if i==1 else r for i,r in enumerate(original)],
                [dict(r,Package='foreign/package')if i==0 else r for i,r in enumerate(original)]):
                with self.assertRaises(AssertionError):self.check(rows,stage)
    def test_private_probe_targets_require_each_leaf_and_the_authorized_response(self):
        names = {name for name in REQUIRED['core'] if name.startswith((
            'TestPrivateProbeTargets', 'TestGroupReviewPrivateProbeTargetsPerDevice',
            'TestGroupReviewProbeTargetsPerRecipient',
        ))}
        self.assertEqual(len(names), 27)
        rows = self.rows('core')
        for name in sorted(names):
            with self.subTest(case=name):
                pkg = 'chatweb' if name == 'TestGroupReviewProbeTargetsPerRecipient' else 'configuration'
                self.assertEqual(REQUIRED['core'][name], 'github.com/nd4y/syn443-control-plane/internal/' + pkg)
                for invalid in (
                    [row for row in rows if row.get('Test') != name],
                    [dict(row, Package='wrong/package') if row.get('Test') == name else row for row in rows],
                ):
                    with self.assertRaises(AssertionError):
                        self.check(invalid, 'core')
    def test_dns_checks_require_every_path_and_an_independent_positive_control(self):
        names = {name for name in REQUIRED['core'] if name.startswith('TestAdaptiveDNS')}
        self.assertEqual(len(names), 23)
        rows = self.rows('core')
        for name in sorted(names):
            with self.subTest(case=name):
                missing = [row for row in rows if row.get('Test') != name]
                wrong = [dict(row, Package='wrong/package') if row.get('Test') == name else row for row in rows]
                for invalid in (missing, wrong):
                    with self.assertRaises(AssertionError):
                        self.check(invalid, 'core')
    def test_full_portable_network_contract_needs_complete_schema_and_compiler_pairs(self):
        names = {name for name in REQUIRED['core'] if name.startswith('TestNetworkPlanOpenAPIReferencePlans')}
        self.assertEqual(len(names), 81)
        rows = self.rows('core')
        for name in sorted(names):
            with self.subTest(case=name):
                self.assertEqual(REQUIRED['core'][name], 'github.com/nd4y/syn443-control-plane/internal/configuration')
                for invalid in (
                    [row for row in rows if row.get('Test') != name],
                    [dict(row, Package='wrong/package') if row.get('Test') == name else row for row in rows],
                ):
                    with self.assertRaises(AssertionError):
                        self.check(invalid, 'core')
    def test_private_route_review_is_bound_to_each_recipient_and_the_right_package(self):
        names = {name for name in REQUIRED['core'] if name.startswith('TestGroupReviewInternalRoutes')}
        self.assertEqual(len(names), 16)
        rows = self.rows('core')
        for name in sorted(names):
            with self.subTest(case=name):
                pkg = 'chatweb' if name == 'TestGroupReviewInternalRoutesPerRecipient' else 'configuration'
                self.assertEqual(REQUIRED['core'][name], 'github.com/nd4y/syn443-control-plane/internal/' + pkg)
                with self.assertRaises(AssertionError):
                    self.check([row for row in rows if row.get('Test') != name], 'core')
                with self.assertRaises(AssertionError):
                    self.check([dict(row, Package='wrong/package') if row.get('Test') == name else row for row in rows], 'core')
    def test_numeric_mesh_resolvers_require_compilation_and_issuance(self):
        names = {name for name in REQUIRED['core'] if name.startswith((
            'TestMeshDNSNumericResolverSelectorCoverage',
            'TestPreparedStaticMeshDNSFollowsNumericResolverSelectors',
            'TestAdaptiveIssuedMeshDNSNumericSelector',
            'TestStaticMeshDNSResolverPaths',
            'TestStaticMeshDNSGroupAndTagBounds',
            'TestPreparedStaticMeshDNSOwnerIntegrity',
            'TestPreparedStaticMeshDNSResolverWire',
            'TestGroupReviewMeshDNSPaths',
            'TestGroupReviewNumericMeshResolverPerRecipient',
        ))}
        self.assertEqual(len(names), 155)
        rows = self.rows('core')
        for name in sorted(names):
            with self.subTest(case=name):
                package = REQUIRED['core'][name]
                expected = 'enrollment' if name.startswith('TestPrepared') else 'configuration'
                if name == 'TestGroupReviewNumericMeshResolverPerRecipient':
                    expected = 'chatweb'
                self.assertEqual(package, 'github.com/nd4y/syn443-control-plane/internal/' + expected)
                other = 'configuration' if expected == 'enrollment' else 'enrollment'
                wrong = package.rsplit('/', 1)[0] + '/' + other
                for invalid in (
                    [row for row in rows if row.get('Test') != name],
                    [dict(row, Package=wrong) if row.get('Test') == name else row for row in rows],
                ):
                    with self.assertRaises(AssertionError):
                        self.check(invalid, 'core')
    def test_package_failure_or_missing_completion_cannot_be_green(self):
        for stage in REQUIRED:
            rows=self.rows(stage)
            for bad in (rows[:-1],rows+[dict(Action='fail',Package=next(iter(REQUIRED[stage].values())))]):
                with self.assertRaises(AssertionError):self.check(bad,stage)

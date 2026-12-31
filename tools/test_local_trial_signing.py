import json
from pathlib import Path
import tempfile
import unittest

from check_local_trial_admission import (
    CONTROL_BINDINGS, CONTROL_ENTRY, CONTROL_MAIN, ENROLLMENT_MAIN, PROTOCOL_DISPATCH, PROTOCOL_OWNER,
    PROTOCOL_REPLY, STARTUP_BINDINGS, STARTUP_BLOCKS, STARTUP_ENTRY,
)
from check_local_trial_signing import COVERAGE, FACTORY_BINDINGS, FACTORY_ENTRY, OWNER_DDL, OWNER_ENTRY, PREFIX, PREPARATION, PREPARATION_COMMAND, READER_BINDINGS, READER_ENTRY, REQUIRED, verify, verify_coverage, verify_read_wiring, verify_source


def rows(stage):
    out = []
    packages = {}
    for path, names in REQUIRED[stage].items():
        package = PREFIX + str(Path(path).parent).replace('\\', '/')
        packages.setdefault(package, []).extend(sorted(names))
    for package, names in packages.items():
        out += [dict(Package=package, Test=name, Action=action) for name in sorted(names) for action in ('run', 'pass')]
        out.append(dict(Package=package, Action='pass'))
    return out


class TrialSigningEvidenceTest(unittest.TestCase):
    def check(self, value, stage):
        return verify((json.dumps(row) for row in value), stage)

    def test_each_exact_stage_and_every_missing_or_duplicate_outcome(self):
        for stage in REQUIRED:
            source = rows(stage)
            self.assertEqual(sum(map(len, REQUIRED[stage].values())), self.check(source, stage))
            for i in range(len(source)):
                with self.assertRaises(AssertionError):
                    self.check(source[:i] + source[i + 1:], stage)
            for altered in (source + source[-1:], source[:2] + source, source[1:2] + source[:1] + source[2:]):
                with self.assertRaises(AssertionError):
                    self.check(altered, stage)

    def test_one_package_pass_cannot_replace_any_source_inventory(self):
        for stage in REQUIRED:
            expected = {path: names for path, names in REQUIRED[stage].items() if '/deviceprovisioning/' in path}
            self.assertEqual({'ordinary': 7, 'postgres': 9}[stage], len(expected))
            for omitted in expected.values():
                source = [row for row in rows(stage) if row.get('Test') not in omitted]
                with self.assertRaises(AssertionError):
                    self.check(source, stage)

    def test_foreign_renamed_failed_skipped_or_unbound_reports(self):
        for stage in REQUIRED:
            source = rows(stage)
            for field, value in (('Package', 'foreign'), ('Test', 'TestRenamed'), ('Action', 'fail'), ('Action', 'skip')):
                bad = [dict(row) for row in source]
                bad[0][field] = value
                with self.assertRaises(AssertionError):
                    self.check(bad, stage)
            for action in ('fail', 'skip', 'error'):
                with self.assertRaises(AssertionError):
                    self.check(source + [dict(Action=action, Package=source[0]['Package'], Test='TestOtherGuard')], stage)
            with self.assertRaises(AssertionError):
                self.check(source + [dict(Action='output')], stage)
        with self.assertRaises(AssertionError):
            verify(['{"Action":"pass","Action":"fail","Package":"x"}'], 'ordinary')
        with self.assertRaises(AssertionError):
            self.check(rows('ordinary'), 'missing')

    def test_both_crypto_files_have_nonempty_ninety_percent_coverage(self):
        good = 'mode: atomic\n' + ''.join(f'{name}:1.1,2.1 90 1\n{name}:3.1,4.1 10 0\n' for name in sorted(COVERAGE))
        verify_coverage(good)
        for bad in ('mode: atomic\n', good.replace('90 1', '89 1', 1), good + good.splitlines()[1] + '\n', good.replace('mode: atomic', 'unknown'), good + 'malformed\n'):
            with self.assertRaises(AssertionError):
                verify_coverage(bad)

    def copy_sources(self, target):
        root = Path(__file__).resolve().parent.parent
        paths = list(PREPARATION) + [path for group in REQUIRED.values() for path in group]
        paths += ['.github/workflows/ci.yml', OWNER_ENTRY, READER_ENTRY, FACTORY_ENTRY, PREPARATION_COMMAND, *STARTUP_BLOCKS, 'tools/test_invitations.sh']
        for name in paths:
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((root / name).read_bytes())

    def test_delivery_reader_needs_both_roles_and_its_private_listener(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            path = target / 'cmd/local-trial-reader/main.go'
            original = path.read_text(encoding='utf-8')
            verify_source(target)
            for before, after in (
                ('readerTrust(admissionRoots, in)', 'true'),
                ('LocalTrialPublisherPreflight(ctx, in.Store.DB, "reader")', 'LocalTrialPublisherPreflight(ctx, in.Store.DB, "policy")'),
                ('!audit', 'false'),
                ('layers.DB, in.Epoch, admissionRoots', 'in.Store.DB, in.Epoch, admissionRoots'),
                ('cc.LayerStore(ctx, control.DB, false)', 'cc.LayerStore(ctx, db.DB, false)'),
                ('NewLocalTrialRouter(control, open)', 'NewLocalTrialRouter(control, nil)'),
                ('NewLocalTrialDeliveryServer(router, clock, roots, cert, clientPin)', 'NewLocalTrialDeliveryServer(router, clock, roots, cert)'),
                ('ServePrivate(ctx, i.Listen, server, listen)', 'ServePrivate(ctx, i.Listen, other, listen)'),
            ):
                self.assertEqual(1, original.count(before), before)
                path.write_text(original.replace(before, after), encoding='utf-8')
                with self.subTest(binding=before), self.assertRaises(AssertionError):
                    verify_source(target)
            for extra in ('var extra = newReaderServer', 'var extra = deviceprovisioning.NewLocalTrialReaderFactory',
                          'var extra = deviceprovisioning.NewLocalTrialDeliveryServer', 'func init() {}'):
                path.write_text(original + '\n' + extra + '\n', encoding='utf-8')
                with self.subTest(extra=extra), self.assertRaises(AssertionError):
                    verify_source(target)
            path.write_text(original, encoding='utf-8')
            second = target / 'cmd/local-trial-reader/other.go'
            second.write_text('package main\nvar extra = newReaderServer\n', encoding='utf-8')
            with self.assertRaises(AssertionError):
                verify_source(target)

    def test_owner_requires_exact_preflight_role_key_and_private_listener(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            path = target / PREPARATION_COMMAND
            original = path.read_text(encoding='utf-8')
            verify_source(target)
            for before, after in (
                ('LocalTrialPublisherPreflight(ctx, in.Store.DB, role)', 'nil'),
                ('case "config":', 'case "reader":'),
                ('NewLocalTrialConfigPreparation(sign)', 'NewLocalTrialConfigPreparation(other)'),
                ('NewLocalTrialPolicyIssuerFactory(ctx, in, kid, key)', 'NewLocalTrialPolicyIssuerFactory(ctx, in, kid, alternate)'),
                ('NewLocalTrialPreparationServer(stage, clock, roots, cert, clientPin)', 'NewLocalTrialPreparationServer(stage, clock, roots, cert)'),
                ('ServePrivate(ctx, i.Listen, server, listen)', 'ServePrivate(ctx, alternate, server, listen)'),
            ):
                changed = original.replace(before, after)
                self.assertNotEqual(changed, original)
                path.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target)
            for ref in ('newOwnerServer', 'NewLocalTrialConfigSignerFactory',
                        'NewLocalTrialPolicyIssuerFactory', 'NewLocalTrialPreparationServer'):
                path.write_text(original + f'\nvar extra = {ref}\n', encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target)
            path.write_text(original, encoding='utf-8')
            (target / 'other.go').write_text(original, encoding='utf-8')
            with self.assertRaises(AssertionError):
                verify_source(target)

    def test_source_inventory_and_no_installation_cannot_silently_change(self):
        verify_source(Path(__file__).resolve().parent.parent)
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            verify_source(target)
            for group in REQUIRED.values():
                for name, methods in group.items():
                    path = target / name; original = path.read_text(encoding='utf-8')
                    path.write_text(original.replace(sorted(methods)[0], 'TestRenamed'), encoding='utf-8')
                    with self.assertRaises(AssertionError):
                        verify_source(target)
                    path.write_text(original, encoding='utf-8')
            injected = target / 'internal/unsafe.go'
            for name in ('NewLocalTrialConfigSigner', 'NewLocalTrialPolicyIssuer', 'NewProjectedLocalTrialConfigSigner', 'NewLocalTrialPolicyReader'):
                injected.write_text('package unsafe\nfunc install(){'+name+'()}\n', encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target)

    def test_policy_custody_constructor_is_confined_to_its_owner_and_tests(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            package = target / 'internal/deviceprovisioning'
            (package / 'local_trial_policy_custody.go').write_text(
                'package deviceprovisioning\nfunc NewLocalTrialPolicyCustody() {}\n', encoding='utf-8')
            (package / 'caller_test.go').write_text(
                'package deviceprovisioning\nfunc fixture() { NewLocalTrialPolicyCustody() }\n', encoding='utf-8')
            verify_source(target)
            for path in (package / 'local_trial_policy.go', package / 'local_trial_signing.go',
                         package / 'local_trial_policy_reader.go', package / 'other.go',
                         target / 'cmd/other/local_trial_policy_custody.go', target / 'tools/other.go',
                         target / 'main.go'):
                with self.subTest(path=path.relative_to(target)):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text('package other\nvar install = deviceprovisioning.NewLocalTrialPolicyCustody\n',
                                    encoding='utf-8')
                    with self.assertRaisesRegex(AssertionError, 'Trial policy custody unexpectedly installed'):
                        verify_source(target)
                    path.unlink()

    def test_reader_edge_does_not_authorize_http_installation(self):
        reader = Path(__file__).resolve().parent.parent / READER_ENTRY
        content = reader.read_text(encoding='utf-8')
        verify_read_wiring(READER_ENTRY, content)
        edge, = [line for line in READER_BINDINGS if 'NewLocalTrialDelivery' in line]
        for change in (content.replace(edge, ''), content + edge, content.replace(edge, '// ' + edge),
                       content.replace('compiler, custody', 'compiler, other'),
                       content + 'var run = api.InstallLocalTrialDelivery\n',
                       content + 'var construct = NewLocalTrialReview\n',
                       content + 'func start() { api.InstallLocalTrialDelivery(ctx, reader) }\n'):
            with self.assertRaises(AssertionError):
                verify_read_wiring(READER_ENTRY, change)
        with self.assertRaises(AssertionError):
            verify_read_wiring('cmd/other/local_trial_reader.go', content)

    def test_contract_reader_accepts_only_the_atomic_enrollment_startup(self):
        source = (Path(__file__).resolve().parent.parent / STARTUP_ENTRY).read_text(encoding='utf-8')
        verify_read_wiring(STARTUP_ENTRY, source)
        main = (Path(__file__).resolve().parent.parent / ENROLLMENT_MAIN).read_text(encoding='utf-8')
        verify_read_wiring(ENROLLMENT_MAIN, main)
        for changed in (main.replace('enrollment.PrivateFile, time.Now())', 'read, time.Now())'),
                        main.replace('os.Getenv(enrollmentTrialEnvironment)', '"always"'),
                        main + '\nvar extra = loadEnrollmentTrial\n', main + '\nvar extra = newEnrollmentAPIWithLocalTrial\n'):
            with self.assertRaises(AssertionError):
                verify_read_wiring(ENROLLMENT_MAIN, changed)
        for name in ('cmd/other/local_trial_startup.go', 'cmd/enrollment-api/main.go', READER_ENTRY, FACTORY_ENTRY):
            with self.subTest(name=name), self.assertRaises(AssertionError):
                verify_read_wiring(name, source)
        for binding in STARTUP_BINDINGS:
            for changed in (source.replace(binding, ''), source + binding, source.replace(binding, '//' + binding)):
                with self.subTest(binding=binding), self.assertRaises(AssertionError):
                    verify_read_wiring(STARTUP_ENTRY, changed)
        first = STARTUP_BINDINGS[0]
        with self.assertRaisesRegex(AssertionError, 'Trial startup order changed'):
            verify_read_wiring(STARTUP_ENTRY, source.replace(first, '') + first)
        for ref in ('api.InstallLocalTrialBootstrapWitness', 'api.InstallLocalTrialDelivery',
                    'owner.NewLocalTrialDeliveryClient', 'owner.NewLocalTrialDelivery', 'api.InstallLocalTrialReview'):
            with self.subTest(ref=ref), self.assertRaises(AssertionError):
                verify_read_wiring(STARTUP_ENTRY, source + f'\nvar extra = {ref}\n')

    def test_control_contract_checks_the_exact_opt_in_and_no_method_capture(self):
        root = Path(__file__).resolve().parent.parent
        for name in (CONTROL_MAIN, CONTROL_ENTRY):
            source = (root / name).read_text(encoding='utf-8')
            verify_read_wiring(name, source)
            for other in (ENROLLMENT_MAIN, STARTUP_ENTRY, 'cmd/other/local_trial_startup.go', 'internal/misplaced.go'):
                with self.subTest(name=name, other=other), self.assertRaises(AssertionError):
                    verify_read_wiring(other, source)
            for ref in ('loadControlTrial', 'newConfigurationWithLocalTrial', 'owner.NewLocalTrialAdmissionControl',
                        'service.EnableLocalTrialPreflight', 'service.EnableLocalTrialLaunch', 'owner.NewLocalTrialPreparationClients',
                        'service.InstallLocalTrialPreparation', 'service.LocalTrialAdmission', 'service.ControlAction'):
                with self.subTest(name=name, ref=ref), self.assertRaises(AssertionError):
                    verify_read_wiring(name, source + f'\nvar extra = {ref}\n')
            with self.assertRaises(AssertionError):
                verify_read_wiring(name, source + '\napi.Configurations = other\n')
            if name == CONTROL_ENTRY:
                for binding in CONTROL_BINDINGS:
                    for changed in (source.replace(binding, ''), source + binding):
                        with self.subTest(binding=binding), self.assertRaises(AssertionError):
                            verify_read_wiring(name, changed)

    def test_launch_protocol_binds_the_original_control_and_both_stages(self):
        root = Path(__file__).resolve().parent.parent
        for name, changes in (
            (PROTOCOL_OWNER, (
                ('o.control != c', 'false'),
                ('slices.Equal(o.verifiers, verifiers)', 'true'),
                ('d.installed != c.localTrialPreparation', 'false'),
                ('p.owner == c.localTrialPreflight', 'true'),
                ('distinctTrialStages(p.config, p.policy) && *p == d.bound', 'true'),
                ('installed: p, bound: *p', 'installed: p'),
                ('!declaration.matches(c) || ctx.Err() != nil', 'false'),
                ('c.localTrialPreflight = nil\n\tc.localTrialLaunch = nil', 'c.localTrialPreflight = nil'),
                ('TargetKind: "ownDevice"', 'TargetKind: "anyDevice"'),
                ('WitnessVersion: 2', 'WitnessVersion: 1'),
            )),
            (PROTOCOL_DISPATCH, (
                ('localTrialLaunch            *localTrialLaunchDeclaration', 'localTrialLaunch bool'),
                ('c.protocolInformation(ctx, envelope.Payload, authorityUntil,', 'c.protocolInformation(ctx, envelope.Payload, other,'),
            )),
            (PROTOCOL_REPLY, (
                ('string(input.IncludeLocalTrialLaunch) != "true"', 'false'),
                ('|| input.IncludeLocalTrialPreflight != nil ||', '|| false ||'),
                ('input.IncludeLocalTrialLaunch != nil && version == 2', 'version == 2'),
                ('c.localTrialLaunch.matches(c)', 'c.localTrialPreflight.matches(c)'),
                ('result.LocalTrialPreflight = trialProtocolMode("checkOnly")',
                 'result.LocalTrialLaunch = trialProtocolMode("confirmAfterReview")'),
                ('trialProtocolMode("confirmAfterReview")', 'trialProtocolMode("checkOnly")'),
                ('json:"localTrialLaunch,omitempty"', 'json:"localTrialLaunch"'),
            )),
        ):
            source = (root / name).read_text(encoding='utf-8')
            verify_read_wiring(name, source)
            for before, after in changes:
                self.assertEqual(source.count(before), 1, before)
                with self.subTest(name=name, before=before), self.assertRaises(AssertionError):
                    verify_read_wiring(name, source.replace(before, after))

    def test_launch_declaration_has_no_extra_installation_or_reader_effect(self):
        root = Path(__file__).resolve().parent.parent
        for name in (PROTOCOL_OWNER, PROTOCOL_REPLY, PROTOCOL_DISPATCH, CONTROL_ENTRY, STARTUP_ENTRY,
                     'cmd/local-trial-reader/main.go', 'internal/misplaced.go'):
            source = (root / name).read_text(encoding='utf-8') if name != 'internal/misplaced.go' else 'package other\n'
            verify_read_wiring(name, source)
            for extra in ('var apply = service.EnableLocalTrialLaunch', 'service.EnableLocalTrialLaunch(ctx)',
                          'c.localTrialLaunch = other', 'reply.LocalTrialLaunch = proposed',
                          'var declare = trialProtocolMode'):
                with self.subTest(name=name, extra=extra), self.assertRaises(AssertionError):
                    verify_read_wiring(name, source + '\n' + extra + '\n')
            if name in (PROTOCOL_OWNER, PROTOCOL_REPLY):
                for effect in ('PrepareLocalTrial', 'DeliverLocalTrial', 'Issue', 'ExecContext', 'Publish'):
                    with self.subTest(name=name, effect=effect), self.assertRaisesRegex(
                            AssertionError, 'Unexpected trial protocol effect'):
                        verify_read_wiring(name, source + f'\nvar capture = owner.{effect}\n')

    def test_control_startup_never_installs_a_signer_reader_or_listener(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            verify_source(target)
            startup = target / CONTROL_ENTRY
            source = startup.read_text(encoding='utf-8')
            startup.unlink()
            with self.assertRaisesRegex(AssertionError, 'Missing trial Control startup'):
                verify_source(target)
            for ref in ('NewLocalTrialPreparationClients', 'InstallLocalTrialPreparation', 'EnableLocalTrialLaunch',
                        'NewLocalTrialConfigPreparation', 'NewLocalTrialPolicyPreparation',
                        'NewLocalTrialPreparationServer', 'NewLocalTrialDeliveryServer',
                        'NewLocalTrialConfigSignerFactory', 'NewLocalTrialPolicyIssuerFactory',
                        'NewLocalTrialReaderFactory', 'NewLocalTrialDeliveryClient', 'InstallLocalTrialDelivery'):
                startup.write_text(source + f'\nvar extra = owner.{ref}\n', encoding='utf-8')
                with self.subTest(ref=ref), self.assertRaises(AssertionError):
                    verify_source(target)
            startup.write_text(source, encoding='utf-8')
            other = startup.with_name('other.go')
            other.write_text(source, encoding='utf-8')
            with self.assertRaises(AssertionError):
                verify_source(target)

    def test_enrollment_startup_cannot_enable_additional_trial_owners(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            verify_source(target)
            path = target / STARTUP_ENTRY
            source = path.read_text(encoding='utf-8')
            path.unlink()
            with self.assertRaisesRegex(AssertionError, 'Missing trial Enrollment startup'):
                verify_source(target)
            for binding in STARTUP_BINDINGS:
                for changed in (source.replace(binding, ''), source + binding):
                    path.write_text(changed, encoding='utf-8')
                    with self.subTest(binding=binding), self.assertRaises(AssertionError):
                        verify_source(target)
            for name in ('NewLocalTrialConfigSignerFactory', 'NewLocalTrialPolicyIssuerFactory',
                         'NewLocalTrialReaderFactory', 'NewLocalTrialPreparationClients',
                         'NewLocalTrialDeliveryServer', 'NewLocalTrialDeliveryClient', 'InstallLocalTrialDelivery',
                         'InstallLocalTrialBootstrapWitness', 'InstallLocalTrialPreparation', 'NewLocalTrialDelivery'):
                path.write_text(source + f'\nvar extra = owner.{name}\n', encoding='utf-8')
                with self.subTest(name=name), self.assertRaises(AssertionError):
                    verify_source(target)
            path.write_text(source, encoding='utf-8')
            other = path.with_name('other.go')
            other.write_text(source, encoding='utf-8')
            with self.assertRaises(AssertionError):
                verify_source(target)

    def test_explicit_trial_reader_bindings_do_not_authorize_an_installation(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            reader = target / READER_ENTRY
            source = reader.read_text(encoding='utf-8')
            verify_source(target)
            reader.unlink()
            with self.assertRaisesRegex(AssertionError, 'Missing independent trial reader'):
                verify_source(target)
            for fragment in READER_BINDINGS:
                for value in (source.replace(fragment, ''), source + fragment):
                    reader.write_text(value, encoding='utf-8')
                    with self.assertRaisesRegex(AssertionError, 'Expected one exact reader binding'):
                        verify_source(target)
            for value in ('NewLocalTrialPolicyCustody', 'NewLocalTrialPolicyReader',
                          'NewAuthenticatedLocalTrialPolicyAuthority', 'NewSQLLocalTrialPolicyStore',
                          'NewLocalTrialConfigApprover', 'NewLocalTrialDelivery', 'NewLocalTrialPolicyIssuer',
                          'LocalTrialPolicyClockOwnerDefinitions', 'NewLocalTrialReaderFactory',
                          'writer.Issue()', 'writer.Approve()', 'writer.Seal()', 'tx.ExecContext()'):
                reader.write_text(source + '\nvar unexpected = ' + value + '\n', encoding='utf-8')
                with self.subTest(value=value), self.assertRaises(AssertionError):
                    verify_source(target)
            reader.write_text(source, encoding='utf-8')
            (target / 'cmd/test.go').write_text('var start = deviceprovisioning.NewLocalTrialReaderFactory\n',
                                               encoding='utf-8')
            with self.assertRaisesRegex(AssertionError, 'Trial reader factory unexpectedly installed'):
                verify_source(target)

    def test_owner_factories_require_each_exact_ordered_binding_once(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            verify_source(target)
            path = target / FACTORY_ENTRY
            source = path.read_text(encoding='utf-8')
            path.unlink()
            with self.assertRaisesRegex(AssertionError, 'Missing trial owner factories'):
                verify_source(target)
            for binding in FACTORY_BINDINGS:
                for changed in (source.replace(binding, ''), source + binding,
                                source.replace(binding, '//' + binding)):
                    path.write_text(changed, encoding='utf-8')
                    with self.subTest(binding=binding), self.assertRaisesRegex(
                            AssertionError, 'Expected one exact owner binding'):
                        verify_source(target)
            first = FACTORY_BINDINGS[0]
            path.write_text(source.replace(first, '') + first, encoding='utf-8')
            with self.assertRaisesRegex(AssertionError, 'Trial owner binding order changed'):
                verify_source(target)
            for extra in ('writer.Sign()', 'writer.Approve()', 'writer.Issue()', 'func init() {}',
                          'api.InstallLocalTrialDelivery', 'NewLocalTrialDelivery'):
                path.write_text(source + '\n' + extra + '\n', encoding='utf-8')
                with self.subTest(extra=extra), self.assertRaises(AssertionError):
                    verify_source(target)

    def test_owner_calls_and_references_cannot_be_reused_or_installed(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            owner = target / FACTORY_ENTRY
            source = owner.read_text(encoding='utf-8')
            for symbol in ('NewLocalTrialConfigSignerFactory', 'NewLocalTrialPolicyIssuerFactory',
                           'NewAuthenticatedLocalTrialConfigAuthority', 'NewSQLLocalTrialConfigRetention',
                           'NewLocalTrialConfigApprover', 'NewProjectedLocalTrialConfigSigner',
                           'NewAuthenticatedLocalTrialPolicyAuthority', 'NewSQLLocalTrialPolicyStore',
                           'NewLocalTrialPolicyReader', 'NewLocalTrialPolicyCustody', 'NewLocalTrialPolicyIssuer'):
                for path in (owner, owner.with_name('other.go'), target / 'cmd' / owner.name):
                    original = source if path == owner else 'package other\n'
                    prefix = 'deviceprovisioning.' if path.parent.name == 'cmd' else ''
                    for suffix in ('', '()'):
                        path.write_text(original + f'\nvar install = {prefix}{symbol}{suffix}\n', encoding='utf-8')
                        with self.subTest(path=path, symbol=symbol, suffix=suffix), self.assertRaises(AssertionError):
                            verify_source(target)
                    if path == owner:
                        path.write_text(source, encoding='utf-8')
                    else:
                        path.unlink()

    def test_preparation_does_not_enable_signing_or_register_itself(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            for path, declarations in PREPARATION.items():
                source = target / path
                body = source.read_text(encoding="utf-8")
                for binding in declarations:
                    for case in (body.replace(binding, ''), body + '\n' + binding + '\n'):
                        source.write_text(case, encoding="utf-8")
                        with self.assertRaisesRegex(AssertionError, 'Expected one exact preparation declaration'):
                            verify_source(target)
                    source.write_text(body, encoding="utf-8")
            for name in ('InstallLocalTrialPreparation', 'NewLocalTrialConfigPreparation', 'NewLocalTrialPolicyPreparation',
                         'NewLocalTrialPreparationClients', 'NewLocalTrialPreparationServer',
                         'NewLocalTrialDeliveryServer', 'NewLocalTrialDeliveryClient'):
                (target / 'cmd/unreviewed.go').write_text('var start = owner.' + name + '\n', encoding='utf-8')
                with self.assertRaisesRegex(AssertionError, 'Trial preparation unexpectedly installed'):
                    verify_source(target)

    def test_owner_upgrade_is_required_scoped_atomic_and_never_installs_runtime(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            path = target / OWNER_ENTRY
            source = path.read_text(encoding='utf-8')
            verify_source(target)
            for changed in (
                source.replace(OWNER_DDL, ''),
                source + OWNER_DDL,
                source.replace('if command == "upgrade-local-trial-policy" {', 'if true {'),
                source.replace('LocalTrialPolicyClockOwnerDefinitions()...', 'nil...'),
                source.replace('LocalTrialPolicyStoreOwnerDefinitions()', 'nil'),
                source + '\nvar extra = LocalTrialPolicyClockOwnerDefinitions\n',
                source + '\nvar extra = LocalTrialPolicyStoreOwnerDefinitions\n',
                source + '\nvar extra = NewSQLLocalTrialPolicyStore\n',
                source + '\nvar extra = NewLocalTrialPolicyCustody\n',
                source + '\nvar extra = NewLocalTrialPolicyIssuer\n',
            ):
                path.write_text(changed, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target)
            path.write_text(source, encoding='utf-8')
            other = path.with_name('other.go')
            other.write_text(OWNER_DDL, encoding='utf-8')
            with self.assertRaises(AssertionError):
                verify_source(target)
            other.unlink()
            script = target / 'tools/test_invitations.sh'
            contents = script.read_text(encoding='utf-8')
            key = 'LocalTrialPolicyOwnerUpgradeIsAtomicRepeatableAndNarrow'
            for altered in (contents.replace(key, ''), contents + key):
                script.write_text(altered, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target)

    def test_policy_store_installation_and_construction_stay_isolated(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            package = target / 'internal/deviceprovisioning'
            for symbol in ('NewSQLLocalTrialPolicyStore', 'LocalTrialPolicyStoreOwnerDefinitions'):
                reference = f'package deviceprovisioning\nvar install = {symbol}\n'
                (package / 'local_trial_policy_store.go').write_text(reference, encoding='utf-8')
                (package / 'caller_test.go').write_text(reference, encoding='utf-8')
                verify_source(target)
                for other in (package / 'local_trial_policy_custody.go', target / 'cmd/app/local_trial_policy_store.go'):
                    other.parent.mkdir(parents=True, exist_ok=True)
                    other.write_text(reference, encoding='utf-8')
                    with self.assertRaisesRegex(AssertionError, 'Trial policy store unexpectedly installed'):
                        verify_source(target)
                    other.unlink()

    def test_only_the_optional_policy_clock_can_declare_its_owner_installation(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            package = target / 'internal/deviceprovisioning'
            for symbol in ('LocalTrialPolicyClockOwnerDefinitions', 'lockLocalTrialPolicyClockPlan'):
                ref = f'package deviceprovisioning\nvar checkClock = {symbol}\n'
                (package / 'local_trial_policy_clock.go').write_text(ref, encoding='utf-8')
                (package / 'clock_test.go').write_text(ref, encoding='utf-8')
                verify_source(target)
                other = package / 'local_trial_policy_store.go'
                other.write_text(ref, encoding='utf-8')
                with self.assertRaisesRegex(AssertionError, 'Trial policy clock unexpectedly installed'):
                    verify_source(target)
                other.unlink()

    def test_policy_authority_can_verify_but_never_create_a_clock_or_install_itself(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            package = target / 'internal/deviceprovisioning'
            authority = package / 'local_trial_policy_authority.go'
            body = 'package deviceprovisioning\nvar verify = lockLocalTrialPolicyClockPlan\n'
            authority.write_text(body, encoding='utf-8')
            verify_source(target)
            for bad in ('retainLocalTrialClockPlan', 'a.LockExact(ctx)', 's.Open(ctx)', 'LocalTrialPolicyClockOwnerDefinitions'):
                authority.write_text(body + 'var forbidden = ' + bad, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target)
            authority.write_text(body, encoding='utf-8')
            (package / 'startup.go').write_text('var initTrial = NewAuthenticatedLocalTrialPolicyAuthority', encoding='utf-8')
            with self.assertRaisesRegex(AssertionError, 'Trial authority unexpectedly installed'):
                verify_source(target)

    def test_old_and_new_hosted_invocations_are_additive_and_mandatory(self):
        self.assertEqual({'ordinary': 54, 'postgres': 43},
                         {stage: sum(map(len, group.values())) for stage, group in REQUIRED.items()})
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.copy_sources(target)
            path = target / '.github/workflows/ci.yml'; original = path.read_text(encoding='utf-8')
            for marker in ('check_local_trial_signing.py', 'check_local_trial_config.py', 'check_local_trial_contract.py', 'test_local_trial_signing.py'):
                path.write_text(original.replace(marker, 'removed.py', 1), encoding='utf-8')
                with self.assertRaises(AssertionError):
                    verify_source(target)


if __name__ == '__main__':
    unittest.main()

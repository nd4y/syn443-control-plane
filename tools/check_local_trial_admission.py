"""Closed admission evidence and the explicit Enrollment startup boundary."""
import argparse
import json
from pathlib import Path
import re

PREFIX = 'github.com/nd4y/syn443-control-plane/'
REQUIRED = {
    'ordinary': {
        'cmd/control-api/local_trial_startup_test.go': (
            'TestControlLocalTrialStartupDisabledWithoutExplicitFile',
            'TestControlLocalTrialStartupKeepsLiveEpochAndClearsKey',
            'TestControlLocalTrialStartupRequiresExactConfigAndOrigins',
            'TestControlLocalTrialStartupBoundsPrivateFilesAndPaths',
            'TestControlLocalTrialStartupRejectsInvalidPinsAndCredentials',
            'TestControlLocalTrialStartupRejectsUnavailableOrCancelledAuthority',
            'TestControlLocalTrialStartupRequiresBooleanLaunchOptIn',
        ),
        'cmd/enrollment-api/local_trial_startup_test.go': (
            'TestEnrollmentLocalTrialStartupDisabledWithoutExplicitFile',
            'TestEnrollmentLocalTrialStartupKeepsLiveEpochAndClearsKey',
            'TestEnrollmentLocalTrialStartupRequiresExactConfigAndOrigins',
            'TestEnrollmentLocalTrialStartupBoundsPrivateFilesAndPaths',
            'TestEnrollmentLocalTrialStartupRejectsInvalidPinsAndCredentials',
            'TestEnrollmentLocalTrialStartupRejectsUnavailableOrCancelledAuthority',
        ),
        'internal/enrollment/local_trial_bootstrap_witness_test.go': (
            'TestLocalTrialBootstrapWitnessV2SharedCanonicalWire',
        ),
        'internal/localtrial/admission_test.go': (
            'TestLocalTrialAdmissionUsesOneCanonicalReplayClassification',
            'TestLocalTrialAdmissionIntentBindsAdminOriginAndExactReview',
        ),
        'cmd/enrollment-admin/local_trial_admission_owner_install_test.go': (
            'TestLocalTrialAdmissionOwnerCLIRequiresExactExplicitCommand',
        ),
        'internal/deviceprovisioning/local_trial_admission_lineage_test.go': (
            'TestLocalTrialAdmissionOriginalCommitmentBindsExactReceipt',
            'TestLocalTrialAdmissionOriginalCommitmentRejectsUnboundedInput',
            'TestLocalTrialAdmissionProofBindsSealedBytesToOriginalAuthority',
        ),
        'internal/deviceprovisioning/local_trial_admission_metadata_test.go': (
            'TestLocalTrialAdmissionMetadataValidatesClosedCurrentProjection',
            'TestLocalTrialAdmissionMetadataHasNoWireOrFormattingAuthority',
            'TestAuthenticatedLocalTrialAdmissionRequiresExactOriginalProof',
        ),
    },
    'postgres': {
        'cmd/control-api/local_trial_startup_postgres_test.go': (
            'TestControlLocalTrialStartupRequiresExplicitUpgradePostgres',
            'TestControlLocalTrialStartupAdvertisesOnlyInstalledPairPostgres',
            'TestControlLocalTrialStartupRejectsPartialInstallationPostgres',
            'TestControlLocalTrialStartupAdvertisesLaunchOnlyAfterOptInPostgres',
        ),
        'cmd/enrollment-api/local_trial_startup_postgres_test.go': (
            'TestEnrollmentLocalTrialStartupRequiresExplicitUpgradePostgres',
            'TestEnrollmentLocalTrialStartupExposesOnlyAuthenticatedRoutesPostgres',
            'TestEnrollmentLocalTrialStartupDiscardsPartialInstallationPostgres',
            'TestEnrollmentLocalTrialStartupRejectsPrivilegeDriftPostgres',
        ),
        'internal/deviceprovisioning/local_trial_bootstrap_witness_postgres_test.go': (
            'TestLocalTrialBootstrapWitnessJoinsExactDPoPAndFirstRegistryVersion',
            'TestLocalTrialBootstrapWitnessDeniesForeignOrUnsignedInstalledEvidence',
            'TestLocalTrialBootstrapWitnessKeepsV1AndDeniesBackfill',
        ),
        'internal/deviceprovisioning/local_trial_admission_postgres_test.go': (
            'TestLocalTrialAdmissionJoinsRealDeviceAndExactAdminHTTP',
            'TestLocalTrialAdmissionRejectsForeignIntentRecipientAndFreshMFAGaps',
            'TestLocalTrialAdmissionConsumesProofOnlyWithAtomicAudit',
            'TestLocalTrialAdmissionPreservesDefaultAndOrdinaryReplayOwnership',
            'TestLocalTrialAdmissionAmbiguousActionCannotBypassGlobalReplay',
            'TestLocalTrialAdmissionRejectsRevokedRegrantedAndExpiredAuthority',
            'TestLocalTrialAdmissionWithholdsLateCommittedReplyAndRetainsFirst',
            'TestLocalTrialWitnessBoundsConcurrentPendingAndCannotRenewExpiredIdentity',
            'TestLocalTrialWitnessWithholdsPostCommitReplyWithoutWriteDeadline',
            'TestLocalTrialWitnessRollsBackRequiredAuditAndExactDPoP',
            'TestLocalTrialAdmissionExposesOnlyExactRoleCalls',
        ),
        'cmd/enrollment-admin/local_trial_admission_owner_install_postgres_test.go': (
            'TestLocalTrialAdmissionOwnerUpgradeIsAtomicRepeatableAndNarrow',
        ),
        'internal/deviceprovisioning/local_trial_admission_lineage_postgres_test.go': (
            'TestLocalTrialAdmissionLineagePreservesFirstReceiptOnFreshProofRetry',
            'TestLocalTrialAdmissionLineageRejectsExpiredAndHistoricalUnboundRows',
            'TestLocalTrialAdmissionLineageAuditFailureRollsBackExactProof',
            'TestLocalTrialAdmissionLineageUsesOneAnchorAcrossSQLDispatchDelay',
            'TestLocalTrialAdmissionLineageRejectsCounterfactualSQLBounds',
            'TestLocalTrialAdmissionLineagePreservesPrivateRolesAndCompactionCommitment',
            'TestLocalTrialAdmissionLineageDeniesChangedOriginalAudit',
        ),
        'internal/deviceprovisioning/local_trial_admission_proof_postgres_test.go': (
            'TestLocalTrialAdmissionProofReopensOnlyFirstOriginalReceipt',
            'TestLocalTrialAdmissionProofWriteFailureRollsBackAdmission',
            'TestLocalTrialAdmissionProofPurgesOnlyExpiredCiphertext',
            'TestLocalTrialAdmissionProofRechecksExpiryAfterRowLock',
        ),
        'internal/deviceprovisioning/local_trial_admission_metadata_postgres_test.go': (
            'TestLocalTrialAdmissionMetadataJoinsFirstProofAndAcknowledgedWitness',
            'TestAuthenticatedLocalTrialAdmissionRechecksAuthorityAfterOIDC',
            'TestLocalTrialAdmissionMetadataRejectsCurrentAuthorityDrift',
            'TestLocalTrialAdmissionMetadataDeniesProoflessAndBrokenLineage',
            'TestLocalTrialAdmissionMetadataCountsDispatchAndFinalProofLockWait',
            'TestLocalTrialAdmissionMetadataWithholdsChangedPostCommitEpoch',
            'TestLocalTrialAdmissionMetadataExposesOnlyPublisherProjection',
        ),
    },
}
MARKERS = (
    'python3 tools/check_local_trial_admission.py exit-country-core-tests.jsonl --stage ordinary',
    'python3 tools/check_local_trial_admission.py exit-country-postgres-tests.jsonl --stage postgres',
    "python3 -m unittest discover -s tools -p 'test_local_trial_admission.py'",
    'python3 tools/check_local_trial_retention.py exit-country-core-tests.jsonl --stage ordinary',
    'python3 tools/check_local_trial_retention.py exit-country-postgres-tests.jsonl --stage postgres',
)


STARTUP_ENTRY = 'cmd/enrollment-api/local_trial_startup.go'
STARTUP_BINDINGS = (
    '\tsource, err := deviceprovisioning.NewLocalTrialDeliveryClient(cfg.ReaderOrigin, trust, cert, pin)\n',
    '\tif api.InstallLocalTrialBootstrapWitness(check, trial.head) != nil || check.Err() != nil {\n',
    '\tif api.InstallLocalTrialDelivery(check, trial.source) != nil || check.Err() != nil {\n',
)
ENROLLMENT_MAIN = 'cmd/enrollment-api/main.go'
CONTROL_MAIN = 'cmd/control-api/main.go'
CONTROL_ENTRY = 'cmd/control-api/local_trial_startup.go'
CONTROL_BINDINGS = (
    '\tconfig, policy, err := deviceprovisioning.NewLocalTrialPreparationClients(cfg.ConfigOrigin, cfg.PolicyOrigin, trust, cert, configPin, policyPin)\n',
    '\tadmission, err := deviceprovisioning.NewLocalTrialAdmissionControl(check, layers.DB, trial.head, roots)\n',
    '\tservice.LocalTrialAdmission = admission\n',
    '\tif service.EnableLocalTrialPreflight(check) != nil ||\n',
    '\t\tservice.InstallLocalTrialPreparation(trial.config, trial.policy) != nil || check.Err() != nil {\n',
    '\tif trial.launch && (service.EnableLocalTrialLaunch(check) != nil || check.Err() != nil) {\n',
)
PROTOCOL_OWNER = 'internal/deviceprovisioning/local_trial_protocol.go'
PROTOCOL_REPLY = 'internal/deviceprovisioning/operation_version.go'
PROTOCOL_DISPATCH = 'internal/deviceprovisioning/layer_requests.go'
READER_COMMAND = 'cmd/local-trial-reader/main.go'
STARTUP_BLOCKS = {
    # The explicit confirmation mode must stay bound to the installed pair.
    # A legacy check-only response never advertises it.
    PROTOCOL_OWNER: (
        'type localTrialProtocol struct {\n'
        '\tVersion          int    `json:"version"`\n'
        '\tWitnessVersion   int    `json:"witnessVersion"`\n'
        '\tAdmissionVersion int    `json:"admissionVersion"`\n'
        '\tReviewVersion    int    `json:"reviewVersion"`\n'
        '\tDeliveryVersion  int    `json:"deliveryVersion"`\n'
        '\tTargetKind       string `json:"targetKind"`\n'
        '\tMode             string `json:"mode"`\n}\n\n'
        'func trialProtocolMode(mode string) *localTrialProtocol {\n\treturn &localTrialProtocol{\n'
        '\t\tVersion: 1, WitnessVersion: 2, AdmissionVersion: 1, ReviewVersion: 1, DeliveryVersion: 1,\n'
        '\t\tTargetKind: "ownDevice", Mode: mode,\n\t}\n}\n',
        'func (o *localTrialProtocolOwner) matches(c *ConfigurationControl) bool {\n'
        '\tif o == nil || c == nil || o.control != c || c.ConfigurationRequestVersion != 2 ||\n'
        '\t\tc.Store == nil || c.Store != o.store || c.Store.DB != o.db ||\n'
        '\t\tc.LocalTrialAdmission != o.admission || o.admission == nil || o.admission.db != o.db || o.admission.head == nil ||\n'
        '\t\tc.Origin != o.origin || c.AssuranceACR != o.acr {\n\t\treturn false\n\t}\n'
        '\tverifiers, grouped := localTrialVerifiers(c.Verifier)\n'
        '\treturn grouped == o.grouped && slices.Equal(o.verifiers, verifiers) &&\n'
        '\t\tmaps.EqualFunc(o.roots, o.admission.roots, func(expected, actual *ecdsa.PublicKey) bool {\n'
        '\t\t\treturn validReconnectPolicyPublicKey(actual) && expected.Equal(actual)\n'
        '\t\t})\n}\n',
        '\tc.localTrialPreflight = nil\n'
        '\tc.localTrialLaunch = nil\n'
        '\ta := c.LocalTrialAdmission\n',
        'type localTrialLaunchDeclaration struct {\n'
        '\tinstalled *localTrialPreparation\n'
        '\tbound     localTrialPreparation\n}\n\n'
        'func (d *localTrialLaunchDeclaration) matches(c *ConfigurationControl) bool {\n'
        '\tif d == nil || c == nil || d.installed == nil || d.installed != c.localTrialPreparation {\n'
        '\t\treturn false\n\t}\n'
        '\tp := d.installed\n\treturn p.owner == c.localTrialPreflight && p.owner.matches(c) &&\n'
        '\t\tdistinctTrialStages(p.config, p.policy) && *p == d.bound\n}\n',
        'func (c *ConfigurationControl) EnableLocalTrialLaunch(ctx context.Context) error {\n'
        '\tif c == nil {\n\t\treturn enrollment.ErrDenied\n\t}\n'
        '\tc.localTrialLaunch = nil\n'
        '\tp := c.localTrialPreparation\n'
        '\tif ctx == nil || ctx.Err() != nil || p == nil {\n\t\treturn enrollment.ErrDenied\n\t}\n'
        '\tdeclaration := &localTrialLaunchDeclaration{installed: p, bound: *p}\n'
        '\tif !declaration.matches(c) || ctx.Err() != nil {\n\t\treturn enrollment.ErrDenied\n\t}\n'
        '\tc.localTrialLaunch = declaration\n\treturn nil\n}\n',
    ),
    PROTOCOL_REPLY: (
        'type ConfigurationProtocol struct {\n'
        '\tVersion                     int                       `json:"version"`\n'
        '\tConfigurationRequestVersion int                       `json:"configurationRequestVersion"`\n'
        '\tPublicationComment          bool                      `json:"publicationComment,omitempty"`\n'
        '\tPromotionPrepare            *promotionPrepareProtocol `json:"promotionPrepare,omitempty"`\n'
        '\tPromotionDraftCreate        *promotionPrepareProtocol `json:"promotionDraftCreate,omitempty"`\n'
        '\tLocalTrialPreflight         *localTrialProtocol       `json:"localTrialPreflight,omitempty"`\n'
        '\tLocalTrialLaunch            *localTrialProtocol       `json:"localTrialLaunch,omitempty"`\n}\n',
        'func (c *ConfigurationControl) protocolInformation(ctx context.Context, payload json.RawMessage, until int64, current func() time.Time) (ConfigurationProtocol, error) {\n'
        '\tvar result ConfigurationProtocol\n'
        '\tif c == nil || ctx == nil || current == nil || ctx.Err() != nil || current().Unix() >= until {\n'
        '\t\treturn result, enrollment.ErrDenied\n\t}\n'
        '\tvar input struct {\n'
        '\t\tIncludePublicationComment   json.RawMessage `json:"includePublicationComment,omitempty"`\n'
        '\t\tIncludePromotionPrepare     json.RawMessage `json:"includePromotionPrepare,omitempty"`\n'
        '\t\tIncludePromotionDraftCreate json.RawMessage `json:"includePromotionDraftCreate,omitempty"`\n'
        '\t\tIncludeLocalTrialPreflight  json.RawMessage `json:"includeLocalTrialPreflight,omitempty"`\n'
        '\t\tIncludeLocalTrialLaunch     json.RawMessage `json:"includeLocalTrialLaunch,omitempty"`\n\t}\n'
        '\tif identity.DecodeConfiguration(payload, &input) != nil ||\n'
        '\t\t(input.IncludeLocalTrialLaunch != nil && (string(input.IncludeLocalTrialLaunch) != "true" || input.IncludeLocalTrialPreflight != nil ||\n'
        '\t\t\tinput.IncludePublicationComment != nil || input.IncludePromotionPrepare != nil || input.IncludePromotionDraftCreate != nil)) ||\n'
        '\t\t(input.IncludePublicationComment != nil && string(input.IncludePublicationComment) != "true") ||\n'
        '\t\t(input.IncludeLocalTrialPreflight != nil && string(input.IncludeLocalTrialPreflight) != "true") ||\n'
        '\t\t(input.IncludePromotionPrepare != nil && string(input.IncludePromotionPrepare) != "true") ||\n'
        '\t\t(input.IncludePromotionDraftCreate != nil && string(input.IncludePromotionDraftCreate) != "true") {\n'
        '\t\treturn result, enrollment.ErrDenied\n\t}\n'
        '\tversion, e := declaredConfigurationRequestVersion(c.ConfigurationRequestVersion)\n'
        '\tif e != nil || ctx.Err() != nil || current().Unix() >= until {\n\t\treturn result, enrollment.ErrDenied\n\t}\n'
        '\tresult = ConfigurationProtocol{Version: 1, ConfigurationRequestVersion: version, PublicationComment: input.IncludePublicationComment != nil}\n'
        '\tif input.IncludePromotionPrepare != nil {\n'
        '\t\tresult.PromotionPrepare = &promotionPrepareProtocol{Version: 1, Fields: []string{promotionStrategyField}, TargetKinds: []string{"group", "template"}}\n'
        '\t}\n'
        '\tif input.IncludePromotionDraftCreate != nil {\n'
        '\t\tresult.PromotionDraftCreate = &promotionPrepareProtocol{Version: 1, Fields: []string{promotionStrategyField}, TargetKinds: []string{"group", "template"}}\n'
        '\t}\n'
        '\tif input.IncludeLocalTrialPreflight != nil && version == 2 && c.localTrialPreflight.matches(c) {\n'
        '\t\tif current().Unix() >= until || ctx.Err() != nil {\n'
        '\t\t\treturn ConfigurationProtocol{}, enrollment.ErrDenied\n\t\t}\n'
        '\t\tresult.LocalTrialPreflight = trialProtocolMode("checkOnly")\n\t}\n'
        '\tif input.IncludeLocalTrialLaunch != nil && version == 2 && c.localTrialLaunch.matches(c) {\n'
        '\t\tif current().Unix() >= until || ctx.Err() != nil {\n'
        '\t\t\treturn ConfigurationProtocol{}, enrollment.ErrDenied\n\t\t}\n'
        '\t\tresult.LocalTrialLaunch = trialProtocolMode("confirmAfterReview")\n\t}\n\treturn result, nil\n}\n',
    ),
    PROTOCOL_DISPATCH: (
        '\tlocalTrialPreflight         *localTrialProtocolOwner\n'
        '\tlocalTrialPreparation       *localTrialPreparation\n'
        '\tlocalTrialLaunch            *localTrialLaunchDeclaration\n}\n',
        '\tif envelope.Action == "configuration.protocol.get" {\n'
        '\t\treturn c.protocolInformation(ctx, envelope.Payload, authorityUntil, func() time.Time { return now.Add(time.Since(started)) })\n'
        '\t}\n',
    ),
    READER_COMMAND: (
        "const readerEnvironment = \"SYN443_LOCAL_TRIAL_DELIVERY_FILE\"\n",
        "func readerTrust(roots map[string]*ecdsa.PublicKey, in deviceprovisioning.LocalTrialOwnerInputs) bool {\n"
        "\tif len(roots) == 0 || len(roots) != len(in.AdmissionRoots) {\n"
        "\t\treturn false\n"
        "\t}\n"
        "\tfor kid, key := range roots {\n"
        "\t\tif key == nil || in.AdmissionRoots[kid] == nil || !key.Equal(in.AdmissionRoots[kid]) {\n"
        "\t\t\treturn false\n"
        "\t\t}\n"
        "\t\tfor _, set := range []map[string]*ecdsa.PublicKey{in.ConfigRoots, in.PolicyRoots} {\n"
        "\t\t\tfor _, other := range set {\n"
        "\t\t\t\tif other == nil || key.Equal(other) {\n"
        "\t\t\t\t\treturn false\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t}\n"
        "\treturn true\n"
        "}\n",
        "func newReaderServer(ctx context.Context, cc deviceprovisioning.ConfigurationRuntimeConfig, layers *enrollment.Store,\n"
        "\tin deviceprovisioning.LocalTrialOwnerInputs, clock func(context.Context) (time.Time, error), roots *x509.CertPool,\n"
        "\tcert tls.Certificate, clientPin [sha256.Size]byte) (*http.Server, error) {\n"
        "\tif ctx == nil || ctx.Err() != nil || layers == nil || layers.DB == nil || in.Store == nil ||\n"
        "\t\tin.Store.DB == nil || in.Store.DB == layers.DB || in.Sources == nil || in.Sources.DB != in.Store.DB ||\n"
        "\t\tin.Verifier == nil || in.Epoch == nil || in.Baseline == nil || clock == nil || cc.ConfigurationRequestVersion != 2 ||\n"
        "\t\tin.Origin != cc.ControlOrigin || in.AssuranceACR != cc.AssuranceACR {\n"
        "\t\treturn nil, enrollment.ErrDenied\n"
        "\t}\n"
        "\tadmissionRoots, err := cc.PublicRoots()\n"
        "\tif err != nil || !readerTrust(admissionRoots, in) {\n"
        "\t\treturn nil, enrollment.ErrDenied\n"
        "\t}\n"
        "\t// Resolving an existing admission and both audit records requires a\n"
        "\t// separate table grant in addition to the definer and publisher grants.\n"
        "\tvar audit bool\n"
        "\tif err := layers.DB.QueryRowContext(ctx, \"SELECT pg_catalog.has_table_privilege(current_user, 'public.catalog_audit', 'SELECT')\").Scan(&audit); err != nil || !audit {\n"
        "\t\treturn nil, enrollment.ErrDenied\n"
        "\t}\n"
        "\tif deviceprovisioning.LocalTrialPublisherPreflight(ctx, in.Store.DB, \"reader\") != nil {\n"
        "\t\treturn nil, enrollment.ErrDenied\n"
        "\t}\n"
        "\tadmission, err := deviceprovisioning.NewLocalTrialAdmissionControl(ctx, layers.DB, in.Epoch, admissionRoots)\n"
        "\tif err != nil {\n"
        "\t\treturn nil, enrollment.ErrDenied\n"
        "\t}\n"
        "\tcontrol := &deviceprovisioning.ConfigurationControl{Store: layers, Verifier: in.Verifier, Origin: cc.ControlOrigin,\n"
        "\t\tAssuranceACR: cc.AssuranceACR, ConfigurationRequestVersion: cc.ConfigurationRequestVersion, LocalTrialAdmission: admission}\n"
        "\tif control.EnableLocalTrialPreflight(ctx) != nil {\n"
        "\t\treturn nil, enrollment.ErrDenied\n"
        "\t}\n"
        "\topen, err := deviceprovisioning.NewLocalTrialReaderFactory(ctx, control, in.Store, in.Sources, in.Baseline, in.Scope, in.ConfigRoots, in.PolicyRoots)\n"
        "\tif err != nil {\n"
        "\t\treturn nil, enrollment.ErrDenied\n"
        "\t}\n"
        "\trouter, err := deviceprovisioning.NewLocalTrialRouter(control, open)\n"
        "\tif err != nil || ctx.Err() != nil {\n"
        "\t\treturn nil, enrollment.ErrDenied\n"
        "\t}\n"
        "\tserver, err := deviceprovisioning.NewLocalTrialDeliveryServer(router, clock, roots, cert, clientPin)\n"
        "\tif err != nil || server == nil || ctx.Err() != nil {\n"
        "\t\treturn nil, enrollment.ErrDenied\n"
        "\t}\n"
        "\treturn server, nil\n"
        "}\n",
        "\tcc := i.Publisher.Configuration\n",
        "\tdb, err := catalog.OpenStore(catalog.RuntimeConfig{Database: i.Publisher.Database, EncryptionKey: cc.SourceEncryptionKey})\n",
        "\tcontrol, err := catalog.OpenStore(controlDB)\n",
        "\tlayers, err := cc.LayerStore(ctx, control.DB, false)\n",
        "\tin := i.Inputs\n",
        "\tin.Store, err = cc.LayerStore(ctx, db.DB, true)\n",
        "\tin.Sources, err = cc.SourceStore(ctx, db.DB)\n",
        "\tin.Verifier, err = cc.AdminVerifier(ctx, nil)\n",
        "\tserver, err := newReaderServer(ctx, cc, layers, in, clock, i.ClientRoots, i.Server, i.ClientPin)\n",
        "\tpath := getenv(readerEnvironment)\n",
        "\ti, control, err := loadReader(start, path, at, read)\n",
        "\tserver, release, err := open(start, i, control, clock)\n",
        "\tif _, err := i.Inputs.Epoch(start); err != nil || start.Err() != nil {\n",
        "\treturn trialtransport.ServePrivate(ctx, i.Listen, server, listen)\n",
        "\tif runReader(ctx, getenv, enrollment.PrivateFile, time.Now, openReader, (&net.ListenConfig{}).Listen) != nil {\n",
    ),
    CONTROL_MAIN: (
        '\tconfigurationPath := os.Getenv("SYN443_CONFIGURATION_CONFIG")\n'
        '\ttrial, e := loadControlTrial(ctx, os.Getenv(controlTrialEnvironment), configurationPath, c, enrollment.PrivateFile, time.Now())\n'
        '\tif e != nil {\n\t\treturn identity.ErrInvalid\n\t}\n',
        '\tif configurationPath != "" {\n'
        '\t\tcc, err := deviceprovisioning.ReadConfigurationRuntime(configurationPath)\n'
        '\t\tif err != nil || !sameConfigurationPolicy(c, cc) {\n\t\t\treturn identity.ErrInvalid\n\t\t}\n'
        '\t\tcheck, cancel := context.WithTimeout(ctx, 5*time.Second)\n'
        '\t\tlayers, err := cc.LayerStore(check, store.DB, false)\n'
        '\t\tcancel()\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n'
        '\t\tservice, err := newConfigurationWithLocalTrial(ctx, layers, providers, c, cc, trial)\n'
        '\t\tif err != nil {\n\t\t\treturn identity.ErrInvalid\n\t\t}\n',
        '\t\tapi.Configurations = service.ControlAction\n',
    ),
    CONTROL_ENTRY: (
        'const controlTrialEnvironment = "SYN443_LOCAL_TRIAL_CONTROL_CONFIG"\n',
        '\tEnableLocalTrialLaunch json.RawMessage `json:"enableLocalTrialLaunch,omitempty"`\n}\n',
        'type controlTrialStartup struct {\n'
        '\torigin, issuer string\n'
        '\thead           supportstatusauthority.EpochHead\n'
        '\tconfig, policy deviceprovisioning.LocalTrialPreparationStage\n'
        '\tlaunch         bool\n}\n',
        'func loadControlTrial(ctx context.Context, path, configurationPath string, c catalog.RuntimeConfig, read func(string, int64) ([]byte, error), now time.Time) (*controlTrialStartup, error) {\n'
        '\tif path == "" {\n\t\treturn nil, nil\n\t}\n'
        '\tissuerOrigin, err := trialtransport.IssuerOrigin(c.Origin, c.Issuer, c.FixtureHTTP || c.FixtureLoopback)\n'
        '\tif err != nil || now.IsZero() || !trialtransport.Paths(path, configurationPath) {\n'
        '\t\treturn nil, identity.ErrInvalid\n\t}\n',
        '\traw, err := trialtransport.Read(ctx, read, path, 16384)\n'
        '\tif err != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\tdefer clear(raw)\n'
        '\tvar cfg controlTrialConfig\n'
        '\tif identity.Decode(raw, &cfg, true) != nil || cfg.SchemaVersion != 1 ||\n'
        '\t\tcfg.Origin != c.Origin || cfg.Issuer != c.Issuer || cfg.ConfigOrigin == cfg.PolicyOrigin ||\n'
        '\t\t!trialtransport.Paths(path, configurationPath, cfg.EpochFile, cfg.CAFile, cfg.CertificateFile, cfg.KeyFile) {\n'
        '\t\treturn nil, identity.ErrInvalid\n\t}\n',
        '\tlaunch := string(cfg.EnableLocalTrialLaunch) == "true"\n'
        '\tif cfg.EnableLocalTrialLaunch != nil && !launch && string(cfg.EnableLocalTrialLaunch) != "false" {\n'
        '\t\treturn nil, identity.ErrInvalid\n\t}\n',
        '\thead, err := loadControlSupportStatusEpoch(ctx, configurationPath, cfg.EpochFile)\n'
        '\tif err != nil || head == nil || ctx.Err() != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\ttrust, cert, err := trialtransport.ClientTLS(ctx, read, cfg.CAFile, cfg.CertificateFile, cfg.KeyFile, now, configPin, policyPin)\n'
        '\tif err != nil || ctx.Err() != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n' +
        CONTROL_BINDINGS[0] +
        '\tif err != nil || config == nil || policy == nil || ctx.Err() != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\treturn &controlTrialStartup{origin: cfg.Origin, issuer: cfg.Issuer, head: head, config: config, policy: policy, launch: launch}, nil\n'
        '}\n',
        'func newConfigurationWithLocalTrial(ctx context.Context, layers *enrollment.Store, providers catalog.VerifierGroup, c catalog.RuntimeConfig,\n'
        '\tcc deviceprovisioning.ConfigurationRuntimeConfig, trial *controlTrialStartup) (*deviceprovisioning.ConfigurationControl, error) {\n'
        '\tservice := &deviceprovisioning.ConfigurationControl{Store: layers, Verifier: providers, Origin: c.Origin, AssuranceACR: c.AssuranceACR, ConfigurationRequestVersion: cc.ConfigurationRequestVersion}\n'
        '\tif trial == nil {\n\t\treturn service, nil\n\t}\n'
        '\tif _, err := trialtransport.IssuerOrigin(c.Origin, c.Issuer, c.FixtureHTTP || c.FixtureLoopback); err != nil || ctx == nil || ctx.Err() != nil ||\n'
        '\t\ttrial.origin != c.Origin || trial.issuer != c.Issuer || trial.head == nil || trial.config == nil || trial.policy == nil ||\n'
        '\t\t!sameConfigurationPolicy(c, cc) || cc.ConfigurationRequestVersion != 2 || layers == nil || layers.DB == nil {\n'
        '\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\troots, err := cc.PublicRoots()\n\tif err != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\tcheck, cancel := context.WithTimeout(ctx, 5*time.Second)\n\tdefer cancel()\n' +
        CONTROL_BINDINGS[1] +
        '\tif err != nil || admission == nil || check.Err() != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n' +
        CONTROL_BINDINGS[2] + CONTROL_BINDINGS[3] + CONTROL_BINDINGS[4] +
        '\t\treturn nil, identity.ErrInvalid\n\t}\n' + CONTROL_BINDINGS[5] +
        '\t\treturn nil, identity.ErrInvalid\n\t}\n\treturn service, nil\n}\n',
    ),
    ENROLLMENT_MAIN: (
        '\ttrial, e := loadEnrollmentTrial(ctx, os.Getenv(enrollmentTrialEnvironment), c, enrollment.PrivateFile, time.Now())\n'
        '\tif e != nil {\n\t\treturn e\n\t}\n',
        '\tapi, e := newEnrollmentAPIWithLocalTrial(ctx, store, deviceVerifier, c, roots, trial)\n'
        '\tif e != nil {\n\t\treturn e\n\t}\n',
    ),
    STARTUP_ENTRY: (
        'const enrollmentTrialEnvironment = "SYN443_LOCAL_TRIAL_READER_CONFIG"\n',
        'func loadEnrollmentTrial(ctx context.Context, path string, c enrollment.Config, read func(string, int64) ([]byte, error), now time.Time) (*enrollmentTrialStartup, error) {\n'
        '\tif path == "" {\n\t\treturn nil, nil\n\t}\n',
        STARTUP_BINDINGS[0] +
        '\tif err != nil || source == nil || ctx.Err() != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\treturn &enrollmentTrialStartup{origin: cfg.Origin, issuer: cfg.Issuer, head: head, source: source}, nil\n'
        '}\n',
        'func newEnrollmentAPIWithLocalTrial(ctx context.Context, store *enrollment.Store, verifier enrollment.Verifier, c enrollment.Config,\n'
        '\troots map[string]*ecdsa.PublicKey, trial *enrollmentTrialStartup) (*enrollment.API, error) {\n'
        '\tif trial == nil {\n\t\treturn enrollment.NewAPI(store, verifier, c.Origin, roots, c.FixtureHTTP)\n\t}\n',
        '\tapi, err := enrollment.NewAPI(store, verifier, c.Origin, roots, false)\n'
        '\tif err != nil {\n\t\treturn nil, identity.ErrInvalid\n\t}\n' +
        STARTUP_BINDINGS[1] + '\t\treturn nil, identity.ErrInvalid\n\t}\n' +
        STARTUP_BINDINGS[2] + '\t\treturn nil, identity.ErrInvalid\n\t}\n'
        '\treturn api, nil\n}\n',
    ),
}
DELIVERY_CLIENT_DECLARATION = 'func NewLocalTrialDeliveryClient(origin string, serverRoots *x509.CertPool, certificate tls.Certificate, serverPin [sha256.Size]byte) (enrollment.LocalTrialDeliverySource, error) {'
PREPARATION_CLIENT_DECLARATION = 'func NewLocalTrialPreparationClients(configOrigin, policyOrigin string, serverRoots *x509.CertPool, certificate tls.Certificate, configPin, policyPin [sha256.Size]byte) (LocalTrialPreparationStage, LocalTrialPreparationStage, error) {'
PREPARATION_INSTALL_DECLARATION = 'func (c *ConfigurationControl) InstallLocalTrialPreparation(config, policy LocalTrialPreparationStage) error {'
STARTUP_DECLARATIONS = {
    'internal/deviceprovisioning/local_trial_prepare_transport.go': (PREPARATION_CLIENT_DECLARATION,),
    'internal/deviceprovisioning/local_trial_prepare.go': (PREPARATION_INSTALL_DECLARATION,),
    PROTOCOL_OWNER: (
        'func (c *ConfigurationControl) EnableLocalTrialPreflight(ctx context.Context) error {',
    ),
    'internal/enrollment/local_trial_device_admission.go': (
        'func (a *API) InstallLocalTrialWitness(ctx context.Context, head supportstatusauthority.EpochHead) error {',
        'func (a *API) InstallLocalTrialBootstrapWitness(ctx context.Context, head supportstatusauthority.EpochHead) error {',
    ),
    'internal/enrollment/local_trial_delivery.go': (
        'func (a *API) InstallLocalTrialDelivery(ctx context.Context, source LocalTrialDeliverySource) error {',
    ),
    'internal/deviceprovisioning/local_trial_admission.go': (
        'func NewLocalTrialAdmissionControl(ctx context.Context, db *sql.DB, head supportstatusauthority.EpochHead, roots map[string]*ecdsa.PublicKey) (*LocalTrialAdmissionControl, error) {',
    ),
    'internal/deviceprovisioning/local_trial_delivery_transport.go': (DELIVERY_CLIENT_DECLARATION,),
}


def verify_startup_wiring(relative, source):
    """Require a complete opt-in path in each process that installs a trial reader or authority."""
    control = relative in (CONTROL_MAIN, CONTROL_ENTRY, PROTOCOL_OWNER, PROTOCOL_REPLY, PROTOCOL_DISPATCH)
    if relative in (STARTUP_ENTRY, CONTROL_ENTRY):
        lines = source.splitlines(keepends=True)
        previous = -1
        for binding in (CONTROL_BINDINGS if control else STARTUP_BINDINGS):
            assert lines.count(binding) == 1 and source.count(binding) == 1, 'Expected one exact trial startup binding'
            position = lines.index(binding)
            assert position > previous, 'Trial startup order changed'
            previous = position
    blocks = STARTUP_BLOCKS.get(relative, ())
    previous = -1
    owner = 'Reader' if relative == READER_COMMAND else 'Control' if control else 'Enrollment'
    for block in blocks:
        assert source.count('\n' + block) == 1 and source.count(block) == 1, f'Expected one exact {owner} startup block'
        position = source.index(block)
        assert position > previous, f'{owner} startup blocks reordered'
        previous = position
    for block in blocks:
        source = source.replace(block, '', 1)
    for declaration in STARTUP_DECLARATIONS.get(relative, ()):
        source = source.replace('\n' + declaration + '\n', '\n', 1)
    source = re.sub(r'(?m)^[ \t]*//[^\n]*', '', source)
    assert not re.search(r'\b(?:loadEnrollmentTrial|newEnrollmentAPIWithLocalTrial|enrollmentTrialEnvironment|SYN443_LOCAL_TRIAL_READER_CONFIG)\b',
                         source), 'Unexpected Enrollment startup reference'
    assert not re.search(r'\b(?:loadControlTrial|newConfigurationWithLocalTrial|controlTrialEnvironment|SYN443_LOCAL_TRIAL_CONTROL_CONFIG)\b',
                         source), 'Unexpected Control startup reference'
    assert not re.search(r'\b(?:InstallLocalTrial(?:BootstrapWitness|Witness|Delivery|Preparation)|NewLocalTrial(?:AdmissionControl|DeliveryClient|PreparationClients)|EnableLocalTrial(?:Preflight|Launch))\b',
                         source), 'Unexpected runtime installation'
    assert not re.search(r'\b(?:[Ll]ocalTrialLaunch(?:Declaration)?|[Ii]ncludeLocalTrialLaunch|enableLocalTrialLaunch|trialProtocolMode|confirmAfterReview)\b',
                         source), 'Unexpected trial launch declaration'
    if relative.startswith('cmd/control-api/'):
        assert not re.search(r'(?:\.\s*launch\b|\blaunch\s*(?:[,:]|=(?!=))|&\s*launch\b)', source), 'Unexpected trial launch switch'
    assert not re.search(r'\bLocalTrialAdmission\s*(?:[,:]|=(?!=))', source), 'Unexpected trial admission assignment'
    assert not re.search(r'\b(?:newReaderServer|readerEnvironment|readerTrust|SYN443_LOCAL_TRIAL_DELIVERY_FILE)\b',
                         source), 'Unexpected delivery process binding'
    if relative.startswith('cmd/local-trial-reader/'):
        assert not re.search(r'\b(?:init|Sign|SignCompact|Approve|Publish|Issue|RetainFirst|Seal|ExecContext|ServePrivate|ServeTLS|ListenAndServe)\s*\(',
                             source), 'Unexpected delivery process effect'
    if relative.startswith('cmd/'):
        assert not re.search(r'\bNewLocalTrialRouter\b', source), 'Unexpected delivery router'
        assert not re.search(r'\bLocalTrialAdmission\b|\.\s*ControlAction\b|\bConfigurationControl\s*\{|\bapi\s*\.\s*Configurations\s*=(?!=)', source), 'Unexpected Control service wiring'
    if relative == CONTROL_ENTRY:
        assert not re.search(r'\breturn\s+service\b|\bfunc\s+init\s*\(', source), 'Unexpected trial service exposure'
    return source


def verify_startup_files(root):
    for path in STARTUP_BLOCKS:
        owner = 'Reader' if path == READER_COMMAND else 'Control' if path in (CONTROL_MAIN, CONTROL_ENTRY, PROTOCOL_OWNER, PROTOCOL_REPLY, PROTOCOL_DISPATCH) else 'Enrollment'
        assert (root / path).is_file(), f'Missing trial {owner} startup'


def verify_source(root):
    for paths in REQUIRED.values():
        for path, expected in paths.items():
            names = re.findall(r'^func (Test\w+)\(t \*testing\.T\)', (root / path).read_text(encoding='utf-8'), re.M)
            assert len(names) == len(set(names)) == len(expected) and set(names) == set(expected), 'Admission roots changed'
    workflow = (root / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert all(workflow.count(marker) == 1 for marker in MARKERS), 'Admission or prior gate missing'
    assert (root / 'tools/test_invitations.sh').read_text(encoding='utf-8').count('LocalTrialAdmissionOwnerUpgradeIsAtomicRepeatableAndNarrow') == 1
    verify_startup_files(root)
    for path in root.rglob('*.go'):
        if not path.name.endswith('_test.go'):
            verify_startup_wiring(path.relative_to(root).as_posix(), path.read_text(encoding='utf-8'))


def pairs(items):
    result = {}
    for key, value in items:
        assert key not in result, 'Duplicate evidence key'
        result[key] = value
    return result


def verify(lines, stage):
    expected = {}
    for path, names in REQUIRED[stage].items():
        expected.setdefault(PREFIX + Path(path).parent.as_posix(), {}).update((name, []) for name in names)
    completed = {p: [] for p in expected}
    owners = {name: PREFIX + Path(path).parent.as_posix() for group in REQUIRED.values() for path, names in group.items() for name in names}
    for line in lines:
        if not line.strip():
            continue
        row = json.loads(line, object_pairs_hook=pairs)
        assert isinstance(row, dict)
        package, action, name = row.get('Package'), row.get('Action'), row.get('Test')
        assert isinstance(package, str) and isinstance(action, str), 'Unbound evidence'
        if name in owners:
            assert owners[name] == package, 'Wrong package'
        if package not in expected:
            continue
        assert action not in {'fail', 'skip', 'error'}, 'Required package unsuccessful'
        if name in expected[package] and action in {'run', 'pass'}:
            assert not completed[package]
            expected[package][name].append(action)
        if name is None and action == 'pass':
            assert all(v == ['run', 'pass'] for v in expected[package].values())
            completed[package].append(action)
    assert all(v == ['pass'] for v in completed.values())
    assert all(v == ['run', 'pass'] for p in expected.values() for v in p.values())
    return sum(map(len, expected.values()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('outcomes', nargs='?', type=Path)
    parser.add_argument('--stage', choices=tuple(REQUIRED))
    args = parser.parse_args()
    verify_source(Path(__file__).resolve().parent.parent)
    if args.outcomes is None:
        assert args.stage is None
        print(f'Trial admission: {sum(len(names) for group in REQUIRED.values() for names in group.values())} exact source roots; runtime evidence not checked')
    else:
        assert args.stage is not None
        with args.outcomes.open(encoding='utf-8') as stream:
            count = verify(stream, args.stage)
        print(f'Trial admission: {count} exact hosted roots passed ({args.stage})')

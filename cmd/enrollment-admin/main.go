// Owner-only migration/authorization CLI. It is not present in the runtime API role.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportchat"
)

func run() error {
	return runArguments(os.Args[1:], runTelemetryAggregate, runTelemetrySummary)
}

func runArguments(args []string, aggregate, summary func(time.Time) error) error {
	return runArgumentsWithTelemetryWorkers(args, aggregate, summary, runTelemetryPruneWorker, runTelemetryAggregateSettled)
}

func runArgumentsWithTelemetryWorkers(args []string, aggregate, summary func(time.Time) error, pruneWorker, aggregateSettled func() error) error {
	if len(args) == 0 {
		return identity.ErrInvalid
	}
	command := args[0]
	var archiveBatch int
	switch command {
	case "telemetry-compare":
		return runTelemetryCompare(args[1:])
	case "telemetry-retention-status", "telemetry-retention-status-migrate":
		if len(args) != 2 || !validRestoreDatabase(args[1]) {
			return identity.ErrInvalid
		}
		if command == "telemetry-retention-status-migrate" {
			return installTelemetryRetentionStatus(args[1])
		}
		return runTelemetryRetentionStatus(args[1])
	case "erase-device-telemetry":
		if len(args) != 3 {
			return identity.ErrInvalid
		}
		return runTelemetryErasure(args[1], args[2])
	case "support-status-align-epoch":
		return runSupportStatusEpochAlignment(args[1:])
	case "support-status-maintain":
		return runSupportStatusMaintenance(args[1:])
	case "support-reconnect-maintain":
		return runSupportReconnectMaintenance(args[1:])
	case "local-trial-admission-maintain":
		return runLocalTrialAdmissionMaintenance(args[1:])
	case "local-trial-admission-proof-purge":
		return runLocalTrialAdmissionProofPurge(args[1:])
	case "support-archive-maintain":
		var err error
		archiveBatch, err = supportArchiveBatch(args[1:])
		if err != nil {
			return err
		}
	case "retire-restored-device-sessions":
		if len(args) != 3 {
			return identity.ErrInvalid
		}
		return runRestoreSessionRetirement(args[1], args[2])
	case "revoke-restored-account":
		if len(args) != 2 {
			return identity.ErrInvalid
		}
		return runRestoredAccountRevocation(args[1])
	case "revoke-restored-device":
		if len(args) != 2 {
			return identity.ErrInvalid
		}
		return runRestoredDeviceRevocation(args[1])
	}
	if command == "telemetry-aggregate" || command == "telemetry-summary" {
		hour, err := parseTelemetryHour(args[1:])
		if err != nil {
			return err
		}
		if command == "telemetry-aggregate" {
			return aggregate(hour)
		}
		return summary(hour)
	}
	if len(args) != 1 && archiveBatch == 0 {
		return identity.ErrInvalid
	}
	if command == "telemetry-prune-worker" {
		if pruneWorker == nil {
			return identity.ErrInvalid
		}
		return pruneWorker()
	}
	if command == "telemetry-aggregate-settled" {
		if aggregateSettled == nil {
			return identity.ErrInvalid
		}
		return aggregateSettled()
	}
	if command == "telemetry-aggregate-worker" {
		return runTelemetryAggregateWorker()
	}
	if command == "fingerprint-grants" {
		return fingerprintGrants(os.Stdin, os.Stdout, time.Now)
	}
	if command == "fingerprint-overlay-review" {
		return fingerprintOverlayReview(os.Stdin, os.Stdout, time.Now)
	}
	if command == "bootstrap-profile" {
		return runBootstrapProfile()
	}
	if command == "export-service" {
		return exportService(os.Stdin, os.Stdout, time.Now)
	}
	if command == "telemetry-prune" {
		return runTelemetryPrune()
	}
	var change chatLimitsChange
	if command == "set-chat-limits" {
		var err error
		change, err = readChatLimitsChange(os.Getenv("SYN443_CHAT_LIMITS"))
		if err != nil {
			return err
		}
	}
	c, e := enrollment.ReadConfig(os.Getenv("SYN443_ENROLLMENT_CONFIG"))
	if e != nil {
		return e
	}
	store, e := enrollment.OpenStore(c)
	if e != nil {
		return e
	}
	defer store.DB.Close()
	if command == "upgrade-local-trial-admission" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return upgradeControlPlaneDefinitions(ctx, store.DB, deviceprovisioning.LocalTrialAdmissionOwnerDefinitions())
	}
	if command == "upgrade-local-trial-config" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return upgradeControlPlaneDefinitions(ctx, store.DB, deviceprovisioning.LocalTrialConfigOwnerDefinitions())
	}
	if command == "upgrade-local-trial-projection" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return upgradeControlPlaneDefinitions(ctx, store.DB, deviceprovisioning.LocalTrialProjectionOwnerDefinitions())
	}
	if command == "upgrade-local-trial-config-bootstrap-fence" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return upgradeControlPlaneDefinitions(ctx, store.DB, deviceprovisioning.LocalTrialConfigBootstrapFenceOwnerDefinitions())
	}
	if command == "upgrade-local-trial-policy" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		definitions := append(deviceprovisioning.LocalTrialPolicyStoreOwnerDefinitions(), deviceprovisioning.LocalTrialPolicyClockOwnerDefinitions()...)
		return upgradeControlPlaneDefinitions(ctx, store.DB, definitions)
	}
	if command == "upgrade-support-route-diagnostic" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return upgradeControlPlaneDefinitions(ctx, store.DB, deviceprovisioning.SupportRouteDiagnosticOwnerDefinitions())
	}
	if command == "upgrade-support-archive" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return upgradeControlPlaneDefinitions(ctx, store.DB, deviceprovisioning.SupportArchiveOwnerDefinitions())
	}
	if command == "upgrade-control-plane" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return upgradeControlPlane(ctx, store.DB)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	switch command {
	case "put-local-trial-bootstrap":
		return runPutLocalTrialBootstrap(ctx, store.DB)
	case "overlay-resource-put":
		raw, e := enrollment.PrivateFile(os.Getenv("SYN443_OVERLAY_RESOURCE"), 98304)
		if e != nil {
			return e
		}
		var input struct {
			EncryptionKey    string                    `json:"encryptionKey"`
			PreviousRevision int64                     `json:"previousRevision"`
			Resource         enrollment.BrokerResource `json:"resource"`
		}
		if identity.DecodeOperatorDocument(raw, &input) != nil || input.EncryptionKey == c.EncryptionKey {
			return identity.ErrInvalid
		}
		key, e := base64.StdEncoding.Strict().DecodeString(input.EncryptionKey)
		identityKey, identityError := base64.StdEncoding.Strict().DecodeString(c.EncryptionKey)
		if e != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != input.EncryptionKey || identityError != nil || bytes.Equal(key, identityKey) {
			return identity.ErrInvalid
		}
		catalog, e := enrollment.NewBrokerResourceCatalog(store.DB, key, false)
		if e != nil {
			return e
		}
		return catalog.Put(ctx, input.Resource, input.PreviousRevision, time.Now())
	case "overlay-resource-retire":
		raw, e := enrollment.PrivateFile(os.Getenv("SYN443_OVERLAY_RESOURCE"), 4096)
		if e != nil {
			return e
		}
		var input struct {
			ResourceID   string `json:"resourceId"`
			Revision     int64  `json:"revision"`
			ExpectedHead int64  `json:"expectedHeadRevision"`
		}
		if identity.DecodeOperatorDocument(raw, &input) != nil {
			return identity.ErrInvalid
		}
		return enrollment.RetireBrokerResourceVersion(ctx, store.DB, input.ResourceID, input.Revision, input.ExpectedHead, time.Now())
	case "configuration-migrate":
		_, e = store.DB.ExecContext(ctx, deviceprovisioning.ConfigurationSchema)
		return e
	case "configuration-promote-device":
		raw, e := enrollment.PrivateFile(os.Getenv("SYN443_CONFIGURATION_PROMOTION"), 8192)
		if e != nil {
			return e
		}
		defer clear(raw)
		var promotion deviceprovisioning.ConfigurationPromotion
		if identity.DecodeOperatorDocument(raw, &promotion) != nil {
			return identity.ErrInvalid
		}
		return deviceprovisioning.PromoteDeviceConfiguration(ctx, store.DB, promotion)
	case "configuration-roles":
		_, e = store.DB.ExecContext(ctx, deviceprovisioning.ConfigurationRoles)
		return e
	case "support-archive-migrate":
		_, e = store.DB.ExecContext(ctx, supportarchive.OwnerStorageSchema)
		return e
	case "support-archive-maintain":
		var cutoff time.Time
		if err := store.DB.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&cutoff); err != nil {
			return enrollment.ErrUnavailable
		}
		purged, err := supportarchive.PurgeExpired(ctx, store.DB, cutoff.Truncate(time.Millisecond), archiveBatch)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Purged int `json:"purged"`
		}{Purged: purged})
	case "chat-web-admin":
		raw, e := enrollment.PrivateFile(os.Getenv("SYN443_CHAT_WEB_ADMIN_GRANT"), 8192)
		if e != nil {
			return e
		}
		var g enrollment.ChatWebAdminGrant
		if identity.Decode(raw, &g, true) != nil {
			return identity.ErrInvalid
		}
		hash, e := enrollment.AuthorizeChatWebAdmin(ctx, store.DB, c, g, time.Now())
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"grantHash": hash})
	case "chat-admin":
		raw, e := enrollment.PrivateFile(os.Getenv("SYN443_CHAT_ADMIN_GRANT"), 8192)
		if e != nil {
			return e
		}
		var g struct {
			Issuer  string `json:"issuer"`
			Subject string `json:"subject"`
			Enabled bool   `json:"enabled"`
		}
		if identity.Decode(raw, &g, true) != nil || (g.Issuer != c.Issuer && (c.ChatWebIssuer == "" || g.Issuer != c.ChatWebIssuer)) || len(g.Subject) < 1 || len(g.Subject) > 256 {
			return identity.ErrInvalid
		}
		_, e = store.DB.ExecContext(ctx, `INSERT INTO chat_admins(owner,enabled) VALUES($1,$2) ON CONFLICT(owner) DO UPDATE SET enabled=excluded.enabled`, enrollment.Owner(g.Issuer, g.Subject), g.Enabled)
		return e
	case "chat-limits":
		limits, revision, err := supportchat.CurrentUploadLimits(ctx, store.DB)
		if err != nil {
			return err
		}
		return writeChatLimits(os.Stdout, revision, limits)
	case "set-chat-limits":
		revision, err := supportchat.ConfigureUploadLimits(ctx, store.DB, change.ExpectedRevision, change.Limits)
		if err != nil {
			return err
		}
		return writeChatLimits(os.Stdout, revision, change.Limits)
	case "chat-cleanup":
		_, e = supportchat.DrainExpiredUploads(ctx, store.DB, time.Now())
		return e
	case "migrate":
		_, e = store.DB.ExecContext(ctx, enrollment.Schema)
		return e
	case "roles":
		_, e = store.DB.ExecContext(ctx, enrollment.Roles)
		return e
	case "authorize":
		raw, e := enrollment.PrivateFile(os.Getenv("SYN443_ENROLLMENT_GRANTS"), 524288)
		if e != nil {
			return e
		}
		var grants []enrollment.Grant
		if identity.DecodeOperatorDocument(raw, &grants) != nil || c.ValidatePreviousDevice() != nil {
			return identity.ErrInvalid
		}
		// Validate the entire issuer set before changing any existing grant.
		for _, g := range grants {
			if !c.MatchesDeviceGrant(g) {
				return identity.ErrInvalid
			}
		}
		return enrollment.AuthorizeGrants(ctx, store.DB, grants, time.Now())
	default:
		return identity.ErrInvalid
	}
}

func supportArchiveBatch(args []string) (int, error) {
	if len(args) != 2 || args[0] != "--batch" {
		return 0, identity.ErrInvalid
	}
	batch, err := strconv.Atoi(args[1])
	if err != nil || batch < 1 || batch > supportarchive.MaxArchivePurgeBatch || strconv.Itoa(batch) != args[1] {
		return 0, identity.ErrInvalid
	}
	return batch, nil
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "enrollment_admin_failed")
		os.Exit(1)
	}
}

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

const expectedBootstrapAudit = "configuration.local-trial.bootstrap.expected"

var expectedBootstrapDevice = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
var expectedBootstrapDigest = regexp.MustCompile(`^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`)

type localTrialExpectedBootstrapInput struct {
	SchemaVersion            int              `json:"schemaVersion"`
	Device                   string           `json:"device"`
	Owner                    string           `json:"owner"`
	KeyThumbprint            string           `json:"keyThumbprint"`
	ExpectedRegistryRevision *int64           `json:"expectedRegistryRevision"`
	Descriptor               string           `json:"descriptor"`
	Anchor                   bootstrap.Anchor `json:"anchor"`
	Floor                    bootstrap.Floor  `json:"floor"`
}

func (localTrialExpectedBootstrapInput) String() string {
	return "LocalTrialExpectedBootstrapInput([redacted])"
}
func (v localTrialExpectedBootstrapInput) GoString() string { return v.String() }

type localTrialExpectedBootstrapReceipt struct {
	SchemaVersion      int    `json:"schemaVersion"`
	State              string `json:"state"`
	RegistryRevision   int64  `json:"registryRevision"`
	DescriptorRevision int64  `json:"descriptorRevision"`
}

func runPutLocalTrialBootstrap(ctx context.Context, db *sql.DB) error {
	raw, err := enrollment.PrivateFile(os.Getenv("SYN443_LOCAL_TRIAL_BOOTSTRAP"), 8192)
	if err != nil {
		return identity.ErrInvalid
	}
	defer clear(raw)
	var input localTrialExpectedBootstrapInput
	if identity.DecodeOperatorDocument(raw, &input) != nil {
		return identity.ErrInvalid
	}
	receipt, err := putLocalTrialExpectedBootstrap(ctx, db, input)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(receipt)
}

func putLocalTrialExpectedBootstrap(ctx context.Context, db *sql.DB, v localTrialExpectedBootstrapInput) (localTrialExpectedBootstrapReceipt, error) {
	var zero localTrialExpectedBootstrapReceipt
	if ctx == nil || ctx.Err() != nil || db == nil || v.SchemaVersion != 1 ||
		!expectedBootstrapDevice.MatchString(v.Device) || !expectedBootstrapDigest.MatchString(v.Owner) || !expectedBootstrapDigest.MatchString(v.KeyThumbprint) ||
		v.ExpectedRegistryRevision == nil || *v.ExpectedRegistryRevision < 0 || *v.ExpectedRegistryRevision >= localtrial.MaxInteger ||
		!expectedBootstrapDigest.MatchString(v.Floor.Hash) || len(v.Descriptor) < 1 || len(v.Descriptor) > bootstrap.MaxManifest {
		return zero, identity.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SET LOCAL search_path TO pg_catalog, pg_temp`); err != nil {
		return zero, enrollment.ErrUnavailable
	}
	var ownerRole bool
	err = tx.QueryRowContext(ctx, `SELECT current_user=session_user AND pg_get_userbyid(d.datdba)=current_user AND
 (SELECT count(*)=4 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relkind='r' AND c.relowner=d.datdba
 AND c.relname IN ('identity_accounts','identity_devices','catalog_audit','managed_local_trial_expected_bootstraps'))
 AND NOT EXISTS(SELECT 1 FROM pg_roles r WHERE left(r.rolname,7)='syn443_' AND r.rolname<>current_user
 AND (has_table_privilege(r.rolname,'public.managed_local_trial_expected_bootstraps','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 OR has_any_column_privilege(r.rolname,'public.managed_local_trial_expected_bootstraps','SELECT,INSERT,UPDATE,REFERENCES')))
 FROM pg_database d WHERE d.datname=current_database()`).Scan(&ownerRole)
	if err != nil || !ownerRole {
		return zero, enrollment.ErrDenied
	}

	// Match the existing account -> device lock order. The device lock also
	// serializes a first association before the registry has a row to lock.
	var issuer string
	var validUntil int64
	err = tx.QueryRowContext(ctx, `SELECT issuer,valid_until FROM public.identity_accounts WHERE owner=$1 AND enabled FOR SHARE`, v.Owner).Scan(&issuer, &validUntil)
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	var foundDevice string
	err = tx.QueryRowContext(ctx, `SELECT id FROM public.identity_devices WHERE id=$1 AND owner=$2 AND jkt=$3 AND active AND approved FOR UPDATE`,
		v.Device, v.Owner, v.KeyThumbprint).Scan(&foundDevice)
	if err != nil || foundDevice != v.Device {
		return zero, enrollment.ErrDenied
	}
	var old struct {
		owner, key, service, hash string
		registry, revision        int64
		anchor                    []byte
	}
	err = tx.QueryRowContext(ctx, `SELECT owner,key_thumbprint,service_id,profile_hash,registry_revision,descriptor_revision,anchor
 FROM public.managed_local_trial_expected_bootstraps WHERE device=$1 FOR UPDATE`, v.Device).
		Scan(&old.owner, &old.key, &old.service, &old.hash, &old.registry, &old.revision, &old.anchor)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, enrollment.ErrUnavailable
	}
	foundProfile := err == nil

	var now time.Time
	if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil || validUntil <= now.Unix() {
		return zero, enrollment.ErrDenied
	}
	authority, err := bootstrap.VerifyDeviceBootstrapAuthority(v.Descriptor, v.Anchor, v.Floor, now)
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	descriptor, _, err := bootstrap.VerifyDescriptor(v.Descriptor, v.Anchor, v.Floor, now)
	if err != nil || descriptor.Issuer != issuer {
		return zero, enrollment.ErrDenied
	}
	anchorJSON, err := json.Marshal(v.Anchor)
	if err != nil {
		return zero, identity.ErrInvalid
	}
	anchor, err := policy.Canonical(anchorJSON)
	if err != nil {
		return zero, identity.ErrInvalid
	}
	anchorHash := identity.Hash(anchor)
	profileHash := identity.Hash([]byte(v.Owner + "\x00" + v.Device + "\x00" + v.KeyThumbprint + "\x00" + v.Floor.ServiceID +
		"\x00" + strconv.FormatInt(v.Floor.Revision, 10) + "\x00" + v.Floor.Hash + "\x00" + anchorHash + "\x00" + identity.Hash([]byte(v.Descriptor))))

	// The account and registry row locks are held while waiting on custody or
	// audit. The absolute account and descriptor deadlines can still pass.
	commitCurrent := func() error {
		var settled time.Time
		if tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&settled) != nil {
			return enrollment.ErrUnavailable
		}
		if settled.Before(now) || settled.Unix() >= min(validUntil, descriptor.Expires) {
			return enrollment.ErrDenied
		}
		if tx.Commit() != nil {
			return enrollment.ErrUnavailable
		}
		return nil
	}
	expected := *v.ExpectedRegistryRevision
	receipt := localTrialExpectedBootstrapReceipt{SchemaVersion: 1, State: "expected", RegistryRevision: expected + 1, DescriptorRevision: v.Floor.Revision}
	request := identity.Hash([]byte(expectedBootstrapAudit + "\x00" + v.Device + "\x00" + strconv.FormatInt(receipt.RegistryRevision, 10)))
	if foundProfile {
		if old.owner != v.Owner || old.key != v.KeyThumbprint || old.service != v.Floor.ServiceID || !bytes.Equal(old.anchor, anchor) {
			return zero, enrollment.ErrDenied
		}
		if old.registry == receipt.RegistryRevision && old.hash == profileHash {
			var audited bool
			if tx.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(actor=$1 AND target=$2 AND after_hash=$3 AND outcome='expected' AND service_actor=current_user)
 FROM public.catalog_audit WHERE action=$4 AND request_id=$5`, v.Owner, v.Device, profileHash, expectedBootstrapAudit, request).Scan(&audited) != nil || !audited {
				return zero, enrollment.ErrUnavailable
			}
			if err := commitCurrent(); err != nil {
				return zero, err
			}
			return receipt, nil
		}
		if old.registry != expected || v.Floor.Revision <= old.revision {
			return zero, enrollment.ErrConflict
		}
	} else if expected != 0 {
		return zero, enrollment.ErrConflict
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO public.managed_local_trial_expected_bootstraps(device,owner,key_thumbprint,
 registry_revision,service_id,descriptor_revision,descriptor_hash,descriptor,anchor,anchor_hash,service_authority,profile_hash)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
 ON CONFLICT(device) DO UPDATE SET registry_revision=excluded.registry_revision,
 descriptor_revision=excluded.descriptor_revision,descriptor_hash=excluded.descriptor_hash,descriptor=excluded.descriptor,
 service_authority=excluded.service_authority,profile_hash=excluded.profile_hash
 WHERE managed_local_trial_expected_bootstraps.registry_revision=$13`, v.Device, v.Owner, v.KeyThumbprint,
		receipt.RegistryRevision, v.Floor.ServiceID, v.Floor.Revision, v.Floor.Hash, v.Descriptor, anchor, anchorHash, authority, profileHash, expected)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return zero, enrollment.ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES($1,$2,$3,$4,$5,$6,$7,'expected')`, v.Owner, expectedBootstrapAudit, v.Device, request, now.Unix(), old.hash, profileHash); err != nil {
		return zero, enrollment.ErrUnavailable
	}
	if err := commitCurrent(); err != nil {
		return zero, err
	}
	return receipt, nil
}

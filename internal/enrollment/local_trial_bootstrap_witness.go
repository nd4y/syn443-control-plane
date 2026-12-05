package enrollment

import (
	"context"
	"database/sql"
	"regexp"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

var localTrialBootstrapService = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// The signed device assertion carries fingerprints. Registry and trust material
// are supplied by the database owner and never come from the device request.
type localTrialInstalledBootstrap struct {
	ServiceID          string `json:"serviceId"`
	DescriptorRevision int64  `json:"descriptorRevision"`
	DescriptorHash     string `json:"descriptorHash"`
	AnchorHash         string `json:"anchorHash"`
	ServiceAuthority   string `json:"serviceAuthority"`
}

func (localTrialInstalledBootstrap) String() string {
	return "LocalTrialInstalledBootstrap([redacted])"
}
func (v localTrialInstalledBootstrap) GoString() string { return v.String() }

func (v localTrialInstalledBootstrap) valid() bool {
	return localTrialBootstrapService.MatchString(v.ServiceID) && v.DescriptorRevision > 0 && v.DescriptorRevision <= localtrial.MaxInteger &&
		overlayDigest(v.DescriptorHash) && overlayDigest(v.AnchorHash) && overlayDigest(v.ServiceAuthority)
}

type localTrialBootstrapRegistryRef struct {
	revision int64
	hash     string
	untilMs  int64
}

func localTrialBootstrapWitnessPreflight(ctx context.Context, db *sql.DB) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var allowed bool
	err := db.QueryRowContext(ctx, `SELECT
 has_function_privilege(current_user,'public.managed_local_trial_bootstrap_read(text,text,bigint,bigint)','EXECUTE')
 AND has_function_privilege(current_user,'public.managed_local_trial_bootstrap_witness(text,bigint,text,bigint,bigint,boolean)','EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM (VALUES('managed_local_trial_expected_bootstraps'),('managed_local_trial_bootstrap_witnesses')) t(name)
 WHERE has_table_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 OR has_any_column_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,REFERENCES'))`).Scan(&allowed)
	if err != nil || !allowed {
		return ErrDenied
	}
	return nil
}

func readLocalTrialBootstrap(ctx context.Context, tx *sql.Tx, a DeviceAuthority, epoch int64,
	origin string, installed localTrialInstalledBootstrap, now time.Time) (localTrialBootstrapRegistryRef, error) {
	started := time.Now()
	var zero localTrialBootstrapRegistryRef
	var ref localTrialBootstrapRegistryRef
	var approved localTrialInstalledBootstrap
	var rawAnchor []byte
	var compact string
	defer func() { clear(rawAnchor) }()
	err := tx.QueryRowContext(ctx, `SELECT * FROM public.managed_local_trial_bootstrap_read($1,$2,$3,$4)`,
		a.Binding.Device, a.Binding.Session, epoch, a.transactionAnchor.UnixMilli()).
		Scan(&ref.revision, &ref.hash, &approved.ServiceID, &approved.DescriptorRevision, &approved.DescriptorHash,
			&approved.AnchorHash, &approved.ServiceAuthority, &compact, &rawAnchor)
	if err != nil {
		return zero, localTrialAdmissionError(err)
	}
	if ref.revision < 1 || ref.revision > localtrial.MaxInteger || !overlayDigest(ref.hash) ||
		approved != installed || !approved.valid() || len(rawAnchor) < 1 || len(rawAnchor) > 1024 || identity.Hash(rawAnchor) != approved.AnchorHash {
		return zero, ErrDenied
	}
	var anchor bootstrap.Anchor
	if identity.DecodeConfiguration(rawAnchor, &anchor) != nil {
		return zero, ErrDenied
	}
	floor := bootstrap.Floor{ServiceID: approved.ServiceID, Revision: approved.DescriptorRevision, Hash: approved.DescriptorHash}
	now = now.Add(time.Since(started))
	authority, err := bootstrap.VerifyDeviceBootstrapAuthority(compact, anchor, floor, now)
	if err != nil || authority != approved.ServiceAuthority {
		return zero, ErrDenied
	}
	descriptor, _, err := bootstrap.VerifyDescriptor(compact, anchor, floor, now)
	if err != nil || descriptor.Issuer != a.Issuer || descriptor.APIOrigin != origin || descriptor.Expires > localtrial.MaxInteger/1000 {
		return zero, ErrDenied
	}
	ref.untilMs = descriptor.Expires * 1000
	return ref, nil
}

func checkLocalTrialBootstrapWitness(ctx context.Context, tx *sql.Tx, ref localTrialBootstrapRegistryRef, id string,
	epoch int64, anchor time.Time, retain bool) error {
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT public.managed_local_trial_bootstrap_witness($1,$2,$3,$4,$5,$6)`,
		id, ref.revision, ref.hash, epoch, anchor.UnixMilli(), retain).Scan(&ok)
	if err != nil {
		return localTrialAdmissionError(err)
	}
	if !ok {
		return ErrDenied
	}
	return nil
}

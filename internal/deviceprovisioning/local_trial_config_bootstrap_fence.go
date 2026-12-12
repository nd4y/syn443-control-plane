package deviceprovisioning

import (
	"context"
	"database/sql"
	_ "embed"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

//go:embed local_trial_config_bootstrap_fence.sql
var localTrialConfigBootstrapFenceSchema string

// LocalTrialConfigBootstrapFenceOwnerDefinitions installs the optional CONFIG
// fence after the admission and v2 installed-bootstrap owner definitions.
func LocalTrialConfigBootstrapFenceOwnerDefinitions() []string {
	return []string{localTrialConfigBootstrapFenceSchema}
}

type localTrialConfigBootstrapAuthority struct {
	authority LocalTrialConfigAuthority
}

// NewLocalTrialConfigBootstrapAuthority adds the installed-bootstrap fence to
// an independently authenticated CONFIG authority. It delegates Capture and
// runs the additional check inside each of the approver's LockExact calls.
func NewLocalTrialConfigBootstrapAuthority(ctx context.Context, db *sql.DB, authority LocalTrialConfigAuthority) (LocalTrialConfigAuthority, error) {
	if authority == nil || checkLocalTrialBootstrapOwner(ctx, db) != nil {
		return nil, enrollment.ErrDenied
	}
	return &localTrialConfigBootstrapAuthority{authority: authority}, nil
}

func checkLocalTrialBootstrapOwner(ctx context.Context, db *sql.DB) error {
	if ctx == nil || ctx.Err() != nil || db == nil {
		return enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if ConfigurationRuntimeRole(ctx, db, true) != nil {
		return enrollment.ErrDenied
	}
	var permitted bool
	err := db.QueryRowContext(ctx, `SELECT
 has_function_privilege(current_user,'public.managed_local_trial_config_bootstrap_fence(text,text,text,text,text,text,bigint,bigint,bigint,bigint)','EXECUTE')
 AND NOT EXISTS (SELECT 1 FROM (VALUES('managed_local_trial_expected_bootstraps'),('managed_local_trial_bootstrap_witnesses'),('managed_local_trial_witnesses')) t(name)
  WHERE has_table_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
     OR has_any_column_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,REFERENCES'))`).Scan(&permitted)
	if err != nil || !permitted || ctx.Err() != nil {
		return enrollment.ErrDenied
	}
	return nil
}

func (s *localTrialConfigBootstrapAuthority) Capture(ctx context.Context, id string, now time.Time) (LocalTrialConfigAdmission, error) {
	return s.authority.Capture(ctx, id, now)
}

func (s *localTrialConfigBootstrapAuthority) LockExact(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, anchor time.Time) error {
	if ctx == nil || ctx.Err() != nil || tx == nil {
		return enrollment.ErrDenied
	}
	if err := s.authority.LockExact(ctx, tx, a, anchor); err != nil {
		return err
	}
	return lockLocalTrialInstalledBootstrap(ctx, tx, a, anchor)
}

func lockLocalTrialInstalledBootstrap(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, anchor time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	b := a.Binding
	var current bool
	err := tx.QueryRowContext(ctx, `SELECT public.managed_local_trial_config_bootstrap_fence($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		a.ID, a.Actor, b.TrialID, b.OwnDevice, b.KeyThumbprint, b.ServiceAuthority,
		b.SecurityEpoch, b.TrialAuthorityUntilMs, a.TrialUntilMs, anchor.UnixMilli()).Scan(&current)
	if err != nil || !current || ctx.Err() != nil {
		return enrollment.ErrDenied
	}
	return nil
}

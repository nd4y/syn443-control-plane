package deviceprovisioning

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

//go:embed local_trial_config_retention.sql
var localTrialConfigRetentionSchema string

// LocalTrialConfigOwnerDefinitions is an explicit owner migration, not part of
// ordinary startup. Install it through the protected, atomic owner upgrader.
func LocalTrialConfigOwnerDefinitions() []string { return []string{localTrialConfigRetentionSchema} }

// SQLLocalTrialConfigRetention owns custody only. It does not authenticate an
// admission, read an enrollment publication, sign, or install a consumer. The
// approver's independent LocalTrialConfigAuthority remains mandatory in the
// same transaction, before these ports and again before commit/readback.
type SQLLocalTrialConfigRetention struct{}

var _ LocalTrialConfigRetention = (*SQLLocalTrialConfigRetention)(nil)
var _ LocalTrialApprovalRetention = (*SQLLocalTrialConfigRetention)(nil)

func (*SQLLocalTrialConfigRetention) String() string {
	return "SQLLocalTrialConfigRetention([restricted])"
}
func (s *SQLLocalTrialConfigRetention) GoString() string { return s.String() }

func NewSQLLocalTrialConfigRetention(ctx context.Context, db *sql.DB) (*SQLLocalTrialConfigRetention, error) {
	if ctx == nil || ctx.Err() != nil || db == nil {
		return nil, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if ConfigurationRuntimeRole(ctx, db, true) != nil {
		return nil, enrollment.ErrDenied
	}
	var permitted bool
	err := db.QueryRowContext(ctx, `SELECT
 has_function_privilege(current_user,'public.managed_local_trial_config_retain(bytea,bytea,bigint)','EXECUTE')
 AND has_function_privilege(current_user,'public.managed_local_trial_config_load(bytea,bigint)','EXECUTE')
 AND has_function_privilege(current_user,'public.managed_local_trial_config_record(bytea,text,text,bigint)','EXECUTE')
 AND NOT has_function_privilege(current_user,'public.managed_local_trial_config_lock(bytea,bigint)','EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM (VALUES('retentions'),('approvals'),('incarnations')) t(name)
 WHERE has_table_privilege(current_user,'public.managed_local_trial_config_'||t.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 OR has_any_column_privilege(current_user,'public.managed_local_trial_config_'||t.name,'SELECT,INSERT,UPDATE,REFERENCES'))
 AND NOT has_sequence_privilege(current_user,'public.managed_local_trial_config_incarnation_sequence','USAGE,SELECT,UPDATE')`).Scan(&permitted)
	if err != nil || !permitted {
		return nil, enrollment.ErrDenied
	}
	return &SQLLocalTrialConfigRetention{}, nil
}

func projectedTrialRetention(ctx context.Context, approver *LocalTrialConfigApprover) (*SQLLocalTrialConfigRetention, error) {
	if approver == nil || approver.compiler == nil || approver.compiler.Store == nil {
		return nil, enrollment.ErrDenied
	}
	port, ok := approver.retention.(*SQLLocalTrialConfigRetention)
	if !ok || port == nil {
		return nil, enrollment.ErrDenied
	}
	db := approver.compiler.Store.DB
	if _, err := NewSQLLocalTrialConfigRetention(ctx, db); err != nil || !localTrialProjectionAvailable(ctx, db) {
		return nil, enrollment.ErrDenied
	}
	return port, nil
}

// Explicit private encoding: the public owner type intentionally has json:"-"
// fields. This is a custody fingerprint, not a remotely accepted authority.
// Candidate bytes/hash belong to the sealed artifact and first approval.
func localTrialRetentionScope(a LocalTrialConfigAdmission) ([]byte, error) {
	if _, err := localTrialApprovalBinding(a, a.trial(strings.Repeat("0", 64)), a.ID, a.TrialUntilMs); err != nil {
		return nil, enrollment.ErrDenied
	}
	b := a.Binding
	value := map[string]any{
		"id": a.ID, "actor": a.Actor, "action": a.Action, "preview": a.PreviewID, "previewHash": a.PreviewHash,
		"owner": a.Owner, "grantHash": a.GrantHash, "capabilitiesHash": a.CapabilitiesHash, "incarnation": a.GrantIncarnation,
		"createdAtMs": a.CreatedAtMs, "trialUntilMs": a.TrialUntilMs, "restoreUntilMs": a.RestoreUntilMs,
		"binding": map[string]any{
			"trialId": b.TrialID, "device": b.OwnDevice, "key": b.KeyThumbprint, "serviceAuthority": b.ServiceAuthority,
			"authorizationBinding": b.AuthorizationBinding, "epoch": b.SecurityEpoch, "floor": b.RevocationFloor,
			"revision": b.BaselinePolicyRevision, "envelopeHash": b.BaselineEnvelopeHash, "contentHash": b.BaselineContentHash,
			"proposalHash": b.ProposalHash, "authorityNotBeforeMs": b.TrialAuthorityNotBeforeMs, "authorityUntilMs": b.TrialAuthorityUntilMs,
			"baselineNotBeforeMs": b.BaselineNotBeforeMs, "baselineOfflineUntilMs": b.BaselineOfflineUntilMs,
			"baselineAuthorityUntilMs": b.BaselineAuthorityUntilMs,
		},
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 8192 {
		return nil, enrollment.ErrDenied
	}
	return raw, nil
}

func localTrialRetentionInput(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, anchor time.Time) ([]byte, int64, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || anchor.Before(time.UnixMilli(1)) || !anchor.Before(time.UnixMilli(localtrial.MaxInteger-15000)) {
		return nil, 0, enrollment.ErrDenied
	}
	raw, err := localTrialRetentionScope(a)
	return raw, anchor.UnixMilli(), err
}

func (s *SQLLocalTrialConfigRetention) RetainFirst(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, sealed []byte, anchor time.Time) ([]byte, error) {
	raw, at, err := localTrialRetentionInput(ctx, tx, a, anchor)
	if s == nil || err != nil || len(sealed) < 29 || len(sealed) > localTrialConfigArtifactLimit+28 {
		return nil, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var first []byte
	err = tx.QueryRowContext(ctx, `SELECT public.managed_local_trial_config_retain($1,$2,$3)`, raw, sealed, at).Scan(&first)
	if err != nil || len(first) < 29 || len(first) > localTrialConfigArtifactLimit+28 || ctx.Err() != nil {
		clear(first)
		return nil, enrollment.ErrUnavailable
	}
	return first, nil
}

func (s *SQLLocalTrialConfigRetention) LoadFirst(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, anchor time.Time) (LocalTrialFirstCompact, error) {
	raw, at, err := localTrialRetentionInput(ctx, tx, a, anchor)
	if s == nil || err != nil {
		return LocalTrialFirstCompact{}, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var r LocalTrialFirstCompact
	err = tx.QueryRowContext(ctx, `SELECT * FROM public.managed_local_trial_config_load($1,$2)`, raw, at).
		Scan(&r.Compact, &r.Hash, &r.AuditBefore, &r.AuditAfter, &r.AuditCount)
	if err != nil || ctx.Err() != nil || (r != (LocalTrialFirstCompact{}) && !r.valid(r.AuditBefore)) {
		return LocalTrialFirstCompact{}, enrollment.ErrUnavailable
	}
	return r, nil
}

func (s *SQLLocalTrialConfigRetention) RecordFirst(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, r LocalTrialFirstCompact, anchor time.Time) (LocalTrialFirstCompact, error) {
	raw, at, err := localTrialRetentionInput(ctx, tx, a, anchor)
	if s == nil || err != nil || !r.valid(r.AuditBefore) || !archiveAdmissionDigest(r.AuditBefore) {
		return LocalTrialFirstCompact{}, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var first LocalTrialFirstCompact
	err = tx.QueryRowContext(ctx, `SELECT * FROM public.managed_local_trial_config_record($1,$2,$3,$4)`, raw, r.Compact, r.AuditBefore, at).
		Scan(&first.Compact, &first.Hash, &first.AuditBefore, &first.AuditAfter, &first.AuditCount)
	if err != nil || ctx.Err() != nil || first != r {
		return LocalTrialFirstCompact{}, enrollment.ErrUnavailable
	}
	return first, nil
}

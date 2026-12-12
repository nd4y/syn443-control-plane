package deviceprovisioning

import (
	"context"
	"database/sql"
	_ "embed"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

//go:embed local_trial_policy_store.sql
var localTrialPolicyStoreSchema string

// LocalTrialPolicyStoreOwnerDefinitions is opt-in after projection custody.
// No worker, owner command or automatic migration installs these functions.
func LocalTrialPolicyStoreOwnerDefinitions() []string { return []string{localTrialPolicyStoreSchema} }

// SQLLocalTrialPolicyStore exposes only the restricted projection and permit
// ports. It neither authenticates the original admission nor verifies JWS:
// the independent read authority and POLICY custody must surround these calls.
type SQLLocalTrialPolicyStore struct {
	db *sql.DB
}

var _ LocalTrialPolicyPermitStore = (*SQLLocalTrialPolicyStore)(nil)

func (*SQLLocalTrialPolicyStore) String() string     { return "SQLLocalTrialPolicyStore([restricted])" }
func (s *SQLLocalTrialPolicyStore) GoString() string { return s.String() }

// Check the actual connection on each transaction, including after reconnect
// or privilege changes. The DEFINER functions also enforce session identity.
const localTrialPolicyRoleCheck = `SELECT current_user=session_user AND current_user='syn443_identity_publisher'
 AND NOT has_schema_privilege(current_user,'public','CREATE')
 AND has_function_privilege(current_user,'public.managed_local_trial_policy_projection(bytea,bigint)','EXECUTE')
 AND has_function_privilege(current_user,'public.managed_local_trial_policy_permit(bytea,bigint,text,text)','EXECUTE')
 AND NOT has_function_privilege(current_user,'public.managed_local_trial_config_lock(bytea,bigint)','EXECUTE')
 AND NOT has_sequence_privilege(current_user,'public.managed_local_trial_config_incarnation_sequence','USAGE,SELECT,UPDATE')
 AND NOT EXISTS(SELECT 1 FROM (VALUES('managed_local_trial_policy_permits'),('managed_local_trial_approval_projections'),
    ('managed_local_trial_config_retentions'),('managed_local_trial_config_approvals'),('managed_local_trial_config_incarnations')) t(name)
 WHERE has_table_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 OR has_any_column_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,REFERENCES'))`

func NewSQLLocalTrialPolicyStore(ctx context.Context, db *sql.DB) (*SQLLocalTrialPolicyStore, error) {
	if ctx == nil || ctx.Err() != nil || db == nil {
		return nil, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var permitted bool
	if ConfigurationRuntimeRole(step, db, true) != nil || db.QueryRowContext(step, localTrialPolicyRoleCheck).Scan(&permitted) != nil || !permitted || step.Err() != nil {
		return nil, enrollment.ErrDenied
	}
	return &SQLLocalTrialPolicyStore{db: db}, nil
}

func (s *SQLLocalTrialPolicyStore) BeginPolicyRead(ctx context.Context) (*sql.Tx, error) {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil {
		return nil, enrollment.ErrDenied
	}
	// The caller owns the five-second context through commit. Waiting on the
	// admission lock must not pin a snapshot from before a concurrent winner.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	var permitted bool
	if tx.QueryRowContext(ctx, localTrialPolicyRoleCheck).Scan(&permitted) != nil || !permitted || ctx.Err() != nil {
		_ = tx.Rollback()
		return nil, enrollment.ErrDenied
	}
	return tx, nil
}

// Every returned audit has exactly one row checked by the restricted function.
// All fields, including the service-specific digest links, come from that row.
func appendTrialPolicyAudit(args []any, audit *LocalTrialPolicyAudit) []any {
	return append(args, &audit.ID, &audit.Actor, &audit.Action, &audit.Target, &audit.RequestID, &audit.Outcome, &audit.BeforeHash, &audit.AfterHash)
}

func (s *SQLLocalTrialPolicyStore) LockPolicyProjection(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, anchor time.Time) (LocalTrialPolicyProjection, error) {
	raw, at, err := localTrialRetentionInput(ctx, tx, a, anchor)
	if s == nil || s.db == nil || err != nil {
		return LocalTrialPolicyProjection{}, enrollment.ErrDenied
	}
	var p LocalTrialPolicyProjection
	args := []any{&p.AdmissionID, &p.ScopeHash, &p.CiphertextHash, &p.RetainedAtMs, &p.AuthorityUntilMs,
		&p.CandidateContentHash, &p.TrialHash, &p.ArtifactHash, &p.Compact, &p.CompactHash, &p.PreviewExpiresAtMs, &p.ApprovalUntilMs}
	for _, audit := range []*LocalTrialPolicyAudit{&p.Retention, &p.Approval, &p.Projection} {
		args = appendTrialPolicyAudit(args, audit)
	}
	err = tx.QueryRowContext(ctx, `SELECT * FROM public.managed_local_trial_policy_projection($1,$2)`, raw, at).Scan(args...)
	if err != nil || ctx.Err() != nil || p.AdmissionID != a.ID {
		return LocalTrialPolicyProjection{}, enrollment.ErrUnavailable
	}
	p.Retention.Count, p.Approval.Count, p.Projection.Count = 1, 1, 1
	return p, nil
}

func (s *SQLLocalTrialPolicyStore) policyPermit(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, p LocalTrialPolicyProjection, proposal *LocalTrialFirstCompact, anchor time.Time) (LocalTrialPolicyPermitRecord, error) {
	var zero LocalTrialPolicyPermitRecord
	raw, at, err := localTrialRetentionInput(ctx, tx, a, anchor)
	if s == nil || s.db == nil || err != nil || p.AdmissionID != a.ID || len(p.CompactHash) != 43 || !archiveAdmissionDigest(p.CompactHash) {
		return zero, enrollment.ErrDenied
	}
	var value any
	if proposal != nil {
		if !proposal.valid(p.CompactHash) {
			return zero, enrollment.ErrDenied
		}
		value = proposal.Compact
	}
	var rec LocalTrialPolicyPermitRecord
	args := appendTrialPolicyAudit([]any{&rec.First.Compact, &rec.First.Hash}, &rec.Audit)
	err = tx.QueryRowContext(ctx, `SELECT * FROM public.managed_local_trial_policy_permit($1,$2,$3,$4)`, raw, at, p.CompactHash, value).Scan(args...)
	if err != nil || ctx.Err() != nil {
		return zero, enrollment.ErrUnavailable
	}
	if rec == zero && proposal == nil {
		return zero, nil
	}
	rec.Audit.Count = 1
	rec.First.AuditBefore, rec.First.AuditAfter, rec.First.AuditCount = rec.Audit.BeforeHash, rec.Audit.AfterHash, rec.Audit.Count
	if !rec.First.valid(p.CompactHash) || !rec.Audit.matches(a, "configuration.local-trial.issue", "issued", p.CompactHash, rec.First.Hash) {
		return zero, enrollment.ErrUnavailable
	}
	return rec, nil
}

func (s *SQLLocalTrialPolicyStore) LockPolicyPermit(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, p LocalTrialPolicyProjection, anchor time.Time) (LocalTrialPolicyPermitRecord, error) {
	return s.policyPermit(ctx, tx, a, p, nil, anchor)
}

func (s *SQLLocalTrialPolicyStore) PutFirstPolicyPermit(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, p LocalTrialPolicyProjection, row LocalTrialFirstCompact, anchor time.Time) error {
	_, err := s.policyPermit(ctx, tx, a, p, &row, anchor)
	return err
}

package deviceprovisioning

import (
	"context"
	"crypto/elliptic"
	"database/sql"
	_ "embed"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

// Optional owner migrations. Integration must first install the immutable
// CONFIG approval table and private admission-authority projection. No init,
// connection, worker, environment variable or runtime enabling occurs here.
//
//go:embed support_status_policy_issue_schema.sql
var SupportStatusPolicyIssueSchema string

//go:embed support_status_policy_issue_roles.sql
var SupportStatusPolicyIssueRoles string

// SupportStatusPolicyIssuer issues at most one permit from a bounded SQL
// candidate set. It never opens original control credentials or an owner DSN.
type SupportStatusPolicyIssuer struct {
	store  *enrollment.Store
	head   supportstatusauthority.EpochHead
	issuer supportstatusstore.Issuer
}

func (*SupportStatusPolicyIssuer) String() string   { return "SupportStatusPolicyIssuer([redacted])" }
func (*SupportStatusPolicyIssuer) GoString() string { return "SupportStatusPolicyIssuer([redacted])" }

func NewSupportStatusPolicyIssuer(store *enrollment.Store, head supportstatusauthority.EpochHead,
	issuer supportstatusstore.Issuer) (*SupportStatusPolicyIssuer, error) {
	p := &SupportStatusPolicyIssuer{store: store, head: head, issuer: issuer}
	if store == nil || store.DB == nil || head == nil || !p.trustedKey() {
		return nil, enrollment.ErrDenied
	}
	return p, nil
}

func (p *SupportStatusPolicyIssuer) trustedKey() bool {
	key := p.issuer.PolicyKey
	root := p.issuer.PolicyRoots[p.issuer.PolicyKeyID]
	if key == nil || key.Curve != elliptic.P256() || root == nil || !key.PublicKey.Equal(root) || len(p.issuer.ConfigRoots) == 0 {
		return false
	}
	for _, config := range p.issuer.ConfigRoots {
		if config != nil && key.PublicKey.Equal(config) {
			return false
		}
	}
	return true
}

func supportStatusPolicyIssueRole(ctx context.Context, db *sql.DB) error {
	if ConfigurationRuntimeRole(ctx, db, true) != nil {
		return enrollment.ErrDenied
	}
	for _, table := range []string{"managed_support_status_commands", "managed_support_status_approvals", "managed_support_status_permits", "managed_support_status_results"} {
		var unsafe bool
		if db.QueryRowContext(ctx, `SELECT has_table_privilege(current_user,$1,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		 OR has_any_column_privilege(current_user,$1,'SELECT,INSERT,UPDATE,REFERENCES')`, table).Scan(&unsafe) != nil || unsafe {
			return enrollment.ErrDenied
		}
	}
	for _, signature := range []string{
		"public.managed_support_status_policy_candidate(bigint,bigint)",
		"public.managed_support_status_policy_finish(text,bigint,bigint,text,text,bytea,bigint,bigint)",
	} {
		var allowed bool
		if db.QueryRowContext(ctx, `SELECT has_function_privilege(current_user,$1,'EXECUTE')`, signature).Scan(&allowed) != nil || !allowed {
			return enrollment.ErrDenied
		}
	}
	var private bool
	if db.QueryRowContext(ctx, `SELECT has_function_privilege(current_user,'public.managed_support_status_policy_scope(text,bigint,bigint)','EXECUTE')`).Scan(&private) != nil || private {
		return enrollment.ErrDenied
	}
	return nil
}

func supportStatusPolicyIssueError(err error) error {
	var code interface{ SQLState() string }
	if errors.Is(err, sql.ErrNoRows) || errors.As(err, &code) && code.SQLState() == "42501" {
		return enrollment.ErrDenied
	}
	return enrollment.ErrUnavailable
}

// RunOnce returns only whether a first permit was committed. Already issued
// commands are not selected again, so a lost reply cannot re-sign or starve a
// later candidate. No role or key material is inferred from request data.
func (p *SupportStatusPolicyIssuer) RunOnce(ctx context.Context, now time.Time) (bool, error) {
	if p == nil || p.store == nil || p.store.DB == nil || p.head == nil || ctx == nil ||
		now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(supportstatus.MaxInteger)) {
		return false, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if supportStatusPolicyIssueRole(ctx, p.store.DB) != nil {
		return false, enrollment.ErrDenied
	}
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	head, err := p.head(ctx)
	if err != nil || head < 1 || head > supportstatus.MaxInteger || ctx.Err() != nil {
		return false, enrollment.ErrDenied
	}
	tx, err := p.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	var commandRaw, approvalRaw []byte
	var requestHash, requester string
	var approvalUntil, authorityUntil int64
	err = tx.QueryRowContext(ctx, `SELECT command,request_hash,requested_by,approval,approval_until_ms,authority_until_ms
	 FROM public.managed_support_status_policy_candidate($1,$2)`, head, current().UnixMilli()).
		Scan(&commandRaw, &requestHash, &requester, &approvalRaw, &approvalUntil, &authorityUntil)
	defer clear(commandRaw)
	defer clear(approvalRaw)
	if errors.Is(err, sql.ErrNoRows) {
		again, headErr := p.head(ctx)
		if headErr != nil || again != head || ctx.Err() != nil {
			return false, enrollment.ErrDenied
		}
		return false, nil
	}
	if err != nil {
		return false, supportStatusPolicyIssueError(err)
	}
	command, err := supportstatus.DecodeCommand(commandRaw)
	hash, hashErr := supportstatus.RequestHash(command)
	if err != nil || hashErr != nil || hash != requestHash || command.SecurityEpoch != head ||
		len(approvalRaw) == 0 || len(approvalRaw) > supportstatus.MaxSignedBytes || !p.trustedKey() {
		return false, enrollment.ErrDenied
	}
	approval, err := policy.VerifySupportStatusApproval(string(approvalRaw), command, requester, p.issuer.ConfigRoots, current())
	if err != nil || approval.ExpiresAtMs != approvalUntil || authorityUntil > supportstatus.MaxInteger ||
		authorityUntil <= current().UnixMilli() {
		return false, enrollment.ErrDenied
	}
	permitRaw, err := policy.IssueSupportStatusPermit(command, requester, string(approvalRaw), p.issuer.ConfigRoots,
		p.issuer.PolicyKeyID, p.issuer.PolicyKey, min(approvalUntil, authorityUntil), current())
	if err != nil {
		return false, enrollment.ErrDenied
	}
	permit, err := policy.VerifySupportStatusPermit(permitRaw, command, p.issuer.PolicyRoots, current())
	if err != nil || permit.ExpiresAtMs > min(approvalUntil, authorityUntil) {
		return false, enrollment.ErrDenied
	}
	again, err := p.head(ctx)
	if err != nil || again != head || ctx.Err() != nil {
		return false, enrollment.ErrDenied
	}
	var created bool
	err = tx.QueryRowContext(ctx, `SELECT public.managed_support_status_policy_finish($1,$2,$3,$4,$5,$6,$7,$8)`,
		command.CommandID, head, current().UnixMilli(), requestHash, identity.Hash(approvalRaw), []byte(permitRaw),
		permit.IssuedAtMs, permit.ExpiresAtMs).Scan(&created)
	if err != nil {
		return false, supportStatusPolicyIssueError(err)
	}
	again, err = p.head(ctx)
	if err != nil || again != head || ctx.Err() != nil || current().UnixMilli() >= permit.ExpiresAtMs ||
		current().UnixMilli() >= authorityUntil {
		return false, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return false, enrollment.ErrUnavailable
	}
	return created, nil
}

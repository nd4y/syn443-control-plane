package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"database/sql"
	_ "embed"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportreconnectstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

//go:embed support_reconnect_policy_schema.sql
var reconnectPolicySchema string

//go:embed support_reconnect_policy_roles.sql
var reconnectPolicyRoles string

// SupportReconnectPolicyIssuer uses an existing restricted publisher
// connection. It accepts an independently trusted external epoch and a POLICY
// key whose public point cannot be a configured CONFIG signing root.
type SupportReconnectPolicyIssuer struct {
	store  *enrollment.Store
	head   supportstatusauthority.EpochHead
	issuer supportreconnectstore.Issuer
}

func (*SupportReconnectPolicyIssuer) String() string {
	return "SupportReconnectPolicyIssuer([redacted])"
}
func (*SupportReconnectPolicyIssuer) GoString() string {
	return "SupportReconnectPolicyIssuer([redacted])"
}

func NewSupportReconnectPolicyIssuer(store *enrollment.Store, head supportstatusauthority.EpochHead,
	issuer supportreconnectstore.Issuer) (*SupportReconnectPolicyIssuer, error) {
	if store == nil || store.DB == nil || head == nil || !validReconnectPolicyKeySet(issuer) {
		return nil, enrollment.ErrDenied
	}
	return &SupportReconnectPolicyIssuer{store: store, head: head, issuer: issuer}, nil
}

func validReconnectPolicyPublicKey(key *ecdsa.PublicKey) bool {
	return key != nil && key.Curve == elliptic.P256() && key.X != nil && key.Y != nil &&
		elliptic.P256().IsOnCurve(key.X, key.Y)
}

func validReconnectPolicyKeySet(issuer supportreconnectstore.Issuer) bool {
	key := issuer.PolicyKey
	root := issuer.PolicyRoots[issuer.PolicyKeyID]
	if key == nil || key.D == nil || !validReconnectPolicyPublicKey(&key.PublicKey) ||
		!validReconnectPolicyPublicKey(root) || !key.PublicKey.Equal(root) || len(issuer.ConfigRoots) == 0 {
		return false
	}
	for _, root := range issuer.ConfigRoots {
		if !validReconnectPolicyPublicKey(root) || key.PublicKey.Equal(root) {
			return false
		}
	}
	return true
}

func verifyReconnectPolicyRole(ctx context.Context, tx *sql.Tx) error {
	var allowed bool
	err := tx.QueryRowContext(ctx, `SELECT current_user='syn443_identity_publisher' AND session_user='syn443_identity_publisher'
	 AND NOT has_schema_privilege(current_user,'public','CREATE')
	 AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=current_user
	  AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
	  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
	 AND NOT has_function_privilege(current_user,'public.managed_support_reconnect_policy_scope(text,bigint,bigint)','EXECUTE')
	 AND NOT EXISTS(SELECT 1 FROM (VALUES('public.managed_support_reconnect_commands'),('public.managed_support_reconnect_approvals'),
	  ('public.managed_support_reconnect_permits'),('public.managed_support_reconnect_admission_proofs')) AS forbidden(tbl)
	  WHERE has_table_privilege(current_user,forbidden.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
	   OR has_any_column_privilege(current_user,forbidden.tbl,'SELECT,INSERT,UPDATE,REFERENCES'))`).Scan(&allowed)
	if err != nil || !allowed {
		return enrollment.ErrDenied
	}
	return nil
}

// RunOnce commits at most one first permit. A successful retry finds no new
// candidate. A commit with uncertain final authority returns unavailable so
// callers cannot present it as a confirmed issuance.
func (p *SupportReconnectPolicyIssuer) RunOnce(ctx context.Context, now time.Time) (bool, error) {
	if p == nil || p.store == nil || p.store.DB == nil || ctx == nil || ctx.Err() != nil ||
		now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(supportstatus.MaxInteger)) || !validReconnectPolicyKeySet(p.issuer) {
		return false, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	epoch, err := readSupportStatusEpoch(step, p.head)
	if err != nil {
		return false, err
	}
	tx, err := p.store.DB.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return false, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	if err := verifyReconnectPolicyRole(step, tx); err != nil {
		return false, err
	}
	var raw, approved []byte
	var requestHash string
	var live supportstatus.ReconnectBinding
	var operator supportstatus.ReconnectOperatorBinding
	var approvedUntil int64
	err = tx.QueryRowContext(step, `SELECT command,request_hash,requested_by,grant_incarnation,approval,approval_until_ms,authority_until_ms
	 FROM public.managed_support_reconnect_policy_candidate($1,$2)`, epoch, current().UnixMilli()).
		Scan(&raw, &requestHash, &operator.RequesterHash, &operator.GrantIncarnation, &approved, &approvedUntil, &live.UntilMs)
	defer clear(raw)
	defer clear(approved)
	if errors.Is(err, sql.ErrNoRows) {
		confirmed, headErr := readSupportStatusEpoch(step, p.head)
		if headErr != nil || confirmed != epoch {
			return false, enrollment.ErrDenied
		}
		return false, nil
	}
	if err != nil {
		return false, supportStatusConfigSQLError(err)
	}
	command, err := supportstatus.DecodeReconnectCommand(raw)
	computed, hashErr := supportstatus.ReconnectRequestHash(command)
	if err != nil || hashErr != nil || computed != requestHash || command.SecurityEpoch != epoch ||
		len(approved) == 0 || len(approved) > supportstatus.MaxSignedBytes {
		return false, enrollment.ErrDenied
	}
	live.TargetDevice, live.KeyThumbprint, live.AuthorizationBinding = command.TargetDevice, command.KeyThumbprint, command.AuthorizationBinding
	live.SecurityEpoch, live.RevocationFloor = command.SecurityEpoch, command.RevocationFloor
	operator.UntilMs = live.UntilMs
	approval, err := policy.VerifySupportReconnectApproval(string(approved), command, operator, p.issuer.ConfigRoots, current())
	if err != nil || approval.ExpiresAtMs != approvedUntil {
		return false, enrollment.ErrDenied
	}
	compact, err := policy.IssueSupportReconnectPermit(command, string(approved), p.issuer.ConfigRoots,
		p.issuer.PolicyKeyID, p.issuer.PolicyKey, live, operator, current())
	if err != nil {
		return false, enrollment.ErrDenied
	}
	permit, err := policy.VerifySupportReconnectPermit(compact, command, live, p.issuer.PolicyRoots, current())
	if err != nil || permit.ExpiresAtMs > approvedUntil {
		return false, enrollment.ErrDenied
	}
	confirmed, err := readSupportStatusEpoch(step, p.head)
	if err != nil || confirmed != epoch {
		return false, enrollment.ErrDenied
	}
	var created bool
	err = tx.QueryRowContext(step, `SELECT public.managed_support_reconnect_policy_finish($1,$2,$3,$4,$5,$6,$7,$8)`,
		command.CommandID, epoch, current().UnixMilli(), requestHash, identity.Hash(approved), []byte(compact),
		permit.IssuedAtMs, permit.ExpiresAtMs).Scan(&created)
	if err != nil {
		return false, supportStatusConfigSQLError(err)
	}
	confirmed, err = readSupportStatusEpoch(step, p.head)
	if err != nil || confirmed != epoch || current().UnixMilli() >= permit.ExpiresAtMs {
		return false, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return false, enrollment.ErrUnavailable
	}
	confirmed, err = readSupportStatusEpoch(step, p.head)
	if err != nil || confirmed != epoch || current().UnixMilli() >= permit.ExpiresAtMs {
		return false, enrollment.ErrUnavailable
	}
	return created, nil
}

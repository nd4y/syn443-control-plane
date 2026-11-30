package enrollment

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// DiagnosticPermitPublisher lives in the ordinary POLICY-key worker. It
// consumes CONFIG-key approvals using only the existing public CONFIG roots.
type DiagnosticPermitPublisher struct {
	Store       *Store
	ConfigRoots map[string]*ecdsa.PublicKey
	KeyID       string
	Key         *ecdsa.PrivateKey
}

func (*DiagnosticPermitPublisher) String() string   { return "DiagnosticPermitPublisher([redacted])" }
func (*DiagnosticPermitPublisher) GoString() string { return "DiagnosticPermitPublisher([redacted])" }

func (p *DiagnosticPermitPublisher) RunOnce(ctx context.Context, now time.Time) error {
	if ctx == nil || ctx.Err() != nil || now.IsZero() || p == nil || p.Store == nil || p.Store.DB == nil ||
		len(p.ConfigRoots) == 0 || len(p.ConfigRoots) > 4 || p.Key == nil || p.KeyID == "" {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := p.Store.RuntimeRole(ctx, true); err != nil {
		return err
	}
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	rows, err := p.Store.DB.QueryContext(ctx, `SELECT window_id,device FROM public.diagnostic_window_issue_candidates($1,'')`, current().UnixMilli())
	if err != nil {
		return ErrUnavailable
	}
	type candidate struct{ id, device string }
	var pending []candidate
	for rows.Next() {
		var job candidate
		if err = rows.Scan(&job.id, &job.device); err != nil {
			rows.Close()
			return ErrUnavailable
		}
		pending = append(pending, job)
	}
	rows.Close()
	if rows.Err() != nil {
		return ErrUnavailable
	}
	for _, job := range pending {
		if err := p.issue(ctx, job.id, job.device, current); err != nil {
			return err
		}
	}
	return nil
}

func (p *DiagnosticPermitPublisher) issue(ctx context.Context, id, selectedDevice string, current func() time.Time) error {
	tx, err := p.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	// Keep the same explicit account-then-device lock order as ordinary device
	// session reads. The scoped SQL projection locks the window and creator ACL
	// only after the identity rows are stable.
	var owner, locked string
	err = tx.QueryRowContext(ctx, `SELECT owner FROM identity_devices WHERE id=$1`, selectedDevice).Scan(&owner)
	if err == nil {
		err = tx.QueryRowContext(ctx, `SELECT owner FROM identity_accounts WHERE owner=$1 FOR SHARE`, owner).Scan(&locked)
	}
	if err == nil {
		err = tx.QueryRowContext(ctx, `SELECT id FROM identity_devices WHERE id=$1 AND owner=$2 FOR SHARE`, selectedDevice, owner).Scan(&locked)
	}
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	var device, actor, binding, signedApproval, thumbprint, grant string
	var requestedAt, expires, revision int64
	var sealedPolicy []byte
	err = tx.QueryRowContext(ctx, `SELECT device,requester,binding_hash,requested_at_ms,expires_at_ms,approval,thumbprint,
	  grant_hash,policy_revision,encrypted_policy FROM public.diagnostic_window_issue_candidates($1,$2)`,
		current().UnixMilli(), id).Scan(&device, &actor, &binding, &requestedAt, &expires, &signedApproval, &thumbprint,
		&grant, &revision, &sealedPolicy)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	now := current()
	approval, err := policy.VerifyDiagnosticApproval(signedApproval, p.ConfigRoots, now)
	if err != nil || device != selectedDevice || approval.WindowID != id || approval.TargetDevice != device || approval.RequestedBy != actor ||
		approval.BindingHash != binding || approval.RequestedAtMs != requestedAt ||
		binding != identity.Hash([]byte(thumbprint+"\x00"+grant)) || expires <= now.UnixMilli() {
		return nil
	}
	bundle, err := p.Store.Open(sealedPolicy, "publication/v1/"+device+"/"+formatInt(revision))
	if err != nil {
		return nil
	}
	defer clear(bundle)
	signedPermit, permit, err := policy.IssueDiagnosticPermit(string(bundle), approval, thumbprint, p.KeyID, p.Key, expires, now)
	if err != nil {
		return nil
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO managed_diagnostic_window_permits(window_id,expires_at_ms,signed_permit)
	  VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, id, permit.ExpiresAtMs, signedPermit); err != nil {
		return ErrUnavailable
	}
	if current().UnixMilli() >= permit.ExpiresAtMs || tx.Commit() != nil {
		return ErrUnavailable
	}
	return nil
}

// optionalDeviceDiagnosticPermit runs inside the ordinary DPoP-bound device
// transaction. A rolling schema upgrade or invalid optional record cannot
// invalidate delivery of the already authorized ordinary publication.
func optionalDeviceDiagnosticPermit(ctx context.Context, tx *sql.Tx, device, thumbprint, grant string, now time.Time) (string, error) {
	if _, err := tx.ExecContext(ctx, "SAVEPOINT diagnostic_window_read"); err != nil {
		return "", err
	}
	var signed sql.NullString
	binding := identity.Hash([]byte(thumbprint + "\x00" + grant))
	if err := tx.QueryRowContext(ctx, `SELECT public.diagnostic_window_device_permit($1,$2,$3)`, now.UnixMilli(), device, binding).
		Scan(&signed); err != nil {
		if _, err = tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT diagnostic_window_read"); err != nil {
			return "", err
		}
		signed = sql.NullString{}
	}
	if _, err := tx.ExecContext(ctx, "RELEASE SAVEPOINT diagnostic_window_read"); err != nil {
		return "", err
	}
	return signed.String, nil
}

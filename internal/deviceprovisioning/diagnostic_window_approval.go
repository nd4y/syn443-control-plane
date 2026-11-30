package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func diagnosticReceiptAAD(windowID string) string { return "diagnostic-window/v1/receipt/" + windowID }

type diagnosticAdmission struct {
	id, device, requester, binding, thumbprint, grant string
	ttl                                               int
	requested, expires, admissionUntil                int64
	receipt                                           []byte
}

func (diagnosticAdmission) String() string   { return "DiagnosticAdmission([redacted])" }
func (diagnosticAdmission) GoString() string { return "DiagnosticAdmission([redacted])" }

const diagnosticCandidates = `SELECT window_id,device,requester,binding_hash,ttl_seconds,requested_at_ms,
 expires_at_ms,admission_until_ms,receipt,thumbprint,grant_hash
 FROM diagnostic_window_approval_candidates($1,$2)`

func readDiagnosticAdmission(row interface{ Scan(...any) error }) (diagnosticAdmission, error) {
	var job diagnosticAdmission
	err := row.Scan(&job.id, &job.device, &job.requester, &job.binding, &job.ttl,
		&job.requested, &job.expires, &job.admissionUntil, &job.receipt, &job.thumbprint, &job.grant)
	return job, err
}

// RunDiagnosticApprovalOnce operates in the administrative CONFIG-key worker.
// It neither receives the device policy key nor reads or writes VPN publications.
func (p *ConfigurationPublisher) RunDiagnosticApprovalOnce(ctx context.Context, now time.Time) error {
	if ctx == nil || ctx.Err() != nil || now.IsZero() || p == nil || p.Store == nil || p.Store.DB == nil ||
		p.Key == nil || p.Roots[p.KeyID] == nil || !p.Roots[p.KeyID].Equal(&p.Key.PublicKey) || p.Verifier == nil {
		return enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := ConfigurationRuntimeRole(ctx, p.Store.DB, true); err != nil {
		return err
	}
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	if _, err := p.Store.DB.ExecContext(ctx, `DELETE FROM managed_diagnostic_window_admissions r
	  WHERE r.window_id IN (SELECT window_id FROM managed_diagnostic_window_admissions
	    WHERE expires_at_ms<=$1 ORDER BY expires_at_ms LIMIT 16)`, now.UnixMilli()); err != nil {
		return enrollment.ErrUnavailable
	}
	rows, err := p.Store.DB.QueryContext(ctx, diagnosticCandidates, current().UnixMilli(), "")
	if err != nil {
		return enrollment.ErrUnavailable
	}
	var jobs []diagnosticAdmission
	for rows.Next() {
		job, err := readDiagnosticAdmission(rows)
		if err != nil {
			rows.Close()
			return enrollment.ErrUnavailable
		}
		jobs = append(jobs, job)
	}
	rows.Close()
	if rows.Err() != nil {
		return enrollment.ErrUnavailable
	}
	for _, job := range jobs {
		if err := p.approveDiagnosticWindow(ctx, job, current); err != nil {
			return err
		}
	}
	return nil
}

func (p *ConfigurationPublisher) approveDiagnosticWindow(ctx context.Context, job diagnosticAdmission, current func() time.Time) error {
	if job.binding != identity.Hash([]byte(job.thumbprint+"\x00"+job.grant)) {
		return nil
	}
	raw, err := p.Store.Open(job.receipt, diagnosticReceiptAAD(job.id))
	if err != nil {
		return nil
	}
	defer clear(raw)
	var original invitation.Receipt
	if identity.DecodeConfiguration(raw, &original) != nil {
		return nil
	}
	actor, envelope, until, err := verifyConfigurationReceipt(ctx, p.Verifier, original, p.Origin, p.AssuranceACR, current())
	if err != nil || actor != job.requester || envelope.Action != diagnosticWindowCreate ||
		identity.Hash([]byte(envelope.Action+"\x00"+actor+"\x00"+envelope.RequestID)) != job.id {
		return nil
	}
	var input diagnosticWindowInput
	var ttl int
	if identity.DecodeConfiguration(envelope.Payload, &input) != nil || input.ID != job.device || input.WindowID != nil ||
		json.Unmarshal(input.TTLSeconds, &ttl) != nil || ttl != job.ttl || job.requested < original.AcceptedAt*1000 ||
		job.requested-original.AcceptedAt*1000 > 6000 {
		return nil
	}
	tx, err := p.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	live, err := readDiagnosticAdmission(tx.QueryRowContext(ctx, diagnosticCandidates, current().UnixMilli(), job.id))
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return enrollment.ErrUnavailable
	}
	if live.device != job.device || live.requester != job.requester || live.binding != job.binding ||
		live.ttl != job.ttl || live.requested != job.requested || !bytes.Equal(live.receipt, job.receipt) ||
		live.binding != identity.Hash([]byte(live.thumbprint+"\x00"+live.grant)) {
		return nil
	}
	at := current()
	if at.UnixMilli() >= min(until*1000, live.admissionUntil, live.expires) {
		return nil
	}
	approval, err := policy.SignDiagnosticApproval(policy.DiagnosticApproval{
		WindowID: live.id, TargetDevice: live.device, BindingHash: live.binding, RequestedBy: live.requester,
		RequestedAtMs: live.requested, ApprovedAtMs: at.UnixMilli(),
		ExpiresAtMs: min(live.expires, live.requested+int64(ttl)*1000),
	}, p.KeyID, p.Key, at)
	if err != nil {
		return enrollment.ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO managed_diagnostic_window_approvals(window_id,approval)
	  VALUES($1,$2) ON CONFLICT DO NOTHING`, live.id, approval); err != nil {
		return enrollment.ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM managed_diagnostic_window_admissions WHERE window_id=$1`, live.id); err != nil {
		return enrollment.ErrUnavailable
	}
	if current().UnixMilli() >= min(until*1000, live.admissionUntil, live.expires) || tx.Commit() != nil {
		return enrollment.ErrUnavailable
	}
	return nil
}

package deviceprovisioning

import (
	"context"
	_ "embed"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// ArchiveGetSchema is installed by the explicit archive owner upgrade only.
//
//go:embed support_archive_get.sql
var ArchiveGetSchema string

type archiveStateView struct {
	CommandID    string `json:"commandId"`
	State        string `json:"state"`
	TargetDevice string `json:"targetDevice"`
}

func (archiveStateView) String() string   { return "ArchiveState([redacted])" }
func (archiveStateView) GoString() string { return "ArchiveState([redacted])" }

// A read is a new authenticated operation. It neither replays the request
// receipt nor extends the original admission, permit or storage deadlines.
func (c *ConfigurationControl) getArchive(ctx context.Context, receipt invitation.Receipt, current func() time.Time) (any, error) {
	if !bootstrap.ValidOrigin(c.Origin) {
		return nil, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	scope, err := verifyArchiveAction(ctx, c.Verifier, receipt, c.Origin, c.AssuranceACR, current(), supportarchive.GetGrant)
	if err != nil {
		return nil, err
	}
	before, err := c.SupportArchive.Epoch(ctx)
	if err != nil || before < 1 || before > supportstatus.MaxInteger {
		return nil, enrollment.ErrUnavailable
	}
	tx, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	if err := archiveControlRole(ctx, tx); err != nil {
		return nil, err
	}
	at := current().UnixMilli()
	if at < scope.AcceptedAtMs || at >= scope.PrincipalUntilMs {
		return nil, enrollment.ErrDenied
	}
	var state string
	var until int64
	err = tx.QueryRowContext(ctx, `SELECT state,response_until_ms
		FROM public.managed_support_archive_control_get($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		scope.Actor, scope.RequestID, scope.Device, scope.CommandID, scope.BodyHash, scope.AcceptedAtMs,
		scope.PrincipalUntilMs, before, at).Scan(&state, &until)
	if err != nil {
		return nil, supportStatusAdmissionError(err)
	}
	if (state != "pending" && state != "stored" && state != "expired") || until > scope.PrincipalUntilMs {
		return nil, enrollment.ErrUnavailable
	}
	valid := func() bool {
		head, err := c.SupportArchive.Epoch(ctx)
		return err == nil && head == before && ctx.Err() == nil && current().UnixMilli() < until
	}
	if !valid() {
		return nil, enrollment.ErrUnavailable
	}
	if tx.Commit() != nil || !valid() {
		return nil, enrollment.ErrUnavailable
	}
	return archiveStateView{CommandID: scope.CommandID, State: state, TargetDevice: scope.Device}, nil
}

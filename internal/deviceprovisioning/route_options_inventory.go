package deviceprovisioning

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

// This is the same exact action/device grant required by command admission.
// A broad inventory grant or wildcard alone must not expose these options.
func routeOptionsGrantUntil(ctx context.Context, tx *sql.Tx, actor, device string, at time.Time) (int64, error) {
	if archiveControlRole(ctx, tx) != nil {
		return 0, enrollment.ErrDenied
	}
	var until int64
	err := tx.QueryRowContext(ctx, `SELECT expires FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3 AND expires>$4 FOR SHARE`, actor, contract.RequestGrant, device, at.Unix()).Scan(&until)
	if err == sql.ErrNoRows {
		return 0, enrollment.ErrDenied
	}
	if err != nil {
		return 0, enrollment.ErrUnavailable
	}
	if until < 1 || until > contract.MaxInteger/1000 {
		return 0, enrollment.ErrDenied
	}
	return until, nil
}

func inventoryRouteOptions(raw []byte, device, key string, revision int64, activation *ConfigurationActivation, at time.Time, untilMs int64) *supportdiagnostic.RouteOptionsView {
	view := supportdiagnostic.UnavailableRouteOptions(at)
	if activation == nil || activation.State != "reported" || activation.PolicyRevision != revision || activation.ActivePolicyRevision != revision ||
		(activation.Outcome != "committed" && activation.Outcome != "degraded") || activation.ReceivedAtMs < 1 || activation.ReceivedAtMs > at.UnixMilli() {
		return &view
	}
	snapshot, err := supportdiagnostic.DecodeRouteOptionsSnapshot(raw, device, key, revision, at)
	if err != nil {
		return &view
	}
	view = supportdiagnostic.BoundedRouteOptions(snapshot, device, key, revision, at, untilMs)
	return &view
}

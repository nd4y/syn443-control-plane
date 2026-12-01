package deviceprovisioning

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type sqlReconnectOperator struct {
	admission *SQLReconnectAdmission
}

var _ ReconnectOperatorBackend = (*sqlReconnectOperator)(nil)
var _ reconnectOperatorEpochFence = (*sqlReconnectOperator)(nil)

// NewSupportReconnectOperator binds request admission to Control's existing
// restricted transaction and its independently trusted epoch source.
func NewSupportReconnectOperator(store *enrollment.Store, head supportstatusauthority.EpochHead) (ReconnectOperatorBackend, error) {
	admission, err := NewReconnectAdmission(store, head)
	if err != nil {
		return nil, err
	}
	return &sqlReconnectOperator{admission: admission}, nil
}

func (o *sqlReconnectOperator) Request(ctx context.Context, tx *sql.Tx, scope ReconnectOperatorScope, sealed []byte) (ReconnectOperatorMetadata, error) {
	view, err := o.admission.Request(ctx, tx, ReconnectAdmissionScope(scope), sealed)
	if err != nil {
		return ReconnectOperatorMetadata{}, err
	}
	return ReconnectOperatorMetadata{
		SchemaVersion: view.SchemaVersion,
		Action:        supportstatus.ReconnectAction,
		TargetDevice:  view.TargetDevice,
		CommandID:     view.CommandID,
		State:         view.State,
		RequestedAtMs: view.RequestedAtMs,
		ExpiresAtMs:   view.ExpiresAtMs,
	}, nil
}

func (o *sqlReconnectOperator) RevalidateOriginal(ctx context.Context, tx *sql.Tx, scope ReconnectOperatorScope, now time.Time) error {
	return o.admission.RevalidateOriginal(ctx, tx, ReconnectAdmissionScope(scope), now)
}

func (o *sqlReconnectOperator) reconnectEpoch(ctx context.Context) (int64, error) {
	return o.admission.epoch(ctx)
}

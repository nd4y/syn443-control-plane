package supportstatusstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// Metadata reads the command/receipt only: never result bytes, snapshot, signing
// material or admission incarnation. Guard must authorize the exact get action
// for this caller/device independently of original request authority.
func (s *Store) Metadata(ctx context.Context, actor, requestID, id string, now time.Time) (supportstatus.Command, supportstatus.Receipt, error) {
	if !digest(actor) || !identifier.MatchString(requestID) {
		return supportstatus.Command{}, supportstatus.Receipt{}, supportstatus.ErrInvalid
	}
	current := advancing(now)
	tx, err := s.begin(ctx, id)
	if err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	defer tx.Rollback()
	prior, err := read(ctx, tx, id, false)
	if errors.Is(err, sql.ErrNoRows) {
		return supportstatus.Command{}, supportstatus.Receipt{}, ErrDenied
	}
	if err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, ErrUnavailable
	}
	check := Check{Action: supportstatus.GetGrant, Actor: actor, RequestID: requestID, RequestedBy: prior.actor,
		InputHash: prior.inputHash, Command: prior.command, RequestGrantIncarnation: prior.incarnation}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	prior, err = serializeExisting(ctx, tx, prior)
	if err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	if err = audit(ctx, tx, check, check.Action, prior.receipt.RequestHash, current()); err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, err
	}
	if tx.Commit() != nil {
		return supportstatus.Command{}, supportstatus.Receipt{}, ErrUnavailable
	}
	return prior.command, prior.receipt, nil
}

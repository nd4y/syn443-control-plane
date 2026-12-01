package supportstatusstore

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// NewBound requires an independent current deployment epoch and preserves the
// exact operator grant incarnation from first creation. Historical unbound rows
// cannot be adopted. Guard still owns original sealed admission/MFA, caller
// action, session and active-policy checks; Reader does not authenticate them.
func NewBound(db *sql.DB, guard Guard, head supportstatusauthority.EpochHead) (*Store, error) {
	reader, err := supportstatusauthority.New(head)
	if err != nil {
		return nil, ErrDenied
	}
	store, err := New(db, guard)
	if err != nil {
		return nil, err
	}
	store.authority = reader
	return store, nil
}

// admit is only for a command absent before the command lock. The locked reread
// must still match this incarnation; no existing row can acquire a new binding.
func (s *Store) admit(ctx context.Context, tx *sql.Tx, check Check, at time.Time) (int64, error) {
	current := advancing(at)
	if err := s.revalidateGuard(ctx, tx, check, current()); err != nil {
		return 0, err
	}
	if s.authority == nil {
		return 0, nil
	}
	a, err := s.authority.Read(ctx, tx, check.Command.TargetDevice, check.RequestedBy, current())
	if err != nil || a.KeyThumbprint != check.Command.KeyThumbprint ||
		a.AuthorizationBinding != check.Command.AuthorizationBinding || a.SecurityEpoch != check.Command.SecurityEpoch ||
		a.RevocationFloor != check.Command.RevocationFloor {
		return 0, ErrDenied
	}
	return a.RequestGrantIncarnation, nil
}

func (s *Store) authorize(ctx context.Context, tx *sql.Tx, check Check, at time.Time) error {
	// An unbound fixture entry cannot downgrade a bound command, and the strict
	// entry never guesses an original incarnation for a historical null row.
	if (s.authority == nil) != (check.RequestGrantIncarnation == 0) {
		return ErrDenied
	}
	current := advancing(at)
	if err := s.revalidateGuard(ctx, tx, check, current()); err != nil {
		return err
	}
	if s.authority != nil {
		if _, err := s.authority.Check(ctx, tx, check.Command, check.RequestedBy, check.RequestGrantIncarnation, current()); err != nil {
			return ErrDenied
		}
	}
	return nil
}

// A new admission needs the normative minimum remaining authority even after
// lock/audit waits. Exact retries never acquire a fresh lifetime requirement.
func (s *Store) newLifetime(ctx context.Context, tx *sql.Tx, check Check, at time.Time) error {
	if s.authority == nil {
		return nil
	}
	current := advancing(at)
	a, err := s.authority.Check(ctx, tx, check.Command, check.RequestedBy, check.RequestGrantIncarnation, current())
	if err != nil || a.UntilMs-current().UnixMilli() < supportstatus.MinTTLSeconds*1000 {
		return ErrDenied
	}
	return nil
}

func (s *Store) permitUntil(ctx context.Context, tx *sql.Tx, guard IssuanceGuard, check Check, at time.Time) (int64, error) {
	current := advancing(at)
	until, err := guard.PermitUntil(ctx, tx, check, current())
	if err != nil {
		return 0, ErrDenied
	}
	if s.authority != nil {
		a, err := s.authority.Check(ctx, tx, check.Command, check.RequestedBy, check.RequestGrantIncarnation, current())
		if err != nil {
			return 0, ErrDenied
		}
		until = min(until, a.UntilMs)
	}
	return until, nil
}

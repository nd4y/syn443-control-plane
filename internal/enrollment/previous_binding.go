package enrollment

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// The old issuer grants no account-wide authority. Its key and device ID
// cannot be reused by an unrelated owner, even after the window closes.
func (old *PreviousDevice) overlaps(owner, device, jkt string) bool {
	return old != nil && (device == old.DeviceID || jkt == old.Thumbprint || owner == Owner(old.Issuer, old.Subject))
}

func (old *PreviousDevice) permitsBinding(owner, device, jkt string, now int64) bool {
	return old != nil && now < old.Until && device == old.DeviceID && jkt == old.Thumbprint &&
		owner == Owner(old.Issuer, old.Subject)
}

// The account is already locked. Lock the exact approved row before a nonce
// or cached reply can escape. Missing, revoked and pending rows must never
// fall through to ordinary registration or pending-evidence replacement.
func (s *Store) lockPreviousEnrollment(ctx context.Context, tx *sql.Tx, a *account, p identity.Principal, now int64) error {
	old := s.PreviousDevice
	if old == nil || p.Issuer != old.Issuer && p.Thumbprint != old.Thumbprint {
		return nil
	}
	if p.Issuer != old.Issuer || p.Subject != old.Subject || p.Thumbprint != old.Thumbprint ||
		p.Expires <= now || !p.HasScope("syn443.enroll") || old.Until <= now {
		return ErrDenied
	}
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id FROM identity_devices
		WHERE id=$1 AND owner=$2 AND jkt=$3 AND active AND approved FOR UPDATE`,
		old.DeviceID, a.Owner, p.Thumbprint).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	a.Until = min(a.Until, old.Until)
	return nil
}

// For pre-transition receipts, keep the same credentials and generation,
// but never return a lifetime beyond the new upper bound. Recheck after
// waiting on locks before committing a rotation or a fresh login.
func (s *Store) finishSession(tx *sql.Tx, a account, jkt string, value Session, now, started time.Time, admissionUntil int64) (Session, error) {
	if old := s.PreviousDevice; old.overlaps(a.Owner, value.DeviceID, jkt) {
		at := now.Add(time.Since(started))
		if !old.permitsBinding(a.Owner, value.DeviceID, jkt, at.Unix()) || at.Unix() >= admissionUntil {
			return Session{}, ErrDenied
		}
		value.RefreshUntilMs = min(value.RefreshUntilMs, a.Until*1000, old.Until*1000)
		value.AccessUntilMs = min(value.AccessUntilMs, value.RefreshUntilMs)
		if value.AccessUntilMs <= at.UnixMilli() {
			return Session{}, ErrDenied
		}
	}
	return value, tx.Commit()
}

package enrollment

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// Only the enrolled device can use the replacement login. This association
// is deliberately private to device authentication. The verified principal
// and the issuer/subject from which web and administrative ACLs are derived
// are never rewritten.
func (old *PreviousDevice) reservedLogin(p identity.Principal) bool {
	return old != nil && (p.Issuer == old.Issuer || p.Thumbprint == old.Thumbprint ||
		old.replacement() && p.Issuer == old.PrimaryIssuer && p.Subject == old.PrimarySubject)
}

func (old *PreviousDevice) loginOwner(p identity.Principal, now int64) (string, error) {
	if old.reservedLogin(p) {
		if !old.matchesLogin(p, now) {
			return "", ErrDenied
		}
		return Owner(old.Issuer, old.Subject), nil
	}
	if old.replacement() && p.Issuer != old.PrimaryIssuer {
		return "", ErrDenied
	}
	return Owner(p.Issuer, p.Subject), nil
}

// A permanent database deadline is never an ordinary account grant. Neither
// dropping the pin nor deploying it ahead of the grant may switch this owner
// to a different login path. Web-only accounts do not use device admission.
func (old *PreviousDevice) matchesDeviceTerm(a account) bool {
	pinned := old.permanent() && a.Owner == Owner(old.Issuer, old.Subject)
	return pinned == (a.Until == PermanentDeviceUntil)
}

// Called with the original account locked, both on admission and in the
// independent publisher. The replacement login must be dedicated to this
// binding. Even a disabled or web-only account would be another authority.
func (old *PreviousDevice) checkReplacementAccount(ctx context.Context, tx *sql.Tx, a account) error {
	if !old.matchesDeviceTerm(a) {
		return ErrDenied
	}
	if !old.replacement() {
		return nil
	}
	primary := Owner(old.PrimaryIssuer, old.PrimarySubject)
	if a.Owner == primary {
		return ErrDenied
	}
	if a.Owner != Owner(old.Issuer, old.Subject) {
		return nil
	}
	if a.Limit != 1 || a.Until > old.Until {
		return ErrDenied
	}
	var isolated bool
	err := tx.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM identity_accounts WHERE owner=$1 AND issuer=$2 AND subject=$3)
		AND NOT EXISTS (SELECT 1 FROM identity_accounts WHERE owner=$4 OR (issuer=$5 AND subject=$6))
		AND NOT EXISTS (SELECT 1 FROM identity_devices WHERE owner=$1 AND active AND id<>$7)`,
		a.Owner, old.Issuer, old.Subject, primary, old.PrimaryIssuer, old.PrimarySubject, old.DeviceID).Scan(&isolated)
	if err != nil {
		return err
	}
	if !isolated {
		return ErrDenied
	}
	return nil
}

// Only the API has SELECT on chat_admins. Holding the parent account FOR
// UPDATE also excludes inserting a referencing role until this transaction
// completes. Even a disabled row could later be re-enabled.
func (old *PreviousDevice) checkReplacementAccess(ctx context.Context, tx *sql.Tx, a account) error {
	if !old.replacement() {
		return nil
	}
	if err := old.checkReplacementAccount(ctx, tx, a); err != nil {
		return err
	}
	var hasRole bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM chat_admins WHERE owner=$1)`, a.Owner).Scan(&hasRole); err != nil {
		return err
	}
	if hasRole {
		return ErrDenied
	}
	return nil
}

// The old issuer grants no account-wide authority. Its key and device ID
// cannot be reused by an unrelated owner, even after the window closes.
func (old *PreviousDevice) overlaps(owner, device, jkt string) bool {
	return old != nil && (device == old.DeviceID || jkt == old.Thumbprint || owner == Owner(old.Issuer, old.Subject) ||
		old.replacement() && owner == Owner(old.PrimaryIssuer, old.PrimarySubject))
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
	if !old.matchesDeviceTerm(*a) {
		return ErrDenied
	}
	if !old.reservedLogin(p) {
		return nil
	}
	if !old.matchesLogin(p, now) || a.Owner != Owner(old.Issuer, old.Subject) {
		return ErrDenied
	}
	if err := old.checkReplacementAccess(ctx, tx, *a); err != nil {
		return err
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

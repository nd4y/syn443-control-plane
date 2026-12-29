//go:build postgres

package invitation

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestSQLInvitationRecipientUsesCurrentAccountAndSignedService(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	start := f.now.Unix()
	request := RecipientRequest{Owner: f.owner}
	read := func() Recipient {
		t.Helper()
		value, err := f.adminCall(t, "invite.recipient.get", request)
		recipient, ok := value.(Recipient)
		if err != nil || !ok || recipient.Owner != f.owner || recipient.GrantHash != f.grant ||
			recipient.ServiceID != "service-a" || recipient.BootstrapRevision != 1 {
			t.Fatal("expected current account and signed service for the first device")
		}
		return recipient
	}
	denied := func() {
		t.Helper()
		value, err := f.adminCall(t, "invite.recipient.get", request)
		if !errors.Is(err, ErrDenied) || value != nil && value != (Recipient{}) {
			t.Fatal("unavailable account exposed a recipient")
		}
	}

	// The initial wildcard grant is intentional. A first invitation cannot
	// depend on an already enrolled device or an existing invitation.
	var previous int64
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT second FROM catalog_clock WHERE id=true`).Scan(&previous); err != nil {
		t.Fatal(err)
	}
	observed := start + 120
	if _, err := fixtureOwner.ExecContext(ctx, `UPDATE catalog_clock SET second=$1 WHERE id=true`, observed); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := fixtureOwner.ExecContext(ctx, `UPDATE catalog_clock SET second=$1 WHERE id=true`, previous); err != nil {
			t.Error("could not restore the catalog clock", err)
		}
	}()
	if got := read(); got.ObservedAt != observed || got.MaximumExpires != observed+600 {
		t.Fatal("recipient ignored the catalog clock or the ten-minute ceiling")
	}

	account := func(enabled bool, until int64) {
		t.Helper()
		result, err := fixtureOwner.ExecContext(ctx, `UPDATE identity_accounts SET enabled=$2,valid_until=$3 WHERE owner=$1`,
			f.owner, enabled, until)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			t.Fatal("expected one fixture account")
		}
	}
	account(false, observed+600)
	denied()
	account(true, observed)
	denied()
	account(true, observed+1)
	if got := read(); got.ObservedAt != observed || got.MaximumExpires != observed+1 {
		t.Fatal("recipient extended the last second of an account grant")
	}

	// The fixture descriptor lasts one hour. Move only the signed request
	// time and operator credentials, leaving the original descriptor intact.
	account(true, start+7200)
	f.now = time.Unix(start+3599, 0)
	f.v.p.AuthTime, f.v.p.Expires = f.now.Unix(), f.now.Unix()+300
	if got := read(); got.ObservedAt != start+3599 || got.MaximumExpires != start+3600 {
		t.Fatal("recipient exceeded the lifetime of its signed descriptor")
	}
	f.now = f.now.Add(time.Second)
	denied()

	var unchanged bool
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM managed_invitations)
		AND NOT EXISTS(SELECT FROM identity_devices) AND NOT EXISTS(SELECT FROM identity_sessions)`).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("recipient lookup allocated an invitation, device or session", err)
	}
}

func TestSQLInvitationRecipientRejectsMFAExpiredDuringAccountWait(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	lock, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	var pid int
	var admitted int64
	if err := lock.QueryRowContext(ctx, `SELECT pg_backend_pid(),floor(extract(epoch FROM clock_timestamp()))::bigint
		FROM identity_accounts WHERE owner=$1 FOR UPDATE`, f.owner).Scan(&pid, &admitted); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(admitted, 0)
	expires := admitted + 4
	f.v.p.AuthTime = expires - 600
	if f.v.p.MFAUntil(f.admin.AssuranceACR, now) != expires || f.v.p.Expires <= expires {
		t.Fatal("only MFA should expire while the account is locked")
	}

	payload, err := json.Marshal(RecipientRequest{Owner: f.owner})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(Envelope{Version: 1, Action: "invite.recipient.get", RequestID: pairTestRequestID(t), Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	proof := signed(t, f.key, f.admin.ControlOrigin+"/v1/control/action", token, "", raw, now)
	done := make(chan struct{})
	var value any
	var dispatchErr error
	go func() {
		defer close(done)
		value, dispatchErr = f.admin.Dispatch(ctx, token, proof, raw, now)
	}()
	defer func() {
		cancel()
		_ = lock.Rollback()
		<-done
	}()

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		var second int64
		err := fixtureOwner.QueryRowContext(ctx, `SELECT
			EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND usename='syn443_control_api'
				AND wait_event_type='Lock' AND $1::int=ANY(pg_blocking_pids(pid))),
			floor(extract(epoch FROM clock_timestamp()))::bigint`, pid).Scan(&blocked, &second)
		if err != nil || second >= expires {
			t.Fatal("did not observe a recipient lookup waiting with fresh MFA", err)
		}
		if blocked {
			break
		}
		select {
		case <-done:
			t.Fatal("recipient lookup returned before the account lock was released")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if _, err := lock.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,$1::double precision-extract(epoch FROM clock_timestamp())::double precision))`, float64(expires)); err != nil {
		t.Fatal(err)
	}
	var released int64
	if err := lock.QueryRowContext(ctx, `SELECT floor(extract(epoch FROM clock_timestamp()))::bigint`).Scan(&released); err != nil ||
		released < expires || released >= f.v.p.Expires {
		t.Fatal("account lock must span MFA expiry only", err)
	}
	if err := lock.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if !errors.Is(dispatchErr, ErrDenied) || value != nil && value != (Recipient{}) {
			t.Fatal("an expired MFA grant allowed a recipient lookup")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

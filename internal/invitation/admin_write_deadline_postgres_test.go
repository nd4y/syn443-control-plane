//go:build postgres

package invitation

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestSQLInvitationIssueAndRevokeWaitForFreshAuthority(t *testing.T) {
	f := newFixture(t)
	claim, _ := f.claim(t, f.issue(t))
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	var original string
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT xmin::text FROM managed_invitations
		WHERE id=$1 AND owner=$2 AND version=$3 AND NOT revoked AND claim_jkt IS NOT NULL AND approval_receipt IS NULL`,
		claim.ID, f.owner, claim.Version).Scan(&original); err != nil {
		t.Fatal("expected a pending invitation", err)
	}

	lock, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var jobs sync.WaitGroup
	defer func() {
		cancel()
		_ = lock.Rollback()
		jobs.Wait()
	}()
	var lockPID int
	var admitted int64
	if err := lock.QueryRowContext(ctx, `SELECT pg_backend_pid(),floor(extract(epoch FROM clock_timestamp()))::bigint
		FROM identity_accounts WHERE owner=$1 FOR UPDATE`, f.owner).Scan(&lockPID, &admitted); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(admitted, 0)
	expires := admitted + 4
	f.v.p.AuthTime = expires - 600
	if f.v.p.MFAUntil(f.admin.AssuranceACR, now) != expires || f.v.p.Expires <= expires || claim.Expires <= expires {
		t.Fatal("only MFA should expire while both requests wait")
	}

	type result struct {
		action string
		err    error
	}
	done := make(chan result, 2)
	start := func(action string, payload any) {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(Envelope{Version: 1, Action: action, RequestID: pairTestRequestID(t), Payload: body})
		if err != nil {
			t.Fatal(err)
		}
		proof := signed(t, f.key, f.admin.ControlOrigin+"/v1/control/action", token, "", raw, now)
		jobs.Go(func() {
			_, err := f.admin.Dispatch(ctx, token, proof, raw, now)
			done <- result{action, err}
		})
	}
	start("invite.issue", IssueRequest{
		Owner: f.owner, GrantHash: f.grant, Expires: admitted + 600,
		ServiceID: "service-a", BootstrapRevision: 1,
	})
	start("invite.revoke", Mutation{ID: claim.ID, Version: claim.Version})

	// PostgreSQL can queue the second tuple waiter behind the first one.
	// Count only sessions blocked directly or through that first waiter.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting int
		var second int64
		err := fixtureOwner.QueryRowContext(ctx, `WITH waiting AS (
			SELECT pid,pg_blocking_pids(pid) AS blockers FROM pg_stat_activity
			WHERE datname=current_database() AND usename='syn443_control_api' AND wait_event_type='Lock'
		)
		SELECT count(*),floor(extract(epoch FROM clock_timestamp()))::bigint
		FROM waiting w WHERE $1::int=ANY(w.blockers) OR EXISTS (
			SELECT FROM waiting first_waiter WHERE first_waiter.pid=ANY(w.blockers) AND $1::int=ANY(first_waiter.blockers)
		)`, lockPID).Scan(&waiting, &second)
		if err != nil || second >= expires {
			t.Fatal("did not observe both requests waiting with fresh MFA", err)
		}
		if waiting == 2 {
			break
		}
		select {
		case early := <-done:
			t.Fatal(early.action, "returned before releasing the account lock", early.err)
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
		released < expires || released >= f.v.p.Expires || released >= claim.Expires {
		t.Fatal("account lock must span MFA expiry only", err)
	}
	if err := lock.Commit(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case got := <-done:
			if !errors.Is(got.err, ErrDenied) {
				t.Errorf("%s did not deny expired MFA: %v", got.action, got.err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}

	// The original row version must be untouched, and no new issue may exist.
	var unchanged bool
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*)=1 AND count(*) FILTER (
		WHERE id=$1 AND version=$2 AND NOT revoked AND xmin::text=$3
	)=1 FROM managed_invitations`, claim.ID, claim.Version, original).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("expired MFA changed the pending invitation or created another one", err)
	}
}

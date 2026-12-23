//go:build postgres

package invitation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// Hold a real row lock until the identity API is demonstrably waiting, then
// cross the deadline on either the database clock or the durable time floor.
func expireWhileWaiting(t *testing.T, query, id string, expires int64, wallClock bool, expected error, call func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	lock, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	var pid int
	if err = lock.QueryRowContext(ctx, query, id).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var result error
	go func() {
		defer close(done)
		result = call(ctx)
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
		err = fixtureOwner.QueryRowContext(ctx, `SELECT
			EXISTS(SELECT FROM pg_stat_activity WHERE usename='syn443_identity_api' AND $1::int=ANY(pg_blocking_pids(pid))),
			GREATEST(second,floor(extract(epoch FROM clock_timestamp()))::bigint) FROM identity_clock WHERE id=true`, pid).Scan(&blocked, &second)
		if err != nil || second >= expires {
			t.Fatal("could not observe the request waiting before expiry", err)
		}
		if blocked {
			break
		}
		select {
		case <-done:
			t.Fatal("request returned before the row lock was released", result)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if wallClock {
		_, err = lock.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,$1::double precision-extract(epoch FROM clock_timestamp())::double precision))`, float64(expires))
	} else {
		_, err = lock.ExecContext(ctx, `UPDATE identity_clock SET second=$1 WHERE id=true`, expires)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = lock.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if !errors.Is(result, expected) {
			t.Fatal("late request missed the expected deadline", result)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestSQLInvitationClaimExpiryWhileWaiting(t *testing.T) {
	f := newFixture(t)
	var second int64
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT floor(extract(epoch FROM clock_timestamp()))::bigint`).Scan(&second); err != nil {
		t.Fatal(err)
	}
	value, err := f.adminCall(t, "invite.issue", IssueRequest{f.owner, f.grant, max(second, f.now.Unix()) + 4, "service-a", 1})
	if err != nil {
		t.Fatal(err)
	}
	issued := value.(Issued)
	invite, err := bootstrap.AuthenticateLink(issued.Link, f.root, bootstrap.Floor{}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(Claim{pairTestRequestID(t), invite.Code, identity.PublicJWK(&f.phone.PublicKey), []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}})
	if err != nil {
		t.Fatal(err)
	}
	origin := invite.Descriptor.APIOrigin
	proof := signed(t, f.phone, origin+"/v1/invitations/claim", "", "", raw, f.now)
	var state ClaimState
	expireWhileWaiting(t, `SELECT pg_backend_pid() FROM identity_accounts WHERE owner=$1 FOR UPDATE`, f.owner, issued.Expires, true, ErrExpired, func(ctx context.Context) error {
		var e error
		state, e = f.device.Claim(ctx, "service-a", origin, raw, proof, f.now)
		return e
	})
	var untouched bool
	err = fixtureOwner.QueryRowContext(t.Context(), `SELECT version=$2 AND claim_jkt IS NULL AND claim_request IS NULL
		AND claim_hash IS NULL AND claim_payload IS NULL AND claim_receipt IS NULL AND pair_code IS NULL
		AND claim_nonce IS NULL AND claimed_at IS NULL FROM managed_invitations WHERE id=$1`, issued.ID, issued.Version).Scan(&untouched)
	if err != nil || !untouched || state != (ClaimState{}) {
		t.Fatal("late claim returned or persisted a reservation", err)
	}
	replacementCounts(t, f, 0, 0, 0)
}

func readyForCompletion(t *testing.T, f *fixture) (*enrollment.API, ClaimState, []byte) {
	t.Helper()
	api, publisher := replacementServices(t, f)
	claim, _ := f.claim(t, f.issue(t))
	view, err := f.adminCall(t, "invite.approve", Approval{ID: claim.ID, Version: claim.Version, Thumbprint: pairTestThumbprint(t, f.phone), PairCode: claim.PairCode})
	requireInvitationWithoutPairCode(t, view, err, claim.ID, "provisioning", claim.Version+1)
	device := replacementBind(t, f, publisher.Store, claim)
	if err = publisher.RunOnce(t.Context(), f.now); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(DeviceRequest{ID: claim.ID, RequestID: pairTestRequestID(t)})
	if err != nil {
		t.Fatal(err)
	}
	proof := signed(t, f.phone, api.Origin+"/v1/invitations/status", "", claim.Nonce, raw, f.now)
	ready, err := f.device.Status(t.Context(), api.Origin, raw, proof, f.now)
	if err != nil || ready.State != "ready" || ready.DeviceID != device {
		t.Fatal("expected a published device ready for its first session", err)
	}
	return api, ready, raw
}

func TestSQLInvitationCompletionExpiryWhileWaiting(t *testing.T) {
	f := newFixture(t)
	api, ready, raw := readyForCompletion(t, f)
	proof := signed(t, f.phone, api.Origin+"/v1/invitations/complete", "", ready.Nonce, raw, f.now)
	// This wait is inside InvitedSession, after the initial invitation check.
	var session enrollment.Session
	expireWhileWaiting(t, `SELECT pg_backend_pid() FROM identity_devices WHERE id=$1 FOR UPDATE`, ready.DeviceID, ready.Expires, false, ErrExpired, func(ctx context.Context) error {
		var e error
		session, e = f.device.Complete(ctx, api.Store, api.Origin, raw, proof, f.now)
		return e
	})
	var untouched bool
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT version=$2 AND final_session IS NULL AND final_request IS NULL
		AND final_hash IS NULL AND finalized_at IS NULL FROM managed_invitations WHERE id=$1`, ready.ID, ready.Version).Scan(&untouched)
	if err != nil || !untouched || session != (enrollment.Session{}) {
		t.Fatal("late completion returned or recorded credentials", err)
	}
	replacementCounts(t, f, 0, 1, 0)
}

func TestSQLInvitationCompletionRetryAfterInviteExpiry(t *testing.T) {
	f := newFixture(t)
	api, ready, raw := readyForCompletion(t, f)
	complete := func(at time.Time) (enrollment.Session, error) {
		proof := signed(t, f.phone, api.Origin+"/v1/invitations/complete", "", ready.Nonce, raw, at)
		return f.device.Complete(t.Context(), api.Store, api.Origin, raw, proof, at)
	}
	first := time.Unix(ready.Expires-1, 0)
	session, err := complete(first)
	if err != nil || session.DeviceID != ready.DeviceID || session.AccessToken == "" || session.RefreshToken == "" {
		t.Fatal("valid first completion failed", err)
	}
	if retry, err := complete(first.Add(time.Second)); err != nil || retry != session {
		t.Fatal("could not recover the original session after invitation expiry", err)
	}
	if retry, err := complete(first.Add(180 * time.Second)); !errors.Is(err, enrollment.ErrConflict) || retry != (enrollment.Session{}) {
		t.Fatal("expired cached response was recovered or replaced", err)
	}
	replacementCounts(t, f, 0, 1, 1)
}

func TestSQLInvitationCachedCompletionExpiresDuringDeviceWait(t *testing.T) {
	f := newFixture(t)
	api, ready, raw := readyForCompletion(t, f)
	proof := signed(t, f.phone, api.Origin+"/v1/invitations/complete", "", ready.Nonce, raw, f.now)
	first, err := f.device.Complete(t.Context(), api.Store, api.Origin, raw, proof, f.now)
	if err != nil || first.DeviceID != ready.DeviceID || first.AccessToken == "" {
		t.Fatal("first session unavailable", err)
	}
	var until int64
	if err = fixtureOwner.QueryRowContext(t.Context(), `SELECT expires FROM identity_requests
		WHERE kind='invite' AND session=(SELECT final_session FROM managed_invitations WHERE id=$1)`, ready.ID).Scan(&until); err != nil {
		t.Fatal(err)
	}
	retry := signed(t, f.phone, api.Origin+"/v1/invitations/complete", "", ready.Nonce, raw, f.now)
	var late enrollment.Session
	expireWhileWaiting(t, `SELECT pg_backend_pid() FROM identity_devices WHERE id=$1 FOR UPDATE`, ready.DeviceID, until, false, enrollment.ErrConflict, func(ctx context.Context) error {
		var e error
		late, e = f.device.Complete(ctx, api.Store, api.Origin, raw, retry, f.now)
		return e
	})
	if late != (enrollment.Session{}) {
		t.Fatal("expired cached session returned")
	}
	replacementCounts(t, f, 0, 1, 1)
}

func TestSQLInvitationSameKeyCannotReplaceClaim(t *testing.T) {
	f := newFixture(t)
	claim, raw := f.claim(t, f.issue(t))
	var original Claim
	if err := json.Unmarshal(raw, &original); err != nil {
		t.Fatal(err)
	}
	changedID, changedBody := original, original
	changedID.RequestID = pairTestRequestID(t)
	changedBody.Capabilities = append(append([]string(nil), original.Capabilities...), "route.health.v1")
	const origin = "https://api.example.invalid"
	submit := func(body []byte) (ClaimState, error) {
		proof := signed(t, f.phone, origin+"/v1/invitations/claim", "", "", body, f.now)
		return f.device.Claim(t.Context(), "service-a", origin, body, proof, f.now)
	}
	check := func(t *testing.T, want ClaimState) {
		t.Helper()
		for name, request := range map[string]Claim{"requestID": changedID, "body": changedBody} {
			body, err := json.Marshal(request)
			if err != nil || request.validate() != nil || bytes.Equal(raw, body) {
				t.Fatal("invalid changed claim fixture", name, err)
			}
			if value, err := submit(body); !errors.Is(err, ErrConflict) || value != (ClaimState{}) {
				t.Fatal("same key replaced the original claim", name, err)
			}
		}
		if value, err := submit(raw); err != nil || value != want {
			t.Fatal("exact claim retry did not preserve the binding", err)
		}
		replacementCounts(t, f, 1, 0, 0)
	}
	check(t, claim)
	view, err := f.adminCall(t, "invite.approve", Approval{ID: claim.ID, Version: claim.Version, Thumbprint: pairTestThumbprint(t, f.phone), PairCode: claim.PairCode})
	requireInvitationWithoutPairCode(t, view, err, claim.ID, "provisioning", claim.Version+1)
	claim.State = "provisioning"
	claim.Version++
	check(t, claim)
	want, err := original.EnrollmentRequest()
	if err != nil {
		t.Fatal(err)
	}
	publication, err := f.signer.Ready(t.Context(), claim.ID, f.verification(), f.now)
	if err != nil || !bytes.Equal(publication.Enrollment, want) {
		t.Fatal("signer did not retain the originally approved request", err)
	}
}

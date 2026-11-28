//go:build postgres

package invitation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestSQLInvitationPairCodeVisibleOnlyToClaimant(t *testing.T) {
	f := newFixture(t)
	claim, _ := f.claim(t, f.issue(t))
	thumb := pairTestThumbprint(t, f.phone)
	if len(claim.PairCode) != 6 {
		t.Fatal("the phone did not receive its six-digit confirmation code")
	}
	raw, err := json.Marshal(DeviceRequest{ID: claim.ID, RequestID: pairTestRequestID(t)})
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://api.example.invalid"
	proof := signed(t, f.phone, origin+"/v1/invitations/status", "", claim.Nonce, raw, f.now)
	phone, err := f.device.Status(t.Context(), origin, raw, proof, f.now)
	if err != nil || phone.PairCode != claim.PairCode || phone.Version != claim.Version {
		t.Fatal("bound device status lost the confirmation code", err)
	}
	phoneJSON, err := json.Marshal(phone)
	if err != nil {
		t.Fatal(err)
	}
	var phoneFields map[string]json.RawMessage
	var code string
	if err := json.Unmarshal(phoneJSON, &phoneFields); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(phoneFields["pairCode"], &code); err != nil || code != claim.PairCode {
		t.Fatal("device wire shape dropped the six-digit code", err)
	}

	get := Mutation{ID: claim.ID}
	value, err := f.adminCall(t, "invite.get", get)
	requireInvitationWithoutPairCode(t, value, err, claim.ID, "pending_approval", claim.Version)
	request := pairTestRequestID(t)
	approval := Approval{ID: claim.ID, Version: claim.Version, Thumbprint: thumb, PairCode: claim.PairCode}
	for i := 0; i < 2; i++ {
		value, err = pairTestApprove(t, f, request, approval)
		requireInvitationWithoutPairCode(t, value, err, claim.ID, "provisioning", claim.Version+1)
	}
	value, err = f.adminCall(t, "invite.get", get)
	requireInvitationWithoutPairCode(t, value, err, claim.ID, "provisioning", claim.Version+1)
	value, err = f.adminCall(t, "invite.revoke", Mutation{ID: claim.ID, Version: claim.Version + 1})
	requireInvitationWithoutPairCode(t, value, err, claim.ID, "revoked", claim.Version+2)
	value, err = f.adminCall(t, "invite.get", get)
	requireInvitationWithoutPairCode(t, value, err, claim.ID, "revoked", claim.Version+2)
}

func TestSQLInvitationPairCodeLockoutIsIdempotentAndReleasesOnlyItsSeat(t *testing.T) {
	f := newFixture(t)
	target, _ := f.claim(t, f.issue(t))
	targetThumb := pairTestThumbprint(t, f.phone)
	f.phone = pairTestKey(t)
	sibling, _ := f.claim(t, f.issue(t))
	f.phone = pairTestKey(t)
	queued := f.issue(t)
	link, err := bootstrap.AuthenticateLink(queued.Link, f.root, bootstrap.Floor{}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	claimRequest, err := json.Marshal(Claim{
		RequestID: pairTestRequestID(t), Code: link.Code, Key: identity.PublicJWK(&f.phone.PublicKey),
		Capabilities: []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	claimQueued := func() (ClaimState, error) {
		proof := signed(t, f.phone, link.Descriptor.APIOrigin+"/v1/invitations/claim", "", "", claimRequest, f.now)
		return f.device.Claim(t.Context(), "service-a", link.Descriptor.APIOrigin, claimRequest, proof, f.now)
	}
	if _, err := claimQueued(); !errors.Is(err, ErrDenied) {
		t.Fatal("two pending claims must occupy both seats", err)
	}

	wrong := Approval{ID: target.ID, Version: target.Version, Thumbprint: targetThumb, PairCode: wrongPairTestCode(target.PairCode)}
	stale := wrong
	stale.Version--
	if _, err := f.adminCall(t, "invite.approve", stale); !errors.Is(err, ErrConflict) {
		t.Fatal("a stale claim version was accepted", err)
	}
	foreign := wrong
	foreign.Thumbprint = pairTestThumbprint(t, f.phone)
	if _, err := f.adminCall(t, "invite.approve", foreign); !errors.Is(err, ErrConflict) {
		t.Fatal("another phone's key was accepted", err)
	}
	malformed := wrong
	malformed.PairCode = "00x000"
	if _, err := f.adminCall(t, "invite.approve", malformed); err == nil {
		t.Fatal("a non-decimal confirmation was accepted")
	}

	actor := f.v.p
	f.v.p.Methods = []string{"pwd"}
	_, err = f.adminCall(t, "invite.approve", wrong)
	f.v.p = actor
	if !errors.Is(err, ErrDenied) {
		t.Fatal("an approval without fresh MFA was accepted", err)
	}
	f.v.p.Subject = "synthetic-actor-without-invitation-access"
	_, err = f.adminCall(t, "invite.approve", wrong)
	f.v.p = actor
	if !errors.Is(err, ErrDenied) {
		t.Fatal("a different actor with no matching grant was accepted", err)
	}
	requirePairAttemptCount(t, target.ID, 0)

	first := pairTestRequestID(t)
	for i := 0; i < 3; i++ {
		if _, err := pairTestApprove(t, f, first, wrong); !errors.Is(err, ErrConflict) {
			t.Fatal("wrong confirmation or its exact replay did not conflict", err)
		}
		requirePairAttemptCount(t, target.ID, 1)
	}
	t.Run("append-only role guard", func(t *testing.T) {
		expectPairAttemptRoleFences(t, target.ID)
		requirePairAttemptCount(t, target.ID, 1)
	})

	for count := 2; count <= 5; count++ {
		if _, err := f.adminCall(t, "invite.approve", wrong); !errors.Is(err, ErrConflict) {
			t.Fatal("wrong confirmation attempt did not conflict", err)
		}
		requirePairAttemptCount(t, target.ID, count)
		if count < 5 {
			value, err := f.adminCall(t, "invite.get", Mutation{ID: target.ID})
			requireInvitationWithoutPairCode(t, value, err, target.ID, "pending_approval", target.Version)
		}
	}
	value, err := f.adminCall(t, "invite.get", Mutation{ID: target.ID})
	requireInvitationWithoutPairCode(t, value, err, target.ID, "revoked", target.Version+1)
	stillWrong := wrong
	stillWrong.Version++
	if _, err := f.adminCall(t, "invite.approve", stillWrong); !errors.Is(err, ErrDenied) {
		t.Fatal("further guesses must never bypass the lockout", err)
	}
	correct := stillWrong
	correct.PairCode = target.PairCode
	if _, err := f.adminCall(t, "invite.approve", correct); !errors.Is(err, ErrDenied) {
		t.Fatal("a correct code should not revive a locked invitation", err)
	}
	requirePairAttemptCount(t, target.ID, 5)
	value, err = f.adminCall(t, "invite.get", Mutation{ID: sibling.ID})
	requireInvitationWithoutPairCode(t, value, err, sibling.ID, "pending_approval", sibling.Version)
	requirePairAttemptCount(t, sibling.ID, 0)
	second, err := claimQueued()
	if err != nil || second.ID != queued.ID || second.State != "pending_approval" {
		t.Fatal("lockout did not free its seat for another claim", err)
	}
	var bound, sessions int
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM identity_devices), (SELECT count(*) FROM identity_sessions)`).Scan(&bound, &sessions); err != nil || bound != 0 || sessions != 0 {
		t.Fatal("rejected approval or pending claim created a bound device or a session", err)
	}
}

func TestSQLInvitationPairCodeValidFreshRequestWorksBeforeLockout(t *testing.T) {
	f := newFixture(t)
	claim, _ := f.claim(t, f.issue(t))
	thumb := pairTestThumbprint(t, f.phone)
	wrong := Approval{ID: claim.ID, Version: claim.Version, Thumbprint: thumb, PairCode: wrongPairTestCode(claim.PairCode)}
	var spent string
	for i := 0; i < 4; i++ {
		spent = pairTestRequestID(t)
		if _, err := pairTestApprove(t, f, spent, wrong); !errors.Is(err, ErrConflict) {
			t.Fatal("wrong code was accepted", err)
		}
	}
	requirePairAttemptCount(t, claim.ID, 4)
	correct := wrong
	correct.PairCode = claim.PairCode
	if _, err := pairTestApprove(t, f, spent, correct); !errors.Is(err, ErrConflict) {
		t.Fatal("changing a spent request to the correct code was accepted", err)
	}
	requirePairAttemptCount(t, claim.ID, 4)
	value, err := f.adminCall(t, "invite.approve", correct)
	requireInvitationWithoutPairCode(t, value, err, claim.ID, "provisioning", claim.Version+1)
}

func expectPairAttemptRoleFences(t *testing.T, id string) {
	t.Helper()
	const unchanged = `UPDATE managed_invitations SET pair_failure_requests=pair_failure_requests WHERE id=$1`
	if _, err := fixtureControl.Exec(unchanged, id); err != nil {
		t.Fatal("control role does not have its restricted pairing column permission", err)
	}
	const erase = `UPDATE managed_invitations SET pair_failure_requests='{}'::text[] WHERE id=$1`
	var pgError *pgconn.PgError
	if _, err := fixtureControl.Exec(erase, id); !errors.As(err, &pgError) || pgError.Code != "P0001" {
		t.Fatal("database guard permitted removal of a committed attempt", err)
	}
	for _, role := range []struct {
		name string
		db   *sql.DB
	}{{"identity API", fixtureDevice}, {"identity publisher", fixtureSigner}} {
		pgError = nil
		if _, err := role.db.Exec(unchanged, id); !errors.As(err, &pgError) || pgError.Code != "42501" {
			t.Fatal(role.name, "had write permission on the pairing column", err)
		}
	}
}

func TestSQLInvitationPairCodeMFAExpiryWhileWaitingNeverCharges(t *testing.T) {
	f := newFixture(t)
	claim, _ := f.claim(t, f.issue(t))
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	lock, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	var lockPID int
	var admissionSecond int64
	err = lock.QueryRowContext(ctx, `SELECT pg_backend_pid(),floor(extract(epoch FROM clock_timestamp()))::bigint
		FROM identity_accounts WHERE owner=$1 FOR UPDATE`, f.owner).Scan(&lockPID, &admissionSecond)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(admissionSecond, 0)
	expires := admissionSecond + 4
	f.v.p.AuthTime = expires - 600
	if f.v.p.MFAUntil(f.admin.AssuranceACR, now) != expires || f.v.p.Expires <= expires {
		t.Fatal("fixture must admit initial MFA and retain the access token beyond it")
	}
	approval := Approval{ID: claim.ID, Version: claim.Version, Thumbprint: pairTestThumbprint(t, f.phone), PairCode: wrongPairTestCode(claim.PairCode)}
	raw := pairTestApprovalEnvelope(t, pairTestRequestID(t), approval)
	proof := signed(t, f.key, f.admin.ControlOrigin+"/v1/control/action", token, "", raw, now)
	done := make(chan struct{})
	var approvalErr error
	go func() {
		defer close(done)
		_, approvalErr = f.admin.Dispatch(ctx, token, proof, raw, now)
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
			EXISTS(SELECT FROM pg_stat_activity WHERE usename='syn443_control_api' AND $1::int=ANY(pg_blocking_pids(pid))),
			floor(extract(epoch FROM clock_timestamp()))::bigint`, lockPID).Scan(&blocked, &second)
		if err != nil || second >= expires {
			t.Fatal("could not observe the admitted request waiting before MFA expiry", err)
		}
		if blocked {
			break
		}
		select {
		case <-done:
			t.Fatal("approval returned before the account lock was released", approvalErr)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if _, err = lock.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,$1::double precision-extract(epoch FROM clock_timestamp())::double precision))`, float64(expires)); err != nil {
		t.Fatal(err)
	}
	if err = lock.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if !errors.Is(approvalErr, ErrDenied) {
			t.Fatal("request with stale MFA consumed a pairing attempt", approvalErr)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	requirePairAttemptCount(t, claim.ID, 0)
	value, err := f.adminCall(t, "invite.get", Mutation{ID: claim.ID})
	requireInvitationWithoutPairCode(t, value, err, claim.ID, "pending_approval", claim.Version)
}

func requireInvitationWithoutPairCode(t *testing.T, value any, err error, id, state string, version int64) {
	t.Helper()
	view, ok := value.(View)
	if err != nil || !ok || view.ID != id || view.State != state || view.Version != version {
		t.Fatal("admin response has the wrong invitation state or version", err)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if _, present := fields["pairCode"]; present {
		t.Fatal("admin response exposed the phone-only field")
	}
}

func requirePairAttemptCount(t *testing.T, id string, want int) {
	t.Helper()
	var count int
	var opaqueRequests bool
	if err := fixtureOwner.QueryRow(`SELECT cardinality(pair_failure_requests), NOT EXISTS (
		SELECT FROM unnest(pair_failure_requests) AS attempt(hash) WHERE hash IS NULL OR hash !~ '^[A-Za-z0-9_-]{43}$'
	) FROM managed_invitations WHERE id=$1`, id).Scan(&count, &opaqueRequests); err != nil || count != want || !opaqueRequests {
		t.Fatalf("wrong bounded attempt count: got %d, want %d, opaque requests %t, error %v", count, want, opaqueRequests, err)
	}
}

func pairTestApprove(t *testing.T, f *fixture, request string, approval Approval) (any, error) {
	t.Helper()
	raw := pairTestApprovalEnvelope(t, request, approval)
	proof := signed(t, f.key, f.admin.ControlOrigin+"/v1/control/action", token, "", raw, f.now)
	return f.admin.Dispatch(t.Context(), token, proof, raw, f.now)
}

func pairTestApprovalEnvelope(t *testing.T, request string, approval Approval) []byte {
	t.Helper()
	payload, err := json.Marshal(approval)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(Envelope{Version: 1, Action: "invite.approve", RequestID: request, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func pairTestRequestID(t *testing.T) string {
	t.Helper()
	id, err := random()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func pairTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func pairTestThumbprint(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	thumb, err := identity.PublicJWK(&key.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	return thumb
}

func wrongPairTestCode(genuine string) string {
	if genuine == "000000" {
		return "111111"
	}
	return "000000"
}

//go:build postgres

package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

func configApprovalFixture(t *testing.T) (*ConfigurationPublisher, supportStatusApprovalScope, []byte, time.Time) {
	t.Helper()
	n, c, _, publisher := layerPublisherFixture(t)
	now := n.f.now
	requester := n.actor.ID
	requestID := identity.Hash([]byte("synthetic status config original request"))
	commandID, err := supportstatusstore.CommandID(requester, requestID)
	if err != nil {
		t.Fatal(err)
	}
	raw, token, proof := configurationCall(t, n, c, supportstatus.RequestGrant, requestID,
		supportstatus.Request{SchemaVersion: 1, Action: supportstatus.Action, TargetDevice: n.target.Device, TTLSeconds: 300})
	var env invitation.Envelope
	if err := identity.DecodeConfiguration(raw, &env); err != nil {
		t.Fatal(err)
	}
	original, err := json.Marshal(invitation.Receipt{
		Token: token, Proof: proof, URI: c.Origin + "/v1/control/action", Body: raw, AcceptedAt: now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sealed := c.Store.Seal(original, supportStatusAdmissionAAD(commandID))
	scope := supportStatusApprovalScope{
		Command: supportstatus.Command{
			SchemaVersion: 1, Action: supportstatus.Action, CommandID: commandID, TargetDevice: n.target.Device,
			KeyThumbprint: n.target.Thumbprint, AuthorizationBinding: identity.Hash([]byte(n.target.Thumbprint + "\x00" + n.target.GrantHash)),
			SecurityEpoch: 2, RevocationFloor: 3, RequestedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(5 * time.Minute).UnixMilli(),
		},
		RequestedBy: requester, RequestID: requestID, PayloadHash: identity.Hash(env.Payload), SealedHash: identity.Hash(sealed),
		RequestGrantIncarnation: 1, AdmittedAtMs: now.Unix() * 1000, AdmissionUntilMs: now.Add(2 * time.Minute).UnixMilli(),
	}
	return publisher, scope, sealed, now
}

func TestSupportStatusConfigApprovalReopensExactOriginalAndKeepsDeadline(t *testing.T) {
	publisher, scope, sealed, now := configApprovalFixture(t)
	verified, err := publisher.verifySupportStatusAdmission(t.Context(), scope, sealed, now)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	deadline := now.Add(30 * time.Second).UnixMilli()
	checks := 0
	fence := func(_ context.Context, gotTx *sql.Tx, got supportStatusApprovalScope, at time.Time) (int64, error) {
		checks++
		if gotTx != tx || got != scope || !at.Equal(now) {
			t.Fatal("authority check did not use the exact active transaction and stored scope")
		}
		return deadline, nil
	}
	compact, err := publisher.signVerifiedSupportStatusApproval(t.Context(), tx, verified, fence, func() time.Time { return now })
	if err != nil || checks != 2 {
		t.Fatal("CONFIG approval signing did not recheck live authority", err)
	}
	claims, err := policy.VerifySupportStatusApproval(compact, scope.Command, scope.RequestedBy, publisher.Roots, now)
	if err != nil || claims.ExpiresAtMs != deadline || claims.ApprovedAtMs != now.UnixMilli() {
		t.Fatal("CONFIG approval did not preserve the live deadline", err)
	}
}

func TestSupportStatusConfigApprovalRejectsReboundOrObsoleteAdmission(t *testing.T) {
	publisher, scope, sealed, now := configApprovalFixture(t)
	cases := map[string]func(*supportStatusApprovalScope){
		"actor":       func(s *supportStatusApprovalScope) { s.RequestedBy = identity.Hash([]byte("other actor")) },
		"request":     func(s *supportStatusApprovalScope) { s.RequestID = identity.Hash([]byte("other request")) },
		"payload":     func(s *supportStatusApprovalScope) { s.PayloadHash = identity.Hash([]byte("other payload")) },
		"target":      func(s *supportStatusApprovalScope) { s.Command.TargetDevice = identity.Hash([]byte("other target")) },
		"ttl":         func(s *supportStatusApprovalScope) { s.Command.ExpiresAtMs -= 1_000 },
		"incarnation": func(s *supportStatusApprovalScope) { s.RequestGrantIncarnation = 0 },
		"admitted":    func(s *supportStatusApprovalScope) { s.AdmittedAtMs -= 1_000 },
		"deadline":    func(s *supportStatusApprovalScope) { s.AdmissionUntilMs = now.UnixMilli() },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			changed := scope
			change(&changed)
			if got, err := publisher.verifySupportStatusAdmission(t.Context(), changed, sealed, now); got != nil || !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("changed admission must be denied", err)
			}
		})
	}
	changed := scope
	badSeal := append([]byte(nil), sealed...)
	badSeal[len(badSeal)-1] ^= 1
	changed.SealedHash = identity.Hash(badSeal)
	if _, err := publisher.verifySupportStatusAdmission(t.Context(), changed, badSeal, now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("ciphertext digest is not original receipt authentication", err)
	}
	changed = scope
	changed.AdmissionUntilMs = now.Add(4 * time.Minute).UnixMilli()
	if _, err := publisher.verifySupportStatusAdmission(t.Context(), changed, sealed, now.Add(181*time.Second)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("original signed receipt cannot be revived by extending SQL time", err)
	}
}

func TestSupportStatusConfigApprovalDiscardsSignatureAfterAuthorityLoss(t *testing.T) {
	publisher, scope, sealed, now := configApprovalFixture(t)
	verified, err := publisher.verifySupportStatusAdmission(t.Context(), scope, sealed, now)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	checks := 0
	fence := func(context.Context, *sql.Tx, supportStatusApprovalScope, time.Time) (int64, error) {
		checks++
		if checks == 1 {
			return now.Add(time.Minute).UnixMilli(), nil
		}
		return 0, enrollment.ErrDenied
	}
	compact, err := publisher.signVerifiedSupportStatusApproval(t.Context(), tx, verified, fence, func() time.Time { return now })
	if compact != "" || !errors.Is(err, enrollment.ErrDenied) || checks != 2 {
		t.Fatal("approval escaped after authority was lost", err)
	}
}

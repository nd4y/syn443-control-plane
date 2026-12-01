//go:build postgres

package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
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
)

func reconnectConfigProofFixture(t *testing.T) (*ConfigurationPublisher, supportReconnectApprovalScope, []byte, time.Time) {
	t.Helper()
	seed, control, _, publisher := layerPublisherFixture(t)
	now := seed.f.now
	actor := seed.actor.ID
	requestID := identity.Hash([]byte("synthetic reconnect config original request"))
	action := supportstatus.ReconnectRequestGrant
	commandID := identity.Hash([]byte(action + "\x00" + actor + "\x00" + requestID))
	body, token, proof := configurationCall(t, seed, control, action, requestID, supportstatus.ReconnectRequest{
		SchemaVersion: 1, Action: supportstatus.ReconnectAction, TargetDevice: seed.target.Device, TTLSeconds: 300,
	})
	var envelope invitation.Envelope
	if err := identity.DecodeConfiguration(body, &envelope); err != nil {
		t.Fatal(err)
	}
	original, err := json.Marshal(invitation.Receipt{
		Token: token, Proof: proof, URI: control.Origin + "/v1/control/action", Body: body, AcceptedAt: now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sealed := control.Store.Seal(original, supportReconnectAdmissionAAD(commandID))
	scope := supportReconnectApprovalScope{
		Command: supportstatus.ReconnectCommand{
			SchemaVersion: 1, Action: supportstatus.ReconnectAction, CommandID: commandID, TargetDevice: seed.target.Device,
			KeyThumbprint: seed.target.Thumbprint, AuthorizationBinding: identity.Hash([]byte(seed.target.Thumbprint + "\x00" + seed.target.GrantHash)),
			SecurityEpoch: 2, RevocationFloor: 3, RequestedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(5 * time.Minute).UnixMilli(),
		},
		RequestedBy: actor, RequestID: requestID, PayloadHash: identity.Hash(envelope.Payload), SealedHash: identity.Hash(sealed),
		RequestGrantIncarnation: 1, AdmittedAtMs: now.Unix() * 1000, AdmissionUntilMs: now.Add(2 * time.Minute).UnixMilli(),
	}
	return publisher, scope, sealed, now
}

func TestReconnectConfigProofReopensOriginalAndClampsSignedApproval(t *testing.T) {
	signer, scope, sealed, now := reconnectConfigProofFixture(t)
	verified, err := signer.verifySupportReconnectAdmission(t.Context(), scope, sealed, now)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	binding := supportstatus.ReconnectOperatorBinding{
		RequesterHash: scope.RequestedBy, GrantIncarnation: scope.RequestGrantIncarnation, UntilMs: now.Add(time.Minute).UnixMilli(),
	}
	checks := 0
	live := func(_ context.Context, gotTx *sql.Tx, got supportReconnectApprovalScope, at time.Time) (supportstatus.ReconnectOperatorBinding, error) {
		checks++
		if gotTx != tx || got != scope || !at.Equal(now) {
			t.Fatal("CONFIG did not recheck the original scope inside the caller transaction")
		}
		return binding, nil
	}
	compact, err := signer.signVerifiedSupportReconnectApproval(t.Context(), tx, verified, live, func() time.Time { return now })
	if err != nil || checks != 2 {
		t.Fatal("CONFIG did not sign with two live checks", err)
	}
	claim, err := policy.VerifySupportReconnectApproval(compact, scope.Command, binding, signer.Roots, now)
	if err != nil || claim.ExpiresAtMs != binding.UntilMs || claim.RequestGrantIncarnation != scope.RequestGrantIncarnation {
		t.Fatal("approval did not retain exact authority and deadline", err)
	}
	malformed := *signer
	malformed.Key = &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: signer.Key.Curve}}
	if token, err := malformed.signVerifiedSupportReconnectApproval(t.Context(), tx, verified, live, func() time.Time { return now }); token != "" || !errors.Is(err, enrollment.ErrDenied) || checks != 2 {
		t.Fatal("malformed signing key reached the live authority path", err)
	}
}

func TestReconnectConfigProofRejectsReboundExpiredAndCrossPurposeProof(t *testing.T) {
	signer, scope, sealed, now := reconnectConfigProofFixture(t)
	for name, change := range map[string]func(*supportReconnectApprovalScope){
		"actor": func(s *supportReconnectApprovalScope) {
			s.RequestedBy = identity.Hash([]byte("another synthetic account"))
		},
		"request": func(s *supportReconnectApprovalScope) {
			s.RequestID = identity.Hash([]byte("another synthetic request"))
		},
		"content": func(s *supportReconnectApprovalScope) {
			s.PayloadHash = identity.Hash([]byte("changed synthetic payload"))
		},
		"recipient":  func(s *supportReconnectApprovalScope) { s.Command.TargetDevice = "synthetic-other-device" },
		"lifetime":   func(s *supportReconnectApprovalScope) { s.Command.ExpiresAtMs -= 1000 },
		"admission":  func(s *supportReconnectApprovalScope) { s.AdmittedAtMs -= 1000 },
		"expire now": func(s *supportReconnectApprovalScope) { s.AdmissionUntilMs = now.UnixMilli() },
	} {
		t.Run(name, func(t *testing.T) {
			changed := scope
			change(&changed)
			if got, err := signer.verifySupportReconnectAdmission(t.Context(), changed, sealed, now); got != nil || !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("rebound receipt was accepted", err)
			}
		})
	}
	original, err := signer.Store.Open(sealed, supportReconnectAdmissionAAD(scope.Command.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(original)
	statusSealed := signer.Store.Seal(original, supportStatusAdmissionAAD(scope.Command.CommandID))
	scope.SealedHash = identity.Hash(statusSealed)
	if got, err := signer.verifySupportReconnectAdmission(t.Context(), scope, statusSealed, now); got != nil || !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("status sealing purpose admitted a reconnect approval", err)
	}
}

func TestReconnectConfigProofWithholdsSignatureAfterOriginalAuthorityChanges(t *testing.T) {
	signer, scope, sealed, now := reconnectConfigProofFixture(t)
	verified, err := signer.verifySupportReconnectAdmission(t.Context(), scope, sealed, now)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for name, alter := range map[string]func(*supportstatus.ReconnectOperatorBinding){
		"incarnation": func(b *supportstatus.ReconnectOperatorBinding) { b.GrantIncarnation++ },
		"operator": func(b *supportstatus.ReconnectOperatorBinding) {
			b.RequesterHash = identity.Hash([]byte("rebound actor"))
		},
		"deadline": func(b *supportstatus.ReconnectOperatorBinding) { b.UntilMs-- },
	} {
		t.Run(name, func(t *testing.T) {
			checks := 0
			live := func(context.Context, *sql.Tx, supportReconnectApprovalScope, time.Time) (supportstatus.ReconnectOperatorBinding, error) {
				checks++
				value := supportstatus.ReconnectOperatorBinding{
					RequesterHash: scope.RequestedBy, GrantIncarnation: scope.RequestGrantIncarnation, UntilMs: now.Add(time.Minute).UnixMilli(),
				}
				if checks == 2 {
					alter(&value)
				}
				return value, nil
			}
			if token, err := signer.signVerifiedSupportReconnectApproval(t.Context(), tx, verified, live, func() time.Time { return now }); token != "" || !errors.Is(err, enrollment.ErrDenied) || checks != 2 {
				t.Fatal("CONFIG released its signature after authority changed", err)
			}
		})
	}
}

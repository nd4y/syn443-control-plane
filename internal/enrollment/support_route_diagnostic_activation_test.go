package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/routecheck"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type routeActivationFixture struct {
	now                           time.Time
	payload                       policy.Payload
	key                           *ecdsa.PrivateKey
	roots                         map[string]*ecdsa.PublicKey
	store                         *Store
	e                             RouteDiagnosticActivationEvidence
	p                             RouteDiagnosticPublication
	plain                         []byte
	readCount, openCount          int
	returnedCipher, returnedPlain []byte
}

func newRouteActivationFixture(t *testing.T) *routeActivationFixture {
	t.Helper()
	now := time.Unix(1800000000, 0)
	profile := &routecheck.Profile{SchemaVersion: 2, ID: "synthetic-health", Revision: 4, DeadlineMs: 9000,
		Leaves: []routecheck.Leaf{{ID: "tls", Check: routecheck.Check{Method: "tls", Target: "https://health.example.invalid/"}}, {ID: "tcp", Check: routecheck.Check{Method: "tcp", Target: "health.example.invalid:443"}}},
		Gates:  []string{"tls"}, Stages: []routecheck.Expr{{Leaf: "tcp"}}}
	plan := configuration.NetworkPlan{SchemaVersion: 1,
		Graph: configuration.Graph{Profiles: map[string]configuration.ProfileReference{}, Chains: map[string]configuration.Chain{}, Balancers: map[string]configuration.Balancer{}, Final: "direct"},
		Network: configuration.NetworkSettings{SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4",
			RouteChecks: []configuration.OutboundCheckPlan{{Outbound: "direct", Required: true, Profile: profile}}},
		Activation: policy.Gate{TimeoutSeconds: 30, Checks: []policy.Check{{ID: "internet", Type: "https_204", Target: "https://health.example.invalid/", Required: true}}}}
	engine, err := configuration.CompileNetworkPlan(t.Context(), plan, func(configuration.ProfileReference) (subscriptions.Profile, error) {
		t.Fatal("direct fixture resolved an external source")
		return subscriptions.Profile{}, configuration.ErrInvalid
	})
	if err != nil {
		t.Fatal("synthetic plan", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(nil, bytes.Repeat([]byte{83}, 32))
	if err != nil {
		t.Fatal(err)
	}
	payload := policy.Payload{SchemaVersion: 2, Operation: "configure", Revision: 13, SecurityEpoch: 2, RevocationFloor: 1,
		TargetDevice: "synthetic-diagnostic-device", KeyThumbprint: identity.Hash([]byte("synthetic device key")), Audience: "syn443-device",
		IssuedAtMs: now.UnixMilli(), NotBeforeMs: now.UnixMilli(), RefreshAfterMs: now.Add(30 * time.Second).UnixMilli(), OfflineUntilMs: now.Add(time.Hour).UnixMilli(),
		RequiredCapabilities: []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2", "route.health.v1", policy.RouteCheckPlanV2},
		AlgorithmRevision:    policy.BaselineAlgorithm, ContentHash: engine.ContentHash, EngineConfigB64: base64.RawURLEncoding.EncodeToString(engine.EngineConfig), Activation: engine.Activation}
	grant := identity.Hash([]byte("synthetic account grant"))
	authority := supportstatus.ReconnectBinding{TargetDevice: payload.TargetDevice, KeyThumbprint: payload.KeyThumbprint,
		AuthorizationBinding: identity.Hash([]byte(payload.KeyThumbprint + "\x00" + grant)), SecurityEpoch: 2, RevocationFloor: 1, UntilMs: now.Add(5 * time.Minute).UnixMilli()}
	command := contract.Command{SchemaVersion: 1, Action: contract.Action, CommandID: identity.Hash([]byte("synthetic command")),
		TargetDevice: authority.TargetDevice, KeyThumbprint: authority.KeyThumbprint, AuthorizationBinding: authority.AuthorizationBinding,
		SecurityEpoch: 2, RevocationFloor: 1, RequestedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(2 * time.Minute).UnixMilli(),
		RouteRef: contract.RouteReference{PolicyRevision: payload.Revision, ContentHash: payload.ContentHash, OutboundTag: "direct", ProfileID: profile.ID, ProfileRevision: profile.Revision}}
	f := &routeActivationFixture{now: now.Add(time.Second), payload: payload, key: key, store: store, roots: map[string]*ecdsa.PublicKey{"synthetic-root": &key.PublicKey},
		e: RouteDiagnosticActivationEvidence{Command: command, Authority: authority, Generation: 3, ActivatedAtMs: now.UnixMilli(), OfflineUntilMs: payload.OfflineUntilMs, CheckCount: 2},
		p: RouteDiagnosticPublication{Reference: RouteDiagnosticPublicationRef{payload.TargetDevice, payload.KeyThumbprint, payload.Revision},
			GrantHash: grant, PublicationGrantHash: grant, AccountEnabled: true, DeviceActive: true, DeviceApproved: true,
			AccountUntilMs: payload.OfflineUntilMs, SecurityEpoch: 2, RevocationFloor: 1, Outcome: "committed", ActivationRevision: payload.Revision, ActiveRevision: payload.Revision,
			Generation: 3, ActivatedAtMs: now.UnixMilli(), OfflineUntilMs: payload.OfflineUntilMs}}
	f.sign(t)
	return f
}

func (f *routeActivationFixture) sign(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.payload)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := policy.Sign(raw, "synthetic-root", f.key, f.payload.TargetDevice, f.payload.Revision, time.UnixMilli(f.payload.IssuedAtMs))
	if err != nil {
		t.Fatal("synthetic signed policy", err)
	}
	f.plain = []byte(envelope)
	f.e.EnvelopeHash = identity.Hash(f.plain)
	f.p.EnvelopeHash = f.e.EnvelopeHash
	f.p.Ciphertext = f.store.Seal(f.plain, "publication/v1/"+f.p.Reference.TargetDevice+"/"+strconv.FormatInt(f.p.Reference.Revision, 10))
}

func (f *routeActivationFixture) read(ctx context.Context, ref RouteDiagnosticPublicationRef) (RouteDiagnosticPublication, error) {
	f.readCount++
	if ref != f.p.Reference {
		return RouteDiagnosticPublication{}, ErrDenied
	}
	p := f.p
	p.Ciphertext = append([]byte(nil), p.Ciphertext...)
	f.returnedCipher = p.Ciphertext
	return p, nil
}

func (f *routeActivationFixture) open(ctx context.Context, ref RouteDiagnosticPublicationRef, cipher []byte) ([]byte, error) {
	f.openCount++
	plain, err := f.store.Open(cipher, "publication/v1/"+ref.TargetDevice+"/"+strconv.FormatInt(ref.Revision, 10))
	f.returnedPlain = plain
	return plain, err
}

func (f *routeActivationFixture) verifier(t *testing.T) *RouteDiagnosticActivationVerifier {
	t.Helper()
	v, err := NewRouteDiagnosticActivationVerifier(f.read, f.open, f.roots)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func requireActivationDenied(t *testing.T, f *routeActivationFixture) {
	t.Helper()
	if live, err := f.verifier(t).VerifyRouteDiagnosticActivation(t.Context(), f.e, f.now); err == nil || live != (contract.LiveBinding{}) {
		t.Fatal("changed authority returned live binding")
	}
}

func TestRouteActivationVerifierUsesOwnedPublicationAndExactAssignedProfile(t *testing.T) {
	for _, outcome := range []string{"committed", "degraded"} {
		t.Run(outcome, func(t *testing.T) {
			f := newRouteActivationFixture(t)
			f.p.Outcome = outcome
			v := f.verifier(t)
			var ownedContext context.Context
			v.read = func(ctx context.Context, ref RouteDiagnosticPublicationRef) (RouteDiagnosticPublication, error) {
				ownedContext = ctx
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 2*time.Second {
					t.Fatal("reader lacks bounded child lifetime")
				}
				return f.read(ctx, ref)
			}
			live, err := v.VerifyRouteDiagnosticActivation(t.Context(), f.e, f.now)
			if err != nil || live.ReconnectBinding != f.e.Authority || live.RouteRef != f.e.Command.RouteRef || live.CheckCount != 2 || f.readCount != 1 || f.openCount != 1 {
				t.Fatal("exact owned activation failed", err)
			}
			if ownedContext == nil || ownedContext.Err() != context.Canceled || t.Context().Err() != nil {
				t.Fatal("child context leaked or cancelled caller")
			}
			if !bytes.Equal(f.returnedCipher, make([]byte, len(f.returnedCipher))) || !bytes.Equal(f.returnedPlain, make([]byte, len(f.returnedPlain))) || bytes.Equal(f.plain, f.returnedPlain) {
				t.Fatal("owned bytes not cleared or source altered")
			}
		})
	}
}

func inspectionEvidence(e RouteDiagnosticActivationEvidence) RouteDiagnosticActivationInspectionEvidence {
	return RouteDiagnosticActivationInspectionEvidence{Command: e.Command, Authority: e.Authority, EnvelopeHash: e.EnvelopeHash,
		Generation: e.Generation, ActivatedAtMs: e.ActivatedAtMs, OfflineUntilMs: e.OfflineUntilMs}
}

func TestRouteActivationInspectorLearnsCountWithoutRelaxingConfigPolicy(t *testing.T) {
	f := newRouteActivationFixture(t)
	v := f.verifier(t)
	e := inspectionEvidence(f.e)
	live, err := v.InspectRouteDiagnosticActivation(t.Context(), e, f.now)
	if err != nil || live.RouteRef != f.e.Command.RouteRef || live.CheckCount != 2 || f.readCount != 1 || f.openCount != 1 {
		t.Fatal("independent first inspection did not learn signed profile", err)
	}
	if !bytes.Equal(f.returnedCipher, make([]byte, len(f.returnedCipher))) || !bytes.Equal(f.returnedPlain, make([]byte, len(f.returnedPlain))) {
		t.Fatal("inspection retained owned publication bytes")
	}
	for _, count := range []int{-1, 0, 5} {
		known := f.e
		known.CheckCount = count
		before := f.readCount
		if result, err := v.VerifyRouteDiagnosticActivation(t.Context(), known, f.now); err == nil || result != (contract.LiveBinding{}) || f.readCount != before {
			t.Fatal("inspection weakened strict CONFIG/POLICY count")
		}
	}
	known := f.e
	known.CheckCount = 1
	if result, err := v.VerifyRouteDiagnosticActivation(t.Context(), known, f.now); err == nil || result != (contract.LiveBinding{}) {
		t.Fatal("known wrong count adopted inspected count")
	}
	raw, err := json.Marshal(e)
	if err != nil || strings.Contains(string(raw), "CheckCount") || strings.Contains(fmt.Sprintf("%v %#v", e, e), e.EnvelopeHash) {
		t.Fatal("inspection conveyed caller count or exposed protected metadata")
	}
}

func TestRouteActivationInspectorKeepsAuthorityActivationClockAndBufferFences(t *testing.T) {
	for _, mode := range []string{"holder", "binding", "epoch", "floor", "hash", "generation", "activated", "offline", "route", "account", "expired", "cancelled", "late-read", "late-open"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteActivationFixture(t)
			e := inspectionEvidence(f.e)
			v := f.verifier(t)
			at := f.now
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mode {
			case "holder":
				e.Command.KeyThumbprint = identity.Hash([]byte("synthetic foreign holder"))
			case "binding":
				e.Authority.AuthorizationBinding = identity.Hash([]byte("synthetic other grant"))
			case "epoch":
				f.p.SecurityEpoch++
			case "floor":
				f.p.RevocationFloor++
			case "hash":
				e.EnvelopeHash = identity.Hash([]byte("synthetic other signed envelope"))
			case "generation":
				e.Generation++
			case "activated":
				e.ActivatedAtMs++
			case "offline":
				e.OfflineUntilMs++
			case "route":
				e.Command.RouteRef.ProfileRevision++
			case "account":
				f.p.AccountEnabled = false
			case "expired":
				at = time.UnixMilli(e.Command.ExpiresAtMs)
			case "cancelled":
				cancel()
			case "late-read":
				v.read = func(ctx context.Context, ref RouteDiagnosticPublicationRef) (RouteDiagnosticPublication, error) {
					p, err := f.read(ctx, ref)
					at = time.UnixMilli(e.Command.ExpiresAtMs)
					return p, err
				}
			case "late-open":
				v.open = func(ctx context.Context, ref RouteDiagnosticPublicationRef, ciphertext []byte) ([]byte, error) {
					plain, err := f.open(ctx, ref, ciphertext)
					at = time.UnixMilli(e.Command.ExpiresAtMs)
					return plain, err
				}
			}
			if result, err := v.inspect(ctx, e, func() time.Time { return at }); err == nil || result != (contract.LiveBinding{}) {
				t.Fatal("inspection accepted changed independent authority", mode)
			}
			if !bytes.Equal(f.returnedCipher, make([]byte, len(f.returnedCipher))) || !bytes.Equal(f.returnedPlain, make([]byte, len(f.returnedPlain))) {
				t.Fatal("failed inspection retained owned bytes")
			}
		})
	}
}

func TestRouteActivationVerifierRejectsIndependentCurrentAuthorityChanges(t *testing.T) {
	changes := map[string]func(*routeActivationFixture){
		"revoked account":            func(f *routeActivationFixture) { f.p.AccountEnabled = false },
		"revoked device":             func(f *routeActivationFixture) { f.p.DeviceActive = false },
		"unapproved":                 func(f *routeActivationFixture) { f.p.DeviceApproved = false },
		"current epoch":              func(f *routeActivationFixture) { f.p.SecurityEpoch++ },
		"current floor":              func(f *routeActivationFixture) { f.p.RevocationFloor++ },
		"current grant":              func(f *routeActivationFixture) { f.p.GrantHash = identity.Hash([]byte("new grant")) },
		"retained publication grant": func(f *routeActivationFixture) { f.p.PublicationGrantHash = identity.Hash([]byte("old grant")) },
		"forged input authority": func(f *routeActivationFixture) {
			f.e.Command.AuthorizationBinding = identity.Hash([]byte("different binding"))
			f.e.Authority.AuthorizationBinding = f.e.Command.AuthorizationBinding
		},
		"account cutoff":           func(f *routeActivationFixture) { f.p.AccountUntilMs = f.e.Authority.UntilMs - 1 },
		"unbounded account cutoff": func(f *routeActivationFixture) { f.p.AccountUntilMs = contract.MaxInteger + 1 },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			f := newRouteActivationFixture(t)
			change(f)
			requireActivationDenied(t, f)
			if f.openCount != 0 {
				t.Fatal("opened after protected binding mismatch")
			}
		})
	}
}

func TestRouteActivationVerifierRejectsHolderActivationAndRouteSubstitution(t *testing.T) {
	changes := map[string]func(*routeActivationFixture){
		"holder":            func(f *routeActivationFixture) { f.p.Reference.TargetDevice = "synthetic-other-device" },
		"key":               func(f *routeActivationFixture) { f.p.Reference.KeyThumbprint = identity.Hash([]byte("other key")) },
		"revision":          func(f *routeActivationFixture) { f.p.Reference.Revision++ },
		"digest":            func(f *routeActivationFixture) { f.p.EnvelopeHash = identity.Hash([]byte("different envelope")) },
		"generation":        func(f *routeActivationFixture) { f.p.Generation++ },
		"activation time":   func(f *routeActivationFixture) { f.p.ActivatedAtMs++ },
		"active revision":   func(f *routeActivationFixture) { f.p.ActiveRevision++ },
		"reported revision": func(f *routeActivationFixture) { f.p.ActivationRevision++ },
		"outcome":           func(f *routeActivationFixture) { f.p.Outcome = "rolled_back" },
		"offline cutoff":    func(f *routeActivationFixture) { f.p.OfflineUntilMs++ },
		"leaf count":        func(f *routeActivationFixture) { f.e.CheckCount = 1 },
		"profile revision":  func(f *routeActivationFixture) { f.e.Command.RouteRef.ProfileRevision++ },
		"profile identity":  func(f *routeActivationFixture) { f.e.Command.RouteRef.ProfileID = "other-profile" },
		"outbound":          func(f *routeActivationFixture) { f.e.Command.RouteRef.OutboundTag = "other-route" },
		"content hash":      func(f *routeActivationFixture) { f.e.Command.RouteRef.ContentHash = strings.Repeat("0", 64) },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) { f := newRouteActivationFixture(t); change(f); requireActivationDenied(t, f) })
	}
}

func TestRouteActivationVerifierRejectsMalformedCiphertextAndSignedPolicy(t *testing.T) {
	for _, kind := range []string{"empty cipher", "large cipher", "tampered cipher", "wrong aad", "malformed policy", "foreign signer", "signed holder", "signed key", "signed epoch", "signed floor", "signed offline", "activation before policy"} {
		t.Run(kind, func(t *testing.T) {
			f := newRouteActivationFixture(t)
			switch kind {
			case "empty cipher":
				f.p.Ciphertext = nil
			case "large cipher":
				f.p.Ciphertext = make([]byte, MaxRouteDiagnosticPublicationCiphertext+1)
			case "tampered cipher":
				f.p.Ciphertext[len(f.p.Ciphertext)-1] ^= 1
			case "wrong aad":
				f.p.Ciphertext = f.store.Seal(f.plain, "publication/v1/foreign/13")
			case "malformed policy":
				f.plain = []byte("not-a-policy")
				f.e.EnvelopeHash = identity.Hash(f.plain)
				f.p.EnvelopeHash = f.e.EnvelopeHash
				f.p.Ciphertext = f.store.Seal(f.plain, "publication/v1/"+f.p.Reference.TargetDevice+"/13")
			case "foreign signer":
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				f.key = key
				f.sign(t)
			case "signed holder":
				f.payload.TargetDevice = "synthetic-foreign-device"
				f.sign(t)
			case "signed key":
				f.payload.KeyThumbprint = identity.Hash([]byte("foreign holder key"))
				f.sign(t)
			case "signed epoch":
				f.payload.SecurityEpoch++
				f.sign(t)
			case "signed floor":
				f.payload.RevocationFloor++
				f.sign(t)
			case "signed offline":
				f.payload.OfflineUntilMs -= 1000
				f.sign(t)
			case "activation before policy":
				f.e.ActivatedAtMs--
				f.p.ActivatedAtMs--
			}
			requireActivationDenied(t, f)
			if !bytes.Equal(f.returnedCipher, make([]byte, len(f.returnedCipher))) || !bytes.Equal(f.returnedPlain, make([]byte, len(f.returnedPlain))) {
				t.Fatal("failed verification retained owned bytes")
			}
		})
	}
}

func TestRouteActivationVerifierRejectsMissingMalformedOrMutatedRoots(t *testing.T) {
	f := newRouteActivationFixture(t)
	for _, roots := range []map[string]*ecdsa.PublicKey{nil, {}, {"root": nil}, {"root": {}}, {"root": {Curve: elliptic.P256(), X: big.NewInt(0), Y: big.NewInt(0)}}, {"root": {Curve: elliptic.P384(), X: f.key.X, Y: f.key.Y}}, {strings.Repeat("x", 65): &f.key.PublicKey}} {
		if _, err := NewRouteDiagnosticActivationVerifier(f.read, f.open, roots); err == nil {
			t.Fatal("invalid roots accepted")
		}
	}
	v := f.verifier(t)
	f.key.X.SetInt64(0)
	delete(f.roots, "synthetic-root")
	if _, err := v.VerifyRouteDiagnosticActivation(t.Context(), f.e, f.now); err != nil {
		t.Fatal("caller mutated installed roots", err)
	}
	if _, err := NewRouteDiagnosticActivationVerifier(nil, f.open, v.roots); err == nil {
		t.Fatal("missing reader accepted")
	}
	if _, err := NewRouteDiagnosticActivationVerifier(f.read, nil, v.roots); err == nil {
		t.Fatal("missing opener accepted")
	}
}

func TestRouteActivationVerifierStopsBeforeReadOnCancelledOrExpiredInput(t *testing.T) {
	for _, kind := range []string{"cancelled", "command cutoff", "authority cutoff", "before request", "future activation", "mismatched authority", "malformed command"} {
		t.Run(kind, func(t *testing.T) {
			f := newRouteActivationFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch kind {
			case "cancelled":
				cancel()
			case "command cutoff":
				f.now = time.UnixMilli(f.e.Command.ExpiresAtMs)
			case "authority cutoff":
				f.e.Authority.UntilMs = f.now.UnixMilli()
			case "before request":
				f.now = time.UnixMilli(f.e.Command.RequestedAtMs - 1)
			case "future activation":
				f.e.ActivatedAtMs = f.now.Add(time.Second).UnixMilli()
			case "mismatched authority":
				f.e.Authority.KeyThumbprint = identity.Hash([]byte("foreign key"))
			case "malformed command":
				f.e.Command.Action = "foreign"
			}
			if _, err := f.verifier(t).VerifyRouteDiagnosticActivation(ctx, f.e, f.now); err == nil || f.readCount != 0 || f.openCount != 0 {
				t.Fatal("invalid input reached publication capabilities")
			}
		})
	}
}

func TestRouteActivationVerifierRejectsLateReadAndOpenAndClearsErrorBytes(t *testing.T) {
	for _, stage := range []string{"read", "open"} {
		for _, cause := range []string{"cancel", "deadline", "error"} {
			t.Run(stage+"/"+cause, func(t *testing.T) {
				f := newRouteActivationFixture(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				at := f.now
				after := func() error {
					switch cause {
					case "cancel":
						cancel()
					case "deadline":
						at = time.UnixMilli(f.e.Command.ExpiresAtMs)
					case "error":
						return errors.New("private failure")
					}
					return nil
				}
				read := f.read
				open := f.open
				if stage == "read" {
					read = func(ctx context.Context, ref RouteDiagnosticPublicationRef) (RouteDiagnosticPublication, error) {
						p, _ := f.read(ctx, ref)
						return p, after()
					}
				}
				if stage == "open" {
					open = func(ctx context.Context, ref RouteDiagnosticPublicationRef, cipher []byte) ([]byte, error) {
						raw, _ := f.open(ctx, ref, cipher)
						return raw, after()
					}
				}
				v, err := NewRouteDiagnosticActivationVerifier(read, open, f.roots)
				if err != nil {
					t.Fatal(err)
				}
				live, err := v.verify(ctx, f.e, func() time.Time { return at })
				if err == nil || live != (contract.LiveBinding{}) || strings.Contains(err.Error(), "private") || (stage == "read" && f.openCount != 0) {
					t.Fatal("late/private result escaped")
				}
				if len(f.returnedCipher) == 0 || !bytes.Equal(f.returnedCipher, make([]byte, len(f.returnedCipher))) || !bytes.Equal(f.returnedPlain, make([]byte, len(f.returnedPlain))) {
					t.Fatal("late/error buffers retained")
				}
			})
		}
	}
}

func TestRouteActivationVerifierBoundsOpenerBytesAndRedactsProtectedValues(t *testing.T) {
	for _, size := range []int{0, policy.MaxBundle + 1} {
		f := newRouteActivationFixture(t)
		var returned []byte
		v, err := NewRouteDiagnosticActivationVerifier(f.read, func(context.Context, RouteDiagnosticPublicationRef, []byte) ([]byte, error) {
			returned = bytes.Repeat([]byte{1}, size)
			return returned, nil
		}, f.roots)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = v.VerifyRouteDiagnosticActivation(t.Context(), f.e, f.now); err == nil {
			t.Fatal("unbounded opener result accepted")
		}
		if !bytes.Equal(returned, make([]byte, size)) {
			t.Fatal("opener bytes retained")
		}
	}
	f := newRouteActivationFixture(t)
	for _, value := range []any{f.e, f.p, f.p.Reference, f.verifier(t)} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			shown := fmt.Sprintf(format, value)
			if !strings.Contains(shown, "[redacted]") || strings.Contains(shown, f.e.Command.TargetDevice) || strings.Contains(shown, f.p.GrantHash) {
				t.Fatal("protected value exposed")
			}
		}
	}
}

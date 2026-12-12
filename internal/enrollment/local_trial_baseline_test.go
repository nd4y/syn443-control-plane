package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

type localTrialBaselineFixture struct {
	now                           time.Time
	e                             LocalTrialBaselineEvidence
	p                             RouteDiagnosticPublication
	payload                       policy.Payload
	key                           *ecdsa.PrivateKey
	roots                         map[string]*ecdsa.PublicKey
	store                         *Store
	readCount, openCount          int
	returnedCipher, returnedPlain []byte
}

func newLocalTrialBaselineFixture(t *testing.T) *localTrialBaselineFixture {
	t.Helper()
	now := time.Unix(1800000000, 0)
	engine := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`)
	content := sha256.Sum256(engine)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(nil, bytes.Repeat([]byte{83}, 32))
	if err != nil {
		t.Fatal(err)
	}
	grant, jkt := identity.Hash([]byte("synthetic baseline grant")), identity.Hash([]byte("synthetic baseline device key"))
	payload := policy.Payload{SchemaVersion: 2, Operation: "configure", Revision: 13, SecurityEpoch: 2, RevocationFloor: 1,
		TargetDevice: "synthetic-baseline-device", KeyThumbprint: jkt, Audience: "syn443-device", IssuedAtMs: now.UnixMilli(), NotBeforeMs: now.UnixMilli(),
		RefreshAfterMs: now.Add(time.Minute).UnixMilli(), OfflineUntilMs: now.Add(time.Hour).UnixMilli(),
		RequiredCapabilities: []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}, AlgorithmRevision: policy.BaselineAlgorithm,
		EngineConfigB64: base64.RawURLEncoding.EncodeToString(engine), ContentHash: hex.EncodeToString(content[:]),
		Activation: policy.Gate{TimeoutSeconds: 30, Checks: []policy.Check{{ID: "internet", Type: "https_204", Target: "https://health.example.invalid/", Required: true}}}}
	f := &localTrialBaselineFixture{now: now.Add(time.Second), key: key, store: store, payload: payload,
		roots: map[string]*ecdsa.PublicKey{"synthetic-policy-root": &key.PublicKey},
		e: LocalTrialBaselineEvidence{Device: payload.TargetDevice, KeyThumbprint: jkt, GrantHash: grant, AuthorizationBinding: identity.Hash([]byte(jkt + "\x00" + grant)),
			ContentHash: payload.ContentHash, Revision: payload.Revision, Generation: 3, SecurityEpoch: payload.SecurityEpoch, RevocationFloor: payload.RevocationFloor,
			NotBeforeMs: payload.NotBeforeMs, OfflineUntilMs: payload.OfflineUntilMs, AuthorityUntilMs: now.Add(5 * time.Minute).UnixMilli(), RestoreUntilMs: now.Add(90 * time.Second).UnixMilli()},
		p: RouteDiagnosticPublication{Reference: RouteDiagnosticPublicationRef{payload.TargetDevice, jkt, payload.Revision}, GrantHash: grant, PublicationGrantHash: grant,
			AccountEnabled: true, DeviceActive: true, DeviceApproved: true, AccountUntilMs: payload.OfflineUntilMs, SecurityEpoch: payload.SecurityEpoch,
			RevocationFloor: payload.RevocationFloor, Outcome: "committed", ActivationRevision: payload.Revision, ActiveRevision: payload.Revision,
			Generation: 3, ActivatedAtMs: now.UnixMilli(), OfflineUntilMs: payload.OfflineUntilMs}}
	f.sign(t, "syn443-policy+jws")
	return f
}

func (f *localTrialBaselineFixture) sign(t *testing.T, kind string) {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": kind, "kid": "synthetic-policy-root"})
	body, err := json.Marshal(f.payload)
	if err != nil {
		t.Fatal(err)
	}
	header, err = policy.Canonical(header)
	if err != nil {
		t.Fatal(err)
	}
	body, err = policy.Canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	hash := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, f.key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	compact := []byte(input + "." + base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)))
	f.e.EnvelopeHash = identity.Hash(compact)
	f.p.EnvelopeHash = f.e.EnvelopeHash
	f.p.Ciphertext = f.store.Seal(compact, "publication/v1/"+f.p.Reference.TargetDevice+"/"+strconv.FormatInt(f.p.Reference.Revision, 10))
}

func (f *localTrialBaselineFixture) read(ctx context.Context, ref RouteDiagnosticPublicationRef) (RouteDiagnosticPublication, error) {
	f.readCount++
	if ref != f.p.Reference {
		return RouteDiagnosticPublication{}, ErrDenied
	}
	p := f.p
	p.Ciphertext = bytes.Clone(p.Ciphertext)
	f.returnedCipher = p.Ciphertext
	return p, nil
}
func (f *localTrialBaselineFixture) open(ctx context.Context, ref RouteDiagnosticPublicationRef, raw []byte) ([]byte, error) {
	f.openCount++
	plain, err := f.store.Open(raw, "publication/v1/"+ref.TargetDevice+"/"+strconv.FormatInt(ref.Revision, 10))
	f.returnedPlain = plain
	return plain, err
}
func (f *localTrialBaselineFixture) verifier(t *testing.T) *LocalTrialBaselineVerifier {
	t.Helper()
	v, err := NewLocalTrialBaselineVerifier(f.read, f.open, f.roots)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func (f *localTrialBaselineFixture) cleared(t *testing.T) {
	t.Helper()
	for _, b := range [][]byte{f.returnedCipher, f.returnedPlain} {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatal("owned baseline bytes retained")
		}
	}
}

func TestLocalTrialBaselineVerifiesSignedMinimalPolicyWithoutRouteSemantics(t *testing.T) {
	f := newLocalTrialBaselineFixture(t)
	before := f.e
	v := f.verifier(t)
	// The verifier owns copies, including coordinates, of its trusted roots.
	f.roots["synthetic-policy-root"].X = big.NewInt(0)
	delete(f.roots, "synthetic-policy-root")
	for _, outcome := range []string{"committed", "degraded"} {
		f.p.Outcome = outcome
		got, err := v.VerifyLocalTrialBaseline(t.Context(), f.e, f.now)
		if err != nil || got.UntilMs != f.e.AuthorityUntilMs || got.PublicationCiphertextHash != identity.Hash(f.p.Ciphertext) || f.e != before {
			t.Fatal("exact baseline rejected or changed", err)
		}
		f.cleared(t)
	}
	if f.readCount != 2 || f.openCount != 2 {
		t.Fatal("unexpected baseline reads")
	}
	// An independently supplied current snapshot may legitimately have no
	// revocation floor. Equality stays exact; the stored reader's own stricter
	// SQL floor capability is unchanged and is not bypassed by this fixture.
	zero := newLocalTrialBaselineFixture(t)
	zero.payload.RevocationFloor, zero.e.RevocationFloor, zero.p.RevocationFloor = 0, 0, 0
	zero.sign(t, "syn443-policy+jws")
	if got, err := zero.verifier(t).VerifyLocalTrialBaseline(t.Context(), zero.e, zero.now); err != nil || got.UntilMs != zero.e.AuthorityUntilMs {
		t.Fatal("legitimate exact zero revocation floor rejected", err)
	}
	zero.cleared(t)
	t.Run("independent_holder_floor", func(t *testing.T) {
		for _, floor := range []int64{1, zero.e.Revision + 1, localtrial.MaxInteger} {
			e := zero.e
			e.HolderFloor = floor
			zero.p.RevocationFloor = floor
			v := zero.verifier(t)
			for range 2 {
				got, err := v.VerifyLocalTrialBaseline(t.Context(), e, zero.now)
				if err != nil || got.UntilMs != e.AuthorityUntilMs || got.PublicationCiphertextHash != identity.Hash(zero.p.Ciphertext) {
					t.Fatal("current holder floor rejected independently of the signed zero floor", err)
				}
				zero.cleared(t)
			}
			// An old request never inherits independent floor semantics.
			opens := zero.openCount
			if got, err := v.VerifyLocalTrialBaseline(t.Context(), zero.e, zero.now); !errors.Is(err, ErrDenied) || got != (LocalTrialBaselineResult{}) || zero.openCount != opens {
				t.Fatal("legacy verification accepted independent floors or opened stale data")
			}
			zero.cleared(t)
		}
	})
}

func TestLocalTrialBaselineRejectsForeignAuthorityAndAcknowledgement(t *testing.T) {
	t.Run("holder_authority_before_open", func(t *testing.T) {
		for _, mode := range []string{"below-zero", "overflow", "lower", "higher", "epoch", "signed-range", "signed-floor", "signed-epoch"} {
			t.Run(mode, func(t *testing.T) {
				f := newLocalTrialBaselineFixture(t)
				f.e.HolderFloor = f.e.Revision + 7
				f.p.RevocationFloor = f.e.HolderFloor
				reads, opens := 1, 0
				switch mode {
				case "below-zero":
					f.e.HolderFloor = -1
					reads = 0
				case "overflow":
					f.e.HolderFloor = localtrial.MaxInteger + 1
					reads = 0
				case "lower":
					f.p.RevocationFloor--
				case "higher":
					f.p.RevocationFloor++
				case "epoch":
					f.p.SecurityEpoch++
				case "signed-range":
					f.e.RevocationFloor = f.e.Revision + 1
					reads = 0
				case "signed-floor":
					f.e.RevocationFloor++
					opens = 1
				case "signed-epoch":
					f.e.SecurityEpoch++
					f.p.SecurityEpoch = f.e.SecurityEpoch
					opens = 1
				}
				got, err := f.verifier(t).VerifyLocalTrialBaseline(t.Context(), f.e, f.now)
				if !errors.Is(err, ErrDenied) || got != (LocalTrialBaselineResult{}) || f.readCount != reads || f.openCount != opens {
					t.Fatal("invalid baseline reached the wrong authority stage", err, f.readCount, f.openCount)
				}
				f.cleared(t)
			})
		}
	})
	for _, change := range []func(*localTrialBaselineFixture){
		func(f *localTrialBaselineFixture) { f.e.Device = "foreign-device" }, func(f *localTrialBaselineFixture) { f.e.KeyThumbprint = identity.Hash([]byte("foreign key")) },
		func(f *localTrialBaselineFixture) {
			f.e.AuthorizationBinding = identity.Hash([]byte("foreign binding"))
		}, func(f *localTrialBaselineFixture) { f.e.Revision++ },
		func(f *localTrialBaselineFixture) { f.e.ContentHash = strings.Repeat("b", 64) }, func(f *localTrialBaselineFixture) { f.e.EnvelopeHash = identity.Hash([]byte("foreign envelope")) },
		func(f *localTrialBaselineFixture) { f.e.Generation++ }, func(f *localTrialBaselineFixture) { f.p.GrantHash = identity.Hash([]byte("foreign grant")) },
		func(f *localTrialBaselineFixture) {
			f.p.PublicationGrantHash = identity.Hash([]byte("foreign publication grant"))
		}, func(f *localTrialBaselineFixture) { f.p.SecurityEpoch++ },
		func(f *localTrialBaselineFixture) { f.p.RevocationFloor++ }, func(f *localTrialBaselineFixture) { f.p.AccountEnabled = false },
		func(f *localTrialBaselineFixture) { f.p.DeviceActive = false }, func(f *localTrialBaselineFixture) { f.p.DeviceApproved = false },
		func(f *localTrialBaselineFixture) { f.p.AccountUntilMs = f.e.AuthorityUntilMs - 1 }, func(f *localTrialBaselineFixture) { f.p.Outcome = "rolled_back" },
		func(f *localTrialBaselineFixture) { f.p.ActivationRevision++ }, func(f *localTrialBaselineFixture) { f.p.ActiveRevision = 0 },
		func(f *localTrialBaselineFixture) { f.p.ActivatedAtMs = f.e.NotBeforeMs - 1 }, func(f *localTrialBaselineFixture) { f.p.ActivatedAtMs = f.now.Add(time.Second).UnixMilli() },
		func(f *localTrialBaselineFixture) { f.p.OfflineUntilMs -= 1000 }, func(f *localTrialBaselineFixture) { f.p.Reference.Revision++ },
	} {
		f := newLocalTrialBaselineFixture(t)
		change(f)
		if got, err := f.verifier(t).VerifyLocalTrialBaseline(t.Context(), f.e, f.now); err == nil || got != (LocalTrialBaselineResult{}) {
			t.Fatal("foreign baseline accepted")
		}
		f.cleared(t)
	}
}

func TestLocalTrialBaselineRequiresExactSignedPurposePayloadAndRestoreReserve(t *testing.T) {
	for _, mode := range []string{"purpose", "signature", "schema", "release", "epoch", "floor", "device", "key", "revision", "content", "not-before", "offline", "reserve", "account-reserve", "elapsed"} {
		t.Run(mode, func(t *testing.T) {
			f := newLocalTrialBaselineFixture(t)
			switch mode {
			case "purpose":
				f.sign(t, "syn443-local-trial+jws")
			case "signature":
				foreign, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				f.key = foreign
				f.sign(t, "syn443-policy+jws")
			case "schema":
				f.payload.SchemaVersion = 1
				f.payload.KeyThumbprint = ""
				f.sign(t, "syn443-policy+jws")
			case "release":
				f.payload.Operation = "release"
				f.sign(t, "syn443-policy+jws")
			case "epoch":
				f.payload.SecurityEpoch++
				f.sign(t, "syn443-policy+jws")
			case "floor":
				f.payload.RevocationFloor++
				f.sign(t, "syn443-policy+jws")
			case "device":
				f.payload.TargetDevice = "foreign-device"
				f.sign(t, "syn443-policy+jws")
			case "key":
				f.payload.KeyThumbprint = identity.Hash([]byte("foreign key"))
				f.sign(t, "syn443-policy+jws")
			case "revision":
				f.payload.Revision++
				f.sign(t, "syn443-policy+jws")
			case "content":
				f.payload.ContentHash = strings.Repeat("b", 64)
				f.sign(t, "syn443-policy+jws")
			case "not-before":
				f.payload.NotBeforeMs++
				f.sign(t, "syn443-policy+jws")
			case "offline":
				f.payload.OfflineUntilMs++
				f.sign(t, "syn443-policy+jws")
			case "reserve":
				f.e.AuthorityUntilMs = f.e.RestoreUntilMs
			case "account-reserve":
				f.p.AccountUntilMs = f.e.RestoreUntilMs
			case "elapsed":
				f.now = time.UnixMilli(f.e.RestoreUntilMs)
			}
			if got, err := f.verifier(t).VerifyLocalTrialBaseline(t.Context(), f.e, f.now); err == nil || got != (LocalTrialBaselineResult{}) {
				t.Fatal("invalid signed baseline accepted")
			}
			f.cleared(t)
		})
	}
}

func TestLocalTrialBaselineBoundsCancelledReadsAndClearsErrorBuffers(t *testing.T) {
	for _, mode := range []string{"cancel-before", "read-error", "read-cancel", "cipher-small", "cipher-large", "open-error", "open-cancel", "plain-empty", "plain-large", "plain-mismatch"} {
		t.Run(mode, func(t *testing.T) {
			f := newLocalTrialBaselineFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			read := func(c context.Context, r RouteDiagnosticPublicationRef) (RouteDiagnosticPublication, error) {
				p, err := f.read(c, r)
				switch mode {
				case "read-error":
					return p, errors.New("synthetic read error")
				case "read-cancel":
					cancel()
				case "cipher-small":
					clear(p.Ciphertext)
					p.Ciphertext = make([]byte, 28)
				case "cipher-large":
					clear(p.Ciphertext)
					p.Ciphertext = make([]byte, MaxRouteDiagnosticPublicationCiphertext+1)
				}
				f.returnedCipher = p.Ciphertext
				return p, err
			}
			open := func(c context.Context, r RouteDiagnosticPublicationRef, b []byte) ([]byte, error) {
				plain, err := f.open(c, r, b)
				switch mode {
				case "open-error":
					return plain, errors.New("synthetic open error")
				case "open-cancel":
					cancel()
				case "plain-empty":
					clear(plain)
					plain = nil
				case "plain-large":
					clear(plain)
					plain = bytes.Repeat([]byte{1}, policy.MaxBundle+1)
				case "plain-mismatch":
					clear(plain)
					plain = []byte("synthetic wrong envelope")
				}
				f.returnedPlain = plain
				return plain, err
			}
			v, err := NewLocalTrialBaselineVerifier(read, open, f.roots)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "cancel-before" {
				cancel()
			}
			if got, err := v.VerifyLocalTrialBaseline(ctx, f.e, f.now); err == nil || got != (LocalTrialBaselineResult{}) {
				t.Fatal("failed bounded read accepted")
			}
			f.cleared(t)
			if mode == "cancel-before" && (f.readCount != 0 || f.openCount != 0) {
				t.Fatal("cancelled input performed I/O")
			}
		})
	}
}

func TestLocalTrialBaselineRejectsMissingRootsInputAndRedactsMetadata(t *testing.T) {
	f := newLocalTrialBaselineFixture(t)
	for _, roots := range []map[string]*ecdsa.PublicKey{nil, {}, {"root": nil}, {"root": {Curve: elliptic.P384(), X: big.NewInt(1), Y: big.NewInt(1)}}, {"root": {Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}}, {"": &f.key.PublicKey}} {
		if _, err := NewLocalTrialBaselineVerifier(f.read, f.open, roots); err == nil {
			t.Fatal("untrusted roots accepted")
		}
	}
	if _, err := NewLocalTrialBaselineVerifier(nil, f.open, f.roots); err == nil {
		t.Fatal("missing reader accepted")
	}
	if _, err := NewLocalTrialBaselineVerifier(f.read, nil, f.roots); err == nil {
		t.Fatal("missing opener accepted")
	}
	var absent *LocalTrialBaselineVerifier
	if _, err := absent.VerifyLocalTrialBaseline(t.Context(), f.e, f.now); err == nil {
		t.Fatal("absent owner accepted")
	}
	if _, err := f.verifier(t).VerifyLocalTrialBaseline(nil, f.e, f.now); err == nil {
		t.Fatal("missing context accepted")
	}
	for _, change := range []func(*LocalTrialBaselineEvidence){func(e *LocalTrialBaselineEvidence) { e.Device = strings.Repeat("a", 65) }, func(e *LocalTrialBaselineEvidence) { e.SecurityEpoch = 0 }, func(e *LocalTrialBaselineEvidence) { e.RevocationFloor = -1 }, func(e *LocalTrialBaselineEvidence) { e.RevocationFloor = e.Revision + 1 }, func(e *LocalTrialBaselineEvidence) { e.NotBeforeMs = 0 }, func(e *LocalTrialBaselineEvidence) { e.OfflineUntilMs = 0 }, func(e *LocalTrialBaselineEvidence) { e.Generation = 0 }, func(e *LocalTrialBaselineEvidence) { e.AuthorityUntilMs = localtrialMaxForTest() }} {
		e := f.e
		change(&e)
		if _, err := f.verifier(t).VerifyLocalTrialBaseline(t.Context(), e, f.now); err == nil {
			t.Fatal("invalid expectation accepted")
		}
	}
	f.e.HolderFloor = localtrial.MaxInteger
	for _, value := range []any{f.e, LocalTrialBaselineResult{UntilMs: f.e.AuthorityUntilMs}, f.verifier(t), &StoredLocalTrialBaselineVerifier{}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if text := fmt.Sprintf(format, value); !strings.Contains(text, "redacted") || strings.Contains(text, f.e.Device) || strings.Contains(text, f.e.EnvelopeHash) || strings.Contains(text, strconv.FormatInt(f.e.HolderFloor, 10)) {
				t.Fatal("baseline metadata leaked")
			}
		}
	}
	for _, value := range []any{f.e, LocalTrialBaselineResult{UntilMs: f.e.AuthorityUntilMs, PublicationCiphertextHash: identity.Hash(f.p.Ciphertext)}} {
		raw, err := json.Marshal(value)
		if err != nil || string(raw) != "{}" {
			t.Fatal("baseline became wire authority")
		}
	}
}

func localtrialMaxForTest() int64 { return 9007199254740992 }

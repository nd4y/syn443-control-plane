package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"math/big"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// RouteDiagnosticActivationEvidence is the nonsecret, independently locked
// expectation supplied by CONFIG/POLICY. It conveys no publication read key.
type RouteDiagnosticActivationEvidence struct {
	Command                                   contract.Command
	Authority                                 supportstatus.ReconnectBinding
	EnvelopeHash                              string
	Generation, ActivatedAtMs, OfflineUntilMs int64
	CheckCount                                int
}

// RouteDiagnosticActivationInspectionEvidence is CONTROL's first-admission
// expectation. Only the independent enrollment owner learns the check count
// from the complete signed assigned profile; no zero-count CONFIG proof exists.
type RouteDiagnosticActivationInspectionEvidence struct {
	Command                                   contract.Command
	Authority                                 supportstatus.ReconnectBinding
	EnvelopeHash                              string
	Generation, ActivatedAtMs, OfflineUntilMs int64
}

func (RouteDiagnosticActivationInspectionEvidence) String() string {
	return "RouteActivationInspectionEvidence([redacted])"
}
func (v RouteDiagnosticActivationInspectionEvidence) GoString() string { return v.String() }

func (RouteDiagnosticActivationEvidence) String() string {
	return "RouteActivationEvidence([redacted])"
}
func (v RouteDiagnosticActivationEvidence) GoString() string { return v.String() }

// RouteDiagnosticPublicationRef selects one exact holder and publication. The
// reader must obtain every returned authority field from protected state, never
// reconstruct it from the caller's command/evidence.
type RouteDiagnosticPublicationRef struct {
	TargetDevice, KeyThumbprint string
	Revision                    int64
}

func (RouteDiagnosticPublicationRef) String() string     { return "RoutePublicationRef([redacted])" }
func (v RouteDiagnosticPublicationRef) GoString() string { return v.String() }

// The existing Store uses a 12-byte nonce and 16-byte AEAD tag. A reader must
// impose this bound before allocating/returning ciphertext, also on errors.
const MaxRouteDiagnosticPublicationCiphertext = policy.MaxBundle + 28

// RouteDiagnosticPublication is an owned protected snapshot. The reader must
// reject missing rows and compare its epoch with its independently owned head.
// This is not an operator ACL snapshot or proof of an engine's present health.
type RouteDiagnosticPublication struct {
	Reference                                                                     RouteDiagnosticPublicationRef
	Ciphertext                                                                    []byte
	GrantHash, PublicationGrantHash                                               string
	AccountEnabled, DeviceActive, DeviceApproved                                  bool
	AccountUntilMs, SecurityEpoch, RevocationFloor                                int64
	EnvelopeHash, Outcome                                                         string
	ActivationRevision, ActiveRevision, Generation, ActivatedAtMs, OfflineUntilMs int64
}

func (RouteDiagnosticPublication) String() string     { return "RoutePublication([redacted])" }
func (v RouteDiagnosticPublication) GoString() string { return v.String() }

// Readers/openers transfer ownership of returned buffers even when returning an
// error. They must honor ctx, retain no aliases, and perform no incompatible row
// locking: the calling CONFIG/POLICY transaction already holds authority locks.
// The opener authenticates the exact publication/v1/device/revision AAD in its
// own enrollment key owner and bounds plaintext to policy.MaxBundle before
// returning it. Metadata is bounded by the fixed SQL column/domain constraints;
// only one row is returned. Neither capability belongs in CONFIG/POLICY.
type RouteDiagnosticPublicationReader func(context.Context, RouteDiagnosticPublicationRef) (RouteDiagnosticPublication, error)
type RouteDiagnosticPublicationOpener func(context.Context, RouteDiagnosticPublicationRef, []byte) ([]byte, error)

// RouteDiagnosticActivationVerifier owns only injected enrollment capabilities
// and copied public POLICY roots. It opens no transaction and exposes no bytes.
// A fresh unlocked read can observe pre-commit state. Existing caller fences
// before/after commit remain required, including requester ACL/incarnation,
// external epoch, command cancellation and original cutoff. This component is
// not a transport/startup installation or a replacement for those fences.
type RouteDiagnosticActivationVerifier struct {
	read  RouteDiagnosticPublicationReader
	open  RouteDiagnosticPublicationOpener
	roots map[string]*ecdsa.PublicKey
}

func (*RouteDiagnosticActivationVerifier) String() string {
	return "RouteActivationVerifier([redacted])"
}
func (v *RouteDiagnosticActivationVerifier) GoString() string { return v.String() }

func NewRouteDiagnosticActivationVerifier(read RouteDiagnosticPublicationReader, open RouteDiagnosticPublicationOpener, roots map[string]*ecdsa.PublicKey) (*RouteDiagnosticActivationVerifier, error) {
	if read == nil || open == nil || len(roots) < 1 || len(roots) > 16 {
		return nil, ErrDenied
	}
	owned := make(map[string]*ecdsa.PublicKey, len(roots))
	for id, key := range roots {
		if len(id) < 1 || len(id) > 64 || key == nil || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil || !key.Curve.IsOnCurve(key.X, key.Y) {
			return nil, ErrDenied
		}
		owned[id] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Set(key.X), Y: new(big.Int).Set(key.Y)}
	}
	return &RouteDiagnosticActivationVerifier{read: read, open: open, roots: owned}, nil
}

// now must be the enrollment owner's trusted clock anchor, never a request
// timestamp. An inter-service reader must not acquire a shared clock row lock
// while its caller holds authority locks. This helper advances with local time.
func (v *RouteDiagnosticActivationVerifier) VerifyRouteDiagnosticActivation(ctx context.Context, e RouteDiagnosticActivationEvidence, now time.Time) (contract.LiveBinding, error) {
	started := time.Now()
	return v.verify(ctx, e, func() time.Time { return now.Add(time.Since(started)) })
}

func (v *RouteDiagnosticActivationVerifier) verify(ctx context.Context, e RouteDiagnosticActivationEvidence, current func() time.Time) (contract.LiveBinding, error) {
	// CONFIG/POLICY still supply an exact independently locked count. Unknown
	// count is permitted only by the distinct inspection purpose below.
	if e.CheckCount < 1 || e.CheckCount > 4 {
		return contract.LiveBinding{}, ErrDenied
	}
	return v.verifyCount(ctx, e, current, e.CheckCount)
}

func (v *RouteDiagnosticActivationVerifier) InspectRouteDiagnosticActivation(ctx context.Context, e RouteDiagnosticActivationInspectionEvidence, now time.Time) (contract.LiveBinding, error) {
	started := time.Now()
	return v.inspect(ctx, e, func() time.Time { return now.Add(time.Since(started)) })
}

func (v *RouteDiagnosticActivationVerifier) inspect(ctx context.Context, e RouteDiagnosticActivationInspectionEvidence, current func() time.Time) (contract.LiveBinding, error) {
	expected := RouteDiagnosticActivationEvidence{Command: e.Command, Authority: e.Authority, EnvelopeHash: e.EnvelopeHash,
		Generation: e.Generation, ActivatedAtMs: e.ActivatedAtMs, OfflineUntilMs: e.OfflineUntilMs}
	return v.verifyCount(ctx, expected, current, 0)
}

func (v *RouteDiagnosticActivationVerifier) verifyCount(ctx context.Context, e RouteDiagnosticActivationEvidence, current func() time.Time, expectedCount int) (contract.LiveBinding, error) {
	zero := contract.LiveBinding{}
	if v == nil || v.read == nil || v.open == nil || ctx == nil || current == nil || e.Command.Validate() != nil ||
		len(e.EnvelopeHash) != 43 || !overlayDigest(e.EnvelopeHash) || e.Generation < 1 || e.Generation > contract.MaxInteger || expectedCount < 0 || expectedCount > 4 ||
		e.ActivatedAtMs < 1 || e.ActivatedAtMs > contract.MaxInteger || e.OfflineUntilMs < 1 || e.OfflineUntilMs > contract.MaxInteger {
		return zero, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	validTime := func() bool {
		at := current().UnixMilli()
		return ctx.Err() == nil && at >= e.Command.RequestedAtMs && at < e.Command.ExpiresAtMs &&
			at >= e.ActivatedAtMs && at < e.Authority.UntilMs && e.Authority.UntilMs <= e.OfflineUntilMs
	}
	if !validTime() {
		return zero, ErrDenied
	}
	expected := supportstatus.ReconnectBinding{TargetDevice: e.Command.TargetDevice, KeyThumbprint: e.Command.KeyThumbprint,
		AuthorizationBinding: e.Command.AuthorizationBinding, SecurityEpoch: e.Command.SecurityEpoch, RevocationFloor: e.Command.RevocationFloor, UntilMs: e.Authority.UntilMs}
	if e.Authority != expected {
		return zero, ErrDenied
	}
	ref := RouteDiagnosticPublicationRef{e.Command.TargetDevice, e.Command.KeyThumbprint, e.Command.RouteRef.PolicyRevision}
	p, err := v.read(ctx, ref)
	defer clear(p.Ciphertext)
	if err != nil || !validTime() {
		return zero, ErrUnavailable
	}
	if len(p.Ciphertext) < 29 || len(p.Ciphertext) > MaxRouteDiagnosticPublicationCiphertext || p.Reference != ref ||
		!p.AccountEnabled || !p.DeviceActive || !p.DeviceApproved || len(p.GrantHash) != 43 || !overlayDigest(p.GrantHash) || p.PublicationGrantHash != p.GrantHash ||
		p.SecurityEpoch != expected.SecurityEpoch || p.RevocationFloor != expected.RevocationFloor ||
		identity.Hash([]byte(ref.KeyThumbprint+"\x00"+p.GrantHash)) != expected.AuthorizationBinding ||
		p.AccountUntilMs < e.Authority.UntilMs || p.AccountUntilMs > contract.MaxInteger ||
		p.EnvelopeHash != e.EnvelopeHash || p.Generation != e.Generation || p.ActivatedAtMs != e.ActivatedAtMs || p.OfflineUntilMs != e.OfflineUntilMs ||
		p.ActivationRevision != ref.Revision || p.ActiveRevision != ref.Revision || (p.Outcome != "committed" && p.Outcome != "degraded") {
		return zero, ErrDenied
	}
	plain, err := v.open(ctx, ref, p.Ciphertext)
	defer clear(plain)
	if err != nil || !validTime() {
		return zero, ErrUnavailable
	}
	if len(plain) == 0 || len(plain) > policy.MaxBundle || identity.Hash(plain) != e.EnvelopeHash {
		return zero, ErrDenied
	}
	// Existing signature APIs accept strings; clearing owned byte buffers does
	// not promise erasure of their transient immutable string representations.
	envelope := string(plain)
	signed, err := policy.VerifyBound(envelope, v.roots, ref.TargetDevice, ref.KeyThumbprint, current())
	if err != nil || signed.Operation != "configure" || signed.Revision != ref.Revision || signed.OfflineUntilMs/1000 != p.OfflineUntilMs/1000 || p.ActivatedAtMs < signed.NotBeforeMs {
		return zero, ErrDenied
	}
	live, err := supportdiagnostic.VerifyActiveRouteForPermit(envelope, v.roots,
		supportdiagnostic.ActivePolicy{DeviceID: ref.TargetDevice, KeyThumbprint: ref.KeyThumbprint, Revision: ref.Revision, ContentHash: signed.ContentHash}, e.Command, e.Authority, current())
	if err != nil || !validTime() || live.CheckCount < 1 || live.CheckCount > 4 || expectedCount > 0 && live.CheckCount != expectedCount || live.UntilMs <= current().UnixMilli() || live.UntilMs > e.Authority.UntilMs {
		return zero, ErrDenied
	}
	return live, nil
}

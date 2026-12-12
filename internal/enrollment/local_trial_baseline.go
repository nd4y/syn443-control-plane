package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"math/big"
	"regexp"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Evidence is an exact expectation obtained from the authenticated admission
// and witnessed baseline. It is not a bearer grant or caller-selected profile.
// AuthorityUntilMs is the original independently checked baseline cutoff.
// RevocationFloor belongs to the signed policy. HolderFloor is the independent
// current maximum of the account and device floors. Zero selects the legacy
// exact-equality check. Both domains must always use the same SecurityEpoch.
type LocalTrialBaselineEvidence struct {
	Device, KeyThumbprint, GrantHash, AuthorizationBinding string `json:"-"`
	EnvelopeHash, ContentHash                              string `json:"-"`
	Revision, Generation, SecurityEpoch, RevocationFloor   int64  `json:"-"`
	NotBeforeMs, OfflineUntilMs, AuthorityUntilMs          int64  `json:"-"`
	RestoreUntilMs                                         int64  `json:"-"`
	HolderFloor                                            int64  `json:"-"`
}

func (LocalTrialBaselineEvidence) String() string     { return "LocalTrialBaselineEvidence([redacted])" }
func (v LocalTrialBaselineEvidence) GoString() string { return v.String() }

// The result binds the exact signed and acknowledged publication snapshot.
// The ciphertext hash lets CONFIG match the same snapshot under its own locks.
type LocalTrialBaselineResult struct {
	UntilMs                   int64  `json:"-"`
	PublicationCiphertextHash string `json:"-"`
}

func (LocalTrialBaselineResult) String() string     { return "LocalTrialBaselineResult([redacted])" }
func (v LocalTrialBaselineResult) GoString() string { return v.String() }

type LocalTrialBaselineVerifier struct {
	read  RouteDiagnosticPublicationReader
	open  RouteDiagnosticPublicationOpener
	roots map[string]*ecdsa.PublicKey
}

func (*LocalTrialBaselineVerifier) String() string     { return "LocalTrialBaselineVerifier([redacted])" }
func (v *LocalTrialBaselineVerifier) GoString() string { return v.String() }

var localTrialContentHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// These are the existing Enrollment-owned bounded publication capabilities.
// No route command, route-check semantics, decryption key or bytes cross the
// CONFIG boundary. Readers must not acquire incompatible authority/clock locks.
func NewLocalTrialBaselineVerifier(read RouteDiagnosticPublicationReader, open RouteDiagnosticPublicationOpener,
	roots map[string]*ecdsa.PublicKey) (*LocalTrialBaselineVerifier, error) {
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
	return &LocalTrialBaselineVerifier{read: read, open: open, roots: owned}, nil
}

// ValidAt checks the exact request shape and existing time bounds. Signed
// publication and activation verification still belong to the Enrollment owner.
func (e LocalTrialBaselineEvidence) ValidAt(now time.Time) bool {
	return idPattern.MatchString(e.Device) && len(e.Device) <= 64 && overlayDigest(e.KeyThumbprint) && overlayDigest(e.GrantHash) &&
		overlayDigest(e.AuthorizationBinding) && overlayDigest(e.EnvelopeHash) && localTrialContentHash.MatchString(e.ContentHash) &&
		e.AuthorizationBinding == identity.Hash([]byte(e.KeyThumbprint+"\x00"+e.GrantHash)) &&
		e.Revision > 0 && e.Revision <= localtrial.MaxInteger && e.Generation > 0 && e.Generation <= localtrial.MaxInteger &&
		e.SecurityEpoch > 0 && e.SecurityEpoch <= localtrial.MaxInteger && e.RevocationFloor >= 0 && e.RevocationFloor <= e.Revision &&
		e.HolderFloor >= 0 && e.HolderFloor <= localtrial.MaxInteger &&
		e.NotBeforeMs > 0 && e.NotBeforeMs <= now.UnixMilli() && e.OfflineUntilMs > e.NotBeforeMs && e.OfflineUntilMs <= localtrial.MaxInteger &&
		e.RestoreUntilMs > now.UnixMilli() && e.RestoreUntilMs < e.OfflineUntilMs &&
		e.AuthorityUntilMs > e.RestoreUntilMs && e.AuthorityUntilMs <= localtrial.MaxInteger &&
		!now.Before(time.UnixMilli(1)) && !now.After(time.UnixMilli(localtrial.MaxInteger-900000))
}

// now is an independently owned trusted clock anchor, never a request time.
// Owned buffers returned by the reader/opener are cleared even on failure.
func (v *LocalTrialBaselineVerifier) VerifyLocalTrialBaseline(ctx context.Context, e LocalTrialBaselineEvidence, now time.Time) (LocalTrialBaselineResult, error) {
	zero := LocalTrialBaselineResult{}
	if v == nil || v.read == nil || v.open == nil || ctx == nil || ctx.Err() != nil || !e.ValidAt(now) {
		return zero, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	validTime := func() bool { return ctx.Err() == nil && e.ValidAt(current()) }
	ref := RouteDiagnosticPublicationRef{TargetDevice: e.Device, KeyThumbprint: e.KeyThumbprint, Revision: e.Revision}
	p, err := v.read(ctx, ref)
	defer clear(p.Ciphertext)
	if err != nil || !validTime() {
		return zero, ErrUnavailable
	}
	// The stored reader reports a live holder floor, not a signed revision.
	// Reject stale authority before attempting any decryption.
	holderFloor := e.HolderFloor
	if holderFloor == 0 {
		holderFloor = e.RevocationFloor
	}
	if p.Reference != ref || len(p.Ciphertext) < 29 || len(p.Ciphertext) > MaxRouteDiagnosticPublicationCiphertext ||
		!p.AccountEnabled || !p.DeviceActive || !p.DeviceApproved || p.GrantHash != e.GrantHash || p.PublicationGrantHash != e.GrantHash ||
		p.SecurityEpoch != e.SecurityEpoch || p.RevocationFloor != holderFloor || p.AccountUntilMs < e.AuthorityUntilMs || p.AccountUntilMs > localtrial.MaxInteger ||
		p.EnvelopeHash != e.EnvelopeHash || p.Generation != e.Generation || p.ActivationRevision != e.Revision || p.ActiveRevision != e.Revision ||
		(p.Outcome != "committed" && p.Outcome != "degraded") || p.ActivatedAtMs < e.NotBeforeMs || p.ActivatedAtMs > current().UnixMilli() ||
		p.OfflineUntilMs != e.OfflineUntilMs/1000*1000 {
		return zero, ErrDenied
	}
	ciphertextHash := identity.Hash(p.Ciphertext)
	plain, err := v.open(ctx, ref, p.Ciphertext)
	defer clear(plain)
	if err != nil || !validTime() {
		return zero, ErrUnavailable
	}
	if len(plain) == 0 || len(plain) > policy.MaxBundle || identity.Hash(plain) != e.EnvelopeHash {
		return zero, ErrDenied
	}
	// Existing signature APIs use transient strings; buffer clearing does not
	// promise erasure of immutable Go string representations.
	signed, err := policy.VerifyBound(string(plain), v.roots, e.Device, e.KeyThumbprint, current())
	if err != nil || signed.SchemaVersion != 2 || signed.Operation != "configure" || signed.Revision != e.Revision || signed.ContentHash != e.ContentHash ||
		signed.SecurityEpoch != e.SecurityEpoch || signed.RevocationFloor != e.RevocationFloor ||
		signed.NotBeforeMs != e.NotBeforeMs || signed.OfflineUntilMs != e.OfflineUntilMs {
		return zero, ErrDenied
	}
	until := min(e.AuthorityUntilMs, p.AccountUntilMs, p.OfflineUntilMs, signed.OfflineUntilMs)
	if !validTime() || until <= e.RestoreUntilMs {
		return zero, ErrDenied
	}
	return LocalTrialBaselineResult{UntilMs: until, PublicationCiphertextHash: ciphertextHash}, nil
}

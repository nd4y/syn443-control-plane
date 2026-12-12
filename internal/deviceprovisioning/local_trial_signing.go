package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"database/sql"
	"encoding/json"
	"math/big"
	"time"
	"unicode/utf8"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

type localTrialConfigHook func(*sql.Tx, LocalTrialConfigAdmission, localtrial.Trial, string, int64, bool, time.Time) error

// Metadata from immutable first-record custody, never a bearer capability.
// The owner must check one exact audit action/actor/device/admission row and
// report its digest links and count. Empty means the complete zero value only.
type LocalTrialFirstCompact struct {
	Compact     string `json:"-"`
	Hash        string `json:"-"`
	AuditBefore string `json:"-"`
	AuditAfter  string `json:"-"`
	AuditCount  int    `json:"-"`
}

func (LocalTrialFirstCompact) String() string     { return "LocalTrialFirstCompact([redacted])" }
func (v LocalTrialFirstCompact) GoString() string { return v.String() }
func (r LocalTrialFirstCompact) valid(before string) bool {
	return len(r.Compact) > 0 && len(r.Compact) <= localtrial.MaxSignedBytes && r.Hash == identity.Hash([]byte(r.Compact)) &&
		r.AuditBefore == before && r.AuditAfter == r.Hash && r.AuditCount == 1
}

// Both operations use the provided CONFIG transaction. RecordFirst atomically
// retains the first compact plus its unique exact approval audit, or returns
// the original unchanged. No independent commit, signer, wildcard actor match
// or private artifact access is permitted. No implementation is installed here.
type LocalTrialApprovalRetention interface {
	LoadFirst(context.Context, *sql.Tx, LocalTrialConfigAdmission, time.Time) (LocalTrialFirstCompact, error)
	RecordFirst(context.Context, *sql.Tx, LocalTrialConfigAdmission, LocalTrialFirstCompact, time.Time) (LocalTrialFirstCompact, error)
}

type LocalTrialSignedApproval struct {
	Trial   localtrial.Trial `json:"-"`
	Compact string           `json:"-"`
}

func (LocalTrialSignedApproval) String() string     { return "LocalTrialSignedApproval([redacted])" }
func (v LocalTrialSignedApproval) GoString() string { return v.String() }

// This digest is computed from authenticated owner data, not accepted from an
// unsigned public ApprovalHash. TrialHash binds every device/key/baseline/cutoff
// field; the remaining immutable admission and authority fields are explicit.
func localTrialApprovalBinding(a LocalTrialConfigAdmission, t localtrial.Trial, artifact string, until int64) (localtrial.ApprovalBinding, error) {
	zero := localtrial.ApprovalBinding{}
	// Bound trusted-port violations before digest decoding or JSON allocation.
	for _, value := range []string{a.Binding.TrialID, a.Binding.OwnDevice, a.Binding.KeyThumbprint, a.Binding.ServiceAuthority,
		a.Binding.AuthorizationBinding, a.Binding.BaselineEnvelopeHash, a.Binding.BaselineContentHash, a.Binding.ProposalHash} {
		if len(value) > 256 {
			return zero, enrollment.ErrDenied
		}
	}
	if a.Binding.CandidateContentHash != "" || a.Action != localtrial.Action || !configurationRequestID.MatchString(a.ID) ||
		!configurationRequestID.MatchString(a.Actor) || !configurationRequestID.MatchString(a.PreviewID) ||
		a.GrantIncarnation < 1 || a.GrantIncarnation > localtrial.MaxInteger || len(t.CandidateContentHash) != 64 ||
		len(artifact) != 43 || len(a.PreviewHash) != 43 || len(a.GrantHash) != 43 || !archiveAdmissionDigest(artifact) ||
		!archiveAdmissionDigest(a.PreviewHash) || !archiveAdmissionDigest(a.GrantHash) || !configurationBodyHash.MatchString(a.CapabilitiesHash) ||
		a.Owner == "" || len(a.Owner) > 256 || !utf8.ValidString(a.Owner) || until <= a.CreatedAtMs || until > a.TrialUntilMs ||
		a.current(t, time.UnixMilli(a.CreatedAtMs)) != nil {
		return zero, enrollment.ErrDenied
	}
	hash, err := localtrial.TrialHash(t)
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	b := a.Binding
	values := map[string]any{"domain": "local-trial-admission/v1", "admissionId": a.ID, "actor": a.Actor, "action": a.Action,
		"previewId": a.PreviewID, "previewHash": a.PreviewHash, "owner": a.Owner, "grantHash": a.GrantHash,
		"capabilitiesHash": a.CapabilitiesHash, "grantIncarnation": a.GrantIncarnation, "trialHash": hash,
		"trialAuthorityNotBeforeMs": b.TrialAuthorityNotBeforeMs, "trialAuthorityUntilMs": b.TrialAuthorityUntilMs,
		"baselineNotBeforeMs": b.BaselineNotBeforeMs, "baselineOfflineUntilMs": b.BaselineOfflineUntilMs,
		"baselineAuthorityUntilMs": b.BaselineAuthorityUntilMs, "approvalUntilMs": until}
	raw, err := json.Marshal(values)
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	b.CandidateContentHash = t.CandidateContentHash
	return localtrial.ApprovalBinding{AdmissionHash: identity.Hash(raw), ArtifactHash: artifact, UntilMs: until, Current: b}, nil
}

func localTrialOwnedRoots(roots map[string]*ecdsa.PublicKey) (map[string]*ecdsa.PublicKey, error) {
	if len(roots) < 1 || len(roots) > 8 {
		return nil, enrollment.ErrDenied
	}
	out := make(map[string]*ecdsa.PublicKey, len(roots))
	for kid, key := range roots {
		if !configurationObjectID.MatchString(kid) || !validReconnectPolicyPublicKey(key) {
			return nil, enrollment.ErrDenied
		}
		out[kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Set(key.X), Y: new(big.Int).Set(key.Y)}
	}
	return out, nil
}
func localTrialOwnedSigner(kid string, key *ecdsa.PrivateKey, roots map[string]*ecdsa.PublicKey) (*ecdsa.PrivateKey, map[string]*ecdsa.PublicKey, error) {
	owned, err := localTrialOwnedRoots(roots)
	if err != nil || key == nil || key.D == nil || !validReconnectPolicyPublicKey(&key.PublicKey) ||
		key.D.Sign() <= 0 || key.D.Cmp(elliptic.P256().Params().N) >= 0 || owned[kid] == nil || !owned[kid].Equal(&key.PublicKey) {
		return nil, nil, enrollment.ErrDenied
	}
	x, y := elliptic.P256().ScalarBaseMult(key.D.Bytes())
	if x.Cmp(key.X) != 0 || y.Cmp(key.Y) != 0 {
		return nil, nil, enrollment.ErrDenied
	}
	return &ecdsa.PrivateKey{PublicKey: *owned[kid], D: new(big.Int).Set(key.D)}, owned, nil
}

type LocalTrialConfigSigner struct {
	approver  *LocalTrialConfigApprover
	retention LocalTrialApprovalRetention
	project   bool
	kid       string
	key       *ecdsa.PrivateKey
	roots     map[string]*ecdsa.PublicKey
}

func (*LocalTrialConfigSigner) String() string     { return "LocalTrialConfigSigner([redacted])" }
func (v *LocalTrialConfigSigner) GoString() string { return v.String() }

// Explicit default-uninstalled owner. It wraps the real compiler/retention path,
// not the unsigned result, and has no listener, scheduler or policy key.
func NewLocalTrialConfigSigner(approver *LocalTrialConfigApprover, retention LocalTrialApprovalRetention, kid string, key *ecdsa.PrivateKey, roots map[string]*ecdsa.PublicKey) (*LocalTrialConfigSigner, error) {
	if approver == nil || approver.compiler == nil || approver.compiler.Store == nil || approver.compiler.Store.DB == nil ||
		approver.compiler.Sources == nil || approver.authority == nil || approver.retention == nil || retention == nil {
		return nil, enrollment.ErrDenied
	}
	owned, copied, err := localTrialOwnedSigner(kid, key, roots)
	if err != nil {
		return nil, err
	}
	return &LocalTrialConfigSigner{approver: approver, retention: retention, kid: kid, key: owned, roots: copied}, nil
}

// NewProjectedLocalTrialConfigSigner requires both restricted SQL capabilities
// on the compiler database. It never falls back to an unprojected approval.
func NewProjectedLocalTrialConfigSigner(ctx context.Context, approver *LocalTrialConfigApprover, kid string, key *ecdsa.PrivateKey, roots map[string]*ecdsa.PublicKey) (*LocalTrialConfigSigner, error) {
	port, err := projectedTrialRetention(ctx, approver)
	if err != nil {
		return nil, err
	}
	signer, err := NewLocalTrialConfigSigner(approver, port, kid, key, roots)
	if err != nil {
		return nil, err
	}
	signer.project = true
	return signer, nil
}

func (s *LocalTrialConfigSigner) Approve(ctx context.Context, id string, now time.Time) (LocalTrialSignedApproval, error) {
	zero := LocalTrialSignedApproval{}
	if s == nil || s.approver == nil || s.retention == nil || ctx == nil || ctx.Err() != nil {
		return zero, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	var first LocalTrialFirstCompact
	hook := func(tx *sql.Tx, a LocalTrialConfigAdmission, t localtrial.Trial, artifact string, until int64, create bool, anchor time.Time) error {
		binding, err := localTrialApprovalBinding(a, t, artifact, until)
		if err != nil {
			return err
		}
		row, err := s.retention.LoadFirst(step, tx, a, anchor)
		if err != nil {
			return err
		}
		insert := row == (LocalTrialFirstCompact{}) && create
		if insert {
			at := current().UnixMilli()
			compact, e := policy.IssueLocalTrialApproval(t, binding, s.kid, s.key, localtrial.Window{LowerMs: at, UpperMs: at})
			if e != nil {
				return enrollment.ErrDenied
			}
			digest := identity.Hash([]byte(compact))
			row = LocalTrialFirstCompact{compact, digest, artifact, digest, 1}
			if !s.project {
				row, err = s.retention.RecordFirst(step, tx, a, row, anchor)
				if err != nil {
					return err
				}
			}
		}
		if !row.valid(artifact) || step.Err() != nil {
			return enrollment.ErrDenied
		}
		at := current().UnixMilli()
		if _, err = policy.VerifyLocalTrialApproval(row.Compact, t, binding, localtrial.Window{LowerMs: at, UpperMs: at}, s.roots); err != nil {
			return enrollment.ErrDenied
		}
		if s.project {
			if err = projectLocalTrialApproval(step, tx, a, t, row, until, insert, anchor); err != nil {
				return err
			}
		}
		if create {
			first = row
		} else if first != row {
			return enrollment.ErrUnavailable
		}
		return nil
	}
	approved, err := s.approver.approve(step, id, now, hook)
	if err != nil || step.Err() != nil || first == (LocalTrialFirstCompact{}) {
		return zero, enrollment.ErrUnavailable
	}
	return LocalTrialSignedApproval{Trial: approved.Trial, Compact: first.Compact}, nil
}

package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Ordinary tests exercise only the verification boundary. No mock database
// success can be mistaken for acquisition of current authority.
type deniedPolicyReads struct{}

func (deniedPolicyReads) CapturePolicyAdmission(context.Context, string, time.Time) (LocalTrialConfigAdmission, error) {
	return LocalTrialConfigAdmission{}, enrollment.ErrDenied
}
func (deniedPolicyReads) LockPolicyAdmission(context.Context, *sql.Tx, LocalTrialConfigAdmission, time.Time) error {
	return enrollment.ErrDenied
}
func (deniedPolicyReads) BeginPolicyRead(context.Context) (*sql.Tx, error) {
	return nil, enrollment.ErrDenied
}
func (deniedPolicyReads) LockPolicyProjection(context.Context, *sql.Tx, LocalTrialConfigAdmission, time.Time) (LocalTrialPolicyProjection, error) {
	return LocalTrialPolicyProjection{}, enrollment.ErrDenied
}

func policyReadEvidence(t *testing.T) (*LocalTrialPolicyReader, LocalTrialPolicySnapshot, LocalTrialPolicyProjection, time.Time) {
	t.Helper()
	issuer, f, now, _ := trialPolicyFixture(t)
	s, a := f.snapshot, f.snapshot.Admission
	reader, err := NewLocalTrialPolicyReader(a.ID, deniedPolicyReads{}, deniedPolicyReads{}, issuer.configRoots)
	if err != nil {
		t.Fatal(err)
	}
	// The pinned verifier must not alias its caller's map or public points.
	issuer.configRoots["config"].X.SetInt64(0)
	delete(issuer.configRoots, "config")
	scope, err := localTrialRetentionScope(a)
	if err != nil {
		t.Fatal(err)
	}
	h, err := localtrial.TrialHash(s.Trial)
	if err != nil {
		t.Fatal(err)
	}
	p := LocalTrialPolicyProjection{AdmissionID: a.ID, ScopeHash: identity.Hash(scope), CiphertextHash: identity.Hash([]byte("sealed")),
		CandidateContentHash: s.Trial.CandidateContentHash, TrialHash: h, ArtifactHash: s.ArtifactHash,
		Compact: s.Approval.Compact, CompactHash: s.Approval.Hash, ApprovalUntilMs: s.ApprovalUntilMs,
		PreviewExpiresAtMs: a.TrialUntilMs + 1000, RetainedAtMs: a.CreatedAtMs, AuthorityUntilMs: a.TrialUntilMs}
	audit := func(id int64, action, outcome, before, after string) LocalTrialPolicyAudit {
		return LocalTrialPolicyAudit{ID: id, Count: 1, RequestID: a.ID, Actor: a.Actor, Target: a.Binding.OwnDevice,
			Action: action, Outcome: outcome, BeforeHash: before, AfterHash: after}
	}
	p.Retention = audit(1, "configuration.local-trial.retain", "retained", p.ScopeHash, p.CiphertextHash)
	p.Approval = audit(2, "configuration.local-trial.approve", "approved", p.ArtifactHash, p.CompactHash)
	p.Projection = audit(3, "configuration.local-trial.project", "projected", p.CompactHash, p.TrialHash)
	return reader, s, p, now
}

func TestLocalTrialPolicyReaderRequiresPinnedPublicRootsAndPrivateInputs(t *testing.T) {
	r, s, p, now := policyReadEvidence(t)
	if got, err := r.verify(s.Admission, p, now); err != nil || got != s || got.Permit != (LocalTrialFirstCompact{}) {
		t.Fatal("independent approval verification", err)
	}
	ports := deniedPolicyReads{}
	for _, makeReader := range []func() (*LocalTrialPolicyReader, error){
		func() (*LocalTrialPolicyReader, error) { return NewLocalTrialPolicyReader("", ports, ports, r.roots) },
		func() (*LocalTrialPolicyReader, error) { return NewLocalTrialPolicyReader(r.id, nil, ports, r.roots) },
		func() (*LocalTrialPolicyReader, error) { return NewLocalTrialPolicyReader(r.id, ports, nil, r.roots) },
		func() (*LocalTrialPolicyReader, error) { return NewLocalTrialPolicyReader(r.id, ports, ports, nil) },
	} {
		if got, err := makeReader(); err == nil || got != nil {
			t.Fatal("incomplete policy read capability accepted")
		}
	}
	foreign := trialOwnerKey(t)
	wrong, err := NewLocalTrialPolicyReader(r.id, ports, ports, map[string]*ecdsa.PublicKey{"config": &foreign.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := wrong.verify(s.Admission, p, now); err == nil || got != (LocalTrialPolicySnapshot{}) {
		t.Fatal("foreign public point accepted for the same key ID")
	}
	if got, err := r.ReadApproval(t.Context(), now); err == nil || got != (LocalTrialPolicySnapshot{}) {
		t.Fatal("signed approval replaced independent current authority")
	}
	for _, v := range []any{r, p, p.Retention, p.Approval, p.Projection} {
		b, err := json.Marshal(v)
		text := fmt.Sprintf("%v %#v", v, v)
		if err != nil || string(b) != "{}" || strings.Count(text, "[redacted]") != 2 || strings.Contains(text, p.Compact) || strings.Contains(text, r.id) {
			t.Fatal("reader or private custody leaked through serialization or formatting")
		}
	}
}

func TestLocalTrialPolicyReaderRejectsEverySubstitutedBindingAndAudit(t *testing.T) {
	r, s, original, now := policyReadEvidence(t)
	reject := func(a LocalTrialConfigAdmission, p LocalTrialPolicyProjection) {
		t.Helper()
		if got, err := r.verify(a, p, now); err == nil || got != (LocalTrialPolicySnapshot{}) {
			t.Fatal("substituted admission, signature or audit accepted")
		}
	}
	other := identity.Hash([]byte("another binding"))
	for _, change := range []func(*LocalTrialConfigAdmission){
		func(a *LocalTrialConfigAdmission) { a.ID = other },
		func(a *LocalTrialConfigAdmission) { a.GrantIncarnation++ },
		func(a *LocalTrialConfigAdmission) { a.GrantHash = other },
		func(a *LocalTrialConfigAdmission) { a.PreviewHash = other },
		func(a *LocalTrialConfigAdmission) { a.Binding.SecurityEpoch++ },
		func(a *LocalTrialConfigAdmission) { a.Binding.KeyThumbprint = other },
		func(a *LocalTrialConfigAdmission) { a.Binding.BaselineEnvelopeHash = other },
		func(a *LocalTrialConfigAdmission) { a.Binding.ServiceAuthority = other },
	} {
		a, p := s.Admission, original
		change(&a)
		// Even coherent replacement of scope and retention links cannot
		// authorize a different admission under the original signature.
		raw, err := localTrialRetentionScope(a)
		if err != nil {
			t.Fatal("invalid synthetic replacement", err)
		}
		p.ScopeHash = identity.Hash(raw)
		p.Retention.BeforeHash = p.ScopeHash
		reject(a, p)
	}
	for _, change := range []func(*LocalTrialPolicyProjection){
		func(p *LocalTrialPolicyProjection) { p.AdmissionID = other },
		func(p *LocalTrialPolicyProjection) { p.Retention.Count++ },
		func(p *LocalTrialPolicyProjection) { p.Approval.Count = 0 },
		func(p *LocalTrialPolicyProjection) { p.Projection.ID = p.Retention.ID },
		func(p *LocalTrialPolicyProjection) { p.Approval.Target = other },
		func(p *LocalTrialPolicyProjection) { p.Retention.Actor = other },
		func(p *LocalTrialPolicyProjection) { p.Projection.RequestID = other },
		func(p *LocalTrialPolicyProjection) { p.Approval.Action = p.Projection.Action },
		func(p *LocalTrialPolicyProjection) { p.Projection.Outcome = "approved" },
		func(p *LocalTrialPolicyProjection) { p.Retention.AfterHash = other },
		func(p *LocalTrialPolicyProjection) { p.Approval.BeforeHash = other },
		func(p *LocalTrialPolicyProjection) { p.Projection.BeforeHash = other },
		func(p *LocalTrialPolicyProjection) { p.ArtifactHash, p.Approval.BeforeHash = other, other },
		func(p *LocalTrialPolicyProjection) { p.TrialHash, p.Projection.AfterHash = other, other },
		func(p *LocalTrialPolicyProjection) {
			p.CandidateContentHash = strings.Repeat("c", 64)
			h, err := localtrial.TrialHash(s.Admission.trial(p.CandidateContentHash))
			if err != nil {
				t.Fatal(err)
			}
			p.TrialHash, p.Projection.AfterHash = h, h
		},
		func(p *LocalTrialPolicyProjection) {
			p.Compact += "x"
			p.CompactHash = identity.Hash([]byte(p.Compact))
			p.Approval.AfterHash, p.Projection.BeforeHash = p.CompactHash, p.CompactHash
		},
	} {
		p := original
		change(&p)
		reject(s.Admission, p)
	}
}

func TestLocalTrialPolicyReaderRejectsExpiredAndReplacedFirst(t *testing.T) {
	r, s, original, now := policyReadEvidence(t)
	for _, change := range []func(*LocalTrialPolicyProjection){
		func(p *LocalTrialPolicyProjection) { p.RetainedAtMs = now.UnixMilli() + 1 },
		func(p *LocalTrialPolicyProjection) { p.AuthorityUntilMs = now.UnixMilli() },
		func(p *LocalTrialPolicyProjection) { p.PreviewExpiresAtMs = now.UnixMilli() },
		func(p *LocalTrialPolicyProjection) { p.ApprovalUntilMs++ },
		func(p *LocalTrialPolicyProjection) {
			p.ApprovalUntilMs--
			p.PreviewExpiresAtMs, p.AuthorityUntilMs = p.ApprovalUntilMs, p.ApprovalUntilMs
		},
	} {
		p := original
		change(&p)
		if got, err := r.verify(s.Admission, p, now); err == nil || got != (LocalTrialPolicySnapshot{}) {
			t.Fatal("cutoff changed or authority expired")
		}
	}
	if _, err := r.verify(s.Admission, original, time.UnixMilli(s.ApprovalUntilMs)); err == nil {
		t.Fatal("exclusive approval deadline accepted")
	}
	// A different, correctly signed compact is still not the first one.
	key := trialOwnerKey(t)
	r, err := NewLocalTrialPolicyReader(r.id, deniedPolicyReads{}, deniedPolicyReads{}, map[string]*ecdsa.PublicKey{
		"config": r.roots["config"], "rotated": &key.PublicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := s.binding(s.Admission.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	at := now.UnixMilli()
	p := original
	p.Compact, err = policy.IssueLocalTrialApproval(s.Trial, binding, "rotated", key, localtrial.Window{LowerMs: at, UpperMs: at})
	if err != nil {
		t.Fatal(err)
	}
	p.CompactHash = identity.Hash([]byte(p.Compact))
	p.Approval.AfterHash, p.Projection.BeforeHash = p.CompactHash, p.CompactHash
	if _, err := r.verify(s.Admission, p, now); err != nil {
		t.Fatal("synthetic rotated approval must independently verify", err)
	}
	first := localTrialPolicyReadPin{s.Admission, original}
	if !r.pin(first) || !r.pin(first) || r.pin(localTrialPolicyReadPin{s.Admission, p}) {
		t.Fatal("first verified approval was replaced")
	}
}

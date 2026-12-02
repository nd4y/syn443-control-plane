package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Explicit trusted owner stand-in, not a production authority/store adapter.
type trialPolicyOwnerFixture struct {
	mu                     sync.Mutex
	snapshot               LocalTrialPolicySnapshot
	commits, audits, reads int
	denied, uncertain      bool
	beforeRead             func(*trialPolicyOwnerFixture)
	beforeCommit           func(*trialPolicyOwnerFixture)
}

func (f *trialPolicyOwnerFixture) Current(ctx context.Context, id string, at time.Time) (LocalTrialPolicySnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.beforeRead != nil {
		f.beforeRead(f)
	}
	if ctx.Err() != nil || f.denied || id != f.snapshot.Admission.ID {
		return LocalTrialPolicySnapshot{}, enrollment.ErrDenied
	}
	return f.snapshot, nil
}
func (f *trialPolicyOwnerFixture) CommitFirst(ctx context.Context, expected LocalTrialPolicySnapshot, row LocalTrialFirstCompact, at time.Time) (LocalTrialFirstCompact, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beforeCommit != nil {
		f.beforeCommit(f)
	}
	if ctx.Err() != nil || f.denied || !sameLocalTrialPolicy(expected, f.snapshot) {
		return LocalTrialFirstCompact{}, enrollment.ErrDenied
	}
	if f.snapshot.Permit == (LocalTrialFirstCompact{}) {
		f.snapshot.Permit = row
		f.commits++
		f.audits++
	}
	if f.uncertain {
		return LocalTrialFirstCompact{}, enrollment.ErrUnavailable
	}
	return f.snapshot.Permit, nil
}
func trialOwnerKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return k
}
func trialPolicyFixture(t *testing.T) (*LocalTrialPolicyIssuer, *trialPolicyOwnerFixture, time.Time, *ecdsa.PrivateKey) {
	t.Helper()
	a := pureTrialConfigAdmission(t)
	trial := a.trial(strings.Repeat("b", 64))
	at := time.UnixMilli(a.CreatedAtMs + 1000)
	b, err := localTrialApprovalBinding(a, trial, identity.Hash([]byte("retained CONFIG bytes")), trial.TrialUntilMs)
	if err != nil {
		t.Fatal(err)
	}
	c, p := trialOwnerKey(t), trialOwnerKey(t)
	w := localtrial.Window{LowerMs: at.UnixMilli(), UpperMs: at.UnixMilli()}
	approval, err := policy.IssueLocalTrialApproval(trial, b, "config", c, w)
	if err != nil {
		t.Fatal(err)
	}
	hash := identity.Hash([]byte(approval))
	owner := &trialPolicyOwnerFixture{snapshot: LocalTrialPolicySnapshot{Admission: a, Trial: trial, ArtifactHash: b.ArtifactHash, ApprovalUntilMs: b.UntilMs, Approval: LocalTrialFirstCompact{approval, hash, b.ArtifactHash, hash, 1}}}
	issuer, err := NewLocalTrialPolicyIssuer(owner, "policy", p, map[string]*ecdsa.PublicKey{"config": &c.PublicKey}, map[string]*ecdsa.PublicKey{"policy": &p.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	return issuer, owner, at, p
}
func TestLocalTrialPolicyOwnerRetainsFirstCompactAndAuditWithoutResigning(t *testing.T) {
	p, f, at, _ := trialPolicyFixture(t)
	first, err := p.Issue(t.Context(), f.snapshot.Admission.ID, at)
	if err != nil || first == "" {
		t.Fatal("first permit", err)
	}
	// Verification still has the copied public root; another signing attempt is
	// impossible, so this proves retry reads the first compact rather than signs.
	p.key.D.SetInt64(0)
	second, err := p.Issue(t.Context(), f.snapshot.Admission.ID, at.Add(time.Second))
	if err != nil || second != first || f.commits != 1 || f.audits != 1 {
		t.Fatal("renewed retry", err)
	}
	if !f.snapshot.Permit.valid(f.snapshot.Approval.Hash) {
		t.Fatal("first approval-to-permit audit")
	}
}
func TestLocalTrialPolicyOwnerSuppressesUncertainAndLateAuthorityResults(t *testing.T) {
	p, f, at, _ := trialPolicyFixture(t)
	f.uncertain = true
	if result, err := p.Issue(t.Context(), f.snapshot.Admission.ID, at); err == nil || result != "" || f.commits != 1 {
		t.Fatal("uncertain commit reported success")
	}
	first := f.snapshot.Permit.Compact
	f.uncertain = false
	p.key.D.SetInt64(0)
	if result, err := p.Issue(t.Context(), f.snapshot.Admission.ID, at.Add(time.Second)); err != nil || result != first || f.audits != 1 {
		t.Fatal("lost reply retry changed first")
	}
	for _, phase := range []string{"beforeCommit", "afterCommit", "changedAfterCommit"} {
		p, f, at, _ := trialPolicyFixture(t)
		if phase == "beforeCommit" {
			f.beforeCommit = func(v *trialPolicyOwnerFixture) { v.denied = true }
		} else if phase == "afterCommit" {
			f.beforeRead = func(v *trialPolicyOwnerFixture) {
				if v.reads == 2 {
					v.denied = true
				}
			}
		} else {
			f.beforeRead = func(v *trialPolicyOwnerFixture) {
				if v.reads == 2 {
					v.snapshot.Admission.GrantIncarnation++
				}
			}
		}
		if result, err := p.Issue(t.Context(), f.snapshot.Admission.ID, at); err == nil || result != "" {
			t.Fatal("withdrawn authority projected success")
		}
	}
	p, f, at, _ = trialPolicyFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := p.Issue(ctx, f.snapshot.Admission.ID, at); err == nil || result != "" || f.reads != 0 {
		t.Fatal("cancelled owner touched custody")
	}
}
func TestLocalTrialPolicyOwnerRejectsSubstitutedAdmissionAndAuditAssertions(t *testing.T) {
	changes := []func(*LocalTrialPolicySnapshot){
		func(s *LocalTrialPolicySnapshot) { s.Admission.Owner = strings.Repeat("a", 257) },
		func(s *LocalTrialPolicySnapshot) { s.Admission.GrantHash = strings.Repeat("a", 65537) },
		func(s *LocalTrialPolicySnapshot) {
			s.Admission.CapabilitiesHash = identity.Hash([]byte("capabilities"))
		},
		func(s *LocalTrialPolicySnapshot) {
			s.Admission.CapabilitiesHash = strings.ToUpper(s.Admission.CapabilitiesHash)
		},
		func(s *LocalTrialPolicySnapshot) { s.Admission.CapabilitiesHash = strings.Repeat("g", 64) },
		func(s *LocalTrialPolicySnapshot) { s.Admission.CapabilitiesHash = strings.Repeat("c", 64) },
		func(s *LocalTrialPolicySnapshot) { s.Admission.Binding.ProposalHash = strings.Repeat("a", 65537) },
		func(s *LocalTrialPolicySnapshot) { s.Admission.GrantIncarnation++ }, func(s *LocalTrialPolicySnapshot) { s.Admission.Actor = identity.Hash([]byte("other actor")) },
		func(s *LocalTrialPolicySnapshot) { s.Admission.Owner = "other-owner" }, func(s *LocalTrialPolicySnapshot) {
			s.Admission.Binding.BaselineEnvelopeHash = identity.Hash([]byte("other baseline"))
		},
		func(s *LocalTrialPolicySnapshot) { s.Admission.Binding.SecurityEpoch++ }, func(s *LocalTrialPolicySnapshot) { s.Admission.Binding.RevocationFloor++ },
		func(s *LocalTrialPolicySnapshot) {
			s.Admission.Binding.BaselineAuthorityUntilMs = s.Trial.RestoreUntilMs
		},
		func(s *LocalTrialPolicySnapshot) { s.ArtifactHash = identity.Hash([]byte("foreign artifact")) }, func(s *LocalTrialPolicySnapshot) { s.ApprovalUntilMs++ },
		func(s *LocalTrialPolicySnapshot) { s.Approval.AuditCount = 0 }, func(s *LocalTrialPolicySnapshot) { s.Approval.AuditCount = 2 },
		func(s *LocalTrialPolicySnapshot) { s.Approval.AuditBefore = identity.Hash([]byte("wrong provenance")) },
		func(s *LocalTrialPolicySnapshot) { s.Approval.AuditAfter = identity.Hash([]byte("wrong first")) },
		func(s *LocalTrialPolicySnapshot) { s.Approval.Compact = s.ArtifactHash },
	}
	for _, change := range changes {
		p, f, at, _ := trialPolicyFixture(t)
		change(&f.snapshot)
		if v, e := p.Issue(t.Context(), f.snapshot.Admission.ID, at); e == nil || v != "" || f.commits != 0 {
			t.Fatal("substituted first proof")
		}
	}
	p, f, _, _ := trialPolicyFixture(t)
	if v, e := p.Issue(t.Context(), f.snapshot.Admission.ID, time.UnixMilli(f.snapshot.Trial.TrialUntilMs)); e == nil || v != "" {
		t.Fatal("exact expiry")
	}
	p, f, at, _ := trialPolicyFixture(t)
	if _, e := p.Issue(t.Context(), f.snapshot.Admission.ID, at); e != nil {
		t.Fatal(e)
	}
	f.snapshot.Permit.AuditCount = 0
	if v, e := p.Issue(t.Context(), f.snapshot.Admission.ID, at.Add(time.Second)); e == nil || v != "" || f.commits != 1 {
		t.Fatal("missing first permit audit")
	}
}
func TestLocalTrialPolicyConcurrentFirstWritersReturnOneAuditedCompact(t *testing.T) {
	p, f, at, _ := trialPolicyFixture(t)
	id := f.snapshot.Admission.ID
	start := make(chan struct{})
	var wg sync.WaitGroup
	out := make(chan string, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			v, e := p.Issue(t.Context(), id, at)
			if e != nil {
				out <- ""
			} else {
				out <- v
			}
		}()
	}
	close(start)
	wg.Wait()
	close(out)
	first := ""
	for value := range out {
		if value == "" {
			t.Fatal("first-writer arbitration failed")
		}
		if first != "" && first != value {
			t.Fatal("two first compacts")
		}
		first = value
	}
	if f.commits != 1 || f.audits != 1 {
		t.Fatal("duplicate effect/audit")
	}
}
func TestLocalTrialOwnersCopyKeysRejectMissingCapabilitiesAndRedact(t *testing.T) {
	p, f, at, external := trialPolicyFixture(t)
	external.D.SetInt64(0)
	external.X.SetInt64(0)
	if _, e := p.Issue(t.Context(), f.snapshot.Admission.ID, at); e != nil {
		t.Fatal("borrowed mutable signing key")
	}
	if _, e := NewLocalTrialPolicyIssuer(nil, "policy", nil, nil, nil); e == nil {
		t.Fatal("missing owner")
	}
	k := trialOwnerKey(t)
	roots := map[string]*ecdsa.PublicKey{"shared": &k.PublicKey}
	if _, e := NewLocalTrialPolicyIssuer(f, "shared", k, roots, roots); e == nil {
		t.Fatal("shared purpose key")
	}
	bad := &ecdsa.PrivateKey{PublicKey: k.PublicKey, D: big.NewInt(0)}
	if _, _, e := localTrialOwnedSigner("shared", bad, roots); e == nil {
		t.Fatal("bad scalar")
	}
	if _, e := NewLocalTrialConfigSigner(nil, nil, "shared", k, roots); e == nil {
		t.Fatal("unsigned result acquired signer")
	}
	for _, v := range []any{f.snapshot, f.snapshot.Approval, LocalTrialSignedApproval{}, p, &LocalTrialConfigSigner{}} {
		if !strings.Contains(fmt.Sprintf("%#v", v), "redacted") {
			t.Fatal("private owner formatter")
		}
	}
	for _, v := range []any{f.snapshot, f.snapshot.Approval, LocalTrialSignedApproval{}} {
		raw, _ := json.Marshal(v)
		if string(raw) != "{}" {
			t.Fatal("trusted snapshot became wire")
		}
	}
}

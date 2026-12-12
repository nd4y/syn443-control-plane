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

// No transaction or successful authority lookup can be fabricated by these
// tests. Count capture attempts to distinguish rejection before the first read.
type custodyDeniedPorts struct {
	deniedPolicyReads
	captures int
}

func (p *custodyDeniedPorts) CapturePolicyAdmission(context.Context, string, time.Time) (LocalTrialConfigAdmission, error) {
	p.captures++
	return LocalTrialConfigAdmission{}, enrollment.ErrDenied
}

func (*custodyDeniedPorts) LockPolicyPermit(context.Context, *sql.Tx, LocalTrialConfigAdmission, LocalTrialPolicyProjection, time.Time) (LocalTrialPolicyPermitRecord, error) {
	return LocalTrialPolicyPermitRecord{}, enrollment.ErrDenied
}

func (*custodyDeniedPorts) PutFirstPolicyPermit(context.Context, *sql.Tx, LocalTrialConfigAdmission, LocalTrialPolicyProjection, LocalTrialFirstCompact, time.Time) error {
	return enrollment.ErrDenied
}

func custodyRecord(compact string, projection LocalTrialPolicyProjection) LocalTrialPolicyPermitRecord {
	digest := identity.Hash([]byte(compact))
	audit := projection.Projection
	audit.ID, audit.Action, audit.Outcome = 4, "configuration.local-trial.issue", "issued"
	audit.BeforeHash, audit.AfterHash = projection.CompactHash, digest
	return LocalTrialPolicyPermitRecord{
		First: LocalTrialFirstCompact{Compact: compact, Hash: digest, AuditBefore: projection.CompactHash, AuditAfter: digest, AuditCount: 1},
		Audit: audit,
	}
}

func custodySign(t *testing.T, r *LocalTrialPolicyReader, s LocalTrialPolicySnapshot, p LocalTrialPolicyProjection, key *ecdsa.PrivateKey, at time.Time) LocalTrialPolicyPermitRecord {
	t.Helper()
	binding, err := s.binding(s.Admission.ID, at)
	if err != nil {
		t.Fatal("invalid fixture binding", err)
	}
	w := localtrial.Window{LowerMs: at.UnixMilli(), UpperMs: at.UnixMilli()}
	compact, err := policy.IssueLocalTrialPermit(s.Trial, s.Approval.Compact, binding, w, r.roots, "policy", key)
	if err != nil {
		t.Fatal("fixture issuance failed", err)
	}
	return custodyRecord(compact, p)
}

type custodyFixture struct {
	owner      *LocalTrialPolicyCustody
	reader     *LocalTrialPolicyReader
	ports      *custodyDeniedPorts
	snapshot   LocalTrialPolicySnapshot
	projection LocalTrialPolicyProjection
	record     LocalTrialPolicyPermitRecord
	key        *ecdsa.PrivateKey
	now        time.Time
}

func custodyEvidence(t *testing.T) custodyFixture {
	t.Helper()
	base, s, p, now := policyReadEvidence(t)
	ports := &custodyDeniedPorts{}
	reader, err := NewLocalTrialPolicyReader(s.Admission.ID, ports, ports, base.roots)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reader.verify(s.Admission, p, now); err != nil || got != s {
		t.Fatal("invalid CONFIG projection", err)
	}
	key := trialOwnerKey(t)
	roots := map[string]*ecdsa.PublicKey{"policy": &key.PublicKey}
	owner, err := NewLocalTrialPolicyCustody(reader, roots)
	if err != nil {
		t.Fatal(err)
	}
	record := custodySign(t, reader, s, p, key, now)
	delete(roots, "policy")
	if err := owner.verifyPermit(s, p, record, now); err != nil {
		t.Fatal("independent signed permit rejected", err)
	}
	return custodyFixture{owner, reader, ports, s, p, record, key, now}
}

func TestLocalTrialPolicyCustodyPinsIndependentRoots(t *testing.T) {
	f := custodyEvidence(t)
	r := f.reader
	roots := map[string]*ecdsa.PublicKey{"policy": &f.key.PublicKey}
	reject := func(reader *LocalTrialPolicyReader, keys map[string]*ecdsa.PublicKey) {
		t.Helper()
		if got, err := NewLocalTrialPolicyCustody(reader, keys); err == nil || got != nil {
			t.Fatal("accepted incomplete or overlapping signing authority")
		}
	}
	reject(nil, roots)
	withoutPermits, err := NewLocalTrialPolicyReader(r.id, f.ports, deniedPolicyReads{}, r.roots)
	if err != nil {
		t.Fatal(err)
	}
	reject(withoutPermits, roots)
	reject(r, nil)
	reject(r, map[string]*ecdsa.PublicKey{"policy": nil})
	reject(r, map[string]*ecdsa.PublicKey{"config": &f.key.PublicKey})
	reject(r, map[string]*ecdsa.PublicKey{"policy": &f.key.PublicKey, "alias": r.roots["config"]})

	for _, value := range []any{f.owner, f.record} {
		raw, e := json.Marshal(value)
		text := fmt.Sprintf("%v %#v", value, value)
		if e != nil || string(raw) != "{}" || strings.Count(text, "[redacted]") != 2 ||
			strings.Contains(text, f.record.First.Compact) || strings.Contains(text, r.id) {
			t.Fatal("private custody evidence exposed by formatting")
		}
	}

	// A valid permit must still verify after caller-owned coordinates change.
	f.key.X.SetInt64(0)
	f.key.Y.SetInt64(0)
	if err := f.owner.verifyPermit(f.snapshot, f.projection, f.record, f.now); err != nil {
		t.Fatal("custody borrowed a caller-owned key", err)
	}
}

func TestLocalTrialPolicyCustodyRejectsForeignOrIncompletePermit(t *testing.T) {
	f := custodyEvidence(t)
	reject := func(record LocalTrialPolicyPermitRecord) {
		t.Helper()
		if f.owner.verifyPermit(f.snapshot, f.projection, record, f.now) == nil {
			t.Fatal("unverified permit or incomplete issue audit accepted")
		}
	}
	reject(LocalTrialPolicyPermitRecord{})
	// Recompute every hash and audit link. Only verification against the
	// independent POLICY root can exclude a different key under the same ID.
	reject(custodySign(t, f.reader, f.snapshot, f.projection, trialOwnerKey(t), f.now))
	reject(custodyRecord(f.snapshot.Approval.Compact, f.projection))
	reject(custodyRecord(strings.Repeat("x", localtrial.MaxSignedBytes+1), f.projection))
	other := identity.Hash([]byte("foreign synthetic permit"))
	for i, change := range []func(*LocalTrialPolicyPermitRecord){
		func(v *LocalTrialPolicyPermitRecord) { v.First = LocalTrialFirstCompact{} },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit = LocalTrialPolicyAudit{} },
		func(v *LocalTrialPolicyPermitRecord) { v.First.Hash = other },
		func(v *LocalTrialPolicyPermitRecord) { v.First.AuditBefore = other },
		func(v *LocalTrialPolicyPermitRecord) { v.First.AuditAfter = other },
		func(v *LocalTrialPolicyPermitRecord) { v.First.AuditCount = 2 },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.ID = 0 },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.ID = f.projection.Retention.ID },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.ID = f.projection.Approval.ID },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.ID = f.projection.Projection.ID },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.Count = 0 },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.Count = 2 },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.Actor = other },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.Target = other },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.RequestID = other },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.Action = f.projection.Projection.Action },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.Outcome = "approved" },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.BeforeHash = other },
		func(v *LocalTrialPolicyPermitRecord) { v.Audit.AfterHash = other },
	} {
		record := f.record
		change(&record)
		if f.owner.verifyPermit(f.snapshot, f.projection, record, f.now) == nil {
			t.Fatalf("accepted substituted permit field at index %d", i)
		}
	}
}

func TestLocalTrialPolicyCustodyRejectsUnobservedAndStaleInputs(t *testing.T) {
	f := custodyEvidence(t)
	s, p, at := f.snapshot, f.projection, f.now
	var owner LocalTrialPolicyOwner = f.owner
	rejectCommit := func() {
		t.Helper()
		captures := f.ports.captures
		got, err := owner.CommitFirst(t.Context(), s, f.record.First, at)
		if err == nil || got != (LocalTrialFirstCompact{}) || f.ports.captures != captures {
			t.Fatal("unobserved approval reached capture or issued a permit")
		}
	}
	rejectCommit()
	// Independent verification and a reader pin cannot replace this owner's Current.
	if !f.reader.pin(localTrialPolicyReadPin{s.Admission, p}) {
		t.Fatal("fixture pin failed")
	}
	rejectCommit()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, input := range []struct {
		ctx  context.Context
		id   string
		when time.Time
	}{
		{cancelled, s.Admission.ID, at},
		{t.Context(), identity.Hash([]byte("foreign admission")), at},
		{t.Context(), s.Admission.ID, time.UnixMilli(0)},
		{t.Context(), s.Admission.ID, time.UnixMilli(localtrial.MaxInteger - 239999)},
	} {
		if got, err := owner.Current(input.ctx, input.id, input.when); err == nil || got != (LocalTrialPolicySnapshot{}) || f.ports.captures != 0 {
			t.Fatal("invalid read reached capture")
		}
	}
	if got, err := owner.Current(t.Context(), s.Admission.ID, at); err == nil || got != (LocalTrialPolicySnapshot{}) || f.ports.captures != 1 {
		t.Fatal("missing live admission was accepted or not checked")
	}
	rejectCommit()

	future := custodySign(t, f.reader, s, p, f.key, at.Add(time.Millisecond))
	if f.owner.verifyPermit(s, p, future, at) == nil {
		t.Fatal("accepted a permit before its own issuance")
	}
	// Both signatures are independently valid after the second issue time,
	// but an existing permit cannot be replaced by another signed compact.
	observed := s
	observed.Permit = f.record.First
	if f.owner.verifyPermit(observed, p, f.record, at.Add(time.Millisecond)) != nil ||
		f.owner.verifyPermit(s, p, future, at.Add(time.Millisecond)) != nil ||
		f.owner.verifyPermit(observed, p, future, at.Add(time.Millisecond)) == nil {
		t.Fatal("existing first permit was not enforced")
	}
	expired := p
	expired.AuthorityUntilMs = at.UnixMilli()
	if f.owner.verifyPermit(s, expired, f.record, at) == nil {
		t.Fatal("expired projected authority admitted")
	}
	cutoff := time.UnixMilli(s.ApprovalUntilMs)
	if f.owner.verifyPermit(s, p, f.record, cutoff.Add(-time.Millisecond)) != nil ||
		f.owner.verifyPermit(s, p, f.record, cutoff) == nil {
		t.Fatal("issue deadline was rounded or extended")
	}
	changed := s
	changed.Admission.GrantIncarnation++
	if f.owner.verifyPermit(changed, p, f.record, at) == nil {
		t.Fatal("signature reused for a different grant incarnation")
	}
}

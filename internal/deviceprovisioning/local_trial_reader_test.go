package deviceprovisioning

import (
	"bytes"
	"crypto/ecdsa"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestLocalTrialReaderFactoryRequiresUnboundScopeAndSeparateRoots(t *testing.T) {
	clock := trialClockPolicyForTest(1, 30000, 10000)
	scope := LocalTrialConfigScope{ServiceAuthority: identity.Hash([]byte("synthetic service")),
		ClockPolicyHash: clock.hash, ClockVersion: clock.version, TrialMs: clock.trialMs, ReserveMs: clock.reserveMs}
	config := map[string]*ecdsa.PublicKey{"config": &trialOwnerKey(t).PublicKey}
	policy := map[string]*ecdsa.PublicKey{"policy": &trialOwnerKey(t).PublicKey}
	a, b, err := localTrialReaderTrust(scope, config, policy)
	if err != nil || len(a) != 1 || len(b) != 1 || !config["config"].Equal(a["config"]) || !policy["policy"].Equal(b["policy"]) ||
		a["config"].X == config["config"].X || b["policy"].Y == policy["policy"].Y {
		t.Fatal("expected independently owned verification roots")
	}
	refuse := func(s LocalTrialConfigScope, config, policy map[string]*ecdsa.PublicKey) {
		t.Helper()
		if a, b, err := localTrialReaderTrust(s, config, policy); err != enrollment.ErrDenied || a != nil || b != nil {
			t.Fatal("invalid trial scope or signing authority was accepted")
		}
	}
	for _, alter := range []func(*LocalTrialConfigScope){
		func(s *LocalTrialConfigScope) { s.AdmissionID = identity.Hash([]byte("preselected")) },
		func(s *LocalTrialConfigScope) { s.ServiceAuthority = "" },
		func(s *LocalTrialConfigScope) { s.ServiceAuthority = s.ServiceAuthority[:42] + "!" },
		func(s *LocalTrialConfigScope) { s.ClockVersion++ },
		func(s *LocalTrialConfigScope) { s.TrialMs += 1000 },
		func(s *LocalTrialConfigScope) { s.ReserveMs++ },
		func(s *LocalTrialConfigScope) { s.ClockPolicyHash = s.ServiceAuthority },
	} {
		changed := scope
		alter(&changed)
		refuse(changed, config, policy)
	}
	refuse(scope, nil, policy)
	refuse(scope, config, nil)
	refuse(scope, config, map[string]*ecdsa.PublicKey{"config": policy["policy"]})
	refuse(scope, config, map[string]*ecdsa.PublicKey{"policy": a["config"]})
	refuse(scope, config, map[string]*ecdsa.PublicKey{"policy": nil})
}

func TestLocalTrialReaderFactoryDeniesRetention(t *testing.T) {
	var retention LocalTrialConfigRetention = localTrialReadOnlyRetention{}
	raw := []byte("synthetic sealed record")
	before := bytes.Clone(raw)
	got, err := retention.RetainFirst(t.Context(), nil, pureTrialConfigAdmission(t), raw, time.UnixMilli(1))
	if err != enrollment.ErrDenied || got != nil || !bytes.Equal(raw, before) {
		t.Fatal("read side attempted to retain an artifact")
	}
	if open, err := NewLocalTrialReaderFactory(t.Context(), nil, nil, nil, nil, LocalTrialConfigScope{}, nil, nil); err != enrollment.ErrDenied || open != nil {
		t.Fatal("factory accepted an undeclared installation")
	}
}

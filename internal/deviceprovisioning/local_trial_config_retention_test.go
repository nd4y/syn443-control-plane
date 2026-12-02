package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestLocalTrialRetentionScopeBindsEveryOriginalField(t *testing.T) {
	a := pureTrialConfigAdmission(t)
	first, err := localTrialRetentionScope(a)
	if err != nil || len(first) == 0 || len(first) > 8192 {
		t.Fatal("private admission encoding", err)
	}
	var shape map[string]json.RawMessage
	if json.Unmarshal(first, &shape) != nil || len(shape) != 13 {
		t.Fatal("closed custody scope")
	}
	for _, mutate := range []func(*LocalTrialConfigAdmission){
		func(v *LocalTrialConfigAdmission) { v.GrantIncarnation++ },
		func(v *LocalTrialConfigAdmission) { v.Owner += "-other" },
		func(v *LocalTrialConfigAdmission) { v.Binding.SecurityEpoch++ },
		func(v *LocalTrialConfigAdmission) { v.Binding.BaselineAuthorityUntilMs++ },
	} {
		other := a
		mutate(&other)
		raw, e := localTrialRetentionScope(other)
		if e == nil && bytes.Equal(raw, first) {
			t.Fatal("original binding omitted")
		}
	}
	a.Binding.CandidateContentHash = "not-an-admission-input"
	if _, err := localTrialRetentionScope(a); err == nil {
		t.Fatal("candidate supplied through admission")
	}
}

func TestLocalTrialRetentionPortsRejectMissingTransactionAndClock(t *testing.T) {
	port := &SQLLocalTrialConfigRetention{}
	a := pureTrialConfigAdmission(t)
	if _, err := port.RetainFirst(context.Background(), nil, a, make([]byte, 29), time.Time{}); err == nil {
		t.Fatal("unbound custody")
	}
	if _, err := port.LoadFirst(context.Background(), nil, a, time.Now()); err == nil {
		t.Fatal("independent read transaction")
	}
	if _, err := port.RecordFirst(context.Background(), nil, a, LocalTrialFirstCompact{}, time.Now()); err == nil {
		t.Fatal("unbound first signature")
	}
	if _, err := NewSQLLocalTrialConfigRetention(context.Background(), nil); err == nil {
		t.Fatal("constructor missing restricted connection")
	}
	if fmt.Sprint(port) != "SQLLocalTrialConfigRetention([restricted])" || len(LocalTrialConfigOwnerDefinitions()) != 1 {
		t.Fatal("closed owner boundary")
	}
}

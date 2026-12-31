package deviceprovisioning

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

const (
	trialLaunchOptIn   = `{"includeLocalTrialLaunch":true}`
	trialLaunchWire    = `{"version":1,"configurationRequestVersion":2,"localTrialLaunch":{"version":1,"witnessVersion":2,"admissionVersion":1,"reviewVersion":1,"deliveryVersion":1,"targetKind":"ownDevice","mode":"confirmAfterReview"}}`
	trialProtocolOptIn = `{"includeLocalTrialPreflight":true}`
	trialProtocolV1    = `{"version":1,"configurationRequestVersion":1}`
	trialProtocolV2    = `{"version":1,"configurationRequestVersion":2}`
	trialProtocolWire  = `{"version":1,"configurationRequestVersion":2,"localTrialPreflight":{"version":1,"witnessVersion":2,"admissionVersion":1,"reviewVersion":1,"deliveryVersion":1,"targetKind":"ownDevice","mode":"checkOnly"}}`
)

func TestLocalTrialProtocolClosedOptIn(t *testing.T) {
	c := &ConfigurationControl{ConfigurationRequestVersion: 2}
	now := time.Unix(1_800_000_000, 0)
	read := func(body string) (ConfigurationProtocol, error) {
		return c.protocolInformation(t.Context(), json.RawMessage(body), now.Unix()+60, func() time.Time { return now })
	}
	invalid := []string{
		`{"IncludeLocalTrialPreflight":true}`,
		`{"includeLocalTrialPreflight":true,"includeLocalTrialPreflight":true}`,
		`{"includeLocalTrialPreflight":true,"includeLocalTrialPrefligh\u0074":true}`,
		`{"includeLocalTrialPreflight":true,"targetKind":"ownDevice"}`,
		`{"includeLocalTrialPreflight":true,"localTrialPreflight":{}}`,
		`{"includeLocalTrialPreflight":true,"includePublicationComment":false}`,
		trialProtocolOptIn + "{}",
	}
	for _, value := range []string{"false", "null", "0", "1", `"true"`, "{}", "[true]"} {
		invalid = append(invalid, `{"includeLocalTrialPreflight":`+value+`}`)
	}
	for i, body := range invalid {
		if got, err := read(body); !errors.Is(err, enrollment.ErrDenied) || got != (ConfigurationProtocol{}) {
			t.Fatalf("malformed opt-in accepted at %d", i)
		}
	}
	base := `{"includePublicationComment":true,"includePromotionPrepare":true,"includePromotionDraftCreate":true}`
	first, err := read(base)
	if err != nil || !first.PublicationComment || first.PromotionPrepare == nil || first.PromotionDraftCreate == nil {
		t.Fatal("prior declarations unavailable")
	}
	next, err := read(strings.TrimSuffix(base, "}") + "," + strings.TrimPrefix(trialProtocolOptIn, "{"))
	a, firstErr := json.Marshal(first)
	b, nextErr := json.Marshal(next)
	if err != nil || firstErr != nil || nextErr != nil || string(a) != string(b) || next.LocalTrialPreflight != nil {
		t.Fatal("an unconfigured opt-in changed another declaration")
	}
}

func TestLocalTrialProtocolRequiresExplicitOwner(t *testing.T) {
	var missing *ConfigurationControl
	if !errors.Is(missing.EnableLocalTrialPreflight(t.Context()), enrollment.ErrDenied) {
		t.Fatal("nil installation accepted")
	}
	now := time.Unix(1_800_000_000, 0)
	for _, version := range []int{0, 1, 2} {
		c := &ConfigurationControl{ConfigurationRequestVersion: version, LocalTrialAdmission: &LocalTrialAdmissionControl{}}
		if !errors.Is(c.EnableLocalTrialPreflight(t.Context()), enrollment.ErrDenied) {
			t.Fatal("incomplete admission enabled discovery")
		}
		want := trialProtocolV1
		if version == 2 {
			want = trialProtocolV2
		}
		for _, raw := range []string{"{}", trialProtocolOptIn} {
			got, err := c.protocolInformation(t.Context(), json.RawMessage(raw), now.Unix()+30, func() time.Time { return now })
			wire, marshalErr := json.Marshal(got)
			if err != nil || marshalErr != nil || got.LocalTrialPreflight != nil || string(wire) != want {
				t.Fatal("default reply changed")
			}
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &ConfigurationControl{ConfigurationRequestVersion: 2}
	if _, err := c.protocolInformation(ctx, json.RawMessage(trialProtocolOptIn), now.Unix()+60, func() time.Time { return now }); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("cancelled protocol read")
	}
}

func TestLocalTrialLaunchProtocolClosedOptIn(t *testing.T) {
	var missing *ConfigurationControl
	if !errors.Is(missing.EnableLocalTrialLaunch(t.Context()), enrollment.ErrDenied) {
		t.Fatal("nil installation enabled launch")
	}
	now := time.Unix(1_800_000_000, 0)
	read := func(c *ConfigurationControl, body string) (ConfigurationProtocol, error) {
		return c.protocolInformation(t.Context(), json.RawMessage(body), now.Unix()+60, func() time.Time { return now })
	}
	for _, version := range []int{0, 1, 2} {
		c := &ConfigurationControl{ConfigurationRequestVersion: version}
		if !errors.Is(c.EnableLocalTrialLaunch(t.Context()), enrollment.ErrDenied) {
			t.Fatal("incomplete installation enabled launch")
		}
		got, err := read(c, trialLaunchOptIn)
		wire, marshalErr := json.Marshal(got)
		want := trialProtocolV1
		if version == 2 {
			want = trialProtocolV2
		}
		if err != nil || marshalErr != nil || string(wire) != want {
			t.Fatal("default launch reply changed")
		}
	}
	c := &ConfigurationControl{ConfigurationRequestVersion: 2}
	invalid := []string{
		`{"IncludeLocalTrialLaunch":true}`,
		`{"includeLocalTrialLaunch":true,"includeLocalTrialLaunch":true}`,
		`{"includeLocalTrialLaunch":true,"includeLocalTrialLaunc\u0068":true}`,
		`{"includeLocalTrialLaunch":true,"includeLocalTrialPreflight":true}`,
		`{"includeLocalTrialLaunch":true,"includePublicationComment":true}`,
		`{"includeLocalTrialLaunch":true,"includePromotionPrepare":true}`,
		`{"includeLocalTrialLaunch":true,"includePromotionDraftCreate":true}`,
		`{"includeLocalTrialLaunch":true,"targetKind":"ownDevice"}`,
		`{"includeLocalTrialLaunch":true,"mode":"confirmAfterReview"}`,
		trialLaunchOptIn + "{}",
	}
	for _, value := range []string{"false", "null", "0", "1", `"true"`, "{}", "[true]"} {
		invalid = append(invalid, `{"includeLocalTrialLaunch":`+value+`}`)
	}
	for i, body := range invalid {
		if got, err := read(c, body); !errors.Is(err, enrollment.ErrDenied) || got != (ConfigurationProtocol{}) {
			t.Fatalf("ambiguous launch query accepted at %d", i)
		}
	}
}

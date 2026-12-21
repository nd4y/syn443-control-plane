package enrollment

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestPreparedHTTPSBodyRequiresIndependentApproval(t *testing.T) {
	prepared, payload, now := configuredPreparation(t)
	raw := `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"route_checks":[{"outbound":"direct","checks":[{"method":"https_body","target":"https://service.example.invalid/health","expected_body_sha256":"` + strings.Repeat("a", 64) + `"}]}]}`
	prepared.EngineConfig = json.RawMessage(raw)
	prepared.RequiredCapabilities = []string{"route.health.v1", policy.RouteHTTPSBody}
	base := append(slices.Clone(payload.RequiredCapabilities), "route.health.v1")
	before, _ := json.Marshal(payload)
	if err := applyPreparedConfiguration(&payload, prepared, append(base, policy.RouteHTTPSStatus), now); !errors.Is(err, ErrDenied) {
		t.Fatal("status support replaced addressed body approval", err)
	}
	available := append(base, policy.RouteHTTPSBody)
	unmarked := *prepared
	unmarked.RequiredCapabilities = []string{"route.health.v1"}
	if err := applyPreparedConfiguration(&payload, &unmarked, available, now); !errors.Is(err, ErrDenied) {
		t.Fatal("unmarked body check accepted", err)
	}
	forged := *prepared
	forged.EngineConfig = json.RawMessage(strings.Replace(raw, strings.Repeat("a", 64), "", 1))
	if err := applyPreparedConfiguration(&payload, &forged, available, now); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("invalid wire predicate accepted", err)
	}
	if after, _ := json.Marshal(payload); !bytes.Equal(before, after) {
		t.Fatal("rejection modified the prior payload")
	}
	if err := applyPreparedConfiguration(&payload, prepared, available, now); err != nil || payload.Validate(now) != nil {
		t.Fatal("authorized body check rejected", err)
	}
	for _, capability := range []string{policy.RouteHTTPSBody, "route.health.v1"} {
		bad := payload
		bad.RequiredCapabilities = slices.DeleteFunc(slices.Clone(payload.RequiredCapabilities), func(c string) bool { return c == capability })
		if bad.Validate(now) == nil {
			t.Fatal("missing signed capability", capability)
		}
	}
	bad := payload
	bad.RequiredCapabilities = append(slices.Clone(payload.RequiredCapabilities), policy.RouteHTTPSStatus)
	if bad.Validate(now) == nil {
		t.Fatal("unused status capability accepted")
	}
	bad = payload
	bad.Operation = "release"
	if bad.Validate(now) == nil {
		t.Fatal("release carried a body predicate")
	}
	bad = payload
	bad.KeyThumbprint = ""
	grant := Grant{Issuer: "https://identity.example.invalid/realms/test", Subject: "synthetic-user", DeviceLimit: 1, Until: now.Add(time.Hour).Unix(), Template: bad}
	if err := grant.Validate(now); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("shared grant bypassed device-specific approval", err)
	}
	updated := *prepared
	updated.EngineConfig = json.RawMessage(strings.Replace(raw, strings.Repeat("a", 64), strings.Repeat("b", 64), 1))
	oldHash := payload.ContentHash
	if err := applyPreparedConfiguration(&payload, &updated, available, now); err != nil || oldHash == payload.ContentHash {
		t.Fatal("body update did not change policy content hash", err)
	}
}

package catalog

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestControlMobileAssuranceRequiresExplicitClientAndExactValue(t *testing.T) {
	old := RuntimeConfig{Issuer: "https://identity.example.invalid/realms/control", Audience: identity.ControlAudience, ClientIDs: []string{"syn443-control-web"}, AssuranceACR: "2"}
	raw, e := json.Marshal(old)
	if e != nil || strings.Contains(string(raw), "mobileAssuranceAcr") || old.ValidateAdmin() != nil {
		t.Fatal("legacy configuration changed")
	}
	old.MobileAssuranceACR = identity.ControlMobileACR
	if old.ValidateAdmin() == nil {
		t.Fatal("implicit client activation")
	}
	old.ClientIDs = append(old.ClientIDs, identity.ControlMobileClient)
	raw, e = json.Marshal(old)
	parsed, err := ParseRuntimeConfig(raw)
	if e != nil || err != nil || parsed.ValidateAdmin() != nil || parsed.AssuranceACR != "2" || parsed.MobileAssuranceACR != identity.ControlMobileACR {
		t.Fatal("explicit control ACR not preserved")
	}
	const name = "mobileAssuranceAcr"
	for _, value := range []string{"null", "false", "{}", "[]", "1", strconv.Quote(""), strconv.Quote("2"), strconv.Quote(identity.ControlMobileACR + " "), strconv.Quote(strings.ToUpper(identity.ControlMobileACR))} {
		invalid := strings.Replace(string(raw), strconv.Quote(identity.ControlMobileACR), value, 1)
		if _, err := ParseRuntimeConfig([]byte(invalid)); err == nil {
			t.Fatal("invalid mobile assurance accepted")
		}
	}
	for _, invalid := range []string{strings.Replace(string(raw), name, "MobileAssuranceAcr", 1),
		strings.TrimSuffix(string(raw), "}") + "," + strconv.Quote(name) + ":" + strconv.Quote(identity.ControlMobileACR) + "}"} {
		if _, err := ParseRuntimeConfig([]byte(invalid)); err == nil {
			t.Fatal("ambiguous mobile assurance accepted")
		}
	}
	old.MobileAssuranceACR = "2"
	if old.ValidateAdmin() == nil {
		t.Fatal("unvalidated programmatic override")
	}
}

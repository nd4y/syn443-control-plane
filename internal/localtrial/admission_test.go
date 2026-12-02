package localtrial

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func admissionFixture(t *testing.T) (AdmissionRequest, []byte) {
	t.Helper()
	p := AdmissionRequest{1, identity.Hash([]byte("synthetic trial")), identity.Hash([]byte("synthetic preview")), identity.Hash([]byte("synthetic preview ticket")), identity.Hash([]byte("synthetic witness"))}
	raw, err := json.Marshal(map[string]any{"version": 1, "action": Action, "requestId": identity.Hash([]byte("synthetic request")), "payload": map[string]any{
		"schemaVersion": 1, "trialId": p.TrialID, "previewId": p.PreviewID, "previewHash": p.PreviewHash, "witnessId": p.WitnessID}})
	if err != nil {
		t.Fatal(err)
	}
	return p, raw
}
func TestLocalTrialAdmissionUsesOneCanonicalReplayClassification(t *testing.T) {
	_, raw := admissionFixture(t)
	if _, err := DecodeAdmissionEnvelope(raw); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"duplicate":        append([]byte(`{"version":1,`), raw[1:]...),
		"case alias":       bytes.Replace(raw, []byte(`"action"`), []byte(`"Action"`), 1),
		"payload alias":    bytes.Replace(raw, []byte(`"trialId"`), []byte(`"TrialId"`), 1),
		"unknown":          append([]byte(`{"extra":null,`), raw[1:]...),
		"version":          bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1),
		"action":           bytes.Replace(raw, []byte(Action), []byte("configuration.publish"), 1),
		"whitespace":       append([]byte(" "), raw...),
		"alternate escape": bytes.Replace(raw, []byte("configuration"), []byte(`configur\u0061tion`), 1),
		"oversize":         []byte(strings.Repeat(" ", 2049)),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeAdmissionEnvelope(body); err == nil {
				t.Fatal("ambiguous replay ownership")
			}
		})
	}
}
func TestLocalTrialAdmissionIntentBindsAdminOriginAndExactReview(t *testing.T) {
	p, _ := admissionFixture(t)
	actor := identity.Hash([]byte("synthetic issuer and subject"))
	request := identity.Hash([]byte("synthetic request"))
	first, err := AdmissionIntentHash("https://control.example.invalid", actor, request, p)
	if err != nil || !digest(first) {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*AdmissionRequest){
		"trial":   func(p *AdmissionRequest) { p.TrialID = identity.Hash([]byte("foreign trial")) },
		"preview": func(p *AdmissionRequest) { p.PreviewID = identity.Hash([]byte("foreign preview")) },
		"ticket":  func(p *AdmissionRequest) { p.PreviewHash = identity.Hash([]byte("foreign ticket")) },
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			change(&q)
			got, err := AdmissionIntentHash("https://control.example.invalid", actor, request, q)
			if err != nil || got == first {
				t.Fatal("review substitution")
			}
		})
	}
	for _, args := range [][3]string{{"https://other.example.invalid", actor, request}, {"https://control.example.invalid", identity.Hash([]byte("other subject")), request}, {"https://control.example.invalid", actor, identity.Hash([]byte("other request"))}} {
		got, err := AdmissionIntentHash(args[0], args[1], args[2], p)
		if err != nil || got == first {
			t.Fatal("intent context substitution")
		}
	}
	p.WitnessID = identity.Hash([]byte("later issued witness"))
	again, err := AdmissionIntentHash("https://control.example.invalid", actor, request, p)
	if err != nil || again != first {
		t.Fatal("circular witness commitment")
	}
	for _, origin := range []string{"http://control.example.invalid", "https://control.example.invalid/", "https://user@control.example.invalid", "https://control.example.invalid?"} {
		if _, err := AdmissionIntentHash(origin, actor, request, p); err == nil {
			t.Fatal("invalid fixed origin")
		}
	}
}

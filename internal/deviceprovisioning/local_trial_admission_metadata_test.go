package deviceprovisioning

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func trialMetadataFixture() localTrialAdmissionMetadata {
	h := identity.Hash([]byte("synthetic current admission reference"))
	m := localTrialAdmissionMetadata{actor: h, request: h, bodyHash: h, intentHash: h, witness: h, trial: h, preview: h, previewHash: h, receiptHash: h, lineageHash: h,
		owner: h, device: "synthetic-device", key: h, grant: h, envelopeHash: h, contentHash: strings.Repeat("a", 64), incarnation: 1,
		until: 1900000006000, admittedUntil: 1900000007000, requestedAt: 1900000001000, acceptedAt: 1900000000000, principalUntil: 1900000008000,
		sessionGeneration: 0, baselineRevision: 4, activationGeneration: 11, epoch: 7, policyEpoch: 0, policyFloor: 0, accountFloor: 1, deviceFloor: 1,
		baselineNotBefore: 1899999999000, baselineOffline: 1900000010000}
	m.admission = identity.Hash([]byte(localtrial.Action + "\x00" + m.actor + "\x00" + m.request))
	return m
}

func TestLocalTrialAdmissionMetadataValidatesClosedCurrentProjection(t *testing.T) {
	m := trialMetadataFixture()
	now := time.UnixMilli(m.requestedAt + 1)
	if !m.valid(m.admission, m.epoch, now) || m.valid(m.admission, m.epoch, time.UnixMilli(m.until)) {
		t.Fatal("current metadata boundaries")
	}
	for name, change := range map[string]func(*localTrialAdmissionMetadata){
		"foreign_admission": func(v *localTrialAdmissionMetadata) { v.admission = v.actor },
		"actor":             func(v *localTrialAdmissionMetadata) { v.actor = identity.Hash([]byte("different actor")) },
		"receipt":           func(v *localTrialAdmissionMetadata) { v.receiptHash = "" },
		"lineage":           func(v *localTrialAdmissionMetadata) { v.lineageHash = "" },
		"content":           func(v *localTrialAdmissionMetadata) { v.contentHash = v.envelopeHash },
		"session":           func(v *localTrialAdmissionMetadata) { v.sessionGeneration = -1 },
		"epoch":             func(v *localTrialAdmissionMetadata) { v.epoch++ },
		"activation":        func(v *localTrialAdmissionMetadata) { v.activationGeneration = 0 },
		"floor":             func(v *localTrialAdmissionMetadata) { v.policyFloor = v.baselineRevision + 1 },
		"receipt_time":      func(v *localTrialAdmissionMetadata) { v.acceptedAt++ },
		"future":            func(v *localTrialAdmissionMetadata) { v.requestedAt = now.UnixMilli() + 1 },
		"renewed_cutoff":    func(v *localTrialAdmissionMetadata) { v.until = v.admittedUntil + 1 },
		"principal":         func(v *localTrialAdmissionMetadata) { v.principalUntil = v.acceptedAt + 180001 },
		"baseline":          func(v *localTrialAdmissionMetadata) { v.baselineOffline = v.admittedUntil - 1 },
		"overflow":          func(v *localTrialAdmissionMetadata) { v.requestedAt = -9223372036854775808 },
	} {
		t.Run(name, func(t *testing.T) {
			copy := m
			change(&copy)
			if copy.valid(m.admission, m.epoch, now) {
				t.Fatal("invalid metadata accepted")
			}
		})
	}
}

func TestLocalTrialAdmissionMetadataHasNoWireOrFormattingAuthority(t *testing.T) {
	m := trialMetadataFixture()
	raw, err := json.Marshal(m)
	if err != nil || string(raw) != "{}" {
		t.Fatal("private metadata has wire fields")
	}
	for _, value := range []string{fmt.Sprint(m), fmt.Sprintf("%+v", m), fmt.Sprintf("%#v", m)} {
		if strings.Contains(value, m.actor) || strings.Contains(value, m.device) || strings.Contains(value, m.receiptHash) {
			t.Fatal("private metadata formatting exposed references")
		}
	}
	if _, err := lockLocalTrialAdmissionMetadata(nil, nil, m.admission, m.epoch, time.UnixMilli(m.requestedAt)); err == nil {
		t.Fatal("missing caller transaction")
	}
	if _, err := readLocalTrialAdmissionMetadata(t.Context(), nil, nil, m.admission, time.UnixMilli(m.requestedAt)); err == nil {
		t.Fatal("missing restricted database")
	}
}

func TestAuthenticatedLocalTrialAdmissionRequiresExactOriginalProof(t *testing.T) {
	m := trialMetadataFixture()
	proof := verifiedLocalTrialProof{
		scope: localTrialAdmissionScope{
			id: m.admission, actor: m.actor, requestID: m.request, bodyHash: m.bodyHash, intentHash: m.intentHash, until: m.principalUntil,
			request: localtrial.AdmissionRequest{SchemaVersion: 1, TrialID: m.trial, PreviewID: m.preview, PreviewHash: m.previewHash, WitnessID: m.witness},
		},
		binding: localTrialProofBinding{admission: m.admission, digest: m.receiptHash, acceptedAt: m.acceptedAt, principalEnd: m.principalUntil},
		epoch:   m.epoch, until: m.until,
	}
	if !m.matchesOriginalProof(proof) {
		t.Fatal("exact authenticated original proof did not match")
	}
	foreign := identity.Hash([]byte("synthetic foreign original proof field"))
	for name, change := range map[string]func(*verifiedLocalTrialProof){
		"actor":            func(v *verifiedLocalTrialProof) { v.scope.actor = foreign },
		"body":             func(v *verifiedLocalTrialProof) { v.scope.bodyHash = foreign },
		"intent":           func(v *verifiedLocalTrialProof) { v.scope.intentHash = foreign },
		"trial":            func(v *verifiedLocalTrialProof) { v.scope.request.TrialID = foreign },
		"witness":          func(v *verifiedLocalTrialProof) { v.scope.request.WitnessID = foreign },
		"preview":          func(v *verifiedLocalTrialProof) { v.scope.request.PreviewHash = foreign },
		"receipt":          func(v *verifiedLocalTrialProof) { v.binding.digest = foreign },
		"accepted":         func(v *verifiedLocalTrialProof) { v.binding.acceptedAt += 1000 },
		"principal_expiry": func(v *verifiedLocalTrialProof) { v.binding.principalEnd += 1000 },
		"current_expiry":   func(v *verifiedLocalTrialProof) { v.until++ },
		"epoch":            func(v *verifiedLocalTrialProof) { v.epoch++ },
	} {
		t.Run(name, func(t *testing.T) {
			copy := proof
			change(&copy)
			if m.matchesOriginalProof(copy) {
				t.Fatal("different original proof or current authority matched")
			}
		})
	}
}

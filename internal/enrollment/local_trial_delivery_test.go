package enrollment

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

type unavailableTrialSource struct{}

func (*unavailableTrialSource) DeliverLocalTrial(context.Context, LocalTrialDeliveryRequest, time.Time) (LocalTrialDeliveryResult, error) {
	panic("delivery cannot be enabled implicitly")
}

func TestLocalTrialReaderRequiresInitializedStoreAndExactPool(t *testing.T) {
	db := new(sql.DB) // Identity check only. No driver or connection is opened.
	store, err := NewStore(db, make([]byte, 32))
	if err != nil || !store.TrialReaderReady(db) {
		t.Fatal("configured reader rejected")
	}
	if store.TrialReaderReady(nil) || store.TrialReaderReady(new(sql.DB)) ||
		(*Store)(nil).TrialReaderReady(db) || (&Store{DB: db}).TrialReaderReady(db) {
		t.Fatal("accepted a partial or foreign reader")
	}
	store.telemetryOnly = true
	if store.TrialReaderReady(db) {
		t.Fatal("telemetry reader accepted")
	}
	store.DB = nil
	store.telemetryOnly = false
	if store.TrialReaderReady(nil) {
		t.Fatal("missing pool accepted")
	}
}

func TestLocalTrialDeliveryRequiresInstalledV2AndExplicitSource(t *testing.T) {
	a := &API{Store: &Store{}}
	var missing *unavailableTrialSource
	for _, stage := range []string{"disabled", "witness-only", "missing", "cancelled"} {
		var source LocalTrialDeliverySource = &unavailableTrialSource{}
		ctx, cancel := context.WithCancel(t.Context())
		switch stage {
		case "witness-only":
			a.localTrialWitness = &localTrialWitnessRuntime{}
		case "missing":
			a.localTrialWitness.bootstrap = true
			source = missing
		case "cancelled":
			cancel()
		}
		if a.InstallLocalTrialDelivery(ctx, source) == nil || a.localTrialDelivery != nil {
			cancel()
			t.Fatal("partial runtime enabled delivery", stage)
		}
		cancel()
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			req := httptest.NewRequest(method, "https://service.example.invalid"+localTrialDeviceDeliveryPath, nil)
			rr := httptest.NewRecorder()
			a.ServeHTTP(rr, req)
			if rr.Code != http.StatusNotFound || rr.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("disabled path disclosed state")
			}
		}
	}
}

func TestLocalTrialDeliveryProjectionIsNeverSerialized(t *testing.T) {
	canary := "synthetic-delivery-canary"
	req := LocalTrialDeliveryRequest{WitnessID: canary, GrantHash: canary, SecurityEpoch: 2}
	got := LocalTrialDeliveryResult{Candidate: []byte(canary), Permit: canary, Trial: localtrial.Trial{TrialID: canary}, UntilMs: 7}
	for _, projection := range []any{req, got, &req, &got} {
		raw, err := json.Marshal(projection)
		rendered := fmt.Sprintf("%v %+v %#v", projection, projection, projection)
		if err != nil || string(raw) != "{}" || strings.Contains(rendered, canary) || !strings.Contains(rendered, "redacted") {
			t.Fatal("trial result or authority escaped through formatting")
		}
	}
}

func TestLocalTrialDeliveryChecksClosedV2RequestAndPurpose(t *testing.T) {
	digest := identity.Hash([]byte("sample"))
	// The delivery endpoint has no independent locator or candidate field.
	input := localTrialDeviceWitnessInput{SchemaVersion: 2, TrialID: digest, TargetDevice: identity.Hash([]byte("only-test-device")), AdminIntentHash: digest,
		BaselinePolicyRevision: 1, BaselineEnvelopeHash: digest, BaselineActivationGeneration: 4,
		InstalledBootstrap: &localTrialInstalledBootstrap{ServiceID: "sample", DescriptorRevision: 1, DescriptorHash: digest, AnchorHash: digest, ServiceAuthority: digest}}
	m := map[string]any{}
	raw, err := json.Marshal(input)
	if err != nil || json.Unmarshal(raw, &m) != nil {
		t.Fatal("fixture")
	}
	raw, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	v, err := decodeLocalTrialDeviceWitness(raw)
	if err != nil || v.SchemaVersion != 2 || v.InstalledBootstrap == nil {
		t.Fatal("canonical v2 witness rejected")
	}
	for _, size := range []int{23, 24, 64, 65} {
		m["targetDevice"] = strings.Repeat("x", size)
		changed, err := json.Marshal(m)
		if err != nil {
			t.Fatal("fixture")
		}
		if _, err := decodeLocalTrialDeviceWitness(changed); (err == nil) != (size >= 24 && size <= 64) {
			t.Fatal("wrong v2 device length check", size)
		}
	}
	m["targetDevice"] = input.TargetDevice
	for _, extra := range []string{"admissionId", "witnessId", "owner", "candidate", "permit", "trialUntilMs", "session", "trialID"} {
		m[extra] = digest
		changed, _ := json.Marshal(m)
		if _, err := decodeLocalTrialDeviceWitness(changed); err == nil {
			t.Fatal("accepted additional field", extra)
		}
		delete(m, extra)
	}
	if localTrialDeviceDeliveryPath == localTrialDeviceWitnessPath || len(raw) > maxLocalTrialDeviceWitnessBody {
		t.Fatal("request binding")
	}
}

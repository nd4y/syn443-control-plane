//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

type trialBootstrapWitnessReply struct {
	Version     int    `json:"schemaVersion"`
	WitnessID   string `json:"witnessId"`
	ExpiresAtMs int64  `json:"expiresAtMs"`
}

func seedTrialBootstrapWitnessProfile(t *testing.T, f *trialAdmissionFixture, at time.Time) (map[string]any, string) {
	t.Helper()
	profile, hash, _ := seedRenewableTrialBootstrapWitnessProfile(t, f, at)
	return profile, hash
}

func seedRenewableTrialBootstrapWitnessProfile(t *testing.T, f *trialAdmissionFixture, at time.Time) (map[string]any, string, func(time.Time) map[string]any) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodeKey := func(k *ecdsa.PublicKey) string {
		t.Helper()
		raw, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	anchor := bootstrap.Anchor{ID: "synthetic-installation", SPKI: encodeKey(&key.PublicKey), Epoch: 1}
	rawAnchor, err := json.Marshal(anchor)
	if err != nil {
		t.Fatal(err)
	}
	rawAnchor, err = policy.Canonical(rawAnchor)
	if err != nil {
		t.Fatal(err)
	}
	write := func(at time.Time, registryRevision, descriptorRevision int64, lifetime time.Duration) (map[string]any, string) {
		t.Helper()
		descriptor := bootstrap.Descriptor{SchemaVersion: 1, Audience: "syn443-client-bootstrap", RootEpoch: 1, Revision: descriptorRevision,
			ServiceID: "synthetic-witness-service", Issuer: f.n.f.v.p.Issuer, ClientID: "syn443-android", APIOrigin: f.device.Origin,
			Roots: map[string]string{"synthetic-policy": encodeKey(&f.n.f.key.PublicKey)}, IssuedAt: at.Unix(), NotBefore: at.Unix(), Expires: at.Add(lifetime).Unix()}
		signed, err := bootstrap.SignDescriptor(descriptor, anchor, key, at)
		if err != nil {
			t.Fatal("sign synthetic trust material", err)
		}
		_, floor, err := bootstrap.VerifyDescriptor(signed, anchor, bootstrap.Floor{}, at)
		if err != nil {
			t.Fatal("read synthetic expected floor", err)
		}
		authority, err := bootstrap.VerifyDeviceBootstrapAuthority(signed, anchor, floor, at)
		if err != nil {
			t.Fatal(err)
		}
		anchorHash := identity.Hash(rawAnchor)
		profileHash := identity.Hash([]byte("synthetic expected profile " + floor.Hash + authority))
		if _, err := fixtureOwner.Exec(`INSERT INTO managed_local_trial_expected_bootstraps
 (device,owner,key_thumbprint,registry_revision,service_id,descriptor_revision,descriptor_hash,descriptor,anchor,anchor_hash,service_authority,profile_hash)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
 ON CONFLICT(device) DO UPDATE SET registry_revision=excluded.registry_revision,descriptor_revision=excluded.descriptor_revision,
 descriptor_hash=excluded.descriptor_hash,descriptor=excluded.descriptor,profile_hash=excluded.profile_hash`,
			f.n.target.Device, f.n.target.Owner, f.n.target.Thumbprint, registryRevision, floor.ServiceID, floor.Revision, floor.Hash, signed,
			rawAnchor, anchorHash, authority, profileHash); err != nil {
			t.Fatal("seed only a disposable expected registry", err)
		}
		return map[string]any{"serviceId": floor.ServiceID, "descriptorRevision": floor.Revision, "descriptorHash": floor.Hash,
			"anchorHash": anchorHash, "serviceAuthority": authority}, profileHash
	}
	first, hash := write(at, 1, 7, time.Minute)
	return first, hash, func(now time.Time) map[string]any {
		next, _ := write(now, 3, 8, 3*time.Minute)
		return next
	}
}

func trialBootstrapWitnessBody(t *testing.T, f *trialAdmissionFixture, profile map[string]any) []byte {
	t.Helper()
	var request map[string]json.RawMessage
	if json.Unmarshal(f.witnessBody(t, f.request, f.requestID), &request) != nil {
		t.Fatal("read fixture's ordinary witness fields")
	}
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	request["schemaVersion"], request["installedBootstrap"] = json.RawMessage("2"), raw
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err = policy.Canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func readTrialBootstrapWitnessReply(t *testing.T, response *httptest.ResponseRecorder, version int) trialBootstrapWitnessReply {
	t.Helper()
	var reply trialBootstrapWitnessReply
	if response.Code != http.StatusOK || identity.DecodeConfiguration(response.Body.Bytes(), &reply) != nil ||
		reply.Version != version || reply.WitnessID == "" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing closed witness response", version, response.Code)
	}
	return reply
}

func TestLocalTrialBootstrapWitnessJoinsExactDPoPAndFirstRegistryVersion(t *testing.T) {
	for _, phase := range []struct {
		name       string
		wallOffset time.Duration
	}{
		{"ordinary", -1},
		{"aligned", 0},
		{"split_250us", 250 * time.Microsecond},
		{"split_500us", 500 * time.Microsecond},
		{"split_750us", 750 * time.Microsecond},
		{"split_999us", 999 * time.Microsecond},
	} {
		t.Run(phase.name, func(t *testing.T) {
			checkTrialBootstrapWitnessExpiry(t, phase.wallOffset)
		})
	}
}

func checkTrialBootstrapWitnessExpiry(t *testing.T, phase time.Duration) {
	t.Helper()
	f := newTrialAdmissionFixture(t)
	now := f.now()
	profile, profileHash, renew := seedRenewableTrialBootstrapWitnessProfile(t, f, now)
	if err := f.device.InstallLocalTrialBootstrapWitness(t.Context(), f.epoch); err != nil {
		t.Fatal("private witness v2 opt-in", err)
	}
	body := trialBootstrapWitnessBody(t, f, profile)
	first := readTrialBootstrapWitnessReply(t, f.deviceCall(t, http.MethodPost, trialWitnessPath, body, f.n.f.phone, true), 2)
	if first.ExpiresAtMs <= f.now().UnixMilli() || first.ExpiresAtMs > now.Add(time.Minute).Unix()*1000 {
		t.Fatal("installed profile cutoff was not enforced")
	}
	f.offset.Add(int64(time.Second))
	again := readTrialBootstrapWitnessReply(t, f.deviceCall(t, http.MethodPost, trialWitnessPath, body, f.n.f.phone, true), 2)
	if first != again {
		t.Fatal("exact v2 retry renewed the witness")
	}
	var recordedRev, count int
	var hash, bodyHash string
	if err := fixtureOwner.QueryRow(`SELECT registry_revision,profile_hash,body_hash,
 (SELECT count(*) FROM managed_local_trial_bootstrap_witnesses) FROM managed_local_trial_bootstrap_witnesses WHERE witness_id=$1`, first.WitnessID).
		Scan(&recordedRev, &hash, &bodyHash, &count); err != nil || recordedRev != 1 || hash != profileHash || bodyHash != identity.Hash(body) || count != 1 {
		t.Fatal("missing immutable first v2 link", err)
	}

	// Advance only the synthetic owner revision to isolate the final fence
	// from body comparison. The old first proof cannot survive a registry switch.
	if _, err := fixtureOwner.Exec(`UPDATE managed_local_trial_expected_bootstraps SET registry_revision=2 WHERE device=$1`, f.n.target.Device); err != nil {
		t.Fatal(err)
	}
	var confirmed bool
	err := fixtureDevice.QueryRow(`SELECT public.managed_local_trial_bootstrap_witness($1,1,$2,$3,$4,false)`,
		first.WitnessID, profileHash, f.head.Load(), f.now().UnixMilli()).Scan(&confirmed)
	if err == nil || confirmed {
		t.Fatal("final readback accepted a replaced registry revision")
	}
	if got := f.deviceCall(t, http.MethodPost, trialWitnessPath, body, f.n.f.phone, true); got.Code != http.StatusForbidden {
		t.Fatal("v2 retry silently rebound to a newer registry", got.Code)
	}

	// Use a new valid signed descriptor under the same root. Revoking the old
	// bootstrap link does not reopen the bounded per-device witness slot early.
	f.request.TrialID = identity.Hash([]byte("synthetic next local trial"))
	next := trialBootstrapWitnessBody(t, f, renew(f.now()))
	if got := f.deviceCall(t, http.MethodPost, trialWitnessPath, next, f.n.f.phone, true); got.Code != http.StatusConflict {
		t.Fatal("registry rotation bypassed the existing capacity rule", got.Code)
	}
	wait := first.ExpiresAtMs - f.now().UnixMilli()
	if wait <= 0 || wait > 180000 || f.session.AccessUntilMs <= first.ExpiresAtMs+1000 ||
		f.baseline.OfflineUntilMs <= first.ExpiresAtMs+1000 {
		t.Fatal("fixture must isolate the original bounded witness expiry")
	}
	f.offset.Add(int64(time.Duration(wait+10) * time.Millisecond))
	// Exercise ordinary scheduling and fixed HTTP wall samples straddling
	// fractional-millisecond phases beyond the same persisted deadline.
	if phase >= 0 {
		sample := time.UnixMilli(first.ExpiresAtMs + 10).Add(phase)
		f.device.Clock = func() time.Time { return sample }
	}
	replacement := readTrialBootstrapWitnessReply(t, f.deviceCall(t, http.MethodPost, trialWitnessPath, next, f.n.f.phone, true), 2)
	if replacement.WitnessID == first.WitnessID || replacement.ExpiresAtMs <= first.ExpiresAtMs {
		t.Fatal("the expired witness continued to consume capacity")
	}
}

func TestLocalTrialBootstrapWitnessDeniesForeignOrUnsignedInstalledEvidence(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	profile, _ := seedTrialBootstrapWitnessProfile(t, f, f.now())
	if err := f.device.InstallLocalTrialBootstrapWitness(t.Context(), f.epoch); err != nil {
		t.Fatal(err)
	}
	good := trialBootstrapWitnessBody(t, f, profile)

	// Keep the proof of the original body but substitute the installed profile.
	req := f.deviceRequest(t, http.MethodPost, trialWitnessPath, good, f.n.f.phone)
	originalHash := profile["anchorHash"]
	profile["anchorHash"] = identity.Hash([]byte("same epoch foreign trust anchor"))
	changed := trialBootstrapWitnessBody(t, f, profile)
	req.Body = io.NopCloser(bytes.NewReader(changed))
	req.ContentLength = int64(len(changed))
	res := httptest.NewRecorder()
	f.device.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: res}, req)
	if res.Code != http.StatusForbidden {
		t.Fatal("substituted bootstrap body survived DPoP binding", res.Code)
	}
	if res = f.deviceCall(t, http.MethodPost, trialWitnessPath, changed, f.n.f.phone, true); res.Code != http.StatusForbidden {
		t.Fatal("DPoP did not require the owner-approved anchor", res.Code)
	}
	profile["anchorHash"] = originalHash
	profile["descriptorRevision"] = int64(6)
	if res = f.deviceCall(t, http.MethodPost, trialWitnessPath, trialBootstrapWitnessBody(t, f, profile), f.n.f.phone, true); res.Code != http.StatusForbidden {
		t.Fatal("DPoP did not require the exact owner floor", res.Code)
	}
	f.offset.Add(int64(61 * time.Second))
	if res = f.deviceCall(t, http.MethodPost, trialWitnessPath, good, f.n.f.phone, true); res.Code != http.StatusForbidden {
		t.Fatal("expired expected descriptor accepted", res.Code)
	}
	var n int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_local_trial_bootstrap_witnesses`).Scan(&n); err != nil || n != 0 {
		t.Fatal("denied evidence created a bootstrap receipt", err)
	}
}

func TestLocalTrialBootstrapWitnessKeepsV1AndDeniesBackfill(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	profile, profileHash := seedTrialBootstrapWitnessProfile(t, f, f.now())
	legacyRuntime := f.n.f.invitationAPI(t, f.n.deviceStore)
	legacyRuntime.Clock = f.now
	if err := legacyRuntime.InstallLocalTrialWitness(t.Context(), f.epoch); err != nil {
		t.Fatal(err)
	}
	legacyReply := httptest.NewRecorder()
	legacyRuntime.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: legacyReply},
		f.deviceRequest(t, http.MethodPost, trialWitnessPath, trialBootstrapWitnessBody(t, f, profile), f.n.f.phone))
	if legacyReply.Code != http.StatusForbidden {
		t.Fatal("v1-only runtime admitted v2", legacyReply.Code)
	}
	if err := f.device.InstallLocalTrialBootstrapWitness(t.Context(), f.epoch); err != nil {
		t.Fatal(err)
	}
	original := f.witnessBody(t, f.request, f.requestID)
	var fields map[string]json.RawMessage
	if json.Unmarshal(original, &fields) != nil {
		t.Fatal("fixture v1 body")
	}
	reordered := []byte(fmt.Sprintf(` {
	"trialId": %s, "targetDevice": %s, "schemaVersion": %s,
	"baselinePolicyRevision": %s, "baselineEnvelopeHash": %s,
	"baselineActivationGeneration": %s, "adminIntentHash": %s
} `, fields["trialId"], fields["targetDevice"], fields["schemaVersion"], fields["baselinePolicyRevision"],
		fields["baselineEnvelopeHash"], fields["baselineActivationGeneration"], fields["adminIntentHash"]))
	reply := readTrialBootstrapWitnessReply(t, f.deviceCall(t, http.MethodPost, trialWitnessPath, reordered, f.n.f.phone, true), 1)
	f.offset.Add(int64(time.Second))
	retry := readTrialBootstrapWitnessReply(t, f.deviceCall(t, http.MethodPost, trialWitnessPath, reordered, f.n.f.phone, true), 1)
	if retry != reply {
		t.Fatal("reordered v1 exact-byte retry changed the witness")
	}
	if got := f.deviceCall(t, http.MethodPost, trialWitnessPath, original, f.n.f.phone, true); got.Code != http.StatusConflict {
		t.Fatal("semantically equivalent different v1 bytes changed the original replay binding", got.Code)
	}
	var linked bool
	err := fixtureDevice.QueryRow(`SELECT public.managed_local_trial_bootstrap_witness($1,1,$2,$3,$4,true)`,
		reply.WitnessID, profileHash, f.head.Load(), f.now().UnixMilli()).Scan(&linked)
	if err == nil || linked {
		t.Fatal("v1 receipt could be promoted to a bootstrap witness")
	}
}

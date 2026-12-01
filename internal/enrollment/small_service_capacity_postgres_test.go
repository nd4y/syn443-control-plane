//go:build postgres && capacity

package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

const capacityUsers = 100
const capacityDevicesPerUser = 3
const capacityPacing = 200 * time.Millisecond

const (
	capacity503Admission = "admission_busy"
	capacity503Backend   = "backend_unavailable"
	capacity503Other     = "other_503"
)

type capacityDevice struct {
	key     *ecdsa.PrivateKey
	session Session
	client  *http.Client
}

type capacityResult struct {
	Elapsed          time.Duration
	Outcome          string
	HTTPStatus       int
	UnavailablePhase string
}

type capacitySummary struct {
	Scheduled     int            `json:"scheduled"`
	Verified      int            `json:"verified"`
	P95Ms         *int64         `json:"p95Ms"`
	Outcomes      map[string]int `json:"outcomes"`
	HTTPStatuses  map[int]int    `json:"httpStatuses"`
	HTTP503Phases map[string]int `json:"http503Phases"`
}

func summarizeCapacity(samples []capacityResult) capacitySummary {
	s := capacitySummary{Scheduled: len(samples), Outcomes: map[string]int{}, HTTPStatuses: map[int]int{}, HTTP503Phases: map[string]int{}}
	values := make([]time.Duration, 0, len(samples))
	for _, r := range samples {
		outcome := r.Outcome
		if outcome == "" {
			outcome = "not_observed"
		}
		if outcome == "verified" && r.Elapsed <= 0 {
			outcome = "invalid_elapsed"
		}
		s.Outcomes[outcome]++
		if r.HTTPStatus > 0 {
			s.HTTPStatuses[r.HTTPStatus]++
		}
		if r.HTTPStatus == http.StatusServiceUnavailable {
			phase := r.UnavailablePhase
			switch phase {
			case capacity503Admission, capacity503Backend:
			default:
				phase = capacity503Other
			}
			s.HTTP503Phases[phase]++
		}
		if outcome == "verified" {
			s.Verified++
			values = append(values, r.Elapsed)
		}
	}
	if s.Verified != s.Scheduled || s.Scheduled == 0 {
		return s
	}
	slices.Sort(values)
	latency := values[(95*s.Scheduled+99)/100-1]
	ms := int64((latency + time.Millisecond - 1) / time.Millisecond)
	s.P95Ms = &ms
	return s
}

func TestCapacityKeepsEveryScheduledOutcomeInEachPercentile(t *testing.T) {
	v := make([]capacityResult, 100)
	for i := range v {
		v[i] = capacityResponse{code: http.StatusOK, elapsed: time.Duration(i+1) * time.Millisecond}.sample(true)
	}
	if got := summarizeCapacity(v); got.P95Ms == nil || *got.P95Ms != 95 {
		t.Fatal(got)
	}
	v[99] = capacityResponse{code: http.StatusOK, elapsed: time.Millisecond}.sample(false)
	if got := summarizeCapacity(v); got.P95Ms != nil || got.Scheduled != 100 || got.Verified != 99 || got.Outcomes["invalid_payload"] != 1 || got.HTTPStatuses[200] != 100 {
		t.Fatal(got)
	}
}

func TestCapacityOutcomeSeparatesHTTPTransportAndInvalidReceipts(t *testing.T) {
	samples := []capacityResult{
		{}, {Outcome: "verified", HTTPStatus: 200},
		capacityResponse{code: 200, elapsed: time.Millisecond}.sample(true),
		capacityResponse{code: 200, elapsed: time.Millisecond}.sample(false),
		capacityResponse{code: 429, elapsed: time.Millisecond}.sample(false),
		capacityResponse{code: 503, elapsed: time.Millisecond}.sample(false),
		capacityResponse{failure: "timeout", elapsed: time.Second}.sample(false),
		capacityResponse{failure: "transport", elapsed: time.Millisecond}.sample(false),
		capacityResponse{code: 200, failure: "body_read", elapsed: time.Millisecond}.sample(false),
		capacityResponse{code: 200, failure: "body_oversize", elapsed: time.Millisecond}.sample(false),
	}
	got := summarizeCapacity(samples)
	want := map[string]int{"not_observed": 1, "invalid_elapsed": 1, "verified": 1, "invalid_payload": 1, "http_error": 2, "timeout": 1, "transport": 1, "body_read": 1, "body_oversize": 1}
	if got.Scheduled != len(samples) || got.Verified != 1 || got.P95Ms != nil || !maps.Equal(got.Outcomes, want) || !maps.Equal(got.HTTPStatuses, map[int]int{200: 5, 429: 1, 503: 1}) {
		t.Fatal(got)
	}
}

type capacityResponse struct {
	code             int
	raw              []byte
	nonce            string
	elapsed          time.Duration
	failure          string
	unavailablePhase string
}

// These exact responses identify the existing server branch, not its root cause.
// Unknown headers or bytes never become report fields, including partial bodies.
func capacity503Phase(status int, header http.Header, body []byte, telemetryUpload bool) string {
	if status != http.StatusServiceUnavailable {
		return ""
	}
	if len(body) > 64 {
		return capacity503Other
	}
	contentType, retry := header.Values("Content-Type"), header.Values("Retry-After")
	if len(contentType) != 1 {
		return capacity503Other
	}
	admissionRetry := len(retry) == 0
	if telemetryUpload {
		admissionRetry = len(retry) == 1 && retry[0] == "5"
	}
	if contentType[0] == "text/plain; charset=utf-8" && admissionRetry && bytes.Equal(body, []byte("capacity_unavailable\n")) {
		return capacity503Admission
	}
	if contentType[0] == "application/json" && len(retry) == 0 && bytes.Equal(body, []byte("{\"code\":\"temporarily_unavailable\"}\n")) {
		return capacity503Backend
	}
	return capacity503Other
}

func TestCapacity503PhaseRequiresExactClosedResponse(t *testing.T) {
	admission := httptest.NewRecorder()
	admission.Header().Set("Retry-After", "5")
	http.Error(admission, "capacity_unavailable", http.StatusServiceUnavailable)
	backend := httptest.NewRecorder()
	failure(backend, ErrUnavailable)
	plain := http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Retry-After": {"5"}}
	jsonHeader := http.Header{"Content-Type": {"application/json"}}
	cases := []struct {
		name   string
		status int
		header http.Header
		body   []byte
		want   string
	}{
		{"actual_admission_writer", admission.Code, admission.Header(), admission.Body.Bytes(), capacity503Admission},
		{"actual_backend_writer", backend.Code, backend.Header(), backend.Body.Bytes(), capacity503Backend},
		{"wrong_status", http.StatusOK, plain, []byte("capacity_unavailable\n"), ""},
		{"absent_headers", http.StatusServiceUnavailable, nil, []byte("capacity_unavailable\n"), capacity503Other},
		{"missing_retry_hint", http.StatusServiceUnavailable, http.Header{"Content-Type": {"text/plain; charset=utf-8"}}, []byte("capacity_unavailable\n"), capacity503Other},
		{"wrong_retry_hint", http.StatusServiceUnavailable, http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Retry-After": {"60"}}, []byte("capacity_unavailable\n"), capacity503Other},
		{"duplicate_retry_hint", http.StatusServiceUnavailable, http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Retry-After": {"5", "5"}}, []byte("capacity_unavailable\n"), capacity503Other},
		{"combined_retry_hint", http.StatusServiceUnavailable, http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Retry-After": {"5, 5"}}, []byte("capacity_unavailable\n"), capacity503Other},
		{"duplicate_content_type", http.StatusServiceUnavailable, http.Header{"Content-Type": {"application/json", "application/json"}}, backend.Body.Bytes(), capacity503Other},
		{"backend_with_retry_hint", http.StatusServiceUnavailable, http.Header{"Content-Type": {"application/json"}, "Retry-After": {"5"}}, backend.Body.Bytes(), capacity503Other},
		{"backend_wrong_content_type", http.StatusServiceUnavailable, plain, backend.Body.Bytes(), capacity503Other},
		{"backend_extra_field", http.StatusServiceUnavailable, jsonHeader, []byte("{\"code\":\"temporarily_unavailable\",\"detail\":\"fixture-detail\"}\n"), capacity503Other},
		{"backend_duplicate_field", http.StatusServiceUnavailable, jsonHeader, []byte("{\"code\":\"temporarily_unavailable\",\"code\":\"x\"}\n"), capacity503Other},
		{"backend_inexact_encoding", http.StatusServiceUnavailable, jsonHeader, []byte("{ \"code\":\"temporarily_unavailable\"}\n"), capacity503Other},
		{"partial_admission_body", http.StatusServiceUnavailable, plain, []byte("capacity_unavailable"), capacity503Other},
		{"unknown_body", http.StatusServiceUnavailable, plain, []byte("fixture-untrusted-detail"), capacity503Other},
		{"body_at_bound", http.StatusServiceUnavailable, jsonHeader, bytes.Repeat([]byte{'x'}, 64), capacity503Other},
		{"body_over_bound", http.StatusServiceUnavailable, jsonHeader, bytes.Repeat([]byte{'x'}, 65), capacity503Other},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if capacity503Phase(tc.status, tc.header, tc.body, true) != tc.want {
				t.Fatal("unexpected closed response phase")
			}
		})
	}
	policyAdmission := httptest.NewRecorder()
	http.Error(policyAdmission, "capacity_unavailable", http.StatusServiceUnavailable)
	t.Run("policy_admission_without_retry_hint", func(t *testing.T) {
		if capacity503Phase(policyAdmission.Code, policyAdmission.Header(), policyAdmission.Body.Bytes(), false) != capacity503Admission {
			t.Fatal("policy admission phase not recognized")
		}
	})
	t.Run("policy_rejects_upload_retry_hint", func(t *testing.T) {
		if capacity503Phase(admission.Code, admission.Header(), admission.Body.Bytes(), false) != capacity503Other {
			t.Fatal("upload hint attributed to policy admission")
		}
	})
	t.Run("policy_backend_writer", func(t *testing.T) {
		if capacity503Phase(backend.Code, backend.Header(), backend.Body.Bytes(), false) != capacity503Backend {
			t.Fatal("policy backend phase not recognized")
		}
	})
}

func TestCapacity503SummaryCannotPublishResponseDetails(t *testing.T) {
	const untrusted = "fixture-untrusted-detail"
	samples := []capacityResult{
		capacityResponse{code: 503, unavailablePhase: capacity503Admission}.sample(false),
		capacityResponse{code: 503, unavailablePhase: capacity503Backend}.sample(false),
		capacityResponse{code: 503, failure: "body_read"}.sample(false),
		capacityResponse{code: 503, raw: []byte(untrusted), unavailablePhase: untrusted}.sample(false),
		capacityResponse{code: 200, raw: []byte(untrusted), unavailablePhase: untrusted, elapsed: time.Millisecond}.sample(true),
	}
	got := summarizeCapacity(samples)
	if got.Scheduled != 5 || got.Verified != 1 || got.P95Ms != nil ||
		!maps.Equal(got.HTTP503Phases, map[string]int{capacity503Admission: 1, capacity503Backend: 1, capacity503Other: 2}) ||
		!maps.Equal(got.HTTPStatuses, map[int]int{200: 1, 503: 4}) {
		t.Fatal("closed phase counts changed scheduled outcomes")
	}
	encoded, err := json.Marshal(got)
	if err != nil || bytes.Contains(encoded, []byte(untrusted)) || bytes.Contains(encoded, []byte("capacity_unavailable")) || bytes.Contains(encoded, []byte("temporarily_unavailable")) {
		t.Fatal("response detail entered the summary")
	}
}

// Publish only closed categories and response codes from the synthetic server.
func (r capacityResponse) sample(verified bool) capacityResult {
	outcome := r.failure
	if outcome == "" {
		switch {
		case r.code != http.StatusOK:
			outcome = "http_error"
		case !verified:
			outcome = "invalid_payload"
		default:
			outcome = "verified"
		}
	}
	return capacityResult{Elapsed: r.elapsed, Outcome: outcome, HTTPStatus: r.code, UnavailablePhase: r.unavailablePhase}
}

// The caller measures complete HTTP response bytes. Client-side signature and
// receipt verification are additional pass conditions, outside server latency.
func (d capacityDevice) request(t *testing.T, origin, method, path, token, nonce string, body []byte) capacityResponse {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, origin+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", signed(t, d.key, method, origin+path, token, nonce, body, time.Now()))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	start := time.Now()
	res, err := d.client.Do(req)
	if err != nil {
		failure := "transport"
		var networkErr net.Error
		if errors.As(err, &networkErr) && networkErr.Timeout() {
			failure = "timeout"
		}
		return capacityResponse{elapsed: time.Since(start), failure: failure}
	}
	defer res.Body.Close()
	const limit = 700_000
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return capacityResponse{code: res.StatusCode, elapsed: time.Since(start), failure: "body_read"}
	}
	if len(raw) > limit {
		return capacityResponse{code: res.StatusCode, elapsed: time.Since(start), failure: "body_oversize"}
	}
	return capacityResponse{code: res.StatusCode, raw: raw, nonce: res.Header.Get("DPoP-Nonce"), elapsed: time.Since(start),
		unavailablePhase: capacity503Phase(res.StatusCode, res.Header, raw, path == telemetryPath)}
}

func TestSmallServiceCapacityWithIssuedPoliciesAndDurableTelemetry(t *testing.T) {
	engine, err := os.ReadFile(os.Getenv("SYN443_CAPACITY_ENGINE"))
	if err != nil {
		t.Fatal(err)
	}
	if len(engine) == 0 || len(engine) > 262144 {
		t.Fatal("unexpected prepared engine size")
	}
	hash := sha256.Sum256(engine)
	wantHash := hex.EncodeToString(hash[:])
	f := newFixture(t, capacityDevicesPerUser)
	now := time.Now().UTC().Truncate(time.Second)
	f.now = now
	f.api.Clock = time.Now
	f.api.ExternalTelemetry = true
	var ingest http.Handler
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == telemetryPath {
			ingest.ServeHTTP(w, r)
			return
		}
		f.api.ServeHTTP(w, r)
	}))
	defer server.Close()
	f.origin = server.URL
	f.api.Origin = server.URL
	receiver, err := OpenStandaloneIngest(t.Context(), fixtureIngestDSN, server.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	ingest = receiver

	caps := []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2", "route.health.v1", policy.RouteDecision, policy.RouteAdaptiveTCP, policy.RouteExitCountry}
	grant := f.grant
	grant.Until = now.Add(2 * time.Hour).Unix()
	publisher := f.publisher()
	prepared := &PreparedConfiguration{EngineConfig: engine, Activation: grant.Template.Activation,
		RequiredCapabilities: caps, AlgorithmRevision: policy.AdaptiveTCPAlgorithm, UntilMs: now.Add(90 * time.Minute).UnixMilli(), Fence: &fixtureConfigurationFence{}}
	publisher.Configurations = fixtureConfigurationAuthority(func(_ context.Context, _ ConfigurationTarget, _ time.Time) (*PreparedConfiguration, error) {
		return prepared, nil
	})
	active := make([]capacityDevice, 0, capacityUsers)
	for user := 0; user < capacityUsers; user++ {
		if user > 0 {
			grant.Subject = fmt.Sprintf("capacity-user-%03d", user)
		}
		f.grant = grant
		if err := Authorize(t.Context(), fixtureOwner, grant, time.Now()); err != nil {
			t.Fatal(err)
		}
		publisher.Grants[Owner(grant.Issuer, grant.Subject)] = grant
		transport := server.Client().Transport.(*http.Transport).Clone()
		dial := &net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(user+1))}}
		transport.DialContext = dial.DialContext
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		defer client.CloseIdleConnections()
		for seat := 0; seat < capacityDevicesPerUser; seat++ {
			d := capacityDevice{key: key(t), client: client}
			oidc := f.token(d.key)
			f.v.mu.Lock()
			principal := f.v.principals[oidc]
			principal.Expires = time.Now().Add(10 * time.Minute).Unix()
			f.v.principals[oidc] = principal
			f.v.mu.Unlock()
			body, err := json.Marshal(Request{random(), identity.PublicJWK(&d.key.PublicKey), caps})
			if err != nil {
				t.Fatal(err)
			}
			challenge := d.request(t, server.URL, http.MethodPost, "/v1/devices/enroll", oidc, "", body)
			if challenge.code != http.StatusUnauthorized || challenge.nonce == "" {
				t.Fatalf("capacity challenge status %d", challenge.code)
			}
			result := d.request(t, server.URL, http.MethodPost, "/v1/devices/enroll", oidc, challenge.nonce, body)
			if result.code != http.StatusOK || identity.Decode(result.raw, &d.session, true) != nil {
				t.Fatalf("capacity enrollment status %d", result.code)
			}
			if err := publisher.publish(t.Context(), d.session.DeviceID, time.Now()); err != nil {
				t.Fatalf("issue capacity policy: %v", err)
			}
			if seat == 0 {
				active = append(active, d)
			}
		}
	}
	var users, devices int
	if err := fixtureOwner.QueryRow(`SELECT count(DISTINCT owner),count(*) FROM identity_devices WHERE active AND approved AND revision=1 AND publication IS NOT NULL`).Scan(&users, &devices); err != nil || users != capacityUsers || devices != capacityUsers*capacityDevicesPerUser {
		t.Fatal("wrong enrolled population", users, devices, err)
	}
	read := make([]capacityResult, len(active))
	post := make([]capacityResult, len(active))
	var ready, finished sync.WaitGroup
	ready.Add(len(active))
	finished.Add(len(active))
	start := make(chan struct{})
	var epoch time.Time
	for i, device := range active {
		go func() {
			defer finished.Done()
			ready.Done()
			<-start
			time.Sleep(time.Until(epoch.Add(time.Duration(i) * capacityPacing)))
			r := device.request(t, server.URL, http.MethodGet, "/v1/device/policy", device.session.AccessToken, device.session.Nonce, nil)
			thumb, _ := identity.PublicJWK(&device.key.PublicKey).Thumbprint()
			cfg, proofErr := policy.VerifyBound(string(r.raw), f.api.Roots, device.session.DeviceID, thumb, time.Now())
			read[i] = r.sample(proofErr == nil && cfg.ContentHash == wantHash && cfg.Revision == 1)
			ids := make([]string, 8)
			batch := telemetry.Batch{SchemaVersion: 1, Session: random(), Build: 65, AlgorithmRevision: 1, PolicyRevision: 1}
			for j := range ids {
				ids[j] = random()
				batch.Events = append(batch.Events, telemetry.Event{ID: ids[j], AtMS: time.Now().Add(-time.Duration(8-j) * time.Second).UnixMilli(), Kind: "vpn", Code: "online", Mode: "wifi"})
			}
			body, err := json.Marshal(batch)
			if err != nil {
				t.Error("capacity batch encoding")
				return
			}
			ack := device.request(t, server.URL, http.MethodPost, telemetryPath, device.session.AccessToken, device.session.Nonce, body)
			var receipt telemetry.Receipt
			post[i] = ack.sample(json.Unmarshal(ack.raw, &receipt) == nil && slices.Equal(receipt.EventIDs, ids))
		}()
	}
	ready.Wait()
	epoch = time.Now()
	close(start)
	finished.Wait()
	var persisted int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM identity_telemetry_events`).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	type report struct {
		Users     int             `json:"users"`
		Devices   int             `json:"registeredDevices"`
		Clients   int             `json:"activeClients"`
		Profiles  int             `json:"profilesPerDevice"`
		PacingMs  int64           `json:"clientStartSpacingMs"`
		Rows      int             `json:"storedEvents"`
		Policy    capacitySummary `json:"policyRead"`
		Telemetry capacitySummary `json:"telemetryBatch"`
	}
	out := report{users, devices, len(active), 500, capacityPacing.Milliseconds(), persisted, summarizeCapacity(read), summarizeCapacity(post)}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("SYN443_CAPACITY_REPORT"), append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("capacity reference: %s", data)
	if out.Policy.P95Ms == nil || out.Telemetry.P95Ms == nil || *out.Policy.P95Ms > 500 || *out.Telemetry.P95Ms > 500 || persisted != len(active)*8 {
		t.Fatal("capacity reference target not met")
	}
}

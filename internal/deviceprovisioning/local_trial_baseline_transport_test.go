package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

type localTrialBaselineVerifyFunc func(context.Context, enrollment.LocalTrialBaselineEvidence, time.Time) (enrollment.LocalTrialBaselineResult, error)

func (f localTrialBaselineVerifyFunc) VerifyLocalTrialBaseline(ctx context.Context, evidence enrollment.LocalTrialBaselineEvidence, at time.Time) (enrollment.LocalTrialBaselineResult, error) {
	return f(ctx, evidence, at)
}

type baselineReplyTransport func(*http.Request) (*http.Response, error)

func (f baselineReplyTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func serveLocalTrialBaseline(t *testing.T, pki routeActivationPKI, at time.Time, verify LocalTrialBaselineVerification) string {
	t.Helper()
	server, err := NewLocalTrialBaselineServer(verify, func(context.Context) (time.Time, error) { return at, nil },
		pki.roots, pki.server, pki.clientPin)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	return "https://" + listener.Addr().String()
}

func testLocalTrialBaselineInput(t *testing.T) (enrollment.LocalTrialBaselineEvidence, time.Time) {
	t.Helper()
	at := time.Unix(1900000000, 0)
	key, grant := identity.Hash([]byte("fixture key")), identity.Hash([]byte("fixture grant"))
	e := enrollment.LocalTrialBaselineEvidence{
		Device: identity.Hash([]byte("fixture local trial device")), KeyThumbprint: key, GrantHash: grant,
		AuthorizationBinding: identity.Hash([]byte(key + "\x00" + grant)),
		EnvelopeHash:         identity.Hash([]byte("fixture signed policy")), ContentHash: strings.Repeat("1a", 32),
		Revision: 11, Generation: 4, SecurityEpoch: 2, RevocationFloor: 0,
		NotBeforeMs: at.Add(-time.Second).UnixMilli(), OfflineUntilMs: at.Add(2 * time.Minute).UnixMilli(),
		AuthorityUntilMs: at.Add(90 * time.Second).UnixMilli(), RestoreUntilMs: at.Add(time.Minute).UnixMilli(),
	}
	if !e.ValidAt(at) {
		t.Fatal("transport fixture must satisfy the current admission evidence rules")
	}
	return e, at
}

func TestLocalTrialBaselineTransportRoundTripOnlyReturnsCutoff(t *testing.T) {
	t.Run("holder_floor_v3", func(t *testing.T) {
		e, at := testLocalTrialBaselineInput(t)
		e.HolderFloor = localtrial.MaxInteger
		pki := newRouteActivationPKI(t)
		hash := identity.Hash([]byte("synthetic sealed baseline"))
		want := enrollment.LocalTrialBaselineResult{UntilMs: e.AuthorityUntilMs, PublicationCiphertextHash: hash}
		var calls atomic.Int64
		origin := serveLocalTrialBaseline(t, pki, at, localTrialBaselineVerifyFunc(func(_ context.Context, got enrollment.LocalTrialBaselineEvidence, now time.Time) (enrollment.LocalTrialBaselineResult, error) {
			calls.Add(1)
			if got != e || !now.Equal(at) {
				return enrollment.LocalTrialBaselineResult{}, enrollment.ErrDenied
			}
			return want, nil
		}))
		client, err := NewLocalTrialBaselineClient(origin, pki.roots, pki.client, pki.serverPin)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if got, err := client.VerifyLocalTrialBaseline(t.Context(), e, at); err != nil || got != want {
				t.Fatal("pinned v3 response did not retain the holder floor and snapshot", err)
			}
		}
		changed := e
		changed.HolderFloor--
		if got, err := client.VerifyLocalTrialBaseline(t.Context(), changed, at); !errors.Is(err, enrollment.ErrUnavailable) || got != (enrollment.LocalTrialBaselineResult{}) || calls.Load() != 3 {
			t.Fatal("stale holder evidence was accepted or retried", err)
		}
		for _, value := range []any{localTrialBaselineWire(e), localTrialBaselineRequest{Version: 3, Evidence: localTrialBaselineWire(e)}, localTrialBaselineSnapshotReply{UntilMs: want.UntilMs, PublicationCiphertextHash: hash, HolderFloor: e.HolderFloor}} {
			for _, format := range []string{"%v", "%+v", "%#v"} {
				display := fmt.Sprintf(format, value)
				if !strings.Contains(display, "redacted") || strings.Contains(display, e.Device) || strings.Contains(display, hash) || strings.Contains(display, fmt.Sprint(e.HolderFloor)) {
					t.Fatal("wire formatting disclosed witness metadata")
				}
			}
		}
	})
	e, at := testLocalTrialBaselineInput(t)
	pki := newRouteActivationPKI(t)
	var calls atomic.Int64
	origin := serveLocalTrialBaseline(t, pki, at, localTrialBaselineVerifyFunc(func(_ context.Context, got enrollment.LocalTrialBaselineEvidence, now time.Time) (enrollment.LocalTrialBaselineResult, error) {
		calls.Add(1)
		if e != got || !now.Equal(at) {
			return enrollment.LocalTrialBaselineResult{}, enrollment.ErrDenied
		}
		return enrollment.LocalTrialBaselineResult{UntilMs: e.AuthorityUntilMs, PublicationCiphertextHash: identity.Hash([]byte("synthetic sealed baseline"))}, nil
	}))
	client, err := NewLocalTrialBaselineClient(origin, pki.roots, pki.client, pki.serverPin)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.VerifyLocalTrialBaseline(t.Context(), e, at)
	if err != nil || got.UntilMs != e.AuthorityUntilMs || got.PublicationCiphertextHash != identity.Hash([]byte("synthetic sealed baseline")) || calls.Load() != 1 {
		t.Fatal("pinned caller did not receive its exact bounded result", err)
	}
	body, err := json.Marshal(localTrialBaselineRequest{Version: 1, Evidence: localTrialBaselineWire(e)})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, client.endpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(raw) != "{\"untilMs\":1900000090000}" || calls.Load() != 2 {
		t.Fatal("legacy response must contain only the bounded cutoff", err)
	}
}

func TestLocalTrialBaselineTransportRejectsWrongPeerAndPurpose(t *testing.T) {
	e, at := testLocalTrialBaselineInput(t)
	for _, floor := range []int64{0, 1} {
		t.Run(fmt.Sprintf("floor_%d", floor), func(t *testing.T) {
			e.HolderFloor = floor
			pki := newRouteActivationPKI(t)
			var calls atomic.Int64
			origin := serveLocalTrialBaseline(t, pki, at, localTrialBaselineVerifyFunc(func(context.Context, enrollment.LocalTrialBaselineEvidence, time.Time) (enrollment.LocalTrialBaselineResult, error) {
				calls.Add(1)
				return enrollment.LocalTrialBaselineResult{UntilMs: e.AuthorityUntilMs, PublicationCiphertextHash: identity.Hash([]byte("synthetic sealed baseline"))}, nil
			}))
			caller, err := NewLocalTrialBaselineClient(origin, pki.roots, pki.unrelated, pki.serverPin)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := caller.VerifyLocalTrialBaseline(t.Context(), e, at); !errors.Is(err, enrollment.ErrUnavailable) {
				t.Fatal("different CA-approved but unpinned client was accepted", err)
			}
			wrongPin := pki.serverPin
			wrongPin[0] ^= 1
			caller, err = NewLocalTrialBaselineClient(origin, pki.roots, pki.client, wrongPin)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := caller.VerifyLocalTrialBaseline(t.Context(), e, at); !errors.Is(err, enrollment.ErrUnavailable) {
				t.Fatal("different server pin was accepted", err)
			}
			caller, err = NewLocalTrialBaselineClient(origin, pki.roots, pki.client, pki.serverPin)
			if err != nil {
				t.Fatal(err)
			}
			caller.endpoint = origin + routeActivationPath
			if _, err := caller.VerifyLocalTrialBaseline(t.Context(), e, at); !errors.Is(err, enrollment.ErrUnavailable) || calls.Load() != 0 {
				t.Fatal("unrelated purpose reached the Enrollment verifier", err)
			}
		})
	}
}

func TestLocalTrialBaselineTransportRejectsNoncanonicalEvidenceAndExpiredCutoff(t *testing.T) {
	e, at := testLocalTrialBaselineInput(t)
	pki := newRouteActivationPKI(t)
	var calls atomic.Int64
	origin := serveLocalTrialBaseline(t, pki, at, localTrialBaselineVerifyFunc(func(context.Context, enrollment.LocalTrialBaselineEvidence, time.Time) (enrollment.LocalTrialBaselineResult, error) {
		calls.Add(1)
		return enrollment.LocalTrialBaselineResult{UntilMs: e.RestoreUntilMs}, nil
	}))
	client, err := NewLocalTrialBaselineClient(origin, pki.roots, pki.client, pki.serverPin)
	if err != nil {
		t.Fatal(err)
	}
	good, err := json.Marshal(localTrialBaselineRequest{Version: 1, Evidence: localTrialBaselineWire(e)})
	if err != nil {
		t.Fatal(err)
	}
	withVersion := func(version int) string {
		return strings.Replace(string(good), `"version":1`, fmt.Sprintf(`"version":%d`, version), 1)
	}
	withFloor := func(version int, value string) []byte {
		return []byte(strings.TrimSuffix(withVersion(version), "}}") + `,"holderFloor":` + value + "}}")
	}
	for _, payload := range [][]byte{
		withFloor(1, "1"), withFloor(1, "0"), withFloor(1, "null"),
		withFloor(2, "1"), withFloor(2, "0"), withFloor(2, "null"),
		[]byte(withVersion(3)), withFloor(3, "0"), withFloor(3, "null"), withFloor(3, "-1"),
		withFloor(3, fmt.Sprint(localtrial.MaxInteger+1)), withFloor(3, `1,"holderFloor":1`),
		withFloor(4, "1"),
		append([]byte(" "), good...),
		append([]byte(`{"unknown":true,`), good[1:]...),
		append([]byte(`{"version":1,`), good[1:]...),
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, client.endpoint, bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		response, err := client.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if response.StatusCode != http.StatusBadRequest || len(body) != 0 || readErr != nil || closeErr != nil || calls.Load() != 0 {
			t.Fatal("noncanonical evidence reached the verifier")
		}
	}
	if _, err := client.VerifyLocalTrialBaseline(t.Context(), e, at); !errors.Is(err, enrollment.ErrUnavailable) || calls.Load() != 1 {
		t.Fatal("no restore headroom was accepted", err)
	}
	t.Run("valid_response_after_restore_deadline", func(t *testing.T) {
		nearExpiry := e
		nearExpiry.RestoreUntilMs = at.Add(25 * time.Millisecond).UnixMilli()
		payload, err := json.Marshal(localTrialBaselineSnapshotReply{UntilMs: nearExpiry.AuthorityUntilMs, PublicationCiphertextHash: identity.Hash([]byte("synthetic sealed baseline"))})
		if err != nil || !validLocalTrialBaselineReply(nearExpiry, nearExpiry.AuthorityUntilMs, at) {
			t.Fatal("fixture response must be valid at dispatch", err)
		}
		headers := http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}
		client := &LocalTrialBaselineClient{
			endpoint: "https://baseline.example.invalid" + localTrialBaselinePath,
			client: &http.Client{Transport: baselineReplyTransport(func(*http.Request) (*http.Response, error) {
				time.Sleep(75 * time.Millisecond)
				return &http.Response{StatusCode: http.StatusOK, Header: headers,
					ContentLength: int64(len(payload)), Body: io.NopCloser(bytes.NewReader(payload))}, nil
			})},
		}
		if _, err := client.VerifyLocalTrialBaseline(t.Context(), nearExpiry, at); !errors.Is(err, enrollment.ErrUnavailable) {
			t.Fatal("expired local restore deadline accepted a successful wire reply", err)
		}
	})
}

func TestLocalTrialBaselineTransportRequiresCanonicalSnapshotHash(t *testing.T) {
	t.Run("holder_floor_response_binding", func(t *testing.T) {
		e, at := testLocalTrialBaselineInput(t)
		e.HolderFloor = 1
		v2 := fmt.Sprintf(`{"untilMs":%d,"publicationCiphertextHash":"%s"}`, e.AuthorityUntilMs, identity.Hash([]byte("synthetic sealed baseline")))
		withFloor := func(value string) string { return strings.TrimSuffix(v2, "}") + `,"holderFloor":` + value + "}" }
		for _, raw := range []string{
			fmt.Sprintf(`{"untilMs":%d}`, e.AuthorityUntilMs), v2, withFloor("0"), withFloor("null"), withFloor("2"), withFloor(`1,"holderFloor":1`), " " + withFloor("1"),
		} {
			requests := 0
			client := &LocalTrialBaselineClient{
				endpoint: "https://baseline.example.invalid" + localTrialBaselinePath,
				client: &http.Client{Transport: baselineReplyTransport(func(req *http.Request) (*http.Response, error) {
					requests++
					wire, valid := readRouteActivationWire[localTrialBaselineRequest](req.Body)
					if !valid || wire.Version != 3 || wire.Evidence != localTrialBaselineWire(e) {
						t.Fatal("v3 client changed the version or witness")
					}
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}},
						ContentLength: int64(len(raw)), Body: io.NopCloser(strings.NewReader(raw))}, nil
				})},
			}
			if got, err := client.VerifyLocalTrialBaseline(t.Context(), e, at); !errors.Is(err, enrollment.ErrUnavailable) || got != (enrollment.LocalTrialBaselineResult{}) || requests != 1 {
				t.Fatal("invalid holder reply accepted or downgraded", err)
			}
		}
	})
	e, at := testLocalTrialBaselineInput(t)
	for _, raw := range []string{
		`{"untilMs":1900000090000}`,
		`{"untilMs":1900000090000,"publicationCiphertextHash":"malformed"}`,
		`{"untilMs":1900000090000,"publicationCiphertextHash":null}`,
		fmt.Sprintf(`{"untilMs":1900000090000,"publicationCiphertextHash":"%s","holderFloor":1}`, identity.Hash([]byte("synthetic sealed baseline"))),
	} {
		client := &LocalTrialBaselineClient{
			endpoint: "https://baseline.example.invalid" + localTrialBaselinePath,
			client: &http.Client{Transport: baselineReplyTransport(func(req *http.Request) (*http.Response, error) {
				wire, valid := readRouteActivationWire[localTrialBaselineRequest](req.Body)
				if !valid || wire.Version != 2 {
					t.Fatal("requested a cutoff-only response")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}},
					ContentLength: int64(len(raw)), Body: io.NopCloser(strings.NewReader(raw))}, nil
			})},
		}
		if got, err := client.VerifyLocalTrialBaseline(t.Context(), e, at); !errors.Is(err, enrollment.ErrUnavailable) || got != (enrollment.LocalTrialBaselineResult{}) {
			t.Fatal("invalid snapshot became authority", err)
		}
	}
}

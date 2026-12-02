package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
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
	e, at := testLocalTrialBaselineInput(t)
	pki := newRouteActivationPKI(t)
	var calls atomic.Int64
	origin := serveLocalTrialBaseline(t, pki, at, localTrialBaselineVerifyFunc(func(_ context.Context, got enrollment.LocalTrialBaselineEvidence, now time.Time) (enrollment.LocalTrialBaselineResult, error) {
		calls.Add(1)
		if e != got || !now.Equal(at) {
			return enrollment.LocalTrialBaselineResult{}, enrollment.ErrDenied
		}
		return enrollment.LocalTrialBaselineResult{UntilMs: e.AuthorityUntilMs}, nil
	}))
	client, err := NewLocalTrialBaselineClient(origin, pki.roots, pki.client, pki.serverPin)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.VerifyLocalTrialBaseline(t.Context(), e, at)
	if err != nil || got.UntilMs != e.AuthorityUntilMs || calls.Load() != 1 {
		t.Fatal("pinned caller did not receive its exact bounded result", err)
	}
	raw, err := json.Marshal(localTrialBaselineReply{UntilMs: got.UntilMs})
	if err != nil || string(raw) != "{\"untilMs\":1900000090000}" {
		t.Fatal("response contained more than the bounded cutoff", err)
	}
}

func TestLocalTrialBaselineTransportRejectsWrongPeerAndPurpose(t *testing.T) {
	e, at := testLocalTrialBaselineInput(t)
	pki := newRouteActivationPKI(t)
	var calls atomic.Int64
	origin := serveLocalTrialBaseline(t, pki, at, localTrialBaselineVerifyFunc(func(context.Context, enrollment.LocalTrialBaselineEvidence, time.Time) (enrollment.LocalTrialBaselineResult, error) {
		calls.Add(1)
		return enrollment.LocalTrialBaselineResult{UntilMs: e.AuthorityUntilMs}, nil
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
	for _, payload := range [][]byte{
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
		payload, err := json.Marshal(localTrialBaselineReply{UntilMs: nearExpiry.AuthorityUntilMs})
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

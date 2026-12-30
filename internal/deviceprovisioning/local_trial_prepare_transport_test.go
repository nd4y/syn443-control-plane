package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func prepareWireExample(at time.Time) trialPreparationWire {
	return trialPreparationWire{Version: 1, AdmissionID: identity.Hash([]byte("disposable fixture")), Epoch: 12, UntilMs: at.UnixMilli() + 9000}
}

func TestLocalTrialPreparationWirePinsRoleVersionAndWindow(t *testing.T) {
	at := time.UnixMilli(1800000000000)
	w := prepareWireExample(at)
	hash := identity.Hash([]byte("projected"))
	permit := identity.Hash([]byte("issued"))
	valid := func(example trialPreparationWire, config, policy bool) {
		t.Helper()
		for path, want := range map[string]bool{trialPrepareCONFIG: config, trialPreparePOLICY: policy, "/private": false} {
			job, ok := example.job(path, at)
			if ok != want || (!ok && job != (LocalTrialPreparation{})) {
				t.Fatal("unbound selection")
			}
			if ok && (job.Epoch != w.Epoch || job.AdmissionID != w.AdmissionID || job.ApprovalHash != example.ApprovalHash ||
				job.PermitHash != example.PermitHash || job.UntilMs != w.UntilMs) {
				t.Fatal("projection changed")
			}
		}
	}
	valid(w, true, false)
	w.PermitHash = permit
	valid(w, false, false)
	w.ApprovalHash = hash
	valid(w, false, true)
	w.PermitHash = ""
	valid(w, false, true)
	for _, change := range []func(*trialPreparationWire){
		func(z *trialPreparationWire) { z.Version = 2 },
		func(z *trialPreparationWire) { z.AdmissionID = strings.Repeat("x", 43) },
		func(z *trialPreparationWire) { z.Epoch = 0 },
		func(z *trialPreparationWire) { z.Epoch = localtrial.MaxInteger + 1 },
		func(z *trialPreparationWire) { z.UntilMs = at.UnixMilli() },
		func(z *trialPreparationWire) { z.UntilMs++ },
		func(z *trialPreparationWire) { z.ApprovalHash = hash + "=" },
		func(z *trialPreparationWire) { z.PermitHash = "extra" },
	} {
		copy := w
		change(&copy)
		valid(copy, false, false)
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", w, w), hash) {
		t.Fatal("wire in logs")
	}
}

func TestLocalTrialPreparationWireRejectsExtraInput(t *testing.T) {
	w := prepareWireExample(time.Now())
	raw, _ := json.Marshal(w)
	read := func(data []byte, mutate func(*http.Request)) bool {
		r := httptest.NewRequest(http.MethodPost, trialPrepareCONFIG, bytes.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		if mutate != nil {
			mutate(r)
		}
		got, ok := readTrialPreparation(r)
		if (ok && got != w) || (!ok && got != (trialPreparationWire{})) {
			t.Fatal("unverified wire escaped")
		}
		return ok
	}
	if !read(raw, nil) {
		t.Fatal("canonical preparation refused")
	}
	for _, extra := range []string{"", string(raw) + " ", string(raw) + string(raw),
		strings.Replace(string(raw), "{", "{\"version\":1,", 1), strings.Replace(string(raw), "{", "{\"private\":true,", 1),
		strings.Replace(string(raw), "epoch", "Epoch", 1), strings.Repeat(" ", trialPrepareLimit+1)} {
		if read([]byte(extra), nil) {
			t.Fatal("noncanonical input")
		}
	}
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.ContentLength-- }, func(r *http.Request) { r.ContentLength = -1 },
		func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		func(r *http.Request) { r.Trailer = http.Header{"Other": {"value"}} },
		func(r *http.Request) { r.Header.Add("Content-Type", "application/json") },
		func(r *http.Request) { r.Header.Add("Cookie", "fixture") },
		func(r *http.Request) { r.Header.Add("Content-Encoding", "identity") },
		func(r *http.Request) { r.Header.Add("Authorization", "synthetic") },
	} {
		if read(raw, change) {
			t.Fatal("unexpected framing or headers")
		}
	}
}

func TestLocalTrialPreparationTransportRequiresDistinctPinnedPeers(t *testing.T) {
	pki := newRouteActivationPKI(t)
	now := func(context.Context) (time.Time, error) { return time.Now(), nil }
	config := &localTrialConfigPreparation{open: func(context.Context, string) (*LocalTrialConfigSigner, error) { return nil, enrollment.ErrDenied }}
	policy := &localTrialPolicyPreparation{open: func(context.Context, string) (*LocalTrialPolicyIssuer, error) { return nil, enrollment.ErrDenied }}
	var absent *localTrialPolicyPreparation
	for _, stage := range []LocalTrialPreparationStage{absent, nil, &preparationStub{}, &localTrialPolicyPreparation{}, &localTrialConfigPreparation{}} {
		if got, err := NewLocalTrialPreparationServer(stage, now, pki.roots, pki.server, pki.clientPin); got != nil || err == nil {
			t.Fatal("accepted unbound owner")
		}
	}
	for _, stage := range []LocalTrialPreparationStage{config, policy} {
		if got, err := NewLocalTrialPreparationServer(stage, now, pki.roots, pki.server, pki.clientPin); got == nil || err != nil ||
			got.TLSConfig.MinVersion != tls.VersionTLS13 || got.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert ||
			!got.TLSConfig.SessionTicketsDisabled {
			t.Fatal("invalid TLS owner")
		}
		if got, err := NewLocalTrialPreparationServer(stage, now, pki.roots, pki.server, pki.serverPin); got != nil || err == nil {
			t.Fatal("self-pinned owner")
		}
		if got, err := NewLocalTrialPreparationServer(stage, nil, pki.roots, pki.server, pki.clientPin); got != nil || err == nil {
			t.Fatal("missing server clock")
		}
	}
	second := newRouteActivationPKI(t)
	deny := func(first, last string, a, b routeActivationPin) {
		t.Helper()
		if x, y, err := NewLocalTrialPreparationClients(first, last, pki.roots, pki.client, a, b); x != nil || y != nil || err == nil {
			t.Fatal("returned ambiguous peer")
		}
	}
	const a, b = "https://config.example.invalid", "https://policy.example.invalid"
	for _, origin := range []string{"", b, strings.ToUpper(b), "http://config.example.invalid", a + "/", a + "#", a + "?", a + "/private", a + "?extra=1"} {
		deny(origin, b, pki.serverPin, second.serverPin)
	}
	deny(a, b, pki.clientPin, second.serverPin)
	deny(a, b, pki.serverPin, pki.serverPin)
	deny(a, b, pki.serverPin, routeActivationPin{})
}

// The test listener still requires the real client certificate and leaf pin.
// Fake execution isolates the HTTP contract from signing and PostgreSQL.
func servePreparationStub(t *testing.T, pki routeActivationPKI, path string, stage LocalTrialPreparationStage, clock func(context.Context) (time.Time, error)) string {
	t.Helper()
	cfg, err := routeActivationPeer(pki.roots, pki.server, pki.clientPin)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = pki.roots.Clone()
	fixture := trialPreparationListener(cfg, path, stage, clock)
	server := httptest.NewUnstartedServer(fixture.Handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = cfg
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL
}

func TestLocalTrialPreparationTransportChecksEachCredentialAndRole(t *testing.T) {
	pki := newRouteActivationPKI(t)
	now := time.Now()
	at := func(context.Context) (time.Time, error) { return now, nil }
	var valid, invalid atomic.Int32
	stage := &preparationStub{next: func(ctx context.Context, p LocalTrialPreparation, seen time.Time) error {
		deadline, present := ctx.Deadline()
		if !present || time.Until(deadline) > trialPrepareBudget || p.ApprovalHash != "" || p.UntilMs > seen.UnixMilli()+9000 ||
			seen != now || ctx.Err() != nil {
			invalid.Add(1)
			return enrollment.ErrDenied
		}
		valid.Add(1)
		return nil
	}}
	origin := servePreparationStub(t, pki, trialPrepareCONFIG, stage, at)
	w := prepareWireExample(now)
	job, _ := w.job(trialPrepareCONFIG, now)
	job.UntilMs += 60000
	other := newRouteActivationPKI(t)
	open := func(auth tls.Certificate, roots *x509.CertPool, pin routeActivationPin) LocalTrialPreparationStage {
		one, _, err := NewLocalTrialPreparationClients(origin, "https://other.example.invalid", roots, auth, pin, other.serverPin)
		if err != nil {
			t.Fatal(err)
		}
		return one
	}
	current := open(pki.client, pki.roots, pki.serverPin)
	if err := current.PrepareLocalTrial(t.Context(), job, now); err != nil {
		t.Fatal("unexpected refusal", err)
	}
	wrong := identity.Hash([]byte("already projected"))
	projected := job
	projected.ApprovalHash = wrong
	if current.PrepareLocalTrial(t.Context(), projected, now) == nil {
		t.Fatal("projected job reached CONFIG")
	}
	for _, bad := range []LocalTrialPreparationStage{
		open(pki.unrelated, pki.roots, pki.serverPin),
		open(pki.client, pki.roots, other.clientPin),
		open(pki.client, other.roots, pki.serverPin),
	} {
		if bad.PrepareLocalTrial(t.Context(), job, now) == nil {
			t.Fatal("untrusted connection")
		}
	}
	_, policy, err := NewLocalTrialPreparationClients("https://other.example.invalid", origin, pki.roots, pki.client, other.serverPin, pki.serverPin)
	if err != nil || policy.PrepareLocalTrial(t.Context(), projected, now) == nil {
		t.Fatal("wrong role")
	}
	if invalid.Load() != 0 || valid.Load() != 1 {
		t.Fatal("unexpected work")
	}
}

func TestLocalTrialPreparationTransportRevokesLateOrCancelledReplies(t *testing.T) {
	pki := newRouteActivationPKI(t)
	other := newRouteActivationPKI(t)
	initial := time.Now()
	w := prepareWireExample(initial)
	job, _ := w.job(trialPrepareCONFIG, initial)
	for _, mode := range []string{"expired", "clock-reversal", "clock-error", "cancel", "declined"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var sent atomic.Int32
			clock := func(context.Context) (time.Time, error) {
				if sent.Load() > 0 {
					switch mode {
					case "expired":
						return initial.Add(9 * time.Second), nil
					case "clock-reversal":
						return initial.Add(-time.Millisecond), nil
					case "clock-error":
						return time.Time{}, enrollment.ErrUnavailable
					}
				}
				return initial, nil
			}
			done := make(chan bool, 1)
			stage := &preparationStub{next: func(worker context.Context, p LocalTrialPreparation, at time.Time) error {
				sent.Add(1)
				if mode == "declined" {
					return enrollment.ErrDenied
				}
				if mode == "cancel" {
					cancel()
					select {
					case <-worker.Done():
						done <- worker.Err() == context.Canceled
					case <-time.After(2 * time.Second):
						done <- false
					}
				}
				return nil
			}}
			origin := servePreparationStub(t, pki, trialPrepareCONFIG, stage, clock)
			client, _, err := NewLocalTrialPreparationClients(origin, "https://other.example.invalid", pki.roots, pki.client, pki.serverPin, other.serverPin)
			if err != nil {
				t.Fatal(err)
			}
			if client.PrepareLocalTrial(ctx, job, initial) != enrollment.ErrUnavailable || sent.Load() != 1 {
				t.Fatal("accepted uncertain response or retried")
			}
			if mode == "cancel" {
				select {
				case ok := <-done:
					if !ok {
						t.Fatal("worker still alive after cancellation")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("no cancellation evidence")
				}
			}
		})
	}
}

type preparationReplyFunc func(*http.Request) (*http.Response, error)

func (f preparationReplyFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLocalTrialPreparationTransportRequiresOneEmptyNoStoreResponse(t *testing.T) {
	pki, other := newRouteActivationPKI(t), newRouteActivationPKI(t)
	at := time.UnixMilli(1800000000000).Add(987654 * time.Nanosecond)
	w := prepareWireExample(at)
	job, _ := w.job(trialPrepareCONFIG, at)
	for _, mode := range []string{"redirect", "content", "missing", "duplicate", "encoding", "location", "extra", "body", "ok", "bounded"} {
		a, _, err := NewLocalTrialPreparationClients("https://config.example.invalid", "https://policy.example.invalid", pki.roots, pki.client, pki.serverPin, other.serverPin)
		if err != nil {
			t.Fatal(err)
		}
		requestJob := job
		if mode == "bounded" {
			requestJob.UntilMs += 30_000
		}
		var requests atomic.Int32
		a.(*trialPreparationClient).client.Transport = preparationReplyFunc(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			if requests.Add(1) != 1 || r.URL.Path != trialPrepareCONFIG || r.Method != "POST" || len(r.Header) != 1 || r.GetBody != nil {
				return nil, enrollment.ErrDenied
			}
			posted, ok := readTrialPreparation(r)
			if !ok || posted != w {
				return nil, enrollment.ErrDenied
			}
			resp := &http.Response{StatusCode: 204, Body: http.NoBody, Header: http.Header{"Cache-Control": {"no-store"}}, Request: r}
			switch mode {
			case "redirect":
				resp.StatusCode = 302
				resp.Header.Set("Location", "https://other.example.invalid")
			case "location":
				resp.Header.Set("Location", "https://other.example.invalid")
			case "content":
				resp.ContentLength = 1
				resp.Body = io.NopCloser(strings.NewReader("x"))
			case "body":
				resp.Body = io.NopCloser(strings.NewReader("x"))
			case "extra":
				resp.Header.Set("Set-Cookie", "fixture")
			case "missing":
				resp.Header.Del("Cache-Control")
			case "duplicate":
				resp.Header.Add("Cache-Control", "public")
			case "encoding":
				resp.Header.Set("Content-Encoding", "gzip")
			}
			return resp, nil
		})
		if success := a.PrepareLocalTrial(t.Context(), requestJob, at) == nil; success != (mode == "ok" || mode == "bounded") || requests.Load() != 1 {
			t.Fatal("unexpected receipt", mode)
		}
	}
}

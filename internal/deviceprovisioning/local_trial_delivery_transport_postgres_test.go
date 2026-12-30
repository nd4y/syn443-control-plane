//go:build postgres

package deviceprovisioning

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

type trialDeliveryTransportPeer struct {
	calls         atomic.Int32
	lost, invalid atomic.Bool
}

func (p *trialDeliveryTransportPeer) check(t *testing.T, calls int32, lost bool) {
	t.Helper()
	if p == nil || p.invalid.Load() {
		t.Fatal("invalid authenticated trial delivery exchange")
	}
	if p.calls.Load() != calls || p.lost.Load() != lost {
		t.Fatalf("delivery reads=%d lost=%t, want reads=%d lost=%t", p.calls.Load(), p.lost.Load(), calls, lost)
	}
}

// Use separate test roots for Enrollment and the router. Neither endpoint
// shares its certificate, trust store or listener with the preparation stages.
func startTrialDeliveryTransportPeer(t *testing.T, now func() time.Time, router *LocalTrialRouter,
	loseFirst bool) (enrollment.LocalTrialDeliverySource, *trialDeliveryTransportPeer) {
	t.Helper()
	caller, owner := newRouteActivationPKI(t), newRouteActivationPKI(t)
	pin := caller.clientPin
	server, err := NewLocalTrialDeliveryServer(router, func(context.Context) (time.Time, error) {
		return now(), nil
	}, caller.roots, owner.server, pin)
	if err != nil || server == nil || server.Handler == nil || pin == owner.serverPin {
		t.Fatal("bind separate router listener")
	}
	peer := &trialDeliveryTransportPeer{}
	handle := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
			sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("DPoP")) != 0 || len(r.Header.Values("Cookie")) != 0 {
			peer.invalid.Store(true)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if peer.calls.Add(1) == 1 && loseFirst {
			reply := httptest.NewRecorder()
			handle.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: reply}, r)
			body := reply.Body.Bytes()
			defer clear(body)
			if reply.Code != http.StatusOK || len(body) == 0 || reply.Header().Get("Content-Length") != strconv.Itoa(len(body)) ||
				reply.Header().Get("Cache-Control") != "no-store" {
				peer.invalid.Store(true)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			// Lose a complete router result before the first byte leaves the
			// listener. The device proof was already committed by Enrollment.
			peer.lost.Store(true)
			panic(http.ErrAbortHandler)
		}
		handle.ServeHTTP(w, r)
	})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("open router loopback listener")
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		closed := server.Close()
		if !errors.Is(<-done, http.ErrServerClosed) || closed != nil {
			t.Error("authenticated router did not shut down cleanly")
		}
	})
	client, err := NewLocalTrialDeliveryClient("https://"+listener.Addr().String(), owner.roots, caller.client, owner.serverPin)
	if err != nil || client == nil {
		t.Fatal("bind pinned Enrollment delivery client")
	}
	return client, peer
}

// Enrollment calls the client synchronously. Keep the actual returned
// slice until the HTTP response so that both success and denial must clear it.
type trialDeliveryTransportObservation struct {
	source    enrollment.LocalTrialDeliverySource
	last      enrollment.LocalTrialDeliveryResult
	err       error
	afterRead func()
}

func (o *trialDeliveryTransportObservation) DeliverLocalTrial(ctx context.Context, req enrollment.LocalTrialDeliveryRequest,
	now time.Time) (enrollment.LocalTrialDeliveryResult, error) {
	o.last, o.err = o.source.DeliverLocalTrial(ctx, req, now)
	if o.err == nil && o.afterRead != nil {
		o.afterRead()
	}
	return o.last, o.err
}

func (o *trialDeliveryTransportObservation) checkCleared(t *testing.T, c *trialDeliveryCase) {
	t.Helper()
	got := o.last
	if o.err != nil || got.Review.AdmissionID != c.x.id || got.Trial != c.approval.Trial || got.Permit != c.permit ||
		got.UntilMs <= c.x.f.now().UnixMilli() || len(got.Candidate) == 0 {
		t.Fatal("expected the original unexpired delivery before the Enrollment fence")
	}
	for _, b := range got.Candidate {
		if b != 0 {
			t.Fatal("Enrollment retained the transferred candidate")
		}
	}
}

func TestLocalTrialDeliveryTransportRequiresFreshProofAfterLostResponse(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixtureWithClock(t, trialClockPolicyForTest(1, 30_000, 60_000))
	c := trialDeliveryFromPolicy(t, x)
	c.issue(t)
	f := x.f
	enableTrialReady(t, f.control)
	open := trialReaderInputsFor(x).factory(t)
	f.device.Roots["joined-policy"] = &x.policyKey.PublicKey
	x.policyKey.D.SetInt64(0)
	if x.signer.key.D.Sign() != 0 || c.issuer.key.D.Sign() != 0 {
		t.Fatal("expected both signing owners to have withdrawn")
	}
	var opened atomic.Int32
	router, err := NewLocalTrialRouter(f.control, func(ctx context.Context, id string) (*LocalTrialDelivery, error) {
		if id != x.id || ctx.Err() != nil {
			return nil, enrollment.ErrDenied
		}
		opened.Add(1)
		return open(ctx, id)
	})
	if err != nil {
		t.Fatal("bind retained delivery to the current installation")
	}
	client, peer := startTrialDeliveryTransportPeer(t, f.now, router, true)
	observed := &trialDeliveryTransportObservation{source: client}
	if err := f.device.InstallLocalTrialDelivery(t.Context(), observed); err != nil {
		t.Fatal("install authenticated transport on the isolated device API")
	}
	audit := trialReviewAudit(t)
	check := func(want int32) {
		t.Helper()
		peer.check(t, want, true)
		if opened.Load() != want {
			t.Fatal("unexpected number of authenticated reader opens", opened.Load())
		}
		c.checkReviewUnchanged(t, audit)
	}
	request := func() *http.Request {
		return f.deviceRequest(t, http.MethodPost, trialDeliveryPath, x.witness, f.n.f.phone)
	}
	first := request()
	proof := first.Header.Get("DPoP")
	checkTrialDeliveryUnavailable(t, c.sendReviewRequest(first))
	checkTrialRouterDenial(t, observed.last, observed.err)
	check(1)

	replay := request()
	replay.Header.Set("DPoP", proof)
	denied := c.sendReviewRequest(replay)
	var failure map[string]string
	if denied.Code != http.StatusUnauthorized || identity.DecodeConfiguration(denied.Body.Bytes(), &failure) != nil ||
		len(failure) != 1 || failure["code"] != "proof_replayed" {
		t.Fatal("a lost response did not consume the original device proof", denied.Code)
	}
	check(1)
	retry := request()
	if proof == "" || retry.Header.Get("DPoP") == proof {
		t.Fatal("expected a fresh purpose-bound proof")
	}
	delivered := c.sendReviewRequest(retry)
	defer clear(delivered.Body.Bytes())
	c.checkHTTP(t, delivered)
	observed.checkCleared(t, c)
	check(2)

	// Advance the live epoch only after the router and client both accepted
	// the result. Enrollment must discard it before writing the device reply.
	epoch := f.head.Load()
	observed.afterRead = func() {
		got := observed.last
		if got.Permit == c.permit && got.Trial == c.approval.Trial && localtrial.MatchCompiledCandidate(got.Trial, got.Candidate) == nil {
			f.head.Add(1)
		}
	}
	checkTrialDeliveryUnavailable(t, c.sendReviewRequest(request()))
	if f.head.Load() != epoch+1 {
		t.Fatal("did not withdraw authority after successful mTLS delivery")
	}
	observed.checkCleared(t, c)
	check(3)

	// A fresh proof cannot revive the old witness in the new epoch.
	observed.afterRead = nil
	retired := c.sendReviewRequest(request())
	var refused map[string]string
	if retired.Code != http.StatusForbidden || identity.DecodeConfiguration(retired.Body.Bytes(), &refused) != nil ||
		len(refused) != 1 || refused["code"] != "access_denied" {
		t.Fatal("withdrawn witness was not rejected by Enrollment", retired.Code)
	}
	check(3)
	f.counts(t, 1, 1, 2)
}

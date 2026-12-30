//go:build postgres

package deviceprovisioning

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

type trialPreparationPeers struct {
	config, policy   atomic.Int32
	dropped, invalid atomic.Bool
}

func (p *trialPreparationPeers) check(t *testing.T, config, policy int32, dropped bool) {
	t.Helper()
	if p == nil || p.invalid.Load() {
		t.Fatal("missing or invalid authenticated owner exchange")
	}
	if p.config.Load() != config || p.policy.Load() != policy || p.dropped.Load() != dropped {
		t.Fatalf("owner calls CONFIG=%d POLICY=%d lost=%t, want CONFIG=%d POLICY=%d lost=%t",
			p.config.Load(), p.policy.Load(), p.dropped.Load(), config, policy, dropped)
	}
}

// Use separate server credentials and a third trust domain for the dispatcher.
// The real owner handlers run on TLS connections, including during recovery.
func startTrialPreparationPeers(t *testing.T, now func() time.Time, config, policy LocalTrialPreparationStage,
	loseConfig bool) (LocalTrialPreparationStage, LocalTrialPreparationStage, *trialPreparationPeers) {
	t.Helper()
	client, first, second := newRouteActivationPKI(t), newRouteActivationPKI(t), newRouteActivationPKI(t)
	roots := first.roots.Clone()
	other, err := x509.ParseCertificate(second.rootDER)
	if err != nil || first.serverPin == second.serverPin || first.serverPin == client.clientPin || second.serverPin == client.clientPin {
		t.Fatal("expected independent owner and dispatcher certificates")
	}
	roots.AddCert(other)
	clientPin := client.clientPin
	peers := &trialPreparationPeers{}
	clock := func(context.Context) (time.Time, error) { return now(), nil }
	start := func(stage LocalTrialPreparationStage, certificate tls.Certificate, calls *atomic.Int32, lose bool) string {
		t.Helper()
		server, err := NewLocalTrialPreparationServer(stage, clock, client.roots, certificate, clientPin)
		if err != nil || server == nil || server.Handler == nil {
			t.Fatal("open authenticated owner")
		}
		handle := server.Handler
		server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
				sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != clientPin {
				peers.invalid.Store(true)
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if lose && !peers.dropped.Load() {
				reply := httptest.NewRecorder()
				handle.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: reply}, r)
				calls.Add(1)
				if reply.Code != http.StatusNoContent || reply.Body.Len() != 0 || !peers.dropped.CompareAndSwap(false, true) {
					peers.invalid.Store(true)
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				// CONFIG has returned success. Close this connection before
				// net/http sends any headers or a synthetic default response.
				panic(http.ErrAbortHandler)
			}
			handle.ServeHTTP(w, r)
			calls.Add(1)
		})
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal("open owner loopback listener")
		}
		done := make(chan error, 1)
		go func() { done <- server.ServeTLS(listener, "", "") }()
		t.Cleanup(func() {
			closed := server.Close()
			if !errors.Is(<-done, http.ErrServerClosed) || closed != nil {
				t.Error("authenticated owner did not shut down cleanly")
			}
		})
		return "https://" + listener.Addr().String()
	}
	configOrigin := start(config, first.server, &peers.config, loseConfig)
	policyOrigin := start(policy, second.server, &peers.policy, false)
	configClient, policyClient, err := NewLocalTrialPreparationClients(configOrigin, policyOrigin, roots, client.client, first.serverPin, second.serverPin)
	if err != nil || configOrigin == policyOrigin || !distinctTrialStages(configClient, policyClient) {
		t.Fatal("bind separate pinned owner channels")
	}
	return configClient, policyClient, peers
}

func TestLocalTrialPreparationTransportRecoversCommittedProjection(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	f := x.f
	enableTrialReady(t, f.control)
	issuer, _ := x.issuer(t, f.control.Verifier)
	configOwner, policyOwner := trialPreparationStages(t, x.id, x.signer, issuer)
	config, policyClient, peers := startTrialPreparationPeers(t, f.now, configOwner, policyOwner, true)
	if err := f.control.InstallLocalTrialPreparation(config, policyClient); err != nil {
		t.Fatal("install authenticated owner channels")
	}

	// A separately opened reader cannot create either first record.
	observer, _ := x.issuer(t, f.control.Verifier)
	observer.key.D.SetInt64(0)
	x.policyKey.D.SetInt64(0)
	expectUnavailableTrialPreparation(t, x)
	peers.check(t, 1, 0, true)
	x.check(t, 1, 1, 0)
	x.signer.key.D.SetInt64(0)
	projected, err := observer.owner.Current(t.Context(), x.id, f.now())
	if err != nil || projected.Admission.ID != x.id || projected.Approval.Compact == "" || projected.Permit != (LocalTrialFirstCompact{}) {
		t.Fatal("lost response did not leave exactly one authenticated CONFIG projection")
	}
	projectedAudit := trialReviewAudit(t)

	initial := trialAdmissionView(t, f.call(t))
	peers.check(t, 1, 1, true)
	x.check(t, 1, 1, 1)
	issuer.key.D.SetInt64(0)
	issued, err := observer.owner.Current(t.Context(), x.id, f.now())
	if err != nil || initial.AdmissionID != x.id || !sameLocalTrialPolicy(projected, issued) || issued.Permit.Compact == "" {
		t.Fatal("retry failed to issue against the retained first approval")
	}
	at := f.now()
	binding, err := issued.binding(x.id, at)
	if err != nil {
		t.Fatal("bind retained CONFIG approval")
	}
	verified, err := policy.VerifyLocalTrialIssuance(issued.Permit.Compact, issued.Approval.Compact, issued.Trial, binding,
		localtrial.Window{LowerMs: at.UnixMilli(), UpperMs: at.UnixMilli()}, x.roots, observer.policyRoots)
	if err != nil || verified.ApprovalHash != projected.Approval.Hash || verified.PermitHash != issued.Permit.Hash {
		t.Fatal("recovered issuance failed signature or digest verification")
	}

	// Exactly the new issuance audit may differ from the committed projection.
	var unchanged string
	err = fixtureOwner.QueryRowContext(t.Context(), `SELECT encode(sha256(convert_to(
 jsonb_agg(to_jsonb(a) ORDER BY a.id)::text,'UTF8')),'hex') FROM catalog_audit a
 WHERE a.request_id IS DISTINCT FROM $1 OR a.action IS DISTINCT FROM 'configuration.local-trial.issue'`, x.id).Scan(&unchanged)
	if err != nil || unchanged != projectedAudit {
		t.Fatal("recovery changed existing audit entries")
	}
	audit := trialReviewAudit(t)
	retry := trialAdmissionView(t, f.call(t))
	peers.check(t, 1, 2, true)
	again, err := observer.owner.Current(t.Context(), x.id, f.now())
	if err != nil || again != issued || retry != initial || trialReviewAudit(t) != audit {
		t.Fatal("retry with both signers withdrawn changed the first issuance")
	}
	f.counts(t, 1, 1, 2)
	x.check(t, 1, 1, 1)
}

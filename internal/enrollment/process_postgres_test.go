//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/overlay"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func privateJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, e := json.Marshal(value)
	if e != nil || os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("private fixture file")
	}
}
func startProcess(t *testing.T, binary string, env []string) (stop func(), logs *bytes.Buffer) {
	t.Helper()
	absolute, e := filepath.Abs(filepath.Join(os.Getenv("SYN443_TEST_BINARY_DIR"), binary))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(absolute); e != nil {
		t.Fatal("fixture binary missing")
	}
	cmd := exec.Command(absolute)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "PGPASSWORD=") || strings.HasPrefix(entry, "POSTGRES_PASSWORD=") || strings.HasPrefix(entry, "SYN443_TEST_DATABASE=") || strings.HasPrefix(entry, "SYN443_TEST_ADMIN_PASSWORD=") {
			continue
		}
		cmd.Env = append(cmd.Env, entry)
	}
	cmd.Env = append(cmd.Env, env...)
	logs = &bytes.Buffer{}
	cmd.Stdout = logs
	cmd.Stderr = logs
	if e = cmd.Start(); e != nil {
		t.Fatal("fixture process failed to start")
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
	t.Cleanup(stop)
	return stop, logs
}

func TestActualAPIPublisherProcessesAndRestart(t *testing.T) {
	for _, secure := range []bool{false, true} {
		name := "http"
		if secure {
			name = "https-with-loopback-identity-fixture"
		}
		t.Run(name, func(t *testing.T) { actualAPIPublisherProcessesAndRestart(t, secure) })
	}
}
func TestActualManagedAPIPublisherAndProviderWorkerProcesses(t *testing.T) {
	actualAPIPublisherProcessesAndRestart(t, true, true)
}
func actualAPIPublisherProcessesAndRestart(t *testing.T, secure bool, managed ...bool) {
	withBroker := len(managed) == 1 && managed[0]
	f := newFixture(t, 1)
	f.now = time.Now().UTC().Truncate(time.Second)
	rsaKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	var issuer string
	idp := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/test/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": issuer + "/protocol/openid-connect/certs"})
		case "/realms/test/protocol/openid-connect/certs":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "fixture", "n": b64.EncodeToString(rsaKey.N.Bytes()), "e": "AQAB"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	issuer = "http://" + idp.Listener.Addr().String() + "/realms/test"
	idp.Start()
	defer idp.Close()
	f.grant.Issuer = issuer
	f.grant.Until = f.now.Unix() + 7200
	if withBroker {
		engine := []byte(`{"outbounds":[{"type":"netbird","tag":"home","management_url":"https://overlay.example.invalid","managed":{"overlayId":"home","resourceId":"fixture-resource","networkId":"fixture-network","identityEpoch":1,"setupReference":"caller-reference-is-not-authority","setupVersion":1}}],"route":{"final":"home"}}`)
		engine = []byte(strings.Replace(string(engine), "caller-reference-is-not-authority", random(), 1))
		sum := sha256.Sum256(engine)
		f.grant.Template.EngineConfigB64 = b64.EncodeToString(engine)
		f.grant.Template.ContentHash = fmt.Sprintf("%x", sum)
		f.grant.OverlayGroups = map[string][]string{"fixture-resource": {"group-a"}}
	}
	if e = Authorize(context.Background(), fixtureOwner, f.grant, f.now); e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := listener.Addr().String()
	listener.Close()
	origin := "http://" + address
	if secure {
		origin = "https://" + address
	}
	public, _ := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
	config := Config{Listen: address, Origin: origin, Issuer: issuer, Audience: "syn443-api", ClientID: "syn443-android", Database: fixtureAPIDSN, EncryptionKey: base64.StdEncoding.EncodeToString(f.encryption), Roots: map[string]string{"fixture-root": base64.StdEncoding.EncodeToString(public)}, FixtureHTTP: true}
	if withBroker {
		config.OverlayServiceID = "fixture-service"
		config.OverlayBrokerEnabled = true
	}
	dir := t.TempDir()
	apiFile := filepath.Join(dir, "api.json")
	client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if secure {
		fixture := httptest.NewTLSServer(http.NotFoundHandler())
		certificate := fixture.TLS.Certificates[0]
		fixture.Close()
		config.Certificate = filepath.Join(dir, "server.crt")
		config.CertificateKey = filepath.Join(dir, "server.key")
		keyDER, e := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
		if e != nil {
			t.Fatal("fixture TLS key")
		}
		if os.WriteFile(config.Certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}), 0600) != nil || os.WriteFile(config.CertificateKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600) != nil {
			t.Fatal("fixture TLS files")
		}
		cert, e := x509.ParseCertificate(certificate.Certificate[0])
		if e != nil {
			t.Fatal("fixture certificate")
		}
		roots := x509.NewCertPool()
		roots.AddCert(cert)
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	}
	privateJSON(t, apiFile, config)
	stopAPI, apiLog := startProcess(t, "enrollment-api", []string{"SYN443_ENROLLMENT_CONFIG=" + apiFile})
	waitForAPI := func() {
		t.Helper()
		for i := 0; i < 50; i++ {
			r, err := client.Get(origin + "/readyz")
			if err == nil {
				r.Body.Close()
				if r.StatusCode == http.StatusOK {
					break
				}
			}
			if i == 49 {
				t.Fatal("API database readiness failed")
			}
			time.Sleep(100 * time.Millisecond)
		}
		for _, check := range []struct {
			path string
			want int
		}{{"/livez", http.StatusOK}, {"/v1/device/policy", http.StatusUnauthorized}} {
			r, err := client.Get(origin + check.path)
			if err != nil {
				t.Fatal(err)
			}
			r.Body.Close()
			if r.StatusCode != check.want {
				t.Fatalf("%s returned %d, want %d", check.path, r.StatusCode, check.want)
			}
		}
	}
	waitForAPI()
	k := key(t)
	thumb, _ := identity.PublicJWK(&k.PublicKey).Thumbprint()
	jwtHeader, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "fixture", "typ": "JWT"})
	jwtClaims, _ := json.Marshal(map[string]any{"iss": issuer, "sub": f.grant.Subject, "aud": "syn443-api", "azp": "syn443-android", "iat": time.Now().Unix(), "exp": time.Now().Unix() + 300, "cnf": map[string]string{"jkt": thumb}})
	input := b64.EncodeToString(jwtHeader) + "." + b64.EncodeToString(jwtClaims)
	sum := sha256.Sum256([]byte(input))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
	token := input + "." + b64.EncodeToString(sig)
	call := func(method, path, token, nonce, proof string, body []byte) (int, http.Header, []byte) {
		t.Helper()
		if proof == "" {
			proof = signed(t, k, method, origin+path, token, nonce, body, time.Now())
		}
		req, _ := http.NewRequest(method, origin+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", proof)
		if method == "POST" {
			req.Header.Set("Content-Type", "application/json")
		}
		r, e := client.Do(req)
		if e != nil {
			t.Fatal("API transport failed")
		}
		defer r.Body.Close()
		raw, e := io.ReadAll(io.LimitReader(r.Body, 524289))
		if e != nil || len(raw) > 524288 {
			t.Fatal("API response limit")
		}
		return r.StatusCode, r.Header, raw
	}
	caps := []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}
	if withBroker {
		caps = append(caps, "overlay.credentials.v1")
	}
	raw, _ := json.Marshal(Request{random(), identity.PublicJWK(&k.PublicKey), caps})
	status, h, _ := call("POST", "/v1/devices/enroll", token, "", "", raw)
	if status != 401 || h.Get("DPoP-Nonce") == "" {
		t.Fatal("real nonce challenge")
	}
	status, _, response := call("POST", "/v1/devices/enroll", token, h.Get("DPoP-Nonce"), "", raw)
	if status != 200 {
		t.Fatal("real enrollment failed", status)
	}
	var session Session
	if identity.Decode(response, &session, true) != nil {
		t.Fatal("real session response")
	}
	proof := signed(t, k, "GET", origin+"/v1/device/policy", session.AccessToken, session.Nonce, nil, time.Now())
	status, pendingHeaders, pendingBody := call("GET", "/v1/device/policy", session.AccessToken, session.Nonce, proof, nil)
	var pending map[string]string
	if status != http.StatusAccepted || pendingHeaders.Get("Retry-After") != "2" ||
		json.Unmarshal(pendingBody, &pending) != nil || len(pending) != 1 || pending["code"] != "provisioning_pending" {
		t.Fatal("assignment without a running publisher must report pending with retry advice")
	}
	stopAPI()
	if bytes.Contains(apiLog.Bytes(), []byte(token)) || bytes.Contains(apiLog.Bytes(), []byte(session.AccessToken)) {
		t.Fatal("API token in process output")
	}
	stopAPI, currentAPILog := startProcess(t, "enrollment-api", []string{"SYN443_ENROLLMENT_CONFIG=" + apiFile})
	defer stopAPI()
	waitForAPI()
	status, _, _ = call("GET", "/v1/device/policy", session.AccessToken, session.Nonce, proof, nil)
	if status != 401 {
		t.Fatal("proof replay survived process restart")
	}
	status, _, _ = call("GET", "/v1/device/policy", session.AccessToken, session.Nonce, "", nil)
	if status != 202 {
		t.Fatal("durable device session lost")
	}
	workerFile := filepath.Join(dir, "worker.json")
	config.Database = fixturePublisherDSN
	privateJSON(t, workerFile, config)
	grantFile := filepath.Join(dir, "grants.json")
	expired := f.grant
	expired.Subject = "expired-fixture-owner"
	expired.Until = f.now.Add(-time.Minute).Unix()
	privateJSON(t, grantFile, []Grant{expired, f.grant})
	keyFile := filepath.Join(dir, "signing.pem")
	der, _ := x509.MarshalPKCS8PrivateKey(f.key)
	if os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600) != nil {
		t.Fatal("private signer fixture")
	}
	workerEnv := []string{"SYN443_ENROLLMENT_CONFIG=" + workerFile, "SYN443_ENROLLMENT_GRANTS=" + grantFile, "SYN443_POLICY_SIGNING_KEY_FILE=" + keyFile, "SYN443_POLICY_KEY_ID=fixture-root"}
	if withBroker {
		metadataFile := filepath.Join(dir, "overlay-metadata.json")
		privateJSON(t, metadataFile, []BrokerPolicyResource{{ResourceID: "fixture-resource", Revision: 1, AccountID: "account-a", ManagementOrigin: "https://overlay.example.invalid", NetworkID: "fixture-network", Groups: []string{"group-a"}}})
		workerEnv = append(workerEnv, "SYN443_OVERLAY_POLICY_RESOURCES="+metadataFile)
	}
	stopWorker, workerLog := startProcess(t, "enrollment-worker", workerEnv)
	var bundle []byte
	published := false
	for i := 0; i < 40; i++ {
		status, _, bundle = call("GET", "/v1/device/policy", session.AccessToken, session.Nonce, "", nil)
		if status == 200 {
			published = true
			break
		}
		if status != 202 {
			t.Fatal("publication failed", status)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !published {
		t.Fatal("publication worker did not deliver")
	}
	if _, e = policy.VerifyBound(string(bundle), map[string]*ecdsa.PublicKey{"fixture-root": &f.key.PublicKey}, session.DeviceID, thumb, time.Now()); e != nil {
		t.Fatal("real signed publication")
	}
	if withBroker {
		payload, e := policy.VerifyBound(string(bundle), map[string]*ecdsa.PublicKey{"fixture-root": &f.key.PublicKey}, session.DeviceID, thumb, time.Now())
		if e != nil {
			t.Fatal(e)
		}
		engine, _ := base64.RawURLEncoding.DecodeString(payload.EngineConfigB64)
		var doc struct {
			Outbounds []struct {
				Managed ManagedOverlayReference `json:"managed"`
			} `json:"outbounds"`
		}
		if json.Unmarshal(engine, &doc) != nil || len(doc.Outbounds) != 1 {
			t.Fatal("actual materialized engine")
		}
		ref := doc.Outbounds[0].Managed
		binding := overlay.CredentialBinding{Address: overlay.Address{ServiceID: config.OverlayServiceID, OwnerTag: overlayOwner(config.OverlayServiceID, issuer, f.grant.Subject), DeviceID: session.DeviceID, OverlayID: ref.OverlayID, Provider: "netbird", ResourceID: ref.ResourceID, NetworkID: ref.NetworkID, IdentityEpoch: ref.IdentityEpoch, ManagementURL: "https://overlay.example.invalid"}, KeyThumbprint: thumb, Reference: ref.SetupReference, Version: ref.SetupVersion, SecurityEpoch: payload.SecurityEpoch, OfflineUntilMs: payload.OfflineUntilMs}
		namespace, _ := overlay.Namespace(binding.Address)
		request, _ := json.Marshal(OverlayRequest{random(), namespace, ref.SetupReference, ref.SetupVersion})
		status, _, _ = call("POST", "/v1/device/overlay/fetch", session.AccessToken, session.Nonce, "", request)
		if status != 202 {
			t.Fatal("reserved process grant was not pending", status)
		}
		var creates atomic.Int32
		var providerRequests atomic.Int32
		var idValue [16]byte
		if _, e = rand.Read(idValue[:]); e != nil {
			t.Fatal(e)
		}
		setup := fmt.Sprintf("%x-%x-%x-%x-%x", idValue[:4], idValue[4:6], idValue[6:8], idValue[8:10], idValue[10:])
		var operationName string
		var providerExpiry, registeredAt time.Time
		var disabled, keyRemoved, peerRemoved bool
		var recoveryAllowed, recoveredDisable bool
		var disablePuts, peerReads, auditReads, removedKeyReads int
		var providerMu sync.Mutex
		provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			providerRequests.Add(1)
			providerMu.Lock()
			defer providerMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			respond := func(value any) { _ = json.NewEncoder(w).Encode(value) }
			used := 0
			if !registeredAt.IsZero() {
				used = 1
			}
			switch r.Method + " " + r.URL.Path {
			case "GET /api/accounts":
				respond([]map[string]string{{"id": "account-a"}})
				return
			case "POST /api/setup-keys":
				creates.Add(1)
				var body struct {
					Name   string   `json:"name"`
					Type   string   `json:"type"`
					Limit  int      `json:"usage_limit"`
					Groups []string `json:"auto_groups"`
				}
				if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body) != nil ||
					body.Type != "one-off" || body.Limit != 1 || len(body.Groups) != 1 || body.Groups[0] != "group-a" ||
					!strings.HasPrefix(body.Name, "syn443-") || operationName != "" {
					t.Error("invalid or repeated provider enrollment")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				operationName = body.Name
				providerExpiry = time.Now().UTC().Add(24 * time.Hour)
			case "GET /api/setup-keys/key-a":
				if disabled && !recoveryAllowed {
					// Even a slow test runner cannot let the first worker finish
					// reconciliation before its replacement starts.
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if keyRemoved {
					removedKeyReads++
					if removedKeyReads == 1 {
						// The provider acknowledges DELETE before the read replica
						// catches up. A later job must check for absence again.
						break
					}
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if disabled {
					recoveredDisable = true
				}
			case "PUT /api/setup-keys/key-a":
				disablePuts++
				var body struct {
					Revoked bool `json:"revoked"`
				}
				if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body) != nil || !body.Revoked || disabled || used != 1 {
					t.Error("unexpected provider-key disable")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				// The worker must commit its observation before the first
				// mutation, independently of any response from the provider.
				var committed bool
				if err := fixtureOwner.QueryRowContext(r.Context(), `SELECT state='disabled' AND provider_used=1
 AND secret IS NULL AND peer_evidence IS NULL AND lease<>'' AND provider_id='key-a'
 AND 'syn443-' || operation=$4 FROM identity_overlay_broker
 WHERE device=$1 AND reference=$2 AND version=$3`, session.DeviceID, ref.SetupReference, ref.SetupVersion, operationName).Scan(&committed); err != nil || !committed {
					t.Error("provider use was not durable before disable")
					w.WriteHeader(http.StatusConflict)
					return
				}
				disabled = true
				// Apply the mutation, then drop the TLS response before any headers.
				panic(http.ErrAbortHandler)
			case "GET /api/events/audit":
				auditReads++
				if !disabled || !recoveredDisable || keyRemoved {
					t.Error("unexpected audit after retention or before disable")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				respond([]map[string]any{{"id": "event-a", "timestamp": registeredAt, "activity_code": "peer.setupkey.add",
					"initiator_id": "key-a", "target_id": "peer-a", "meta": map[string]string{"setup_key_name": operationName}}})
				return
			case "GET /api/peers/peer-a":
				peerReads++
				if peerRemoved && peerReads == 3 {
					// A failed confirmation must keep the persisted receipt
					// available for the next worker iteration.
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if peerRemoved || registeredAt.IsZero() {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				respond(map[string]any{"id": "peer-a", "created_at": registeredAt})
				return
			case "DELETE /api/setup-keys/key-a":
				if keyRemoved || !disabled || peerReads != 1 || peerRemoved {
					t.Error("provider key removed before ownership check")
				}
				keyRemoved = true
				w.WriteHeader(http.StatusNoContent)
				return
			case "DELETE /api/peers/peer-a":
				if peerRemoved || !keyRemoved || peerReads != 2 {
					t.Error("peer removed without a fresh creation check")
				}
				peerRemoved = true
				w.WriteHeader(http.StatusNoContent)
				return
			default:
				t.Error("unexpected provider route")
				w.WriteHeader(http.StatusNotFound)
				return
			}
			result := map[string]any{"id": "key-a", "name": operationName, "type": "one-off", "valid": used == 0 && !disabled, "revoked": disabled, "used_times": used, "usage_limit": 1, "auto_groups": []string{"group-a"}, "expires": providerExpiry}
			if r.Method == http.MethodPost {
				result["key"] = setup
			}
			respond(result)
		}))
		defer provider.Close()
		providerConfig := BrokerRuntimeConfig{Database: fixtureBrokerDSN, EncryptionKey: config.EncryptionKey, FixtureLoopback: true, Resources: []BrokerResource{{ResourceID: "fixture-resource", Revision: 1, AccountID: "account-a", APIOrigin: provider.URL, ManagementOrigin: "https://overlay.example.invalid", NetworkID: "fixture-network", Groups: []string{"group-a"}, Token: "synthetic-netbird-management-token", RootCA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})), AllowedNetworks: []string{"127.0.0.1/32"}}}}
		providerFile := filepath.Join(dir, "provider-worker.json")
		privateJSON(t, providerFile, providerConfig)
		t.Run("readiness_preserves_pending_provider_work", func(t *testing.T) {
			runReadiness := func(file string, code int, want string, args ...string) {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				binary := filepath.Join(os.Getenv("SYN443_TEST_BINARY_DIR"), "overlay-worker")
				cmd := exec.CommandContext(ctx, binary, args...)
				cmd.Env = []string{"SYN443_OVERLAY_BROKER_CONFIG=" + file}
				output, err := cmd.CombinedOutput()
				if ctx.Err() != nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code ||
					(err == nil) != (code == 0) || string(output) != want+"\n" {
					t.Fatal("unexpected readiness exit or diagnostic")
				}
			}
			runReadiness(providerFile, 0, "overlay_worker_ready", "--check-ready")
			catalog := providerConfig
			catalog.Resources = nil
			catalog.ResourceCatalog = true
			catalogKey := sha256.Sum256(append([]byte("synthetic catalog key"), f.encryption...))
			catalog.ResourceEncryptionKey = base64.StdEncoding.EncodeToString(catalogKey[:])
			catalogFile := filepath.Join(dir, "catalog-worker.json")
			privateJSON(t, catalogFile, catalog)
			runReadiness(catalogFile, 0, "overlay_worker_ready", "--check-ready")
			catalog.Database = fixtureAPIDSN
			wrongRole := filepath.Join(dir, "reader-worker.json")
			privateJSON(t, wrongRole, catalog)
			runReadiness(wrongRole, 1, "overlay_worker_failed", "--check-ready")
			runReadiness(providerFile, 2, "usage: overlay-worker [--check-ready]", "--check-read")
			if image := os.Getenv("SYN443_TEST_OVERLAY_IMAGE"); image != "" {
				t.Run("container_role_checks", func(t *testing.T) {
					for _, check := range []struct {
						file   string
						status int
						want   string
					}{{catalogFile, 0, "overlay_worker_ready"}, {wrongRole, 1, "overlay_worker_failed"}} {
						ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
						mount := filepath.Join(t.TempDir(), "config.json")
						// Hand just this synthetic, owner-readable file to the image's fixed UID.
						err := exec.CommandContext(ctx, "sudo", "-n", "install", "-m", "0400", "-o", "65532", "-g", "65532", "--", check.file, mount).Run()
						if err != nil {
							cancel()
							t.Fatal("cannot stage disposable config for the unprivileged worker")
						}
						cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--pull=never", "--network", "host",
							"--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges",
							"--mount", "type=bind,source="+mount+",target=/run/secrets/overlay-worker.json,readonly", image, "--check-ready")
						output, err := cmd.CombinedOutput()
						expired := ctx.Err() != nil
						cancel()
						if expired || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != check.status ||
							(err == nil) != (check.status == 0) || string(output) != check.want+"\n" {
							t.Fatal("container readiness returned an unexpected result")
						}
					}
				})
			}
			var queued bool
			if err := fixtureOwner.QueryRow(`SELECT state='queued' AND attempts=0 AND lease='' AND dispatched_ms=0 AND secret IS NULL
 FROM identity_overlay_broker WHERE device=$1 AND reference=$2 AND version=$3`, session.DeviceID, ref.SetupReference, ref.SetupVersion).Scan(&queued); err != nil || !queued || providerRequests.Load() != 0 {
				t.Fatal("preflight changed the reservation or contacted the provider")
			}
		})
		stopProvider, providerLog := startProcess(t, "overlay-worker", []string{"SYN443_OVERLAY_BROKER_CONFIG=" + providerFile})
		var delivered OverlayReply
		ready := false
		for i := 0; i < 7; i++ {
			status, _, response = call("POST", "/v1/device/overlay/fetch", session.AccessToken, session.Nonce, "", request)
			if status == 200 {
				if json.Unmarshal(response, &delivered) != nil {
					t.Fatal("actual overlay reply")
				}
				ready = true
				break
			}
			if status != 202 {
				t.Fatal("actual overlay delivery denied", status)
			}
			time.Sleep(2 * time.Second)
		}
		if !ready || creates.Load() != 1 {
			t.Fatal("actual provider/publisher pipeline did not deliver exactly once")
		}
		credential, e := overlay.VerifyCredential(delivered.Envelope, map[string]*ecdsa.PublicKey{"fixture-root": &f.key.PublicKey}, binding, time.Now())
		if e != nil || credential.Value != setup {
			t.Fatal("actual addressed credential invalid", e)
		}
		t.Run("registered_key_cleanup_and_device_retirement", func(t *testing.T) {
			// The provider fixture now reports a registration against that one
			// key. No device ACK is sent until both ciphertext copies are gone.
			providerMu.Lock()
			registeredAt = time.Now().UTC()
			providerMu.Unlock()
			waitFor := func(t *testing.T, want string) {
				t.Helper()
				deadline := time.Now().Add(15 * time.Second)
				pausedUntil := deadline.Add(time.Minute).UnixMilli()
				for time.Now().Before(deadline) {
					// Pin the disposable retry timer only after the first failed
					// disable has relinquished its lease. This also covers a slow
					// publisher clearing the second ciphertext. The next wait
					// advances this same timer once the replacement has started.
					if want == "disabled" {
						if _, err := fixtureOwner.Exec(`UPDATE identity_overlay_broker SET next_ms=$4
 WHERE device=$1 AND reference=$2 AND version=$3 AND state='disabled'
 AND lease='' AND lease_until_ms=0 AND provider_used=1 AND error_code='provider_unavailable'
 AND next_ms<>$4`, session.DeviceID, ref.SetupReference, ref.SetupVersion, pausedUntil); err != nil {
							t.Fatal("pause isolated provider retry", err)
						}
					}
					// Advance only the disposable provider retry timer. All leases,
					// authorization decisions and state transitions belong to the binaries.
					if _, err := fixtureOwner.Exec(`UPDATE identity_overlay_broker SET next_ms=0
 WHERE device=$1 AND reference=$2 AND version=$3 AND lease='' AND next_ms>0
 AND (state IN ('issued','registered') OR state='established' AND retire
 OR state='disabled' AND $4='established')`, session.DeviceID, ref.SetupReference, ref.SetupVersion, want); err != nil {
						t.Fatal("schedule isolated provider retry", err)
					}
					var ready bool
					if err := fixtureOwner.QueryRow(`SELECT b.state=$4 AND b.retire=($4='retired') AND
 b.provider_used=1 AND b.secret IS NULL AND g.envelope IS NULL
 AND CASE WHEN $4='disabled' THEN b.peer_evidence IS NULL AND b.lease='' AND b.lease_until_ms=0
 AND b.error_code='provider_unavailable' AND b.next_ms=$5 ELSE b.peer_evidence IS NOT NULL END
 AND (d.consumed_ms IS NOT NULL)=($4='retired')
 FROM identity_overlay_broker b JOIN identity_overlay_grants g USING(device,reference,version)
 JOIN identity_overlay_deliveries d USING(device,reference,version)
 WHERE b.device=$1 AND b.reference=$2 AND b.version=$3`, session.DeviceID, ref.SetupReference, ref.SetupVersion, want, pausedUntil).Scan(&ready); err != nil {
						t.Fatal("read isolated broker lifecycle", err)
					}
					if ready {
						return
					}
					time.Sleep(150 * time.Millisecond)
				}
				t.Fatal("managed provider lifecycle did not reach", want)
			}
			checkFetchClosed := func(t *testing.T) {
				t.Helper()
				code, _, data := call("POST", "/v1/device/overlay/fetch", session.AccessToken, session.Nonce, "", request)
				if code != http.StatusConflict || bytes.Contains(data, []byte(delivered.Envelope)) || bytes.Contains(data, []byte(setup)) {
					t.Fatal("provider-confirmed use allowed another fetch", code)
				}
			}
			if !t.Run("lost_disable_reply_and_worker_restart", func(t *testing.T) {
				waitFor(t, "disabled")
				stopProvider()
				providerMu.Lock()
				interrupted := disabled && disablePuts == 1 && creates.Load() == 1 && !recoveredDisable &&
					!keyRemoved && !peerRemoved && auditReads == 0 && peerReads == 0
				providerMu.Unlock()
				if !interrupted {
					t.Fatal("lost disable reply did not preserve the pending provider cleanup")
				}
				checkFetchClosed(t)

				providerMu.Lock()
				recoveryAllowed = true
				providerMu.Unlock()
				stopRecovery, recoveryLog := startProcess(t, "overlay-worker", []string{"SYN443_OVERLAY_BROKER_CONFIG=" + providerFile})
				waitFor(t, "established")
				stopRecovery()
				if strings.Contains(recoveryLog.String(), setup) || strings.Contains(recoveryLog.String(), providerConfig.Resources[0].Token) ||
					strings.Contains(recoveryLog.String(), delivered.Envelope) {
					t.Fatal("provider recovery exposed a credential")
				}
			}) {
				return
			}
			providerMu.Lock()
			preserved := disabled && recoveredDisable && disablePuts == 1 && creates.Load() == 1 &&
				keyRemoved && removedKeyReads == 2 && !peerRemoved && peerReads == 1 && auditReads == 1
			providerMu.Unlock()
			if !preserved {
				t.Fatal("key cleanup did not preserve the registered peer")
			}
			checkFetchClosed(t)
			for range 2 {
				code, _, data := call("POST", "/v1/device/overlay/consume", session.AccessToken, session.Nonce, "", request)
				var ack OverlayReply
				if code != http.StatusOK || identity.Decode(data, &ack, true) != nil || !ack.Consumed || ack.Envelope != "" {
					t.Fatal("late erasure ACK or idempotent retry failed", code)
				}
			}
			code, _, data := call("GET", "/v1/device/policy", session.AccessToken, session.Nonce, "", nil)
			if code != http.StatusOK || !bytes.Equal(data, bundle) {
				t.Fatal("credential cleanup changed the signed policy", code)
			}
			revoke, _ := json.Marshal(map[string]string{"requestId": random()})
			for range 2 {
				code, _, _ = call("POST", "/v1/device/revoke", session.AccessToken, session.Nonce, "", revoke)
				if code != http.StatusNoContent {
					t.Fatal("device revoke or idempotent retry failed", code)
				}
			}
			code, _, _ = call("GET", "/v1/device/policy", session.AccessToken, session.Nonce, "", nil)
			if code != http.StatusForbidden {
				t.Fatal("revoked device retained policy access", code)
			}
			// A fresh worker must use the saved receipt. The audit endpoint is
			// unavailable after key deletion and cannot authorize another peer.
			stopRestored, restoredLog := startProcess(t, "overlay-worker", []string{"SYN443_OVERLAY_BROKER_CONFIG=" + providerFile})
			waitFor(t, "retired")
			stopRestored()
			providerMu.Lock()
			retired := peerRemoved && peerReads == 4 && removedKeyReads == 3 && auditReads == 1 && creates.Load() == 1 && disablePuts == 1
			providerMu.Unlock()
			if !retired || strings.Contains(restoredLog.String(), setup) || strings.Contains(restoredLog.String(), providerConfig.Resources[0].Token) {
				t.Fatal("retirement failed or exposed a provider secret")
			}
		})
		stopProvider()
		stopWorker()
		stopAPI()
		for _, output := range []*bytes.Buffer{currentAPILog, providerLog, workerLog} {
			if strings.Contains(output.String(), setup) || strings.Contains(output.String(), providerConfig.Resources[0].Token) || strings.Contains(output.String(), delivered.Envelope) {
				t.Fatal("provider/credential secret in process diagnostics")
			}
		}
	}
	stopWorker()
	if !strings.Contains(workerLog.String(), "enrollment_worker_expired_grants_skipped") {
		t.Fatal("the real worker did not report discarding the expired grant")
	}
	if !withBroker {
		t.Run("ready_delivery_survives_publisher_outage_and_api_restart", func(t *testing.T) {
			roots := map[string]*ecdsa.PublicKey{"fixture-root": &f.key.PublicKey}
			readCurrent := func() {
				t.Helper()
				status, header, current := call("GET", "/v1/device/policy", session.AccessToken, session.Nonce, "", nil)
				if status != http.StatusOK || !bytes.Equal(current, bundle) || header.Get("Cache-Control") != "no-store" {
					t.Fatal("API did not independently deliver the original policy", status)
				}
				issued, err := policy.VerifyBound(string(current), roots, session.DeviceID, thumb, time.Now())
				if err != nil || issued.Revision < 1 {
					t.Fatal("cached policy is no longer bound to its device", err)
				}
				if _, err = policy.VerifyBound(string(current), roots, session.DeviceID, thumb, time.UnixMilli(issued.OfflineUntilMs)); err == nil {
					t.Fatal("reading a cached policy extended its signed lease")
				}
			}
			readCurrent()
			stopAPI()
			stopRestored, _ := startProcess(t, "enrollment-api", []string{"SYN443_ENROLLMENT_CONFIG=" + apiFile})
			defer stopRestored()
			waitForAPI()
			readCurrent()
		})
	}
	if strings.Contains(workerLog.String(), token) || strings.Contains(workerLog.String(), f.grant.Template.EngineConfigB64) {
		t.Fatal("worker private payload in output")
	}
}

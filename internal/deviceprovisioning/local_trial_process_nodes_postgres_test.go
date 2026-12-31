//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

// One process per owner, plus a separate verifier for its own mTLS client.
// Enrollment and Control use their normal HTTP handlers in the parent test.
type trialProcesses struct {
	config, policy          LocalTrialPreparationStage
	delivery                enrollment.LocalTrialDeliverySource
	stopSigners, stopReader func()
}

func startTrialProcesses(t *testing.T, lab *trialProcessLab, x *authenticatedTrialPolicyFixture, authority string) *trialProcesses {
	t.Helper()
	f := x.f
	roots := func(keys map[string]*ecdsa.PublicKey) map[string]string {
		public := make(map[string]string, len(keys))
		for id, key := range keys {
			value, err := bootstrap.Public(key)
			if err != nil {
				t.Fatal("encode isolated service verification root")
			}
			public[id] = value
		}
		return public
	}
	// These values must match the existing disposable SQL fixture stores.
	box := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	runtime := ConfigurationWorkerRuntimeConfig{
		Database: fixtureSignerDSN, SupportStatusEpochFile: lab.file([]byte("7")),
		Configuration: ConfigurationRuntimeConfig{
			ControlOrigin: f.control.Origin, Issuer: f.n.f.v.p.Issuer, Audience: trialProcessAudience,
			ClientIDs: []string{trialProcessClient}, AssuranceACR: f.control.AssuranceACR,
			ConfigurationRequestVersion: 2, LayerEncryptionKey: box(91), SourceEncryptionKey: box(81),
			Roots: roots(f.configRoots),
		},
	}
	publisher := lab.json(runtime)
	input := trialReaderInputsFor(x)
	endpoint := func(p trialProcessPeer, remote trialProcessPeer) map[string]string {
		return map[string]string{"caFile": p.caFile, "certificateFile": p.certFile, "keyFile": p.keyFile, "peerPin": remote.pinText}
	}
	// No owner shares its TLS key with its verifier or another service.
	node := func(server, application trialProcessPeer) (string, map[string]any) {
		back, baseline := lab.peer(false), lab.peer(true)
		verifier := lab.address()
		config := lab.json(map[string]any{
			"schemaVersion": 1, "purpose": "syn443/local-trial-baseline-startup/v1",
			"listen": verifier, "databaseFile": lab.file([]byte(fixtureDeviceDSN)),
			"enrollmentKeyFile": lab.file([]byte(box(62))), "epochFile": runtime.SupportStatusEpochFile,
			"policyRoots": roots(f.device.Roots),
			"tlsCaFile":   baseline.caFile, "tlsCertificateFile": baseline.certFile,
			"tlsKeyFile": baseline.keyFile, "configClientSpkiSha256": hex.EncodeToString(back.pin[:]),
		})
		lab.start("route-activation-verifier", "SYN443_LOCAL_TRIAL_BASELINE_CONFIG", config, verifier, back, baseline.pin)
		address := lab.address()
		return address, map[string]any{
			"listen": address, "apiOrigin": f.control.Origin, "issuer": runtime.Configuration.Issuer, "publisherFile": publisher,
			"baselineOrigin": "https://" + verifier, "server": endpoint(server, application),
			"baseline": endpoint(back, baseline), "serviceAuthority": authority,
			"clockVersion": int64(1), "trialMs": int64(30_000), "reserveMs": int64(60_000),
			"configRoots": roots(input.config), "policyRoots": roots(input.policy),
		}
	}
	admin := lab.peer(false)
	owner := func(role, env string, key *ecdsa.PrivateKey) (string, [32]byte, func()) {
		server := lab.peer(true)
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal("encode ephemeral owner key")
		}
		defer clear(der)
		data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		defer clear(data)
		address, config := node(server, admin)
		file := lab.json(map[string]any{"schemaVersion": 1, "role": role, "node": config,
			"kid": "joined-" + role, "keyFile": lab.file(data)})
		stop := lab.start("local-trial-owner", env, file, address, admin, server.pin)
		return "https://" + address, server.pin, stop
	}
	first, configPin, stopConfig := owner("config", "SYN443_LOCAL_TRIAL_CONFIG_OWNER_FILE", x.signer.key)
	second, policyPin, stopPolicy := owner("policy", "SYN443_LOCAL_TRIAL_POLICY_OWNER_FILE", x.policyKey)
	config, policy, err := NewLocalTrialPreparationClients(first, second, admin.roots, admin.cert, configPin, policyPin)
	if err != nil || config == nil || policy == nil {
		t.Fatal("connect independent preparation owners")
	}

	device, reader := lab.peer(false), lab.peer(true)
	address, readerConfig := node(reader, device)
	file := lab.json(map[string]any{
		"schemaVersion": 1, "purpose": "delivery", "node": readerConfig,
		"controlFile": lab.json(map[string]string{"database": fixtureControlDSN}),
	})
	stopReader := lab.start("local-trial-reader", "SYN443_LOCAL_TRIAL_DELIVERY_FILE", file, address, device, reader.pin)
	delivery, err := NewLocalTrialDeliveryClient("https://"+address, device.roots, device.cert, reader.pin)
	if err != nil || delivery == nil {
		t.Fatal("connect independent delivery reader")
	}
	return &trialProcesses{config: config, policy: policy, delivery: delivery,
		stopSigners: func() { stopPolicy(); stopConfig() }, stopReader: stopReader}
}

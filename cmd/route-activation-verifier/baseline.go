package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const baselineConfigEnvironment = "SYN443_LOCAL_TRIAL_BASELINE_CONFIG"
const baselinePurpose = "syn443/local-trial-baseline-startup/v1"

// Dedicated owner input. Route CONFIG/POLICY/CONTROL configuration is not a
// baseline opt-in, and a baseline process has exactly one pinned CONFIG peer.
type baselineConfiguration struct {
	SchemaVersion      int               `json:"schemaVersion"`
	Purpose            string            `json:"purpose"`
	Listen             string            `json:"listen"`
	DatabaseFile       string            `json:"databaseFile"`
	EnrollmentKeyFile  string            `json:"enrollmentKeyFile"`
	EpochFile          string            `json:"epochFile"`
	PolicyRoots        map[string]string `json:"policyRoots"`
	TLSCAFile          string            `json:"tlsCaFile"`
	TLSCertificateFile string            `json:"tlsCertificateFile"`
	TLSKeyFile         string            `json:"tlsKeyFile"`
	ConfigClientSPKI   string            `json:"configClientSpkiSha256"`
}

func (baselineConfiguration) String() string     { return "LocalTrialBaselineConfiguration([redacted])" }
func (c baselineConfiguration) GoString() string { return c.String() }

func loadBaseline(ctx context.Context, path string, read func(string, int64) ([]byte, error), at time.Time) (*prepared, error) {
	if ctx == nil || ctx.Err() != nil || !privatePath(path) || read == nil {
		return nil, errUnavailable
	}
	raw, err := read(path, 16384)
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 16384 {
		return nil, errUnavailable
	}
	var c baselineConfiguration
	if identity.Decode(raw, &c, true) != nil || c.SchemaVersion != 1 || c.Purpose != baselinePurpose || !privateListen(c.Listen) {
		return nil, errUnavailable
	}
	material := configuration{Listen: c.Listen, DatabaseFile: c.DatabaseFile, EnrollmentKeyFile: c.EnrollmentKeyFile,
		EpochFile: c.EpochFile, PolicyRoots: c.PolicyRoots, TLSCAFile: c.TLSCAFile,
		TLSCertificateFile: c.TLSCertificateFile, TLSKeyFile: c.TLSKeyFile}
	if !privateConfigurationPaths(path, material) {
		return nil, errUnavailable
	}
	clientPin, ok := pin(c.ConfigClientSPKI)
	if !ok {
		return nil, errUnavailable
	}
	p, err := loadMaterial(ctx, material, &prepared{listen: c.Listen, pins: [2][sha256.Size]byte{clientPin}}, read, at)
	if err != nil {
		return nil, errUnavailable
	}
	// The mTLS CONFIG identity must be independent of signed-policy roots too.
	// This baseline-only restriction leaves the existing route loader unchanged.
	for _, key := range p.roots {
		spki, err := x509.MarshalPKIXPublicKey(key)
		if err != nil || sha256.Sum256(spki) == clientPin {
			p.clear()
			return nil, errUnavailable
		}
	}
	return p, nil
}

type baselineRuntime struct {
	verifier deviceprovisioning.LocalTrialBaselineVerification
	close    func() error
}
type baselineFactory func(context.Context, *prepared, enrollment.RouteDiagnosticActivationClock) (baselineRuntime, error)

func openBaselineRuntime(ctx context.Context, p *prepared, clock enrollment.RouteDiagnosticActivationClock) (baselineRuntime, error) {
	store, err := openStore(ctx, p)
	if err != nil {
		return baselineRuntime{}, errUnavailable
	}
	verifier, err := enrollment.NewStoredLocalTrialBaselineVerifier(ctx, store, p.head, clock, p.roots)
	if err != nil {
		store.DB.Close()
		return baselineRuntime{}, errUnavailable
	}
	return baselineRuntime{verifier: verifier, close: store.DB.Close}, nil
}

func runBaseline(ctx context.Context, path string, read func(string, int64) ([]byte, error), now func() time.Time,
	open baselineFactory, listen listenerFactory) error {
	if path == "" {
		return nil
	}
	if ctx == nil || ctx.Err() != nil || now == nil || open == nil || listen == nil {
		return errUnavailable
	}
	clock := ownedClock(now)
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	at, err := clock(check)
	if err != nil {
		cancel()
		return errUnavailable
	}
	p, err := loadBaseline(check, path, read, at)
	if err != nil {
		cancel()
		return errUnavailable
	}
	defer p.clear()
	boundedClock := func(ctx context.Context) (time.Time, error) {
		at, err := clock(ctx)
		if err != nil || at.Before(p.certificate.Leaf.NotBefore) || !at.Before(p.certificate.Leaf.NotAfter) {
			return time.Time{}, errUnavailable
		}
		return at, nil
	}
	resources, err := open(check, p, boundedClock)
	p.clear()
	late := check.Err() != nil
	cancel()
	if resources.close != nil {
		defer resources.close()
	}
	if err != nil || late || resources.verifier == nil || resources.close == nil || ctx.Err() != nil {
		return errUnavailable
	}
	server, err := deviceprovisioning.NewLocalTrialBaselineServer(resources.verifier, boundedClock, p.clientRoots, p.certificate, p.pins[0])
	if err != nil {
		return errUnavailable
	}
	return servePrivate(ctx, p.listen, server, listen)
}

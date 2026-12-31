package main

import (
	"context"
	"crypto/ecdsa"
	"reflect"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
	"github.com/nd4y/syn443-control-plane/internal/trialtransport"
)

const enrollmentTrialEnvironment = "SYN443_LOCAL_TRIAL_READER_CONFIG"

type enrollmentTrialConfig struct {
	SchemaVersion   int    `json:"schemaVersion"`
	Origin          string `json:"apiOrigin"`
	Issuer          string `json:"issuer"`
	ReaderOrigin    string `json:"readerOrigin"`
	ServerPin       string `json:"serverPin"`
	EpochFile       string `json:"epochFile"`
	CAFile          string `json:"caFile"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
}

func (enrollmentTrialConfig) String() string     { return "enrollmentTrialConfig([redacted])" }
func (c enrollmentTrialConfig) GoString() string { return c.String() }

type enrollmentTrialStartup struct {
	origin, issuer string
	head           supportstatusauthority.EpochHead
	source         enrollment.LocalTrialDeliverySource
}

func (*enrollmentTrialStartup) String() string     { return "enrollmentTrialStartup([redacted])" }
func (s *enrollmentTrialStartup) GoString() string { return s.String() }

func loadEnrollmentTrial(ctx context.Context, path string, c enrollment.Config, read func(string, int64) ([]byte, error), now time.Time) (*enrollmentTrialStartup, error) {
	if path == "" {
		return nil, nil
	}
	issuerOrigin, err := trialtransport.IssuerOrigin(c.Origin, c.Issuer, c.FixtureHTTP)
	if err != nil || ctx == nil || ctx.Err() != nil || now.IsZero() || read == nil ||
		!trialtransport.Paths(path) {
		return nil, identity.ErrInvalid
	}
	raw, err := trialtransport.Read(ctx, read, path, 16384)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	defer clear(raw)
	var cfg enrollmentTrialConfig
	if identity.Decode(raw, &cfg, true) != nil || cfg.SchemaVersion != 1 ||
		cfg.Origin != c.Origin || cfg.Issuer != c.Issuer || !bootstrap.ValidOrigin(cfg.ReaderOrigin) ||
		cfg.ReaderOrigin == c.Origin || cfg.ReaderOrigin == issuerOrigin || strings.Contains(cfg.ReaderOrigin, "#") ||
		!trialtransport.Paths(path, cfg.EpochFile, cfg.CAFile, cfg.CertificateFile, cfg.KeyFile) {
		return nil, identity.ErrInvalid
	}
	pin, err := trialtransport.Pin(cfg.ServerPin)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	head, err := loadEnrollmentSupportStatusEpoch(ctx, cfg.EpochFile)
	if err != nil || head == nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	trust, cert, err := trialtransport.ClientTLS(ctx, read, cfg.CAFile, cfg.CertificateFile, cfg.KeyFile, now, pin)
	if err != nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	source, err := deviceprovisioning.NewLocalTrialDeliveryClient(cfg.ReaderOrigin, trust, cert, pin)
	if err != nil || source == nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	return &enrollmentTrialStartup{origin: cfg.Origin, issuer: cfg.Issuer, head: head, source: source}, nil
}

// Build a fresh instance before any listener starts. The v2 witness must
// never become visible when the corresponding reader cannot be installed.
func newEnrollmentAPIWithLocalTrial(ctx context.Context, store *enrollment.Store, verifier enrollment.Verifier, c enrollment.Config,
	roots map[string]*ecdsa.PublicKey, trial *enrollmentTrialStartup) (*enrollment.API, error) {
	if trial == nil {
		return enrollment.NewAPI(store, verifier, c.Origin, roots, c.FixtureHTTP)
	}
	v := reflect.ValueOf(verifier)
	if _, err := trialtransport.IssuerOrigin(c.Origin, c.Issuer, c.FixtureHTTP); err != nil || trial.origin != c.Origin || trial.issuer != c.Issuer ||
		ctx == nil || ctx.Err() != nil || store == nil || !store.TrialReaderReady(store.DB) ||
		v.Kind() != reflect.Pointer || v.IsNil() || trial.head == nil || trial.source == nil {
		return nil, identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	api, err := enrollment.NewAPI(store, verifier, c.Origin, roots, false)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	if api.InstallLocalTrialBootstrapWitness(check, trial.head) != nil || check.Err() != nil {
		return nil, identity.ErrInvalid
	}
	if api.InstallLocalTrialDelivery(check, trial.source) != nil || check.Err() != nil {
		return nil, identity.ErrInvalid
	}
	return api, nil
}

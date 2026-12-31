package main

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
	"github.com/nd4y/syn443-control-plane/internal/trialtransport"
)

const controlTrialEnvironment = "SYN443_LOCAL_TRIAL_CONTROL_CONFIG"

type controlTrialConfig struct {
	SchemaVersion          int             `json:"schemaVersion"`
	Origin                 string          `json:"apiOrigin"`
	Issuer                 string          `json:"issuer"`
	ConfigOrigin           string          `json:"configOrigin"`
	PolicyOrigin           string          `json:"policyOrigin"`
	ConfigPin              string          `json:"configPin"`
	PolicyPin              string          `json:"policyPin"`
	EpochFile              string          `json:"epochFile"`
	CAFile                 string          `json:"caFile"`
	CertificateFile        string          `json:"certificateFile"`
	KeyFile                string          `json:"keyFile"`
	EnableLocalTrialLaunch json.RawMessage `json:"enableLocalTrialLaunch,omitempty"`
}

func (controlTrialConfig) String() string     { return "controlTrialConfig([redacted])" }
func (c controlTrialConfig) GoString() string { return c.String() }

type controlTrialStartup struct {
	origin, issuer string
	head           supportstatusauthority.EpochHead
	config, policy deviceprovisioning.LocalTrialPreparationStage
	launch         bool
}

func (*controlTrialStartup) String() string     { return "controlTrialStartup([redacted])" }
func (s *controlTrialStartup) GoString() string { return s.String() }

// The public Control API only owns a transport credential. Configuration and
// policy signing keys stay in the two separate preparation services.
func loadControlTrial(ctx context.Context, path, configurationPath string, c catalog.RuntimeConfig, read func(string, int64) ([]byte, error), now time.Time) (*controlTrialStartup, error) {
	if path == "" {
		return nil, nil
	}
	issuerOrigin, err := trialtransport.IssuerOrigin(c.Origin, c.Issuer, c.FixtureHTTP || c.FixtureLoopback)
	if err != nil || now.IsZero() || !trialtransport.Paths(path, configurationPath) {
		return nil, identity.ErrInvalid
	}
	raw, err := trialtransport.Read(ctx, read, path, 16384)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	defer clear(raw)
	var cfg controlTrialConfig
	if identity.Decode(raw, &cfg, true) != nil || cfg.SchemaVersion != 1 ||
		cfg.Origin != c.Origin || cfg.Issuer != c.Issuer || cfg.ConfigOrigin == cfg.PolicyOrigin ||
		!trialtransport.Paths(path, configurationPath, cfg.EpochFile, cfg.CAFile, cfg.CertificateFile, cfg.KeyFile) {
		return nil, identity.ErrInvalid
	}
	// A missing switch keeps a legacy installation check-only. JSON null
	// must not be interpreted as an absent boolean.
	launch := string(cfg.EnableLocalTrialLaunch) == "true"
	if cfg.EnableLocalTrialLaunch != nil && !launch && string(cfg.EnableLocalTrialLaunch) != "false" {
		return nil, identity.ErrInvalid
	}
	for _, endpoint := range []string{cfg.ConfigOrigin, cfg.PolicyOrigin} {
		if !bootstrap.ValidOrigin(endpoint) || strings.Contains(endpoint, "#") || endpoint == c.Origin || endpoint == issuerOrigin {
			return nil, identity.ErrInvalid
		}
	}
	configPin, err := trialtransport.Pin(cfg.ConfigPin)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	policyPin, err := trialtransport.Pin(cfg.PolicyPin)
	if err != nil || configPin == policyPin {
		return nil, identity.ErrInvalid
	}
	head, err := loadControlSupportStatusEpoch(ctx, configurationPath, cfg.EpochFile)
	if err != nil || head == nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	trust, cert, err := trialtransport.ClientTLS(ctx, read, cfg.CAFile, cfg.CertificateFile, cfg.KeyFile, now, configPin, policyPin)
	if err != nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	config, policy, err := deviceprovisioning.NewLocalTrialPreparationClients(cfg.ConfigOrigin, cfg.PolicyOrigin, trust, cert, configPin, policyPin)
	if err != nil || config == nil || policy == nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	return &controlTrialStartup{origin: cfg.Origin, issuer: cfg.Issuer, head: head, config: config, policy: policy, launch: launch}, nil
}

// Construct in private. Do not expose an admission route or advertise the
// optional preflight when either preparation stage fails to install.
func newConfigurationWithLocalTrial(ctx context.Context, layers *enrollment.Store, providers catalog.VerifierGroup, c catalog.RuntimeConfig,
	cc deviceprovisioning.ConfigurationRuntimeConfig, trial *controlTrialStartup) (*deviceprovisioning.ConfigurationControl, error) {
	service := &deviceprovisioning.ConfigurationControl{Store: layers, Verifier: providers, Origin: c.Origin, AssuranceACR: c.AssuranceACR, ConfigurationRequestVersion: cc.ConfigurationRequestVersion}
	if trial == nil {
		return service, nil
	}
	if _, err := trialtransport.IssuerOrigin(c.Origin, c.Issuer, c.FixtureHTTP || c.FixtureLoopback); err != nil || ctx == nil || ctx.Err() != nil ||
		trial.origin != c.Origin || trial.issuer != c.Issuer || trial.head == nil || trial.config == nil || trial.policy == nil ||
		!sameConfigurationPolicy(c, cc) || cc.ConfigurationRequestVersion != 2 || layers == nil || layers.DB == nil {
		return nil, identity.ErrInvalid
	}
	roots, err := cc.PublicRoots()
	if err != nil {
		return nil, identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := deviceprovisioning.NewLocalTrialAdmissionControl(check, layers.DB, trial.head, roots)
	if err != nil || admission == nil || check.Err() != nil {
		return nil, identity.ErrInvalid
	}
	service.LocalTrialAdmission = admission
	if service.EnableLocalTrialPreflight(check) != nil ||
		service.InstallLocalTrialPreparation(trial.config, trial.policy) != nil || check.Err() != nil {
		return nil, identity.ErrInvalid
	}
	if trial.launch && (service.EnableLocalTrialLaunch(check) != nil || check.Err() != nil) {
		return nil, identity.ErrInvalid
	}
	return service, nil
}

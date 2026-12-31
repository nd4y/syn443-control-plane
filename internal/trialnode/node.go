// Package trialnode loads the private, installation-wide inputs for a
// trial service. It has no grant to bind a socket or sign anything.
package trialnode

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
	"github.com/nd4y/syn443-control-plane/internal/trialtransport"
)

// The two TLS identities are independent. Inbound peer pins are not the
// signing roots, a listener address is not a disclosure origin, and the
// baseline verification client never receives the public API credential.
type Endpoint struct {
	CAFile          string `json:"caFile"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
	PeerPin         string `json:"peerPin"`
}

type Config struct {
	Listen           string            `json:"listen"`
	Origin           string            `json:"apiOrigin"`
	Issuer           string            `json:"issuer"`
	PublisherFile    string            `json:"publisherFile"`
	BaselineOrigin   string            `json:"baselineOrigin"`
	Server           Endpoint          `json:"server"`
	Baseline         Endpoint          `json:"baseline"`
	ServiceAuthority string            `json:"serviceAuthority"`
	ClockVersion     int64             `json:"clockVersion"`
	TrialMs          int64             `json:"trialMs"`
	ReserveMs        int64             `json:"reserveMs"`
	ConfigRoots      map[string]string `json:"configRoots"`
	PolicyRoots      map[string]string `json:"policyRoots"`
}

func (Config) String() string       { return "TrialNodeConfig([redacted])" }
func (c Config) GoString() string   { return c.String() }
func (Endpoint) String() string     { return "TrialEndpoint([redacted])" }
func (e Endpoint) GoString() string { return e.String() }

type Installation struct {
	Listen      string
	Publisher   deviceprovisioning.ConfigurationWorkerRuntimeConfig
	Inputs      deviceprovisioning.LocalTrialOwnerInputs
	ClientRoots *x509.CertPool
	Server      tls.Certificate
	ClientPin   [sha256.Size]byte
}

func (*Installation) String() string     { return "TrialInstallation([redacted])" }
func (i *Installation) GoString() string { return i.String() }

func (cfg Config) scope() (deviceprovisioning.LocalTrialConfigScope, error) {
	// Android needs strictly more than 48 seconds to reserve restoration.
	// Keep the installed transport closed to plans that cannot be accepted.
	if _, err := trialtransport.Pin(cfg.ServiceAuthority); err != nil ||
		cfg.ClockVersion < 1 || cfg.ClockVersion > localtrial.MaxInteger ||
		cfg.TrialMs < localtrial.MinTrialMs || cfg.TrialMs > localtrial.MaxTrialMs || cfg.TrialMs%1000 != 0 ||
		cfg.ReserveMs <= 48_000 || cfg.ReserveMs > localtrial.MaxReserveMs || cfg.ReserveMs%1000 != 0 {
		return deviceprovisioning.LocalTrialConfigScope{}, identity.ErrInvalid
	}
	raw := []byte(fmt.Sprintf(`{"reserveMs":%d,"trialMs":%d,"version":%d}`, cfg.ReserveMs, cfg.TrialMs, cfg.ClockVersion))
	return deviceprovisioning.LocalTrialConfigScope{ServiceAuthority: cfg.ServiceAuthority,
		ClockVersion: cfg.ClockVersion, TrialMs: cfg.TrialMs, ReserveMs: cfg.ReserveMs, ClockPolicyHash: identity.Hash(raw)}, nil
}

func distinctRoots(runtime deviceprovisioning.ConfigurationRuntimeConfig, cfg Config, reserved [][sha256.Size]byte) (deviceprovisioning.LocalTrialOwnerInputs, error) {
	var zero deviceprovisioning.LocalTrialOwnerInputs
	sets := []map[string]string{runtime.Roots, cfg.ConfigRoots, cfg.PolicyRoots}
	var parsed [3]map[string]*ecdsa.PublicKey
	seen := map[[sha256.Size]byte]bool{}
	for _, pin := range reserved {
		if pin == ([sha256.Size]byte{}) || seen[pin] {
			return zero, identity.ErrInvalid
		}
		seen[pin] = true
	}
	for i, set := range sets {
		keys, err := enrollment.PublicRoots(enrollment.Config{Roots: set})
		if err != nil {
			return zero, identity.ErrInvalid
		}
		for kid, pk := range keys {
			raw, err := x509.MarshalPKIXPublicKey(pk)
			if err != nil || kid == "" || len(kid) > 128 || base64.StdEncoding.EncodeToString(raw) != set[kid] ||
				i == 2 && cfg.ConfigRoots[kid] != "" {
				return zero, identity.ErrInvalid
			}
			pin := sha256.Sum256(raw)
			if seen[pin] {
				return zero, identity.ErrInvalid
			}
			seen[pin] = true
		}
		parsed[i] = keys
	}
	return deviceprovisioning.LocalTrialOwnerInputs{AdmissionRoots: parsed[0], ConfigRoots: parsed[1], PolicyRoots: parsed[2]}, nil
}

// Load reads owner-only files with caller-supplied path exclusions. Nothing
// starts until a caller also validates the real database role and grants.
func Load(ctx context.Context, cfg Config, now time.Time, read func(string, int64) ([]byte, error), exclude ...string) (*Installation, error) {
	issuer, err := trialtransport.IssuerOrigin(cfg.Origin, cfg.Issuer, false)
	s, b := cfg.Server, cfg.Baseline
	paths := []string{cfg.PublisherFile, s.CAFile, s.CertificateFile, s.KeyFile, b.CAFile, b.CertificateFile, b.KeyFile}
	paths = append(paths, exclude...)
	if err != nil || ctx == nil || ctx.Err() != nil || now.IsZero() || len(exclude) < 1 || !trialtransport.Paths(paths...) ||
		!trialtransport.PrivateListen(cfg.Listen) || !bootstrap.ValidOrigin(cfg.BaselineOrigin) ||
		strings.Contains(cfg.BaselineOrigin, "#") || cfg.BaselineOrigin == issuer || cfg.BaselineOrigin == cfg.Origin {
		return nil, identity.ErrInvalid
	}
	scope, err := cfg.scope()
	if err != nil {
		return nil, identity.ErrInvalid
	}
	peer, err := trialtransport.Pin(s.PeerPin)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	remote, err := trialtransport.Pin(b.PeerPin)
	if err != nil || remote == peer {
		return nil, identity.ErrInvalid
	}
	raw, err := trialtransport.Read(ctx, read, cfg.PublisherFile, 65536)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	runtime, err := deviceprovisioning.ParseConfigurationWorkerRuntime(raw)
	clear(raw)
	cc := runtime.Configuration
	if err != nil || cc.ControlOrigin != cfg.Origin || cc.Issuer != cfg.Issuer || cc.AssuranceACR == "" ||
		cc.ConfigurationRequestVersion != 2 || !trialtransport.Paths(append(paths, runtime.SupportStatusEpochFile)...) {
		return nil, identity.ErrInvalid
	}
	epoch, err := supportstatusauthority.FileEpochHead(runtime.SupportStatusEpochFile)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	if v, err := epoch(ctx); err != nil || v <= 0 || v > localtrial.MaxInteger {
		return nil, identity.ErrInvalid
	}
	clients, server, err := trialtransport.ServerTLS(ctx, read, s.CAFile, s.CertificateFile, s.KeyFile, now, peer)
	if err != nil || server.Leaf == nil {
		return nil, identity.ErrInvalid
	}
	trust, cert, err := trialtransport.ClientTLS(ctx, read, b.CAFile, b.CertificateFile, b.KeyFile, now, remote)
	if err != nil || cert.Leaf == nil {
		return nil, identity.ErrInvalid
	}
	client, err := deviceprovisioning.NewLocalTrialBaselineClient(cfg.BaselineOrigin, trust, cert, remote)
	if err != nil || client == nil {
		return nil, identity.ErrInvalid
	}
	in, err := distinctRoots(cc, cfg, [][sha256.Size]byte{peer, remote, sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo), sha256.Sum256(server.Leaf.RawSubjectPublicKeyInfo)})
	if err != nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	in.Origin, in.AssuranceACR, in.Scope, in.Epoch, in.Baseline = cc.ControlOrigin, cc.AssuranceACR, scope, epoch, client
	return &Installation{Listen: cfg.Listen, Publisher: runtime, Inputs: in, ClientRoots: clients, Server: server, ClientPin: peer}, nil
}

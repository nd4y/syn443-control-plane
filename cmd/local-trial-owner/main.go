// A dedicated process owns one trial signature. Loading a configuration
// never signs, migrates, grants access or exposes an administrative API.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/trialnode"
	"github.com/nd4y/syn443-control-plane/internal/trialtransport"
)

const configEnvironment = "SYN443_LOCAL_TRIAL_CONFIG_OWNER_FILE"
const policyEnvironment = "SYN443_LOCAL_TRIAL_POLICY_OWNER_FILE"

type ownerConfig struct {
	SchemaVersion int              `json:"schemaVersion"`
	Role          string           `json:"role"`
	Node          trialnode.Config `json:"node"`
	Kid           string           `json:"kid"`
	KeyFile       string           `json:"keyFile"`
}

func (ownerConfig) String() string     { return "TrialOwnerConfig([redacted])" }
func (c ownerConfig) GoString() string { return c.String() }

type owner struct {
	installation *trialnode.Installation
	role, kid    string
	signing      *ecdsa.PrivateKey
}

func (*owner) String() string     { return "TrialOwner([redacted])" }
func (o *owner) GoString() string { return o.String() }

func selectOwner(getenv func(string) string) (string, string, error) {
	if getenv == nil {
		return "", "", identity.ErrInvalid
	}
	cfg, policy := getenv(configEnvironment), getenv(policyEnvironment)
	switch {
	case cfg != "" && policy != "":
		return "", "", identity.ErrInvalid
	case cfg != "":
		return "config", cfg, nil
	case policy != "":
		return "policy", policy, nil
	default:
		return "", "", nil
	}
}

func readOwnerKey(ctx context.Context, path string, read func(string, int64) ([]byte, error), pk *ecdsa.PublicKey) (*ecdsa.PrivateKey, error) {
	if pk == nil {
		return nil, identity.ErrInvalid
	}
	raw, err := trialtransport.Read(ctx, read, path, 8192)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	defer clear(raw)
	data := bytes.TrimSpace(raw)
	if bytes.Count(data, []byte("-----BEGIN ")) != 1 || !bytes.HasPrefix(data, []byte("-----BEGIN PRIVATE KEY-----")) {
		return nil, identity.ErrInvalid
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, identity.ErrInvalid
	}
	defer clear(block.Bytes)
	if block.Type != "PRIVATE KEY" || len(rest) != 0 || len(block.Headers) != 0 {
		return nil, identity.ErrInvalid
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key == nil || key.Curve != elliptic.P256() || !pk.Equal(&key.PublicKey) || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	return key, nil
}

func loadOwner(ctx context.Context, role, path string, read func(string, int64) ([]byte, error), now time.Time) (*owner, error) {
	if role != "config" && role != "policy" {
		return nil, identity.ErrInvalid
	}
	raw, err := trialtransport.Read(ctx, read, path, 32768)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	defer clear(raw)
	var cfg ownerConfig
	if identity.Decode(raw, &cfg, true) != nil || cfg.SchemaVersion != 1 || cfg.Role != role || cfg.Kid == "" || len(cfg.Kid) > 128 ||
		!trialtransport.Paths(path, cfg.KeyFile) {
		return nil, identity.ErrInvalid
	}
	i, err := trialnode.Load(ctx, cfg.Node, now, read, path, cfg.KeyFile)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	roots := i.Inputs.ConfigRoots
	if role == "policy" {
		roots = i.Inputs.PolicyRoots
	}
	key, err := readOwnerKey(ctx, cfg.KeyFile, read, roots[cfg.Kid])
	if err != nil {
		return nil, identity.ErrInvalid
	}
	return &owner{installation: i, role: role, kid: cfg.Kid, signing: key}, nil
}

func newOwnerServer(ctx context.Context, role, kid string, key *ecdsa.PrivateKey, in deviceprovisioning.LocalTrialOwnerInputs, clock func(context.Context) (time.Time, error), roots *x509.CertPool, cert tls.Certificate, clientPin [sha256.Size]byte) (*http.Server, error) {
	if ctx == nil || ctx.Err() != nil || key == nil || clock == nil || in.Store == nil ||
		(role != "config" && role != "policy") || deviceprovisioning.LocalTrialPublisherPreflight(ctx, in.Store.DB, role) != nil {
		return nil, enrollment.ErrDenied
	}
	var stage deviceprovisioning.LocalTrialPreparationStage
	var err error
	switch role {
	case "config":
		sign, openErr := deviceprovisioning.NewLocalTrialConfigSignerFactory(ctx, in, kid, key)
		if openErr != nil {
			return nil, enrollment.ErrDenied
		}
		stage, err = deviceprovisioning.NewLocalTrialConfigPreparation(sign)
	case "policy":
		issue, openErr := deviceprovisioning.NewLocalTrialPolicyIssuerFactory(ctx, in, kid, key)
		if openErr != nil {
			return nil, enrollment.ErrDenied
		}
		stage, err = deviceprovisioning.NewLocalTrialPolicyPreparation(issue)
	default:
		return nil, enrollment.ErrDenied
	}
	if err != nil || ctx.Err() != nil {
		return nil, enrollment.ErrDenied
	}
	return deviceprovisioning.NewLocalTrialPreparationServer(stage, clock, roots, cert, clientPin)
}

type opener func(context.Context, *owner, func(context.Context) (time.Time, error)) (*http.Server, func(), error)

func openOwner(ctx context.Context, o *owner, clock func(context.Context) (time.Time, error)) (*http.Server, func(), error) {
	i := o.installation
	cc := i.Publisher.Configuration
	db, err := catalog.OpenStore(catalog.RuntimeConfig{Database: i.Publisher.Database, EncryptionKey: cc.SourceEncryptionKey})
	if err != nil {
		return nil, nil, enrollment.ErrDenied
	}
	release := func() { _ = db.DB.Close() }
	available := false
	defer func() {
		if !available {
			release()
		}
	}()
	in := i.Inputs
	in.Store, err = cc.LayerStore(ctx, db.DB, true)
	if err != nil {
		return nil, nil, enrollment.ErrDenied
	}
	in.Sources, err = cc.SourceStore(ctx, db.DB)
	if err != nil || ctx.Err() != nil {
		return nil, nil, enrollment.ErrDenied
	}
	in.Verifier, err = cc.AdminVerifier(ctx, nil)
	if err != nil || ctx.Err() != nil {
		return nil, nil, enrollment.ErrDenied
	}
	server, err := newOwnerServer(ctx, o.role, o.kid, o.signing, in, clock, i.ClientRoots, i.Server, i.ClientPin)
	if err != nil || server == nil || ctx.Err() != nil {
		return nil, nil, enrollment.ErrDenied
	}
	available = true
	return server, release, nil
}

func runOwner(ctx context.Context, getenv func(string) string, read func(string, int64) ([]byte, error), now func() time.Time,
	open opener, listen func(context.Context, string, string) (net.Listener, error)) error {
	role, path, err := selectOwner(getenv)
	if err != nil || ctx == nil || ctx.Err() != nil {
		return identity.ErrInvalid
	}
	if path == "" {
		return nil
	}
	if open == nil || listen == nil || now == nil {
		return identity.ErrInvalid
	}
	start, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	clock := trialtransport.Clock(now)
	at, err := clock(start)
	if err != nil {
		return identity.ErrInvalid
	}
	o, err := loadOwner(start, role, path, read, at)
	if err != nil || start.Err() != nil {
		return identity.ErrInvalid
	}
	server, release, err := open(start, o, clock)
	if release != nil {
		defer release()
	}
	if err != nil || server == nil || release == nil || start.Err() != nil {
		return identity.ErrInvalid
	}
	at, err = clock(start)
	i := o.installation
	if err != nil || !at.Before(i.Server.Leaf.NotAfter) {
		return identity.ErrInvalid
	}
	if _, err := i.Inputs.Epoch(start); err != nil || start.Err() != nil {
		return identity.ErrInvalid
	}
	stop()
	return trialtransport.ServePrivate(ctx, i.Listen, server, listen)
}

func command(ctx context.Context, args []string, getenv func(string) string, out io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(out, "trial_owner_unavailable")
		return 2
	}
	if runOwner(ctx, getenv, enrollment.PrivateFile, time.Now, openOwner, (&net.ListenConfig{}).Listen) != nil {
		fmt.Fprintln(out, "trial_owner_unavailable")
		return 1
	}
	return 0
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := command(ctx, os.Args[1:], os.Getenv, os.Stderr)
	cancel()
	os.Exit(code)
}

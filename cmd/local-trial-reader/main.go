// The delivery process reads existing trial records. It has no CONFIG or
// POLICY signing key and never installs a public API or a preparation route.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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

const readerEnvironment = "SYN443_LOCAL_TRIAL_DELIVERY_FILE"

func readerTrust(roots map[string]*ecdsa.PublicKey, in deviceprovisioning.LocalTrialOwnerInputs) bool {
	if len(roots) == 0 || len(roots) != len(in.AdmissionRoots) {
		return false
	}
	for kid, key := range roots {
		if key == nil || in.AdmissionRoots[kid] == nil || !key.Equal(in.AdmissionRoots[kid]) {
			return false
		}
		for _, set := range []map[string]*ecdsa.PublicKey{in.ConfigRoots, in.PolicyRoots} {
			for _, other := range set {
				if other == nil || key.Equal(other) {
					return false
				}
			}
		}
	}
	return true
}

func newReaderServer(ctx context.Context, cc deviceprovisioning.ConfigurationRuntimeConfig, layers *enrollment.Store,
	in deviceprovisioning.LocalTrialOwnerInputs, clock func(context.Context) (time.Time, error), roots *x509.CertPool,
	cert tls.Certificate, clientPin [sha256.Size]byte) (*http.Server, error) {
	if ctx == nil || ctx.Err() != nil || layers == nil || layers.DB == nil || in.Store == nil ||
		in.Store.DB == nil || in.Store.DB == layers.DB || in.Sources == nil || in.Sources.DB != in.Store.DB ||
		in.Verifier == nil || in.Epoch == nil || in.Baseline == nil || clock == nil || cc.ConfigurationRequestVersion != 2 ||
		in.Origin != cc.ControlOrigin || in.AssuranceACR != cc.AssuranceACR {
		return nil, enrollment.ErrDenied
	}
	admissionRoots, err := cc.PublicRoots()
	if err != nil || !readerTrust(admissionRoots, in) {
		return nil, enrollment.ErrDenied
	}
	// Resolving an existing admission and both audit records requires a
	// separate table grant in addition to the definer and publisher grants.
	var audit bool
	if err := layers.DB.QueryRowContext(ctx, "SELECT pg_catalog.has_table_privilege(current_user, 'public.catalog_audit', 'SELECT')").Scan(&audit); err != nil || !audit {
		return nil, enrollment.ErrDenied
	}
	if deviceprovisioning.LocalTrialPublisherPreflight(ctx, in.Store.DB, "reader") != nil {
		return nil, enrollment.ErrDenied
	}
	admission, err := deviceprovisioning.NewLocalTrialAdmissionControl(ctx, layers.DB, in.Epoch, admissionRoots)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	control := &deviceprovisioning.ConfigurationControl{Store: layers, Verifier: in.Verifier, Origin: cc.ControlOrigin,
		AssuranceACR: cc.AssuranceACR, ConfigurationRequestVersion: cc.ConfigurationRequestVersion, LocalTrialAdmission: admission}
	if control.EnableLocalTrialPreflight(ctx) != nil {
		return nil, enrollment.ErrDenied
	}
	open, err := deviceprovisioning.NewLocalTrialReaderFactory(ctx, control, in.Store, in.Sources, in.Baseline, in.Scope, in.ConfigRoots, in.PolicyRoots)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	router, err := deviceprovisioning.NewLocalTrialRouter(control, open)
	if err != nil || ctx.Err() != nil {
		return nil, enrollment.ErrDenied
	}
	server, err := deviceprovisioning.NewLocalTrialDeliveryServer(router, clock, roots, cert, clientPin)
	if err != nil || server == nil || ctx.Err() != nil {
		return nil, enrollment.ErrDenied
	}
	return server, nil
}

type opener func(context.Context, *trialnode.Installation, catalog.RuntimeConfig, func(context.Context) (time.Time, error)) (*http.Server, func(), error)

func openReader(ctx context.Context, i *trialnode.Installation, controlDB catalog.RuntimeConfig, clock func(context.Context) (time.Time, error)) (*http.Server, func(), error) {
	cc := i.Publisher.Configuration
	db, err := catalog.OpenStore(catalog.RuntimeConfig{Database: i.Publisher.Database, EncryptionKey: cc.SourceEncryptionKey})
	if err != nil {
		return nil, nil, enrollment.ErrDenied
	}
	control, err := catalog.OpenStore(controlDB)
	if err != nil {
		_ = db.DB.Close()
		return nil, nil, enrollment.ErrDenied
	}
	release := func() { _ = control.DB.Close(); _ = db.DB.Close() }
	available := false
	defer func() {
		if !available {
			release()
		}
	}()
	layers, err := cc.LayerStore(ctx, control.DB, false)
	if err != nil || ctx.Err() != nil {
		return nil, nil, enrollment.ErrDenied
	}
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
	server, err := newReaderServer(ctx, cc, layers, in, clock, i.ClientRoots, i.Server, i.ClientPin)
	if err != nil || server == nil || ctx.Err() != nil {
		return nil, nil, enrollment.ErrDenied
	}
	available = true
	return server, release, nil
}

func runReader(ctx context.Context, getenv func(string) string, read func(string, int64) ([]byte, error), now func() time.Time,
	open opener, listen func(context.Context, string, string) (net.Listener, error)) error {
	if getenv == nil || ctx == nil || ctx.Err() != nil {
		return identity.ErrInvalid
	}
	path := getenv(readerEnvironment)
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
	i, control, err := loadReader(start, path, at, read)
	if err != nil || start.Err() != nil {
		return identity.ErrInvalid
	}
	server, release, err := open(start, i, control, clock)
	if release != nil {
		defer release()
	}
	if err != nil || server == nil || release == nil || start.Err() != nil {
		return identity.ErrInvalid
	}
	at, err = clock(start)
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
		fmt.Fprintln(out, "trial_reader_unavailable")
		return 2
	}
	if runReader(ctx, getenv, enrollment.PrivateFile, time.Now, openReader, (&net.ListenConfig{}).Listen) != nil {
		fmt.Fprintln(out, "trial_reader_unavailable")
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

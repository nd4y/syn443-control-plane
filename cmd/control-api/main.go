// The control API verifies a distinct administrative audience and live SQL ACL.
// It never receives a signing key or migrations/ACL-owner database privileges.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/health"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

func run() error {
	raw, e := enrollment.PrivateFile(os.Getenv("SYN443_CONTROL_CONFIG"), 65536)
	if e != nil {
		return e
	}
	c, e := catalog.ParseRuntimeConfig(raw)
	if e != nil || c.ValidateAdmin() != nil {
		return catalog.ErrInvalid
	}
	host, _, e := net.SplitHostPort(c.Listen)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return catalog.ErrInvalid
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	configurationPath := os.Getenv("SYN443_CONFIGURATION_CONFIG")
	trial, e := loadControlTrial(ctx, os.Getenv(controlTrialEnvironment), configurationPath, c, enrollment.PrivateFile, time.Now())
	if e != nil {
		return identity.ErrInvalid
	}
	routePath := os.Getenv(deviceprovisioning.SupportRouteDiagnosticControlEnvironment)
	if routePath != "" && configurationPath == "" {
		return identity.ErrInvalid
	}
	statusHead, e := loadControlSupportStatusEpoch(ctx, configurationPath, os.Getenv("SYN443_SUPPORT_STATUS_EPOCH_FILE"))
	if e != nil {
		return e
	}
	reconnectHead, e := loadControlSupportStatusEpoch(ctx, configurationPath, os.Getenv("SYN443_SUPPORT_RECONNECT_EPOCH_FILE"))
	if e != nil {
		return e
	}
	archiveHead, e := loadControlSupportStatusEpoch(ctx, configurationPath, os.Getenv(deviceprovisioning.SupportArchiveEpochEnvironment))
	if e != nil {
		return e
	}
	store, e := catalog.OpenStore(c)
	if e != nil {
		return e
	}
	defer store.DB.Close()
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	e = store.RuntimeRole(check, false)
	cancel()
	if e != nil {
		return e
	}
	var providers catalog.VerifierGroup
	for _, client := range c.ClientIDs {
		provider, err := identity.NewControlProvider(ctx, c.Issuer, c.Audience, client, nil, c.FixtureHTTP, c.AssuranceACR, c.MobileAssuranceACR)
		if err != nil {
			return err
		}
		providers = append(providers, provider)
	}
	api, e := catalog.NewAPI(store, providers, c.Origin, c.AssuranceACR, c.FixtureHTTP)
	if e != nil {
		return e
	}
	if path := os.Getenv("SYN443_TELEMETRY_READER_DSN_FILE"); path != "" {
		db, err := telemetryReader(ctx, path)
		if err != nil {
			return err
		}
		defer db.Close()
		api.TelemetrySummary = func(ctx context.Context, hour, now time.Time) (telemetry.HourReport, error) {
			return telemetry.ReportHour(ctx, db, hour, now)
		}
	}
	if configurationPath != "" {
		cc, err := deviceprovisioning.ReadConfigurationRuntime(configurationPath)
		if err != nil || !sameConfigurationPolicy(c, cc) {
			return identity.ErrInvalid
		}
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		layers, err := cc.LayerStore(check, store.DB, false)
		cancel()
		if err != nil {
			return err
		}
		service, err := newConfigurationWithLocalTrial(ctx, layers, providers, c, cc, trial)
		if err != nil {
			return identity.ErrInvalid
		}
		check, cancel = context.WithTimeout(ctx, 5*time.Second)
		routeRuntime, err := deviceprovisioning.ReadRouteDiagnosticControlRuntime(check, routePath)
		cancel()
		if err != nil {
			return identity.ErrInvalid
		}
		if routeRuntime.Activation != nil {
			defer routeRuntime.Activation.Close()
		}
		if err := installControlSupportRouteDiagnostic(ctx, service, routeRuntime); err != nil {
			return err
		}
		if err := installControlSupportStatus(ctx, service, statusHead); err != nil {
			return err
		}
		if err := installControlSupportReconnect(ctx, service, reconnectHead); err != nil {
			return err
		}
		if err := installControlSupportArchive(ctx, service, archiveHead); err != nil {
			return err
		}
		api.Configurations = service.ControlAction
		api.ConfigurationReconcile = service.ReconcileAction
	}
	if path := os.Getenv("SYN443_INVITATION_CONFIG"); path != "" {
		ic, err := invitation.ReadConfig(path, time.Now())
		if err != nil || !sameInvitationPolicy(c, ic) {
			return identity.ErrInvalid
		}
		is, err := invitation.NewStore(store.DB, ic.Key())
		if err != nil {
			return err
		}
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = is.RuntimeRole(check, "syn443_control_api")
		cancel()
		if err != nil {
			return err
		}
		service := &invitation.AdminService{Store: is, Verifier: providers, ControlOrigin: c.Origin, AssuranceACR: c.AssuranceACR, Descriptor: ic.Descriptor, Anchor: ic.Anchor}
		api.Invitations = deviceprovisioning.InvitationCatalogDispatch(service)
	}
	server := &http.Server{Addr: c.Listen, Handler: health.Wrap(ctx, api, store.DB.PingContext), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 32768, BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		server.Shutdown(shut)
	}()
	if c.FixtureHTTP && strings.HasPrefix(c.Origin, "http://") {
		e = server.ListenAndServe()
	} else {
		if _, e = enrollment.PrivateFile(c.CertificateKey, 8192); e != nil {
			return e
		}
		e = server.ListenAndServeTLS(c.Certificate, c.CertificateKey)
	}
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}

func telemetryReader(ctx context.Context, path string) (*sql.DB, error) {
	raw, err := enrollment.PrivateFile(path, 8192)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	defer clear(raw)
	dsn := strings.TrimSpace(string(raw))
	if dsn == "" {
		return nil, identity.ErrInvalid
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, telemetry.ErrUnavailable
	}
	db.SetMaxOpenConns(2)
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err = telemetry.CheckReportRole(check, db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// Every receipt must be evaluated under the same owner-configured client
// policy at admission and when the worker independently verifies it.
func sameConfigurationPolicy(c catalog.RuntimeConfig, cc deviceprovisioning.ConfigurationRuntimeConfig) bool {
	return cc.ControlOrigin == c.Origin && cc.Issuer == c.Issuer && cc.Audience == c.Audience &&
		cc.AssuranceACR == c.AssuranceACR && cc.MobileAssuranceACR == c.MobileAssuranceACR &&
		slices.Equal(cc.ClientIDs, c.ClientIDs) && cc.SourceEncryptionKey == c.EncryptionKey
}

func sameInvitationPolicy(c catalog.RuntimeConfig, ic invitation.Config) bool {
	return ic.ControlOrigin == c.Origin && ic.Issuer == c.Issuer && ic.Audience == c.Audience &&
		ic.AssuranceACR == c.AssuranceACR && ic.MobileAssuranceACR == c.MobileAssuranceACR &&
		slices.Equal(ic.ClientIDs, c.ClientIDs)
}

func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "control_api_failed")
		os.Exit(1)
	}
}

// The enrollment pilot is separately configured and loopback-bound. No signing key is loaded.
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/health"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

func run() error {
	return withServiceDiscoveryStartup(os.Getenv, enrollment.PrivateFile, time.Now, runEnrollmentAPI)
}

func runEnrollmentAPI(discovery *bootstrap.ServiceDiscovery) error {
	routeConfigPath := os.Getenv(routeDiagnosticConfigEnvironment)
	routeEpochPath := os.Getenv(routeDiagnosticEpochEnvironment)
	if (routeConfigPath == "") != (routeEpochPath == "") {
		return identity.ErrInvalid
	}
	archiveConfigPath := os.Getenv(supportArchiveConfigEnvironment)
	archiveEpochPath := os.Getenv(deviceprovisioning.SupportArchiveEpochEnvironment)
	if (archiveConfigPath == "") != (archiveEpochPath == "") {
		return identity.ErrInvalid
	}
	c, e := enrollment.ReadConfig(os.Getenv("SYN443_ENROLLMENT_CONFIG"))
	if e != nil {
		return e
	}
	host, _, e := net.SplitHostPort(c.Listen)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return identity.ErrInvalid
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	trial, e := loadEnrollmentTrial(ctx, os.Getenv(enrollmentTrialEnvironment), c, enrollment.PrivateFile, time.Now())
	if e != nil {
		return e
	}
	routeDiagnostic, e := loadEnrollmentRouteDiagnostic(ctx, routeConfigPath, routeEpochPath, c, enrollment.PrivateFile)
	if e != nil {
		return e
	}
	archive, e := loadEnrollmentSupportArchive(ctx, archiveConfigPath, archiveEpochPath, c, enrollment.PrivateFile)
	if e != nil {
		return e
	}
	archiveDownload, e := loadSupportArchiveDownloadOIDC(os.Getenv(supportArchiveDownloadOIDCEnvironment), archive, c, enrollment.PrivateFile)
	if e != nil {
		return e
	}
	statusHead, e := loadEnrollmentSupportStatusEpoch(ctx, os.Getenv("SYN443_SUPPORT_STATUS_EPOCH_FILE"))
	if e != nil {
		return e
	}
	reconnectHead, e := loadEnrollmentSupportStatusEpoch(ctx, os.Getenv(deviceprovisioning.SupportReconnectEpochEnvironment))
	if e != nil {
		return e
	}
	store, e := enrollment.OpenStore(c)
	if e != nil {
		return e
	}
	defer store.DB.Close()
	store.OverlayBrokerPending = c.OverlayBrokerEnabled
	store.PreviousDevice = c.PreviousDevice
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	e = store.RuntimeRole(check, false)
	cancel()
	if e != nil {
		return e
	}
	var invited *invitation.DeviceService
	if path := os.Getenv("SYN443_INVITATION_CONFIG"); path != "" {
		ic, err := invitation.ReadConfig(path, time.Now())
		if err != nil || ic.IdentityOrigin != c.Origin || ic.Issuer != c.Issuer {
			return identity.ErrInvalid
		}
		is, err := invitation.NewStore(store.DB, ic.Key())
		if err != nil {
			return err
		}
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = is.RuntimeRole(check, "syn443_identity_api")
		cancel()
		if err != nil {
			return err
		}
		d, _, err := bootstrap.VerifyDescriptor(ic.Descriptor, ic.Anchor, bootstrap.Floor{}, time.Now())
		if err != nil {
			return err
		}
		if c.OverlayServiceID != "" && c.OverlayServiceID != d.ServiceID {
			return identity.ErrInvalid
		}
		store.Reservations = is.Reservations
		invited = &invitation.DeviceService{Store: is, Identity: store, Origin: c.Origin, ServiceID: d.ServiceID}
	}
	provider, web, e := c.APIProviders(ctx, nil, invited != nil)
	if e != nil {
		return e
	}
	roots, e := enrollment.PublicRoots(c)
	if e != nil {
		return e
	}
	deviceVerifier, e := c.DeviceVerifier(ctx, nil, provider)
	if e != nil {
		return e
	}
	api, e := newEnrollmentAPIWithLocalTrial(ctx, store, deviceVerifier, c, roots, trial)
	if e != nil {
		return e
	}
	if e = installEnrollmentSupportStatus(ctx, api, statusHead); e != nil {
		return e
	}
	if e = installEnrollmentSupportReconnect(ctx, api, reconnectHead); e != nil {
		return e
	}
	if e = installEnrollmentRouteDiagnostic(ctx, api, routeDiagnostic); e != nil {
		return e
	}
	if e = installEnrollmentSupportArchive(ctx, api, archive); e != nil {
		return e
	}
	if e = installSupportArchiveDownload(ctx, api, archiveDownload); e != nil {
		return e
	}
	api.EnableSessionRefreshTrace(ctx, os.Stderr)
	if invited != nil {
		api.Invitations = invited
	}
	api.OverlayServiceID = c.OverlayServiceID
	if c.ControlPanelDiscovery {
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		e = store.ControlPanelRole(check)
		cancel()
		if e != nil {
			return e
		}
	}
	api.ControlPanelDiscovery = c.ControlPanelDiscovery
	switch os.Getenv("SYN443_TELEMETRY_INGEST") {
	case "", "0":
	case "external":
		api.ExternalTelemetry = true
	case "1":
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		uploadStore, err := enrollment.OpenTelemetryStore(check, c)
		cancel()
		if err != nil {
			return err
		}
		defer uploadStore.DB.Close()
		api.TelemetryStore = uploadStore
	default:
		return identity.ErrInvalid
	}
	if path := os.Getenv("SYN443_DEVICE_FETCH_KEY_FILE"); path != "" {
		raw, err := enrollment.PrivateFile(path, 128)
		if err != nil {
			return err
		}
		encoded := strings.TrimSpace(string(raw))
		clear(raw)
		key, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != encoded || encoded == c.EncryptionKey {
			return identity.ErrInvalid
		}
		api.DeviceFetch, err = catalog.NewStore(store.DB, key)
		clear(key)
		if err != nil {
			return err
		}
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = api.DeviceFetch.DeviceFetchRole(check)
		cancel()
		if err != nil {
			return err
		}
	}
	api.ChatEnabled = c.ChatEnabled
	api.ChatWebOrigin = c.ChatWebOrigin
	api.ChatVerifier = web
	server := &http.Server{Addr: c.Listen, Handler: health.Wrap(ctx, discovery.Wrap(api), store.DB.PingContext), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16384}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(shut)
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
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "enrollment_api_failed")
		os.Exit(1)
	}
}

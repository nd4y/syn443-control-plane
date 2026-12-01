package deviceprovisioning

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"path/filepath"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const (
	SupportRouteDiagnosticEpochEnvironment  = "SYN443_SUPPORT_ROUTE_DIAGNOSTIC_EPOCH_FILE"
	SupportRouteDiagnosticClientEnvironment = "SYN443_SUPPORT_ROUTE_DIAGNOSTIC_ACTIVATION_CLIENT_FILE"
)

type RouteDiagnosticWorkerRuntime struct {
	Epoch      supportstatusauthority.EpochHead
	Activation *RouteDiagnosticActivationClient
}

type routeActivationClientFiles struct {
	Origin          string `json:"origin"`
	CAFile          string `json:"caFile"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
	ServerPin       string `json:"serverPin"`
}

func readRouteActivationPrivateFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, enrollment.ErrDenied
	}
	return enrollment.PrivateFile(path, limit)
}

// ReadRouteDiagnosticWorkerRuntime opens only local configuration. Network I/O
// happens only inside a restricted worker step with prepared authority.
func ReadRouteDiagnosticWorkerRuntime(ctx context.Context, epochFile, clientFile string) (RouteDiagnosticWorkerRuntime, error) {
	if epochFile == "" && clientFile == "" {
		return RouteDiagnosticWorkerRuntime{}, nil
	}
	if ctx == nil || ctx.Err() != nil || epochFile == "" || clientFile == "" {
		return RouteDiagnosticWorkerRuntime{}, enrollment.ErrDenied
	}
	epoch, err := loadSupportWorkerEpoch(ctx, epochFile)
	if err != nil {
		return RouteDiagnosticWorkerRuntime{}, enrollment.ErrDenied
	}
	raw, err := readRouteActivationPrivateFile(clientFile, 4096)
	if err != nil {
		return RouteDiagnosticWorkerRuntime{}, enrollment.ErrDenied
	}
	defer clear(raw)
	var files routeActivationClientFiles
	if identity.DecodeOperatorDocument(raw, &files) != nil || len(files.ServerPin) != 43 {
		return RouteDiagnosticWorkerRuntime{}, enrollment.ErrDenied
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(files.ServerPin)
	if err != nil || len(decoded) != sha256.Size || base64.RawURLEncoding.EncodeToString(decoded) != files.ServerPin {
		return RouteDiagnosticWorkerRuntime{}, enrollment.ErrDenied
	}
	caPEM, err := readRouteActivationPrivateFile(files.CAFile, 32768)
	if err != nil {
		return RouteDiagnosticWorkerRuntime{}, enrollment.ErrDenied
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return RouteDiagnosticWorkerRuntime{}, enrollment.ErrDenied
	}
	certPEM, err := readRouteActivationPrivateFile(files.CertificateFile, 32768)
	if err != nil {
		return RouteDiagnosticWorkerRuntime{}, enrollment.ErrDenied
	}
	keyPEM, err := readRouteActivationPrivateFile(files.KeyFile, 16384)
	if err != nil {
		return RouteDiagnosticWorkerRuntime{}, enrollment.ErrDenied
	}
	defer clear(keyPEM)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return RouteDiagnosticWorkerRuntime{}, enrollment.ErrDenied
	}
	client, err := NewRouteDiagnosticActivationClient(files.Origin, roots, pair, [sha256.Size]byte(decoded))
	if err != nil || ctx.Err() != nil {
		return RouteDiagnosticWorkerRuntime{}, enrollment.ErrDenied
	}
	return RouteDiagnosticWorkerRuntime{Epoch: epoch, Activation: client}, nil
}

func (w *ConfigurationWorker) InstallRouteDiagnosticApproval(ctx context.Context, runtime RouteDiagnosticWorkerRuntime) error {
	if runtime.Epoch == nil && runtime.Activation == nil {
		return nil
	}
	if w == nil || w.routeDiagnostic != nil || runtime.Epoch == nil || runtime.Activation == nil || runtime.Activation.client == nil {
		return enrollment.ErrDenied
	}
	approval, err := NewRouteDiagnosticConfigApprover(ctx, w.publisher, runtime.Epoch, runtime.Activation)
	if err != nil {
		return err
	}
	w.routeDiagnostic = approval
	return nil
}

func (w *ConfigurationWorker) RouteDiagnosticApprovalEnabled() bool {
	return w != nil && w.routeDiagnostic != nil
}

func (w *ConfigurationWorker) RunRouteDiagnosticApprovalOnce(ctx context.Context, now time.Time) error {
	if !w.RouteDiagnosticApprovalEnabled() {
		return enrollment.ErrDenied
	}
	return w.routeDiagnostic.RunOnce(ctx, now)
}

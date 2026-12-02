package deviceprovisioning

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

func TestRouteDiagnosticWorkerRuntimeReadsOnlyExplicitPrivateClient(t *testing.T) {
	ctx := t.Context()
	arrange := func(name string, raw []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, raw, mode); err != nil {
			t.Fatal("could not write isolated configuration fixture")
		}
		return path
	}
	decodePair := func(epoch, client string) (RouteDiagnosticWorkerRuntime, error) {
		return ReadRouteDiagnosticWorkerRuntime(ctx, epoch, client)
	}
	runtime, err := decodePair("", "")
	if err != nil || runtime.Epoch != nil || runtime.Activation != nil {
		t.Fatal("default configuration unexpectedly prepared an activation client")
	}
	var worker *ConfigurationWorker
	if worker.InstallRouteDiagnosticApproval(ctx, runtime) != nil || worker.RouteDiagnosticApprovalEnabled() {
		t.Fatal("disabled configuration activated a worker")
	}
	pki := newRouteActivationPKI(t)
	root := arrange("root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.rootDER}), 0600)
	cert := arrange("client.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.client.Certificate[0]}), 0600)
	key, err := x509.MarshalPKCS8PrivateKey(pki.client.PrivateKey)
	if err != nil {
		t.Fatal("fixture key could not be serialized")
	}
	keyPath := arrange("client-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600)
	files := routeActivationClientFiles{
		Origin: "https://127.0.0.1:1", CAFile: root, CertificateFile: cert, KeyFile: keyPath,
		ServerPin: base64.RawURLEncoding.EncodeToString(pki.serverPin[:]),
	}
	input, err := json.Marshal(files)
	if err != nil {
		t.Fatal("fixture document could not be serialized")
	}
	epoch := arrange("epoch", []byte("4\n"), 0600)
	client := arrange("client-config", input, 0600)
	runtime, err = decodePair(epoch, client)
	if err != nil || runtime.Epoch == nil || runtime.Activation == nil {
		t.Fatal("exact private configuration was not prepared", err)
	}
	if value, err := runtime.Epoch(ctx); err != nil || value != 4 {
		t.Fatal("explicit epoch was not retained")
	}
	if err := worker.InstallRouteDiagnosticApproval(ctx, runtime); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("startup allowed an absent CONFIG worker")
	}
	unsafe := arrange("unsafe-client-config", input, 0644)
	for _, test := range [][2]string{{epoch, ""}, {"", client}, {epoch, unsafe}, {epoch, "client-config"}, {client, client}} {
		got, err := decodePair(test[0], test[1])
		if !errors.Is(err, enrollment.ErrDenied) || got.Epoch != nil || got.Activation != nil {
			t.Fatal("partial or unsafe client configuration was accepted")
		}
	}
}

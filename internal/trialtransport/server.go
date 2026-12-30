package trialtransport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"time"
)

// ServerTLS loads one server identity and the independent CA for its pinned
// clients. Pass the same client pins to the preparation server. The connecting
// client checks the actual endpoint name and the server's own SPKI pin.
func ServerTLS(ctx context.Context, read func(string, int64) ([]byte, error), caPath, certPath, keyPath string, now time.Time, pins ...[sha256.Size]byte) (*x509.CertPool, tls.Certificate, error) {
	return endpointTLS(ctx, read, caPath, certPath, keyPath, now, x509.ExtKeyUsageServerAuth, pins...)
}

func hasServerSAN(leaf *x509.Certificate) bool {
	if len(leaf.IPAddresses) != 0 {
		return true
	}
	for _, name := range leaf.DNSNames {
		if strings.TrimSpace(name) != "" {
			return true
		}
	}
	return false
}

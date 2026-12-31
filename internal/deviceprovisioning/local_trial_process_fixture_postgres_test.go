//go:build postgres

package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/buildinfo"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// All material belongs to this test. Never inherit the runner's credentials,
// proxy settings, database defaults or system trust store in the children.
type trialProcessLab struct {
	t                        *testing.T
	dir, trustFile, emptyDir string
	ca                       *x509.Certificate
	signing                  *ecdsa.PrivateKey
	serial                   atomic.Int64
	mu                       sync.Mutex
	files                    map[string]os.FileInfo
	peers                    map[[32]byte]x509.ExtKeyUsage
	addresses                map[string]bool
}

type trialProcessPeer struct {
	caFile, certFile, keyFile, pinText string
	roots                              *x509.CertPool
	cert                               tls.Certificate
	pin                                [32]byte
}

func (trialProcessPeer) String() string     { return "trialProcessPeer([redacted])" }
func (p trialProcessPeer) GoString() string { return p.String() }

func newTrialProcessLab(t *testing.T) *trialProcessLab {
	t.Helper()
	dir := t.TempDir()
	if clean, err := filepath.EvalSymlinks(dir); err != nil || clean != dir || !filepath.IsAbs(dir) {
		t.Fatal("private trial directory unavailable")
	}
	lab := &trialProcessLab{
		t: t, dir: dir, emptyDir: filepath.Join(dir, "empty"),
		files: make(map[string]os.FileInfo), peers: make(map[[32]byte]x509.ExtKeyUsage), addresses: make(map[string]bool),
	}
	if os.Mkdir(lab.emptyDir, 0700) != nil {
		t.Fatal("trial trust directory unavailable")
	}
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(lab.serial.Add(1)), Subject: pkix.Name{CommonName: "synthetic trial root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	lab.signing = lab.key()
	lab.ca = lab.issue(root, root, lab.signing)
	lab.trustFile = lab.file(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lab.ca.Raw}))
	return lab
}

func (l *trialProcessLab) file(raw []byte) string {
	l.t.Helper()
	f, err := os.CreateTemp(l.dir, "input-")
	if err != nil {
		l.t.Fatal("trial fixture creation failed")
	}
	n, writeErr := f.Write(raw)
	info, statErr := f.Stat()
	closeErr := f.Close()
	if writeErr != nil || n != len(raw) || statErr != nil || info.Mode() != 0600 || closeErr != nil {
		l.t.Fatal("private trial fixture unavailable")
	}
	l.mu.Lock()
	l.files[f.Name()] = info
	l.mu.Unlock()
	return f.Name()
}

func (l *trialProcessLab) json(v any) string {
	l.t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		l.t.Fatal("trial fixture encoding failed")
	}
	defer clear(raw)
	return l.file(raw)
}

func (l *trialProcessLab) key() *ecdsa.PrivateKey {
	l.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		l.t.Fatal("synthetic trial key unavailable")
	}
	return key
}

func (l *trialProcessLab) issue(template, parent *x509.Certificate, key *ecdsa.PrivateKey) *x509.Certificate {
	l.t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, l.signing)
	if err != nil {
		l.t.Fatal("synthetic trial certificate unavailable")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		l.t.Fatal("invalid synthetic trial certificate")
	}
	return cert
}

func (l *trialProcessLab) peer(server bool) trialProcessPeer {
	l.t.Helper()
	key := l.key()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(l.serial.Add(1)), Subject: pkix.Name{CommonName: "synthetic trial peer"},
		NotBefore: l.ca.NotBefore, NotAfter: l.ca.NotAfter, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		template.ExtKeyUsage[0] = x509.ExtKeyUsageServerAuth
		template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	leaf := l.issue(template, l.ca, key)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		l.t.Fatal("synthetic trial key encoding failed")
	}
	defer clear(der)
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(encoded)
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	roots := x509.NewCertPool()
	roots.AddCert(l.ca)
	l.mu.Lock()
	l.peers[pin] = template.ExtKeyUsage[0]
	l.mu.Unlock()
	// The node rejects duplicate paths, including two copies of the same CA.
	return trialProcessPeer{
		caFile:   l.file(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l.ca.Raw})),
		certFile: l.file(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})),
		keyFile:  l.file(encoded), pinText: base64.RawURLEncoding.EncodeToString(pin[:]),
		roots: roots, cert: tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}, pin: pin,
	}
}

func (l *trialProcessLab) address() string {
	l.t.Helper()
	for range 16 {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			l.t.Fatal("trial loopback address unavailable")
		}
		address := listener.Addr().String()
		if listener.Close() != nil {
			l.t.Fatal("trial loopback release failed")
		}
		l.mu.Lock()
		prior := l.addresses[address]
		l.addresses[address] = true
		l.mu.Unlock()
		if !prior {
			return address
		}
	}
	l.t.Fatal("trial loopback address collision")
	return ""
}

func trialProcessCommandAllowed(binary, envKey string) bool {
	switch binary {
	case "local-trial-owner":
		return envKey == "SYN443_LOCAL_TRIAL_CONFIG_OWNER_FILE" || envKey == "SYN443_LOCAL_TRIAL_POLICY_OWNER_FILE"
	case "local-trial-reader":
		return envKey == "SYN443_LOCAL_TRIAL_DELIVERY_FILE"
	case "route-activation-verifier":
		return envKey == "SYN443_LOCAL_TRIAL_BASELINE_CONFIG"
	}
	return false
}

// Only the disposable PostgreSQL job in tools/test_invitations.sh may run these
// binaries. Bind the executable to its opened file, not a second path lookup.
func (l *trialProcessLab) executable(binary, envKey string) *os.File {
	l.t.Helper()
	container := os.Getenv("SYN443_RESTORE_FIXTURE_CONTAINER")
	id, err := hex.DecodeString(container)
	tmp, dir := os.Getenv("RUNNER_TEMP"), os.Getenv("SYN443_TEST_TRIAL_BIN_DIR")
	if runtime.GOOS != "linux" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("CI") != "true" ||
		err != nil || len(id) != 32 || hex.EncodeToString(id) != container ||
		os.Getenv("SYN443_TEST_DATABASE") != "postgres://postgres@127.0.0.1:17848/postgres?sslmode=disable" ||
		!trialProcessCommandAllowed(binary, envKey) || !filepath.IsAbs(tmp) || filepath.Clean(tmp) != tmp ||
		tmp == "/" || dir != filepath.Join(tmp, "syn443-trial-bin") {
		l.t.Fatal("isolated trial process job required")
	}
	path := filepath.Join(dir, binary)
	clean, err := filepath.EvalSymlinks(path)
	info, statErr := os.Lstat(path)
	if err != nil || clean != path || statErr != nil || !info.Mode().IsRegular() ||
		info.Mode()&0100 == 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 {
		l.t.Fatal("trial executable path rejected")
	}
	f, err := os.Open(path)
	if err != nil {
		l.t.Fatal("trial executable unavailable")
	}
	opened, statErr := f.Stat()
	image, elfErr := elf.NewFile(f)
	build, buildErr := buildinfo.Read(f)
	if statErr != nil || !os.SameFile(info, opened) || elfErr != nil ||
		(image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN) || buildErr != nil ||
		build.Path != "github.com/nd4y/syn443-control-plane/cmd/"+binary {
		f.Close()
		l.t.Fatal("trial executable identity rejected")
	}
	return f
}

func (l *trialProcessLab) owns(path string) bool {
	l.mu.Lock()
	original := l.files[path]
	l.mu.Unlock()
	if original == nil || filepath.Dir(path) != l.dir {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode() == 0600 && os.SameFile(info, original)
}

func (l *trialProcessLab) start(binary, envKey, configFile, address string, peer trialProcessPeer, serverPin [32]byte) func() {
	l.t.Helper()
	l.mu.Lock()
	known := l.addresses[address] && l.peers[peer.pin] == x509.ExtKeyUsageClientAuth && l.peers[serverPin] == x509.ExtKeyUsageServerAuth
	l.mu.Unlock()
	if !known || !l.owns(configFile) || !l.owns(l.trustFile) {
		l.t.Fatal("unbound trial process input")
	}
	image := l.executable(binary, envKey)
	defer image.Close()
	cmd := exec.Command("/proc/self/fd/3")
	cmd.Args[0] = binary
	cmd.ExtraFiles = []*os.File{image}
	cmd.Dir = l.dir
	cmd.Env = []string{envKey + "=" + configFile, "SSL_CERT_FILE=" + l.trustFile, "SSL_CERT_DIR=" + l.emptyDir}
	// Use the command's startup budget. The journey requests a fresh
	// device witness only after every listener has authenticated its peer.
	timeout := 20 * time.Second
	if binary == "route-activation-verifier" {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(l.t.Context(), timeout)
	defer cancel()
	if cmd.Start() != nil {
		l.t.Fatal("trial process start failed", envKey)
	}
	done := make(chan struct{})
	var result error
	go func() {
		result = cmd.Wait()
		close(done)
		cancel()
	}()
	stop := sync.OnceFunc(func() {
		killErr := cmd.Process.Kill()
		<-done
		var exit *exec.ExitError
		if killErr != nil || !errors.As(result, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			l.t.Error("trial process exited outside owned shutdown", envKey, result)
		}
	})
	l.t.Cleanup(stop)
	if !trialProcessReady(ctx, address, peer, serverPin) || ctx.Err() != nil {
		cause := ctx.Err()
		stop()
		l.t.Fatal("trial process failed authenticated readiness", envKey, cause)
	}
	return stop
}

// TLS 1.3 may complete the client's handshake before the server has accepted
// its certificate. Require a reply on that connection without invoking a POST.
func trialProcessReady(ctx context.Context, address string, peer trialProcessPeer, serverPin [32]byte) bool {
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: peer.roots, Certificates: []tls.Certificate{peer.cert},
			VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 ||
					sha256.Sum256(s.PeerCertificates[0].RawSubjectPublicKeyInfo) != serverPin {
					return errors.New("trial server identity rejected")
				}
				return nil
			},
		},
	}
	defer transport.CloseIdleConnections()
	retry := time.NewTicker(20 * time.Millisecond)
	defer retry.Stop()
	for ctx.Err() == nil {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+address+"/", nil)
		if err != nil {
			return false
		}
		reply, err := transport.RoundTrip(req)
		if err == nil {
			return reply.Body.Close() == nil && reply.TLS != nil
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-retry.C:
		}
	}
	return false
}

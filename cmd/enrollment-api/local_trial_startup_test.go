package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type trialStartupFixture struct {
	path             string
	config           enrollment.Config
	fields           map[string]any
	now              time.Time
	clientPin, caPin string
}

func trialStartupWrite(t *testing.T, path string, raw []byte) {
	t.Helper()
	if os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("write synthetic trial file")
	}
}

func (f trialStartupFixture) save(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.fields)
	if err != nil {
		t.Fatal("encode trial fixture")
	}
	trialStartupWrite(t, f.path, raw)
}

func (f trialStartupFixture) text(name string) string { return f.fields[name].(string) }

func newTrialStartupFixture(t *testing.T, change func(ca, client *x509.Certificate)) trialStartupFixture {
	t.Helper()
	dir := t.TempDir()
	now := time.Unix(1800000000, 0).UTC()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal("generate ephemeral trial key")
		}
		return k
	}
	pin := func(k *ecdsa.PrivateKey) string {
		spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			t.Fatal("encode trial peer")
		}
		sum := sha256.Sum256(spki)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	root, client := key(), key()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic trial root"},
		NotBefore: now, NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "synthetic trial caller"},
		NotBefore: now, NotAfter: now.Add(time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if change != nil {
		change(ca, leaf)
	}
	writePEM := func(name, kind string, der []byte) {
		raw := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
		defer clear(raw)
		trialStartupWrite(t, filepath.Join(dir, name), raw)
	}
	for name, material := range map[string]struct {
		cert *x509.Certificate
		key  *ecdsa.PrivateKey
	}{"ca.pem": {ca, root}, "caller.pem": {leaf, client}} {
		der, err := x509.CreateCertificate(rand.Reader, material.cert, ca, &material.key.PublicKey, root)
		if err != nil {
			t.Fatal("issue synthetic trial certificate")
		}
		writePEM(name, "CERTIFICATE", der)
	}
	der, err := x509.MarshalPKCS8PrivateKey(client)
	if err != nil {
		t.Fatal("encode ephemeral trial key")
	}
	defer clear(der)
	writePEM("caller-key.pem", "PRIVATE KEY", der)
	c := enrollment.Config{Origin: "https://api.example.invalid", Issuer: "https://issuer.example.invalid/realms/fixture"}
	f := trialStartupFixture{
		path: filepath.Join(dir, "trial.json"), config: c, now: now, clientPin: pin(client), caPin: pin(root),
		fields: map[string]any{
			"schemaVersion": 1, "apiOrigin": c.Origin, "issuer": c.Issuer,
			"readerOrigin": "https://reader.example.invalid", "serverPin": pin(key()),
			"epochFile": filepath.Join(dir, "epoch"), "caFile": filepath.Join(dir, "ca.pem"),
			"certificateFile": filepath.Join(dir, "caller.pem"), "keyFile": filepath.Join(dir, "caller-key.pem"),
		},
	}
	trialStartupWrite(t, f.text("epochFile"), []byte("7\n"))
	f.save(t)
	return f
}

func (f trialStartupFixture) reject(t *testing.T) {
	t.Helper()
	got, err := loadEnrollmentTrial(t.Context(), f.path, f.config, enrollment.PrivateFile, f.now)
	if got != nil || err != identity.ErrInvalid {
		t.Fatal("accepted invalid trial startup or leaked a different error")
	}
}

// Observe the actual returned buffer, including on errors after a successful read.
func (f trialStartupFixture) inspectKey(t *testing.T, ctx context.Context, afterRead func()) (*enrollmentTrialStartup, error) {
	t.Helper()
	limits := map[string]int64{f.path: 16384, f.text("caFile"): 16384, f.text("certificateFile"): 32768, f.text("keyFile"): 8192}
	var key []byte
	read := func(path string, limit int64) ([]byte, error) {
		if limit != limits[path] || limit <= 0 {
			t.Fatal("unexpected startup read or size bound")
		}
		raw, err := enrollment.PrivateFile(path, limit)
		if path == f.text("keyFile") {
			if err != nil || key != nil || len(raw) == 0 || bytes.Equal(raw, make([]byte, len(raw))) {
				t.Fatal("expected one nonempty key read")
			}
			key = raw
			if afterRead != nil {
				afterRead()
			}
		}
		return raw, err
	}
	got, err := loadEnrollmentTrial(ctx, f.path, f.config, read, f.now)
	if len(key) == 0 || !bytes.Equal(key, make([]byte, len(key))) {
		t.Fatal("startup did not erase the raw private key")
	}
	return got, err
}

func TestEnrollmentLocalTrialStartupDisabledWithoutExplicitFile(t *testing.T) {
	never := func(string, int64) ([]byte, error) {
		t.Fatal("disabled startup accessed a file")
		return nil, identity.ErrInvalid
	}
	for _, fixture := range []bool{false, true} {
		c := enrollment.Config{FixtureHTTP: fixture}
		if got, err := loadEnrollmentTrial(t.Context(), "", c, never, time.Time{}); got != nil || err != nil {
			t.Fatal("empty path enabled trial delivery")
		}
	}
	f := newTrialStartupFixture(t, nil)
	f.config.FixtureHTTP = true
	f.reject(t)
	f.config.FixtureHTTP = false
	if got, err := loadEnrollmentTrial(t.Context(), f.path, f.config, nil, f.now); got != nil || err != identity.ErrInvalid {
		t.Fatal("accepted missing private file reader")
	}
}

func TestEnrollmentLocalTrialStartupKeepsLiveEpochAndClearsKey(t *testing.T) {
	f := newTrialStartupFixture(t, nil)
	check := func() *enrollmentTrialStartup {
		t.Helper()
		got, err := f.inspectKey(t, t.Context(), nil)
		if err != nil || got == nil || got.source == nil || got.head == nil || got.origin != f.config.Origin || got.issuer != f.config.Issuer {
			t.Fatal("missing explicit authority or pinned reader")
		}
		return got
	}
	got := check()
	if epoch, err := got.head(t.Context()); err != nil || epoch != 7 {
		t.Fatal("initial epoch unavailable")
	}
	next := f.path + ".next"
	trialStartupWrite(t, next, []byte("8\n"))
	if os.Rename(next, f.text("epochFile")) != nil {
		t.Fatal("rotate synthetic epoch")
	}
	if epoch, err := got.head(t.Context()); err != nil || epoch != 8 {
		t.Fatal("startup cached the first epoch")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if epoch, err := got.head(ctx); err == nil || epoch != 0 {
		t.Fatal("cancelled head returned authority")
	}
	// The reader's server CA need not be the issuer of the Enrollment client.
	other := newTrialStartupFixture(t, nil)
	f.fields["caFile"] = other.text("caFile")
	f.now = f.now.Add(time.Hour - time.Nanosecond)
	f.save(t)
	check()
}

func TestEnrollmentLocalTrialStartupRequiresExactConfigAndOrigins(t *testing.T) {
	f := newTrialStartupFixture(t, nil)
	original := maps.Clone(f.fields)
	for name := range original {
		t.Run(name, func(t *testing.T) {
			f.fields = maps.Clone(original)
			delete(f.fields, name)
			f.save(t)
			f.reject(t)
			f.fields[strings.ToUpper(name[:1])+name[1:]] = original[name]
			f.save(t)
			f.reject(t)
		})
	}
	for _, bad := range []struct {
		name  string
		value any
	}{
		{"schemaVersion", 2}, {"schemaVersion", "1"}, {"schemaVersion", true}, {"extra", false},
		{"apiOrigin", "https://other.example.invalid"}, {"issuer", f.config.Issuer + "-other"},
		{"readerOrigin", f.config.Origin}, {"readerOrigin", "https://issuer.example.invalid"},
		{"readerOrigin", "http://reader.example.invalid"}, {"readerOrigin", "https://reader.example.invalid/path"},
		{"readerOrigin", "https://reader.example.invalid?"}, {"readerOrigin", "https://client@reader.example.invalid"},
	} {
		f.fields = maps.Clone(original)
		f.fields[bad.name] = bad.value
		f.save(t)
		f.reject(t)
	}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal("marshal trial config")
	}
	for _, invalid := range []string{"{", "null", string(raw) + "{}", string(raw[:len(raw)-1]) + ",\"schemaVersion\":1}"} {
		trialStartupWrite(t, f.path, []byte(invalid))
		f.reject(t)
	}
}

func TestEnrollmentLocalTrialStartupBoundsPrivateFilesAndPaths(t *testing.T) {
	f := newTrialStartupFixture(t, nil)
	original := maps.Clone(f.fields)
	for _, field := range []string{"epochFile", "caFile", "certificateFile", "keyFile"} {
		t.Run(field, func(t *testing.T) {
			name := original[field].(string)
			for _, bad := range []string{"", filepath.Base(name), filepath.Dir(name) + "/./" + filepath.Base(name), f.path} {
				f.fields = maps.Clone(original)
				f.fields[field] = bad
				f.save(t)
				f.reject(t)
			}
			for _, other := range []string{"epochFile", "caFile", "certificateFile", "keyFile"} {
				if other != field {
					f.fields = maps.Clone(original)
					f.fields[field] = original[other]
					f.save(t)
					f.reject(t)
				}
			}
		})
	}
	f.fields = original
	f.save(t)
	f.path = filepath.Dir(f.path) + "/./" + filepath.Base(f.path)
	f.reject(t)
	for field, limit := range map[string]int{"config": 16384, "caFile": 16384, "certificateFile": 32768, "keyFile": 8192} {
		t.Run(field, func(t *testing.T) {
			files := newTrialStartupFixture(t, nil)
			path := files.path
			if field != "config" {
				path = files.text(field)
			}
			if os.Chmod(path, 0640) != nil {
				t.Fatal("prepare synthetic file permissions")
			}
			files.reject(t)
			if os.Chmod(path, 0600) != nil {
				t.Fatal("restore synthetic file permissions")
			}
			trialStartupWrite(t, path, bytes.Repeat([]byte(" "), limit+1))
			files.reject(t)
			if os.Rename(path, path+".unavailable") != nil {
				t.Fatal("make synthetic input unavailable")
			}
			files.reject(t)
		})
	}
}

func TestEnrollmentLocalTrialStartupRejectsInvalidPinsAndCredentials(t *testing.T) {
	f := newTrialStartupFixture(t, nil)
	pin := f.text("serverPin")
	for _, bad := range []string{"", pin[:42], pin + "=", pin[:42] + "B", f.clientPin, f.caPin,
		base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))} {
		f.fields["serverPin"] = bad
		f.save(t)
		f.reject(t)
	}
	f.fields["serverPin"] = pin
	other := newTrialStartupFixture(t, nil)
	f.fields["keyFile"] = other.text("keyFile")
	f.save(t)
	if got, err := f.inspectKey(t, t.Context(), nil); got != nil || err != identity.ErrInvalid {
		t.Fatal("accepted a different private key")
	}

	t.Run("sec1-under-pkcs8-label", func(t *testing.T) {
		files := newTrialStartupFixture(t, nil)
		path := files.text("keyFile")
		raw, err := enrollment.PrivateFile(path, 8192)
		if err != nil {
			t.Fatal("read synthetic key")
		}
		defer clear(raw)
		block, _ := pem.Decode(raw)
		if block == nil {
			t.Fatal("decode synthetic key")
		}
		defer clear(block.Bytes)
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			t.Fatal("parse synthetic key")
		}
		// Keep the same key and label. Only the DER format differs.
		der, err := x509.MarshalECPrivateKey(key.(*ecdsa.PrivateKey))
		if err != nil {
			t.Fatal("encode synthetic SEC1 key")
		}
		defer clear(der)
		wrong := pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: der})
		defer clear(wrong)
		trialStartupWrite(t, path, wrong)
		if got, err := files.inspectKey(t, t.Context(), nil); got != nil || err != identity.ErrInvalid {
			t.Fatal("accepted SEC1 under PKCS8 label")
		}
	})
	for _, pair := range [][2]string{{"certificateFile", "caFile"}, {"certificateFile", "keyFile"}, {"caFile", "keyFile"}} {
		files := newTrialStartupFixture(t, nil)
		a, b := pair[0], pair[1]
		files.fields[a], files.fields[b] = files.fields[b], files.fields[a]
		files.save(t)
		files.reject(t)
	}
	for _, field := range []string{"caFile", "certificateFile", "keyFile"} {
		files := newTrialStartupFixture(t, nil)
		path := files.text(field)
		raw, err := enrollment.PrivateFile(path, 16384)
		if err != nil {
			t.Fatal("read synthetic PEM")
		}
		duplicate := bytes.Repeat(raw, 2)
		clear(raw)
		trialStartupWrite(t, path, duplicate)
		clear(duplicate)
		files.reject(t)
	}
	for mode, change := range map[string]func(*x509.Certificate, *x509.Certificate){
		"wrong-eku":                 func(_, c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
		"missing-eku":               func(_, c *x509.Certificate) { c.ExtKeyUsage = nil },
		"extra-eku":                 func(_, c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) },
		"not-signing":               func(_, c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyAgreement },
		"client-ca":                 func(_, c *x509.Certificate) { c.IsCA = true },
		"client-signs-certificates": func(_, c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign },
		"client-expired":            func(_, c *x509.Certificate) { c.NotAfter, c.NotBefore = c.NotBefore, c.NotBefore.Add(-time.Hour) },
		"client-future":             func(_, c *x509.Certificate) { c.NotBefore = c.NotBefore.Add(time.Second) },
		"not-ca":                    func(c, _ *x509.Certificate) { c.IsCA = false },
		"no-cert-sign":              func(c, _ *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature },
		"ca-expired":                func(c, _ *x509.Certificate) { c.NotAfter, c.NotBefore = c.NotBefore, c.NotBefore.Add(-time.Hour) },
		"ca-future":                 func(c, _ *x509.Certificate) { c.NotBefore = c.NotBefore.Add(time.Second) },
	} {
		t.Run(mode, func(t *testing.T) { newTrialStartupFixture(t, change).reject(t) })
	}
}

func TestEnrollmentLocalTrialStartupRejectsUnavailableOrCancelledAuthority(t *testing.T) {
	f := newTrialStartupFixture(t, nil)
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := loadEnrollmentTrial(stopped, f.path, f.config, enrollment.PrivateFile, f.now); got != nil || err != identity.ErrInvalid {
		t.Fatal("accepted cancelled startup")
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	if got, err := f.inspectKey(t, ctx, stop); got != nil || err != identity.ErrInvalid {
		t.Fatal("accepted cancellation during key read")
	}
	epoch := f.text("epochFile")
	for _, raw := range []string{"", "0\n", "07", "9007199254740992", "7\n8\n"} {
		trialStartupWrite(t, epoch, []byte(raw))
		f.reject(t)
	}
	trialStartupWrite(t, epoch, []byte("7\n"))
	if os.Chmod(epoch, 0620) != nil {
		t.Fatal("prepare writable authority")
	}
	f.reject(t)
	f.fields["epochFile"] = epoch + ".missing"
	f.save(t)
	f.reject(t)
}

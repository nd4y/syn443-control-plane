package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type archiveStartupFiles struct {
	path, epoch string
	config      archiveStartupConfig
	identity    enrollment.Config
}

func archiveStartupPublicKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("synthetic public root", err)
	}
	raw, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal("synthetic public encoding", err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func archiveStartupWrite(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal("synthetic owner file", err)
	}
}

func (f archiveStartupFiles) write(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.config)
	if err != nil {
		t.Fatal("synthetic config", err)
	}
	archiveStartupWrite(t, f.path, raw)
}

func newArchiveStartupFiles(t *testing.T) archiveStartupFiles {
	t.Helper()
	dir := t.TempDir()
	f := archiveStartupFiles{
		path: filepath.Join(dir, "archive.json"), epoch: filepath.Join(dir, "archive-epoch"),
		config: archiveStartupConfig{ConfigRoots: map[string]string{"fixture-config": archiveStartupPublicKey(t)},
			ArchiveKeyID: "fixture-storage", ArchiveKeyFile: filepath.Join(dir, "archive-key"), RetentionSeconds: 3600},
		identity: enrollment.Config{Roots: map[string]string{"fixture-policy": archiveStartupPublicKey(t)},
			EncryptionKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{61}, 32))},
	}
	f.write(t)
	archiveStartupWrite(t, f.epoch, []byte("7\n"))
	archiveStartupWrite(t, f.config.ArchiveKeyFile, []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{62}, 32))+"\n"))
	return f
}

func TestEnrollmentArchiveStartupRequiresPairedExplicitFiles(t *testing.T) {
	reads := 0
	read := func(string, int64) ([]byte, error) { reads++; return nil, errors.New("unexpected file read") }
	config, err := loadEnrollmentSupportArchive(nil, "", "", enrollment.Config{}, read)
	if err != nil || config != nil || reads != 0 || installEnrollmentSupportArchive(nil, nil, config) != nil {
		t.Fatal("absent opt-in changed ordinary startup")
	}
	for _, paths := range [][2]string{{"synthetic-config", ""}, {"", "synthetic-epoch"}} {
		config, err := loadEnrollmentSupportArchive(t.Context(), paths[0], paths[1], enrollment.Config{}, read)
		if config != nil || !errors.Is(err, identity.ErrInvalid) || reads != 0 {
			t.Fatal("partial pair read dependencies or was accepted")
		}
		t.Setenv(supportArchiveConfigEnvironment, paths[0])
		t.Setenv(deviceprovisioning.SupportArchiveEpochEnvironment, paths[1])
		t.Setenv("SYN443_ENROLLMENT_CONFIG", filepath.Join(t.TempDir(), "must-not-open"))
		if !errors.Is(runEnrollmentAPI(nil), identity.ErrInvalid) {
			t.Fatal("partial archive pair reached ordinary startup")
		}
	}
}

func TestEnrollmentArchiveStartupBoundsPrivateConfigAndTrust(t *testing.T) {
	changes := map[string]func(*archiveStartupFiles){
		"no roots": func(f *archiveStartupFiles) { f.config.ConfigRoots = nil },
		"too many roots": func(f *archiveStartupFiles) {
			for n := 0; n < 5; n++ {
				f.config.ConfigRoots[fmt.Sprint(n)] = archiveStartupPublicKey(t)
			}
		},
		"invalid root":    func(f *archiveStartupFiles) { f.config.ConfigRoots["fixture-config"] = "invalid" },
		"invalid root id": func(f *archiveStartupFiles) { f.config.ConfigRoots["bad/id"] = archiveStartupPublicKey(t) },
		"same root id":    func(f *archiveStartupFiles) { f.config.ConfigRoots["fixture-policy"] = archiveStartupPublicKey(t) },
		"same public point": func(f *archiveStartupFiles) {
			f.config.ConfigRoots["fixture-config"] = f.identity.Roots["fixture-policy"]
		},
		"no policy root":    func(f *archiveStartupFiles) { f.identity.Roots = nil },
		"invalid key id":    func(f *archiveStartupFiles) { f.config.ArchiveKeyID = "bad/id" },
		"relative key":      func(f *archiveStartupFiles) { f.config.ArchiveKeyFile = "relative-key" },
		"missing key":       func(f *archiveStartupFiles) { f.config.ArchiveKeyFile = filepath.Join(t.TempDir(), "absent") },
		"nul key path":      func(f *archiveStartupFiles) { f.config.ArchiveKeyFile += "\x00tail" },
		"long key path":     func(f *archiveStartupFiles) { f.config.ArchiveKeyFile += strings.Repeat("x", 4097) },
		"missing retention": func(f *archiveStartupFiles) { f.config.RetentionSeconds = 0 },
		"short retention":   func(f *archiveStartupFiles) { f.config.RetentionSeconds = 899 },
		"long retention":    func(f *archiveStartupFiles) { f.config.RetentionSeconds = 30*24*60*60 + 1 },
		"overflow":          func(f *archiveStartupFiles) { f.config.RetentionSeconds = 1<<63 - 1 },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			f := newArchiveStartupFiles(t)
			change(&f)
			f.write(t)
			if got, err := loadEnrollmentSupportArchive(t.Context(), f.path, f.epoch, f.identity, enrollment.PrivateFile); got != nil || !errors.Is(err, identity.ErrInvalid) {
				t.Fatal("invalid closed startup configuration accepted")
			}
		})
	}
	for _, retention := range []int64{900, 30 * 24 * 60 * 60} {
		f := newArchiveStartupFiles(t)
		f.config.RetentionSeconds = retention
		f.write(t)
		if got, err := loadEnrollmentSupportArchive(t.Context(), f.path, f.epoch, f.identity, enrollment.PrivateFile); err != nil || got == nil || got.retention.Seconds() != float64(retention) {
			t.Fatal("inclusive retention limit rejected")
		}
	}
	for _, name := range []string{"unknown", "duplicate", "trailing", "oversize", "public permissions", "symlink"} {
		t.Run(name, func(t *testing.T) {
			f := newArchiveStartupFiles(t)
			raw, _ := json.Marshal(f.config)
			switch name {
			case "unknown":
				raw = append(raw[:len(raw)-1], []byte(`,"recipient":"forbidden"}`)...)
			case "duplicate":
				raw = append(raw[:len(raw)-1], []byte(`,"retentionSeconds":3600}`)...)
			case "trailing":
				raw = append(raw, []byte(` {}`)...)
			case "oversize":
				raw = append(raw, bytes.Repeat([]byte{' '}, 8193)...)
			case "public permissions":
				if err := os.Chmod(f.path, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				link := filepath.Join(t.TempDir(), "linked-config")
				if err := os.Symlink(f.path, link); err != nil {
					t.Fatal(err)
				}
				f.path = link
			}
			if name != "public permissions" && name != "symlink" {
				archiveStartupWrite(t, f.path, raw)
			}
			if got, err := loadEnrollmentSupportArchive(t.Context(), f.path, f.epoch, f.identity, enrollment.PrivateFile); got != nil || !errors.Is(err, identity.ErrInvalid) {
				t.Fatal("unsafe private config accepted")
			}
		})
	}
}

func TestEnrollmentArchiveStartupRequiresSeparateCanonicalStorageKey(t *testing.T) {
	for _, name := range []string{"same", "empty", "short", "unencoded", "noncanonical", "oversize", "public permissions"} {
		t.Run(name, func(t *testing.T) {
			f := newArchiveStartupFiles(t)
			value := []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{62}, 32)))
			switch name {
			case "same":
				value = []byte(f.identity.EncryptionKey)
			case "empty":
				value = nil
			case "short":
				value = []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{62}, 31)))
			case "unencoded":
				value = bytes.Repeat([]byte{62}, 32)
			case "noncanonical":
				value = value[:len(value)-1]
			case "oversize":
				value = append(value, bytes.Repeat([]byte{' '}, 129)...)
			}
			archiveStartupWrite(t, f.config.ArchiveKeyFile, value)
			if name == "public permissions" {
				if err := os.Chmod(f.config.ArchiveKeyFile, 0644); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := loadEnrollmentSupportArchive(t.Context(), f.path, f.epoch, f.identity, enrollment.PrivateFile); got != nil || !errors.Is(err, identity.ErrInvalid) {
				t.Fatal("unsafe or shared storage key accepted")
			}
		})
	}
}

func TestEnrollmentArchiveStartupReloadsEpochAndClearsTemporaryBytes(t *testing.T) {
	f := newArchiveStartupFiles(t)
	var returned [][]byte
	read := func(path string, limit int64) ([]byte, error) {
		raw, err := enrollment.PrivateFile(path, limit)
		returned = append(returned, raw)
		return raw, err
	}
	got, err := loadEnrollmentSupportArchive(t.Context(), f.path, f.epoch, f.identity, read)
	if err != nil || got == nil {
		t.Fatal("valid startup rejected")
	}
	for _, raw := range returned {
		if !bytes.Equal(raw, make([]byte, len(raw))) {
			t.Fatal("temporary private bytes retained")
		}
	}
	archiveStartupWrite(t, f.epoch, []byte("8\n"))
	if epoch, err := got.head(t.Context()); err != nil || epoch != 8 {
		t.Fatal("epoch was frozen at startup")
	}
	archiveStartupWrite(t, f.epoch, []byte("invalid\n"))
	if _, err := got.head(t.Context()); err == nil {
		t.Fatal("unreadable rotated epoch accepted")
	}
	for _, value := range []any{f.config, got} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if text := fmt.Sprintf(format, value); strings.Contains(text, f.path) || strings.Contains(text, f.config.ArchiveKeyFile) || strings.Contains(text, f.config.ArchiveKeyID) || !strings.Contains(text, "[redacted]") {
				t.Fatal("startup formatting exposed private configuration")
			}
		}
	}
}

func TestEnrollmentArchiveStartupRejectsMissingAPIAndCancellation(t *testing.T) {
	f := newArchiveStartupFiles(t)
	config, err := loadEnrollmentSupportArchive(t.Context(), f.path, f.epoch, f.identity, enrollment.PrivateFile)
	if err != nil {
		t.Fatal("valid startup rejected")
	}
	for _, api := range []*enrollment.API{nil, {}, {Store: &enrollment.Store{}}} {
		if !errors.Is(installEnrollmentSupportArchive(t.Context(), api, config), identity.ErrInvalid) {
			t.Fatal("missing restricted API accepted")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := loadEnrollmentSupportArchive(canceled, f.path, f.epoch, f.identity, enrollment.PrivateFile); got != nil || !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("canceled loader accepted")
	}
	if !errors.Is(installEnrollmentSupportArchive(canceled, nil, config), identity.ErrInvalid) {
		t.Fatal("canceled install accepted")
	}
	if !errors.Is(installEnrollmentSupportArchive(nil, nil, config), identity.ErrInvalid) {
		t.Fatal("missing context accepted")
	}
}

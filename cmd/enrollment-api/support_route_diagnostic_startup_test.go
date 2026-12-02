package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type routeStartupFiles struct {
	path, epoch string
	config      routeDiagnosticStartupConfig
	identity    enrollment.Config
}

func newRouteStartupFiles(t *testing.T) routeStartupFiles {
	t.Helper()
	dir := t.TempDir()
	f := routeStartupFiles{path: filepath.Join(dir, "route-public.json"), epoch: filepath.Join(dir, "route-epoch"),
		config: routeDiagnosticStartupConfig{ConfigRoots: map[string]string{"fixture-config": archiveStartupPublicKey(t)}}, identity: enrollment.Config{Roots: map[string]string{"fixture-policy": archiveStartupPublicKey(t)}}}
	f.write(t)
	archiveStartupWrite(t, f.epoch, []byte("7\n"))
	return f
}
func (f routeStartupFiles) write(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.config)
	if err != nil {
		t.Fatal(err)
	}
	archiveStartupWrite(t, f.path, raw)
}
func routeStartupStatus(api *enrollment.API) int {
	return routeStartupPathStatus(api, "/v1/device/support-route-diagnostic/offer")
}
func routeStartupPathStatus(api *enrollment.API, path string) int {
	req := httptest.NewRequest(http.MethodPost, "https://archive-startup.example.invalid"+path, bytes.NewReader([]byte("{}")))
	req.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	api.ServeHTTP(reply, req)
	return reply.Code
}

func TestEnrollmentRouteDiagnosticStartupRequiresPairedExplicitFiles(t *testing.T) {
	reads := 0
	read := func(string, int64) ([]byte, error) { reads++; return nil, errors.New("unexpected read") }
	if got, err := loadEnrollmentRouteDiagnostic(nil, "", "", enrollment.Config{}, read); err != nil || got != nil || reads != 0 || installEnrollmentRouteDiagnostic(nil, nil, got) != nil {
		t.Fatal("default startup acquired dependencies")
	}
	f := newRouteStartupFiles(t)
	for _, paths := range [][2]string{{f.path, ""}, {"", f.epoch}, {"relative", f.epoch}, {f.path, "relative"}, {f.path, f.path}} {
		if got, err := loadEnrollmentRouteDiagnostic(t.Context(), paths[0], paths[1], f.identity, read); got != nil || !errors.Is(err, identity.ErrInvalid) || reads != 0 {
			t.Fatal("partial/unsafe config reached file reader")
		}
	}
}

func TestEnrollmentRouteDiagnosticStartupBoundsPublicRootsAndSeparation(t *testing.T) {
	for _, mode := range []string{"empty", "too-many", "bad-root", "bad-id", "same-id", "same-point", "unknown", "duplicate", "oversize", "permissions", "missing-policy"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteStartupFiles(t)
			switch mode {
			case "empty":
				f.config.ConfigRoots = nil
			case "too-many":
				for n := 0; n < 5; n++ {
					f.config.ConfigRoots[fmt.Sprint(n)] = archiveStartupPublicKey(t)
				}
			case "bad-root":
				f.config.ConfigRoots["fixture-config"] = "not-a-public-key"
			case "bad-id":
				f.config.ConfigRoots = map[string]string{"bad/id": archiveStartupPublicKey(t)}
			case "same-id":
				f.config.ConfigRoots = map[string]string{"fixture-policy": archiveStartupPublicKey(t)}
			case "same-point":
				f.config.ConfigRoots["fixture-config"] = f.identity.Roots["fixture-policy"]
			case "missing-policy":
				f.identity.Roots = nil
			}
			f.write(t)
			raw, err := os.ReadFile(f.path)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "unknown":
				raw = append(raw[:len(raw)-1], []byte(`,"archiveKeyFile":"ignored"}`)...)
			case "duplicate":
				raw = append(raw[:len(raw)-1], []byte(`,"configRoots":{}}`)...)
			case "oversize":
				raw = bytes.Repeat([]byte{' '}, 8193)
			}
			archiveStartupWrite(t, f.path, raw)
			if mode == "permissions" {
				if err = os.Chmod(f.path, 0644); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := loadEnrollmentRouteDiagnostic(t.Context(), f.path, f.epoch, f.identity, enrollment.PrivateFile); got != nil || !errors.Is(err, identity.ErrInvalid) {
				t.Fatal("unsafe trust accepted")
			}
		})
	}
}

func TestEnrollmentRouteDiagnosticStartupReloadsEpochAndClearsInput(t *testing.T) {
	f := newRouteStartupFiles(t)
	var owned []byte
	reads := 0
	read := func(path string, max int64) ([]byte, error) {
		reads++
		if path != f.path || max != 8192 {
			t.Fatal("unrelated archive/activation configuration read")
		}
		var err error
		owned, err = enrollment.PrivateFile(path, max)
		return owned, err
	}
	got, err := loadEnrollmentRouteDiagnostic(t.Context(), f.path, f.epoch, f.identity, read)
	if err != nil || got == nil || reads != 1 || !bytes.Equal(owned, make([]byte, len(owned))) {
		t.Fatal("bounded public root preparation", err)
	}
	if value, err := got.head(t.Context()); err != nil || value != 7 {
		t.Fatal("independent epoch", err)
	}
	archiveStartupWrite(t, f.epoch, []byte("8\n"))
	if value, err := got.head(t.Context()); err != nil || value != 8 {
		t.Fatal("cached startup epoch", err)
	}
	archiveStartupWrite(t, f.epoch, []byte("08\n"))
	if _, err = got.head(t.Context()); err == nil {
		t.Fatal("noncanonical epoch accepted")
	}
	for _, value := range []any{f.config, got} {
		if text := fmt.Sprintf("%v %#v", value, value); bytes.Contains([]byte(text), []byte(f.path)) || !bytes.Contains([]byte(text), []byte("redacted")) {
			t.Fatal("startup formatting leaked input")
		}
	}
}

func TestEnrollmentRouteDiagnosticStartupRejectsMissingRuntimeAndCancellation(t *testing.T) {
	f := newRouteStartupFiles(t)
	config, err := loadEnrollmentRouteDiagnostic(t.Context(), f.path, f.epoch, f.identity, enrollment.PrivateFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, api := range []*enrollment.API{nil, {}, {Store: &enrollment.Store{}}} {
		if err := installEnrollmentRouteDiagnostic(t.Context(), api, config); !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("missing restricted store accepted")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := loadEnrollmentRouteDiagnostic(canceled, f.path, f.epoch, f.identity, enrollment.PrivateFile); got != nil || !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("canceled trust load succeeded")
	}
	if err := installEnrollmentRouteDiagnostic(canceled, nil, config); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("canceled install succeeded")
	}
	if err := installEnrollmentRouteDiagnostic(nil, nil, config); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("nil install context accepted")
	}
}

func TestEnrollmentRouteDiagnosticStartupLeavesDefaultRoutesAbsent(t *testing.T) {
	f := newRouteStartupFiles(t)
	roots, err := enrollment.PublicRoots(f.identity)
	if err != nil {
		t.Fatal(err)
	}
	api, err := enrollment.NewAPI(&enrollment.Store{}, nil, "https://archive-startup.example.invalid", roots, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = installEnrollmentRouteDiagnostic(t.Context(), api, nil); err != nil || routeStartupStatus(api) != http.StatusNotFound {
		t.Fatal("default path became registered")
	}
	if routeStartupPathStatus(api, "/v1/device/support-archive/offer") != http.StatusNotFound {
		t.Fatal("default enabled an unrelated archive path")
	}
}

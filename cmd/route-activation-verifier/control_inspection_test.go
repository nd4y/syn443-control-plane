package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

func TestRouteActivationServiceControlPinIsOptionalDistinctAndClosed(t *testing.T) {
	for _, mode := range []string{"off", "valid", "config", "policy", "server", "policy-root", "null", "empty", "zero"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			controlPin := sha256.Sum256(f.foreignCert.Leaf.RawSubjectPublicKeyInfo)
			if mode != "off" {
				f.config.ControlClientSPKI = hex.EncodeToString(controlPin[:])
			}
			switch mode {
			case "config":
				f.config.ControlClientSPKI = f.config.ConfigClientSPKI
			case "policy":
				f.config.ControlClientSPKI = f.config.PolicyClientSPKI
			case "server":
				f.config.ControlClientSPKI = hex.EncodeToString(f.serverPin[:])
			case "policy-root":
				raw, _ := base64.StdEncoding.DecodeString(f.config.PolicyRoots["synthetic-policy"])
				pin := sha256.Sum256(raw)
				f.config.ControlClientSPKI = hex.EncodeToString(pin[:])
			case "zero":
				f.config.ControlClientSPKI = hex.EncodeToString(make([]byte, 32))
			}
			f.save(t)
			if mode == "null" || mode == "empty" {
				raw, err := os.ReadFile(f.path)
				if err != nil {
					t.Fatal(err)
				}
				replacement := []byte("null")
				if mode == "empty" {
					replacement = []byte(`""`)
				}
				raw = bytes.Replace(raw, []byte(`"`+f.config.ControlClientSPKI+`"`), replacement, 1)
				if os.WriteFile(f.path, raw, 0600) != nil {
					t.Fatal("config mutation")
				}
			}
			p, err := f.load(t)
			if p != nil {
				defer p.clear()
			}
			if mode == "off" {
				if err != nil || p.controlPin != ([sha256.Size]byte{}) {
					t.Fatal("default two-role behavior changed", err)
				}
			} else if mode == "valid" {
				if err != nil || p.controlPin != controlPin {
					t.Fatal("CONTROL opt-in unavailable", err)
				}
			} else if err == nil {
				t.Fatal("ambiguous CONTROL identity accepted")
			}
		})
	}
}

type inspectFunc func(context.Context, deviceprovisioning.RouteDiagnosticActivationInspectionEvidence, time.Time) (contract.LiveBinding, error)

func (f inspectFunc) InspectRouteDiagnosticActivation(ctx context.Context, e deviceprovisioning.RouteDiagnosticActivationInspectionEvidence, at time.Time) (contract.LiveBinding, error) {
	return f(ctx, e, at)
}

func TestRouteActivationServiceControlInspectionRequiresOwnedPreflight(t *testing.T) {
	for _, present := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing", true: "valid"}[present], func(t *testing.T) {
			f := newFixture(t)
			pin := sha256.Sum256(f.foreignCert.Leaf.RawSubjectPublicKeyInfo)
			f.config.ControlClientSPKI = hex.EncodeToString(pin[:])
			f.save(t)
			var bound, closed atomic.Int32
			open := func(context.Context, *prepared, enrollment.RouteDiagnosticActivationClock) (runtime, error) {
				value := runtime{verifier: verifyFunc(fixtureVerifier), close: func() error { closed.Add(1); return nil }}
				if present {
					value.inspector = inspectFunc(func(context.Context, deviceprovisioning.RouteDiagnosticActivationInspectionEvidence, time.Time) (contract.LiveBinding, error) {
						t.Error("startup inspected a profile")
						return contract.LiveBinding{}, enrollment.ErrDenied
					})
				}
				return value, nil
			}
			listen := func(context.Context, string, string) (net.Listener, error) { bound.Add(1); return nil, errUnavailable }
			if err := run(t.Context(), f.path, enrollment.PrivateFile, time.Now, open, listen); !errors.Is(err, errUnavailable) || closed.Load() != 1 {
				t.Fatal("unsafe startup or close", err)
			}
			want := int32(0)
			if present {
				want = 1
			}
			if bound.Load() != want {
				t.Fatal("inspection dependency not checked before bind")
			}
		})
	}
}

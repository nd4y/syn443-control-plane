package supportdiagnostic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

func TestAssignedRouteOptionsProjectOnlyExactSignedTargetFreeProfiles(t *testing.T) {
	f := newRouteAssignmentFixture(t)
	s, err := ProjectSignedRouteOptions(f.sign(t), f.roots, f.active.DeviceID, f.active.KeyThumbprint, f.now)
	if err != nil || len(s.Options) != 1 || s.Options[0].RouteRef != f.request.RouteRef || s.Options[0].CheckCount != 2 || s.ContentHash != f.payload.ContentHash || s.KeyThumbprint != f.payload.KeyThumbprint {
		t.Fatal("signed profile projection", err)
	}
	raw, _ := json.Marshal(s)
	for _, forbidden := range []string{"health.example.invalid", "https://", "target\"", "leaves", "stages", "engineConfig", "password", "expected_ip"} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatal("profile projection exposed source details")
		}
	}
	decoded, err := DecodeRouteOptionsSnapshot(raw, f.active.DeviceID, f.active.KeyThumbprint, f.payload.Revision, f.now)
	if err != nil || decoded.Options[0] != s.Options[0] {
		t.Fatal("stored projection changed exact signed reference", err)
	}
}

func TestAssignedRouteOptionsRejectForeignExpiredAndUnsupportedSignedPolicies(t *testing.T) {
	f := newRouteAssignmentFixture(t)
	signed := f.sign(t)
	for _, mode := range []string{"signature", "roots", "device", "key", "expiry", "future"} {
		t.Run(mode, func(t *testing.T) {
			wire, roots, device, key, at := signed, f.roots, f.active.DeviceID, f.active.KeyThumbprint, f.now
			switch mode {
			case "signature":
				wire = signed[:strings.LastIndexByte(signed, '.')+1] + strings.Repeat("A", 86)
			case "roots":
				roots = nil
			case "device":
				device = "foreign-synthetic-device"
			case "key":
				key = identity.Hash([]byte("foreign synthetic holder"))
			case "expiry":
				at = time.UnixMilli(f.payload.OfflineUntilMs)
			case "future":
				at = at.Add(-time.Millisecond)
			}
			if _, err := ProjectSignedRouteOptions(wire, roots, device, key, at); err == nil {
				t.Fatal("foreign or late source accepted")
			}
		})
	}
	for _, outbounds := range []string{`[{"type":"selector","tag":"direct","outbounds":["secondary"]},{"type":"direct","tag":"secondary"}]`, `[{"type":"socks","tag":"direct","detour":"missing"}]`, `[{"type":"direct","tag":"direct"},{"type":"direct","tag":"direct"}]`} {
		changed := newRouteAssignmentFixture(t)
		changed.editEngine(t, func(engine map[string]json.RawMessage) { engine["outbounds"] = json.RawMessage(outbounds) })
		if _, err := ProjectSignedRouteOptions(changed.sign(t), changed.roots, changed.active.DeviceID, changed.active.KeyThumbprint, changed.now); err == nil {
			t.Fatal("unsupported signed topology projected")
		}
	}
	legacy := newRouteAssignmentFixture(t)
	legacy.editEngine(t, func(engine map[string]json.RawMessage) {
		engine["route_checks"] = json.RawMessage(`[{"outbound":"direct","required":true,"checks":[{"method":"tcp","target":"health.example.invalid:443"}]}]`)
	})
	legacy.payload.RequiredCapabilities = []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2", "route.health.v1"}
	if _, err := ProjectSignedRouteOptions(legacy.sign(t), legacy.roots, legacy.active.DeviceID, legacy.active.KeyThumbprint, legacy.now); err == nil {
		t.Fatal("legacy unnamed checks became selectable")
	}
}

func TestAssignedRouteOptionsStoredShapeAndSourceBindingAreClosed(t *testing.T) {
	f := newRouteAssignmentFixture(t)
	s, err := ProjectSignedRouteOptions(f.sign(t), f.roots, f.active.DeviceID, f.active.KeyThumbprint, f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"device", "key", "revision", "config", "count", "duplicate", "future", "expired", "unknown", "null", "oversize", "too-many"} {
		t.Run(mode, func(t *testing.T) {
			copy := s
			copy.Options = append([]RouteOption{}, s.Options...)
			switch mode {
			case "device":
				copy.TargetDevice = "foreign-synthetic-device"
			case "key":
				copy.KeyThumbprint = identity.Hash([]byte("foreign key"))
			case "revision":
				copy.PolicyRevision++
			case "config":
				copy.ContentHash = strings.Repeat("b", 64)
			case "count":
				copy.Options[0].CheckCount = 5
			case "duplicate":
				copy.Options = append(copy.Options, copy.Options[0])
			case "future":
				copy.NotBeforeMs = f.now.Add(time.Millisecond).UnixMilli()
			case "expired":
				copy.OfflineUntilMs = f.now.UnixMilli()
			case "too-many":
				for len(copy.Options) <= MaxRouteOptions {
					copy.Options = append(copy.Options, copy.Options[0])
				}
			}
			raw, _ := json.Marshal(copy)
			if mode == "unknown" {
				raw = append(raw[:len(raw)-1], []byte(`,"target":"private synthetic marker"}`)...)
			}
			if mode == "null" {
				raw = []byte("null")
			}
			if mode == "oversize" {
				raw = append(raw, bytes.Repeat([]byte{' '}, MaxRouteOptionsSnapshotBytes)...)
			}
			if _, err := DecodeRouteOptionsSnapshot(raw, f.active.DeviceID, f.active.KeyThumbprint, f.payload.Revision, f.now); err == nil {
				t.Fatal("foreign or malformed snapshot accepted")
			}
		})
	}
}

func TestAssignedRouteOptionsBoundedPrefixNeverClaimsCompleteInventory(t *testing.T) {
	f := newRouteAssignmentFixture(t)
	s, err := ProjectSignedRouteOptions(f.sign(t), f.roots, f.active.DeviceID, f.active.KeyThumbprint, f.now)
	if err != nil {
		t.Fatal(err)
	}
	s.Options = nil
	for i := 0; i < MaxRouteOptions; i++ {
		ref := f.request.RouteRef
		ref.OutboundTag = strings.Repeat("a", 62) + fmt.Sprintf("%02d", i)
		ref.ProfileID = strings.Repeat("p", 64)
		ref.ProfileRevision = contract.MaxInteger
		s.Options = append(s.Options, RouteOption{ref, 4})
	}
	raw, _ := json.Marshal(s)
	if len(raw) > MaxRouteOptionsSnapshotBytes {
		t.Fatal("bounded source snapshot unexpectedly exceeded storage cap")
	}
	v := BoundedRouteOptions(s, s.TargetDevice, s.KeyThumbprint, s.PolicyRevision, f.now, s.OfflineUntilMs)
	raw, _ = json.Marshal(v)
	if v.State != "bounded" || v.Complete || v.EligibleCount != MaxRouteOptions || len(v.Options) == 0 || len(v.Options) >= MaxRouteOptions || len(raw) > MaxRouteOptionsViewBytes {
		t.Fatal("partial result did not declare its exact limit")
	}
	for i, option := range v.Options {
		if option != s.Options[i] {
			t.Fatal("bounded prefix changed original reference")
		}
	}
	v.Options[0].CheckCount = 1
	if s.Options[0].CheckCount != 4 {
		t.Fatal("returned slice aliases owner snapshot")
	}
	v = BoundedRouteOptions(s, s.TargetDevice, s.KeyThumbprint, s.PolicyRevision, time.UnixMilli(s.OfflineUntilMs), s.OfflineUntilMs)
	if v.State != "unavailable" || v.Complete || len(v.Options) != 0 {
		t.Fatal("expired projection remained selectable")
	}
}

func TestAssignedRouteOptionsRedactAndPreserveOriginalLease(t *testing.T) {
	f := newRouteAssignmentFixture(t)
	s, err := ProjectSignedRouteOptions(f.sign(t), f.roots, f.active.DeviceID, f.active.KeyThumbprint, f.now)
	if err != nil {
		t.Fatal(err)
	}
	until := f.now.Add(10 * time.Second).UnixMilli()
	v := BoundedRouteOptions(s, s.TargetDevice, s.KeyThumbprint, s.PolicyRevision, f.now, until)
	if v.State != "available" || !v.Complete || v.EligibleCount != 1 || v.ValidUntilMs != until {
		t.Fatal("original scoped lease changed")
	}
	for _, value := range []any{s, s.Options[0], v} {
		out := fmt.Sprintf("%v %#v", value, value)
		if !strings.Contains(out, "redacted") || strings.Contains(out, s.TargetDevice) || strings.Contains(out, s.ContentHash) {
			t.Fatal("formatting exposed source metadata")
		}
	}
	if later := BoundedRouteOptions(s, s.TargetDevice, s.KeyThumbprint, s.PolicyRevision, time.UnixMilli(until), until); later.State != "unavailable" {
		t.Fatal("read extended the original bound")
	}
}

package main

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
)

type exportFixture struct {
	now              time.Time
	current, retired *ecdsa.PrivateKey
	anchor, previous bootstrap.Anchor
	service          bootstrap.Descriptor
}

func newExportFixture(t *testing.T, upgraded bool) exportFixture {
	t.Helper()
	root, spki := profileKey(t)
	_, publication := profileKey(t)
	now := time.Unix(1_800_000_000, 0)
	f := exportFixture{
		now: now, current: root,
		anchor: bootstrap.Anchor{ID: "export-root", SPKI: spki, Epoch: 1},
		service: bootstrap.Descriptor{
			SchemaVersion: 1, Audience: "syn443-client-bootstrap", Revision: 7, ServiceID: "export-a",
			Issuer: "https://login.example.invalid/realms/test", ClientID: "syn443-android",
			APIOrigin: "https://api.example.invalid", ControlPanelOrigin: "https://panel.example.invalid",
			AdminBootstrap: &bootstrap.AdminBootstrap{
				Issuer: "https://admin.example.invalid/realms/test", ClientID: bootstrap.AdminClientID,
				APIOrigin: "https://control.example.invalid", Audience: bootstrap.AdminAudience,
				AssuranceACR: bootstrap.AdminAssuranceACR,
			},
			Roots: map[string]string{"publication": publication}, IssuedAt: now.Unix(),
			NotBefore: now.Unix(), Expires: now.Add(2 * time.Hour).Unix(),
		},
	}
	if upgraded {
		key, old := profileKey(t)
		f.retired = key
		f.previous = bootstrap.Anchor{ID: "retired-root", SPKI: old, Epoch: 1}
		f.anchor.Epoch++
	}
	f.service.RootEpoch = f.anchor.Epoch
	return f
}

func exportJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal("invalid export fixture")
	}
	return raw
}

func (f exportFixture) signed(t *testing.T) (map[string]any, installationProfile) {
	t.Helper()
	spec := map[string]any{"anchor": f.anchor, "service": f.service}
	if f.retired != nil {
		spec["upgrade"] = map[string]any{"previousAnchor": f.previous, "transition": bootstrap.Transition{
			SchemaVersion: 1, Audience: "syn443-root-transition", From: f.previous.ID, To: f.anchor.ID,
			SPKI: f.anchor.SPKI, Epoch: f.anchor.Epoch, IssuedAt: f.now.Unix(),
			NotBefore: f.now.Unix(), Expires: f.now.Add(time.Hour).Unix(),
		}}
	}
	encoded, err := signInstallationProfile(exportJSON(t, spec), f.current, f.retired, f.now)
	if err != nil {
		t.Fatal("could not sign synthetic installation profile")
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	var profile installationProfile
	if err != nil || json.Unmarshal(raw, &profile) != nil || profile.Service == "" ||
		(profile.Upgrade != nil) != (f.retired != nil) {
		t.Fatal("invalid signed fixture")
	}
	return map[string]any{
		"schemaVersion": 1, "profile": encoded, "anchor": f.anchor,
		"serviceId": f.service.ServiceID, "floor": bootstrap.Floor{}, "purpose": "administrator",
	}, profile
}

func requireServiceExport(t *testing.T, raw []byte, now time.Time, jws string) {
	t.Helper()
	var out bytes.Buffer
	err := exportService(bytes.NewReader(raw), &out, func() time.Time { return now })
	if err != nil || out.String() != "syn443://service/v1#"+jws {
		t.Fatal("export must contain only the original signed service link, byte for byte")
	}
}

func rejectServiceExport(t *testing.T, raw []byte, now time.Time, reason string) {
	t.Helper()
	var out bytes.Buffer
	if exportService(bytes.NewReader(raw), &out, func() time.Time { return now }) == nil || out.Len() != 0 {
		t.Fatalf("invalid input must fail without output: %s", reason)
	}
}

func TestExportServicePreservesSignedProfilesAndRequiresAdminMetadata(t *testing.T) {
	for _, upgraded := range []bool{false, true} {
		for _, panel := range []bool{false, true} {
			for _, admin := range []bool{false, true} {
				f := newExportFixture(t, upgraded)
				if !panel {
					f.service.ControlPanelOrigin = ""
				}
				if !admin {
					f.service.AdminBootstrap = nil
				}
				request, profile := f.signed(t)
				if panel && admin {
					requireServiceExport(t, exportJSON(t, request), f.now, profile.Service)
				} else {
					rejectServiceExport(t, exportJSON(t, request), f.now, "incomplete administrative service")
				}
				request["purpose"] = "service"
				requireServiceExport(t, exportJSON(t, request), f.now, profile.Service)
			}
		}
	}
}

func TestExportServiceBindsExpectedRootServiceAndFloor(t *testing.T) {
	f := newExportFixture(t, false)
	request, profile := f.signed(t)
	_, floor, err := bootstrap.VerifyDescriptor(profile.Service, f.anchor, bootstrap.Floor{}, f.now)
	if err != nil {
		t.Fatal("could not establish synthetic floor")
	}
	request["floor"] = floor
	requireServiceExport(t, exportJSON(t, request), f.now, profile.Service)
	_, other := profileKey(t)
	for _, change := range []func(*bootstrap.Anchor){
		func(a *bootstrap.Anchor) { a.ID = "other-root" },
		func(a *bootstrap.Anchor) { a.SPKI = other },
		func(a *bootstrap.Anchor) { a.Epoch++ },
		func(a *bootstrap.Anchor) { a.LastTransition = floor.Hash },
	} {
		anchor := f.anchor
		change(&anchor)
		bad := maps.Clone(request)
		bad["anchor"] = anchor
		rejectServiceExport(t, exportJSON(t, bad), f.now, "wrong expected root")
	}
	for _, invalid := range []bootstrap.Floor{
		{ServiceID: floor.ServiceID, Revision: floor.Revision + 1, Hash: floor.Hash},
		{ServiceID: "other-service", Revision: floor.Revision, Hash: floor.Hash},
		{ServiceID: floor.ServiceID, Revision: floor.Revision},
		{Hash: floor.Hash},
	} {
		bad := maps.Clone(request)
		bad["floor"] = invalid
		rejectServiceExport(t, exportJSON(t, bad), f.now, "unrelated or newer floor")
	}
	// A valid signature from the same root cannot rewrite a committed revision.
	for _, change := range []func(*bootstrap.Descriptor){
		func(d *bootstrap.Descriptor) { d.APIOrigin = "https://other.example.invalid" },
		func(d *bootstrap.Descriptor) { d.ControlPanelOrigin = "https://other.example.invalid" },
		func(d *bootstrap.Descriptor) { d.AdminBootstrap.APIOrigin = "https://other.example.invalid" },
	} {
		next := f
		admin := *f.service.AdminBootstrap
		next.service.AdminBootstrap = &admin
		change(&next.service)
		changed, _ := next.signed(t)
		changed["floor"] = floor
		rejectServiceExport(t, exportJSON(t, changed), f.now, "changed signed origin at committed revision")
	}
	f.service.Revision++
	newer, next := f.signed(t)
	newer["floor"] = floor
	requireServiceExport(t, exportJSON(t, newer), f.now, next.Service)
	request["floor"] = bootstrap.Floor{}
	request["serviceId"] = "other-service"
	rejectServiceExport(t, exportJSON(t, request), f.now, "different requested service at first installation")
}

func TestExportServiceRequiresAndroidCompatibleEndpoints(t *testing.T) {
	const unsupported = "https://service_label.example.invalid"
	for _, change := range []func(*bootstrap.Descriptor){
		func(d *bootstrap.Descriptor) { d.Issuer = unsupported },
		func(d *bootstrap.Descriptor) { d.APIOrigin = unsupported },
		func(d *bootstrap.Descriptor) { d.ControlPanelOrigin = unsupported },
		func(d *bootstrap.Descriptor) { d.AdminBootstrap.Issuer = unsupported },
		func(d *bootstrap.Descriptor) { d.AdminBootstrap.APIOrigin = unsupported },
	} {
		f := newExportFixture(t, false)
		change(&f.service)
		request, _ := f.signed(t)
		rejectServiceExport(t, exportJSON(t, request), f.now, "unusable Java URI host")
	}
}

func TestExportServiceRequiresLiveDualProofAfterReading(t *testing.T) {
	for _, upgraded := range []bool{false, true} {
		f := newExportFixture(t, upgraded)
		request, profile := f.signed(t)
		raw := exportJSON(t, request)
		deadline := f.now.Add(2 * time.Hour)
		if upgraded {
			// Both descriptor and transition are valid at the start. Only the
			// transition expires after one hour, well before the descriptor.
			deadline = f.now.Add(time.Hour)
		}
		requireServiceExport(t, raw, deadline.Add(-time.Nanosecond), profile.Service)
		rejectServiceExport(t, raw, f.now.Add(-time.Nanosecond), "before notBefore")
		rejectServiceExport(t, raw, deadline, "expired proof")
		reader := bytes.NewReader(raw)
		var out bytes.Buffer
		err := exportService(reader, &out, func() time.Time {
			if reader.Len() > 0 {
				return f.now
			}
			return deadline
		})
		if err == nil || out.Len() != 0 {
			t.Fatal("proof expired during input")
		}

		rejectProfile := func(bad installationProfile, reason string) {
			t.Helper()
			altered := maps.Clone(request)
			altered["profile"] = base64.RawURLEncoding.EncodeToString(exportJSON(t, bad))
			rejectServiceExport(t, exportJSON(t, altered), f.now, reason)
		}
		damage := func(jws string) string {
			t.Helper()
			parts := strings.Split(jws, ".")
			if len(parts) != 3 {
				t.Fatal("invalid fixture JWS")
			}
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil || len(sig) != 64 {
				t.Fatal("invalid fixture signature")
			}
			sig[0] ^= 1
			parts[2] = base64.RawURLEncoding.EncodeToString(sig)
			return strings.Join(parts, ".")
		}
		bad := profile
		bad.Service = damage(profile.Service)
		rejectProfile(bad, "different descriptor signature")
		bad = profile
		bad.Anchor.ID = "different-root"
		rejectProfile(bad, "different embedded root")
		bad = profile
		bad.SchemaVersion = 3
		rejectProfile(bad, "unknown installation profile")
		if upgraded {
			bad = profile
			bad.Upgrade = nil
			rejectProfile(bad, "missing dual proof")
			bad = profile
			bad.SchemaVersion = 1
			rejectProfile(bad, "unexpected dual proof in v1")
			// A valid transition for a different root cannot authenticate this profile.
			_, unrelated := newExportFixture(t, true).signed(t)
			bad = profile
			bad.Upgrade = unrelated.Upgrade
			rejectProfile(bad, "different transition destination")
			for _, previous := range []bool{true, false} {
				changed := *profile.Upgrade
				if previous {
					changed.Rotation.Previous = damage(changed.Rotation.Previous)
				} else {
					changed.Rotation.Next = damage(changed.Rotation.Next)
				}
				bad = profile
				bad.Upgrade = &changed
				rejectProfile(bad, "incomplete dual proof")
			}
		}
	}
}

type exportWriterFunc func([]byte) (int, error)

func (fn exportWriterFunc) Write(p []byte) (int, error) { return fn(p) }

func TestExportServiceRejectsMalformedRequestsAndIncompleteIO(t *testing.T) {
	f := newExportFixture(t, false)
	request, profile := f.signed(t)
	raw := exportJSON(t, request)
	limit := append(bytes.Clone(raw), bytes.Repeat([]byte(" "), 16384-len(raw))...)
	requireServiceExport(t, limit, f.now, profile.Service)
	rejectServiceExport(t, append(limit, ' '), f.now, "input over 16 KiB")
	for field := range request {
		bad := maps.Clone(request)
		delete(bad, field)
		rejectServiceExport(t, exportJSON(t, bad), f.now, "missing "+field)
		bad[field] = nil
		rejectServiceExport(t, exportJSON(t, bad), f.now, "null "+field)
	}
	for _, field := range []string{"serviceId", "revision", "hash"} {
		bad := maps.Clone(request)
		floor := map[string]any{"serviceId": "", "revision": 0, "hash": ""}
		bad["floor"] = floor
		delete(floor, field)
		rejectServiceExport(t, exportJSON(t, bad), f.now, "incomplete floor")
		floor[field] = nil
		rejectServiceExport(t, exportJSON(t, bad), f.now, "null floor member")
	}
	for field, value := range map[string]any{
		"schemaVersion": 2, "purpose": "admin", "profile": request["profile"].(string) + "=",
		"serviceId": "", "extra": true, "floor": []any{}, "anchor": "root",
	} {
		bad := maps.Clone(request)
		bad[field] = value
		rejectServiceExport(t, exportJSON(t, bad), f.now, "invalid "+field)
	}
	rejectServiceExport(t, append([]byte(`{"purpose":"administrator",`), raw[1:]...), f.now, "duplicate purpose")
	rejectServiceExport(t, append(bytes.Clone(raw), []byte("{}")...), f.now, "trailing JSON")
	rejectServiceExport(t, nil, f.now, "empty input")
	for _, prefix := range []string{`{"extra":true,`, `{"schemaVersion":1,`} {
		bad := maps.Clone(request)
		nested := append([]byte(prefix), exportJSON(t, profile)[1:]...)
		bad["profile"] = base64.RawURLEncoding.EncodeToString(nested)
		rejectServiceExport(t, exportJSON(t, bad), f.now, "invalid nested fields")
	}

	clock := func() time.Time { return f.now }
	var out bytes.Buffer
	reader := io.MultiReader(bytes.NewReader(raw), iotest.ErrReader(io.ErrUnexpectedEOF))
	if exportService(reader, &out, clock) == nil || out.Len() != 0 {
		t.Fatal("a read error after valid input must still prevent output")
	}
	for _, writer := range []exportWriterFunc{
		func([]byte) (int, error) { return 0, io.ErrClosedPipe },
		func(p []byte) (int, error) { return len(p) - 1, nil },
	} {
		if exportService(bytes.NewReader(raw), writer, clock) == nil {
			t.Fatal("failed or incomplete output accepted")
		}
	}
}

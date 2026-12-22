//go:build postgres

package catalog

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func requireSourceProvider(t *testing.T, data []byte, s Source, want string) {
	t.Helper()
	var got Source
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &got) != nil || got.ID != s.ID || got.Name != s.Name || got.Mode != s.Mode || got.Revision != s.Revision ||
		json.Unmarshal(data, &fields) != nil || string(fields["providerType"]) != `"`+want+`"` {
		t.Fatalf("incorrect source identity or provider for %s revision %d", s.Mode, s.Revision)
	}
	if bytes.Contains(data, []byte(".example.invalid")) || bytes.Contains(data, []byte("synthetic-token")) {
		t.Fatal("source metadata exposed fetch or panel credentials")
	}
}

func requireSourceProviderReads(t *testing.T, f *adminFixture, s Source, want string) {
	t.Helper()
	requireSourceProvider(t, f.call(t, "source.get", map[string]string{"id": s.ID}, 200), s, want)
	data := f.call(t, "source.list", map[string]string{"owner": s.Owner, "after": ""}, 200)
	var page struct {
		Sources []json.RawMessage `json:"sources"`
	}
	if json.Unmarshal(data, &page) != nil || len(page.Sources) != 1 {
		t.Fatal("expected one visible source")
	}
	requireSourceProvider(t, page.Sources[0], s, want)
}

func requireSourceReadFailure(t *testing.T, f *adminFixture, s Source, status int, code string) {
	t.Helper()
	for _, reply := range [][]byte{
		f.call(t, "source.get", map[string]string{"id": s.ID}, status),
		f.call(t, "source.list", map[string]string{"owner": s.Owner, "after": ""}, status),
	} {
		var fields map[string]string
		if json.Unmarshal(reply, &fields) != nil || len(fields) != 1 || fields["code"] != code {
			t.Fatal("source read failure must not disclose metadata")
		}
	}
}

func readProviderSpec(t *testing.T, f *adminFixture, s Source) (ciphertext, plain []byte) {
	t.Helper()
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT spec FROM catalog_sources WHERE id=$1 AND revision=$2`, s.ID, s.Revision).Scan(&ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	plain, err = f.API.Store.open(ciphertext, aad("source", s.ID, s.Revision))
	if err != nil {
		t.Fatal(err)
	}
	return ciphertext, plain
}

// Reseal with the correct AAD so the read exercises provider validation, not
// the authentication failure branch for corrupted ciphertext.
func replaceStoredProvider(t *testing.T, f *adminFixture, s Source, provider json.RawMessage) []byte {
	t.Helper()
	_, plain := readProviderSpec(t, f, s)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(plain, &fields); err != nil {
		t.Fatal(err)
	}
	if provider == nil {
		delete(fields, "providerType")
	} else {
		fields["providerType"] = provider
	}
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := f.API.Store.seal(data, aad("source", s.ID, s.Revision))
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	err = fixtureOwner.QueryRowContext(t.Context(), `UPDATE catalog_sources SET spec=$3 WHERE id=$1 AND revision=$2 RETURNING spec`, s.ID, s.Revision, sealed).Scan(&stored)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

func TestSQLSourceProviderTypeBindsEncryptedSpecAndHTTPReplay(t *testing.T) {
	for _, tc := range []struct{ mode, provider string }{
		{"manual", "subscription.manual"},
		{"server", "subscription.url"},
		{"device", "subscription.url"},
		{"resource", "panel.remnawave"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := adminHTTPFixture(t)
			s := sourceExample(f.Now)
			s.Mode = tc.mode
			patch := SecretPatch{Operation: "keep"}
			switch s.Mode {
			case "device", "server":
				patch = SecretPatch{Operation: "replace", Value: []byte(`{"url":"https://subscription.example.invalid"}`)}
				if s.Mode == "device" {
					s.FetchDeviceID = "bound-device"
				}
			case "resource":
				panel := resourceExample()
				f.call(t, "resource.put", map[string]any{"resource": panel, "secret": resourceSecret("https://panel.example.invalid"), "impactHash": ""}, 200)
				s.ResourceID, s.ExternalUserID = panel.ID, "42"
			}
			payload, err := json.Marshal(map[string]any{"source": s, "secret": patch})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(Action{Version: 1, Action: "source.put", RequestID: "provider-retry-request", Payload: payload})
			if err != nil {
				t.Fatal(err)
			}
			// Repeat the action, never the proof.
			put := func() []byte {
				t.Helper()
				w := httptest.NewRecorder()
				f.API.ServeHTTP(w, f.request(raw, f.proof(t, raw)))
				if w.Code != 200 {
					t.Fatalf("source.put returned %d", w.Code)
				}
				return w.Body.Bytes()
			}
			first := put()
			s.Revision = 1
			requireSourceProvider(t, first, s, tc.provider)
			before, plain := readProviderSpec(t, f, s)
			requireSourceProvider(t, plain, s, tc.provider)
			if !bytes.Equal(first, put()) {
				t.Fatal("receipt replay changed source metadata")
			}
			requireSourceProviderReads(t, f, s, tc.provider)
			if after, _ := readProviderSpec(t, f, s); !bytes.Equal(before, after) {
				t.Fatal("replay or reads rewrote source")
			}
		})
	}
}

func TestSQLSourceProviderTypeRejectsWritesAndUnauthorizedReads(t *testing.T) {
	f := adminHTTPFixture(t)
	s := sourceExample(f.Now)
	keep := SecretPatch{Operation: "keep"}
	f.call(t, "source.put", map[string]any{"source": s, "secret": keep}, 200)
	s.Revision = 1
	before, _ := readProviderSpec(t, f, s)
	for _, value := range []any{"subscription.manual", "panel.remnawave", nil} {
		input := struct {
			Source
			Provider any `json:"providerType"`
		}{s, value}
		f.call(t, "source.put", map[string]any{"source": input, "secret": keep}, 400)
	}
	if after, _ := readProviderSpec(t, f, s); !bytes.Equal(before, after) {
		t.Fatal("rejected provider write changed source")
	}
	// Keep a live grant for a different owner so the proof succeeds and the
	// denial must come from the read permission on this particular owner.
	other := sourceExample(f.Now)
	other.ID, other.Owner = "other-source", "other-owner"
	f.call(t, "source.put", map[string]any{"source": other, "secret": keep}, 200)
	other.Revision = 1
	if _, err := fixtureOwner.ExecContext(t.Context(), `UPDATE catalog_acl SET action='sources.read', target_kind='user', target_id=$2 WHERE actor=$1`, f.Actor.ID, other.Owner); err != nil {
		t.Fatal(err)
	}
	requireSourceProviderReads(t, f, other, "subscription.manual")
	requireSourceReadFailure(t, f, s, 403, "catalog_denied")
}

func TestSQLSourceProviderTypeUpgradesLegacySpecOnlyOnEdit(t *testing.T) {
	f := adminHTTPFixture(t)
	s := sourceExample(f.Now)
	s.Mode = "server"
	credential := SecretPatch{Operation: "replace", Value: []byte(`{"url":"https://subscription.example.invalid"}`)}
	f.call(t, "source.put", map[string]any{"source": s, "secret": credential}, 200)
	s.Revision = 1
	legacy := replaceStoredProvider(t, f, s, nil)
	requireSourceProviderReads(t, f, s, "subscription.url")
	if after, _ := readProviderSpec(t, f, s); !bytes.Equal(legacy, after) {
		t.Fatal("read rewrote legacy ciphertext")
	}
	s.Name = "Edited source"
	reply := f.call(t, "source.put", map[string]any{"source": s, "secret": SecretPatch{Operation: "keep"}}, 200)
	s.Revision++
	requireSourceProvider(t, reply, s, "subscription.url")
	_, plain := readProviderSpec(t, f, s)
	requireSourceProvider(t, plain, s, "subscription.url")
	requireSourceProviderReads(t, f, s, "subscription.url")
}

func TestSQLSourceProviderTypeRejectsIncompatibleStoredMetadata(t *testing.T) {
	f := adminHTTPFixture(t)
	s := sourceExample(f.Now)
	f.call(t, "source.put", map[string]any{"source": s, "secret": SecretPatch{Operation: "keep"}}, 200)
	s.Revision = 1
	for _, invalid := range []string{`"subscription.url"`, `"panel.remnawave"`, `""`, `null`, `false`} {
		t.Run(invalid, func(t *testing.T) {
			replaceStoredProvider(t, f, s, json.RawMessage(invalid))
			requireSourceReadFailure(t, f, s, 503, "catalog_unavailable")
		})
	}
}

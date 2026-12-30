//go:build postgres

package catalog

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/resources"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func resourceExample() Resource {
	return Resource{ID: "panel-a", Name: "Synthetic panel", ProviderType: "panel.remnawave", APIVersion: "3.4", Enabled: true}
}
func resourceSecret(endpoint string) SecretPatch {
	raw, _ := json.Marshal(ResourceCredential{Endpoint: endpoint, Token: "synthetic-token-not-a-real-secret"})
	return SecretPatch{Operation: "replace", Value: raw}
}
func resourceDraft(r Resource) Resource { r.State = ""; r.LastSync = 0; return r }

func TestSQLResourceInspectionKeepsFutureProvidersInactiveAndScoped(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := context.Background()
	foreign := actor
	foreign.ID = "other-admin"
	for _, kind := range []string{"panel.x-ui", "panel.3x-ui", "overlay.tailscale", "overlay.zerotier"} {
		id := strings.ReplaceAll(kind, ".", "-")
		resource := Resource{ID: id, Name: "Reserved provider", ProviderType: kind, APIVersion: "design-v1"}
		stored, err := api.PutResource(ctx, actor, resource, SecretPatch{Operation: "keep"}, "", "record-"+id, now)
		if err != nil || stored.Enabled || stored.State != "not_implemented" || stored.Revision != 1 {
			t.Fatalf("reserve %s: %v", kind, err)
		}
		read, impact, err := api.GetResource(ctx, actor, id, now)
		if err != nil || read != stored || impact.Sources != 0 {
			t.Fatalf("read reserved %s: %v", kind, err)
		}
		if _, _, err = api.GetResource(ctx, foreign, id, now); !errors.Is(err, ErrDenied) {
			t.Fatalf("foreign actor could inspect %s: %v", kind, err)
		}
		resource = resourceDraft(stored)
		if _, err = api.PutResource(ctx, actor, resource, resourceSecret("https://unused.example.invalid"), "", "secret-"+id, now); !errors.Is(err, ErrDenied) {
			t.Fatalf("reserved resource accepted credentials: %s, %v", kind, err)
		}
		resource.Enabled = true
		if _, err = api.PutResource(ctx, actor, resource, SecretPatch{Operation: "keep"}, "", "enable-"+id, now); err == nil {
			t.Fatalf("reserved resource became active: %s", kind)
		}
		after, _, err := api.GetResource(ctx, actor, id, now)
		if err != nil || after != stored {
			t.Fatalf("rejected change modified reserved resource: %s, %v", kind, err)
		}
	}
	if scheduled, err := worker.Schedule(ctx, now); err != nil || scheduled != 0 {
		t.Fatalf("reserved providers scheduled work: %d, %v", scheduled, err)
	}
}

func TestSQLAdminHTTPPlannedResourcesRequireAuthorityWithoutSchedulingWork(t *testing.T) {
	f := adminHTTPFixture(t)
	keep := SecretPatch{Operation: "keep"}
	secret := resourceSecret("https://unused.example.invalid")
	check := func(r Resource, patch SecretPatch, status int, code string) {
		t.Helper()
		body := f.call(t, "resource.put", map[string]any{"resource": r, "secret": patch, "impactHash": ""}, status)
		if string(body) != `{"code":"`+code+`"}`+"\n" {
			t.Fatalf("unexpected failure for %s, expected only %s", r.ProviderType, code)
		}
	}
	var planned Resource
	for _, kind := range []string{"panel.x-ui", "panel.3x-ui", "overlay.tailscale", "overlay.zerotier"} {
		r := Resource{ID: strings.ReplaceAll(kind, ".", "-"), Name: "Reserved", ProviderType: kind, APIVersion: "design-v1"}
		body := f.call(t, "resource.put", map[string]any{"resource": r, "secret": keep, "impactHash": ""}, 200)
		var saved Resource
		if json.Unmarshal(body, &saved) != nil || saved.Enabled || saved.Revision != 1 || saved.State != "not_implemented" {
			t.Fatal("inactive provider metadata changed")
		}
		r = resourceDraft(saved)
		check(r, secret, 403, "not_implemented")
		r.Enabled = true
		check(r, keep, 400, "not_implemented")
		check(r, SecretPatch{Operation: "replace", Value: json.RawMessage(`"***"`)}, 400, "catalog_invalid")
		after, _, err := f.API.Store.GetResource(t.Context(), f.Actor, r.ID, f.Now)
		if err != nil || after != saved {
			t.Fatal("a rejected provider request changed stored metadata", err)
		}
		planned = r
	}
	if n, err := f.Worker.Schedule(t.Context(), f.Now); err != nil || n != 0 {
		t.Fatal("planned resource scheduled provider work", err)
	}
	bad := planned
	bad.ProviderType = "overlay.unknown"
	check(bad, keep, 400, "catalog_invalid")
	bad = planned
	bad.Revision++
	check(bad, keep, 409, "catalog_revision_conflict")
	f.Verifier.Principal.Methods = []string{"pwd"}
	check(planned, keep, 403, "catalog_reauthentication_required")
	check(planned, secret, 403, "catalog_reauthentication_required")
	f.Verifier.Principal.Methods = []string{"otp"}
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, f.Actor.ID); err != nil {
		t.Fatal(err)
	}
	check(planned, keep, 403, "catalog_denied")
	check(planned, secret, 403, "catalog_denied")
}

func TestSQLResourceBindingBelongsToItsSourceOwner(t *testing.T) {
	api, _, admin, now := databaseFixture(t)
	ctx := context.Background()
	resource, err := api.PutResource(ctx, admin, resourceExample(), resourceSecret("https://panel.example.invalid"), "", "add-panel", now)
	if err != nil {
		t.Fatal(err)
	}
	first := sourceExample(now)
	first.Mode, first.ResourceID, first.ExternalUserID = "resource", resource.ID, "42"
	first.Name = "Same display name"
	first.NetworkModes = []string{"wifi", "home_wifi"}
	second := first
	second.ID, second.Owner, second.ExternalUserID = "other-source", "other-owner", "43"
	second.ValidUntil = now.Add(time.Second).Unix()
	stored := mustSource(t, api, admin, first, "bind-first", now)
	other := mustSource(t, api, admin, second, "bind-second", now)
	reader := admin
	reader.ID = "scoped-reader"
	_, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'sources.read','user',$2,$3)`, reader.ID, first.Owner, reader.SessionUntil)
	if err != nil {
		t.Fatal(err)
	}
	list, err := api.ListSources(ctx, reader, first.Owner, "", now)
	if err != nil || len(list.Sources) != 1 {
		t.Fatalf("owner list: %v", err)
	}
	row := list.Sources[0]
	if row.ID != first.ID || row.ResourceID != resource.ID || row.ExternalUserID != "42" {
		t.Fatal("incorrect external binding")
	}
	if _, err = api.GetSource(ctx, reader, second.ID, now); !errors.Is(err, ErrDenied) {
		t.Fatalf("foreign source: %v", err)
	}
	if _, err = api.ListSources(ctx, reader, second.Owner, "", now); !errors.Is(err, ErrDenied) {
		t.Fatalf("foreign list: %v", err)
	}
	for key, mutate := range map[string]func(*Source){
		"user":     func(s *Source) { s.ExternalUserID = second.ExternalUserID },
		"resource": func(s *Source) { s.ResourceID = "panel-b" },
		"owner":    func(s *Source) { s.Owner = second.Owner },
	} {
		changed := first
		changed.Revision = stored.Revision
		mutate(&changed)
		if _, err = api.PutSource(ctx, admin, changed, SecretPatch{Operation: "keep"}, "swap-"+key, now); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed %s binding: %v", key, err)
		}
	}
	exact, err := api.GetSource(ctx, reader, first.ID, now)
	if err != nil || exact.Revision != stored.Revision || exact.Owner != first.Owner || exact.ResourceID != first.ResourceID || exact.ExternalUserID != first.ExternalUserID {
		t.Fatal("binding changed after rejected edits", err)
	}

	queued, err := api.Queue(ctx, admin, first.ID, stored.Revision, "before-stop", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	beforeStop := mustSourceImpact(t, api, admin, first.ID, now)
	panel, impact, err := api.GetResource(ctx, admin, resource.ID, now)
	if err != nil || impact.Sources != 2 {
		t.Fatal("missing bound sources", err)
	}
	keep := SecretPatch{Operation: "keep"}
	panel = resourceDraft(panel)
	panel.Enabled = false
	if _, err = api.PutResource(ctx, admin, panel, keep, impact.Hash, "stop-panel", now); err != nil {
		t.Fatal(err)
	}
	// The source read grant is sufficient for the flag, even before resources.bind.
	if current, err := api.GetSourceDetail(ctx, reader, first.ID, now); err != nil || !current.ResourceDisabled || current.State != "resource_disabled" || !current.Enabled {
		t.Fatal("stopped panel missing from bound source", err)
	}
	retire := first
	retire.Enabled, retire.Revision = false, stored.Revision
	reviewed := mustSourceImpact(t, api, admin, first.ID, now)
	if _, err = api.PutReviewedSource(ctx, admin, retire, keep, beforeStop, "before-panel-stop", now); !errors.Is(err, ErrConflict) {
		t.Fatal("retirement accepted a review from before the panel stopped", err)
	}
	writer := admin
	writer.ID = "scoped-writer"
	if _, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES
		($1,'resources.bind','resource',$2,$5),($3,'sources.write','user',$4,$5)`, reader.ID, resource.ID, writer.ID, first.Owner, admin.SessionUntil); err != nil {
		t.Fatal(err)
	}
	for _, partial := range []Actor{reader, writer} {
		if _, err = api.PutSource(ctx, partial, retire, keep, "missing-grant", now); !errors.Is(err, ErrDenied) {
			t.Fatal("retirement without both grants", err)
		}
	}
	if _, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		VALUES($1,'sources.read','user',$2,$3)`, writer.ID, first.Owner, writer.SessionUntil); err != nil {
		t.Fatal(err)
	}
	for _, partial := range []Actor{reader, writer} {
		review := mustSourceImpact(t, api, partial, first.ID, now)
		if _, err = api.PutReviewedSource(ctx, partial, retire, keep, review, "missing-reviewed-grant", now); !errors.Is(err, ErrDenied) {
			t.Fatal("a review replaced the write or resource binding grant", err)
		}
	}
	noMFA := admin
	noMFA.MFAUntil = now.Unix()
	remove := SecretPatch{Operation: "delete"}
	if _, err = api.PutReviewedSource(ctx, noMFA, retire, remove, reviewed, "remove-secret", now); !errors.Is(err, ErrReauthentication) {
		t.Fatal("retirement bypassed secret assurance", err)
	}
	if _, err = api.PutReviewedSource(ctx, admin, retire, remove, reviewed, "remove-with-mfa", now); !errors.Is(err, ErrDenied) {
		t.Fatal("retirement accepted a secret operation", err)
	}
	for key, mutate := range map[string]func(*Source){
		"create":  func(s *Source) { s.ID, s.Revision, s.ExternalUserID = "new-source", 0, "44" },
		"active":  func(s *Source) { s.ID, s.Revision, s.ExternalUserID, s.Enabled = "new-active", 0, "45", true },
		"enabled": func(s *Source) { s.Enabled = true },
		"renew":   func(s *Source) { s.ValidUntil++ },
		"stale":   func(s *Source) { s.MaxStaleSeconds++ },
		"add":     func(s *Source) { s.NetworkModes = []string{"wifi", "home_wifi", "cellular"} },
		"swap":    func(s *Source) { s.NetworkModes = []string{"wifi", "cellular"} },
		"name":    func(s *Source) { s.Name = "Other name" },
		"format":  func(s *Source) { s.Format = "base64" },
		"refresh": func(s *Source) { s.RefreshSeconds++ },
	} {
		changed := retire
		mutate(&changed)
		var review string
		if changed.ID == retire.ID && !changed.Enabled {
			review = reviewed
		}
		if _, err = api.PutReviewedSource(ctx, admin, changed, keep, review, "stopped-"+key, now); !errors.Is(err, ErrDenied) {
			t.Fatalf("stopped panel accepted %s: %v", key, err)
		}
	}
	rebound := retire
	rebound.ExternalUserID = second.ExternalUserID
	if _, err = api.PutReviewedSource(ctx, admin, rebound, keep, reviewed, "rebind", now); !errors.Is(err, ErrConflict) {
		t.Fatal("retirement changed binding", err)
	}

	retire.NetworkModes = []string{"home_wifi", "wifi"}
	retire.ValidUntil--
	retire.MaxStaleSeconds--
	disabled := mustRetireSource(t, api, admin, retire, reviewed, "retire", now)
	if disabled.Enabled || disabled.State != "disabled" || disabled.Revision != stored.Revision+1 ||
		disabled.ValidUntil != retire.ValidUntil || disabled.MaxStaleSeconds != retire.MaxStaleSeconds {
		t.Fatal("retirement did not preserve the shorter limits")
	}
	if replay := mustRetireSource(t, api, admin, retire, reviewed, "retire", now); replay.Revision != disabled.Revision {
		t.Fatal("retirement replay advanced revision")
	}
	if _, err = api.PutSource(ctx, admin, retire, keep, "old-revision", now); !errors.Is(err, ErrConflict) {
		t.Fatal("stale retirement did not conflict", err)
	}
	laterEdit := retire
	laterEdit.Revision = disabled.Revision
	if _, err = api.PutSource(ctx, admin, laterEdit, keep, "repeat-edit", now); !errors.Is(err, ErrDenied) {
		t.Fatal("stopped panel allowed editing a retired source", err)
	}
	laterEdit.Enabled = true
	if _, err = api.PutSource(ctx, admin, laterEdit, keep, "resume", now); !errors.Is(err, ErrDenied) {
		t.Fatal("retired source resumed on a stopped panel", err)
	}
	read, err := api.GetSourceDetail(ctx, reader, first.ID, now)
	if err != nil || read.Enabled || read.State != "disabled" || !read.ResourceDisabled || read.Revision != disabled.Revision ||
		read.Owner != first.Owner || read.ResourceID != resource.ID || read.ExternalUserID != first.ExternalUserID {
		t.Fatal("retired source lost its binding", err)
	}
	if view, err := api.GetJob(ctx, admin, queued.ID, now); err != nil || view.Job.Phase != "cancelled" || view.Job.Reason != "source_changed" {
		t.Fatal("retirement left a job pending", err)
	}
	unaffected, err := api.GetSource(ctx, admin, second.ID, now)
	if err != nil || !unaffected.Enabled || unaffected.State != "resource_disabled" || unaffected.Revision != other.Revision {
		t.Fatal("retirement changed another owner's source", err)
	}
	atExpiry := now.Add(time.Second)
	if current, err := api.GetSourceDetail(ctx, admin, second.ID, atExpiry); err != nil || current.State != "expired" || !current.ResourceDisabled {
		t.Fatal("stopped panel hid the deadline", err)
	}
	second.Enabled, second.Revision = false, other.Revision
	expiredImpact := mustSourceImpact(t, api, admin, second.ID, atExpiry)
	expired := mustRetireSource(t, api, admin, second, expiredImpact, "expire", atExpiry.Add(time.Second))
	if expired.Enabled || expired.State != "disabled" || expired.ValidUntil != second.ValidUntil || expired.Revision != other.Revision+1 {
		t.Fatal("source could not retire after expiry without renewal")
	}

	// A panel restart changes only its own flag on the same source revision.
	restart := atExpiry.Add(2 * time.Second)
	panel, impact, err = api.GetResource(ctx, admin, resource.ID, restart)
	if err != nil || panel.Enabled {
		t.Fatal("stopped panel lookup", err)
	}
	panel = resourceDraft(panel)
	panel.Enabled = true
	if _, err = api.PutResource(ctx, admin, panel, keep, impact.Hash, "restart-panel", restart); err != nil {
		t.Fatal("restart panel", err)
	}
	after, err := api.GetSourceDetail(ctx, reader, first.ID, restart)
	if err != nil || after.ResourceDisabled || after.Enabled || after.State != "disabled" || after.Revision != read.Revision {
		t.Fatal("restarting the panel changed the retired source or left the flag stale", err)
	}
	for _, detail := range []SourceDetail{read, after} {
		body, err := json.Marshal(detail)
		if err != nil || !strings.Contains(string(body), `"resourceDisabled":`+strconv.FormatBool(detail.ResourceDisabled)) {
			t.Fatal("source detail omitted the explicit panel flag", err)
		}
	}
	// Keep the successful request unchanged across the later edits and restart.
	if replay := mustRetireSource(t, api, admin, retire, reviewed, "retire", restart); replay.Revision != disabled.Revision {
		t.Fatal("retirement receipt lost across panel restart")
	}
	// Exact receipt retries still require current resource binding authority.
	if _, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1`, admin.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES
		($1,'sources.read','user',$2,$3),($1,'sources.write','user',$2,$3)`, admin.ID, first.Owner, admin.SessionUntil); err != nil {
		t.Fatal(err)
	}
	if _, err = api.PutReviewedSource(ctx, admin, retire, keep, reviewed, "retire", restart); !errors.Is(err, ErrDenied) {
		t.Fatal("lost resource grant still allowed the receipt", err)
	}
}

func TestSQLSameExternalIDKeepsResourceBindingsCredentialsAndStateSeparate(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := t.Context()
	first := resourceExample()
	second := first
	second.ID, second.Enabled = "panel-b", false
	put := func(resource Resource, patch SecretPatch, impact, request string) Resource {
		t.Helper()
		stored, err := api.PutResource(ctx, actor, resourceDraft(resource), patch, impact, request, now)
		if err != nil {
			t.Fatal("store synthetic panel", err)
		}
		return stored
	}
	credential := func(id string) ResourceCredential {
		return ResourceCredential{Endpoint: "https://" + id + ".example.invalid", Token: "synthetic-fixture-for-" + id}
	}
	register := func(resource Resource) Resource {
		t.Helper()
		raw, err := json.Marshal(credential(resource.ID))
		if err != nil {
			t.Fatal(err)
		}
		return put(resource, SecretPatch{Operation: "replace", Value: raw}, "", "register-"+resource.ID)
	}
	first, second = register(first), register(second)
	// Keep both reserved contracts alongside the live and standby instances.
	// The versions here are fixture labels, not supported API releases.
	xui := put(Resource{ID: "panel-x-ui", Name: "Reserved X", ProviderType: "panel.x-ui", APIVersion: "x-draft-1"},
		SecretPatch{Operation: "keep"}, "", "reserve-x-ui")
	three := put(Resource{ID: "panel-3x-ui", Name: "Reserved 3X", ProviderType: "panel.3x-ui", APIVersion: "three-draft-2"},
		SecretPatch{Operation: "keep"}, "", "reserve-3x-ui")
	if xui.ProviderType != "panel.x-ui" || xui.APIVersion != "x-draft-1" ||
		three.ProviderType != "panel.3x-ui" || three.APIVersion != "three-draft-2" {
		t.Fatal("planned contracts were normalized to the same provider or version")
	}
	for _, pair := range [][2]Resource{{xui, three}, {three, xui}} {
		original, other := pair[0], pair[1]
		for _, field := range []string{"type", "version"} {
			swap := resourceDraft(original)
			if field == "type" {
				swap.ProviderType = other.ProviderType
			} else {
				swap.APIVersion = other.APIVersion
			}
			if _, err := api.PutResource(ctx, actor, swap, SecretPatch{Operation: "keep"}, "",
				"swap-"+field+"-"+original.ID, now); !errors.Is(err, ErrConflict) {
				t.Fatal("reserved contract changed in place", field, err)
			}
		}
	}
	enableSecond := resourceDraft(second)
	enableSecond.Enabled = true
	if _, err := api.PutResource(ctx, actor, enableSecond, SecretPatch{Operation: "keep"}, "", "simultaneous", now); !errors.Is(err, ErrConflict) {
		t.Fatal("the second panel must remain inactive")
	}
	bind := func(resource Resource) Source {
		t.Helper()
		source := sourceExample(now)
		source.ID, source.Owner = "source-"+resource.ID, "owner-"+resource.ID
		source.Mode, source.ResourceID, source.ExternalUserID = "resource", resource.ID, "42"
		return mustSource(t, api, actor, source, "bind-"+resource.ID, now)
	}
	a := bind(first)
	_, impact, err := api.GetResource(ctx, actor, first.ID, now)
	if err != nil || impact.Sources != 1 {
		t.Fatal("first resource impact", err)
	}
	other, empty, err := api.GetResource(ctx, actor, second.ID, now)
	if err != nil || other != second || empty.Sources != 0 {
		t.Fatal("second resource changed before activation", err)
	}
	first.Enabled = false
	first = put(first, SecretPatch{Operation: "keep"}, impact.Hash, "disable-first")
	second = put(enableSecond, SecretPatch{Operation: "keep"}, "", "enable-second")
	b := bind(second)
	namespaces := make(map[string]bool)
	for _, bound := range []Source{a, b} {
		got, err := api.GetSource(ctx, actor, bound.ID, now)
		if err != nil || got.ExternalUserID != "42" || got.ResourceID != bound.ResourceID || got.Owner != bound.Owner {
			t.Fatal("stored assignment crossed provider instances", err)
		}
		namespaces[(resources.ObjectRef{ResourceID: got.ResourceID, ExternalObjectID: got.ExternalUserID}).Namespace()] = true
	}
	if len(namespaces) != 2 {
		t.Fatal("external IDs collided")
	}
	tx, err := worker.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, reserved := range []Resource{xui, three} {
		got, raw, err := worker.readResource(ctx, tx, reserved.ID, false)
		if err != nil || got != reserved || got.Enabled || got.State != "not_implemented" || got.LastSync != 0 || len(raw) != 0 {
			t.Fatal("reserved contract acquired state or credentials after a switch", err)
		}
	}
	for _, resource := range []Resource{first, second} {
		got, raw, err := worker.readResource(ctx, tx, resource.ID, false)
		if err != nil || got != resource {
			t.Fatal("independent worker state", err)
		}
		value, err := readResourceCredential(raw)
		want := credential(resource.ID)
		if err != nil || value.Endpoint != want.Endpoint || value.Token != want.Token {
			t.Fatal("worker received credentials for a different instance")
		}
	}
	if first.Enabled || first.State != "disabled" || !second.Enabled || second.State != "unknown" {
		t.Fatal("instance activation or health leaked between panels")
	}
}

func TestSQLResourcesAuthorityImpactAndRevisionFence(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := context.Background()
	r := resourceExample()
	secret := resourceSecret("https://panel.example.invalid")
	noMFA := actor
	noMFA.MFAUntil = now.Unix()
	if _, e := api.PutResource(ctx, noMFA, r, secret, "", "no-mfa", now); !errors.Is(e, ErrDenied) {
		t.Fatal("resource credentials accepted without fresh assurance")
	}
	created, e := api.PutResource(ctx, actor, r, secret, "", "resource-create", now)
	if e != nil || created.Revision != 1 {
		t.Fatal("resource create", e)
	}
	retry, e := api.PutResource(ctx, actor, r, secret, "", "resource-create", now)
	if e != nil || retry.Revision != created.Revision {
		t.Fatal("lost reply not idempotent", e)
	}
	r.Name = "Changed body"
	if _, e = api.PutResource(ctx, actor, r, secret, "", "resource-create", now); !errors.Is(e, ErrConflict) {
		t.Fatal("request identity reused")
	}
	second := resourceExample()
	second.ID = "panel-b"
	if _, e = api.PutResource(ctx, actor, second, secret, "", "second", now); !errors.Is(e, ErrConflict) {
		t.Fatal("multiple active resources")
	}
	planned := Resource{ID: "future-a", Name: "Planned", ProviderType: "panel.x-ui"}
	if _, e = api.PutResource(ctx, actor, planned, SecretPatch{Operation: "keep"}, "", "planned", now); e != nil {
		t.Fatal("planned metadata", e)
	}
	planned.Revision = 1
	planned.Enabled = true
	if _, e = api.PutResource(ctx, actor, planned, SecretPatch{Operation: "keep"}, "", "activate-future", now); e == nil {
		t.Fatal("planned integration activated")
	}
	source := sourceExample(now)
	source.Mode = "resource"
	source.ResourceID = created.ID
	source.ExternalUserID = "42"
	source = mustSource(t, api, actor, source, "bind", now)
	read, impact, e := api.GetResource(ctx, actor, created.ID, now)
	if e != nil || impact.Sources != 1 || impact.Hash == "" {
		t.Fatal("impact missing", e)
	}
	if _, _, e = worker.GetResource(ctx, actor, created.ID, now); !errors.Is(e, ErrUnavailable) {
		t.Fatal("worker gained admin ACL read")
	}
	_, e = api.Queue(ctx, actor, source.ID, source.Revision, "read-resource", nil, now)
	if e != nil {
		t.Fatal(e)
	}
	job, e := worker.Claim(ctx, now)
	if e != nil || job.ResourceRevision != 1 {
		t.Fatal("resource revision not captured", e)
	}
	_, salt, _, _, e := worker.JobInput(ctx, job, now)
	if e != nil {
		t.Fatal(e)
	}
	profiles, e := subscriptions.Import(source.ID, salt, "uri", []byte("http://proxy.example.invalid:443"))
	if e != nil {
		t.Fatal(e)
	}
	changed := resourceDraft(read)
	changed.Name = "Renamed"
	changed, e = api.PutResource(ctx, noMFA, changed, SecretPatch{Operation: "keep"}, "", "rename", now)
	if e != nil {
		t.Fatal("metadata edit", e)
	}
	if _, _, _, _, e = worker.JobInput(ctx, job, now); !errors.Is(e, ErrStale) {
		t.Fatal("old resource input accepted", e)
	}
	if _, e = worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now); !errors.Is(e, ErrStale) {
		t.Fatal("old resource completion accepted", e)
	}
	if e = worker.Fail(ctx, job, "resource_unavailable", true, now); !errors.Is(e, ErrStale) {
		t.Fatal("old resource failure altered status", e)
	}
	if e = worker.Abandon(ctx, job, now); e != nil {
		t.Fatal(e)
	}
	if n, e := worker.Schedule(ctx, now); e != nil || n != 1 {
		t.Fatal("resource revision not rescheduled", n, e)
	}
	job, e = worker.Claim(ctx, now)
	if e != nil || job.ResourceRevision != 2 {
		t.Fatal("new revision not used", e)
	}
	client, binding, e := worker.ResourceClient(ctx, job, false, now)
	if e != nil || binding.ResourceID != created.ID || binding.ExternalUserID != "42" || !client.Capabilities().SupportsAssignmentRead() {
		t.Fatal("resource binding", e)
	}
	client.Close()
	if _, e = worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now); e != nil {
		t.Fatal(e)
	}
	// A reader with an independent encryption key cannot open the provider
	// ciphertext. Its authorized metadata read still reports the worker attempt.
	metadataReader, e := NewStore(api.DB, make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	observed, scope, e := metadataReader.GetResource(ctx, actor, changed.ID, now)
	if e != nil || observed.LastSync != now.Unix() || observed.Revision != job.ResourceRevision || scope.Sources != 1 {
		t.Fatal("missing current revision source attempt", e)
	}
	if n, e := worker.Schedule(ctx, now); e != nil || n != 0 {
		t.Fatal("successful revision repeated", n, e)
	}
	changed = resourceDraft(changed)
	if _, e = api.PutResource(ctx, actor, changed, resourceSecret("https://other.example.invalid"), impact.Hash, "endpoint-change", now); !errors.Is(e, ErrConflict) {
		t.Fatal("endpoint changed under bound users", e)
	}
	changed.Enabled = false
	if _, e = api.PutResource(ctx, actor, changed, SecretPatch{Operation: "keep"}, "wrong", "disable-stale-impact", now); !errors.Is(e, ErrConflict) {
		t.Fatal("disable without exact impact", e)
	}
	if _, e = api.PutResource(ctx, noMFA, changed, SecretPatch{Operation: "keep"}, impact.Hash, "disable-no-mfa", now); !errors.Is(e, ErrReauthentication) {
		t.Fatal("disable without assurance", e)
	}
	if _, e = api.PutResource(ctx, actor, changed, SecretPatch{Operation: "keep"}, impact.Hash, "disable", now); e != nil {
		t.Fatal(e)
	}
	inactive, _, e := api.GetResource(ctx, actor, changed.ID, now)
	if e != nil || inactive.LastSync != 0 || inactive.Enabled {
		t.Fatal("new resource revision inherited a previous revision's sync", e)
	}
	state, e := api.GetSource(ctx, actor, source.ID, now)
	if e != nil || state.State != "resource_disabled" {
		t.Fatal("disabled resource appears healthy", e)
	}
	if _, e = api.Queue(ctx, actor, source.ID, source.Revision, "disabled-job", nil, now); !errors.Is(e, ErrDenied) {
		t.Fatal("disabled resource queued", e)
	}
	if n, e := worker.Schedule(ctx, now); e != nil || n != 0 {
		t.Fatal("disabled resource scheduled", n, e)
	}
}

func TestSQLWorkerActualHTTPSRevalidationAndCredentialFailure(t *testing.T) {
	api, store, actor, now := databaseFixture(t)
	ctx := context.Background()
	var status, calls atomic.Int32
	status.Store(200)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if status.Load() == 401 {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("ETag", `"fixture-v1"`)
		w.Header().Set("Subscription-Userinfo", "upload=0; download=1; total=100; expire="+strconv.FormatInt(now.Add(time.Hour).Unix(), 10))
		if r.Header.Get("If-None-Match") == `"fixture-v1"` {
			w.WriteHeader(304)
			return
		}
		w.Write([]byte("http://proxy.example.invalid:443"))
	}))
	defer server.Close()
	source := sourceExample(now)
	source.Mode = "server"
	source.MaxStaleSeconds = 300
	credential := FetchCredential{URL: server.URL, AllowedNetworks: []string{"127.0.0.1/32"}, RootCA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))}
	raw, _ := json.Marshal(credential)
	source, e := api.PutSource(ctx, actor, source, SecretPatch{Operation: "replace", Value: raw}, "server-create", now)
	if e != nil {
		t.Fatal(e)
	}
	w := Worker{Store: store, FixtureLoopback: true, Clock: func() time.Time { return now }}
	if n, e := store.Schedule(ctx, now); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	job, e := w.ProcessOne(ctx)
	if e != nil || job.Phase != "succeeded" {
		t.Fatal("actual TLS fetch", job.Phase, e)
	}
	first, e := api.GetSource(ctx, actor, source.ID, now)
	if e != nil || first.State != "active" {
		t.Fatal(e)
	}
	if _, e = api.Queue(ctx, actor, source.ID, source.Revision, "revalidate", nil, now); e != nil {
		t.Fatal(e)
	}
	job, e = w.ProcessOne(ctx)
	if e != nil || job.Phase != "succeeded" || calls.Load() != 2 {
		t.Fatal("304 revalidation", e)
	}
	second, _ := api.GetSource(ctx, actor, source.ID, now)
	if second.ActiveSnapshot == first.ActiveSnapshot {
		t.Fatal("revalidation not committed")
	}
	status.Store(401)
	if _, e = api.Queue(ctx, actor, source.ID, source.Revision, "auth-failure", nil, now); e != nil {
		t.Fatal(e)
	}
	job, e = w.ProcessOne(ctx)
	if e != nil || job.Phase != "failed" || job.Reason != subscriptions.ErrAccess.Error() {
		t.Fatal("auth failure", job.Phase, e)
	}
	after, _ := api.GetSource(ctx, actor, source.ID, now)
	if after.ActiveSnapshot != second.ActiveSnapshot || after.AccessState != "allowed" || after.State != "quarantined" {
		t.Fatal("API credential error revoked valid cached user")
	}
	stale, e := api.GetSource(ctx, actor, source.ID, now.Add(301*time.Second))
	if e != nil || stale.State != "stale" {
		t.Fatal("failed refresh concealed expired cache", e)
	}
	expired, e := api.GetSource(ctx, actor, source.ID, now.Add(3601*time.Second))
	if e != nil || expired.State != "expired" {
		t.Fatal("provider expiry concealed by last network error", e)
	}
	var protected []byte
	if e = fixtureOwner.QueryRow(`SELECT profiles FROM catalog_snapshots WHERE id=$1`, after.ActiveSnapshot).Scan(&protected); e != nil || strings.Contains(string(protected), "proxy.example.invalid") {
		t.Fatal("plaintext snapshot")
	}
}

func TestSQLWorkerRemnawaveCredentialFailureIsNotUserRevocation(t *testing.T) {
	api, store, actor, now := databaseFixture(t)
	ctx := context.Background()
	var state, calls atomic.Int32
	expiry := now.Add(time.Hour).Format(time.RFC3339)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" {
			t.Error("provider write attempted")
			w.WriteHeader(405)
			return
		}
		switch state.Load() {
		case 1:
			w.WriteHeader(http.StatusUnauthorized)
			return
		case 3:
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/users/42":
			status := "ACTIVE"
			if state.Load() == 2 {
				status = "DISABLED"
			}
			json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{"id": 42, "shortUuid": "synthetic-user", "status": status, "expireAt": expiry}})
		case "/api/subscriptions/by-id/42":
			json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{"isFound": true, "user": map[string]any{"shortUuid": "synthetic-user", "isActive": true, "userStatus": "ACTIVE", "expiresAt": expiry, "trafficUsedBytes": "1", "trafficLimitBytes": "100"}, "links": []string{"http://proxy.example.invalid:443"}}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	r := resourceExample()
	credential := ResourceCredential{Endpoint: server.URL, Token: "synthetic-token-not-a-real-secret", RootCA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), AllowedNetworks: []string{"127.0.0.1/32"}}
	raw, _ := json.Marshal(credential)
	if _, e := api.PutResource(ctx, actor, r, SecretPatch{Operation: "replace", Value: raw}, "", "create", now); e != nil {
		t.Fatal(e)
	}
	source := sourceExample(now)
	source.Mode = "resource"
	source.ResourceID = r.ID
	source.ExternalUserID = "42"
	source = mustSource(t, api, actor, source, "bind", now)
	w := Worker{Store: store, FixtureLoopback: true, Clock: func() time.Time { return now }}
	if n, e := store.Schedule(ctx, now); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	job, e := w.ProcessOne(ctx)
	if e != nil || job.Phase != "succeeded" {
		t.Fatal("resource sync", e)
	}
	first, err := api.GetSource(ctx, actor, source.ID, now)
	if err != nil || calls.Load() != 2 || first.ActiveSnapshot == "" {
		t.Fatal("expected one assignment read and a committed snapshot", err)
	}
	var committed bool
	err = fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM catalog_snapshots
		WHERE source_id=$1 AND id=$2 AND source_revision=$3 AND resource_revision=$4)`,
		source.ID, first.ActiveSnapshot, source.Revision, job.ResourceRevision).Scan(&committed)
	if err != nil || !committed || job.ResourceRevision <= 0 {
		t.Fatal("successful checkpoint lost a revision", err)
	}
	for _, failure := range []struct {
		value int32
		name  string
	}{{1, "unauthorized"}, {3, "forbidden"}} {
		state.Store(failure.value)
		if _, e = api.Queue(ctx, actor, source.ID, source.Revision, failure.name, nil, now); e != nil {
			t.Fatal(e)
		}
		job, e = w.ProcessOne(ctx)
		if e != nil || job.Phase != "failed" || job.Reason != subscriptions.ErrAccess.Error() {
			t.Fatal("credential classification", e)
		}
		second, e := api.GetSource(ctx, actor, source.ID, now)
		if e != nil || second.ActiveSnapshot != first.ActiveSnapshot || second.AccessState != "allowed" || second.State != "quarantined" {
			t.Fatal("API authentication failure revoked user", e)
		}
	}
	state.Store(2)
	if _, e = api.Queue(ctx, actor, source.ID, source.Revision, "upstream-user-disabled", nil, now); e != nil {
		t.Fatal(e)
	}
	job, e = w.ProcessOne(ctx)
	if e != nil || job.Reason != "resource_denied" {
		t.Fatal("explicit revoke classification", e)
	}
	third, _ := api.GetSource(ctx, actor, source.ID, now)
	if third.State != "revoked" || third.ActiveSnapshot != first.ActiveSnapshot {
		t.Fatal("explicit user revoke lost")
	}
	third.Name = "Rename preserves the upstream denial"
	edited := mustSource(t, api, actor, third, "rename-after-provider-revoke", now)
	read, e := api.GetSource(ctx, actor, source.ID, now)
	if e != nil || read.State != "revoked" {
		t.Fatal("metadata edit resurrected explicitly revoked cache", e)
	}
	state.Store(1)
	if _, e = api.Queue(ctx, actor, source.ID, edited.Revision, "credential-error-after-revoke", nil, now); e != nil {
		t.Fatal(e)
	}
	if _, e = w.ProcessOne(ctx); e != nil {
		t.Fatal(e)
	}
	read, e = api.GetSource(ctx, actor, source.ID, now)
	if e != nil || read.State != "revoked" {
		t.Fatal("transient/auth error cleared authoritative revocation", e)
	}
	state.Store(0)
	if _, e = api.Queue(ctx, actor, source.ID, edited.Revision, "verified-restoration", nil, now); e != nil {
		t.Fatal(e)
	}
	if _, e = w.ProcessOne(ctx); e != nil {
		t.Fatal(e)
	}
	read, e = api.GetSource(ctx, actor, source.ID, now)
	if e != nil || read.State != "active" || read.ActiveSnapshot == first.ActiveSnapshot {
		t.Fatal("fresh verified snapshot could not restore access", e)
	}
}

package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/resources"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

type assignmentFixture struct {
	caps     resources.Capabilities
	snapshot resources.Snapshot
	err      error
	request  resources.Binding
	reads    int
	closes   int
}

func (a *assignmentFixture) Capabilities() resources.Capabilities { return a.caps }
func (a *assignmentFixture) Close()                               { a.closes++ }
func (a *assignmentFixture) ReadAssignment(_ context.Context, b resources.Binding) (resources.Snapshot, error) {
	a.request = b
	a.reads++
	return a.snapshot, a.err
}

func resourceReadFixture() (Job, Source, resources.Binding, assignmentFixture) {
	job := Job{SourceID: "source-a", SourceRevision: 3, ResourceRevision: 7}
	source := Source{ID: job.SourceID, Revision: job.SourceRevision, Mode: "resource", Enabled: true, ResourceID: "panel-a", ExternalUserID: "42"}
	b := resources.Binding{ResourceID: source.ResourceID, ExternalUserID: source.ExternalUserID}
	at := time.Unix(1800000000, 0)
	a := assignmentFixture{
		caps: resources.Capabilities{Catalog: resources.AssignedProfiles, Sync: resources.FullSync, Connection: resources.CheckOnRead},
		snapshot: resources.Snapshot{
			SyncCheckpoint: resources.SyncCheckpoint{
				Mode: resources.FullSync, Ref: resources.ObjectRef{ResourceID: b.ResourceID, ExternalObjectID: b.ExternalUserID}, ObservedAt: at,
			},
			ExpiresAt: at.Add(time.Hour), TrafficUsedBytes: 10, TrafficLimitBytes: 100,
			Links: []string{"http://proxy.example.invalid:443"},
		},
	}
	return job, source, b, a
}

func TestWorkerResourceAssignmentBoundary(t *testing.T) {
	job, source, b, a := resourceReadFixture()
	salt := make([]byte, 32)
	t.Run("missing_adapter", func(t *testing.T) {
		p, q, err := readResourceAssignment(t.Context(), job, source, salt, b, nil)
		if !errors.Is(err, subscriptions.ErrUnsupported) || p != nil || q != (subscriptions.Quota{}) {
			t.Fatal("missing adapter produced an assignment", err)
		}
	})
	profiles, quota, err := readResourceAssignment(t.Context(), job, source, salt, b, &a)
	if err != nil || a.reads != 1 || a.closes != 1 || a.request != b || len(profiles) != 1 ||
		profiles[0].Kind != "http" || !strings.HasPrefix(profiles[0].ID, source.ID+"_") ||
		!quota.Known || quota.Used != 10 || quota.Limit != 100 ||
		quota.ObservedAt != a.snapshot.ObservedAt.Unix() || quota.ExpiresAt != a.snapshot.ExpiresAt.Unix() {
		t.Fatal("bound assignment did not preserve profiles and quota", err)
	}
	for _, name := range []string{"source", "source_revision", "resource_revision", "head", "disabled", "mode",
		"binding_resource", "binding_user", "empty_contract", "catalog", "sync", "connection"} {
		t.Run(name, func(t *testing.T) {
			job, source, b, a := resourceReadFixture()
			want := ErrStale
			switch name {
			case "source":
				job.SourceID = "source-b"
			case "source_revision":
				job.SourceRevision++
			case "resource_revision":
				job.ResourceRevision = 0
			case "head":
				source.ActiveSnapshot = "new-head"
			case "disabled":
				source.Enabled = false
			case "mode":
				source.Mode = "manual"
			case "binding_resource":
				b.ResourceID = "panel-b"
			case "binding_user":
				b.ExternalUserID = "43"
			case "empty_contract":
				a.caps, want = resources.Capabilities{}, subscriptions.ErrUnsupported
			case "catalog":
				a.caps.Catalog, want = 2, subscriptions.ErrUnsupported
			case "sync":
				a.caps.Sync, want = 2, subscriptions.ErrUnsupported
			case "connection":
				a.caps.Connection, want = 2, subscriptions.ErrUnsupported
			}
			profiles, quota, err := readResourceAssignment(t.Context(), job, source, salt, b, &a)
			if !errors.Is(err, want) || profiles != nil || quota != (subscriptions.Quota{}) || a.reads != 0 || a.closes != 1 {
				t.Fatal("invalid input or capabilities reached the provider", err)
			}
		})
	}
}

func TestWorkerResourceAssignmentRejectsMixedResults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*assignmentFixture)
		want   string
	}{
		{"resource_id", func(a *assignmentFixture) { a.snapshot.Ref.ResourceID = "panel-b" }, "identity_mismatch"},
		{"external_user_id", func(a *assignmentFixture) { a.snapshot.Ref.ExternalObjectID = "43" }, "identity_mismatch"},
		{"missing_checkpoint", func(a *assignmentFixture) { a.snapshot.Mode = 0 }, "invalid_response"},
		{"partial_revocation", func(a *assignmentFixture) { a.err = resources.Failure("assignment_revoked", false) }, "invalid_response"},
		{"raw_error", func(a *assignmentFixture) {
			a.snapshot = resources.Snapshot{}
			a.err = errors.Join(subscriptions.ErrRevoked, errors.New("untrusted provider text"))
		}, "provider_unavailable"},
		{"unknown_code", func(a *assignmentFixture) {
			a.snapshot = resources.Snapshot{}
			a.err = resources.Failure("untrusted provider text", false)
		}, "provider_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job, source, b, a := resourceReadFixture()
			// A mismatched reply must not exhaust the correct user's quota.
			a.snapshot.TrafficUsedBytes = a.snapshot.TrafficLimitBytes
			tc.change(&a)
			p, q, err := readResourceAssignment(t.Context(), job, source, make([]byte, 32), b, &a)
			var normalized *resources.Error
			if !errors.As(err, &normalized) || normalized.Code != tc.want || err.Error() != tc.want ||
				normalized.Retryable != (tc.want == "provider_unavailable") ||
				p != nil || q != (subscriptions.Quota{}) || a.request != b || a.reads != 1 || a.closes != 1 {
				t.Fatal("untrusted response exposed profiles, quota or provider errors")
			}
		})
	}
	job, source, b, a := resourceReadFixture()
	a.snapshot.TrafficUsedBytes = a.snapshot.TrafficLimitBytes
	a.snapshot.Links = []string{"unsupported://proxy.example.invalid:443"}
	p, q, err := readResourceAssignment(t.Context(), job, source, make([]byte, 32), b, &a)
	if err == nil || p != nil || !errors.Is(q.Restriction(a.snapshot.ObservedAt), subscriptions.ErrExhausted) {
		t.Fatal("a parser error hid a verified quota restriction")
	}
}

func TestResourceModelAndClosedCredentials(t *testing.T) {
	base := Resource{ID: "panel-a", Name: "Synthetic", ProviderType: resources.Remnawave, APIVersion: "3.4", Enabled: true}
	if base.Validate() != nil {
		t.Fatal("valid resource")
	}
	for _, change := range []func(*Resource){func(r *Resource) { r.ID = "../bad" }, func(r *Resource) { r.Name = "" }, func(r *Resource) { r.APIVersion = "latest" }, func(r *Resource) { r.Revision = -1 }, func(r *Resource) { r.ProviderType = "unknown" }, func(r *Resource) { r.ProviderType = "panel.x-ui" }} {
		r := base
		change(&r)
		if r.Validate() == nil {
			t.Fatal("invalid resource accepted")
		}
	}
	for _, kind := range []string{"panel.x-ui", "panel.3x-ui", "overlay.tailscale", "overlay.zerotier"} {
		r := base
		r.ProviderType = kind
		r.Enabled = false
		if r.Validate() != nil {
			t.Fatal("planned metadata denied")
		}
	}
	c := ResourceCredential{Endpoint: "https://panel.example.invalid", Token: "synthetic-token-not-a-real-secret"}
	raw, _ := json.Marshal(c)
	if _, e := readResourceCredential(raw); e != nil {
		t.Fatal(e)
	}
	client, e := c.Client(base, false)
	if e != nil {
		t.Fatal(e)
	}
	client.Close()
	for _, raw := range []string{`{}`, `{"endpoint":"http://panel.example.invalid","token":"synthetic"}`, `{"endpoint":"https://user@panel.example.invalid","token":"synthetic"}`, `{"endpoint":"https://panel.example.invalid?x=y","token":"synthetic"}`, `{"endpoint":"https://panel.example.invalid/path","token":"synthetic"}`, `{"endpoint":"https://panel.example.invalid","endpoint":"https://other.example.invalid"}`, `{"endpoint":"https://panel.example.invalid","fixtureLoopback":true}`, strings.Repeat(" ", 65537)} {
		if _, e := readResourceCredential([]byte(raw)); e == nil {
			t.Fatal("untrusted credential shape accepted")
		}
	}
	bad := c
	bad.Token = "short"
	if _, e = bad.Client(base, false); e == nil {
		t.Fatal("short credential accepted")
	}
	bad = c
	bad.RootCA = "not a CA"
	if _, e = bad.Client(base, false); e == nil {
		t.Fatal("invalid TLS roots accepted")
	}
	for _, value := range []any{base, c} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			text := fmt.Sprintf(format, value)
			if strings.Contains(text, "example.invalid") || strings.Contains(text, "synthetic-token") {
				t.Fatal("sensitive formatter")
			}
		}
	}
}

func TestWorkerFailureClassification(t *testing.T) {
	for _, test := range []struct {
		code, want string
		permanent  bool
	}{{"assignment_revoked", "resource_denied", true}, {"assignment_expired", "subscription_expired", true}, {"access_denied", "subscription_access_denied", true}, {"tls_validation_failed", "subscription_tls_failed", true}, {"empty_snapshot", "subscription_empty_response", true}, {"identity_mismatch", "subscription_invalid", true}, {"address_not_allowed", "subscription_access_denied", true}, {"rate_limited", "resource_unavailable", false}, {"provider_unavailable", "resource_unavailable", false}} {
		reason, permanent := sourceFailure(resources.Failure(test.code, !test.permanent))
		if reason != test.want || permanent != test.permanent {
			t.Fatal(test.code, reason, permanent)
		}
	}
}

func TestWorkerImportFailuresExposeOnlyKnownCodes(t *testing.T) {
	for _, tc := range []struct {
		cause error
		want  string
	}{
		{subscriptions.ErrProtocol, "subscription_unsupported_protocol"},
		{subscriptions.ErrField, "subscription_unsupported_field"},
		{subscriptions.ErrXrayUserMetadata, "subscription_xray_user_metadata"},
		{subscriptions.ErrUnsupported, "subscription_unsupported"},
	} {
		reason, permanent := sourceFailure(fmt.Errorf("untrusted wrapper: %w", tc.cause))
		if !permanent || reason != tc.want {
			t.Fatal("import error lost its specific code or leaked wrapper text")
		}
		if reason, permanent := sourceFailure(errors.New(tc.want)); reason != "subscription_fetch_unavailable" || permanent {
			t.Fatal("an untyped error impersonated a terminal import failure")
		}
	}
}

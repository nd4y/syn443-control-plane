package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestAssignmentFailureIsUnambiguous(t *testing.T) {
	b := Binding{ResourceID: "panel-a", ExternalUserID: "42"}
	permanent := Failure("assignment_revoked", true)
	retry := Failure("rate_limited", false)
	var typedNil *Error
	for _, tc := range []struct {
		name  string
		value Snapshot
		err   error
		want  string
		retry bool
	}{
		{"direct_denial", Snapshot{}, permanent, "assignment_revoked", false},
		{"direct_backoff", Snapshot{}, retry, "rate_limited", true},
		{"unknown_code", Snapshot{}, Failure("provider_detail", false), "provider_unavailable", true},
		{"typed_nil", Snapshot{}, typedNil, "provider_unavailable", true},
		{"wrapped_denial", Snapshot{}, fmt.Errorf("provider detail: %w", permanent), "provider_unavailable", true},
		{"joined_errors", Snapshot{}, errors.Join(permanent, retry), "provider_unavailable", true},
		{"partial_expiry", Snapshot{ExpiresAt: time.Unix(1800000000, 0)}, permanent, "invalid_response", false},
		{"partial_usage", Snapshot{TrafficUsedBytes: 1}, permanent, "invalid_response", false},
		{"partial_limit", Snapshot{TrafficLimitBytes: 1}, permanent, "invalid_response", false},
		{"partial_links", Snapshot{Links: []string{}}, permanent, "invalid_response", false},
		{"partial_checkpoint", Snapshot{SyncCheckpoint: SyncCheckpoint{Mode: FullSync}}, permanent, "invalid_response", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tc.value.ValidateRead(b, tc.err).(*Error)
			if !ok || got == nil || got.Code != tc.want || got.Retryable != tc.retry || got.Error() != tc.want {
				t.Fatal("ambiguous failure escaped the adapter boundary")
			}
		})
	}
}

func TestAssignmentReadContract(t *testing.T) {
	contract := Capabilities{Catalog: AssignedProfiles, Sync: FullSync, Connection: CheckOnRead}
	if !contract.SupportsAssignmentRead() || (Capabilities{}).SupportsAssignmentRead() {
		t.Fatal("only the declared read contract may be used")
	}
	b := Binding{ResourceID: "panel-a", ExternalUserID: "42"}
	now := time.Unix(1800000000, 0)
	s := Snapshot{
		SyncCheckpoint: SyncCheckpoint{
			Mode: FullSync, Ref: ObjectRef{ResourceID: "panel-a", ExternalObjectID: "42"}, ObservedAt: now,
		},
		ExpiresAt: now.Add(time.Hour),
		Links:     []string{"http://proxy.example.invalid:443"},
	}
	if err := s.ValidateRead(b, nil); err != nil {
		t.Fatal("complete assignment rejected", err)
	}
	if strings.Contains(fmt.Sprintf("%v %#v", s.SyncCheckpoint, s.SyncCheckpoint), b.ResourceID) {
		t.Fatal("checkpoint formatting exposed a resource")
	}
	limit := s
	limit.Links = make([]string, 4096)
	for i := range limit.Links {
		limit.Links[i] = s.Links[0]
	}
	limit.Links[0] += strings.Repeat("x", 8192-len(limit.Links[0]))
	if err := limit.ValidateRead(b, nil); err != nil {
		t.Fatal("inclusive assignment bounds", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Snapshot)
		want   string
	}{
		{"no_checkpoint", func(s *Snapshot) { s.SyncCheckpoint = SyncCheckpoint{} }, "identity_mismatch"},
		{"missing_mode", func(s *Snapshot) { s.Mode = 0 }, "invalid_response"},
		{"unknown_mode", func(s *Snapshot) { s.Mode = 2 }, "invalid_response"},
		{"missing_observation", func(s *Snapshot) { s.ObservedAt = time.Time{} }, "invalid_response"},
		{"missing_expiry", func(s *Snapshot) { s.ExpiresAt = time.Time{} }, "invalid_response"},
		{"zero_expiry", func(s *Snapshot) { s.ExpiresAt = time.Unix(0, 0) }, "invalid_response"},
		{"empty_catalog", func(s *Snapshot) { s.Links = nil }, "empty_snapshot"},
		{"oversized_catalog", func(s *Snapshot) { s.Links = append(limit.Links, s.Links[0]) }, "invalid_response"},
		{"empty_link", func(s *Snapshot) { s.Links = []string{""} }, "invalid_response"},
		{"oversized_link", func(s *Snapshot) { s.Links = []string{strings.Repeat("x", 8193)} }, "invalid_response"},
		{"injected_link", func(s *Snapshot) { s.Links = []string{s.Links[0] + "\n" + s.Links[0]} }, "invalid_response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := s
			tc.change(&bad)
			if err := bad.ValidateRead(b, nil); err == nil || err.Error() != tc.want {
				t.Fatal("invalid checkpoint or catalog", err)
			}
		})
	}
}

func TestRegistryAndNamespaces(t *testing.T) {
	t.Run("mixed_contracts_one_active_panel", func(t *testing.T) {
		list := []Instance{
			{ResourceID: "panel-a", ProviderType: Remnawave, APIVersion: "3.4", Enabled: true, CredentialRef: "ref-a"},
			{ResourceID: "panel-b", ProviderType: Remnawave, APIVersion: "3.4", CredentialRef: "ref-b"},
			{ResourceID: "x", ProviderType: "panel.x-ui", APIVersion: "x-draft-1"},
			{ResourceID: "three", ProviderType: "panel.3x-ui", APIVersion: "three-draft-2"},
		}
		if err := ValidateRegistry(list); err != nil {
			t.Fatal("mixed registry", err)
		}
		list[1].Enabled = true
		if err := ValidateRegistry(list); err == nil || err.Error() != "single_resource_required" {
			t.Fatal("two active panels", err)
		}
		list[0].Enabled = false
		if err := ValidateRegistry(list); err != nil {
			t.Fatal("switch to the second resource", err)
		}
		list[1].Enabled = false
		for i := 2; i < len(list); i++ {
			list[i].Enabled, list[i].CredentialRef = true, "reserved"
			if err := ValidateRegistry(list); err == nil || err.Error() != "adapter_not_implemented" {
				t.Fatal("planned adapter accepted", err)
			}
			list[i].Enabled, list[i].CredentialRef = false, ""
		}
	})

	i := Instance{ResourceID: "panel-a", ProviderType: Remnawave, APIVersion: "3.4", CredentialRef: "owner-token", Endpoint: "private-value", Enabled: true}
	if ValidateRegistry([]Instance{i}) != nil {
		t.Fatal("single supported instance rejected")
	}
	for _, list := range [][]Instance{nil, {i, i}, {{ResourceID: "x", ProviderType: "panel.3x-ui", APIVersion: "3.4", CredentialRef: "c", Enabled: true}}, {{ResourceID: "bad/id", Enabled: false}}} {
		if ValidateRegistry(list) == nil {
			t.Fatal("invalid registry accepted")
		}
	}
	planned := Instance{ResourceID: "planned", ProviderType: "panel.x-ui"}
	if ValidateRegistry([]Instance{i, planned}) != nil {
		t.Fatal("disabled extension contract rejected")
	}
	if (ObjectRef{"a", "bc"}).Namespace() == (ObjectRef{"ab", "c"}).Namespace() {
		t.Fatal("namespace collision")
	}
	if (ObjectRef{"a", "42"}).Namespace() == (ObjectRef{"b", "42"}).Namespace() {
		t.Fatal("resources conflated")
	}
	if strings.Contains(fmt.Sprintf("%v %#v", i, i), "private-value") {
		t.Fatal("instance log leaked endpoint")
	}
	b, _ := json.Marshal(i)
	if strings.Contains(string(b), "private-value") || strings.Contains(string(b), "owner-token") {
		t.Fatal("resource descriptor leaked privileged fields")
	}
	if strings.Contains(fmt.Sprintf("%v %#v", Snapshot{Links: []string{"secret-link"}}, Binding{"private-id", "secret-id"}), "secret") {
		t.Fatal("log leaked assignment")
	}
	if Failure("adapter_busy", true).Error() != "adapter_busy" {
		t.Fatal("error normalization changed")
	}
}

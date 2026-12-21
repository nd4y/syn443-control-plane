package resources

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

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

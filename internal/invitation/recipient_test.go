package invitation

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestRecipientLookupInputAndDisplayAreClosed(t *testing.T) {
	owner := strings.Repeat("x", 43)
	req := RecipientRequest{Owner: owner}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if got, e := recipientOwner(raw); e != nil || got != owner {
		t.Fatal("exact owner rejected")
	}
	for _, bad := range []string{`null`, `{}`, `{"owner":null}`, `{"owner":"*"}`, `{"Owner":"` + owner + `"}`,
		`{"owner":"` + owner + `","owner":"` + owner + `"}`,
		`{"owner":"` + owner + `","grantHash":"` + owner + `"}`} {
		if got, e := recipientOwner([]byte(bad)); e != ErrDenied || got != "" {
			t.Fatal("inexact request accepted")
		}
	}
	review := Recipient{Owner: owner, GrantHash: strings.Repeat("g", 43), ServiceID: "example", BootstrapRevision: 9, ObservedAt: 161, MaximumExpires: 300}
	for _, message := range []any{req, review} {
		for _, formatted := range []string{fmt.Sprint(message), fmt.Sprintf("%#v", message)} {
			if !strings.Contains(formatted, "[redacted]") || strings.Contains(formatted, owner) || strings.Contains(formatted, review.GrantHash) {
				t.Fatal("invitation input or account fingerprint in log")
			}
		}
	}
}

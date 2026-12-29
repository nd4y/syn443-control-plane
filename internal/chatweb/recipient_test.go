package chatweb

import (
	"strings"
	"testing"
)

func TestConsoleRecipientLookupIsAnExactBoundedRead(t *testing.T) {
	read := func(payload string) string {
		return `{"version":1,"action":"invite.recipient.get","requestId":"synthetic-recipient-lookup","payload":` + payload + `}`
	}
	owner := strings.Repeat("x", 43)
	exact := `{"owner":"` + owner + `"}`
	raw := read(exact)
	limit := []byte(raw + strings.Repeat(" ", 1024-len(raw)))
	caps := consoleActionCapabilities{}
	if !validConsoleAction(limit, false, caps) || validConsoleAction(limit, true, caps) ||
		validConsoleAction(append(limit, ' '), false, caps) {
		t.Fatal("recipient scope or limit")
	}
	for _, bad := range []string{
		read(`{}`), read(`{"owner":"*"}`), read(`{"owner":"` + owner[1:] + `"}`),
		read(`{"owner":"` + owner + `","Owner":"` + owner + `"}`),
		read(`{"owner":"` + owner + `","owner":"` + owner + `"}`),
		read(`{"owner":"` + owner + `","device":"test"}`),
		strings.Replace(raw, "synthetic-recipient-lookup", strings.Repeat("r", 23), 1),
		strings.Replace(raw, "invite.recipient.get", "invite.recipient.list", 1),
	} {
		if validConsoleAction([]byte(bad), false, caps) {
			t.Fatal("invalid lookup accepted")
		}
	}
}

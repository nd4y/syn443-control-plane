package chatweb

import (
	"strings"
	"testing"
)

func TestConsoleDeviceRevocationAcceptsOnlyAnExactDeviceRead(t *testing.T) {
	wrap := func(action, id, payload string) []byte {
		return []byte(`{"version":1,"action":"` + action + `","requestId":"` + id + `","payload":` + payload + `}`)
	}
	action := "configuration.revocation.get"
	id := strings.Repeat("a", 24)
	payload := `{"id":"test_device-1"}`
	if !validConsoleAction(wrap(action, id, payload), false, consoleActionCapabilities{}) {
		t.Fatal("targeted read refused")
	}
	for _, value := range []string{
		`{}`, `null`, `{"id":null}`, `{"id":"*"}`, `{"id":"other/path"}`, `{"id":["a"]}`,
		`{"ID":"alias"}`, `{"id":"a","id":"b"}`, `{"id":"a","ID":"b"}`, `{"id":"a","includeSelectedRoute":false}`,
		`{"id":"` + strings.Repeat("b", 65) + `"}`, strings.Repeat(" ", 1024) + payload,
	} {
		if validConsoleAction(wrap(action, id, value), false, consoleActionCapabilities{}) {
			t.Fatal("unexpected revocation status payload accepted")
		}
	}
	if validConsoleAction(wrap(action, id[:23], payload), false, consoleActionCapabilities{}) ||
		validConsoleAction(wrap(action, id, payload), true, consoleActionCapabilities{}) ||
		validConsoleAction(wrap("configuration.revocation.put", id, payload), false, consoleActionCapabilities{}) {
		t.Fatal("wrong envelope or route admitted")
	}
}

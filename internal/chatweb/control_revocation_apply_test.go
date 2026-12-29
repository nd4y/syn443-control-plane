package chatweb

import (
	"strings"
	"testing"
)

func TestConsoleRevocationApplyBindsConfirmationAndSeparateReview(t *testing.T) {
	const payload = `{"id":"device-1","confirmDevice":"device-1","reviewRequestId":"`
	wrap := func(request, body string) []byte {
		return []byte(`{"version":1,"action":"configuration.revocation.apply","requestId":"` + request + `","payload":` + body + `}`)
	}
	caps := consoleActionCapabilities{}
	for _, size := range []int{24, 128} {
		review := strings.Repeat("r", size)
		request := strings.Repeat("a", size)
		body := payload + review + `"}`
		valid := wrap(request, body)
		padded := append(valid, []byte(strings.Repeat(" ", 1024-len(valid)))...)
		if !validConsoleAction(valid, false, caps) || !validConsoleAction(padded, false, caps) ||
			validConsoleAction(valid, true, caps) || validConsoleAction(append(padded, ' '), false, caps) ||
			validConsoleAction(wrap(review, body), false, caps) ||
			validConsoleAction(wrap(request[:23], body), false, caps) {
			t.Fatal("wrong console action boundary")
		}
		for _, invalid := range []string{
			`{}`, `null`, `{"id":"device-1","confirmDevice":"device-1"}`,
			strings.ReplaceAll(body, "device-1", "*"),
			strings.ReplaceAll(body, "device-1", strings.Repeat("d", 65)),
			strings.Replace(body, "device-1", "other", 1),
			strings.Replace(body, "confirmDevice", "ConfirmDevice", 1),
			strings.Replace(body, "reviewRequestId", "reviewrequestid", 1),
			strings.Replace(body, review, review[:23], 1),
			strings.Replace(body, review, strings.Repeat("r", 129), 1),
			strings.Replace(body, review, "x/"+review[2:], 1),
			strings.Replace(body, "{", `{"id":"device-1",`, 1),
			strings.Replace(body, "{", `{"owner":"another",`, 1),
		} {
			if validConsoleAction(wrap(request, invalid), false, caps) {
				t.Fatal("invalid console block accepted")
			}
		}
	}
}

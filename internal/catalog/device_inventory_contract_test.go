package catalog

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDeviceDiscoveryContractHasOnlyAnOptionalBoundedCursor(t *testing.T) {
	schema, e := loadControlSchema()
	if e != nil {
		t.Fatal(e)
	}
	for _, body := range []struct {
		payload string
		valid   bool
	}{
		{`{}`, true}, {`{"after":""}`, true}, {`{"after":"device-a"}`, true},
		{`{"after":null}`, false}, {`{"after":42}`, false}, {`{"after":"../device"}`, false},
		{`{"owner":"synthetic-user"}`, false}, {`{"limit":1000}`, false},
		{`{"after":"` + strings.Repeat("a", 65) + `"}`, false},
	} {
		var v any
		raw := `{"version":1,"action":"configuration.devices.list","requestId":"synthetic-request-identifier","payload":` + body.payload + `}`
		if e = json.Unmarshal([]byte(raw), &v); e != nil {
			if body.valid {
				t.Fatal(e)
			}
			continue
		}
		if (schema.Validate(v) == nil) != body.valid {
			t.Fatal("device discovery schema boundary", body.valid)
		}
	}
}

func TestUserAndDeviceDirectoryMatchCanonicalAccountBindings(t *testing.T) {
	schema, err := loadControlSchema()
	if err != nil {
		t.Fatal(err)
	}
	stem := strings.Repeat("a", 42)
	lookup := func(action, payload string, accept bool) {
		t.Helper()
		var value any
		raw := `{"version":1,"action":"` + action + `","requestId":"synthetic-user-directory-identifier","payload":` + payload + `}`
		if err = json.Unmarshal([]byte(raw), &value); err != nil {
			t.Fatal(err)
		}
		if (schema.Validate(value) == nil) != accept {
			t.Fatal("account discovery schema boundary", action, accept)
		}
	}
	const users = "configuration.users.list"
	const devices = "configuration.devices.list"
	for _, valid := range []string{`{}`, `{"after":""}`, `{"prefix":"A_-0"}`, `{"after":"","prefix":"` + stem + `B"}`} {
		lookup(users, valid, true)
	}
	for _, end := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" {
		id := stem + string(end)
		canonical := strings.ContainsRune("AEIMQUYcgkosw048", end)
		lookup(users, `{"after":"`+id+`","prefix":"A"}`, canonical)
		lookup(devices, `{"owner":"`+id+`","after":"phone-a","prefix":"p","includeReportExpiry":true}`, canonical)
	}
	for _, invalid := range []string{`{"prefix":""}`, `{"prefix":"*"}`, `{"prefix":"` + stem + `AA"}`,
		`{"after":"not-an-owner"}`, `{"after":null}`, `{"prefix":null}`, `{"owner":"` + stem + `A"}`,
		`{"includeReportExpiry":true}`, `{"limit":64}`, `{"search":"user"}`} {
		lookup(users, invalid, false)
	}
	for _, invalid := range []string{`null`, `false`, `42`, `""`, `"*"`, `[]`, `{}`, `"` + stem + `="`, `"` + stem + `AA"`} {
		lookup(devices, `{"owner":`+invalid+`}`, false)
	}
	lookup("configuration.users.get", `{}`, false)
}

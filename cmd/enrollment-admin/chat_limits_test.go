package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportchat"
)

const chatLimitsFixture = `{"expectedRevision":1,"limits":{"pendingCount":8,"pendingBytes":104857600,"totalBytes":1073741824,"sharedCount":512,"sharedBytes":1073741824,"lifetimeHours":24}}`

func TestChatLimitsPrivateFileAndNumericSummary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "limits.json")
	boundary := chatLimitsFixture + strings.Repeat(" ", 1024-len(chatLimitsFixture))
	if err := os.WriteFile(path, []byte(boundary), 0600); err != nil {
		t.Fatal(err)
	}
	change, err := readChatLimitsChange(path)
	if err != nil || change.ExpectedRevision != 1 {
		t.Fatal("valid owner document rejected")
	}
	var buf bytes.Buffer
	if err := writeChatLimits(&buf, 2, change.Limits); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Revision int64            `json:"revision"`
		Limits   map[string]int64 `json:"limits"`
	}
	want := map[string]int64{
		"pendingCount": 8, "pendingBytes": 104857600, "totalBytes": 1073741824,
		"sharedCount": 512, "sharedBytes": 1073741824, "lifetimeHours": 24,
	}
	if identity.DecodeOperatorDocument(buf.Bytes(), &result) != nil || result.Revision != 2 || !reflect.DeepEqual(result.Limits, want) {
		t.Fatal("unexpected chat limit output shape")
	}
	buf.Reset()
	if writeChatLimits(&buf, 0, change.Limits) == nil || writeChatLimits(&buf, 1, supportchat.UploadLimits{}) == nil || buf.Len() != 0 {
		t.Fatal("invalid result emitted")
	}

	link := filepath.Join(dir, "symlink")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{"", dir, link} {
		if _, err := readChatLimitsChange(candidate); err == nil {
			t.Fatal("invalid owner path accepted")
		}
	}
	if err := os.WriteFile(path, []byte(boundary+" "), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readChatLimitsChange(path); err == nil {
		t.Fatal("oversized document accepted")
	}
	if err := os.WriteFile(path, []byte(chatLimitsFixture), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := readChatLimitsChange(path); err == nil {
		t.Fatal("group-readable document accepted")
	}
}

func TestChatLimitsRejectAmbiguousMissingOrInvalidFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.json")
	replace := func(old, next string) string { return strings.Replace(chatLimitsFixture, old, next, 1) }
	for i, input := range []string{
		"null", "{}", chatLimitsFixture + "{}", `{"expectedRevision":1,"limits":null}`,
		replace(`"expectedRevision":1,`, ""), replace(`"expectedRevision":1`, `"expectedRevision":0`),
		replace(`"expectedRevision":1`, `"expectedRevision":-1`),
		replace(`"expectedRevision":1`, `"expectedRevision":9223372036854775808`),
		replace(`"expectedRevision"`, `"expectedRevision":1,"expectedRevision"`),
		replace(`"expectedRevision"`, `"ExpectedRevision"`),
		replace(`"limits"`, `"extra":false,"limits"`),
		replace(`"pendingCount"`, `"extra":1,"pendingCount"`),
		replace(`"pendingCount"`, `"pendingCount":1,"pendingCount"`),
		replace(`"pendingCount"`, `"PendingCount"`),
		replace(`"pendingCount":8,`, ""), replace(`"sharedBytes":1073741824,`, ""),
		replace(`"totalBytes":1073741824`, `"totalBytes":null`),
		replace(`"pendingBytes":104857600`, `"pendingBytes":"104857600"`),
		replace(`"sharedCount":512`, `"sharedCount":false`),
		replace(`"lifetimeHours":24`, `"lifetimeHours":24.5`),
		replace(`"lifetimeHours":24`, `"lifetimeHours":169`),
	} {
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readChatLimitsChange(path); err != identity.ErrInvalid {
			t.Fatalf("invalid chat limits case %d did not return the fixed error", i)
		}
	}
}

func TestChatLimitCommandsRejectArgumentsBeforeReadingConfiguration(t *testing.T) {
	t.Setenv("SYN443_ENROLLMENT_CONFIG", "")
	t.Setenv("SYN443_CHAT_LIMITS", "")
	for _, command := range []string{"chat-limits", "set-chat-limits"} {
		for _, extra := range [][]string{{""}, {"limits.json"}, {"--revision", "1"}} {
			if runArguments(append([]string{command}, extra...), nil, nil) != identity.ErrInvalid {
				t.Fatal("unexpected command arguments reached configuration")
			}
		}
	}
	invalid := filepath.Join(t.TempDir(), "limits.json")
	if err := os.WriteFile(invalid, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYN443_CHAT_LIMITS", invalid)
	if runArguments([]string{"set-chat-limits"}, nil, nil) != identity.ErrInvalid {
		t.Fatal("invalid limits reached database configuration")
	}
	if err := runArguments([]string{"chat-limits"}, nil, nil); err == nil || err == identity.ErrInvalid {
		t.Fatal("read command must ignore the change file and require owner configuration")
	}
}

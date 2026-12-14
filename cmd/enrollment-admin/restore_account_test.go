package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestRestoredAccountWithdrawalRequiresExactBinding(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "withdrawal.json")
	binding := restoredAccountBinding{Owner: identity.Hash([]byte("synthetic account")), GrantHash: identity.Hash([]byte("synthetic grant"))}
	body, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	valid := string(body)
	write(valid)
	if got, err := readRestoredAccountWithdrawal(file); err != nil || got != binding {
		t.Fatal("private canonical binding rejected")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readRestoredAccountWithdrawal(link); err == nil {
		t.Fatal("symbolic link accepted")
	}
	for _, bad := range []string{
		"", "null", "{}", valid + valid, valid + strings.Repeat(" ", 1025),
		strings.Replace(valid, `"owner"`, `"Owner"`, 1),
		strings.Replace(valid, `"grantHash"`, `"grantHash":"first","grantHash"`, 1),
		strings.Replace(valid, `"owner"`, `"extra":true,"owner"`, 1),
		strings.Replace(valid, binding.Owner, binding.Owner+"=", 1),
		strings.Replace(valid, binding.GrantHash, binding.GrantHash[:42], 1),
		strings.Replace(valid, binding.GrantHash, binding.GrantHash+`\n`, 1),
		strings.Replace(valid, binding.GrantHash, binding.GrantHash[:42]+"B", 1),
	} {
		write(bad)
		if _, err := readRestoredAccountWithdrawal(file); err == nil {
			t.Fatal("malformed withdrawal accepted")
		}
	}
	write(valid)
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readRestoredAccountWithdrawal(file); err == nil {
		t.Fatal("public withdrawal accepted")
	}
	for _, args := range [][]string{
		{"revoke-restored-account"}, {"revoke-restored-account", "db", "extra"},
		{"revoke-restored-account", ""}, {"revoke-restored-account", "db\n"},
	} {
		if runArguments(args, nil, nil) != identity.ErrInvalid {
			t.Fatal("invalid command arguments reached private configuration")
		}
	}
}

func TestRestoredAccountWithdrawalRejectsConfiguredReauthorization(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grants.json")
	owner := enrollment.Owner("https://id.example.invalid", "withdrawn")
	for _, tc := range []struct {
		body    string
		allowed bool
	}{
		{`[{"issuer":"https://id.example.invalid","subject":"different"}]`, true},
		{`[{"issuer":"https://other.example.invalid","subject":"withdrawn"}]`, true},
		{`[{"issuer":"https://id.example.invalid","subject":"withdrawn"}]`, false},
		{`[{"issuer":"https://id.example.invalid","subject":"other"},{"issuer":"https://id.example.invalid","subject":"withdrawn","deviceLimit":2}]`, false},
		{`[{"subject":"withdrawn"}]`, false}, {`null`, false}, {`{} `, false},
		{`[{"issuer":"https://id.example.invalid","subject":"different","unexpected":true}]`, false},
	} {
		if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		if (checkRestoredAccountGrants(path, owner) == nil) != tc.allowed {
			t.Fatal("configured enrollment source did not respect the exact issuer and subject")
		}
	}
}

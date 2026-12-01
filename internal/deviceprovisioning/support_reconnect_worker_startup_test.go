package deviceprovisioning

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSupportReconnectWorkerStartupUsesExplicitOwnedLiveEpoch(t *testing.T) {
	disabled, err := LoadSupportReconnectWorkerEpoch(nil, "")
	if err != nil || disabled != nil {
		t.Fatal("unset reconnect epoch requires an environment dependency")
	}
	if value, err := LoadSupportReconnectWorkerEpoch(t.Context(), "relative-epoch"); err == nil || value != nil {
		t.Fatal("reconnect accepted a relative path")
	}
	if runtime.GOOS == "windows" {
		t.Skip("owner-managed POSIX file checks run in Actions")
	}
	path := filepath.Join(t.TempDir(), "synthetic-epoch")
	if err := os.WriteFile(path, []byte("7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	head, err := LoadSupportReconnectWorkerEpoch(t.Context(), path)
	if err != nil || head == nil {
		t.Fatal("well-formed private epoch cannot start reconnect")
	}
	next := filepath.Join(filepath.Dir(path), "next-epoch")
	if os.WriteFile(next, []byte("8\n"), 0600) != nil || os.Rename(next, path) != nil {
		t.Fatal("synthetic atomic epoch rotation")
	}
	if epoch, err := head(t.Context()); err != nil || epoch != 8 {
		t.Fatal("workers cached the old trusted epoch")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := LoadSupportReconnectWorkerEpoch(canceled, path); err == nil {
		t.Fatal("canceled startup reopened the epoch")
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSupportReconnectWorkerEpoch(t.Context(), path); err == nil {
		t.Fatal("writable shared epoch granted authority")
	}
}

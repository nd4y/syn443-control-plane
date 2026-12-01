package supportstatusauthority

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFileEpochHeadReadsCanonicalValueAndAtomicRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "epoch")
	head, err := FileEpochHead(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []struct {
		raw  string
		want int64
	}{{"7\n", 7}, {"8", 8}, {"9007199254740991\n", 9007199254740991}} {
		newFile := path + ".new"
		if err := os.WriteFile(newFile, []byte(value.raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(newFile, path); err != nil {
			t.Fatal(err)
		}
		if got, err := head(t.Context()); err != nil || got != value.want {
			t.Fatal("the current epoch was not read after rotation", err)
		}
	}
}

func TestFileEpochHeadRejectsMissingUnsafeOrMalformedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "epoch")
	if _, err := FileEpochHead("relative-epoch"); !errors.Is(err, ErrDenied) {
		t.Fatal("relative configuration was accepted")
	}
	head, err := FileEpochHead(path)
	if err != nil {
		t.Fatal(err)
	}
	requireDenial := func(ctx context.Context) {
		t.Helper()
		if epoch, err := head(ctx); epoch != 0 || !errors.Is(err, ErrDenied) {
			t.Fatal("unsafe epoch input supplied authority")
		}
	}
	requireDenial(t.Context())
	for _, raw := range []string{"", "\n", "0", "07", " 7", "7 ", "+7", "7\r\n", "7\n\n", "9007199254740992", strings.Repeat("9", 18)} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		requireDenial(t.Context())
	}
	if err := os.WriteFile(path, []byte("7"), 0o600); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	requireDenial(canceled)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o622); err != nil {
			t.Fatal(err)
		}
		requireDenial(t.Context())
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		target := path + ".target"
		if err := os.Rename(path, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		requireDenial(t.Context())
	}
}

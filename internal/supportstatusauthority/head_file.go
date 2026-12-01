package supportstatusauthority

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

const maxEpochFileBytes = 17 // 16 safe decimal digits and one optional LF.

// FileEpochHead reads a trusted local deployment file outside PostgreSQL.
// The deployment supplies the absolute path and rotates the file atomically.
func FileEpochHead(path string) (EpochHead, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrDenied
	}
	return func(ctx context.Context) (int64, error) {
		if ctx == nil || ctx.Err() != nil {
			return 0, ErrDenied
		}
		before, err := os.Lstat(path)
		if err != nil || !validEpochFile(before) {
			return 0, ErrDenied
		}
		file, err := os.Open(path)
		if err != nil {
			return 0, ErrDenied
		}
		defer file.Close()
		opened, err := file.Stat()
		if err != nil || !validEpochFile(opened) || !os.SameFile(before, opened) {
			return 0, ErrDenied
		}
		raw, err := io.ReadAll(io.LimitReader(file, maxEpochFileBytes+1))
		if err != nil || len(raw) == 0 || len(raw) > maxEpochFileBytes || int64(len(raw)) != opened.Size() {
			return 0, ErrDenied
		}
		after, err := os.Lstat(path)
		if err != nil || !validEpochFile(after) || !os.SameFile(opened, after) ||
			after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) || ctx.Err() != nil {
			return 0, ErrDenied
		}
		text := strings.TrimSuffix(string(raw), "\n")
		epoch, err := strconv.ParseInt(text, 10, 64)
		if err != nil || epoch < 1 || epoch > supportstatus.MaxInteger || strconv.FormatInt(epoch, 10) != text {
			return 0, ErrDenied
		}
		return epoch, nil
	}, nil
}

func validEpochFile(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o022 == 0 && info.Size() >= 1 && info.Size() <= maxEpochFileBytes
}

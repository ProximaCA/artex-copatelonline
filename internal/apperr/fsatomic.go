package apperr

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"
)

// ErrSymlinkTarget indicates an atomic write refused to overwrite a symbolic link or non-regular file.
var ErrSymlinkTarget = errors.New("refusing symlink or non-regular target")

// WriteFileAtomic atomically writes data to path via a temp file, fsync, rename, and parent directory sync.
// It creates missing parent directories (0700) and refuses to overwrite symbolic links.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." {
		return errors.New("atomic write path is empty")
	}
	if perm == 0 {
		perm = 0o600
	}

	if fi, err := os.Lstat(clean); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return ErrSymlinkTarget
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if di, err := os.Lstat(dir); err != nil {
		return err
	} else if di.Mode()&os.ModeSymlink != 0 || !di.IsDir() {
		return ErrSymlinkTarget
	}

	tmp, err := os.CreateTemp(dir, ".copatel-atomic-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, clean); err != nil {
		return err
	}
	cleanup = false
	return SyncDir(dir)
}

// SyncDir flushes directory metadata for dir to durable storage where supported by the OS.
func SyncDir(dir string) error {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "" {
		return nil
	}
	d, err := os.Open(clean)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil && !isBenignDirSyncErr(syncErr) {
		return syncErr
	}
	return closeErr
}

func isBenignDirSyncErr(err error) bool {
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EBADF) || errors.Is(err, syscall.EROFS)
}

// FirstNonEmpty returns the first trimmed non-empty string in vals, or empty string if none match.
func FirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// TruncateUTF8 trims whitespace from s and truncates it to at most maxBytes on a valid UTF-8 rune boundary.
func TruncateUTF8(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if maxBytes <= 0 {
		return ""
	}
	if len(trimmed) <= maxBytes {
		return strings.Clone(trimmed)
	}
	for maxBytes > 0 && !utf8.RuneStart(trimmed[maxBytes]) {
		maxBytes--
	}
	return strings.Clone(strings.TrimSpace(trimmed[:maxBytes]))
}

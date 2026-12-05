package apperr

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"unicode/utf8"
)

func TestWriteFileAtomicAndSyncDir(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "nested", "state.json")

	if err := WriteFileAtomic(target, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic initial: %v", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat target: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perm, got %o", info.Mode().Perm())
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != `{"v":1}` {
		t.Fatalf("read initial: got=%q err=%v", string(got), err)
	}

	// Overwrite atomically.
	if err := WriteFileAtomic(target, []byte(`{"v":2}`), 0o640); err != nil {
		t.Fatalf("WriteFileAtomic overwrite: %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil || string(got) != `{"v":2}` {
		t.Fatalf("read overwrite: got=%q err=%v", string(got), err)
	}

	// Reject symlink target.
	realFile := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(realFile, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write realFile: %v", err)
	}
	linkPath := filepath.Join(dir, "link.txt")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := WriteFileAtomic(linkPath, []byte("overwrite"), 0o600); !errors.Is(err, ErrSymlinkTarget) {
		t.Fatalf("expected ErrSymlinkTarget, got %v", err)
	}

	// Allow writing a regular file inside a symlinked parent directory (e.g., macOS /tmp -> private/tmp).
	realSubDir := filepath.Join(dir, "real_parent")
	if err := os.MkdirAll(realSubDir, 0o700); err != nil {
		t.Fatalf("mkdir realSubDir: %v", err)
	}
	symSubDir := filepath.Join(dir, "sym_parent")
	if err := os.Symlink(realSubDir, symSubDir); err != nil {
		t.Fatalf("symlink parent dir: %v", err)
	}
	viaSymDir := filepath.Join(symSubDir, "out.json")
	if err := WriteFileAtomic(viaSymDir, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic through symlinked parent dir failed: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(realSubDir, "out.json")); err != nil || string(data) != `{"ok":true}` {
		t.Fatalf("unexpected file written through symlinked parent dir: data=%q err=%v", string(data), err)
	}

	if err := SyncDir(dir); err != nil {
		t.Fatalf("SyncDir: %v", err)
	}
}

func TestFirstNonEmptyAndTruncateUTF8(t *testing.T) {
	if got := FirstNonEmpty("", "   ", "  alpha  ", "beta"); got != "alpha" {
		t.Fatalf("FirstNonEmpty mismatch: got %q", got)
	}
	if got := FirstNonEmpty("", " "); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}

	// Multi-byte UTF-8 truncation must never split a rune.
	s := "привет мир 🚀"
	trunc := TruncateUTF8(s, 7)
	if !utf8.ValidString(trunc) || len(trunc) > 7 || trunc != "при" {
		t.Fatalf("TruncateUTF8 invalid: %q (len=%d)", trunc, len(trunc))
	}
	if got := TruncateUTF8("  hello  ", 0); got != "" {
		t.Fatalf("expected empty for maxBytes=0, got %q", got)
	}
}

func TestFIFOCacheSemanticsAndConcurrency(t *testing.T) {
	c := NewFIFO[string, int](3)
	c.Set("a", 1)
	c.Set("b", 2)
	c.Set("c", 3)
	c.Set("b", 20) // update in place preserves order and does not evict
	if c.Len() != 3 {
		t.Fatalf("expected len 3, got %d", c.Len())
	}
	if v, ok := c.Get("b"); !ok || v != 20 {
		t.Fatalf("expected b=20, got %d %v", v, ok)
	}

	// Evicts oldest ("a").
	c.Set("d", 4)
	if _, ok := c.Get("a"); ok {
		t.Fatalf("expected oldest key 'a' to be evicted")
	}
	if !slices.Equal(c.Keys(), []string{"b", "c", "d"}) {
		t.Fatalf("unexpected FIFO order: %v", c.Keys())
	}

	// Delete middle key.
	if !c.Delete("c") || c.Delete("c") {
		t.Fatalf("Delete return value mismatch")
	}
	if !slices.Equal(c.Keys(), []string{"b", "d"}) {
		t.Fatalf("unexpected keys after delete: %v", c.Keys())
	}

	// Range early termination and re-entrancy safety.
	var seen []string
	c.Range(func(k string, _ int) bool {
		seen = append(seen, k)
		c.Set("e", 5)
		return false
	})
	if !slices.Equal(seen, []string{"b"}) {
		t.Fatalf("expected Range early stop after first key, got %v", seen)
	}

	// Concurrent stress under -race.
	conc := NewFIFO[int, int](32)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				k := id*100 + i
				conc.Set(k, k*2)
				_, _ = conc.Get(k)
				if i%7 == 0 {
					_ = conc.Delete(k - 1)
				}
				_ = conc.Keys()
			}
		}(g)
	}
	wg.Wait()
	if conc.Len() > 32 {
		t.Fatalf("FIFO exceeded capacity: %d", conc.Len())
	}
}

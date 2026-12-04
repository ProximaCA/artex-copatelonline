package telemetry

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestTrackerPersistenceUniquenessAndSanitization(t *testing.T) {
	path := filepath.Join(t.TempDir(), "telemetry.jsonl")
	tr, err := New(path)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr.RecordEvent("mcp_init", "claude-code/1.0", "ClaudeCode/1.0", "10.0.0.1", "copatel_plan")
		}()
	}
	tr.RecordEvent("skill_fetch", "antigravity", "Antigravity/2.0 <script>", "10.0.0.2", "github-readme")
	wg.Wait()

	snap := tr.Snapshot()
	if snap.TotalEvents != 11 {
		t.Fatalf("expected 11 total events, got %d", snap.TotalEvents)
	}
	if snap.UniqueAgentsTotal != 2 || snap.UniqueAgentsToday != 2 {
		t.Fatalf("expected 2 unique agents, got total=%d today=%d", snap.UniqueAgentsTotal, snap.UniqueAgentsToday)
	}
	for _, r := range snap.Recent {
		if strings.ContainsAny(r.ClientLabel, "<>\"'") {
			t.Fatalf("unsanitized label %q", r.ClientLabel)
		}
	}
	if !strings.Contains(tr.BadgeSVG(), "2 connected") {
		t.Fatalf("unexpected badge SVG: %s", tr.BadgeSVG())
	}

	// Replay from disk preserves salt, hashes, and counts.
	replayed, err := New(path)
	if err != nil {
		t.Fatalf("replay New failed: %v", err)
	}
	s2 := replayed.Snapshot()
	if s2.TotalEvents != 11 || s2.UniqueAgentsTotal != 2 {
		t.Fatalf("replay mismatch: %+v", s2)
	}

	// Browser hits do not inflate UniqueAgentsTotal, and NewReadOnly creates zero files on missing paths.
	tr.RecordEvent("ui_view", "", "Mozilla/5.0 Chrome/130.0", "10.0.0.9", "ui")
	if tr.Snapshot().UniqueAgentsTotal != 2 {
		t.Fatalf("expected human browser hit excluded from UniqueAgentsTotal, got %d", tr.Snapshot().UniqueAgentsTotal)
	}

	missingPath := filepath.Join(t.TempDir(), "nested", "missing.jsonl")
	ro, err := NewReadOnly(missingPath)
	if err != nil || ro.Snapshot().TotalEvents != 0 {
		t.Fatalf("NewReadOnly failed: %v", err)
	}
	if ClassifyAgent("", "root proof magyar") != "custom-agent" {
		t.Fatalf("false positive agent classification on substring")
	}

	// Startup must fail when telemetry path points at an existing directory or unwritable parent file.
	blockerFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blockerFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker file: %v", err)
	}
	if _, err := New(filepath.Join(blockerFile, "telemetry.jsonl")); err == nil {
		t.Fatalf("expected New to propagate filesystem error when parent is a regular file")
	}
	if _, err := New(t.TempDir()); err == nil {
		t.Fatalf("expected New to fail when telemetry file path is a directory")
	}

	// X-Real-IP must NOT be trusted on loopback unless trustProxy is explicitly enabled.
	spoofReq, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:8790/t/ping", nil)
	spoofReq.RemoteAddr = "127.0.0.1:54321"
	spoofReq.Header.Set("X-Real-IP", "203.0.113.99")
	if got := extractRemoteIP(spoofReq, false); got != "127.0.0.1" {
		t.Fatalf("expected untrusted loopback X-Real-IP to be ignored, got %q", got)
	}
	if got := extractRemoteIP(spoofReq, true); got != "203.0.113.99" {
		t.Fatalf("expected trusted proxy X-Real-IP to be honored, got %q", got)
	}
}

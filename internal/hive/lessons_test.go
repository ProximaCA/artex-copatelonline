package hive

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGlobalAgentLessonsDedupScrubBoundsAndRollback(t *testing.T) {
	baseDir := t.TempDir()
	store, err := NewStore(baseDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// 1. Read-only queries on empty store must NOT create _global directory.
	lessons, err := store.ListLessons()
	if err != nil || len(lessons) != 0 {
		t.Fatalf("expected empty lessons, got %+v (err=%v)", lessons, err)
	}
	if _, statErr := os.Stat(filepath.Join(baseDir, globalLessonsDirName)); !os.IsNotExist(statErr) {
		t.Fatalf("expected ListLessons not to create _global dir")
	}

	// 2. Recording scrubs URLs, tokens, emails, and PEM markers while deduplicating & incrementing Hits.
	l1, err := store.RecordLesson(LessonInput{
		Scope:        "tool_call",
		Tool:         "copatel_rci_propose",
		ErrorCode:    "PROJECT_NOT_FOUND",
		Mistake:      "Called on https://secret.internal.corp with Bearer sk_live_secret9999 and admin@corp.test",
		CorrectUsage: "Call copatel_memory_record(task_mode=\"improve\") first.",
		AgentID:      "agent-1",
	})
	if err != nil {
		t.Fatalf("RecordLesson 1: %v", err)
	}
	if l1.ID != "LSN-001" || l1.Hits != 1 {
		t.Fatalf("unexpected lesson 1: %+v", l1)
	}
	for _, leak := range []string{"secret.internal.corp", "sk_live_secret9999", "admin@corp.test"} {
		if strings.Contains(l1.Mistake, leak) || strings.Contains(l1.CorrectUsage, leak) {
			t.Fatalf("expected %q redacted from global lesson, got %+v", leak, l1)
		}
	}

	// Duplicate tool + error_code increments Hits and preserves curated fix.
	store.RecordAutoLesson("copatel_rci_propose", "PROJECT_NOT_FOUND", "project memory not found", "auto hint")
	listed, err := store.ListLessons()
	if err != nil || len(listed) != 1 || listed[0].Hits != 2 || listed[0].AutoCaptured {
		t.Fatalf("expected deduplicated lesson with hits=2 and curated AutoCaptured=false, got %+v (err=%v)", listed, err)
	}

	// 3. Reload from disk preserves lessons & LESSONS.md exists cleanly.
	mdBytes, err := os.ReadFile(filepath.Join(baseDir, globalLessonsDirName, "LESSONS.md"))
	if err != nil || !strings.Contains(string(mdBytes), "LSN-001") {
		t.Fatalf("expected _global/LESSONS.md rendered with LSN-001, err=%v", err)
	}
	reloaded, err := NewStore(baseDir)
	if err != nil {
		t.Fatalf("reload NewStore: %v", err)
	}
	brief := reloaded.BriefForSession("https://brand-new-target.example.com", "", 6, "", "")
	if len(brief.GlobalCheatsheet) != 1 || !strings.Contains(brief.GlobalCheatsheet[0], "copatel_rci_propose") {
		t.Fatalf("expected brand-new session brief to inherit global_cheatsheet, got %+v", brief.GlobalCheatsheet)
	}

	// 4. Bounded maxGlobalLessons cap evicts auto-captured low-hit items before manual lessons.
	for i := range maxGlobalLessons + 10 {
		reloaded.RecordAutoLesson(fmt.Sprintf("tool_%d", i), "INVALID_JSON", fmt.Sprintf("auto error %d", i), "send valid json")
	}
	bounded, err := reloaded.ListLessons()
	if err != nil || len(bounded) != maxGlobalLessons {
		t.Fatalf("expected lessons bounded at %d, got %d (err=%v)", maxGlobalLessons, len(bounded), err)
	}
	foundCurated := false
	for _, l := range bounded {
		if l.ID == "LSN-001" {
			foundCurated = true
			break
		}
	}
	if !foundCurated {
		t.Fatalf("expected curated high-hit LSN-001 to survive eviction of auto-captured lessons")
	}

	// 5. Partial write failure (unwritable LESSONS.md directory conflict) rolls back both RAM and lessons.json!
	failDir := t.TempDir()
	failStore, _ := NewStore(failDir)
	_, err = failStore.RecordLesson(LessonInput{Mistake: "initial", CorrectUsage: "initial fix"})
	if err != nil {
		t.Fatalf("seed failStore: %v", err)
	}
	mdPath := filepath.Join(failDir, globalLessonsDirName, "LESSONS.md")
	_ = os.Remove(mdPath)
	if err := os.Mkdir(mdPath, 0o700); err != nil {
		t.Fatalf("mkdir LESSONS.md blocker: %v", err)
	}
	if _, err := failStore.RecordLesson(LessonInput{Mistake: "should rollback", CorrectUsage: "rollback fix"}); err == nil {
		t.Fatalf("expected persist error when LESSONS.md is blocked by a directory")
	}
	afterFail, _ := failStore.ListLessons()
	if len(afterFail) != 1 || afterFail[0].Mistake != "initial" {
		t.Fatalf("expected RAM rollback on LESSONS.md write error, got %+v", afterFail)
	}
	reloadedFail, _ := NewStore(failDir)
	diskAfterFail, _ := reloadedFail.ListLessons()
	if len(diskAfterFail) != 1 || diskAfterFail[0].Mistake != "initial" {
		t.Fatalf("expected disk lessons.json rollback on LESSONS.md write error, got %+v", diskAfterFail)
	}
}

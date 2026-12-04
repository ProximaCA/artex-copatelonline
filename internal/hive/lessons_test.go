package hive

import (
	"encoding/json"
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

func TestLessonIdentifiersAndDiskBoundaryScrubbing(t *testing.T) {
	baseDir := t.TempDir()
	store, err := NewStore(baseDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	l, err := store.RecordLesson(LessonInput{
		Tool:         "secret.internal.corp",
		ErrorCode:    "10.20.30.40",
		AgentID:      "sk_live_secret9999",
		Mistake:      "mistake with identifier leak",
		CorrectUsage: "use canonical tool name",
	})
	if err != nil {
		t.Fatalf("RecordLesson: %v", err)
	}
	if l.Tool != "" || l.ErrorCode != "" || l.AgentID != "" {
		t.Fatalf("expected sensitive identifiers cleared, got tool=%q errCode=%q agentID=%q", l.Tool, l.ErrorCode, l.AgentID)
	}

	// Simulate pre-existing / tampered lessons.json on disk with unredacted tool/error_code/correct_usage.
	tamperedDir := t.TempDir()
	globalDir := filepath.Join(tamperedDir, globalLessonsDirName)
	if err := os.MkdirAll(globalDir, 0o700); err != nil {
		t.Fatalf("mkdir _global: %v", err)
	}
	tampered := []AgentLesson{{
		ID:           "LSN-001",
		Scope:        "tool_call",
		Tool:         "db.internal.corp",
		ErrorCode:    "10.20.30.40",
		Mistake:      "called sk_live_disk9999",
		CorrectUsage: "avoid https://secret.internal.corp/api\nwith Bearer sk_live_disk8888",
		Hits:         3,
	}}
	raw, _ := json.Marshal(tampered)
	if err := os.WriteFile(filepath.Join(globalDir, "lessons.json"), raw, 0o600); err != nil {
		t.Fatalf("write tampered lessons.json: %v", err)
	}
	tStore, err := NewStore(tamperedDir)
	if err != nil {
		t.Fatalf("NewStore tampered: %v", err)
	}
	lines := tStore.TopCheatsheetLines(5)
	if len(lines) != 1 {
		t.Fatalf("expected 1 cheatsheet line, got %+v", lines)
	}
	for _, leak := range []string{"db.internal.corp", "10.20.30.40", "secret.internal.corp", "sk_live_disk8888", "\n"} {
		if strings.Contains(lines[0], leak) {
			t.Fatalf("expected %q scrubbed at TopCheatsheetLines boundary, got %q", leak, lines[0])
		}
	}

	// Seed an eligible RCI² project in tamperedStore and confirm ExportRCIBundle scrubs persisted lessons.
	_, _ = tStore.Record(RecordInput{
		Project:  "rci-lessons-boundary",
		TaskMode: ModeImprove,
		Endpoint: "/internal/hive/lessons.go",
		Severity: "medium",
		Category: "perf_bottleneck",
		Summary:  "verified bottleneck 1",
		Verified: true,
	})
	_, _ = tStore.Record(RecordInput{
		Project:  "rci-lessons-boundary",
		TaskMode: ModeImprove,
		Endpoint: "/internal/hive/rci_bundle.go",
		Severity: "medium",
		Category: "domain_coupling",
		Summary:  "verified coupling 2",
		Verified: true,
	})
	bundle, err := tStore.ExportRCIBundle("", "rci-lessons-boundary")
	if err != nil || !bundle.Eligible {
		t.Fatalf("ExportRCIBundle: err=%v eligible=%v", err, bundle.Eligible)
	}
	for _, leak := range []string{"db.internal.corp", "10.20.30.40", "secret.internal.corp", "sk_live_disk8888"} {
		if strings.Contains(bundle.MarkdownBody, leak) {
			t.Fatalf("expected %q scrubbed from ExportRCIBundle markdown, got:\n%s", leak, bundle.MarkdownBody)
		}
	}
}

func TestRedactSensitiveTextEnvVarsQuotedAuthPathsPEMAndIPv6(t *testing.T) {
	input := strings.Join([]string{
		`env COPATEL_ADMIN_TOKEN=prod_secret_999 COPATEL_ARTEX_TOKEN=my_jwt DB_PASSWORD=hunter2 AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI777`,
		`Authorization: Bearer "my_secret_bearer_token" {"Authorization": "ApiKey my_secret_123"} Bearer 'quoted_tok_456'`,
		`--projects-dir=/Users/alice/client-acme/data file=/home/bob/.ssh/id_rsa open(/etc/shadow) ~/.aws/credentials`,
		`-----BEGIN PGP PRIVATE KEY BLOCK----- Version: GnuPG v2 lQOYBGpgpSecret999 -----END PGP PRIVATE KEY BLOCK-----`,
		`-----BEGIN RSA PRIVATE KEY----- Proc-Type: 4,ENCRYPTED DEK-Info: AES-128-CBC,0123456789ABCDEF MIIEpAIBAAKCAQEAencSecret888`,
		`ipv6 ::abcd:1234 ::10 ::ffff:10.20.30.40 fe80::1%eth0 [fd00::99]:8443 at 14:32:05 with max_tokens=4096`,
	}, " | ")

	got := redactSensitiveText(input, 4096)

	leaks := []string{
		"prod_secret_999", "my_jwt", "hunter2", "wJalrXUtnFEMI777",
		"my_secret_bearer_token", "my_secret_123", "quoted_tok_456",
		"/Users/alice", "client-acme", "/home/bob", "id_rsa", "/etc/shadow", ".aws/credentials",
		"PGP PRIVATE KEY", "lQOYBGpgpSecret999",
		"Proc-Type", "DEK-Info", "MIIEpAIBAAKCAQEAencSecret888",
		"::abcd:1234", "::10", "10.20.30.40", "fe80::1", "fd00::99",
	}
	for _, leak := range leaks {
		if strings.Contains(got, leak) {
			t.Fatalf("expected %q redacted, got:\n%s", leak, got)
		}
	}
	for _, keep := range []string{"14:32:05", "max_tokens=4096"} {
		if !strings.Contains(got, keep) {
			t.Fatalf("expected non-secret %q preserved, got:\n%s", keep, got)
		}
	}
}

func TestRecordLessonPartialUpdatePreservesExistingCuratedFields(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	_, err = store.RecordLesson(LessonInput{
		Tool:         "copatel_rci_propose",
		ErrorCode:    "PROJECT_NOT_FOUND",
		Mistake:      "curated mistake description",
		CorrectUsage: "curated fix guidance",
	})
	if err != nil {
		t.Fatalf("seed RecordLesson: %v", err)
	}

	// Partial update supplying only CorrectUsage must preserve curated Mistake.
	u1, err := store.RecordLesson(LessonInput{
		Tool:         "copatel_rci_propose",
		ErrorCode:    "PROJECT_NOT_FOUND",
		CorrectUsage: "refined fix guidance",
	})
	if err != nil {
		t.Fatalf("partial update 1: %v", err)
	}
	if u1.Mistake != "curated mistake description" || u1.CorrectUsage != "refined fix guidance" || u1.Hits != 2 {
		t.Fatalf("expected Mistake preserved and CorrectUsage updated, got %+v", u1)
	}

	// Partial update supplying only Mistake must preserve refined CorrectUsage.
	u2, err := store.RecordLesson(LessonInput{
		Tool:      "copatel_rci_propose",
		ErrorCode: "PROJECT_NOT_FOUND",
		Mistake:   "refined mistake description",
	})
	if err != nil {
		t.Fatalf("partial update 2: %v", err)
	}
	if u2.Mistake != "refined mistake description" || u2.CorrectUsage != "refined fix guidance" || u2.Hits != 3 {
		t.Fatalf("expected CorrectUsage preserved and Mistake updated, got %+v", u2)
	}
}

func TestInvalidArgumentLessonsDoNotCollideAcrossDistinctMistakes(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	_, err = store.RecordLesson(LessonInput{
		Tool:         "copatel_hive_brainstorm",
		ErrorCode:    "INVALID_ARGUMENT",
		Mistake:      "missing hypothesis on propose",
		CorrectUsage: "Include a non-empty hypothesis when proposing.",
	})
	if err != nil {
		t.Fatalf("record 1: %v", err)
	}
	_, err = store.RecordLesson(LessonInput{
		Tool:         "copatel_hive_brainstorm",
		ErrorCode:    "INVALID_ARGUMENT",
		Mistake:      "missing proposal_id on vote",
		CorrectUsage: "Pass proposal_id when voting.",
	})
	if err != nil {
		t.Fatalf("record 2: %v", err)
	}
	// Repeating the same mistake still deduplicates and increments hits.
	dup, err := store.RecordLesson(LessonInput{
		Tool:         "copatel_hive_brainstorm",
		ErrorCode:    "INVALID_ARGUMENT",
		Mistake:      "missing hypothesis on propose",
		CorrectUsage: "Include a non-empty hypothesis when proposing.",
	})
	if err != nil {
		t.Fatalf("record dup: %v", err)
	}
	lessons, err := store.ListLessons()
	if err != nil || len(lessons) != 2 {
		t.Fatalf("expected 2 distinct INVALID_ARGUMENT lessons, got %d (%+v, err=%v)", len(lessons), lessons, err)
	}
	if dup.Hits != 2 {
		t.Fatalf("expected duplicate mistake to increment hits to 2, got %+v", dup)
	}
}

func TestWriteFileAtomicCleansTempFileOnRenameFailure(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "LESSONS.md")
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatalf("mkdir blocker: %v", err)
	}
	if err := writeFileAtomic(blocker, []byte("hello")); err == nil {
		t.Fatalf("expected writeFileAtomic to fail when target is a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".copatel-tmp-") {
			t.Fatalf("expected temp file cleaned up on rename failure, found %q", e.Name())
		}
	}
}

func TestCanonicalLessonFixHandlesARTEXDispatchFailed(t *testing.T) {
	fix := canonicalLessonFix("copatel_session_start", "ARTEX_DISPATCH_FAILED")
	if !strings.Contains(fix, "fallback_local=true") {
		t.Fatalf("expected canonical ARTEX fallback fix for ARTEX_DISPATCH_FAILED, got %q", fix)
	}
}

func TestSanitizeSingleLineAndMarkdownInlineNeutralizeUnicodeAndHTML(t *testing.T) {
	single := sanitizeSingleLine("line1\u2028line2\u2029line3\u0085\u0080\u009f\u202ebidi\u2066iso\u2069ok", 256)
	if single != "line1 line2 line3 bidiisook" {
		t.Fatalf("unexpected sanitizeSingleLine result: %q", single)
	}
	if strings.ContainsAny(single, "\u2028\u2029\u0085\u0080\u009f\u202e\u2066\u2069") {
		t.Fatalf("expected unicode line separators, C1, and bidi controls removed, got %q", single)
	}

	md := sanitizeMarkdownInline("break **bold** _emph_ [link](x) <!-- comment --> <script> `code` \\<tag>", 256)
	for _, raw := range []string{"**bold**", "_emph_", "[link](x)", "<!--", "<script>", "`code`", "<tag>"} {
		if strings.Contains(md, raw) {
			t.Fatalf("expected markdown/HTML injection %q neutralized, got %q", raw, md)
		}
	}
	if !strings.Contains(md, `\[link\](x)`) || !strings.Contains(md, "&lt;!-- comment --&gt;") || !strings.Contains(md, "&lt;script&gt;") {
		t.Fatalf("expected escaped markdown tokens in %q", md)
	}
}

func TestLoadLessonsEvictsLowestPriorityInsteadOfEarliestCurated(t *testing.T) {
	baseDir := t.TempDir()
	globalDir := filepath.Join(baseDir, globalLessonsDirName)
	if err := os.MkdirAll(globalDir, 0o700); err != nil {
		t.Fatalf("mkdir _global: %v", err)
	}
	diskLessons := make([]AgentLesson, 0, maxGlobalLessons+8)
	diskLessons = append(diskLessons, AgentLesson{
		ID:           "LSN-001",
		Scope:        "workflow",
		Tool:         "copatel_rci_propose",
		Mistake:      "earliest curated lesson",
		CorrectUsage: "must survive cap eviction",
		Hits:         25,
		AutoCaptured: false,
		UpdatedUTC:   "2026-01-01T00:00:00Z",
	})
	for i := range maxGlobalLessons + 7 {
		diskLessons = append(diskLessons, AgentLesson{
			ID:           fmt.Sprintf("LSN-%03d", i+2),
			Scope:        "tool_call",
			Tool:         fmt.Sprintf("auto_tool_%d", i),
			Mistake:      fmt.Sprintf("auto mistake %d", i),
			CorrectUsage: "auto fix",
			Hits:         1,
			AutoCaptured: true,
			UpdatedUTC:   "2026-01-02T00:00:00Z",
		})
	}
	raw, _ := json.Marshal(diskLessons)
	if err := os.WriteFile(filepath.Join(globalDir, "lessons.json"), raw, 0o600); err != nil {
		t.Fatalf("write lessons.json: %v", err)
	}

	store, err := NewStore(baseDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	loaded, err := store.ListLessons()
	if err != nil || len(loaded) != maxGlobalLessons {
		t.Fatalf("expected %d lessons after priority eviction, got %d (err=%v)", maxGlobalLessons, len(loaded), err)
	}
	if loaded[0].ID != "LSN-001" {
		t.Fatalf("expected curated high-hit LSN-001 preserved at top, got first=%+v", loaded[0])
	}
}

func TestListLessonsSanitizesLegacyDiskEntriesAndUnauthorizedHintNoSelfRedact(t *testing.T) {
	baseDir := t.TempDir()
	globalDir := filepath.Join(baseDir, globalLessonsDirName)
	if err := os.MkdirAll(globalDir, 0o700); err != nil {
		t.Fatalf("mkdir _global: %v", err)
	}
	tampered := []AgentLesson{{
		ID:           "LSN-001",
		Scope:        "tool_call",
		Tool:         "https://secret.internal.corp/api",
		ErrorCode:    "UNKNOWN_TOOL",
		Mistake:      "Called with COPATEL_ADMIN_TOKEN=topsecret999 and 10.20.30.40",
		CorrectUsage: "Use sk_live_legacy12345 on https://internal.corp/admin",
		AgentID:      "agent-10.0.0.1",
		Hits:         3,
	}}
	raw, _ := json.Marshal(tampered)
	if err := os.WriteFile(filepath.Join(globalDir, "lessons.json"), raw, 0o600); err != nil {
		t.Fatalf("write legacy lessons.json: %v", err)
	}

	store, err := NewStore(baseDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	listed, err := store.ListLessons()
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListLessons: err=%v listed=%+v", err, listed)
	}
	for _, leak := range []string{"secret.internal.corp", "topsecret999", "10.20.30.40", "sk_live_legacy12345", "internal.corp", "10.0.0.1"} {
		joined := listed[0].Tool + " " + listed[0].Mistake + " " + listed[0].CorrectUsage + " " + listed[0].AgentID
		if strings.Contains(joined, leak) {
			t.Fatalf("expected legacy disk secret %q scrubbed on ListLessons(), got %+v", leak, listed[0])
		}
	}
	if listed[0].Tool != "unknown_tool" {
		t.Fatalf("expected UNKNOWN_TOOL normalized on load, got %q", listed[0].Tool)
	}

	// Verify UNAUTHORIZED canonical auto-lesson does not self-redact its own guidance.
	store.RecordAutoLesson("copatel_project_context", "UNAUTHORIZED", "admin token required", "")
	after, err := store.ListLessons()
	if err != nil {
		t.Fatalf("ListLessons after UNAUTHORIZED: %v", err)
	}
	foundUnauth := false
	for _, l := range after {
		if l.ErrorCode == "UNAUTHORIZED" {
			foundUnauth = true
			if strings.Contains(l.CorrectUsage, "[redacted") || !strings.Contains(l.CorrectUsage, "COPATEL_ADMIN_TOKEN") {
				t.Fatalf("expected clean unredacted UNAUTHORIZED hint, got %q", l.CorrectUsage)
			}
		}
	}
	if !foundUnauth {
		t.Fatalf("expected UNAUTHORIZED auto-captured lesson present")
	}
}

package lessons

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagerDedupScrubBoundsAndRollback(t *testing.T) {
	baseDir := t.TempDir()
	mgr := NewManager(baseDir)

	// Read-only queries on empty manager must NOT create _global directory.
	items, err := mgr.List()
	if err != nil || len(items) != 0 {
		t.Fatalf("expected empty lessons, got %+v (err=%v)", items, err)
	}
	if _, statErr := os.Stat(filepath.Join(baseDir, "_global")); !os.IsNotExist(statErr) {
		t.Fatalf("expected List not to create _global dir")
	}

	// Recording scrubs URLs, tokens, emails while deduplicating & incrementing Hits.
	l1, total, err := mgr.Record(LessonInput{
		Scope:        "tool_call",
		Tool:         "copatel_rci_propose",
		ErrorCode:    "PROJECT_NOT_FOUND",
		Mistake:      "Called on https://secret.internal.corp with Bearer sk_live_secret9999 and admin@corp.test",
		CorrectUsage: `Call copatel_memory_record(task_mode="improve") first.`,
		AgentID:      "agent-1",
	})
	if err != nil || l1.ID != "LSN-001" || l1.Hits != 1 || total != 1 {
		t.Fatalf("unexpected lesson 1: %+v total=%d err=%v", l1, total, err)
	}
	for _, leak := range []string{"secret.internal.corp", "sk_live_secret9999", "admin@corp.test"} {
		if strings.Contains(l1.Mistake, leak) || strings.Contains(l1.CorrectUsage, leak) {
			t.Fatalf("expected %q redacted from lesson, got %+v", leak, l1)
		}
	}

	// Duplicate tool + error_code increments Hits and preserves curated fix.
	_, _ = mgr.RecordAuto("copatel_rci_propose", "PROJECT_NOT_FOUND", "project memory not found", "auto hint")
	listed, err := mgr.List()
	if err != nil || len(listed) != 1 || listed[0].Hits != 2 || listed[0].AutoCaptured {
		t.Fatalf("expected deduplicated lesson with hits=2 and curated AutoCaptured=false, got %+v (err=%v)", listed, err)
	}
	if mdBytes, rErr := os.ReadFile(filepath.Join(baseDir, "_global", "LESSONS.md")); rErr != nil || !strings.Contains(string(mdBytes), "LSN-001") {
		t.Fatalf("expected _global/LESSONS.md rendered with LSN-001, err=%v", rErr)
	}

	// Partial updates preserve curated fields.
	u1, _, err := mgr.Record(LessonInput{Tool: "copatel_rci_propose", ErrorCode: "PROJECT_NOT_FOUND", CorrectUsage: "refined fix guidance"})
	if err != nil || u1.CorrectUsage != "refined fix guidance" || u1.Hits != 3 {
		t.Fatalf("partial update 1 failed: %+v err=%v", u1, err)
	}
	u2, _, err := mgr.Record(LessonInput{Tool: "copatel_rci_propose", ErrorCode: "PROJECT_NOT_FOUND", Mistake: "refined mistake"})
	if err != nil || u2.Mistake != "refined mistake" || u2.CorrectUsage != "refined fix guidance" || u2.Hits != 4 {
		t.Fatalf("partial update 2 failed: %+v err=%v", u2, err)
	}

	// Bounded MaxGlobalLessons cap evicts auto-captured low-hit items before manual lessons.
	reloaded := NewManager(baseDir)
	for i := range MaxGlobalLessons + 10 {
		_, _ = reloaded.RecordAuto(fmt.Sprintf("tool_%d", i), "INVALID_JSON", fmt.Sprintf("auto error %d", i), "send valid json")
	}
	bounded, err := reloaded.List()
	if err != nil || len(bounded) != MaxGlobalLessons {
		t.Fatalf("expected bounded at %d, got %d (err=%v)", MaxGlobalLessons, len(bounded), err)
	}
	foundCurated := false
	for _, l := range bounded {
		if l.ID == "LSN-001" {
			foundCurated = true
			break
		}
	}
	if !foundCurated {
		t.Fatalf("expected curated LSN-001 to survive eviction")
	}

	// Partial write failure rolls back both RAM and lessons.json.
	failDir := t.TempDir()
	failMgr := NewManager(failDir)
	if _, _, err := failMgr.Record(LessonInput{Mistake: "initial", CorrectUsage: "initial fix"}); err != nil {
		t.Fatalf("seed failMgr: %v", err)
	}
	mdPath := filepath.Join(failDir, "_global", "LESSONS.md")
	_ = os.Remove(mdPath)
	_ = os.Mkdir(mdPath, 0o700)
	if _, _, err := failMgr.Record(LessonInput{Mistake: "should rollback", CorrectUsage: "rollback fix"}); err == nil {
		t.Fatalf("expected persist error when LESSONS.md is blocked by a directory")
	}
	afterFail, _ := failMgr.List()
	diskAfterFail, _ := NewManager(failDir).List()
	if len(afterFail) != 1 || afterFail[0].Mistake != "initial" || len(diskAfterFail) != 1 || diskAfterFail[0].Mistake != "initial" {
		t.Fatalf("expected RAM and disk rollback, ram=%+v disk=%+v", afterFail, diskAfterFail)
	}
}

func TestInvalidArgumentDedupRawIDFingerprintingAndV4CanonicalFixes(t *testing.T) {
	mgr := NewManager(t.TempDir())
	_, _, _ = mgr.Record(LessonInput{Tool: "copatel_hive_brainstorm", ErrorCode: "INVALID_ARGUMENT", Mistake: "missing hypothesis on propose", CorrectUsage: "Include hypothesis."})
	_, _, _ = mgr.Record(LessonInput{Tool: "copatel_hive_brainstorm", ErrorCode: "INVALID_ARGUMENT", Mistake: "missing proposal_id on vote", CorrectUsage: "Pass proposal_id."})
	dup, _, err := mgr.Record(LessonInput{Tool: "copatel_hive_brainstorm", ErrorCode: "INVALID_ARGUMENT", Mistake: "missing hypothesis on propose", CorrectUsage: "Include hypothesis."})
	if err != nil || dup.Hits != 2 {
		t.Fatalf("expected duplicate INVALID_ARGUMENT hits=2, got %+v err=%v", dup, err)
	}
	if list, _ := mgr.List(); len(list) != 2 {
		t.Fatalf("expected 2 distinct INVALID_ARGUMENT lessons, got %d", len(list))
	}

	// Raw dynamic IDs in auto-captured mistakes must fingerprint to the same lesson.
	fpMgr := NewManager(t.TempDir())
	_, _ = fpMgr.RecordAuto("copatel_swarm_board", "INVALID_ARGUMENT", `task TASK-001 in exp-abc123 failed for "sess-999"`, "use valid task")
	_, _ = fpMgr.RecordAuto("copatel_swarm_board", "INVALID_ARGUMENT", `task TASK-042 in exp-zzz999 failed for "sess-111"`, "use valid task")
	fpList, _ := fpMgr.List()
	if len(fpList) != 1 || fpList[0].Hits != 2 {
		t.Fatalf("expected raw-ID auto-captured mistakes to deduplicate into 1 lesson with hits=2, got %+v", fpList)
	}

	// Verify v3/v4 canonical fixes & scopes.
	for code, substr := range map[string]string{
		"ARTEX_DISPATCH_FAILED":           "fallback_local=true",
		"MESH_EPOCH_STALE":                "fence_epoch",
		"PROVIDER_HOURLY_BUDGET_EXCEEDED": "cap",
		"EMERGENCY_STOP_ACTIVE":           "emergency_stop",
		"INVALID_POLICY_MODE":             "policy_mode",
		"INVALID_PROJECT_SLUG":            "project",
		"SESSION_NOT_FOUND":               "copatel_session_restore",
	} {
		fix := CanonicalFix("copatel_session_start", code)
		if !strings.Contains(strings.ToLower(fix), strings.ToLower(substr)) {
			t.Fatalf("CanonicalFix(%q) = %q, expected substring %q", code, fix, substr)
		}
	}
	if NormalizeScope("", "PROVIDER_HOURLY_BUDGET_EXCEEDED") != "workflow" || NormalizeScope("", "MESH_AUTH_FAILED") != "auth" || NormalizeScope("", "MESH_SYNC_ERROR") != "network" {
		t.Fatalf("unexpected NormalizeScope mappings for v3/v4 codes")
	}
}

func TestRedactionV4FalsePositivesRelativePathsWordWrapAndDiskSanitization(t *testing.T) {
	// 1. Numeric ranges like "6.6k-7.3k" and relative repo paths like internal/hive/store.go:42 must NOT be redacted!
	engInput := "Improved throughput from 6.6k-7.3k ops/s across internal/hive/store.go:42 and /internal/proof/vault.go and /internal/hive"
	engGot := RedactSensitiveText(engInput, 512)
	for _, keep := range []string{"6.6k-7.3k", "internal/hive/store.go:42", "/internal/proof/vault.go", "/internal/hive"} {
		if !strings.Contains(engGot, keep) {
			t.Fatalf("expected %q preserved, got %q", keep, engGot)
		}
	}
	if IsSensitiveHostname("6.6k-7.3k") || IsSensitiveHostname("1.2.3") {
		t.Fatalf("numeric range falsely flagged as sensitive hostname")
	}
	if !IsSensitiveHostname("api.staging.acme.io") || !IsSensitiveHostname("db.prod.local") {
		t.Fatalf("real sensitive hostnames must still be flagged")
	}

	// 2. Word-boundary truncation must never slice mid-word.
	wrapped := TruncateWordSafe("Split monolithic storage engine into decoupled domain subpackages cleanly", 42)
	if !strings.HasSuffix(wrapped, "...") || strings.Contains(wrapped, "decoupl") || len(wrapped) > 42 {
		t.Fatalf("expected clean word-boundary truncation <= 42 bytes, got %q (len=%d)", wrapped, len(wrapped))
	}

	// 3. Env vars, quoted auth, paths, PEM, IPv6, tokens, crt1/cmn1 still fully redacted.
	secretInput := strings.Join([]string{
		`env COPATEL_ADMIN_TOKEN=prod_secret_999 DB_PASSWORD=hunter2 AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI777`,
		`Authorization: Bearer "my_secret_bearer_token" {"Authorization": "ApiKey my_secret_123"}`,
		`--projects-dir=/Users/alice/client-acme/data open(/etc/shadow) ~/.aws/credentials`,
		`-----BEGIN PGP PRIVATE KEY BLOCK----- lQOYBGpgpSecret999 -----END PGP PRIVATE KEY BLOCK-----`,
		`ipv6 ::abcd:1234 fe80::1%eth0 [fd00::99]:8443 crt1.1796472000.0123456789abcdef0123456789abcdef`,
		`cmn1.worker_01.1765000000.` + strings.Repeat("a", 64) + ` at 14:32:05 max_tokens=4096`,
	}, " | ")
	got := RedactSensitiveText(secretInput, 4096)
	for _, leak := range []string{"prod_secret_999", "hunter2", "wJalrXUtnFEMI777", "my_secret_bearer_token", "/Users/alice", "/etc/shadow", "lQOYBGpgpSecret999", "::abcd:1234", "crt1.", "cmn1."} {
		if strings.Contains(got, leak) {
			t.Fatalf("expected %q redacted, got %q", leak, got)
		}
	}
	for _, keep := range []string{"14:32:05", "max_tokens=4096"} {
		if !strings.Contains(got, keep) {
			t.Fatalf("expected non-secret %q preserved, got %q", keep, got)
		}
	}

	// 4. Unicode/HTML sanitization & WriteFileAtomic temp cleanup.
	single := SanitizeSingleLine("line1\u2028line2\u2029line3\u0085\u0080\u009f\u202ebidi\u2066iso\u2069ok", 256)
	if single != "line1 line2 line3 bidiisook" {
		t.Fatalf("unexpected SanitizeSingleLine: %q", single)
	}
	md := SanitizeMarkdownInline("break **bold** _emph_ [link](x) <!-- c --> <script> `code`", 256)
	if strings.Contains(md, "<script>") || strings.Contains(md, "`code`") {
		t.Fatalf("expected markdown/HTML neutralized, got %q", md)
	}
	blockerDir := t.TempDir()
	blocker := filepath.Join(blockerDir, "LESSONS.md")
	_ = os.Mkdir(blocker, 0o700)
	if err := WriteFileAtomic(blocker, []byte("hello")); err == nil {
		t.Fatalf("expected WriteFileAtomic to fail on dir target")
	}
	entries, _ := os.ReadDir(blockerDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".copatel-tmp-") {
			t.Fatalf("leftover temp file %q", e.Name())
		}
	}

	// 5. Legacy tampered lessons.json on disk is scrubbed on List() & priority-evicted, and UNAUTHORIZED does not self-redact.
	tamperedDir := t.TempDir()
	globalDir := filepath.Join(tamperedDir, "_global")
	_ = os.MkdirAll(globalDir, 0o700)
	diskLessons := make([]AgentLesson, 0, MaxGlobalLessons+4)
	diskLessons = append(diskLessons, AgentLesson{
		ID: "LSN-001", Scope: "tool_call", Tool: "https://secret.internal.corp/api", ErrorCode: "UNKNOWN_TOOL",
		Mistake: "COPATEL_ADMIN_TOKEN=topsecret999 10.20.30.40", CorrectUsage: "avoid sk_live_legacy12345 on https://internal.corp/admin",
		AgentID: "agent-10.0.0.1", Hits: 25, AutoCaptured: false, UpdatedUTC: "2026-01-01T00:00:00Z",
	})
	for i := range MaxGlobalLessons + 3 {
		diskLessons = append(diskLessons, AgentLesson{
			ID: fmt.Sprintf("LSN-%03d", i+2), Scope: "tool_call", Tool: fmt.Sprintf("auto_%d", i),
			Mistake: fmt.Sprintf("m %d", i), CorrectUsage: "fix", Hits: 1, AutoCaptured: true, UpdatedUTC: "2026-01-02T00:00:00Z",
		})
	}
	raw, _ := json.Marshal(diskLessons)
	_ = os.WriteFile(filepath.Join(globalDir, "lessons.json"), raw, 0o600)

	tMgr := NewManager(tamperedDir)
	listed, err := tMgr.List()
	if err != nil || len(listed) != MaxGlobalLessons || listed[0].ID != "LSN-001" || listed[0].Tool != "unknown_tool" {
		t.Fatalf("legacy disk load mismatch: err=%v len=%d first=%+v", err, len(listed), listed[0])
	}
	joined := listed[0].Tool + " " + listed[0].Mistake + " " + listed[0].CorrectUsage + " " + listed[0].AgentID
	for _, leak := range []string{"secret.internal.corp", "topsecret999", "10.20.30.40", "sk_live_legacy12345", "10.0.0.1"} {
		if strings.Contains(joined, leak) {
			t.Fatalf("legacy secret %q leaked: %q", leak, joined)
		}
	}
	_, _ = tMgr.RecordAuto("copatel_project_context", "UNAUTHORIZED", "admin token required", "")
	after, _ := tMgr.List()
	foundUnauth := false
	for _, l := range after {
		if l.ErrorCode == "UNAUTHORIZED" {
			foundUnauth = true
			if strings.Contains(l.CorrectUsage, "[redacted") || !strings.Contains(l.CorrectUsage, "COPATEL_ADMIN_TOKEN") {
				t.Fatalf("UNAUTHORIZED hint self-redacted: %q", l.CorrectUsage)
			}
		}
	}
	if !foundUnauth {
		t.Fatalf("expected UNAUTHORIZED auto-captured lesson present")
	}
}

package hive

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/planner"
)

func TestSessionRestoreLifecycleAcrossColdRestart(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	target := "https://bank-api.example"
	baseNow := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	// Accumulate rich exploration state (routes, medium clues -> chains & leads, Kanban tasks).
	if _, err := store.Record(RecordInput{
		TargetURL: target,
		Endpoint:  "/api/v1/webhooks/dispatch",
		Severity:  "medium",
		Category:  "ssrf_primitive",
		Summary:   "Webhook callback reaches loopback",
		AgentID:   "scout-1",
	}); err != nil {
		t.Fatalf("Record 1: %v", err)
	}
	if _, err := store.Record(RecordInput{
		TargetURL: target,
		Endpoint:  "/api/v1/debug/config",
		Severity:  "medium",
		Category:  "config_leak",
		Summary:   "Cloud metadata host exposed",
		AgentID:   "scout-2",
	}); err != nil {
		t.Fatalf("Record 2: %v", err)
	}
	if _, err := store.SwarmBoardOp(BoardInput{TargetURL: target, Action: "sync"}); err != nil {
		t.Fatalf("board sync: %v", err)
	}

	plan := planner.Compute(planner.PlanRequest{TargetURL: target, BudgetUSD: 50, MaxWorkers: 8}, nil)
	hook1, err := store.UpsertCheckpoint(CheckpointInput{
		ExplorationID:   "exp-26",
		TargetURL:       target,
		SessionID:       "copatel-iter26",
		ActivitySummary: "recorded SSRF + metadata config signals",
		Now:             baseNow,
		SessionState: &SavedSessionState{
			SessionID:     "copatel-iter26",
			Plan:          plan,
			Wave1SpentUSD: 4.25,
			Wave2SpentUSD: 2.10,
			Branches: map[string]SavedBranchState{
				"CHAIN-001": {Turns: 2, Tokens: 6400, Stalled: 0, Hypotheses: []string{"SSRF -> IMDS -> IAM"}},
			},
		},
	})
	if err != nil {
		t.Fatalf("UpsertCheckpoint 1: %v", err)
	}
	if !strings.HasPrefix(hook1.RestoreToken, "crt1.") || hook1.ExplorationID != "exp-26" || hook1.Iteration != 1 {
		t.Fatalf("unexpected hook1: %+v", hook1)
	}

	// Deterministic check: second useful activity within the same 24h window yields the EXACT same restore_token.
	hook2, err := store.UpsertCheckpoint(CheckpointInput{
		ExplorationID:   "exp-26",
		TargetURL:       target,
		SessionID:       "copatel-iter26",
		ActivitySummary: "synced Kanban tasks",
		Now:             baseNow.Add(15 * time.Minute),
	})
	if err != nil {
		t.Fatalf("UpsertCheckpoint 2: %v", err)
	}
	if hook2.RestoreToken != hook1.RestoreToken {
		t.Fatalf("expected deterministic restore_token inside same window: got %q want %q", hook2.RestoreToken, hook1.RestoreToken)
	}

	// Simulate full process restart / worker timeout by opening a brand-new Store on the same directory.
	restarted, err := NewStore(dir)
	if err != nil {
		t.Fatalf("restarted NewStore: %v", err)
	}

	// Restore using ONLY {exploration_id, restore_token} (no target_url or project needed!).
	restored, err := restarted.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-26",
		RestoreToken:  hook1.RestoreToken,
		NewSessionID:  "copatel-iter27",
		Now:           baseNow.Add(3 * time.Hour),
	})
	if err != nil {
		t.Fatalf("VerifyAndRestoreCheckpoint after restart: %v", err)
	}
	if !restored.Restored || restored.Iteration != 2 || restored.ResumedFromSessionID != "copatel-iter26" {
		t.Fatalf("unexpected restore lineage: %+v", restored)
	}
	if len(restored.WarmContext.KnownRoutes) < 2 || len(restored.WarmContext.Findings) < 2 || len(restored.WarmContext.ChainCandidates) < 1 || len(restored.WarmContext.KanbanTasks) < 2 {
		t.Fatalf("warm context incomplete: routes=%d findings=%d chains=%d tasks=%d",
			len(restored.WarmContext.KnownRoutes), len(restored.WarmContext.Findings),
			len(restored.WarmContext.ChainCandidates), len(restored.WarmContext.KanbanTasks))
	}
	if restored.Checkpoint.SessionState == nil || restored.Checkpoint.SessionState.Wave1SpentUSD != 4.25 || len(restored.Checkpoint.SessionState.Branches) != 1 {
		t.Fatalf("saved session state not preserved across restart: %+v", restored.Checkpoint.SessionState)
	}
	if restored.Savings.EstimatedSavedRewarmToks <= 0 || restored.Savings.EstimatedSavedBudgetPct <= 0 {
		t.Fatalf("expected positive context savings estimate, got %+v", restored.Savings)
	}
}

func TestSessionRestoreSecurityAndExpiration(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	baseNow := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	hookA, err := store.UpsertCheckpoint(CheckpointInput{
		ExplorationID: "exp-alpha",
		TargetURL:     "https://alpha.example",
		TTL:           2 * time.Hour,
		Now:           baseNow,
	})
	if err != nil {
		t.Fatalf("UpsertCheckpoint alpha: %v", err)
	}
	_, err = store.UpsertCheckpoint(CheckpointInput{
		ExplorationID: "exp-beta",
		TargetURL:     "https://beta.example",
		TTL:           2 * time.Hour,
		Now:           baseNow,
	})
	if err != nil {
		t.Fatalf("UpsertCheckpoint beta: %v", err)
	}

	// Cross-exploration replay must fail with ErrInvalidRestoreToken.
	if _, err := store.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-beta",
		RestoreToken:  hookA.RestoreToken,
		Now:           baseNow.Add(10 * time.Minute),
	}); !errors.Is(err, ErrInvalidRestoreToken) {
		t.Fatalf("expected ErrInvalidRestoreToken on cross-exploration replay, got %v", err)
	}

	// Tampered MAC must fail with ErrInvalidRestoreToken.
	tampered := hookA.RestoreToken[:len(hookA.RestoreToken)-2] + "ff"
	if tampered == hookA.RestoreToken {
		tampered = hookA.RestoreToken[:len(hookA.RestoreToken)-2] + "00"
	}
	if _, err := store.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-alpha",
		RestoreToken:  tampered,
		Now:           baseNow.Add(10 * time.Minute),
	}); !errors.Is(err, ErrInvalidRestoreToken) {
		t.Fatalf("expected ErrInvalidRestoreToken on tampered token, got %v", err)
	}

	// Forged expired token must STILL fail as ErrInvalidRestoreToken (HMAC checked before expiry).
	if _, err := store.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-alpha",
		RestoreToken:  "crt1.1700000000.0123456789abcdef0123456789abcdef",
		Now:           baseNow.Add(10 * time.Minute),
	}); !errors.Is(err, ErrInvalidRestoreToken) {
		t.Fatalf("expected ErrInvalidRestoreToken on forged expired token, got %v", err)
	}

	// Legitimate token past TTL must fail with ErrRestoreTokenExpired.
	if _, err := store.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-alpha",
		RestoreToken:  hookA.RestoreToken,
		Now:           baseNow.Add(3 * time.Hour),
	}); !errors.Is(err, ErrRestoreTokenExpired) {
		t.Fatalf("expected ErrRestoreTokenExpired past TTL, got %v", err)
	}

	// Verify restore_token is scrubbed by redactSensitiveText so it never leaks into _global/LESSONS.md or board chat.
	scrubbed := redactSensitiveText("Use restore_token "+hookA.RestoreToken+" to resume", 256)
	if strings.Contains(scrubbed, hookA.RestoreToken) || !strings.Contains(scrubbed, "[redacted-secret]") {
		t.Fatalf("restore_token not scrubbed by redactSensitiveText: %q", scrubbed)
	}

	// Read-only verify on an empty directory must create zero files/directories.
	emptyDir := t.TempDir()
	emptyStore, _ := NewStore(emptyDir)
	if _, err := emptyStore.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-missing",
		RestoreToken:  hookA.RestoreToken,
		Now:           baseNow,
	}); !errors.Is(err, ErrExplorationNotFound) {
		t.Fatalf("expected ErrExplorationNotFound, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(emptyDir, "_global")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("read-only VerifyAndRestoreCheckpoint must not create _global directory")
	}
}

func TestTokenPrefixRedactionPunctuationAndRestoreTokens(t *testing.T) {
	cases := []struct {
		name  string
		token string
	}{
		{"openai_trailing_dash", "sk-12345-"},
		{"vault_trailing_dash", "hvs.abc-"},
		{"google_trailing_dash", "AIza123456789-"},
		{"slack_trailing_dash", "xoxb-1234-"},
		{"jwt_trailing_dash", "eyJaaaaa.bbbbb-"},
		{"stripe_trailing_punct", "sk_live_secret!"},
		{"restore_token_crt1", "crt1.1796472000.0123456789abcdef0123456789abcdef"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := "leaked " + tc.token + " value"
			got := redactSensitiveText(in, 256)
			if strings.Contains(got, tc.token) || !strings.Contains(got, "[redacted-secret]") {
				t.Fatalf("token %q was not fully redacted: got %q", tc.token, got)
			}
			if tc.name == "stripe_trailing_punct" && strings.Contains(got, "!") {
				t.Fatalf("trailing punctuation leaked from %q: got %q", tc.token, got)
			}
		})
	}
}

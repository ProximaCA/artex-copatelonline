package hive

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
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

func TestSessionRestoreMultiProjectScopingAndCorruptIsolation(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	baseNow := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	// Two distinct projects share the exact same exploration_id ("exp-shared").
	hookA, err := store.UpsertCheckpoint(CheckpointInput{
		ExplorationID: "exp-shared",
		TargetURL:     "https://alpha.example",
		SessionID:     "sess-alpha",
		Now:           baseNow,
	})
	if err != nil {
		t.Fatalf("UpsertCheckpoint alpha: %v", err)
	}
	hookB, err := store.UpsertCheckpoint(CheckpointInput{
		ExplorationID: "exp-shared",
		TargetURL:     "https://beta.example",
		SessionID:     "sess-beta",
		Now:           baseNow.Add(5 * time.Minute), // newer LastActivityUTC than alpha
	})
	if err != nil {
		t.Fatalf("UpsertCheckpoint beta: %v", err)
	}

	// 1. Strict scoping: explicit target_url/project for gamma (no checkpoint) MUST NEVER fall through to alpha/beta.
	if _, err := store.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-shared",
		RestoreToken:  hookA.RestoreToken,
		TargetURL:     "https://gamma.example",
		Now:           baseNow.Add(10 * time.Minute),
	}); !errors.Is(err, ErrExplorationNotFound) {
		t.Fatalf("expected ErrExplorationNotFound for scoped gamma target, got %v", err)
	}
	if _, err := store.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-shared",
		RestoreToken:  hookA.RestoreToken,
		Project:       "gamma-only",
		Now:           baseNow.Add(10 * time.Minute),
	}); !errors.Is(err, ErrExplorationNotFound) {
		t.Fatalf("expected ErrExplorationNotFound for scoped gamma project, got %v", err)
	}
	// Explicit beta scope with alpha's token must fail HMAC (not fall through to alpha).
	if _, err := store.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-shared",
		RestoreToken:  hookA.RestoreToken,
		TargetURL:     "https://beta.example",
		Now:           baseNow.Add(10 * time.Minute),
	}); !errors.Is(err, ErrInvalidRestoreToken) {
		t.Fatalf("expected ErrInvalidRestoreToken for beta scope with alpha token, got %v", err)
	}

	// 2. Unscoped restore after restart when ONLY beta is pre-cached in RAM and alpha lives on disk:
	// alpha's valid token must still verify across RAM + disk candidates!
	restarted, err := NewStore(dir)
	if err != nil {
		t.Fatalf("restarted NewStore: %v", err)
	}
	// Warm ONLY beta into restarted's RAM cache first.
	resB, err := restarted.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-shared",
		RestoreToken:  hookB.RestoreToken,
		TargetURL:     "https://beta.example",
		Now:           baseNow.Add(15 * time.Minute),
	})
	if err != nil || resB.TargetURL != "https://beta.example" {
		t.Fatalf("beta scoped restore failed: res=%+v err=%v", resB, err)
	}
	// Now restore alpha UNSCOPED (beta is already in RAM and newer; disk scan must still find alpha).
	resA, err := restarted.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-shared",
		RestoreToken:  hookA.RestoreToken,
		Now:           baseNow.Add(16 * time.Minute),
	})
	if err != nil || resA.TargetURL != "https://alpha.example" || resA.ResumedFromSessionID != "sess-alpha" {
		t.Fatalf("alpha unscoped restore across RAM+disk failed: res=%+v err=%v", resA, err)
	}

	// 3. Corrupt checkpoint JSON in an unrelated project ("corrupt-proj") must NOT DoS unscoped restore of alpha/beta.
	corruptDir := filepath.Join(dir, "aaa-corrupt-proj", checkpointsDirName)
	if err := os.MkdirAll(corruptDir, 0o700); err != nil {
		t.Fatalf("mkdir corruptDir: %v", err)
	}
	corruptFile := filepath.Join(corruptDir, checkpointFileName("exp-shared"))
	if err := os.WriteFile(corruptFile, []byte("{not-valid-json"), 0o600); err != nil {
		t.Fatalf("write corrupt checkpoint: %v", err)
	}
	restarted2, err := NewStore(dir)
	if err != nil {
		t.Fatalf("restarted2 NewStore: %v", err)
	}
	resA2, err := restarted2.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-shared",
		RestoreToken:  hookA.RestoreToken,
		Now:           baseNow.Add(20 * time.Minute),
	})
	if err != nil || resA2.TargetURL != "https://alpha.example" {
		t.Fatalf("unscoped restore should isolate unrelated corrupt checkpoint: res=%+v err=%v", resA2, err)
	}
}

func TestSessionRestoreSanitizationAndTTLUpperClamp(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	baseNow := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	target := "https://sanitize.example"
	slug := SlugifyTarget(target, "")

	hook, err := store.UpsertCheckpoint(CheckpointInput{
		ExplorationID: "exp-san",
		TargetURL:     target,
		Now:           baseNow,
	})
	if err != nil {
		t.Fatalf("UpsertCheckpoint: %v", err)
	}

	// Craft a hostile checkpoint on disk with inflated expires_unix, 1e305 plan floats, negative caps,
	// bogus layers, secret-bearing branch key, and 30 hypotheses.
	hyps := make([]string, 30)
	for i := range hyps {
		hyps[i] = fmt.Sprintf("hyp-%02d", i)
	}
	hostile := map[string]any{
		"exploration_id":    "exp-san",
		"project_slug":      slug,
		"target_url":        target,
		"iteration":         2,
		"issued_utc":        baseNow.Format(time.RFC3339),
		"expires_unix":      int64(99999999999999),
		"expires_utc":       "9999-12-31T23:59:59Z",
		"last_activity_utc": baseNow.Format(time.RFC3339),
		"session_state": map[string]any{
			"session_id":      "sess-1",
			"wave1_spent_usd": 1e305,
			"wave2_spent_usd": -50.0,
			"plan": map[string]any{
				"regime":                  "bogus",
				"total_budget_usd":        1e305,
				"token_budget":            int64(9_000_000_000_000_000),
				"recommended_workers":     999,
				"max_workers_cap":         -5,
				"wave1_share":             9.5,
				"wave1_cap_usd":           -100.0,
				"wave2_reserve_usd":       1e305,
				"wave1_max_item_cost_usd": -2.0,
				"parallel_wave2_workers":  -3,
				"marginal_ev_floor_usd":   -500.0,
				"active_layers":           []string{"BOGUS_LAYER", "L2_BACKEND"},
				"enable_chains":           true,
				"early_stop_ev":           true,
				"routine_model":           "openai/gpt-5.4-mini",
				"flagship_model":          "claude-haiku-3.5",
				"routine_blended_per_m":   1e305,
				"flagship_blended_per_m":  -1.0,
				"blended_swarm_per_m":     1e305,
			},
			"branches": map[string]any{
				"branch\nwith-sk-1234567890-" + strings.Repeat("x", 120): map[string]any{
					"turns":      -4,
					"tokens":     int64(-99),
					"stalled":    -2,
					"tripped":    true,
					"hypotheses": hyps,
				},
			},
		},
	}
	rawHostile, err := json.Marshal(hostile)
	if err != nil {
		t.Fatalf("marshal hostile: %v", err)
	}
	cpPath := filepath.Join(dir, slug, checkpointsDirName, checkpointFileName("exp-san"))
	if err := os.WriteFile(cpPath, rawHostile, 0o600); err != nil {
		t.Fatalf("write hostile checkpoint: %v", err)
	}

	restarted, err := NewStore(dir)
	if err != nil {
		t.Fatalf("restarted NewStore: %v", err)
	}
	restoreNow := baseNow.Add(10 * time.Minute)
	res, err := restarted.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-san",
		RestoreToken:  hook.RestoreToken,
		Now:           restoreNow,
	})
	if err != nil {
		t.Fatalf("VerifyAndRestoreCheckpoint: %v", err)
	}

	// 1. Upper-bound clamp on ExpiresUnix and redaction compatibility of re-signed token.
	maxExp := restoreNow.Add(maxRestoreTTL).Unix()
	if res.Checkpoint.ExpiresUnix > maxExp {
		t.Fatalf("ExpiresUnix=%d exceeded maxRestoreTTL bound %d", res.Checkpoint.ExpiresUnix, maxExp)
	}
	scrubbed := redactSensitiveText("tok "+res.Hook.RestoreToken, 256)
	if strings.Contains(scrubbed, res.Hook.RestoreToken) {
		t.Fatalf("clamped restore_token failed redaction: %q", scrubbed)
	}

	// 2. Plan floats/caps/layers/models sanitized and JSON-serializable without +Inf overflow.
	st := res.Checkpoint.SessionState
	if st == nil {
		t.Fatalf("expected non-nil SessionState")
	}
	if st.Plan.TotalBudgetUSD != maxSavedBudgetUSD || st.Plan.Wave1CapUSD != 0 || st.Plan.Wave2ReserveUSD != maxSavedBudgetUSD {
		t.Fatalf("plan budgets not clamped: %+v", st.Plan)
	}
	if st.Plan.Wave1Share != 1.0 || st.Plan.Wave1MaxItemCostUSD != 0 || st.Plan.MarginalEVFloorUSD != 0 {
		t.Fatalf("plan gates not clamped: %+v", st.Plan)
	}
	if st.Plan.TokenBudget != maxSavedTokenBudget || st.Plan.RecommendedWorkers != maxSavedWorkers || st.Plan.MaxWorkersCap != 0 || st.Plan.ParallelWave2Workers != 0 {
		t.Fatalf("plan counters not clamped: %+v", st.Plan)
	}
	if st.Plan.Regime != planner.RegimeAbundance || len(st.Plan.ActiveLayers) != 1 || st.Plan.ActiveLayers[0] != planner.LayerBackend {
		t.Fatalf("plan regime/layers not normalized: regime=%q layers=%v", st.Plan.Regime, st.Plan.ActiveLayers)
	}
	if st.Plan.RoutineModel != "openai/gpt-5.4-mini" || st.Plan.FlagshipModel != "claude-haiku-3.5" {
		t.Fatalf("valid model names mangled: routine=%q flagship=%q", st.Plan.RoutineModel, st.Plan.FlagshipModel)
	}
	if st.Wave1SpentUSD != maxSavedBudgetUSD || st.Wave2SpentUSD != 0 {
		t.Fatalf("spend not clamped: w1=%v w2=%v", st.Wave1SpentUSD, st.Wave2SpentUSD)
	}
	if _, err := json.Marshal(res); err != nil {
		t.Fatalf("json.Marshal(res) failed after sanitization: %v", err)
	}

	// 3. Branch keys sanitized/capped and Hypotheses capped to 16.
	if len(st.Branches) != 1 {
		t.Fatalf("expected 1 sanitized branch, got %d", len(st.Branches))
	}
	for k, b := range st.Branches {
		if len(k) > 96 || strings.Contains(k, "\n") || strings.Contains(k, "sk-1234567890-") {
			t.Fatalf("branch key not sanitized/capped: %q", k)
		}
		if b.Turns != 0 || b.Tokens != 0 || b.Stalled != 0 || !b.Tripped {
			t.Fatalf("branch counters not clamped: %+v", b)
		}
		if len(b.Hypotheses) != maxSavedBranchHyps || b.Hypotheses[0] != "hyp-14" || b.Hypotheses[15] != "hyp-29" {
			t.Fatalf("hypotheses not capped to last 16: len=%d first=%v", len(b.Hypotheses), b.Hypotheses)
		}
	}

	// 4. Write-side sanitization in pure in-memory store rejects/clamps NaN/+Inf cleanly.
	memStore, _ := NewStore("")
	memHook, err := memStore.UpsertCheckpoint(CheckpointInput{
		ExplorationID: "exp-nan",
		TargetURL:     target,
		Now:           baseNow,
		SessionState: &SavedSessionState{
			Wave1SpentUSD: math.NaN(),
			Wave2SpentUSD: math.Inf(1),
			Plan: planner.SwarmPlan{
				TotalBudgetUSD: math.Inf(1),
				Wave1CapUSD:    math.NaN(),
				Wave1Share:     math.Inf(-1),
			},
		},
	})
	if err != nil {
		t.Fatalf("memStore UpsertCheckpoint: %v", err)
	}
	memRes, err := memStore.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-nan",
		RestoreToken:  memHook.RestoreToken,
		Now:           baseNow.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("memStore VerifyAndRestoreCheckpoint: %v", err)
	}
	if _, err := json.Marshal(memRes); err != nil {
		t.Fatalf("json.Marshal(memRes) failed after write sanitization: %v", err)
	}
}

func TestRestoreKeyCacheBoundRollbackPruneAndDeterministicClock(t *testing.T) {
	baseNow := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	// 1. WR-01: restoreKeys FIFO cache bounded at maxCachedProjects (512) in memory-only store.
	memStore, err := NewStore("")
	if err != nil {
		t.Fatalf("NewStore memory: %v", err)
	}
	for i := range maxCachedProjects + 25 {
		if _, err := memStore.UpsertCheckpoint(CheckpointInput{
			ExplorationID: fmt.Sprintf("exp-%d", i),
			Project:       fmt.Sprintf("proj-%d", i),
			Now:           baseNow,
		}); err != nil {
			t.Fatalf("UpsertCheckpoint %d: %v", i, err)
		}
	}
	if len(memStore.restoreKeys) != maxCachedProjects || len(memStore.restoreKeyOrder) != maxCachedProjects {
		t.Fatalf("expected restoreKeys bounded at %d, got map=%d order=%d", maxCachedProjects, len(memStore.restoreKeys), len(memStore.restoreKeyOrder))
	}

	// 2. WR-07 (part 1): UpsertCheckpoint rolls back newly created restore.key & RAM key on persist failure.
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore disk: %v", err)
	}
	failSlug := SlugifyTarget("", "rollback-proj")
	failExp := "exp-rollback"
	cpDir := filepath.Join(dir, failSlug, checkpointsDirName)
	// Place a directory at the target checkpoint filename so writeFileAtomic rename fails deterministically.
	if err := os.MkdirAll(filepath.Join(cpDir, checkpointFileName(failExp)), 0o700); err != nil {
		t.Fatalf("mkdir blocker: %v", err)
	}
	// Seed RAM cache so loadCheckpointReadOnlyLocked succeeds while persistCheckpointLocked fails after restore.key creation.
	cacheKey := checkpointCacheKey(failSlug, failExp)
	store.checkpoints[cacheKey] = &ExplorationCheckpoint{ExplorationID: failExp, ProjectSlug: failSlug, Iteration: 1}
	store.checkpointOrder = append(store.checkpointOrder, cacheKey)
	if _, err := store.UpsertCheckpoint(CheckpointInput{
		ExplorationID: failExp,
		Project:       failSlug,
		Now:           baseNow,
	}); !errors.Is(err, ErrCheckpointStorage) {
		t.Fatalf("expected ErrCheckpointStorage when target path is a dir, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(cpDir, restoreKeyFileName)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected newly created restore.key to be rolled back on persist failure, statErr=%v", statErr)
	}
	if _, exists := store.restoreKeys[failSlug]; exists {
		t.Fatalf("expected restoreKeys[%q] to be rolled back from RAM on persist failure", failSlug)
	}

	// Also verify rollbackRestoreKeyLocked cleans up freshly created projDir + cpDir + restore.key.
	freshSlug := SlugifyTarget("", "fresh-rollback")
	store.mu.Lock()
	_, prov, provErr := store.provisionRestoreKeyLocked(freshSlug)
	if provErr != nil {
		store.mu.Unlock()
		t.Fatalf("provisionRestoreKeyLocked: %v", provErr)
	}
	store.rollbackRestoreKeyLocked(freshSlug, prov)
	store.mu.Unlock()
	if _, statErr := os.Stat(filepath.Join(dir, freshSlug)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected freshly created project dir to be removed on rollback, statErr=%v", statErr)
	}
	if _, exists := store.restoreKeys[freshSlug]; exists {
		t.Fatalf("expected restoreKeys[%q] removed on rollback", freshSlug)
	}

	// 3. WR-07 (part 2): pruneProjectCheckpointsLocked evicts pruned explorations from RAM cache too.
	pruneDir := t.TempDir()
	pruneStore, err := NewStore(pruneDir)
	if err != nil {
		t.Fatalf("NewStore prune: %v", err)
	}
	pruneTarget := "https://prune.example"
	pruneSlug := SlugifyTarget(pruneTarget, "")
	pruneCPDir := filepath.Join(pruneDir, pruneSlug, checkpointsDirName)
	var firstHook RestoreHook
	for i := range maxCheckpointsPerProject + 2 {
		expID := fmt.Sprintf("exp-%03d", i)
		h, err := pruneStore.UpsertCheckpoint(CheckpointInput{
			ExplorationID: expID,
			TargetURL:     pruneTarget,
			Now:           baseNow.Add(time.Duration(i) * time.Minute),
		})
		if err != nil {
			t.Fatalf("upsert %s: %v", expID, err)
		}
		if i == 0 {
			firstHook = h
		}
		// Set deterministic mtime so exp-000 and exp-001 are strictly oldest without time.Sleep.
		mt := baseNow.Add(time.Duration(i) * time.Minute)
		_ = os.Chtimes(filepath.Join(pruneCPDir, checkpointFileName(expID)), mt, mt)
	}
	// exp-000 must be evicted from BOTH disk and RAM immediately (no store restart).
	if _, err := pruneStore.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-000",
		RestoreToken:  firstHook.RestoreToken,
		TargetURL:     pruneTarget,
		Now:           baseNow.Add(time.Hour),
	}); !errors.Is(err, ErrExplorationNotFound) {
		t.Fatalf("expected pruned exp-000 to be evicted from RAM and return ErrExplorationNotFound, got %v", err)
	}

	// 4. IN-03: buildWarmContextReadOnlyLocked uses deterministic in.Now for Kanban task lease expiry.
	clockDir := t.TempDir()
	clockStore, err := NewStore(clockDir)
	if err != nil {
		t.Fatalf("NewStore clock: %v", err)
	}
	clockTarget := "https://clock.example"
	if _, err := clockStore.SwarmBoardOp(BoardInput{
		TargetURL: clockTarget,
		Action:    "add",
		Title:     "Investigate SSRF chain",
		Priority:  "P0",
		Role:      RoleAlchemist,
	}); err != nil {
		t.Fatalf("board add: %v", err)
	}
	if _, err := clockStore.SwarmBoardOp(BoardInput{
		TargetURL:    clockTarget,
		Action:       "claim",
		AgentID:      "worker-1",
		Role:         RoleAlchemist,
		LeaseMinutes: 10,
	}); err != nil {
		t.Fatalf("board claim: %v", err)
	}
	// Rewrite task LeaseUntilUTC deterministically to baseNow + 10m so we never depend on wall clock.
	clockSlug := SlugifyTarget(clockTarget, "")
	clockStore.mu.Lock()
	b := clockStore.boards[clockSlug]
	b.Tasks[0].LeaseUntilUTC = baseNow.Add(10 * time.Minute).Format(time.RFC3339)
	clockStore.mu.Unlock()

	clockHook, err := clockStore.UpsertCheckpoint(CheckpointInput{
		ExplorationID: "exp-clock",
		TargetURL:     clockTarget,
		Now:           baseNow,
	})
	if err != nil {
		t.Fatalf("clock UpsertCheckpoint: %v", err)
	}
	// At baseNow + 5m, lease is still active -> task should NOT be in TopUnclaimedTasks.
	resActive, err := clockStore.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-clock",
		RestoreToken:  clockHook.RestoreToken,
		Now:           baseNow.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("restore while lease active: %v", err)
	}
	if len(resActive.Brief.TopUnclaimedTasks) != 0 {
		t.Fatalf("expected 0 unclaimed tasks while lease active at deterministic now+5m, got %v", resActive.Brief.TopUnclaimedTasks)
	}
	// At baseNow + 15m, lease is expired -> task SHOULD appear in TopUnclaimedTasks.
	resExpired, err := clockStore.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: "exp-clock",
		RestoreToken:  resActive.Hook.RestoreToken,
		Now:           baseNow.Add(15 * time.Minute),
	})
	if err != nil {
		t.Fatalf("restore after lease expiry: %v", err)
	}
	if len(resExpired.Brief.TopUnclaimedTasks) != 1 {
		t.Fatalf("expected 1 unclaimed task after deterministic lease expiry at now+15m, got %v", resExpired.Brief.TopUnclaimedTasks)
	}
}

func TestSwarmBoardAutoSyncAndAtomicClaims(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	target := "https://kanban-target.example"

	// Record two signals that synthesize leads + a chain.
	if _, err := store.Record(RecordInput{
		TargetURL: target,
		Endpoint:  "/api/v1/webhooks/test",
		Severity:  "medium",
		Category:  "ssrf_primitive",
		Summary:   "Server-side fetch allows internal loopback URLs",
		AgentID:   "scout-1",
	}); err != nil {
		t.Fatalf("Record 1: %v", err)
	}
	if _, err := store.Record(RecordInput{
		TargetURL: target,
		Endpoint:  "/api/v1/debug/config",
		Severity:  "medium",
		Category:  "config_leak",
		Summary:   "Metadata service configuration exposed",
		AgentID:   "scout-2",
	}); err != nil {
		t.Fatalf("Record 2: %v", err)
	}

	// Read-only status before any board write must not create board.json.
	pre, err := store.SwarmBoardStatus(target, "")
	if err != nil {
		t.Fatalf("SwarmBoardStatus: %v", err)
	}
	if len(pre.Tasks) != 0 {
		t.Fatalf("expected 0 tasks before sync, got %d", len(pre.Tasks))
	}
	boardPath := filepath.Join(dir, SlugifyTarget(target, ""), "board.json")
	if _, statErr := os.Stat(boardPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("read-only status must not create board.json")
	}

	// Sync pulls CHAIN-* (P0) and LEAD-* (P1) onto the 3-column taskbar.
	synced, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "sync",
	})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if synced.SyncedTasks < 2 {
		t.Fatalf("expected >= 2 synced tasks from chain+leads, got %d", synced.SyncedTasks)
	}
	if synced.Board.Stats.TodoCount != synced.SyncedTasks {
		t.Fatalf("expected todo=%d, got %d", synced.SyncedTasks, synced.Board.Stats.TodoCount)
	}

	// 12 concurrent agents race to claim tasks without task_id -> zero collisions!
	const workers = 12
	var wg sync.WaitGroup
	claimedCh := make(chan string, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, claimErr := store.SwarmBoardOp(BoardInput{
				TargetURL: target,
				Action:    "claim",
				AgentID:   "bee-" + string(rune('a'+idx)),
				Role:      RoleForager,
			})
			if claimErr == nil && res.Task != nil {
				claimedCh <- res.Task.ID
			}
		}(i)
	}
	wg.Wait()
	close(claimedCh)

	seen := make(map[string]int)
	for id := range claimedCh {
		seen[id]++
		if seen[id] > 1 {
			t.Fatalf("atomic claim violation: task %s claimed %d times concurrently", id, seen[id])
		}
	}
	if len(seen) != synced.SyncedTasks {
		t.Fatalf("expected all %d tasks claimed uniquely, got %d", synced.SyncedTasks, len(seen))
	}

	// Explicit claim by a second agent on an already-claimed task must return ErrTaskAlreadyClaimed.
	firstTaskID := synced.Board.Tasks[0].ID
	_, conflictErr := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "claim",
		TaskID:    firstTaskID,
		AgentID:   "late-intruder",
	})
	if !errors.Is(conflictErr, ErrTaskAlreadyClaimed) {
		t.Fatalf("expected ErrTaskAlreadyClaimed, got %v", conflictErr)
	}
	var ce *TaskClaimConflictError
	if !errors.As(conflictErr, &ce) || ce.OwnerAgentID == "" {
		t.Fatalf("expected TaskClaimConflictError with OwnerAgentID, got %T", conflictErr)
	}
}

func TestSwarmBoardHandoffCompleteAndScrubbing(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	target := "https://handoff.example"

	added, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "add",
		Title:     "Validate IDOR chain on /api/v2/invoices",
		Priority:  "P0",
		Role:      RoleAlchemist,
		AgentID:   "alch-1",
	})
	if err != nil || added.Task == nil {
		t.Fatalf("add failed: %v", err)
	}
	taskID := added.Task.ID

	// Handoff transfers ownership and scrubs secrets from relay message.
	handed, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "handoff",
		TaskID:    taskID,
		AgentID:   "alch-1",
		ToAgent:   "guard-1",
		Role:      RoleAlchemist,
		Message:   "Found Bearer sk-secret1234567890abcdef on /api/v2/invoices — verify diff proof",
	})
	if err != nil {
		t.Fatalf("handoff: %v", err)
	}
	if handed.Task == nil || handed.Task.OwnerAgentID != "guard-1" || handed.Task.Column != "in_progress" {
		t.Fatalf("handoff did not transfer ownership cleanly: %+v", handed.Task)
	}
	if handed.Message == nil || strings.Contains(handed.Message.Body, "sk-secret1234567890abcdef") {
		t.Fatalf("handoff message failed secret scrubbing: %+v", handed.Message)
	}

	// Complete records tokens/cost/duration and awards P0 XP.
	done, err := store.SwarmBoardOp(BoardInput{
		TargetURL:   target,
		Action:      "complete",
		TaskID:      taskID,
		AgentID:     "guard-1",
		Role:        RoleGuard,
		Resolution:  "verified",
		TokensUsed:  1840,
		CostUSD:     0.12,
		DurationSec: 42.5,
		EVUSD:       4500,
		Message:     "Deterministic 403->200 differential proof verified!",
	})
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if done.Task.Column != "done" || done.XPAwarded < xpTaskCompletedP0 {
		t.Fatalf("unexpected complete result: task=%+v xp=%d", done.Task, done.XPAwarded)
	}
	if done.Board.Stats.DoneCount != 1 || done.Board.Stats.TotalTokens != 1840 {
		t.Fatalf("unexpected board stats: %+v", done.Board.Stats)
	}

	// Verify reload from disk preserves board state.
	reloaded, err := NewStore(dir)
	if err != nil {
		t.Fatalf("reload NewStore: %v", err)
	}
	status, err := reloaded.SwarmBoardStatus(target, "")
	if err != nil {
		t.Fatalf("reloaded status: %v", err)
	}
	if len(status.Tasks) != 1 || status.Tasks[0].Column != "done" || len(status.Messages) != 2 {
		t.Fatalf("reloaded board mismatch: tasks=%d msgs=%d", len(status.Tasks), len(status.Messages))
	}
}

func TestSwarmBoardExpiredLeaseReclaim(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	target := "https://lease.example"
	addRes, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "add",
		Title:     "Test expired lease takeover",
		Priority:  "P1",
	})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if _, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "claim",
		TaskID:    addRes.Task.ID,
		AgentID:   "crashed-bee",
	}); err != nil {
		t.Fatalf("claim: %v", err)
	}

	// Simulate lease expiration cleanly without time.Sleep.
	slug := SlugifyTarget(target, "")
	store.mu.Lock()
	store.boards[slug].Tasks[0].LeaseUntilUTC = time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339)
	store.mu.Unlock()

	reclaimed, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "claim",
		TaskID:    addRes.Task.ID,
		AgentID:   "rescue-bee",
	})
	if err != nil {
		t.Fatalf("expected expired lease to be reclaimable, got %v", err)
	}
	if reclaimed.Task == nil || reclaimed.Task.OwnerAgentID != "rescue-bee" {
		t.Fatalf("expected rescue-bee to own reclaimed task, got %+v", reclaimed.Task)
	}
}

func TestSwarmBoardOwnershipDoneGuardsAndBlockProfileSafety(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	target := "https://lock-guard.example"

	add1, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "add",
		Title:     "Verify IDOR on /api/v1/users",
		Priority:  "P0",
		Role:      RoleAlchemist,
	})
	if err != nil || add1.Task == nil {
		t.Fatalf("add1: %v", err)
	}
	add2, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "add",
		Title:     "Verify IDOR on /api/v2/orders",
		Priority:  "P1",
		Role:      RoleForager,
	})
	if err != nil || add2.Task == nil {
		t.Fatalf("add2: %v", err)
	}
	// IN-01: distinct relative API routes must not collide on dedup and must remain readable.
	if add1.Task.ID == add2.Task.ID || !strings.Contains(add1.Task.Title, "/api/v1/users") || !strings.Contains(add2.Task.Title, "/api/v2/orders") {
		t.Fatalf("expected two distinct tasks preserving relative routes, got %+v and %+v", add1.Task, add2.Task)
	}
	// IN-01: secrets, URLs, and host paths must still be scrubbed on board text.
	scrubAdd, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "add",
		Title:     "Check /etc/passwd and Bearer sk_live_abcdef1234567890 on https://secret.internal/x",
		Priority:  "P2",
	})
	if err != nil || scrubAdd.Task == nil {
		t.Fatalf("scrubAdd: %v", err)
	}
	for _, leak := range []string{"/etc/passwd", "sk_live_abcdef1234567890", "secret.internal"} {
		if strings.Contains(scrubAdd.Task.Title, leak) {
			t.Fatalf("expected %q scrubbed from board title, got %q", leak, scrubAdd.Task.Title)
		}
	}

	// Owner claims task 1 with >180 lease_minutes (IN-02: clamped to 180m, not 15m).
	claimed, err := store.SwarmBoardOp(BoardInput{
		TargetURL:    target,
		Action:       "claim",
		TaskID:       add1.Task.ID,
		AgentID:      "owner-1",
		Role:         RoleAlchemist,
		LeaseMinutes: 240,
	})
	if err != nil || claimed.Task == nil {
		t.Fatalf("claim: %v", err)
	}
	claimedAt, _ := time.Parse(time.RFC3339, claimed.Task.ClaimedUTC)
	leaseAt, _ := time.Parse(time.RFC3339, claimed.Task.LeaseUntilUTC)
	if leaseAt.Sub(claimedAt) < 175*time.Minute || leaseAt.Sub(claimedAt) > 181*time.Minute {
		t.Fatalf("expected lease_minutes=240 clamped to ~180m, got %v", leaseAt.Sub(claimedAt))
	}
	// Negative lease_minutes rejected.
	if _, err := store.SwarmBoardOp(BoardInput{
		TargetURL:    target,
		Action:       "claim",
		TaskID:       add2.Task.ID,
		AgentID:      "owner-2",
		LeaseMinutes: -5,
	}); err == nil {
		t.Fatalf("expected error on negative lease_minutes")
	}

	// Global profile CurrentTaskTitle must still redact per-target relative routes.
	pqOwner, err := store.AgentProfileQuery("owner-1")
	if err != nil || pqOwner.Agent == nil {
		t.Fatalf("AgentProfileQuery owner-1: %v", err)
	}
	if strings.Contains(pqOwner.Agent.CurrentTaskTitle, "/api/v1/users") {
		t.Fatalf("expected _global profile CurrentTaskTitle to redact relative route, got %q", pqOwner.Agent.CurrentTaskTitle)
	}

	// CR-01 / CR-02 / WR-01: non-owner and empty agent_id must be rejected on handoff, complete, release, block.
	for _, intruder := range []string{"intruder-9", "", "Bearer sk_live_redacted_to_empty"} {
		for _, tc := range []BoardInput{
			{TargetURL: target, Action: "handoff", TaskID: add1.Task.ID, AgentID: intruder, ToAgent: "hijacker", Message: "stealing lease"},
			{TargetURL: target, Action: "complete", TaskID: add1.Task.ID, AgentID: intruder},
			{TargetURL: target, Action: "release", TaskID: add1.Task.ID, AgentID: intruder},
			{TargetURL: target, Action: "block", TaskID: add1.Task.ID, AgentID: intruder, BlockedReason: "hijack block"},
		} {
			if _, opErr := store.SwarmBoardOp(tc); !errors.Is(opErr, ErrTaskAlreadyClaimed) {
				t.Fatalf("action=%s agent=%q: expected ErrTaskAlreadyClaimed, got %v", tc.Action, intruder, opErr)
			}
		}
	}

	// WR-01: non-owner blocking an unclaimed todo task must not corrupt its own CurrentTaskID or Status.
	if _, err := store.SwarmBoardOp(BoardInput{
		TargetURL:     target,
		Action:        "block",
		TaskID:        add2.Task.ID,
		AgentID:       "owner-1",
		BlockedReason: "needs credentials",
	}); err != nil {
		t.Fatalf("block unclaimed todo: %v", err)
	}
	pqAfterBlock, err := store.AgentProfileQuery("owner-1")
	if err != nil || pqAfterBlock.Agent == nil {
		t.Fatalf("AgentProfileQuery after block: %v", err)
	}
	if pqAfterBlock.Agent.CurrentTaskID != add1.Task.ID || pqAfterBlock.Agent.Status != "working" {
		t.Fatalf("blocking unowned todo corrupted owner-1 profile: task=%q status=%q", pqAfterBlock.Agent.CurrentTaskID, pqAfterBlock.Agent.Status)
	}

	// WR-06: owner handoff clears from-agent CurrentTaskID/idle and assigns to-agent CurrentTaskID/working.
	if _, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "handoff",
		TaskID:    add1.Task.ID,
		AgentID:   "owner-1",
		ToAgent:   "guard-2",
		Message:   "ready for differential proof",
	}); err != nil {
		t.Fatalf("owner handoff: %v", err)
	}
	pqFrom, _ := store.AgentProfileQuery("owner-1")
	pqTo, _ := store.AgentProfileQuery("guard-2")
	if pqFrom.Agent == nil || pqFrom.Agent.CurrentTaskID != "" || pqFrom.Agent.Status != "idle" {
		t.Fatalf("expected owner-1 idle with cleared task after handoff, got %+v", pqFrom.Agent)
	}
	if pqTo.Agent == nil || pqTo.Agent.CurrentTaskID != add1.Task.ID || pqTo.Agent.Status != "working" {
		t.Fatalf("expected guard-2 working on %s after handoff, got %+v", add1.Task.ID, pqTo.Agent)
	}

	// guard-2 completes task 1 -> subsequent handoff/complete/release/block must fail (no reopening or duplicate XP).
	if _, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "complete",
		TaskID:    add1.Task.ID,
		AgentID:   "guard-2",
	}); err != nil {
		t.Fatalf("complete by guard-2: %v", err)
	}
	for _, tc := range []BoardInput{
		{TargetURL: target, Action: "handoff", TaskID: add1.Task.ID, AgentID: "guard-2", ToAgent: "owner-1", Message: "reopen"},
		{TargetURL: target, Action: "complete", TaskID: add1.Task.ID, AgentID: "guard-2", TokensUsed: 500},
		{TargetURL: target, Action: "release", TaskID: add1.Task.ID, AgentID: "guard-2"},
		{TargetURL: target, Action: "block", TaskID: add1.Task.ID, AgentID: "guard-2", BlockedReason: "reblock"},
	} {
		if _, opErr := store.SwarmBoardOp(tc); opErr == nil || !strings.Contains(opErr.Error(), "already completed") {
			t.Fatalf("done task action=%s: expected already completed error, got %v", tc.Action, opErr)
		}
	}
}

func TestSwarmBoardFloatOverflowSyncStorageErrorAndRollbacks(t *testing.T) {
	// CR-03: huge finite floats (>= 1e306) must clamp cleanly without +Inf JSON bricking in-memory or disk stores.
	for _, mode := range []string{"memory", "disk"} {
		baseDir := ""
		if mode == "disk" {
			baseDir = t.TempDir()
		}
		store, err := NewStore(baseDir)
		if err != nil {
			t.Fatalf("NewStore(%s): %v", mode, err)
		}
		addRes, err := store.SwarmBoardOp(BoardInput{
			TargetURL: "https://float-test.example",
			Action:    "add",
			Title:     "Float clamp check",
		})
		if err != nil {
			t.Fatalf("add(%s): %v", mode, err)
		}
		doneRes, err := store.SwarmBoardOp(BoardInput{
			TargetURL:   "https://float-test.example",
			Action:      "complete",
			TaskID:      addRes.Task.ID,
			AgentID:     "bee-1",
			CostUSD:     1e306,
			DurationSec: 1e306,
			EVUSD:       1e306,
		})
		if err != nil {
			t.Fatalf("complete(%s) with 1e306 failed: %v", mode, err)
		}
		if math.IsInf(doneRes.Task.CostUSD, 0) || math.IsInf(doneRes.Board.Stats.TotalCostUSD, 0) {
			t.Fatalf("mode=%s produced Inf metrics: %+v", mode, doneRes.Board.Stats)
		}
		ov, err := store.SwarmOverview("")
		if err != nil {
			t.Fatalf("SwarmOverview(%s): %v", mode, err)
		}
		if _, mErr := json.Marshal(ov); mErr != nil {
			t.Fatalf("json.Marshal SwarmOverview(%s) failed after 1e306 input: %v", mode, mErr)
		}
	}

	// CR-04: corrupt memory.json during sync wraps ErrBoardStorage and never leaks host path.
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	slug := SlugifyTarget("", "corrupt-mem")
	projDir := filepath.Join(dir, slug)
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "memory.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt memory.json: %v", err)
	}
	_, syncErr := store.SwarmBoardOp(BoardInput{Project: "corrupt-mem", Action: "sync"})
	if !errors.Is(syncErr, ErrBoardStorage) {
		t.Fatalf("expected ErrBoardStorage on corrupt memory.json sync, got %v", syncErr)
	}
	if strings.Contains(syncErr.Error(), dir) {
		t.Fatalf("sync error leaked host path %q: %v", dir, syncErr)
	}

	// WR-02: failed claim after auto-sync rolls back cleanly (zero RAM or disk mutation).
	dir2 := t.TempDir()
	store2, err := NewStore(dir2)
	if err != nil {
		t.Fatalf("NewStore dir2: %v", err)
	}
	if _, err := store2.Record(RecordInput{
		TargetURL: "https://rollback-claim.example",
		Endpoint:  "/api/v1/items",
		Severity:  "medium",
		Category:  "idor_read",
		Summary:   "Candidate IDOR on items",
	}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	_, claimErr := store2.SwarmBoardOp(BoardInput{
		TargetURL: "https://rollback-claim.example",
		Action:    "claim",
		TaskID:    "TASK-999",
		AgentID:   "bee-1",
	})
	if !errors.Is(claimErr, ErrTaskNotFound) {
		t.Fatalf("expected ErrTaskNotFound, got %v", claimErr)
	}
	rollSlug := SlugifyTarget("https://rollback-claim.example", "")
	if _, statErr := os.Stat(filepath.Join(dir2, rollSlug, "board.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed claim must not persist board.json")
	}
	st2, err := store2.SwarmBoardStatus("https://rollback-claim.example", "")
	if err != nil || len(st2.Tasks) != 0 {
		t.Fatalf("failed claim must roll back RAM tasks, got %d (err=%v)", len(st2.Tasks), err)
	}

	// WR-03: persistBoardLocked removes newly created empty directory on marshal failure.
	dir3 := t.TempDir()
	store3, err := NewStore(dir3)
	if err != nil {
		t.Fatalf("NewStore dir3: %v", err)
	}
	badBoard := emptySwarmBoard("orphan-check", "")
	badBoard.Tasks = []SwarmTask{{ID: "TASK-001", CostUSD: math.NaN()}}
	store3.mu.Lock()
	pErr := store3.persistBoardLocked(&badBoard)
	store3.mu.Unlock()
	if !errors.Is(pErr, ErrBoardStorage) {
		t.Fatalf("expected ErrBoardStorage on NaN marshal, got %v", pErr)
	}
	if _, statErr := os.Stat(filepath.Join(dir3, "orphan-check")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("persistBoardLocked must remove newly created orphan dir on error")
	}

	// WR-04: SwarmBoardOp must report XPAwarded=0 when _global/agents.json fails to persist.
	dir4 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir4, "_global"), []byte("not-a-dir"), 0o600); err != nil {
		t.Fatalf("write _global file: %v", err)
	}
	store4, err := NewStore(dir4)
	if err != nil {
		t.Fatalf("NewStore dir4: %v", err)
	}
	a4, err := store4.SwarmBoardOp(BoardInput{Project: "xp-fail", Action: "add", Title: "Check XP error handling"})
	if err != nil {
		t.Fatalf("add4: %v", err)
	}
	c4, err := store4.SwarmBoardOp(BoardInput{Project: "xp-fail", Action: "claim", TaskID: a4.Task.ID, AgentID: "bee-1"})
	if err != nil {
		t.Fatalf("claim4: %v", err)
	}
	if c4.XPAwarded != 0 {
		t.Fatalf("expected XPAwarded=0 when RecordAgentActivity fails, got %d", c4.XPAwarded)
	}
}

func TestSwarmBoardDiskSanitizationAndReclaimClearsPrevOwner(t *testing.T) {
	// WR-05: disk-load sanitization strips URL creds/query, invalid timestamps, and negative metrics.
	dir := t.TempDir()
	slug := SlugifyTarget("", "san-board")
	projDir := filepath.Join(dir, slug)
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dirtyJSON := `{
		"project_slug": "san-board",
		"target_url": "https://user:secretpass@api.example/v1?api_key=leak#frag",
		"updated_utc": "sk_live_not_a_timestamp",
		"tasks": [{
			"id": "TASK-001",
			"title": "Done task",
			"column": "done",
			"priority": "P1",
			"role": "guard",
			"blocked": true,
			"blocked_reason": "stale",
			"tokens_used": -500,
			"cost_usd": -12.5,
			"duration_sec": -3.2,
			"created_utc": "sk_live_secret_ts",
			"lease_until_utc": "2026-01-01T00:00:00Z"
		}]
	}`
	if err := os.WriteFile(filepath.Join(projDir, "board.json"), []byte(dirtyJSON), 0o600); err != nil {
		t.Fatalf("write board.json: %v", err)
	}
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	board, err := store.SwarmBoardStatus("", "san-board")
	if err != nil {
		t.Fatalf("SwarmBoardStatus: %v", err)
	}
	if board.TargetURL != "https://api.example/v1" {
		t.Fatalf("expected stripped TargetURL https://api.example/v1, got %q", board.TargetURL)
	}
	if board.UpdatedUTC != "" || len(board.Tasks) != 1 {
		t.Fatalf("unexpected board after sanitize: updated=%q tasks=%d", board.UpdatedUTC, len(board.Tasks))
	}
	tk := board.Tasks[0]
	if tk.TokensUsed != 0 || tk.CostUSD != 0 || tk.DurationSec != 0 || tk.CreatedUTC != "" || tk.Blocked || tk.LeaseUntilUTC != "" {
		t.Fatalf("unsanitized loaded task: %+v", tk)
	}

	// WR-06: expired lease reclaim clears crashed owner's CurrentTaskID without bumping its LastSeenUTC.
	memStore, _ := NewStore("")
	addRes, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "add", Title: "Recover stalled chain"})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if _, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "claim", TaskID: addRes.Task.ID, AgentID: "crashed-bee"}); err != nil {
		t.Fatalf("claim: %v", err)
	}
	oldSeen := time.Now().UTC().Add(-45 * time.Minute).Format(time.RFC3339)
	reclaimSlug := SlugifyTarget("", "reclaim-proj")
	memStore.mu.Lock()
	memStore.boards[reclaimSlug].Tasks[0].LeaseUntilUTC = time.Now().UTC().Add(-5 * time.Minute).Format(time.RFC3339)
	cb := memStore.fleet.Agents["crashed-bee"]
	cb.LastSeenUTC = oldSeen
	memStore.fleet.Agents["crashed-bee"] = cb
	memStore.mu.Unlock()

	ovBefore, err := memStore.SwarmOverview("reclaim-proj")
	if err != nil {
		t.Fatalf("SwarmOverview before reclaim: %v", err)
	}
	if ovBefore.Operator.ActiveAgents != 0 {
		t.Fatalf("expected crashed-bee (>15m stale) to be inactive, got ActiveAgents=%d", ovBefore.Operator.ActiveAgents)
	}
	if len(ovBefore.Agents) != 1 || ovBefore.Agents[0].Status != "idle" {
		t.Fatalf("expected stale crashed-bee displayed as idle, got %+v", ovBefore.Agents)
	}

	if _, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "claim", TaskID: addRes.Task.ID, AgentID: "rescue-bee"}); err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	pqCrashed, _ := memStore.AgentProfileQuery("crashed-bee")
	if pqCrashed.Agent == nil || pqCrashed.Agent.CurrentTaskID != "" || pqCrashed.Agent.LastSeenUTC != oldSeen {
		t.Fatalf("expected crashed-bee task cleared and LastSeenUTC preserved (%s), got %+v", oldSeen, pqCrashed.Agent)
	}
	ovAfter, _ := memStore.SwarmOverview("reclaim-proj")
	if ovAfter.Operator.ActiveAgents != 1 {
		t.Fatalf("expected only rescue-bee active after reclaim, got ActiveAgents=%d", ovAfter.Operator.ActiveAgents)
	}

	// Pass-2 WR-01: handoff or release of an unowned todo task must NOT clobber caller's own active task.
	ownTask, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "add", Title: "Caller own active task"})
	if err != nil {
		t.Fatalf("add ownTask: %v", err)
	}
	unownedTask, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "add", Title: "Unowned todo task"})
	if err != nil {
		t.Fatalf("add unownedTask: %v", err)
	}
	if _, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "claim", TaskID: ownTask.Task.ID, AgentID: "lead-bee"}); err != nil {
		t.Fatalf("claim ownTask: %v", err)
	}
	if _, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "handoff", TaskID: unownedTask.Task.ID, AgentID: "lead-bee", ToAgent: "helper-bee", Message: "Please pick up unowned task"}); err != nil {
		t.Fatalf("handoff unownedTask: %v", err)
	}
	pqLead, _ := memStore.AgentProfileQuery("lead-bee")
	if pqLead.Agent == nil || pqLead.Agent.CurrentTaskID != ownTask.Task.ID || pqLead.Agent.Status != "working" {
		t.Fatalf("handoff of unowned task clobbered caller active task: %+v", pqLead.Agent)
	}
	unowned2, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "add", Title: "Another unowned todo"})
	if err != nil {
		t.Fatalf("add unowned2: %v", err)
	}
	if _, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "release", TaskID: unowned2.Task.ID, AgentID: "lead-bee"}); err != nil {
		t.Fatalf("release unowned2: %v", err)
	}
	pqLead2, _ := memStore.AgentProfileQuery("lead-bee")
	if pqLead2.Agent == nil || pqLead2.Agent.CurrentTaskID != ownTask.Task.ID || pqLead2.Agent.Status != "working" {
		t.Fatalf("release of unowned task clobbered caller active task: %+v", pqLead2.Agent)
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

func TestBanditSnapshotCheckpointRoundtrip(t *testing.T) {
	dir := t.TempDir()
	store1, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	baseNow := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)
	eng := bandit.NewEngine(bandit.Config{
		Mode:           bandit.PolicyThompsonWhittle,
		TotalBudgetUSD: 40.0,
		GammaForget:    0.97,
		Seed:           42,
		SeedStream:     99,
	})
	hotKey := bandit.ArmKey{Layer: bandit.LayerBackend, Method: bandit.MethodLogicChain, AssetTier: bandit.TierCritical}
	eng.Observe(hotKey, true, 0.45, 39.55, 79)
	eng.Observe(hotKey, true, 0.50, 39.05, 78)
	eng.Observe(bandit.ArmKey{Layer: bandit.LayerWeb, Method: bandit.MethodKnownSig, AssetTier: bandit.TierLow}, false, 0.05, 39.00, 77)
	origSnap := eng.ExportSnapshot()

	hook, err := store1.UpsertCheckpoint(CheckpointInput{
		ExplorationID:  "exp-bandit-warm",
		TargetURL:      "https://payments.example.com",
		SessionID:      "sess-v3-1",
		SessionState:   &SavedSessionState{SessionID: "sess-v3-1", Plan: planner.SwarmPlan{TotalBudgetUSD: 40, Wave1CapUSD: 12, Wave2ReserveUSD: 28}},
		BanditSnapshot: &origSnap,
		Now:            baseNow,
	})
	if err != nil {
		t.Fatalf("UpsertCheckpoint: %v", err)
	}
	// Mutating caller's slice after upsert must not corrupt stored snapshot (deep copy).
	origAlpha := origSnap.Arms[0].Alpha
	origSnap.Arms[0].Alpha = 999999.0

	// Cold restart with fresh Store instance reading from disk.
	store2, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore restart: %v", err)
	}
	restored, err := store2.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: hook.ExplorationID,
		RestoreToken:  hook.RestoreToken,
		NewSessionID:  "sess-v3-2",
		Now:           baseNow.Add(15 * time.Minute),
	})
	if err != nil {
		t.Fatalf("VerifyAndRestoreCheckpoint: %v", err)
	}
	got := restored.Checkpoint.BanditSnapshot
	if got == nil || restored.Checkpoint.SessionState == nil || restored.Checkpoint.SessionState.BanditSnapshot == nil {
		t.Fatalf("expected BanditSnapshot restored on both checkpoint and session_state, got cp=%+v", restored.Checkpoint)
	}
	if got.Mode != origSnap.Mode || got.TotalPulls != origSnap.TotalPulls || math.Abs(got.ShadowPrice-origSnap.ShadowPrice) > 1e-9 ||
		math.Abs(got.RemainingBudgetUSD-origSnap.RemainingBudgetUSD) > 1e-9 || got.Seed != 42 || got.SeedStream != 99 {
		t.Fatalf("bandit snapshot mismatch after restart: got=%+v orig=%+v", got, origSnap)
	}
	if math.Abs(got.Arms[0].Alpha-origAlpha) > 1e-9 {
		t.Fatalf("expected deep-copied arm alpha %.6f unaffected by caller mutation, got %.6f", origAlpha, got.Arms[0].Alpha)
	}
	rehydrated := bandit.NewEngine(bandit.Config{Mode: got.Mode, TotalBudgetUSD: got.TotalBudgetUSD})
	if err := rehydrated.RestoreSnapshot(*got); err != nil {
		t.Fatalf("rehydrated RestoreSnapshot: %v", err)
	}
	if rehydrated.TotalPulls() != 3 || math.Abs(rehydrated.ShadowPrice()-origSnap.ShadowPrice) > 1e-9 {
		t.Fatalf("rehydrated engine state mismatch: pulls=%d lambda=%f", rehydrated.TotalPulls(), rehydrated.ShadowPrice())
	}

	// PersistRestoredSessionState without BanditSnapshot (v2.9 caller) preserves existing posteriors.
	if err := store2.PersistRestoredSessionState(restored.ProjectSlug, restored.ExplorationID, "sess-v3-2", SavedSessionState{
		SessionID:     "sess-v3-2",
		Plan:          planner.SwarmPlan{TotalBudgetUSD: 40, Wave1CapUSD: 12, Wave2ReserveUSD: 28},
		Wave1SpentUSD: 2.5,
	}); err != nil {
		t.Fatalf("PersistRestoredSessionState: %v", err)
	}
	store3, _ := NewStore(dir)
	afterPersist, err := store3.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: restored.Hook.ExplorationID,
		RestoreToken:  restored.Hook.RestoreToken,
		NewSessionID:  "sess-v3-3",
		Now:           baseNow.Add(30 * time.Minute),
	})
	if err != nil || afterPersist.Checkpoint.BanditSnapshot == nil || afterPersist.Checkpoint.BanditSnapshot.TotalPulls != 3 {
		t.Fatalf("expected BanditSnapshot preserved across v2.9 PersistRestoredSessionState, err=%v snap=%+v", err, afterPersist.Checkpoint.BanditSnapshot)
	}

	// Backward compatibility: v2.9 checkpoint without bandit_snapshot loads cleanly with nil BanditSnapshot.
	v29Hook, err := store3.UpsertCheckpoint(CheckpointInput{
		ExplorationID: "exp-v29-legacy",
		TargetURL:     "https://legacy.example.com",
		SessionID:     "sess-v29",
		Now:           baseNow,
	})
	if err != nil {
		t.Fatalf("v29 UpsertCheckpoint: %v", err)
	}
	v29Res, err := store3.VerifyAndRestoreCheckpoint(RestoreInput{
		ExplorationID: v29Hook.ExplorationID,
		RestoreToken:  v29Hook.RestoreToken,
		Now:           baseNow.Add(5 * time.Minute),
	})
	if err != nil || v29Res.Checkpoint.BanditSnapshot != nil {
		t.Fatalf("expected v2.9 checkpoint restore with nil BanditSnapshot, err=%v snap=%+v", err, v29Res.Checkpoint.BanditSnapshot)
	}
}

func TestPerProjectProofVaultIsolationAndReadOnlyExport(t *testing.T) {
	baseDir := t.TempDir()
	store, err := NewStore(baseDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// 1. Read-only calls on nonexistent project create ZERO directories or _global/ side effects.
	emptyBundle, err := store.ExportProofBundle("nonexistent-proj", false)
	if err != nil || len(emptyBundle.Receipts) != 0 {
		t.Fatalf("ExportProofBundle missing: err=%v len=%d", err, len(emptyBundle.Receipts))
	}
	emptyReceipts, err := store.ListProofReceipts("nonexistent-proj")
	if err != nil || len(emptyReceipts) != 0 {
		t.Fatalf("ListProofReceipts missing: err=%v len=%d", err, len(emptyReceipts))
	}
	if entries, _ := os.ReadDir(baseDir); len(entries) != 0 {
		t.Fatalf("expected 0 dirs after read-only proof queries, got %d", len(entries))
	}

	// 2. Path traversal and reserved slugs fail closed across all three methods.
	for _, bad := range []string{"", "   ", "_global", "_GLOBAL", "../escape", "foo/bar", `foo\bar`, ".", "..", "bad slug", "a\x00b"} {
		if _, err := store.OpenProofVault(bad); !errors.Is(err, ErrInvalidProjectSlug) {
			t.Fatalf("OpenProofVault(%q) expected ErrInvalidProjectSlug, got %v", bad, err)
		}
		if _, err := store.ExportProofBundle(bad, false); !errors.Is(err, ErrInvalidProjectSlug) {
			t.Fatalf("ExportProofBundle(%q) expected ErrInvalidProjectSlug, got %v", bad, err)
		}
		if _, err := store.ListProofReceipts(bad); !errors.Is(err, ErrInvalidProjectSlug) {
			t.Fatalf("ListProofReceipts(%q) expected ErrInvalidProjectSlug, got %v", bad, err)
		}
	}
	if entries, _ := os.ReadDir(baseDir); len(entries) != 0 {
		t.Fatalf("expected 0 dirs after rejected slugs, got %d", len(entries))
	}

	// 3. Per-project cryptographic isolation inside <baseDir>/<slug>/proofs/ (zero _global/).
	slugA := SlugifyTarget("https://alpha.example.com", "")
	slugB := SlugifyTarget("https://beta.example.com", "")
	vaultA, err := store.OpenProofVault(slugA)
	if err != nil {
		t.Fatalf("OpenProofVault(A): %v", err)
	}
	vaultB, err := store.OpenProofVault(slugB)
	if err != nil {
		t.Fatalf("OpenProofVault(B): %v", err)
	}
	if entries, _ := os.ReadDir(baseDir); len(entries) != 0 {
		t.Fatalf("expected OpenProofVault alone to create 0 dirs, got %d", len(entries))
	}

	appendSample := func(v *proof.Vault, host, secret string, ts time.Time) {
		t.Helper()
		_, aerr := v.Append(proof.AppendInput{
			Evidence: proof.EvidenceInput{
				TargetURL:    "https://" + host + "/api/v1/admin/keys",
				Layer:        bandit.LayerBackend,
				Method:       bandit.MethodConfigEnum,
				HTTPMethod:   "GET",
				StatusCode:   200,
				RequestRaw:   "GET /api/v1/admin/keys HTTP/1.1\r\nHost: " + host + "\r\nAuthorization: Bearer " + secret + "\r\n\r\n",
				ResponseBody: `{"role":"admin","token":"` + secret + `"}`,
				ResponseHeaders: map[string]string{
					"Content-Type": "application/json",
					"Set-Cookie":   "sid=" + secret,
				},
			},
			Verdict: proof.VerdictInput{
				Accepted:          true,
				ResolvedAssetTier: bandit.TierCritical,
				CalibratedLossUSD: 250000,
				ExpectedValueUSD:  180000,
				GoodhartRatio:     1.0,
				SignalsMatched:    []string{"admin_claim"},
			},
			Timestamp: ts,
		})
		if aerr != nil {
			t.Fatalf("vault.Append(%s): %v", host, aerr)
		}
	}
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	appendSample(vaultA, "alpha.example.com", "alpha-super-secret-jwt-99", t0)
	appendSample(vaultB, "beta.example.com", "beta-other-secret-88", t0.Add(time.Second))

	if vaultA.PublicKeyHex() == "" || vaultB.PublicKeyHex() == "" || vaultA.PublicKeyHex() == vaultB.PublicKeyHex() {
		t.Fatalf("expected distinct per-project Ed25519 keys: A=%q B=%q", vaultA.PublicKeyHex(), vaultB.PublicKeyHex())
	}
	if info, err := os.Stat(filepath.Join(baseDir, slugA, "proofs", "ed25519.key")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 per-project ed25519.key, err=%v info=%v", err, info)
	}
	if _, err := os.Stat(filepath.Join(baseDir, globalLessonsDirName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected zero _global directory created, stat err=%v", err)
	}

	// 4. Fresh Store read-only export (full + selective redaction) verifies offline with zero dir side effects.
	store2, err := NewStore(baseDir)
	if err != nil {
		t.Fatalf("NewStore reload: %v", err)
	}
	recsA, err := store2.ListProofReceipts(slugA)
	if err != nil || len(recsA) != 1 || recsA[0].ProjectSlug != slugA {
		t.Fatalf("ListProofReceipts(A): err=%v recs=%+v", err, recsA)
	}
	fullA, err := store2.ExportProofBundle(slugA, false)
	if err != nil {
		t.Fatalf("ExportProofBundle(A, false): %v", err)
	}
	if rep := proof.VerifyBundle(fullA, vaultA.PublicKeyHex()); !rep.Verified || rep.ExitCode != proof.ExitValid {
		t.Fatalf("VerifyBundle(fullA) failed: %+v", rep)
	}
	redactedA, err := store2.ExportProofBundle(slugA, true)
	if err != nil {
		t.Fatalf("ExportProofBundle(A, true): %v", err)
	}
	redactedJSON, _ := json.Marshal(redactedA)
	if strings.Contains(string(redactedJSON), "alpha-super-secret-jwt-99") {
		t.Fatalf("expected secret stripped from redacted bundle, got %s", string(redactedJSON))
	}
	if rep := proof.VerifyBundle(redactedA, vaultA.PublicKeyHex()); !rep.Verified || rep.ExitCode != proof.ExitValid {
		t.Fatalf("VerifyBundle(redactedA) failed: %+v", rep)
	}
	if _, err := store2.ExportProofBundle("still-missing-proj", true); err != nil {
		t.Fatalf("ExportProofBundle(still-missing): %v", err)
	}
	if entries, _ := os.ReadDir(baseDir); len(entries) != 2 {
		t.Fatalf("expected strictly 2 project dirs (no read side effects), got %d", len(entries))
	}

	// 5. Disk tamper detection fails closed on reload, plus concurrent in-memory access under -race.
	recPathB := filepath.Join(baseDir, slugB, "proofs", "receipts.jsonl")
	rawB, err := os.ReadFile(recPathB)
	if err != nil {
		t.Fatalf("ReadFile B receipts: %v", err)
	}
	tamperedB := strings.Replace(string(rawB), `"accepted":true`, `"accepted":false`, 1)
	if err := os.WriteFile(recPathB, []byte(tamperedB), 0o600); err != nil {
		t.Fatalf("WriteFile tampered B: %v", err)
	}
	store3, _ := NewStore(baseDir)
	if _, err := store3.ExportProofBundle(slugB, false); !errors.Is(err, proof.ErrVaultStorage) {
		t.Fatalf("expected ErrVaultStorage on tampered disk vault, got %v", err)
	}

	memStore, _ := NewStore("")
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			v, oerr := memStore.OpenProofVault("race-proj")
			if oerr != nil {
				t.Errorf("concurrent OpenProofVault: %v", oerr)
				return
			}
			appendSample(v, "race.example.com", fmt.Sprintf("sec-%d", idx), t0.Add(time.Duration(idx)*time.Millisecond))
			if _, eerr := memStore.ExportProofBundle("race-proj", idx%2 == 0); eerr != nil {
				t.Errorf("concurrent ExportProofBundle: %v", eerr)
			}
			if _, lerr := memStore.ListProofReceipts("race-proj"); lerr != nil {
				t.Errorf("concurrent ListProofReceipts: %v", lerr)
			}
		}(i)
	}
	wg.Wait()
	if gotRecs, err := memStore.ListProofReceipts("race-proj"); err != nil || len(gotRecs) != 8 {
		t.Fatalf("expected 8 concurrent receipts in memory store, err=%v len=%d", err, len(gotRecs))
	}
}

func TestSwarmBoardWALGroupCommit200GoroutinesCrashReplayAndTornTail(t *testing.T) {
	// 1. 200 concurrent goroutines under -race hammering group-commit WAL with compaction & zero lost commits.
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	const workers = 200
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			act := "post"
			in := BoardInput{Project: "wal-stress", Action: act, AgentID: fmt.Sprintf("bee-%03d", idx), Message: fmt.Sprintf("signal-%03d", idx)}
			if idx < 40 {
				in = BoardInput{Project: "wal-stress", Action: "add", AgentID: fmt.Sprintf("bee-%03d", idx), Title: fmt.Sprintf("task-%03d", idx)}
			}
			_, oerr := store.SwarmBoardOp(in)
			if oerr != nil {
				errCh <- oerr
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for oerr := range errCh {
		t.Fatalf("concurrent WAL SwarmBoardOp error: %v", oerr)
	}
	slug := SlugifyTarget("", "wal-stress")
	if err := store.FlushBoardWAL(slug); err != nil {
		t.Fatalf("FlushBoardWAL: %v", err)
	}
	reloaded, _ := NewStore(dir)
	st, err := reloaded.SwarmBoardStatus("", "wal-stress")
	if err != nil || len(st.Tasks) != 40 || len(st.Messages) != maxBoardMessages {
		t.Fatalf("WAL stress recovery mismatch: err=%v tasks=%d msgs=%d", err, len(st.Tasks), len(st.Messages))
	}

	// 2. Crash replay + graceful torn trailing WAL line recovery (without losing committed ops).
	crashDir := t.TempDir()
	cs, _ := NewStore(crashDir)
	cs.setBoardWALBatchWindow(0)
	for i := range 3 {
		if _, err := cs.SwarmBoardOp(BoardInput{Project: "crash-proj", Action: "add", Title: fmt.Sprintf("durable-task-%d", i+1)}); err != nil {
			t.Fatalf("crash seed %d: %v", i, err)
		}
	}
	crashSlug := SlugifyTarget("", "crash-proj")
	walPath := filepath.Join(crashDir, crashSlug, walFileName)
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open WAL for torn tail: %v", err)
	}
	_, _ = f.WriteString(`{"seq":999,"op":"claim","board":{"project_slug":"crash-pro`)
	_ = f.Close()

	// Fresh Store recovers all 3 committed tasks, gracefully discarding torn tail without mutating disk.
	recStore, _ := NewStore(crashDir)
	recBoard, err := recStore.SwarmBoardStatus("", "crash-proj")
	if err != nil || len(recBoard.Tasks) != 3 {
		t.Fatalf("torn-tail crash recovery expected 3 tasks, err=%v len=%d", err, len(recBoard.Tasks))
	}
	// Appending a 4th op cleanly compacts past the torn tail and survives reload!
	recStore.setBoardWALBatchWindow(0)
	if _, err := recStore.SwarmBoardOp(BoardInput{Project: "crash-proj", Action: "add", Title: "durable-task-4"}); err != nil {
		t.Fatalf("post-crash op 4: %v", err)
	}
	if err := recStore.FlushBoardWAL(crashSlug); err != nil {
		t.Fatalf("FlushBoardWAL post-crash: %v", err)
	}
	recStore2, _ := NewStore(crashDir)
	recBoard2, err := recStore2.SwarmBoardStatus("", "crash-proj")
	if err != nil || len(recBoard2.Tasks) != 4 {
		t.Fatalf("expected 4 durable tasks after post-crash append+flush, err=%v len=%d", err, len(recBoard2.Tasks))
	}

	// 3. Corrupt interior WAL record fails closed with ErrBoardStorage.
	badDir := t.TempDir()
	badSlug := SlugifyTarget("", "bad-interior")
	_ = os.MkdirAll(filepath.Join(badDir, badSlug), 0o700)
	validLine, _ := encodeWALRecord(walRecord{Seq: 2, Op: "add", RecordedAt: "2026-12-05T00:00:00Z", Board: emptySwarmBoard(badSlug, "")})
	_ = os.WriteFile(filepath.Join(badDir, badSlug, walFileName), append([]byte("{corrupt-interior\n"), append(validLine, '\n')...), 0o600)
	badStore, _ := NewStore(badDir)
	if _, err := badStore.SwarmBoardStatus("", "bad-interior"); !errors.Is(err, ErrBoardStorage) {
		t.Fatalf("expected ErrBoardStorage on corrupt interior WAL line, got %v", err)
	}
}

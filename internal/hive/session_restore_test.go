package hive

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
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

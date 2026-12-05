package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func TestMCPSessionRestoreAndStartExtensionPoint(t *testing.T) {
	dir := t.TempDir()
	store1, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	srv1 := New(Config{
		Version: "2.8.0-test",
		Hive:    store1,
	})

	// 1. Start session #26 with exploration_id="exp-26" -> emits deterministic short-lived restore_token.
	startRes := srv1.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{
		"target_url": "https://iter-runtime.example",
		"exploration_id": "exp-26",
		"budget_usd": 50,
		"max_workers": 8
	}`), nil)
	if startRes.IsError {
		t.Fatalf("session_start failed: %s", startRes.Content[0].Text)
	}
	var launch1 bridge.LaunchResult
	raw1, _ := json.Marshal(startRes.StructuredContent)
	if err := json.Unmarshal(raw1, &launch1); err != nil {
		t.Fatalf("decode launch1: %v", err)
	}
	if launch1.ExplorationID != "exp-26" || launch1.RestoreToken == "" || launch1.Iteration != 1 {
		t.Fatalf("expected exploration_id=exp-26 + restore_token + iteration=1, got %+v", launch1)
	}

	// 2. Perform useful activity: authorize W1 + W2 M3 branch progress + record 2 findings + sync & claim Kanban task.
	authRes := srv1.executeTool(context.Background(), "copatel_session_authorize", json.RawMessage(`{
		"session_id": "`+launch1.SessionID+`",
		"wave": 1,
		"method": "M2_CONFIG_ENUM",
		"cost_usd": 1.25,
		"estimated_ev_usd": 4500,
		"tokens": 3000,
		"made_progress": true,
		"hypothesis": "webhook ssrf"
	}`), nil)
	if authRes.IsError {
		t.Fatalf("authorize W1 failed: %s", authRes.Content[0].Text)
	}
	authW2 := srv1.executeTool(context.Background(), "copatel_session_authorize", json.RawMessage(`{
		"session_id": "`+launch1.SessionID+`",
		"wave": 2,
		"method": "M3_LOGIC_CHAIN",
		"branch_key": "CHAIN-001",
		"cost_usd": 2.50,
		"estimated_ev_usd": 8500,
		"tokens": 4200,
		"made_progress": true,
		"hypothesis": "ssrf -> metadata -> iam"
	}`), nil)
	if authW2.IsError {
		t.Fatalf("authorize W2 failed: %s", authW2.Content[0].Text)
	}
	rec1 := srv1.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{
		"session_id": "`+launch1.SessionID+`",
		"target_url": "https://iter-runtime.example",
		"endpoint": "/api/v1/webhooks/send",
		"severity": "medium",
		"category": "ssrf_primitive",
		"summary": "Outbound webhook reaches internal loopback",
		"agent_id": "scout-26"
	}`), nil)
	if rec1.IsError {
		t.Fatalf("memory_record 1 failed: %s", rec1.Content[0].Text)
	}
	var recOut hive.RecordResult
	rawRec, _ := json.Marshal(rec1.StructuredContent)
	_ = json.Unmarshal(rawRec, &recOut)
	if recOut.SessionResume == nil || recOut.SessionResume.RestoreToken != launch1.RestoreToken {
		t.Fatalf("expected deterministic matching restore_token on useful memory_record activity, got %+v", recOut.SessionResume)
	}
	_ = srv1.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{
		"session_id": "`+launch1.SessionID+`",
		"target_url": "https://iter-runtime.example",
		"endpoint": "/api/v1/debug/config",
		"severity": "medium",
		"category": "config_leak",
		"summary": "Metadata endpoint exposed",
		"agent_id": "scout-26"
	}`), nil)
	boardClaim := srv1.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{
		"session_id": "`+launch1.SessionID+`",
		"target_url": "https://iter-runtime.example",
		"action": "claim",
		"agent_id": "alchemist-26",
		"role": "alchemist"
	}`), nil)
	if boardClaim.IsError {
		t.Fatalf("board claim failed: %s", boardClaim.Content[0].Text)
	}
	var claimOut hive.BoardResult
	rawClaim, _ := json.Marshal(boardClaim.StructuredContent)
	_ = json.Unmarshal(rawClaim, &claimOut)
	if claimOut.SessionResume == nil || claimOut.SessionResume.RestoreToken != launch1.RestoreToken {
		t.Fatalf("expected deterministic restore_token on board claim, got %+v", claimOut.SessionResume)
	}

	// 3. Simulate full server/worker restart with fresh Registry & fresh Store backed by the same directory!
	store2, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("restarted NewStore: %v", err)
	}
	srv2 := New(Config{
		Version: "2.8.0-test",
		Hive:    store2,
	})

	// 3a. Direct copatel_session_restore {exploration_id, restore_token} (via alias "resume_session")!
	restoredTool := srv2.executeTool(context.Background(), CanonicalToolName("resume_session"), json.RawMessage(`{
		"exploration_id": "exp-26",
		"restore_token": "`+launch1.RestoreToken+`"
	}`), nil)
	if restoredTool.IsError {
		t.Fatalf("session_restore failed after restart: %s", restoredTool.Content[0].Text)
	}
	var launch2 bridge.LaunchResult
	raw2, _ := json.Marshal(restoredTool.StructuredContent)
	if err := json.Unmarshal(raw2, &launch2); err != nil {
		t.Fatalf("decode launch2: %v", err)
	}
	if !launch2.Restored || launch2.Iteration != 2 || launch2.ResumedFromSessionID != launch1.SessionID {
		t.Fatalf("unexpected restored launch2: %+v", launch2)
	}
	if launch2.WarmContext == nil || len(launch2.WarmContext.Findings) < 2 || len(launch2.WarmContext.ChainCandidates) < 1 || len(launch2.WarmContext.KanbanTasks) < 2 {
		t.Fatalf("warm context missing accumulated facts/leads/chains/tasks: %+v", launch2.WarmContext)
	}
	// Verify Wave-1 spend was preserved in the live restored guard session!
	sess2, ok := srv2.cfg.Registry.Get(launch2.SessionID)
	if !ok {
		t.Fatalf("restored session %s not found in restarted Registry", launch2.SessionID)
	}
	snap2 := sess2.Snapshot()
	if snap2.Wave1SpentUSD != 1.25 || snap2.ActiveBranches != 1 {
		t.Fatalf("restored session lost prior Wave1SpentUSD/branches: spent=%v branches=%d", snap2.Wave1SpentUSD, snap2.ActiveBranches)
	}

	// 3b. Extension-point inside copatel_session_start: when restore_token is alive, takes restore FIRST even without target_url!
	extStart := srv2.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{
		"exploration_id": "exp-26",
		"restore_token": "`+launch2.RestoreToken+`"
	}`), nil)
	if extStart.IsError {
		t.Fatalf("session_start extension-point restore failed: %s", extStart.Content[0].Text)
	}
	var launch3 bridge.LaunchResult
	raw3, _ := json.Marshal(extStart.StructuredContent)
	_ = json.Unmarshal(raw3, &launch3)
	if !launch3.Restored || launch3.Iteration != 3 || launch3.WarmContext == nil {
		t.Fatalf("expected session_start extension-point to restore iteration 3, got %+v", launch3)
	}

	// 3c. Extension-point fallback: when restore_token is invalid/expired AND target_url is supplied, falls back cleanly to fresh session!
	fbStart := srv2.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{
		"target_url": "https://iter-runtime.example",
		"exploration_id": "exp-26",
		"restore_token": "crt1.1700000000.deadbeefdeadbeefdeadbeefdeadbeef",
		"budget_usd": 40
	}`), nil)
	if fbStart.IsError {
		t.Fatalf("session_start fallback should succeed when target_url provided: %s", fbStart.Content[0].Text)
	}
	var launchFB bridge.LaunchResult
	rawFB, _ := json.Marshal(fbStart.StructuredContent)
	_ = json.Unmarshal(rawFB, &launchFB)
	if launchFB.Restored || launchFB.RestoreFallbackReason != "invalid_restore_token" || launchFB.RestoreToken == "" {
		t.Fatalf("unexpected fallback result: %+v", launchFB)
	}

	// 3d. Over HTTP without ProjectAuth, BOTH copatel_session_restore and session_start(restore_token) MUST fail closed (UNAUTHORIZED)!
	unauthReq := httptest.NewRequest("POST", "http://127.0.0.1/mcp", nil)
	unauthRestore := srv2.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{
		"exploration_id": "exp-26",
		"restore_token": "`+launch2.RestoreToken+`"
	}`), unauthReq)
	if !unauthRestore.IsError {
		t.Fatalf("expected UNAUTHORIZED on HTTP session_restore without ProjectAuth")
	}
	var errEnv struct {
		Error apperr.Detail `json:"error"`
	}
	rawErr, _ := json.Marshal(unauthRestore.StructuredContent)
	_ = json.Unmarshal(rawErr, &errEnv)
	if errEnv.Error.Code != apperr.CodeUnauthorized {
		t.Fatalf("expected UNAUTHORIZED code, got %+v", errEnv.Error)
	}
}

func TestMCPRestorePlanFlagsPersistedSpendTrippedM3AuthOrderingAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	store1, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	srv1 := New(Config{Version: "2.8.0-test", Hive: store1})

	// 1. Start session with custom layers (enable_chains & early_stop_ev default true).
	startRes := srv1.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{
		"target_url": "https://cr02-mcp.example",
		"exploration_id": "exp-cr02",
		"budget_usd": 50,
		"layers": ["L1_WEB", "L2_BACKEND"]
	}`), nil)
	if startRes.IsError {
		t.Fatalf("session_start failed: %s", startRes.Content[0].Text)
	}
	var l1 bridge.LaunchResult
	raw1, _ := json.Marshal(startRes.StructuredContent)
	_ = json.Unmarshal(raw1, &l1)
	origWave1Cap := l1.Plan.Wave1CapUSD

	// 2. WR-02: Wave-1 authorize WITHOUT made_progress (defaults false) MUST still persist spend to checkpoint.
	w1Res := srv1.executeTool(context.Background(), "copatel_session_authorize", json.RawMessage(`{
		"session_id": "`+l1.SessionID+`",
		"wave": 1,
		"method": "M2_CONFIG_ENUM",
		"cost_usd": 1.50,
		"estimated_ev_usd": 5000,
		"tokens": 2000
	}`), nil)
	if w1Res.IsError {
		t.Fatalf("W1 authorize failed: %s", w1Res.Content[0].Text)
	}

	// 3. WR-02 + WR-03: Trip M3 circuit breaker (dec.Allowed==false, Escalation!=nil) -> MUST persist tripped branch!
	for range 3 {
		_ = srv1.executeTool(context.Background(), "copatel_session_authorize", json.RawMessage(`{
			"session_id": "`+l1.SessionID+`",
			"wave": 2,
			"method": "M3_LOGIC_CHAIN",
			"branch_key": "CHAIN-TRIP",
			"cost_usd": 0.50,
			"estimated_ev_usd": 9000,
			"tokens": 1000,
			"made_progress": false,
			"hypothesis": "stall hop"
		}`), nil)
	}

	// Record 2 medium clues -> synthesize pending chain, then run RCI cycle to rebalance Wave-1 cap down.
	_ = srv1.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{
		"session_id": "`+l1.SessionID+`",
		"target_url": "https://cr02-mcp.example",
		"endpoint": "/api/v1/webhooks",
		"severity": "medium",
		"category": "ssrf_primitive",
		"summary": "SSRF clue"
	}`), nil)
	_ = srv1.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{
		"session_id": "`+l1.SessionID+`",
		"target_url": "https://cr02-mcp.example",
		"endpoint": "/api/v1/metadata",
		"severity": "medium",
		"category": "config_leak",
		"summary": "Metadata clue"
	}`), nil)
	rciRes := srv1.executeTool(context.Background(), "copatel_rci_cycle", json.RawMessage(`{
		"session_id": "`+l1.SessionID+`",
		"target_url": "https://cr02-mcp.example",
		"action": "cycle"
	}`), nil)
	if rciRes.IsError {
		t.Fatalf("rci_cycle failed: %s", rciRes.Content[0].Text)
	}

	// 4. Cold-restart and verify WR-02 + WR-03: spend, tripped HITL escalation, and RCI reset cap recovery!
	store2, _ := hive.NewStore(dir)
	srv2 := New(Config{Version: "2.8.0-test", Hive: store2})
	restRes := srv2.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{
		"exploration_id": "exp-cr02",
		"restore_token": "`+l1.RestoreToken+`"
	}`), nil)
	if restRes.IsError {
		t.Fatalf("restore failed: %s", restRes.Content[0].Text)
	}
	var l2 bridge.LaunchResult
	raw2, _ := json.Marshal(restRes.StructuredContent)
	_ = json.Unmarshal(raw2, &l2)

	sess2, ok := srv2.cfg.Registry.Get(l2.SessionID)
	if !ok {
		t.Fatalf("restored session missing from registry")
	}
	snap2 := sess2.Snapshot()
	if snap2.Wave1SpentUSD != 1.50 {
		t.Fatalf("expected Wave1SpentUSD=1.50 persisted without made_progress, got %v", snap2.Wave1SpentUSD)
	}
	if len(snap2.Escalations) != 1 || snap2.Escalations[0].BranchKey != "CHAIN-TRIP" {
		t.Fatalf("expected tripped CHAIN-TRIP escalation restored, got %+v", snap2.Escalations)
	}
	// Resetting RCI must recover the ORIGINAL Wave-1 cap (not the rebalanced reduced cap).
	resetRes := srv2.executeTool(context.Background(), "copatel_rci_cycle", json.RawMessage(`{
		"session_id": "`+l2.SessionID+`",
		"target_url": "https://cr02-mcp.example",
		"action": "reset"
	}`), nil)
	if resetRes.IsError {
		t.Fatalf("rci reset failed: %s", resetRes.Content[0].Text)
	}
	if gotCap := sess2.Snapshot().Plan.Wave1CapUSD; gotCap != origWave1Cap {
		t.Fatalf("expected RCI reset after restore to recover initialWave1Cap=%v, got %v", origWave1Cap, gotCap)
	}

	// 5. CR-02: Restore WITH budget_usd override must preserve EnableChains=true, EarlyStopEV=true, ActiveLayers=["L1_WEB","L2_BACKEND"]!
	overRes := srv2.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{
		"exploration_id": "exp-cr02",
		"restore_token": "`+l2.RestoreToken+`",
		"budget_usd": 80
	}`), nil)
	if overRes.IsError {
		t.Fatalf("override restore failed: %s", overRes.Content[0].Text)
	}
	var lOver bridge.LaunchResult
	rawOver, _ := json.Marshal(overRes.StructuredContent)
	_ = json.Unmarshal(rawOver, &lOver)
	if !lOver.Plan.EnableChains || !lOver.Plan.EarlyStopEV {
		t.Fatalf("CR-02: override restore disabled chains/EV: enable_chains=%v early_stop_ev=%v", lOver.Plan.EnableChains, lOver.Plan.EarlyStopEV)
	}
	wantLayers := []string{planner.LayerWeb, planner.LayerBackend}
	if !slices.Equal(lOver.Plan.ActiveLayers, wantLayers) {
		t.Fatalf("CR-02: override restore dropped prior ActiveLayers: got %v want %v", lOver.Plan.ActiveLayers, wantLayers)
	}
	// Verify Wave-2 M3_LOGIC_CHAIN probe is ALLOWED on budget-overridden restored session (not chains_disabled_by_plan)!
	w2Probe := srv2.executeTool(context.Background(), "copatel_session_authorize", json.RawMessage(`{
		"session_id": "`+lOver.SessionID+`",
		"wave": 2,
		"method": "M3_LOGIC_CHAIN",
		"branch_key": "CHAIN-NEW",
		"cost_usd": 1.0,
		"estimated_ev_usd": 9000,
		"tokens": 2000,
		"made_progress": true
	}`), nil)
	var decW2 validator.ProbeDecision
	rawDec, _ := json.Marshal(w2Probe.StructuredContent)
	_ = json.Unmarshal(rawDec, &decW2)
	if !decW2.Allowed {
		t.Fatalf("CR-02: expected Wave-2 M3 probe allowed after budget-override restore, got %+v", decW2)
	}

	// 6. CR-02 (memory-only checkpoint without prior SessionState.Plan): defaults EnableChains=true, EarlyStopEV=true!
	memOnlyRec := srv2.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{
		"target_url": "https://mem-only.example",
		"endpoint": "/api/v1/items",
		"severity": "medium",
		"category": "idor_read",
		"summary": "memory-only checkpoint"
	}`), nil)
	var recOut hive.RecordResult
	rawRec, _ := json.Marshal(memOnlyRec.StructuredContent)
	_ = json.Unmarshal(rawRec, &recOut)
	if recOut.SessionResume == nil {
		t.Fatalf("expected session_resume on memory_record")
	}
	memRestore := srv2.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{
		"exploration_id": "`+recOut.SessionResume.ExplorationID+`",
		"restore_token": "`+recOut.SessionResume.RestoreToken+`"
	}`), nil)
	var lMem bridge.LaunchResult
	rawMem, _ := json.Marshal(memRestore.StructuredContent)
	_ = json.Unmarshal(rawMem, &lMem)
	if !lMem.Plan.EnableChains || !lMem.Plan.EarlyStopEV {
		t.Fatalf("CR-02: memory-only restore disabled chains/EV: %+v", lMem.Plan)
	}

	// 7. WR-06: Auth-before-validation & ValidateTargetURL ordering & Bridge AdminAuth gating!
	var bridgeHits atomic.Int32
	fakeBridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bridgeHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer fakeBridge.Close()

	// 7a. Unauthenticated HTTP session_start with restore_token + negative budget_usd -> UNAUTHORIZED (not INVALID_ARGUMENT).
	unauthReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", nil)
	resUnauthNeg := srv2.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{
		"exploration_id": "exp-cr02",
		"restore_token": "`+l2.RestoreToken+`",
		"budget_usd": -10
	}`), unauthReq)
	var errEnv struct {
		Error apperr.Detail `json:"error"`
	}
	rawErr, _ := json.Marshal(resUnauthNeg.StructuredContent)
	_ = json.Unmarshal(rawErr, &errEnv)
	if !resUnauthNeg.IsError || errEnv.Error.Code != apperr.CodeUnauthorized {
		t.Fatalf("WR-06: expected UNAUTHORIZED before negative budget validation, got %+v", errEnv.Error)
	}

	// 7b. Bridged server with ProjectAuth=true, AdminAuth=nil -> session_start MUST return UNAUTHORIZED and NOT contact bridge.
	bridgedSrv := New(Config{
		Version:     "2.8.0-test",
		Hive:        store2,
		Bridge:      bridge.NewClient(fakeBridge.URL, ""),
		ProjectAuth: func(*http.Request) bool { return true },
		AdminAuth:   nil,
	})
	resBridgeDenied := bridgedSrv.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{
		"exploration_id": "exp-cr02",
		"restore_token": "`+l2.RestoreToken+`",
		"budget_usd": 75
	}`), unauthReq)
	rawErr2, _ := json.Marshal(resBridgeDenied.StructuredContent)
	_ = json.Unmarshal(rawErr2, &errEnv)
	if !resBridgeDenied.IsError || errEnv.Error.Code != apperr.CodeUnauthorized {
		t.Fatalf("WR-06: expected UNAUTHORIZED when Bridge enabled without AdminAuth, got %+v", errEnv.Error)
	}
	if bridgeHits.Load() != 0 {
		t.Fatalf("WR-06: unauthenticated AdminAuth caller must not contact bridged ARTEX, got %d hits", bridgeHits.Load())
	}

	// 7c. Invalid target_url scheme (ftp:// / javascript:) with valid restore_token -> INVALID_ARGUMENT!
	resBadURL := srv2.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{
		"target_url": "javascript:alert(1)",
		"exploration_id": "exp-cr02",
		"restore_token": "`+l2.RestoreToken+`"
	}`), nil)
	rawErr3, _ := json.Marshal(resBadURL.StructuredContent)
	_ = json.Unmarshal(rawErr3, &errEnv)
	if !resBadURL.IsError || errEnv.Error.Code != apperr.CodeInvalidArgument {
		t.Fatalf("WR-06: expected INVALID_ARGUMENT for invalid target_url on session_start restore, got %+v", errEnv.Error)
	}
	resBadURLRestore := srv2.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{
		"target_url": "ftp://bad.example",
		"exploration_id": "exp-cr02",
		"restore_token": "`+l2.RestoreToken+`"
	}`), nil)
	rawErr4, _ := json.Marshal(resBadURLRestore.StructuredContent)
	_ = json.Unmarshal(rawErr4, &errEnv)
	if !resBadURLRestore.IsError || errEnv.Error.Code != apperr.CodeInvalidArgument {
		t.Fatalf("WR-06: expected INVALID_ARGUMENT for invalid target_url on session_restore, got %+v", errEnv.Error)
	}

	// 8. WR-08: Concurrent restores of the same exploration_id succeed race-free with distinct registered session IDs.
	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan string, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := srv2.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{
				"exploration_id": "exp-cr02",
				"restore_token": "`+l2.RestoreToken+`"
			}`), nil)
			if r.IsError {
				errs <- r.Content[0].Text
				return
			}
			var out bridge.LaunchResult
			b, _ := json.Marshal(r.StructuredContent)
			_ = json.Unmarshal(b, &out)
			if out.SessionID == "" || out.Iteration < 2 {
				errs <- "missing session id or iteration"
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatalf("WR-08 concurrent restore failed: %s", msg)
	}
}

func TestMCPv3BanditRestoreProofSealingAndPlanPolicy(t *testing.T) {
	// 1. Canonical tool count MUST remain strictly 16 (+0 new tools).
	if got := len(toolDefinitions()); got != 16 {
		t.Fatalf("expected strictly 16 canonical MCP tools, got %d", got)
	}

	dir := t.TempDir()
	store1, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	srv1 := New(Config{Version: "3.0.0-test", Hive: store1})

	// 2. copatel_plan forwards policy_mode and returns shadow_price + top_arms; invalid mode fails closed.
	planRes := srv1.executeTool(context.Background(), "copatel_plan", json.RawMessage(`{"target_url":"https://v3.example.com","budget_usd":25,"policy_mode":"thompson_whittle"}`), nil)
	if planRes.IsError {
		t.Fatalf("copatel_plan error: %s", planRes.Content[0].Text)
	}
	var planOut planner.SwarmPlan
	rawPlan, _ := json.Marshal(planRes.StructuredContent)
	_ = json.Unmarshal(rawPlan, &planOut)
	if planOut.PolicyMode != bandit.PolicyThompsonWhittle || planOut.ShadowPrice <= 0 || len(planOut.TopArms) == 0 {
		t.Fatalf("expected v3 bandit fields on copatel_plan, got %+v", planOut)
	}
	if badPlan := srv1.executeTool(context.Background(), "copatel_plan", json.RawMessage(`{"budget_usd":25,"policy_mode":"invalid_mode"}`), nil); !badPlan.IsError {
		t.Fatalf("expected invalid policy_mode rejected")
	}

	// 3. copatel_session_start with deterministic ucb_ev + copatel_session_authorize surfacing bandit_decision + copatel_validate sealing cpr1 receipt.
	startRes := srv1.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{
		"target_url": "https://v3.example.com",
		"exploration_id": "exp-v3-warm",
		"budget_usd": 30,
		"policy_mode": "ucb_ev"
	}`), nil)
	if startRes.IsError {
		t.Fatalf("copatel_session_start error: %s", startRes.Content[0].Text)
	}
	var launched bridge.LaunchResult
	rawStart, _ := json.Marshal(startRes.StructuredContent)
	_ = json.Unmarshal(rawStart, &launched)

	authRes := srv1.executeTool(context.Background(), "copatel_session_authorize", json.RawMessage(`{
		"session_id": "`+launched.SessionID+`",
		"wave": 1,
		"method": "M2_CONFIG_ENUM",
		"asset_tier": "A3_CRITICAL",
		"cost_usd": 0.25,
		"estimated_ev_usd": 25000,
		"made_progress": true
	}`), nil)
	if authRes.IsError {
		t.Fatalf("copatel_session_authorize error: %s", authRes.Content[0].Text)
	}
	var dec validator.ProbeDecision
	rawAuth, _ := json.Marshal(authRes.StructuredContent)
	_ = json.Unmarshal(rawAuth, &dec)
	if !dec.Allowed || dec.BanditDecision == nil || dec.BanditDecision.ShadowPrice <= 0 {
		t.Fatalf("expected allowed decision with BanditDecision populated, got %+v", dec)
	}

	valRes := srv1.executeTool(context.Background(), "copatel_validate", json.RawMessage(`{
		"session_id": "`+launched.SessionID+`",
		"target_url": "https://v3.example.com/api/v1/admin/secrets",
		"layer": "L2_BACKEND",
		"method": "M2_CONFIG_ENUM",
		"http_method": "GET",
		"status_code": 200,
		"request_raw": "GET /api/v1/admin/secrets HTTP/1.1\r\nHost: v3.example.com\r\nAuthorization: Bearer tok-secret-1\r\n\r\n",
		"response_body": "{\"aws_access_key_id\":\"AKIAIOSFODNN7EXAMPLE\",\"role\":\"superadmin\",\"email\":\"ceo@v3.example.com\"}",
		"baseline": {"status_code": 403, "response_body": "{\"error\":\"forbidden\"}"}
	}`), nil)
	if valRes.IsError {
		t.Fatalf("copatel_validate error: %s", valRes.Content[0].Text)
	}
	var verdict validator.Verdict
	rawVal, _ := json.Marshal(valRes.StructuredContent)
	_ = json.Unmarshal(rawVal, &verdict)
	if !verdict.Accepted || verdict.Receipt == nil || verdict.Receipt.Seq != 1 || verdict.Receipt.Signature == "" {
		t.Fatalf("expected accepted verdict with sealed cpr1 receipt #1, got %+v", verdict)
	}
	slug := hive.SlugifyTarget("https://v3.example.com", "")
	sess1, _ := srv1.cfg.Registry.Get(launched.SessionID)
	snapBefore := sess1.BanditSnapshot()

	// 4. Cold restart with fresh Store + Registry: warm restore preserves BanditSnapshot & chains receipt #2 onto receipt #1.
	store2, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore restart: %v", err)
	}
	srv2 := New(Config{Version: "3.0.0-test", Hive: store2})
	restRes := srv2.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{
		"exploration_id": "`+launched.ExplorationID+`",
		"restore_token": "`+launched.RestoreToken+`"
	}`), nil)
	if restRes.IsError {
		t.Fatalf("copatel_session_restore error: %s", restRes.Content[0].Text)
	}
	var restored bridge.LaunchResult
	rawRest, _ := json.Marshal(restRes.StructuredContent)
	_ = json.Unmarshal(rawRest, &restored)

	sess2, ok := srv2.cfg.Registry.Get(restored.SessionID)
	if !ok {
		t.Fatalf("restored session %q missing from registry", restored.SessionID)
	}
	snapAfter := sess2.BanditSnapshot()
	if snapAfter.Mode != bandit.PolicyUCBEV || snapAfter.TotalPulls != snapBefore.TotalPulls || snapAfter.ShadowPrice != snapBefore.ShadowPrice {
		t.Fatalf("BanditSnapshot not preserved across warm restore: before=%+v after=%+v", snapBefore, snapAfter)
	}
	// Validate via restored session -> seals receipt #2 chained cleanly onto receipt #1!
	valRes2 := srv2.executeTool(context.Background(), "copatel_validate", json.RawMessage(`{
		"session_id": "`+restored.SessionID+`",
		"target_url": "https://v3.example.com/api/v1/admin/audit",
		"layer": "L2_BACKEND",
		"method": "M2_CONFIG_ENUM",
		"http_method": "GET",
		"status_code": 200,
		"request_raw": "GET /api/v1/admin/audit HTTP/1.1\r\nHost: v3.example.com\r\n\r\n",
		"response_body": "{\"aws_access_key_id\":\"AKIAIOSFODNN7EXAMPLE\",\"role\":\"admin\",\"token\":\"sec2\"}",
		"baseline": {"status_code": 401, "response_body": "{\"error\":\"unauthorized\"}"}
	}`), nil)
	if valRes2.IsError {
		t.Fatalf("copatel_validate2 error: %s", valRes2.Content[0].Text)
	}
	var verdict2 validator.Verdict
	rawVal2, _ := json.Marshal(valRes2.StructuredContent)
	_ = json.Unmarshal(rawVal2, &verdict2)
	if !verdict2.Accepted || verdict2.Receipt == nil || verdict2.Receipt.Seq != 2 {
		t.Fatalf("expected chained cpr1 receipt #2 from restored session, got %+v", verdict2)
	}
	bundle, err := store2.ExportProofBundle(slug, false)
	if err != nil {
		t.Fatalf("ExportProofBundle: %v", err)
	}
	if rep := proof.VerifyBundle(bundle, bundle.SignerPubKey); !rep.Verified || rep.ExitCode != proof.ExitValid || rep.ReceiptsChecked != 2 {
		t.Fatalf("offline VerifyBundle failed for 2-receipt chain: %+v", rep)
	}
}

func TestV4TaskBodyResumeBoardAndSessionRestore(t *testing.T) {
	store, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	srv := New(Config{Version: "v4.0.0", Hive: store})

	startRes := srv.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{
		"target_url": "https://resume.example.com",
		"slug": "resume-proj",
		"budget_usd": 40
	}`), nil)
	if startRes.IsError {
		t.Fatalf("session_start failed: %+v", startRes)
	}
	var launch bridge.LaunchResult
	rawLaunch, _ := json.Marshal(startRes.StructuredContent)
	_ = json.Unmarshal(rawLaunch, &launch)

	// Add -> claim -> checkpoint structured ResumeBody on copatel_swarm_board.
	addRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{
		"action": "add",
		"slug": "resume-proj",
		"title": "Verify tenant BOLA on /api/v2/invoices",
		"priority": "P0",
		"role": "alchemist"
	}`), nil)
	if addRes.IsError {
		t.Fatalf("board add failed: %+v", addRes)
	}
	claimRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{
		"action": "claim",
		"slug": "resume-proj",
		"agent_id": "worker-alpha",
		"role": "alchemist",
		"session_id": "`+launch.SessionID+`"
	}`), nil)
	if claimRes.IsError {
		t.Fatalf("board claim failed: %+v", claimRes)
	}
	var claimed hive.BoardResult
	rawClaim, _ := json.Marshal(claimRes.StructuredContent)
	_ = json.Unmarshal(rawClaim, &claimed)
	if claimed.Task == nil {
		t.Fatalf("expected claimed task, got %+v", claimed)
	}

	cpRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{
		"action": "checkpoint",
		"slug": "resume-proj",
		"task_id": "`+claimed.Task.ID+`",
		"agent_id": "worker-alpha",
		"session_id": "`+launch.SessionID+`",
		"resume_body": {
			"facts": ["JWT kid header accepts relative path"],
			"leads": ["/api/v2/invoices/export"],
			"dead_ends": [{"endpoint": "/api/v1/health", "method": "GET", "reason": "public 200"}],
			"scratchpad": ["step 2: test cross-tenant invoice_id=99"],
			"last_step": "probed baseline 403",
			"last_endpoint": "/api/v2/invoices/99"
		}
	}`), nil)
	if cpRes.IsError {
		t.Fatalf("board checkpoint failed: %+v", cpRes)
	}
	var cpOut hive.BoardResult
	rawCP, _ := json.Marshal(cpRes.StructuredContent)
	_ = json.Unmarshal(rawCP, &cpOut)
	if cpOut.Task == nil || cpOut.Task.ResumeBody == nil || cpOut.Task.ResumeBody.LastEndpoint != "/api/v2/invoices/99" {
		t.Fatalf("expected persisted ResumeBody on checkpoint, got %+v", cpOut.Task)
	}
	if cpOut.SessionResume == nil || cpOut.SessionResume.RestoreToken == "" {
		t.Fatalf("expected refreshed SessionResume on board checkpoint, got %+v", cpOut.SessionResume)
	}

	// Active lease still held by worker-alpha: worker-beta cannot hijack; worker-alpha can resume its own checkpoint.
	hijackRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{
		"action": "reclaim",
		"slug": "resume-proj",
		"task_id": "`+claimed.Task.ID+`",
		"agent_id": "worker-beta"
	}`), nil)
	if !hijackRes.IsError {
		t.Fatalf("expected active lease conflict when worker-beta reclaims live task")
	}
	selfResume := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{
		"action": "resume",
		"slug": "resume-proj",
		"task_id": "`+claimed.Task.ID+`",
		"agent_id": "worker-alpha",
		"session_id": "`+launch.SessionID+`"
	}`), nil)
	if selfResume.IsError {
		t.Fatalf("same-owner board resume failed: %+v", selfResume)
	}

	// Release task (preserving ResumeBody) -> worker-beta reclaims with incremented fence_epoch and full ResumeBody.
	if relRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{
		"action": "release",
		"slug": "resume-proj",
		"task_id": "`+claimed.Task.ID+`",
		"agent_id": "worker-alpha"
	}`), nil); relRes.IsError {
		t.Fatalf("board release failed: %+v", relRes)
	}
	reclaimRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{
		"action": "reclaim",
		"slug": "resume-proj",
		"task_id": "`+claimed.Task.ID+`",
		"agent_id": "worker-beta",
		"session_id": "`+launch.SessionID+`"
	}`), nil)
	if reclaimRes.IsError {
		t.Fatalf("board reclaim after release failed: %+v", reclaimRes)
	}
	var resumedBoard hive.BoardResult
	rawRB, _ := json.Marshal(reclaimRes.StructuredContent)
	_ = json.Unmarshal(rawRB, &resumedBoard)
	if resumedBoard.Task == nil || resumedBoard.Task.ResumeBody == nil || len(resumedBoard.Task.ResumeBody.Facts) != 1 || resumedBoard.Task.FenceEpoch <= claimed.Task.FenceEpoch {
		t.Fatalf("expected reclaimed task to carry persisted facts and bumped fence_epoch, got %+v", resumedBoard.Task)
	}

	// Hydrate task facts/leads/dead_ends/scratchpad directly into restored session via copatel_session_restore(task_id=...).
	restRes := srv.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{
		"exploration_id": "`+launch.ExplorationID+`",
		"restore_token": "`+cpOut.SessionResume.RestoreToken+`",
		"task_id": "`+claimed.Task.ID+`"
	}`), nil)
	if restRes.IsError {
		t.Fatalf("copatel_session_restore with task_id failed: %+v", restRes)
	}
	var restOut mcpRestoreResponse
	rawRest, _ := json.Marshal(restRes.StructuredContent)
	_ = json.Unmarshal(rawRest, &restOut)
	if restOut.TaskResume == nil || restOut.ResumeBody == nil || restOut.ResumeBody.LastStep != "probed baseline 403" {
		t.Fatalf("expected task_resume and resume_body hydrated on session_restore, got %+v", restOut)
	}
	if restOut.WarmContext == nil || len(restOut.WarmContext.DeadEnds) == 0 || len(restOut.WarmContext.Scratchpad) == 0 {
		t.Fatalf("expected dead_ends and scratchpad hydrated into warm_context, got %+v", restOut.WarmContext)
	}

	// Read-only task_id restore mode without restore_token (authenticated/stdio) + TASK_NOT_FOUND check.
	taskOnly := srv.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{
		"slug": "resume-proj",
		"task_id": "`+claimed.Task.ID+`"
	}`), nil)
	if taskOnly.IsError {
		t.Fatalf("read-only task_id restore failed: %+v", taskOnly)
	}
	missingTask := srv.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{
		"slug": "resume-proj",
		"task_id": "TASK-999"
	}`), nil)
	rawMissing, _ := json.Marshal(missingTask.StructuredContent)
	if !missingTask.IsError || !strings.Contains(string(rawMissing), apperr.CodeTaskNotFound) {
		t.Fatalf("expected TASK_NOT_FOUND for unknown task_id, got %s", string(rawMissing))
	}

	// WR-05: task-only restore with empty project AND target_url MUST return MISSING_TARGET_URL (never query "default-project").
	noTargetTask := srv.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{"task_id":"`+claimed.Task.ID+`"}`), nil)
	rawNoTarget, _ := json.Marshal(noTargetTask.StructuredContent)
	if !noTargetTask.IsError || !strings.Contains(string(rawNoTarget), apperr.CodeMissingTargetURL) {
		t.Fatalf("expected MISSING_TARGET_URL when task_id restore omits project & target_url, got %s", string(rawNoTarget))
	}
	// WR-05: copatel_session_restore inputSchema must not hard-require exploration_id/restore_token.
	for _, def := range restoreToolDefinitions() {
		if def["name"] == "copatel_session_restore" {
			schema := def["inputSchema"].(map[string]any)
			if _, hasReq := schema["required"]; hasReq {
				t.Fatalf("expected copatel_session_restore schema to omit hard required array, got %+v", schema["required"])
			}
		}
	}
}

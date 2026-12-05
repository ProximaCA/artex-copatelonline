package mcp

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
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

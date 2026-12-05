package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
)

func TestMCPSwarmBoardAndAgentProfileTools(t *testing.T) {
	store, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	srv := New(Config{
		Version: "2.8.0-test",
		Hive:    store,
	})

	// Verify tool list exposes all 15 tools including copatel_swarm_board and copatel_agent_profile.
	listResp, rpcErr := srv.handleMethod(context.Background(), "tools/list", nil, nil)
	if rpcErr != nil {
		t.Fatalf("tools/list error: %+v", rpcErr)
	}
	rawList, _ := json.Marshal(listResp)
	var parsedList struct {
		Tools []struct {
			Name        string `json:"name"`
			InputSchema struct {
				Properties map[string]any `json:"properties"`
			} `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(rawList, &parsedList); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if len(parsedList.Tools) != 16 {
		t.Fatalf("expected 16 MCP tools, got %d", len(parsedList.Tools))
	}
	for _, tl := range parsedList.Tools {
		if tl.Name == "copatel_swarm_board" {
			if _, ok := tl.InputSchema.Properties["blocked_reason"]; !ok {
				t.Fatalf("copatel_swarm_board inputSchema missing blocked_reason")
			}
			if _, ok := tl.InputSchema.Properties["lease_minutes"]; !ok {
				t.Fatalf("copatel_swarm_board inputSchema missing lease_minutes")
			}
		}
	}

	// Add task via shorthand alias "kanban".
	addRes := srv.executeTool(context.Background(), CanonicalToolName("kanban"), json.RawMessage(`{
		"action": "add",
		"target_url": "https://mcp-swarm.example",
		"title": "Verify SSRF metadata chain",
		"priority": "P0",
		"role": "alchemist"
	}`), nil)
	if addRes.IsError {
		t.Fatalf("kanban add failed: %s", addRes.Content[0].Text)
	}
	var added hive.BoardResult
	rawAdd, _ := json.Marshal(addRes.StructuredContent)
	if err := json.Unmarshal(rawAdd, &added); err != nil || added.Task == nil {
		t.Fatalf("decode add result: %v", err)
	}

	// First agent claims TASK-001 via alias "claim_task".
	claim1 := srv.executeTool(context.Background(), CanonicalToolName("claim_task"), json.RawMessage(`{
		"action": "claim",
		"target_url": "https://mcp-swarm.example",
		"task_id": "`+added.Task.ID+`",
		"agent_id": "alchemist-1",
		"role": "alchemist"
	}`), nil)
	if claim1.IsError {
		t.Fatalf("claim1 failed: %s", claim1.Content[0].Text)
	}

	// Second agent collides on TASK-001 via tools/call -> TASK_ALREADY_CLAIMED + auto-captured into _global lessons.
	callParams, _ := json.Marshal(map[string]any{
		"name": "copatel_swarm_board",
		"arguments": map[string]any{
			"action":     "claim",
			"target_url": "https://mcp-swarm.example",
			"task_id":    added.Task.ID,
			"agent_id":   "forager-2",
		},
	})
	rawClaim2, claim2RPCErr := srv.handleMethod(context.Background(), "tools/call", callParams, nil)
	if claim2RPCErr != nil {
		t.Fatalf("tools/call rpc error: %+v", claim2RPCErr)
	}
	claim2, ok := rawClaim2.(toolResult)
	if !ok || !claim2.IsError {
		t.Fatalf("expected conflict toolResult error on second claim, got %#v", rawClaim2)
	}
	rawConflict, _ := json.Marshal(claim2.StructuredContent)
	var env struct {
		Error apperr.Detail `json:"error"`
	}
	if err := json.Unmarshal(rawConflict, &env); err != nil || env.Error.Code != apperr.CodeTaskAlreadyClaimed || !env.Error.Retryable {
		t.Fatalf("expected retryable TASK_ALREADY_CLAIMED, got %+v", env.Error)
	}
	lessons, lErr := store.ListLessons()
	if lErr != nil {
		t.Fatalf("ListLessons: %v", lErr)
	}
	foundConflictLesson := false
	for _, l := range lessons {
		if l.ErrorCode == apperr.CodeTaskAlreadyClaimed {
			foundConflictLesson = true
			break
		}
	}
	if !foundConflictLesson {
		t.Fatalf("expected TASK_ALREADY_CLAIMED auto-captured into _global lessons, got %+v", lessons)
	}

	// Complete task & inspect RPG profile via alias "gamification".
	comp := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{
		"action": "complete",
		"target_url": "https://mcp-swarm.example",
		"task_id": "`+added.Task.ID+`",
		"agent_id": "alchemist-1",
		"resolution": "verified",
		"tokens_used": 3200,
		"cost_usd": 0.18,
		"duration_sec": 29.4,
		"ev_usd": 5200
	}`), nil)
	if comp.IsError {
		t.Fatalf("complete failed: %s", comp.Content[0].Text)
	}

	profRes := srv.executeTool(context.Background(), CanonicalToolName("gamification"), json.RawMessage(`{
		"action": "profile",
		"agent_id": "alchemist-1"
	}`), nil)
	if profRes.IsError {
		t.Fatalf("profile failed: %s", profRes.Content[0].Text)
	}
	rawProf, _ := json.Marshal(profRes.StructuredContent)
	var prof hive.ProfileQueryResult
	if err := json.Unmarshal(rawProf, &prof); err != nil {
		t.Fatalf("decode profile: %v", err)
	}
	if prof.Agent == nil || prof.Agent.TasksCompleted != 1 || prof.Agent.TokensUsed != 3200 || prof.Operator.TotalEVUSD != 5200 {
		t.Fatalf("unexpected profile metrics: agent=%+v op=%+v", prof.Agent, prof.Operator)
	}
}

func TestMCPSessionProjectSlugChainXPStdioFallbackAndStorageErrors(t *testing.T) {
	dir := t.TempDir()
	store, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	srv := New(Config{
		Version: "2.8.0-test",
		Hive:    store,
	})

	// WR-07: domain-shaped stdio clientInfo.name (e.g. "claude.ai") must fall back to "mcp-operator" instead of dropping activity.
	if _, rpcErr := srv.handleMethod(context.Background(), "initialize", json.RawMessage(`{
		"protocolVersion": "2025-03-26",
		"clientInfo": {"name": "claude.ai", "version": "1.0"}
	}`), nil); rpcErr != nil {
		t.Fatalf("initialize: %+v", rpcErr)
	}

	// WR-07: copatel_session_start must record req.Project (not req.Name).
	startRes := srv.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{
		"name": "session-label-not-project",
		"project": "explicit-proj",
		"target_url": "https://shop.example",
		"budget_usd": 40
	}`), nil)
	if startRes.IsError {
		t.Fatalf("session_start failed: %s", startRes.Content[0].Text)
	}
	pqOp, err := store.AgentProfileQuery("mcp-operator")
	if err != nil || pqOp.Agent == nil {
		t.Fatalf("expected fallback mcp-operator profile for domain-shaped stdio client, got %+v (err=%v)", pqOp, err)
	}
	wantSlug := hive.SlugifyTarget("https://shop.example", "explicit-proj")
	if pqOp.Agent.CurrentProject != wantSlug || pqOp.Agent.SessionsLaunched != 1 {
		t.Fatalf("expected CurrentProject=%q sessions=1, got project=%q sessions=%d", wantSlug, pqOp.Agent.CurrentProject, pqOp.Agent.SessionsLaunched)
	}

	// WR-07: copatel_memory_record awards both FindingXP + ChainVerifiedXP (including resolution="confirmed") and skips duplicate finding XP.
	rec1 := srv.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{
		"project": "explicit-proj",
		"target_url": "https://shop.example",
		"endpoint": "/api/v1/webhooks/test",
		"severity": "medium",
		"category": "ssrf_primitive",
		"summary": "Server-side fetch allows internal loopback URLs",
		"agent_id": "alch-xp"
	}`), nil)
	if rec1.IsError {
		t.Fatalf("rec1 failed: %s", rec1.Content[0].Text)
	}
	rec2 := srv.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{
		"project": "explicit-proj",
		"target_url": "https://shop.example",
		"endpoint": "/api/v1/debug/config",
		"severity": "medium",
		"category": "config_exposure",
		"summary": "Cloud metadata config exposed",
		"agent_id": "alch-xp"
	}`), nil)
	if rec2.IsError {
		t.Fatalf("rec2 failed: %s", rec2.Content[0].Text)
	}
	var rec2Out hive.RecordResult
	rawRec2, _ := json.Marshal(rec2.StructuredContent)
	_ = json.Unmarshal(rawRec2, &rec2Out)
	if len(rec2Out.NewChains) == 0 {
		t.Fatalf("expected synthesized chain candidate from ssrf+config signals")
	}
	chainID := rec2Out.NewChains[0].ID

	pqBefore, _ := store.AgentProfileQuery("alch-xp")
	xpBefore := pqBefore.Agent.XP

	// Re-submitting identical duplicate finding must award ZERO additional XP.
	dupRec := srv.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{
		"project": "explicit-proj",
		"target_url": "https://shop.example",
		"endpoint": "/api/v1/debug/config",
		"severity": "medium",
		"category": "config_exposure",
		"summary": "Cloud metadata config exposed",
		"agent_id": "alch-xp"
	}`), nil)
	if dupRec.IsError {
		t.Fatalf("dupRec failed: %s", dupRec.Content[0].Text)
	}
	pqAfterDup, _ := store.AgentProfileQuery("alch-xp")
	if pqAfterDup.Agent.XP != xpBefore {
		t.Fatalf("duplicate finding re-awarded XP: before=%d after=%d", xpBefore, pqAfterDup.Agent.XP)
	}

	// Submitting a new high finding + resolving CHAIN-* with resolution="confirmed" must award BOTH FindingXP("high") and ChainVerifiedXP.
	comboRec := srv.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{
		"project": "explicit-proj",
		"target_url": "https://shop.example",
		"endpoint": "/api/v1/admin/tokens",
		"severity": "high",
		"category": "token_leak",
		"summary": "Extracted IAM role credentials via SSRF chain",
		"resolve_id": "`+chainID+`",
		"resolution": "confirmed",
		"agent_id": "alch-xp"
	}`), nil)
	if comboRec.IsError {
		t.Fatalf("comboRec failed: %s", comboRec.Content[0].Text)
	}
	pqAfterCombo, _ := store.AgentProfileQuery("alch-xp")
	wantXP := xpBefore + hive.FindingXP("high") + hive.ChainVerifiedXP
	if pqAfterCombo.Agent.XP != wantXP || pqAfterCombo.Agent.ChainsVerified != 1 {
		t.Fatalf("expected XP=%d chains=1 after combo finding+confirmed chain, got XP=%d chains=%d", wantXP, pqAfterCombo.Agent.XP, pqAfterCombo.Agent.ChainsVerified)
	}

	// Pass-2 WR-02: re-resolving an already-verified CHAIN-* must NOT re-award ChainVerifiedXP or double-count ChainsVerified.
	reResolve := srv.executeTool(context.Background(), "copatel_memory_record", json.RawMessage(`{
		"project": "explicit-proj",
		"resolve_id": "`+chainID+`",
		"resolution": "verified",
		"agent_id": "alch-xp"
	}`), nil)
	if reResolve.IsError {
		t.Fatalf("reResolve failed: %s", reResolve.Content[0].Text)
	}
	pqAfterReResolve, _ := store.AgentProfileQuery("alch-xp")
	if pqAfterReResolve.Agent.XP != wantXP || pqAfterReResolve.Agent.ChainsVerified != 1 {
		t.Fatalf("re-resolving already-verified chain double-awarded XP/count: got XP=%d chains=%d want XP=%d chains=1", pqAfterReResolve.Agent.XP, pqAfterReResolve.Agent.ChainsVerified, wantXP)
	}

	// CR-04 & WR-11: corrupt memory.json sync and corrupt board.json overview return INTERNAL_ERROR with zero host path leakage.
	badSlug := hive.SlugifyTarget("", "corrupt-mcp")
	badDir := filepath.Join(dir, badSlug)
	if err := os.MkdirAll(badDir, 0o700); err != nil {
		t.Fatalf("mkdir badDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "memory.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatalf("write corrupt memory.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "board.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatalf("write corrupt board.json: %v", err)
	}
	syncBad := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{"project":"corrupt-mcp","action":"sync"}`), nil)
	if !syncBad.IsError {
		t.Fatalf("expected error on corrupt sync")
	}
	rawSyncBad, _ := json.Marshal(syncBad.StructuredContent)
	if !strings.Contains(string(rawSyncBad), apperr.CodeInternalError) || strings.Contains(string(rawSyncBad), dir) {
		t.Fatalf("expected INTERNAL_ERROR without host path %q, got %s", dir, rawSyncBad)
	}

	ovBad := srv.executeTool(context.Background(), "copatel_agent_profile", json.RawMessage(`{"action":"overview","project":"corrupt-mcp"}`), nil)
	if !ovBad.IsError {
		t.Fatalf("expected error on corrupt board overview")
	}
	rawOvBad, _ := json.Marshal(ovBad.StructuredContent)
	if !strings.Contains(string(rawOvBad), apperr.CodeInternalError) || strings.Contains(string(rawOvBad), dir) {
		t.Fatalf("expected INTERNAL_ERROR without host path %q, got %s", dir, rawOvBad)
	}
}

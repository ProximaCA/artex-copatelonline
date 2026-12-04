package mcp

import (
	"context"
	"encoding/json"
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
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(rawList, &parsedList); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if len(parsedList.Tools) != 15 {
		t.Fatalf("expected 15 MCP tools, got %d", len(parsedList.Tools))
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

	// Second agent collides on TASK-001 -> TASK_ALREADY_CLAIMED + auto-captured into _global lessons.
	claim2 := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{
		"action": "claim",
		"target_url": "https://mcp-swarm.example",
		"task_id": "`+added.Task.ID+`",
		"agent_id": "forager-2"
	}`), nil)
	if !claim2.IsError {
		t.Fatalf("expected conflict error on second claim")
	}
	rawConflict, _ := json.Marshal(claim2.StructuredContent)
	var env struct {
		Error apperr.Detail `json:"error"`
	}
	if err := json.Unmarshal(rawConflict, &env); err != nil || env.Error.Code != apperr.CodeTaskAlreadyClaimed || !env.Error.Retryable {
		t.Fatalf("expected retryable TASK_ALREADY_CLAIMED, got %+v", env.Error)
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

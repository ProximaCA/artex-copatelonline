package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
)

func (s *Server) executeSwarmBoardTool(ctx context.Context, rawArgs json.RawMessage, httpReq *http.Request) toolResult {
	if !s.canAccessProject(httpReq) {
		return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
	}
	var in hive.BoardInput
	if err := json.Unmarshal(rawArgs, &in); err != nil {
		return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass action (status|sync|add|claim|complete|release|block|post|handoff) and target_url/project/session_id.", false))
	}
	var sessMissed bool
	in.TargetURL, in.Project, sessMissed = s.resolveProjectTarget(in.TargetURL, in.Project, in.SessionID)
	if sessMissed {
		return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+strings.TrimSpace(in.SessionID), "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
	}
	if in.TargetURL == "" && in.Project == "" {
		return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "target_url, project, or session_id is required", "Provide target_url (or target/project/session_id) for the shared Kanban board.", false))
	}
	if s.cfg.MeshClient != nil {
		res, meshErr := s.syncMeshBoardOp(ctx, in)
		if meshErr != nil {
			return errToolDetail(*meshErr)
		}
		if res.Action == "claim" || res.Action == "complete" || res.Action == "handoff" {
			res.SessionResume = s.refreshUsefulCheckpoint(ctx, httpReq, in.SessionID, in.TargetURL, res.ProjectSlug, "", "swarm board "+res.Action)
		}
		return okTool(res)
	}
	res, err := s.cfg.Hive.SwarmBoardOp(in)
	if err != nil {
		var conflict *hive.TaskClaimConflictError
		if errors.As(err, &conflict) {
			hint := "Call copatel_swarm_board(action=\"claim\") without task_id to auto-assign the next unclaimed task."
			if conflict.NextTaskID != "" {
				hint = "Claim next available task " + conflict.NextTaskID + " or call copatel_swarm_board(action=\"claim\") without task_id."
			}
			return errToolDetail(apperr.New(apperr.CodeTaskAlreadyClaimed, err.Error(), hint, true))
		}
		if errors.Is(err, hive.ErrStaleFenceEpoch) {
			return errToolDetail(apperr.New("MESH_EPOCH_STALE", err.Error(), "Refresh the task via copatel_swarm_board(action=\"status\") or re-claim to get the latest fence_epoch.", true))
		}
		if errors.Is(err, hive.ErrTaskNotFound) {
			return errToolDetail(apperr.New(apperr.CodeTaskNotFound, err.Error(), "Call copatel_swarm_board(action=\"sync\") or action=\"status\" to list active task IDs.", false))
		}
		if errors.Is(err, hive.ErrBoardStorage) {
			return errToolDetail(apperr.New(apperr.CodeInternalError, err.Error(), "Check project board storage directory permissions.", false))
		}
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Check action and required fields (title for add, agent_id for claim, task_id for complete/release/block, message for post/handoff).", false))
	}
	if res.Action == "claim" || res.Action == "complete" || res.Action == "handoff" {
		res.SessionResume = s.refreshUsefulCheckpoint(ctx, httpReq, in.SessionID, in.TargetURL, res.ProjectSlug, "", "swarm board "+res.Action)
	}
	return okTool(res)
}

func (s *Server) executeAgentProfileTool(rawArgs json.RawMessage, httpReq *http.Request) toolResult {
	if !s.canAccessProject(httpReq) {
		return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
	}
	var req struct {
		Action       string  `json:"action"` // profile | overview | record | rename_operator
		AgentID      string  `json:"agent_id"`
		Agent        string  `json:"agent"`
		Role         string  `json:"role"`
		OperatorName string  `json:"operator_name"`
		Name         string  `json:"name"`
		Project      string  `json:"project"`
		ProjectID    string  `json:"project_id"`
		Status       string  `json:"status"`
		TokensUsed   int     `json:"tokens_used"`
		Tokens       int     `json:"tokens"`
		CostUSD      float64 `json:"cost_usd"`
		Cost         float64 `json:"cost"`
		DurationSec  float64 `json:"duration_sec"`
		Duration     float64 `json:"duration"`
		EVUSD        float64 `json:"ev_usd"`
		EV           float64 `json:"ev"`
	}
	if err := json.Unmarshal(rawArgs, &req); err != nil {
		return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass action (profile|overview|record|rename_operator) and optional agent_id.", false))
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "profile"
	}
	agentID := firstNonEmpty(req.AgentID, req.Agent)
	project := firstNonEmpty(req.Project, req.ProjectID)
	opName := firstNonEmpty(req.OperatorName, req.Name)

	switch action {
	case "profile", "leaderboard", "status":
		res, err := s.cfg.Hive.AgentProfileQuery(agentID)
		if err != nil {
			if errors.Is(err, hive.ErrProfileStorage) {
				return errToolDetail(apperr.New(apperr.CodeInternalError, err.Error(), "Check _global/agents.json storage permissions.", false))
			}
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		}
		return okTool(res)
	case "overview":
		ov, err := s.cfg.Hive.SwarmOverview(project)
		if err != nil {
			if errors.Is(err, hive.ErrProfileStorage) || errors.Is(err, hive.ErrBoardStorage) {
				return errToolDetail(apperr.New(apperr.CodeInternalError, err.Error(), "Check project storage permissions.", false))
			}
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		}
		return okTool(ov)
	case "record", "rename_operator":
		tokens := req.TokensUsed
		if tokens == 0 {
			tokens = req.Tokens
		}
		cost := req.CostUSD
		if cost == 0 {
			cost = req.Cost
		}
		dur := req.DurationSec
		if dur == 0 {
			dur = req.Duration
		}
		ev := req.EVUSD
		if ev == 0 {
			ev = req.EV
		}
		if agentID == "" && opName == "" {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "agent_id or operator_name is required", "Pass agent_id (to record telemetry) or operator_name (to customize the home operator character).", false))
		}
		if err := s.cfg.Hive.RecordAgentActivity(hive.AgentActivityInput{
			AgentID:      agentID,
			Role:         req.Role,
			OperatorName: opName,
			ProjectSlug:  project,
			Status:       req.Status,
			TokensUsed:   tokens,
			CostUSD:      cost,
			DurationSec:  dur,
			EVUSD:        ev,
		}); err != nil {
			if errors.Is(err, hive.ErrProfileStorage) {
				return errToolDetail(apperr.New(apperr.CodeInternalError, err.Error(), "Check _global/agents.json storage permissions.", false))
			}
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		}
		res, err := s.cfg.Hive.AgentProfileQuery(agentID)
		if err != nil {
			return errToolDetail(apperr.New(apperr.CodeInternalError, err.Error(), "", false))
		}
		res.Action = action
		return okTool(res)
	default:
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "invalid action: "+req.Action, "Expected profile, overview, record, or rename_operator.", false))
	}
}

func (s *Server) recordMCPAgentActivity(httpReq *http.Request, in hive.AgentActivityInput) {
	if s == nil || s.cfg.Hive == nil || !s.canAccessProject(httpReq) {
		return
	}
	if hive.SanitizeAgentID(in.AgentID) == "" {
		in.AgentID = s.defaultAgentActor(httpReq)
	}
	_ = s.cfg.Hive.RecordAgentActivity(in)
}

func (s *Server) defaultAgentActor(httpReq *http.Request) string {
	if c := hive.SanitizeAgentID(s.clientFor(httpReq)); c != "" {
		return c
	}
	return "mcp-operator"
}

func swarmToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "copatel_swarm_board",
			"description": "Shared 3-column Swarm Kanban Taskbar (todo / in_progress / done) with atomic lease-locked task claiming, auto-sync from CHAIN-*/LEAD-*/brainstorm consensus, and inter-agent relay/handoff comms. Prevents parallel agent collisions. Tool aliases: swarm_board, taskbar, kanban, todo, swarm_chat, claim_task.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":         map[string]any{"type": "string", "enum": []string{"status", "sync", "add", "claim", "heartbeat", "update", "complete", "release", "block", "post", "handoff"}, "description": "Kanban/relay action (default: status)"},
					"target_url":     map[string]any{"type": "string", "description": "Target URL (aliases: target, url)"},
					"project":        map[string]any{"type": "string", "description": "Project slug or key (alias: project_id)"},
					"session_id":     map[string]any{"type": "string", "description": "Active guard session ID (alias: id)"},
					"task_id":        map[string]any{"type": "string", "description": "Task ID (TASK-xxx; omit on claim to auto-assign highest-priority unclaimed task for your role)"},
					"title":          map[string]any{"type": "string", "description": "Task title (required for add)"},
					"description":    map[string]any{"type": "string", "description": "Optional task details"},
					"priority":       map[string]any{"type": "string", "enum": []string{"P0", "P1", "P2", "P3"}, "description": "Task priority (default: P2)"},
					"role":           map[string]any{"type": "string", "enum": []string{"scout", "forager", "alchemist", "critic", "guard"}, "description": "Colony role affinity"},
					"agent_id":       map[string]any{"type": "string", "description": "Calling agent identifier (aliases: agent, from_agent)"},
					"to_agent":       map[string]any{"type": "string", "description": "Recipient agent ID for post/handoff (or 'all')"},
					"linked_item_id": map[string]any{"type": "string", "description": "Optional CHAIN-xxx or LEAD-xxx link (alias: source_id)"},
					"message":        map[string]any{"type": "string", "description": "Relay message or completion/blocker note (aliases: body, note)"},
					"kind":           map[string]any{"type": "string", "enum": []string{"note", "handoff", "blocker", "alert", "celebrate"}, "description": "Relay message kind"},
					"blocked_reason": map[string]any{"type": "string", "description": "Reason why the task is blocked (alias: reason)"},
					"lease_minutes":  map[string]any{"type": "integer", "description": "Optional task lease duration in minutes (1-180, default: 15)"},
					"resolution":     map[string]any{"type": "string", "enum": []string{"verified", "ruled_out", "completed"}, "description": "Resolution when completing a task"},
					"tokens_used":    map[string]any{"type": "integer", "description": "Tokens spent on this task (alias: tokens)"},
					"cost_usd":       map[string]any{"type": "number", "description": "USD cost spent on this task (alias: cost)"},
					"duration_sec":   map[string]any{"type": "number", "description": "Wall-clock seconds spent on this task (alias: duration)"},
					"ev_usd":         map[string]any{"type": "number", "description": "Estimated expected value captured in USD (alias: ev)"},
					"fence_epoch":    map[string]any{"type": "integer", "description": "Optional monotonic fencing epoch for split-brain safe updates/heartbeats/releases/completions (aliases: epoch, fencing_token)"},
				},
			},
		},
		{
			"name":        "copatel_agent_profile",
			"description": "Swarm Gamification RPG Profiles, procedural pixel-art character sheets, XP/Levels, 8-node Achievement Tree Branch, and Business Analytics (agents launched, duration, tasks, tokens, USD cost, EV/ROI). Tool aliases: agent_profile, gamification, xp, achievements, swarm_stats, leaderboard.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":        map[string]any{"type": "string", "enum": []string{"profile", "overview", "record", "rename_operator"}, "description": "Operation (default: profile)"},
					"agent_id":      map[string]any{"type": "string", "description": "Optional agent ID to inspect or update (alias: agent)"},
					"role":          map[string]any{"type": "string", "enum": []string{"scout", "forager", "alchemist", "critic", "guard"}, "description": "Agent caste role"},
					"operator_name": map[string]any{"type": "string", "description": "Custom display name for your home operator RPG character"},
					"project":       map[string]any{"type": "string", "description": "Optional project slug for overview"},
					"status":        map[string]any{"type": "string", "enum": []string{"working", "idle", "blocked"}, "description": "Agent live status"},
					"tokens_used":   map[string]any{"type": "integer", "description": "Incremental tokens used"},
					"cost_usd":      map[string]any{"type": "number", "description": "Incremental USD cost"},
					"duration_sec":  map[string]any{"type": "number", "description": "Incremental duration in seconds"},
					"ev_usd":        map[string]any{"type": "number", "description": "Incremental expected value captured in USD"},
				},
			},
		},
	}
}

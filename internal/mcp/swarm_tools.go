package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func (s *Server) executeSwarmBoardTool(ctx context.Context, rawArgs json.RawMessage, httpReq *http.Request) toolResult {
	if !s.canAccessProject(httpReq) {
		return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
	}
	var in hive.BoardInput
	if err := json.Unmarshal(rawArgs, &in); err != nil {
		return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass action (status|sync|add|claim|reclaim|resume|checkpoint|complete|release|block|post|handoff) and target_url/project/session_id.", false))
	}
	var viewOpts struct {
		IncludeBoard *bool `json:"include_board"`
	}
	_ = json.Unmarshal(rawArgs, &viewOpts)
	if strings.TrimSpace(in.Project) == "" {
		in.Project = extractSlugAlias(rawArgs)
	}
	var sessMissed bool
	in.TargetURL, in.Project, sessMissed = s.resolveProjectTarget(in.TargetURL, in.Project, in.SessionID)
	if sessMissed {
		return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+strings.TrimSpace(in.SessionID), "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
	}
	if in.TargetURL == "" && in.Project == "" {
		return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "target_url, project, or session_id is required", "Provide target_url (or target/project/slug/session_id) for the shared Kanban board.", false))
	}
	if s.cfg.MeshClient != nil {
		res, meshErr := s.syncMeshBoardOp(ctx, in)
		if meshErr != nil {
			return errToolDetail(*meshErr)
		}
		if shouldRefreshBoardCheckpoint(res) {
			res.SessionResume = s.refreshUsefulCheckpoint(ctx, httpReq, in.SessionID, in.TargetURL, res.ProjectSlug, "", "swarm board "+res.Action)
		}
		if !shouldIncludeFullBoard(res.Action, viewOpts.IncludeBoard) {
			compactBoardResultForMCP(&res)
		}
		return okTool(res)
	}
	res, err := s.cfg.Hive.SwarmBoardOp(in)
	if err != nil {
		var conflict *hive.TaskClaimConflictError
		if errors.As(err, &conflict) {
			hint := "Call copatel_swarm_board(action=\"claim\") without task_id for the next unclaimed task, or pass restore_token with action=\"resume\" to take over a timed-out worker's lease."
			if conflict.NextTaskID != "" {
				hint = "Claim next available task " + conflict.NextTaskID + ", or pass restore_token with action=\"resume\" to take over a timed-out worker's lease."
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
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Check action and required fields (title for add, agent_id for claim/reclaim/resume, task_id for checkpoint/complete/release/block, message for post/handoff).", false))
	}
	if shouldRefreshBoardCheckpoint(res) {
		res.SessionResume = s.refreshUsefulCheckpoint(ctx, httpReq, in.SessionID, in.TargetURL, res.ProjectSlug, "", "swarm board "+res.Action)
	}
	if !shouldIncludeFullBoard(res.Action, viewOpts.IncludeBoard) {
		compactBoardResultForMCP(&res)
	}
	return okTool(res)
}

func shouldIncludeFullBoard(action string, explicit *bool) bool {
	if explicit != nil {
		return *explicit
	}
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "", "status", "sync":
		return true
	default:
		return false
	}
}

func compactBoardResultForMCP(res *hive.BoardResult) {
	if res == nil {
		return
	}
	res.Board.Tasks = []hive.SwarmTask{}
	if len(res.Board.Messages) > 5 {
		res.Board.Messages = res.Board.Messages[len(res.Board.Messages)-5:]
	}
	if res.NextRecommendedTask != nil && res.NextRecommendedTask.ResumeBody != nil {
		cp := *res.NextRecommendedTask
		cp.ResumeBody = nil
		res.NextRecommendedTask = &cp
	}
}

func shouldRefreshBoardCheckpoint(res hive.BoardResult) bool {
	if res.ClaimStatus == "no_claimable_tasks" {
		return false
	}
	switch res.Action {
	case "claim", "reclaim", "resume":
		return res.Task != nil
	case "checkpoint", "complete", "handoff":
		return true
	default:
		return false
	}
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
		ProjectSlug  string  `json:"project_slug"`
		Slug         string  `json:"slug"`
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
	project := firstNonEmpty(req.Project, req.ProjectID, req.ProjectSlug, req.Slug)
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

func (s *Server) executeHiveBrainstormTool(ctx context.Context, rawArgs json.RawMessage, httpReq *http.Request) toolResult {
	if !s.canAccessProject(httpReq) {
		return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
	}
	var in hive.BrainstormInput
	if err := json.Unmarshal(rawArgs, &in); err != nil {
		return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass action (open|propose|vote|converge|status) and target_url/project/session_id.", false))
	}
	if strings.TrimSpace(in.Project) == "" {
		in.Project = extractSlugAlias(rawArgs)
	}
	var sessMissed bool
	in.TargetURL, in.Project, sessMissed = s.resolveProjectTarget(in.TargetURL, in.Project, in.SessionID)
	if sessMissed {
		return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+strings.TrimSpace(in.SessionID), "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
	}
	if in.TargetURL == "" && in.Project == "" {
		return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "target_url, project, or session_id is required", "Provide target_url, project, or session_id for the brainstorm board.", false))
	}
	if s.cfg.MeshClient != nil {
		bar, meshErr := s.syncMeshBrainstormOp(ctx, in)
		if meshErr != nil {
			return errToolDetail(*meshErr)
		}
		return okTool(buildBrainstormResponse(bar, in))
	}
	bar, err := s.cfg.Hive.Brainstorm(in)
	if err != nil {
		switch {
		case errors.Is(err, hive.ErrBrainstormNotFound):
			return errToolDetail(apperr.New(apperr.CodeBrainstormNotFound, err.Error(), "Call copatel_hive_brainstorm with action=\"open\" first.", false))
		case errors.Is(err, hive.ErrAlreadySpokeInRound):
			return errToolDetail(apperr.New(apperr.CodeAlreadySpokeInRound, err.Error(), "Wait for other colony seats to speak or set advance_round=true to start the next round.", false))
		default:
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Check brainstorm parameters.", false))
		}
	}
	return okTool(buildBrainstormResponse(bar, in))
}

func (s *Server) executeRCIProposeTool(rawArgs json.RawMessage, httpReq *http.Request) toolResult {
	if !s.canAccessProject(httpReq) {
		return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
	}
	var req struct {
		Project     string `json:"project"`
		ProjectID   string `json:"project_id"`
		ProjectSlug string `json:"project_slug"`
		Slug        string `json:"slug"`
		TargetURL   string `json:"target_url"`
		Target      string `json:"target"`
		URL         string `json:"url"`
		SessionID   string `json:"session_id"`
		ID          string `json:"id"`
	}
	if err := json.Unmarshal(rawArgs, &req); err != nil {
		return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass session_id, project, or target_url.", false))
	}
	sid := firstNonEmpty(req.SessionID, req.ID)
	targetURL, proj, sessMissed := s.resolveProjectTarget(firstNonEmpty(req.TargetURL, req.Target, req.URL), firstNonEmpty(req.Project, req.ProjectID, req.ProjectSlug, req.Slug), sid)
	if sessMissed {
		return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
	}
	if targetURL == "" && proj == "" {
		return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "Provide session_id, target_url, or project.", false))
	}
	bundle, err := s.cfg.Hive.ExportRCIBundle(targetURL, proj)
	if err != nil {
		if errors.Is(err, hive.ErrProjectNotFound) {
			return errToolDetail(apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record engineering improvement signals in task_mode=improve first.", false))
		}
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Verify project identifier.", false))
	}
	return okTool(bundle)
}

func (s *Server) executeRCICycleTool(ctx context.Context, rawArgs json.RawMessage, httpReq *http.Request) toolResult {
	if !s.canAccessProject(httpReq) {
		return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
	}
	var req struct {
		Action         string `json:"action"`
		Project        string `json:"project"`
		ProjectID      string `json:"project_id"`
		ProjectSlug    string `json:"project_slug"`
		Slug           string `json:"slug"`
		TargetURL      string `json:"target_url"`
		Target         string `json:"target"`
		URL            string `json:"url"`
		SessionID      string `json:"session_id"`
		ID             string `json:"id"`
		AutoBrainstorm bool   `json:"auto_brainstorm"`
		ExportRCI2     bool   `json:"export_rci2"`
	}
	if err := json.Unmarshal(rawArgs, &req); err != nil {
		return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass session_id, project, or target_url.", false))
	}
	sid := firstNonEmpty(req.SessionID, req.ID)
	targetURL, proj, sessMissed := s.resolveProjectTarget(firstNonEmpty(req.TargetURL, req.Target, req.URL), firstNonEmpty(req.Project, req.ProjectID, req.ProjectSlug, req.Slug), sid)
	if sessMissed {
		return errToolDetail(apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session with copatel_session_start or pass target_url/project explicitly.", false))
	}
	if targetURL == "" && proj == "" {
		return errToolDetail(apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "Provide session_id, target_url, or project.", false))
	}
	var (
		activeSess *validator.Session
		snapPtr    *validator.SessionSnapshot
	)
	if sid != "" {
		if sess, ok := s.cfg.Registry.Get(sid); ok {
			activeSess = sess
			snap := sess.Snapshot()
			snapPtr = &snap
		}
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "cycle"
	}
	slug := hive.SlugifyTarget(targetURL, proj)
	if s.cfg.MeshClient != nil && (action == "cycle" || action == "diagnose" || action == "status" || action == "reset") {
		out, pol, meshErr := s.syncMeshRCICycle(ctx, action, targetURL, proj, snapPtr, req.AutoBrainstorm, req.ExportRCI2)
		if meshErr != nil {
			return errToolDetail(*meshErr)
		}
		if action == "reset" && activeSess != nil {
			_ = activeSess.RebalanceWaveCaps(0)
			_ = s.refreshUsefulCheckpoint(ctx, httpReq, sid, targetURL, slug, "", "reset RCI wave caps")
		}
		if action == "cycle" {
			if pol != nil {
				s.applyRCIPolicyToProjectSessions(slug, *pol)
			}
			s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
				Role:        hive.RoleAlchemist,
				ProjectSlug: slug,
				Status:      "working",
				RCICycles:   1,
			})
			_ = s.refreshUsefulCheckpoint(ctx, httpReq, sid, targetURL, slug, "", "completed RCI cycle")
		}
		return okTool(out)
	}
	switch action {
	case "status":
		st, err := s.cfg.RCI.Status(slug)
		if err != nil {
			if errors.Is(err, rci.ErrStateNotFound) {
				return errToolDetail(apperr.New(apperr.CodeProjectNotFound, err.Error(), "Run copatel_rci_cycle with action=\"cycle\" first.", false))
			}
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		}
		return okTool(st)
	case "reset":
		st, err := s.cfg.RCI.Reset(slug)
		if err != nil {
			if errors.Is(err, rci.ErrStateNotFound) {
				return errToolDetail(apperr.New(apperr.CodeProjectNotFound, err.Error(), "Run copatel_rci_cycle with action=\"cycle\" first.", false))
			}
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		}
		if activeSess != nil {
			_ = activeSess.RebalanceWaveCaps(0)
			_ = s.refreshUsefulCheckpoint(ctx, httpReq, sid, targetURL, slug, "", "reset RCI wave caps")
		}
		return okTool(st)
	case "diagnose":
		pm, err := s.cfg.Hive.LoadExisting(targetURL, proj)
		if err != nil {
			if errors.Is(err, hive.ErrProjectNotFound) && snapPtr != nil {
				pm = hive.ProjectMemory{ProjectSlug: slug, TargetURL: targetURL}
			} else if errors.Is(err, hive.ErrProjectNotFound) {
				return errToolDetail(apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record findings or pass an active session_id.", false))
			} else {
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
			}
		}
		return okTool(rci.Diagnose(pm, snapPtr))
	case "cycle":
		pm, err := s.cfg.Hive.LoadExisting(targetURL, proj)
		if err != nil {
			if errors.Is(err, hive.ErrProjectNotFound) && snapPtr != nil {
				pm, err = s.cfg.Hive.LoadOrInitWithMode(targetURL, proj, "")
			}
			if err != nil {
				if errors.Is(err, hive.ErrProjectNotFound) {
					return errToolDetail(apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record findings or pass an active session_id first.", false))
				}
				return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
			}
		}
		rep, err := s.cfg.RCI.Cycle(rci.CycleInput{
			Memory:     pm,
			Session:    snapPtr,
			ExportRCI2: req.ExportRCI2,
		})
		if err != nil {
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		}
		if activeSess != nil {
			updatedPlan := activeSess.RebalanceWaveCaps(pm.Stats.PendingChains)
			if pm.Stats.PendingChains > 0 && updatedPlan.EnableChains {
				rep.RebalancedPlan = &updatedPlan
			}
		}
		s.applyRCIPolicyToProject(pm.ProjectSlug, rep.Policy)
		if req.AutoBrainstorm {
			rci.PostCycleBrainstorm(s.cfg.Hive, s.cfg.RCI, targetURL, proj, &rep)
		}
		s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
			Role:        hive.RoleAlchemist,
			ProjectSlug: pm.ProjectSlug,
			Status:      "working",
			RCICycles:   1,
		})
		_ = s.refreshUsefulCheckpoint(ctx, httpReq, sid, targetURL, pm.ProjectSlug, pm.TaskMode, "completed RCI cycle")
		return okTool(rep)
	default:
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "invalid action: "+req.Action, "Expected cycle, diagnose, status, or reset.", false))
	}
}

func (s *Server) executeLessonRecordTool(ctx context.Context, rawArgs json.RawMessage, httpReq *http.Request) toolResult {
	if !s.canAccessProject(httpReq) {
		return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
	}
	var in hive.LessonInput
	if err := json.Unmarshal(rawArgs, &in); err != nil {
		return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass action (list|record) or mistake/correct_usage fields.", false))
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		if strings.TrimSpace(in.Mistake) == "" && strings.TrimSpace(in.CorrectUsage) == "" {
			action = "list"
		} else {
			action = "record"
		}
	}
	switch action {
	case "list":
		if s.cfg.MeshClient != nil {
			in.Action = "list"
			out, meshErr := s.syncMeshLessonOp(ctx, in)
			if meshErr != nil {
				return errToolDetail(*meshErr)
			}
			return okTool(out)
		}
		lessons, err := s.cfg.Hive.ListLessons()
		if err != nil {
			return errToolDetail(apperr.New(apperr.CodeInternalError, err.Error(), "Check global lessons storage.", false))
		}
		return okTool(map[string]any{
			"lessons":    lessons,
			"cheatsheet": s.cfg.Hive.TopCheatsheetLines(10),
		})
	case "record":
		in.Action = "record"
		in.AutoCaptured = false
		if s.cfg.MeshClient != nil {
			out, meshErr := s.syncMeshLessonOp(ctx, in)
			if meshErr != nil {
				return errToolDetail(*meshErr)
			}
			s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
				AgentID:            in.AgentID,
				Role:               hive.RoleCritic,
				Status:             "working",
				LessonsContributed: 1,
			})
			return okTool(out)
		}
		saved, err := s.cfg.Hive.RecordLesson(in)
		if err != nil {
			if errors.Is(err, hive.ErrLessonStorage) {
				return errToolDetail(apperr.New(apperr.CodeInternalError, err.Error(), "Check global lessons storage.", false))
			}
			return errToolDetail(apperr.New(apperr.CodeInvalidArgument, err.Error(), "Provide mistake (or error) and correct_usage (or fix/hint).", false))
		}
		s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
			AgentID:            in.AgentID,
			Role:               hive.RoleCritic,
			Status:             "working",
			LessonsContributed: 1,
		})
		return okTool(map[string]any{
			"lesson":     saved,
			"cheatsheet": s.cfg.Hive.TopCheatsheetLines(10),
		})
	default:
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "invalid action: "+in.Action, "Expected list or record.", false))
	}
}

func swarmToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "copatel_swarm_board",
			"description": "Shared 3-column Swarm Kanban board with lease-locked claims, structured task resume checkpoints (reclaim/resume/checkpoint), and relay comms.",
			"annotations": statefulAnnotations(),
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"action"},
				"properties": map[string]any{
					"action":         map[string]any{"type": "string", "enum": []string{"status", "sync", "add", "claim", "reclaim", "resume", "checkpoint", "heartbeat", "update", "complete", "release", "block", "post", "handoff"}},
					"target_url":     map[string]any{"type": "string"},
					"project":        map[string]any{"type": "string"},
					"session_id":     map[string]any{"type": "string"},
					"task_id":        map[string]any{"type": "string"},
					"title":          map[string]any{"type": "string"},
					"description":    map[string]any{"type": "string"},
					"priority":       map[string]any{"type": "string", "enum": []string{"P0", "P1", "P2", "P3"}},
					"role":           map[string]any{"type": "string", "enum": enumRoles},
					"agent_id":       map[string]any{"type": "string"},
					"to_agent":       map[string]any{"type": "string"},
					"linked_item_id": map[string]any{"type": "string"},
					"message":        map[string]any{"type": "string"},
					"kind":           map[string]any{"type": "string", "enum": []string{"note", "handoff", "blocker", "alert", "celebrate"}},
					"blocked_reason": map[string]any{"type": "string"},
					"lease_minutes":  map[string]any{"type": "integer"},
					"strict_role":    map[string]any{"type": "boolean", "description": "On claim, only match tasks with exact role"},
					"include_board":  map[string]any{"type": "boolean", "description": "Include full board tasks on mutations (default false)"},
					"resolution":     map[string]any{"type": "string", "enum": []string{"verified", "ruled_out", "completed"}},
					"tokens_used":    map[string]any{"type": "integer"},
					"cost_usd":       map[string]any{"type": "number"},
					"duration_sec":   map[string]any{"type": "number"},
					"ev_usd":         map[string]any{"type": "number"},
					"fence_epoch":    map[string]any{"type": "integer"},
					"restore_token":  map[string]any{"type": "string", "description": "Valid crt1.* token authorizing immediate crash-recovery takeover on action=resume|reclaim"},
					"exploration_id": map[string]any{"type": "string"},
					"resume_body": map[string]any{
						"type":        "object",
						"description": "Structured task progress snapshot for checkpoint/reclaim/resume",
						"properties": map[string]any{
							"facts": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							"leads": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							"dead_ends": map[string]any{
								"type": "array",
								"items": map[string]any{
									"type": "object",
									"properties": map[string]any{
										"endpoint":    map[string]any{"type": "string"},
										"method":      map[string]any{"type": "string"},
										"reason":      map[string]any{"type": "string"},
										"status_code": map[string]any{"type": "integer"},
									},
								},
							},
							"scratchpad":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							"last_step":     map[string]any{"type": "string"},
							"last_endpoint": map[string]any{"type": "string"},
						},
					},
				},
			},
		},
		{
			"name":        "copatel_agent_profile",
			"description": "Swarm RPG profiles, XP/levels, achievement tree, and fleet business analytics (tokens, cost, EV/ROI).",
			"annotations": statefulAnnotations(),
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":        map[string]any{"type": "string", "enum": []string{"profile", "overview", "record", "rename_operator"}},
					"agent_id":      map[string]any{"type": "string"},
					"role":          map[string]any{"type": "string", "enum": enumRoles},
					"operator_name": map[string]any{"type": "string"},
					"project":       map[string]any{"type": "string"},
					"status":        map[string]any{"type": "string", "enum": []string{"working", "idle", "blocked"}},
					"tokens_used":   map[string]any{"type": "integer"},
					"cost_usd":      map[string]any{"type": "number"},
					"duration_sec":  map[string]any{"type": "number"},
					"ev_usd":        map[string]any{"type": "number"},
				},
			},
		},
	}
}

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

type mcpSessionRestoreArgs struct {
	ExplorationID string  `json:"exploration_id"`
	Exploration   string  `json:"exploration"`
	RestoreToken  string  `json:"restore_token"`
	ResumeToken   string  `json:"resume_token"`
	Token         string  `json:"token"`
	TargetURL     string  `json:"target_url"`
	Target        string  `json:"target"`
	URL           string  `json:"url"`
	Project       string  `json:"project"`
	ProjectID     string  `json:"project_id"`
	BudgetUSD     float64 `json:"budget_usd"`
	Budget        float64 `json:"budget"`
	TokenBudget   int64   `json:"token_budget"`
	Tokens        int64   `json:"tokens"`
	MaxWorkers    int     `json:"max_workers"`
	Workers       int     `json:"workers"`
	AgentID       string  `json:"agent_id"`
	Agent         string  `json:"agent"`
	Role          string  `json:"role"`
}

func (a mcpSessionRestoreArgs) resolvedExplorationID() string {
	return firstNonEmpty(a.ExplorationID, a.Exploration)
}

func (a mcpSessionRestoreArgs) resolvedRestoreToken() string {
	return firstNonEmpty(a.RestoreToken, a.ResumeToken, a.Token)
}

func (a mcpSessionRestoreArgs) resolvedTargetURL() string {
	return firstNonEmpty(a.TargetURL, a.Target, a.URL)
}

func (a mcpSessionRestoreArgs) resolvedProject() string {
	return firstNonEmpty(a.Project, a.ProjectID)
}

func (a mcpSessionRestoreArgs) resolvedBudgetUSD() float64 {
	if a.BudgetUSD > 0 {
		return a.BudgetUSD
	}
	return a.Budget
}

func (a mcpSessionRestoreArgs) resolvedTokenBudget() int64 {
	if a.TokenBudget > 0 {
		return a.TokenBudget
	}
	return a.Tokens
}

func (a mcpSessionRestoreArgs) resolvedWorkers() int {
	if a.MaxWorkers > 0 {
		return a.MaxWorkers
	}
	return a.Workers
}

func (s *Server) executeSessionRestoreTool(ctx context.Context, rawArgs json.RawMessage, httpReq *http.Request) toolResult {
	if !s.canAccessProject(httpReq) {
		return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false))
	}
	var req mcpSessionRestoreArgs
	if err := json.Unmarshal(rawArgs, &req); err != nil {
		return errToolDetail(apperr.New(apperr.CodeInvalidJSON, "invalid arguments: "+err.Error(), "Pass exploration_id and restore_token returned by copatel_session_start or useful activity.", false))
	}
	if req.BudgetUSD < 0 || req.Budget < 0 || req.TokenBudget < 0 || req.Tokens < 0 || req.MaxWorkers < 0 || req.Workers < 0 {
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "budget_usd, token_budget, and max_workers must be non-negative", "Provide non-negative numeric values.", false))
	}
	expID := req.resolvedExplorationID()
	tok := req.resolvedRestoreToken()
	if expID == "" {
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "exploration_id is required", "Pass exploration_id alongside restore_token.", false))
	}
	if tok == "" {
		return errToolDetail(apperr.New(apperr.CodeInvalidRestoreToken, "restore_token is required", "Pass the short-lived restore_token issued during prior activity.", false))
	}
	res, err := s.restoreWarmSession(ctx, hive.RestoreInput{
		ExplorationID: expID,
		RestoreToken:  tok,
		TargetURL:     req.resolvedTargetURL(),
		Project:       req.resolvedProject(),
		Workers:       req.resolvedWorkers(),
	}, req.resolvedBudgetUSD(), req.resolvedTokenBudget(), firstNonEmpty(req.AgentID, req.Agent), req.Role, httpReq)
	if err != nil {
		return errToolDetail(classifyRestoreError(err))
	}
	return okTool(res)
}

// tryRestoreInSessionStart implements the session_start extension-point:
// if restore_token is present and alive, restore warm context FIRST; otherwise fall back cleanly when target_url is supplied.
func (s *Server) tryRestoreInSessionStart(ctx context.Context, req planner.PlanRequest, httpReq *http.Request) (toolResult, bool, string) {
	tok := strings.TrimSpace(req.RestoreToken)
	if tok == "" {
		return toolResult{}, false, ""
	}
	if !s.canAccessProject(httpReq) {
		return errToolDetail(apperr.New(apperr.CodeUnauthorized, "admin token required to restore a session over HTTP", "Provide header Authorization: Bearer <COPATEL_ADMIN_TOKEN>.", false)), true, ""
	}
	expID := strings.TrimSpace(req.ExplorationID)
	if expID == "" && (strings.TrimSpace(req.TargetURL) != "" || strings.TrimSpace(req.Project) != "") {
		expID = hive.DefaultExplorationID(hive.SlugifyTarget(req.TargetURL, req.Project))
	}
	if expID == "" {
		if strings.TrimSpace(req.TargetURL) != "" {
			return toolResult{}, false, "missing_exploration_id"
		}
		return errToolDetail(apperr.New(apperr.CodeInvalidArgument, "exploration_id is required when restoring without target_url", "Pass exploration_id with restore_token, or provide target_url for fallback start.", false)), true, ""
	}

	res, err := s.restoreWarmSession(ctx, hive.RestoreInput{
		ExplorationID: expID,
		RestoreToken:  tok,
		TargetURL:     req.TargetURL,
		Project:       req.Project,
		Workers:       req.MaxWorkers,
	}, req.BudgetUSD, req.TokenBudget, "", hive.RoleScout, httpReq)
	if err == nil {
		return okTool(res), true, ""
	}
	if strings.TrimSpace(req.TargetURL) != "" {
		return toolResult{}, false, restoreFallbackCode(err)
	}
	return errToolDetail(classifyRestoreError(err)), true, ""
}

func (s *Server) restoreWarmSession(
	ctx context.Context,
	in hive.RestoreInput,
	overrideBudgetUSD float64,
	overrideTokenBudget int64,
	agentID, role string,
	httpReq *http.Request,
) (bridge.LaunchResult, error) {
	if s.cfg.Hive == nil {
		return bridge.LaunchResult{}, errors.New("hive store is not configured")
	}
	restored, err := s.cfg.Hive.VerifyAndRestoreCheckpoint(in)
	if err != nil {
		return bridge.LaunchResult{}, err
	}

	var (
		plan planner.SwarmPlan
		st   validator.SessionRestoreState
	)
	hasOverride := overrideBudgetUSD > 0 || overrideTokenBudget > 0
	if !hasOverride && restored.Checkpoint.SessionState != nil && restored.Checkpoint.SessionState.Plan.TotalBudgetUSD > 0 {
		plan = restored.Checkpoint.SessionState.Plan
		st = toValidatorRestoreState(restored.Checkpoint)
	} else {
		planReq := planner.PlanRequest{
			TargetURL:   restored.TargetURL,
			Project:     restored.ProjectSlug,
			TaskMode:    restored.TaskMode,
			BudgetUSD:   overrideBudgetUSD,
			TokenBudget: overrideTokenBudget,
			MaxWorkers:  in.Workers,
		}
		if overrideTokenBudget > 0 && overrideBudgetUSD <= 0 {
			planReq.BudgetMode = "tokens"
		}
		if planReq.BudgetUSD <= 0 && planReq.TokenBudget <= 0 {
			planReq.BudgetUSD = 50
		}
		plan = planner.Compute(planReq, s.fetchPool(ctx))
		st = validator.SessionRestoreState{
			TargetURL:     restored.TargetURL,
			ProjectSlug:   restored.ProjectSlug,
			ExplorationID: restored.ExplorationID,
			Plan:          plan,
		}
		if restored.Checkpoint.SessionState != nil {
			// Keep M3 branch history so restored worker never loops on already-tripped branches.
			st.Branches = toValidatorRestoreState(restored.Checkpoint).Branches
		}
	}

	sess := s.cfg.Registry.CreateRestored(plan, st)
	// Persist the newly allocated session ID onto the checkpoint for next-restart lineage.
	savedState := fromValidatorRestoreState(sess.ExportRestoreState())
	if hook, upErr := s.cfg.Hive.UpsertCheckpoint(hive.CheckpointInput{
		ExplorationID:   restored.ExplorationID,
		TargetURL:       restored.TargetURL,
		Project:         restored.ProjectSlug,
		TaskMode:        restored.TaskMode,
		SessionID:       sess.ID,
		ActivitySummary: "restored warm session",
		SessionState:    &savedState,
	}); upErr == nil {
		restored.Hook = hook
	}

	s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
		AgentID:          agentID,
		Role:             role,
		ProjectSlug:      restored.ProjectSlug,
		Status:           "working",
		SessionsLaunched: 1,
	})

	briefCopy := restored.Brief
	warmCopy := restored.WarmContext
	savCopy := restored.Savings
	return bridge.LaunchResult{
		SessionID:            sess.ID,
		ExplorationID:        restored.ExplorationID,
		RestoreToken:         restored.Hook.RestoreToken,
		RestoreExpiresUTC:    restored.Hook.ExpiresUTC,
		Restored:             true,
		ResumedFromSessionID: restored.ResumedFromSessionID,
		Iteration:            restored.Iteration,
		Plan:                 plan,
		ProjectBrief:         &briefCopy,
		WarmContext:          &warmCopy,
		ContextSavings:       &savCopy,
	}, nil
}

func (s *Server) finalizeLaunchedSession(
	sess *validator.Session,
	req planner.PlanRequest,
	plan planner.SwarmPlan,
	res *bridge.LaunchResult,
	fallbackReason string,
	httpReq *http.Request,
) {
	brief := s.attachProjectBrief(sess, req, plan, httpReq)
	res.SessionID = sess.ID
	res.Plan = plan
	res.ProjectBrief = brief
	res.RestoreFallbackReason = fallbackReason

	slug := hive.SlugifyTarget(req.TargetURL, req.Project)
	expID := strings.TrimSpace(req.ExplorationID)
	if expID == "" {
		expID = hive.DefaultExplorationID(slug)
	}
	sess.SetExplorationID(expID)

	if s.cfg.Hive != nil && s.canAccessProject(httpReq) {
		savedState := fromValidatorRestoreState(sess.ExportRestoreState())
		if hook, err := s.cfg.Hive.UpsertCheckpoint(hive.CheckpointInput{
			ExplorationID:   expID,
			TargetURL:       req.TargetURL,
			Project:         slug,
			TaskMode:        req.TaskMode,
			SessionID:       sess.ID,
			ActivitySummary: "session started",
			SessionState:    &savedState,
		}); err == nil {
			res.ExplorationID = hook.ExplorationID
			res.RestoreToken = hook.RestoreToken
			res.RestoreExpiresUTC = hook.ExpiresUTC
			res.Iteration = hook.Iteration
		}
		s.recordMCPAgentActivity(httpReq, hive.AgentActivityInput{
			Role:             hive.RoleScout,
			ProjectSlug:      slug,
			Status:           "working",
			SessionsLaunched: 1,
		})
	}
}

func (s *Server) refreshUsefulCheckpoint(
	httpReq *http.Request,
	sessionID, targetURL, project, taskMode, summary string,
) *hive.RestoreHook {
	if s == nil || s.cfg.Hive == nil || !s.canAccessProject(httpReq) {
		return nil
	}
	var (
		expID      string
		savedState *hive.SavedSessionState
	)
	if sid := strings.TrimSpace(sessionID); sid != "" {
		if sess, ok := s.cfg.Registry.Get(sid); ok && sess != nil {
			expID = sess.Exploration()
			st := fromValidatorRestoreState(sess.ExportRestoreState())
			savedState = &st
			if targetURL == "" || project == "" {
				tURL, pSlug := sess.TargetProject()
				if targetURL == "" {
					targetURL = tURL
				}
				if project == "" {
					project = pSlug
				}
			}
		}
	}
	if strings.TrimSpace(targetURL) == "" && strings.TrimSpace(project) == "" {
		return nil
	}
	hook, err := s.cfg.Hive.UpsertCheckpoint(hive.CheckpointInput{
		ExplorationID:   expID,
		TargetURL:       targetURL,
		Project:         project,
		TaskMode:        taskMode,
		SessionID:       sessionID,
		ActivitySummary: summary,
		SessionState:    savedState,
	})
	if err != nil {
		return nil
	}
	return &hook
}

func fromValidatorRestoreState(st validator.SessionRestoreState) hive.SavedSessionState {
	out := hive.SavedSessionState{
		SessionID:     st.SessionID,
		Plan:          st.Plan,
		Wave1SpentUSD: st.Wave1Spent,
		Wave2SpentUSD: st.Wave2Spent,
	}
	if len(st.Branches) > 0 {
		out.Branches = make(map[string]hive.SavedBranchState, len(st.Branches))
		for k, b := range st.Branches {
			out.Branches[k] = hive.SavedBranchState{
				Turns:      b.Turns,
				Tokens:     b.Tokens,
				Stalled:    b.Stalled,
				Tripped:    b.Tripped,
				Hypotheses: b.Hypotheses,
			}
		}
	}
	return out
}

func toValidatorRestoreState(cp hive.ExplorationCheckpoint) validator.SessionRestoreState {
	out := validator.SessionRestoreState{
		TargetURL:     cp.TargetURL,
		ProjectSlug:   cp.ProjectSlug,
		ExplorationID: cp.ExplorationID,
	}
	if cp.SessionState != nil {
		out.SessionID = cp.SessionState.SessionID
		out.Plan = cp.SessionState.Plan
		out.Wave1Spent = cp.SessionState.Wave1SpentUSD
		out.Wave2Spent = cp.SessionState.Wave2SpentUSD
		if len(cp.SessionState.Branches) > 0 {
			out.Branches = make(map[string]validator.BranchRestoreState, len(cp.SessionState.Branches))
			for k, b := range cp.SessionState.Branches {
				out.Branches[k] = validator.BranchRestoreState{
					Turns:      b.Turns,
					Tokens:     b.Tokens,
					Stalled:    b.Stalled,
					Tripped:    b.Tripped,
					Hypotheses: b.Hypotheses,
				}
			}
		}
	}
	return out
}

func classifyRestoreError(err error) apperr.Detail {
	switch {
	case errors.Is(err, hive.ErrRestoreTokenExpired):
		return apperr.New(apperr.CodeRestoreTokenExpired, err.Error(), "Pass target_url on copatel_session_start to start a new session with automatic project memory hydration.", false)
	case errors.Is(err, hive.ErrInvalidRestoreToken):
		return apperr.New(apperr.CodeInvalidRestoreToken, err.Error(), "Pass the exact restore_token returned for this exploration_id, or provide target_url on copatel_session_start.", false)
	case errors.Is(err, hive.ErrExplorationNotFound):
		return apperr.New(apperr.CodeExplorationNotFound, err.Error(), "Initialize an exploration checkpoint with copatel_session_start(target_url=...) first.", false)
	case errors.Is(err, hive.ErrCheckpointStorage):
		return apperr.New(apperr.CodeInternalError, err.Error(), "Check project checkpoint storage directory permissions.", false)
	default:
		return apperr.New(apperr.CodeInvalidArgument, err.Error(), "Pass exploration_id and restore_token.", false)
	}
}

func restoreFallbackCode(err error) string {
	switch {
	case errors.Is(err, hive.ErrRestoreTokenExpired):
		return "restore_token_expired"
	case errors.Is(err, hive.ErrInvalidRestoreToken):
		return "invalid_restore_token"
	case errors.Is(err, hive.ErrExplorationNotFound):
		return "exploration_not_found"
	default:
		return "restore_unavailable"
	}
}

func restoreToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "copatel_session_restore",
			"description": "Session-Resumption Hook: validate a deterministic short-lived restore_token (24h default) bound to exploration_id and immediately restore warm campaign context (all accumulated routes, findings, open leads, chain candidates, Kanban tasks, M3 branch state, and Wave-1/Wave-2 spend) after worker restart or timeout without cold re-engineering. Also supported as an automatic fallback extension-point inside copatel_session_start. Tool aliases: session_restore, restore_session, resume_session, copatel_resume, restore.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"exploration_id": map[string]any{"type": "string", "description": "Exploration identifier bound to restore_token (alias: exploration)"},
					"exploration":    map[string]any{"type": "string", "description": "Alias for exploration_id"},
					"restore_token":  map[string]any{"type": "string", "description": "Deterministic short-lived HMAC token (crt1.*) issued during session_start or useful activity (aliases: resume_token, token)"},
					"resume_token":   map[string]any{"type": "string", "description": "Alias for restore_token"},
					"token":          map[string]any{"type": "string", "description": "Alias for restore_token"},
					"target_url":     map[string]any{"type": "string", "description": "Optional target URL hint (aliases: target, url)"},
					"project":        map[string]any{"type": "string", "description": "Optional project slug hint (alias: project_id)"},
					"budget_usd":     map[string]any{"type": "number", "description": "Optional fresh USD budget override for the resumed iteration (alias: budget)"},
					"token_budget":   map[string]any{"type": "integer", "description": "Optional fresh token budget override (alias: tokens)"},
					"max_workers":    map[string]any{"type": "integer", "description": "Optional worker ceiling (alias: workers)"},
					"agent_id":       map[string]any{"type": "string", "description": "Optional resuming worker agent ID (alias: agent)"},
					"role":           map[string]any{"type": "string", "enum": []string{"scout", "forager", "alchemist", "critic", "guard"}, "description": "Optional worker colony role"},
				},
				"required": []string{"exploration_id", "restore_token"},
			},
		},
	}
}

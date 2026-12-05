package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

type httpSessionRestoreRequest struct {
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

func (e *Engine) handleSessionRestore(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	var req httpSessionRestoreRequest
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload", "Send exploration_id and restore_token.", false))
		return
	}
	if req.BudgetUSD < 0 || req.Budget < 0 || req.TokenBudget < 0 || req.Tokens < 0 || req.MaxWorkers < 0 || req.Workers < 0 {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "budget_usd, token_budget, and max_workers must be non-negative", "Provide non-negative numeric values.", false))
		return
	}
	expID := firstNonEmptyHTTP(req.ExplorationID, req.Exploration)
	tok := firstNonEmptyHTTP(req.RestoreToken, req.ResumeToken, req.Token)
	if expID == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "exploration_id is required", "Pass exploration_id alongside restore_token.", false))
		return
	}
	if tok == "" {
		writeDetailError(w, http.StatusUnauthorized, apperr.New(apperr.CodeInvalidRestoreToken, "restore_token is required", "Pass the short-lived restore_token issued during prior activity.", false))
		return
	}

	budget := req.BudgetUSD
	if budget == 0 {
		budget = req.Budget
	}
	tokBudget := req.TokenBudget
	if tokBudget == 0 {
		tokBudget = req.Tokens
	}
	workers := req.MaxWorkers
	if workers == 0 {
		workers = req.Workers
	}

	res, err := e.restoreWarmSessionHTTP(r, hive.RestoreInput{
		ExplorationID: expID,
		RestoreToken:  tok,
		TargetURL:     firstNonEmptyHTTP(req.TargetURL, req.Target, req.URL),
		Project:       firstNonEmptyHTTP(req.Project, req.ProjectID),
		Workers:       workers,
	}, budget, tokBudget, firstNonEmptyHTTP(req.AgentID, req.Agent), req.Role)
	if err != nil {
		status, detail := mapHTTPRestoreError(err)
		writeDetailError(w, status, detail)
		return
	}
	e.telemetry.TrackHTTP(r, "api_session_restore", "", res.Plan.Regime)
	writeJSON(w, http.StatusOK, res)
}

func (e *Engine) tryRestoreInHTTPLaunch(w http.ResponseWriter, r *http.Request, req planner.PlanRequest) (bool, string) {
	tok := strings.TrimSpace(req.RestoreToken)
	if tok == "" {
		return false, ""
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required to restore a session"))
		return true, ""
	}
	expID := strings.TrimSpace(req.ExplorationID)
	if expID == "" && (strings.TrimSpace(req.TargetURL) != "" || strings.TrimSpace(req.Project) != "") {
		expID = hive.DefaultExplorationID(hive.SlugifyTarget(req.TargetURL, req.Project))
	}
	if expID == "" {
		if strings.TrimSpace(req.TargetURL) != "" {
			return false, "missing_exploration_id"
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "exploration_id is required when restoring without target_url", "Pass exploration_id with restore_token or provide target_url.", false))
		return true, ""
	}
	res, err := e.restoreWarmSessionHTTP(r, hive.RestoreInput{
		ExplorationID: expID,
		RestoreToken:  tok,
		TargetURL:     req.TargetURL,
		Project:       req.Project,
		Workers:       req.MaxWorkers,
	}, req.BudgetUSD, req.TokenBudget, "", hive.RoleScout)
	if err == nil {
		e.telemetry.TrackHTTP(r, "api_session_restore", "", res.Plan.Regime)
		writeJSON(w, http.StatusOK, res)
		return true, ""
	}
	if strings.TrimSpace(req.TargetURL) != "" {
		return false, httpRestoreFallbackCode(err)
	}
	status, detail := mapHTTPRestoreError(err)
	writeDetailError(w, status, detail)
	return true, ""
}

func (e *Engine) attachLaunchRestoreHook(sess *validator.Session, req planner.PlanRequest, res *bridge.LaunchResult, fallbackReason string, r *http.Request) {
	res.RestoreFallbackReason = fallbackReason
	slug := hive.SlugifyTarget(req.TargetURL, req.Project)
	expID := strings.TrimSpace(req.ExplorationID)
	if expID == "" {
		expID = hive.DefaultExplorationID(slug)
	}
	sess.SetExplorationID(expID)
	if e.hive == nil || !e.authorizedProjectAccess(r) {
		return
	}
	saved := fromValidatorRestoreStateHTTP(sess.ExportRestoreState())
	if hook, err := e.hive.UpsertCheckpoint(hive.CheckpointInput{
		ExplorationID:   expID,
		TargetURL:       req.TargetURL,
		Project:         slug,
		TaskMode:        req.TaskMode,
		SessionID:       sess.ID,
		ActivitySummary: "session launched",
		SessionState:    &saved,
	}); err == nil {
		res.ExplorationID = hook.ExplorationID
		res.RestoreToken = hook.RestoreToken
		res.RestoreExpiresUTC = hook.ExpiresUTC
		res.Iteration = hook.Iteration
	}
}

func (e *Engine) restoreWarmSessionHTTP(
	r *http.Request,
	in hive.RestoreInput,
	overrideBudgetUSD float64,
	overrideTokenBudget int64,
	agentID, role string,
) (bridge.LaunchResult, error) {
	restored, err := e.hive.VerifyAndRestoreCheckpoint(in)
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
		st = toValidatorRestoreStateHTTP(restored.Checkpoint)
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
		plan = planner.Compute(planReq, planner.DefaultCatalog())
		st = validator.SessionRestoreState{
			TargetURL:     restored.TargetURL,
			ProjectSlug:   restored.ProjectSlug,
			ExplorationID: restored.ExplorationID,
			Plan:          plan,
		}
		if restored.Checkpoint.SessionState != nil {
			st.Branches = toValidatorRestoreStateHTTP(restored.Checkpoint).Branches
		}
	}

	sess := e.registry.CreateRestored(plan, st)
	saved := fromValidatorRestoreStateHTTP(sess.ExportRestoreState())
	if hook, upErr := e.hive.UpsertCheckpoint(hive.CheckpointInput{
		ExplorationID:   restored.ExplorationID,
		TargetURL:       restored.TargetURL,
		Project:         restored.ProjectSlug,
		TaskMode:        restored.TaskMode,
		SessionID:       sess.ID,
		ActivitySummary: "restored warm session",
		SessionState:    &saved,
	}); upErr == nil {
		restored.Hook = hook
	}
	if strings.TrimSpace(agentID) != "" {
		_ = e.hive.RecordAgentActivity(hive.AgentActivityInput{
			AgentID:          agentID,
			Role:             role,
			ProjectSlug:      restored.ProjectSlug,
			Status:           "working",
			SessionsLaunched: 1,
		})
	}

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

func fromValidatorRestoreStateHTTP(st validator.SessionRestoreState) hive.SavedSessionState {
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

func toValidatorRestoreStateHTTP(cp hive.ExplorationCheckpoint) validator.SessionRestoreState {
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

func mapHTTPRestoreError(err error) (int, apperr.Detail) {
	switch {
	case errors.Is(err, hive.ErrRestoreTokenExpired):
		return http.StatusUnauthorized, apperr.New(apperr.CodeRestoreTokenExpired, err.Error(), "Pass target_url on /api/v1/launch to start a new session with automatic project memory hydration.", false)
	case errors.Is(err, hive.ErrInvalidRestoreToken):
		return http.StatusUnauthorized, apperr.New(apperr.CodeInvalidRestoreToken, err.Error(), "Pass the exact restore_token issued for this exploration_id.", false)
	case errors.Is(err, hive.ErrExplorationNotFound):
		return http.StatusNotFound, apperr.New(apperr.CodeExplorationNotFound, err.Error(), "Initialize an exploration via /api/v1/launch first.", false)
	case errors.Is(err, hive.ErrCheckpointStorage):
		return http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Check project checkpoint storage directory permissions.", false)
	default:
		return http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "Pass exploration_id and restore_token.", false)
	}
}

func httpRestoreFallbackCode(err error) string {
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

func firstNonEmptyHTTP(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func (e *Engine) refreshHTTPCheckpoint(sessionID, targetURL, project, taskMode, summary string) *hive.RestoreHook {
	if e == nil || e.hive == nil {
		return nil
	}
	var (
		expID      string
		savedState *hive.SavedSessionState
	)
	if sid := strings.TrimSpace(sessionID); sid != "" {
		if sess, ok := e.registry.Get(sid); ok && sess != nil {
			expID = sess.Exploration()
			st := fromValidatorRestoreStateHTTP(sess.ExportRestoreState())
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
	hook, err := e.hive.UpsertCheckpoint(hive.CheckpointInput{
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

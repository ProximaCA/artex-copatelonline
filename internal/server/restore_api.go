package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mcp"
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
	TaskMode      string  `json:"task_mode"`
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
	TaskID        string  `json:"task_id"`
	Task          string  `json:"task"`
}

type httpSessionRestoreResponse struct {
	bridge.LaunchResult
	TaskResume *hive.TaskResumeResult `json:"task_resume,omitempty"`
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
	targetURL := firstNonEmptyHTTP(req.TargetURL, req.Target, req.URL)
	if targetURL != "" {
		cleanTarget, err := mcp.ValidateTargetURLForMode(targetURL, req.TaskMode)
		if err != nil {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "Provide a valid target_url (http://, https://, or repo:///local:// when task_mode=improve).", false))
			return
		}
		targetURL = cleanTarget
	}
	expID := firstNonEmptyHTTP(req.ExplorationID, req.Exploration)
	tok := firstNonEmptyHTTP(req.RestoreToken, req.ResumeToken, req.Token)
	taskID := firstNonEmptyHTTP(req.TaskID, req.Task)
	projectSlug := firstNonEmptyHTTP(req.Project, req.ProjectID)
	if taskID != "" && expID == "" && tok == "" {
		if targetURL == "" && projectSlug == "" {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "project or target_url is required with task_id", "Pass project (or target_url) alongside task_id.", false))
			return
		}
		resolvedSlug := hive.SlugifyTarget(targetURL, projectSlug)
		taskRes, err := e.hive.RestoreTaskContext(resolvedSlug, taskID)
		if err != nil {
			status := http.StatusBadRequest
			code := apperr.CodeInvalidArgument
			if errors.Is(err, hive.ErrTaskNotFound) {
				status = http.StatusNotFound
				code = apperr.CodeTaskNotFound
			}
			writeDetailError(w, status, apperr.New(code, err.Error(), "Call GET /api/v1/projects/{slug}/board to inspect valid task IDs.", false))
			return
		}
		e.telemetry.TrackHTTP(r, "api_session_restore", "", "task_resume")
		writeJSON(w, http.StatusOK, map[string]any{
			"restored":     true,
			"project_slug": taskRes.ProjectSlug,
			"task":         taskRes.Task,
			"resume_body":  taskRes.ResumeBody,
			"warm_context": taskRes.WarmContext,
			"task_resume":  taskRes,
		})
		return
	}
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
		TargetURL:     targetURL,
		Project:       projectSlug,
		Workers:       workers,
	}, mcp.RestoreSessionOptions{
		BudgetUSD:   budget,
		TokenBudget: tokBudget,
	}, firstNonEmptyHTTP(req.AgentID, req.Agent), req.Role)
	if err != nil {
		status, detail := mapHTTPRestoreError(err)
		writeDetailError(w, status, detail)
		return
	}
	e.telemetry.TrackHTTP(r, "api_session_restore", "", res.Plan.Regime)
	if taskID != "" {
		slug := firstNonEmptyHTTP(projectSlug, res.WarmContext.ProjectSlug)
		if taskRes, tErr := e.hive.RestoreTaskContext(slug, taskID); tErr == nil {
			writeJSON(w, http.StatusOK, httpSessionRestoreResponse{LaunchResult: res, TaskResume: &taskRes})
			return
		}
	}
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
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "exploration_id is required when restoring without target_url", "Pass exploration_id with restore_token or provide target_url.", false))
		return true, ""
	}
	res, err := e.restoreWarmSessionHTTP(r, hive.RestoreInput{
		ExplorationID: expID,
		RestoreToken:  tok,
		TargetURL:     req.TargetURL,
		Project:       req.Project,
		Workers:       req.MaxWorkers,
	}, mcp.RestoreSessionOptions{
		BudgetUSD:       req.BudgetUSD,
		TokenBudget:     req.TokenBudget,
		Layers:          req.Layers,
		EnableChains:    req.EnableChains,
		EnableChainsSet: req.EnableChainsSet,
		EarlyStopEV:     req.EarlyStopEV,
		EarlyStopEVSet:  req.EarlyStopEVSet,
	}, "", hive.RoleScout)
	if err == nil {
		e.telemetry.TrackHTTP(r, "api_session_restore", "", res.Plan.Regime)
		writeJSON(w, http.StatusOK, res)
		return true, ""
	}
	if strings.TrimSpace(req.TargetURL) != "" {
		return false, mcp.RestoreFallbackCode(err)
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
	e.hydrateSessionV3(sess, slug, expID, r)
	if e.hive == nil || !e.authorizedProjectAccess(r) {
		return
	}
	saved := mcp.SavedStateFromValidator(sess.ExportRestoreState())
	if hook, err := e.hive.UpsertCheckpoint(hive.CheckpointInput{
		ExplorationID:   expID,
		TargetURL:       req.TargetURL,
		Project:         slug,
		TaskMode:        req.TaskMode,
		SessionID:       sess.ID,
		ActivitySummary: "session launched",
		SessionState:    &saved,
		BanditSnapshot:  saved.BanditSnapshot,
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
	opts mcp.RestoreSessionOptions,
	agentID, role string,
) (bridge.LaunchResult, error) {
	res, err := mcp.RestoreWarmSession(r.Context(), e.hive, e.registry, in, opts, func(ctx context.Context) []planner.ModelProfile {
		if e.artex != nil && e.artex.Enabled() && e.authorizedBridgeDispatch(r) {
			return e.artex.FetchProfilesCached(ctx)
		}
		return planner.DefaultCatalog()
	})
	if err != nil {
		return bridge.LaunchResult{}, err
	}
	if sess, ok := e.registry.Get(res.SessionID); ok && sess != nil {
		e.hydrateRestoredSessionV3(sess, res.WarmContext.ProjectSlug, res.ExplorationID, r)
	}
	if strings.TrimSpace(agentID) != "" {
		_ = e.hive.RecordAgentActivity(hive.AgentActivityInput{
			AgentID:          agentID,
			Role:             role,
			ProjectSlug:      res.WarmContext.ProjectSlug,
			Status:           "working",
			SessionsLaunched: 1,
		})
	}
	return res, nil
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

func firstNonEmptyHTTP(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func (e *Engine) refreshHTTPCheckpoint(sessionID, targetURL, project, taskMode, summary string) *hive.RestoreHook {
	if e.hive == nil {
		return nil
	}
	return mcp.RefreshSessionCheckpoint(e.hive, e.registry, sessionID, targetURL, project, taskMode, summary)
}

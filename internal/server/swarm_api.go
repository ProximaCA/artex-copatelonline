package server

import (
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

type swarmOverviewEnvelope struct {
	hive.SwarmOverview
	ActiveSessions []validator.SessionSnapshot `json:"active_sessions"`
}

type authorizeRequest struct {
	Wave         int      `json:"wave"`
	Layer        string   `json:"layer"`
	Method       string   `json:"method"`
	AssetTier    string   `json:"asset_tier"`
	BranchKey    string   `json:"branch_key"`
	Branch       string   `json:"branch"`
	TargetID     string   `json:"target_id"`
	Endpoint     string   `json:"endpoint"`
	Route        string   `json:"route"`
	Path         string   `json:"path"`
	CostUSD      *float64 `json:"cost_usd"`
	Cost         *float64 `json:"cost"`
	EstimatedEV  *float64 `json:"estimated_ev_usd"`
	EstimatedEV2 *float64 `json:"estimated_ev"`
	EV           *float64 `json:"ev"`
	Tokens       int64    `json:"tokens"`
	MadeProgress bool     `json:"made_progress"`
	Hypothesis   string   `json:"hypothesis"`
	Provider     string   `json:"provider"`
	ChainDepth   int      `json:"chain_depth"`
	ChainDeltaEV float64  `json:"chain_delta_ev"`
}

func (a authorizeRequest) resolvedBranch() string {
	return firstNonEmptyHTTP(a.BranchKey, a.Branch, a.TargetID)
}

func (a authorizeRequest) resolvedEndpoint() string {
	return firstNonEmptyHTTP(a.Endpoint, a.Route, a.Path)
}

func (a authorizeRequest) resolvedCost() float64 {
	if a.CostUSD != nil {
		return *a.CostUSD
	}
	if a.Cost != nil {
		return *a.Cost
	}
	return 0
}

func (a authorizeRequest) resolvedEV() float64 {
	if a.EstimatedEV != nil {
		return *a.EstimatedEV
	}
	if a.EstimatedEV2 != nil {
		return *a.EstimatedEV2
	}
	if a.EV != nil {
		return *a.EV
	}
	return 0
}

func (e *Engine) handleSwarmOverview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	project := strings.TrimSpace(r.URL.Query().Get("project"))
	ov, err := e.hive.SwarmOverview(project)
	if err != nil {
		if errors.Is(err, hive.ErrProfileStorage) || errors.Is(err, hive.ErrBoardStorage) {
			writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Check project storage permissions.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	env := swarmOverviewEnvelope{
		SwarmOverview:  ov,
		ActiveSessions: e.registry.Snapshots(24),
	}
	writeJSON(w, http.StatusOK, env)
}

func (e *Engine) handleProjectBoardGet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	slug := strings.TrimSpace(r.PathValue("slug"))
	if slug == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "project slug is required", "", false))
		return
	}
	board, err := e.hive.SwarmBoardStatus("", slug)
	if err != nil {
		if errors.Is(err, hive.ErrBoardStorage) {
			writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Check project board storage.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	writeJSON(w, http.StatusOK, board)
}

func (e *Engine) handleProjectBoardPost(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	var in hive.BoardInput
	if err := decodeBoundedJSON(w, r, &in); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload", "Send a single JSON object with action and target_url/project/session_id.", false))
		return
	}
	var sessMissed bool
	in.TargetURL, in.Project, sessMissed = e.resolveProjectTarget(in.TargetURL, in.Project, in.SessionID)
	if sessMissed {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+strings.TrimSpace(in.SessionID), "Start a new session or pass target_url/project explicitly.", false))
		return
	}
	if in.TargetURL == "" && in.Project == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "target_url, project, or session_id is required", "Provide target_url, project, or session_id.", false))
		return
	}
	res, err := e.hive.SwarmBoardOp(in)
	if err != nil {
		if errors.Is(err, hive.ErrStaleFenceEpoch) {
			writeDetailError(w, http.StatusConflict, apperr.New(codeMeshEpochStale, err.Error(), "Refresh the swarm board or re-claim the task to obtain the current fence_epoch.", true))
			return
		}
		var conflict *hive.TaskClaimConflictError
		if errors.As(err, &conflict) {
			hint := "Omit task_id on claim to auto-assign the next available task."
			if conflict.NextTaskID != "" {
				hint = "Claim next available task " + conflict.NextTaskID + " or omit task_id to auto-assign."
			}
			writeDetailError(w, http.StatusConflict, apperr.New(apperr.CodeTaskAlreadyClaimed, err.Error(), hint, true))
			return
		}
		if errors.Is(err, hive.ErrTaskNotFound) {
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeTaskNotFound, err.Error(), "Sync or list the board to inspect active task IDs.", false))
			return
		}
		if errors.Is(err, hive.ErrBoardStorage) {
			writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Check project storage permissions.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	if res.ClaimStatus != "no_claimable_tasks" &&
		(((res.Action == "claim" || res.Action == "reclaim" || res.Action == "resume") && res.Task != nil) ||
			res.Action == "complete" || res.Action == "handoff" || res.Action == "checkpoint") {
		res.SessionResume = e.refreshHTTPCheckpoint(in.SessionID, in.TargetURL, res.ProjectSlug, "", "swarm board "+res.Action)
	}
	e.publishSwarmEvent("board.delta", map[string]any{
		"project_slug": res.ProjectSlug,
		"action":       res.Action,
		"task":         res.Task,
		"stats":        res.Board.Stats,
	})
	writeJSON(w, http.StatusOK, res)
}

func (e *Engine) handleSwarmProfileGet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	agentID := strings.TrimSpace(r.URL.Query().Get("agent"))
	if agentID == "" {
		agentID = strings.TrimSpace(r.URL.Query().Get("agent_id"))
	}
	res, err := e.hive.AgentProfileQuery(agentID)
	if err != nil {
		if errors.Is(err, hive.ErrProfileStorage) {
			writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Check _global/agents.json storage permissions.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (e *Engine) handleSwarmProfilePost(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	var in hive.AgentActivityInput
	if err := decodeBoundedJSON(w, r, &in); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload", "Send agent_id or operator_name fields.", false))
		return
	}
	if strings.TrimSpace(in.AgentID) == "" && strings.TrimSpace(in.OperatorName) == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "agent_id or operator_name is required", "", false))
		return
	}
	if err := e.hive.RecordAgentActivity(in); err != nil {
		if errors.Is(err, hive.ErrProfileStorage) {
			writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Check _global/agents.json storage permissions.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	res, err := e.hive.AgentProfileQuery(in.AgentID)
	if err != nil {
		writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "", false))
		return
	}
	e.publishSwarmEvent("profile.updated", map[string]any{
		"agent_id":      strings.TrimSpace(in.AgentID),
		"operator_name": strings.TrimSpace(in.OperatorName),
	})
	writeJSON(w, http.StatusOK, res)
}

var (
	validConfigRoleKeys = map[string]struct{}{
		"scout": {}, "forager": {}, "alchemist": {}, "critic": {},
		"guard": {}, "wave1": {}, "wave2": {}, "default": {},
	}
	validConfigProviderKeys = map[string]struct{}{
		"anthropic": {}, "openai": {}, "google": {}, "deepseek": {},
		"xai": {}, "local": {}, "global": {},
	}
)

func (e *Engine) handleSwarmConfigGet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if rejectQueryAuthToken(w, r) {
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	cfg, err := e.hive.GetRuntimeConfig()
	if err != nil {
		writeDetailError(w, http.StatusInternalServerError, apperr.New(codeRuntimeConfigStorageError, err.Error(), "Inspect _global/swarm_config.json permissions and JSON syntax.", false))
		return
	}
	spend := e.hive.ProviderSpendStatus(time.Now().UTC())
	writeJSON(w, http.StatusOK, map[string]any{
		"config": cfg,
		"spend":  spend,
	})
}

func (e *Engine) handleSwarmConfigPut(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if rejectQueryAuthToken(w, r) {
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}

	var envelope struct {
		Config             *hive.RuntimeConfig `json:"config"`
		RoleModels         map[string]string   `json:"role_models"`
		ProviderHourlyCaps map[string]float64  `json:"provider_hourly_caps"`
		EmergencyStop      *bool               `json:"emergency_stop"`
	}
	if err := decodeBoundedJSON(w, r, &envelope); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "Send role_models, provider_hourly_caps, and emergency_stop.", false))
		return
	}

	var in hive.RuntimeConfig
	if envelope.Config != nil {
		in = *envelope.Config
	} else {
		cur, curErr := e.hive.GetRuntimeConfig()
		if curErr != nil {
			writeDetailError(w, http.StatusInternalServerError, apperr.New(codeRuntimeConfigStorageError, curErr.Error(), "Inspect _global/swarm_config.json permissions and JSON syntax.", false))
			return
		}
		if envelope.RoleModels != nil {
			in.RoleModels = envelope.RoleModels
		} else {
			in.RoleModels = cur.RoleModels
		}
		if envelope.ProviderHourlyCaps != nil {
			in.ProviderHourlyCaps = envelope.ProviderHourlyCaps
		} else {
			in.ProviderHourlyCaps = cur.ProviderHourlyCaps
		}
		if envelope.EmergencyStop != nil {
			in.EmergencyStop = *envelope.EmergencyStop
		} else {
			in.EmergencyStop = cur.EmergencyStop
		}
	}
	if err := validateRuntimeConfigInput(in); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "Use canonical role keys (scout, forager, alchemist, critic, guard, wave1, wave2, default) and non-negative provider caps.", false))
		return
	}

	updated, err := e.hive.UpdateRuntimeConfig(in)
	if err != nil {
		writeDetailError(w, http.StatusInternalServerError, apperr.New(codeRuntimeConfigStorageError, err.Error(), "Check _global/swarm_config.json storage permissions.", false))
		return
	}
	spend := e.hive.ProviderSpendStatus(time.Now().UTC())
	payload := map[string]any{
		"config": updated,
		"spend":  spend,
	}
	e.publishSwarmEvent("config_updated", payload)
	writeJSON(w, http.StatusOK, payload)
}

func validateRuntimeConfigInput(in hive.RuntimeConfig) error {
	for rawKey, val := range in.RoleModels {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		if _, ok := validConfigRoleKeys[key]; !ok {
			return errors.New("unsupported role_models key: " + rawKey)
		}
		if len(strings.TrimSpace(val)) > 128 {
			return errors.New("role model identifier exceeds 128 characters")
		}
	}
	for rawProv, capUSD := range in.ProviderHourlyCaps {
		prov := strings.ToLower(strings.TrimSpace(rawProv))
		if _, ok := validConfigProviderKeys[prov]; !ok {
			return errors.New("unsupported provider_hourly_caps key: " + rawProv)
		}
		if math.IsNaN(capUSD) || math.IsInf(capUSD, 0) || capUSD < 0 || capUSD > 1_000_000 {
			return errors.New("provider_hourly_caps values must be finite numbers in [0, 1000000]")
		}
	}
	return nil
}

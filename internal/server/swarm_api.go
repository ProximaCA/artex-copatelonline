package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

type swarmOverviewEnvelope struct {
	hive.SwarmOverview
	ActiveSessions []validator.SessionSnapshot `json:"active_sessions"`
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
	if res.Action == "claim" || res.Action == "complete" || res.Action == "handoff" {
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

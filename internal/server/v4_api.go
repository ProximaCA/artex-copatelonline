package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const (
	codeProviderHourlyBudgetExceeded = "PROVIDER_HOURLY_BUDGET_EXCEEDED"
	codeEmergencyStopActive          = "EMERGENCY_STOP_ACTIVE"
	codeRuntimeConfigStorageError    = "RUNTIME_CONFIG_STORAGE_ERROR"
	maxTimelineEvents                = 500
)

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

type launchRequest struct {
	planner.PlanRequest
	Provider string `json:"provider"`
}

// TimelineEvent represents one chronological Flight-Recorder event reconstructed read-only from project artifacts.
type TimelineEvent struct {
	Seq               int     `json:"seq"`
	TimestampUTC      string  `json:"timestamp_utc"`
	Kind              string  `json:"kind"`
	Title             string  `json:"title"`
	Detail            string  `json:"detail,omitempty"`
	AgentID           string  `json:"agent_id,omitempty"`
	Zone              string  `json:"zone,omitempty"`
	NodeID            string  `json:"node_id,omitempty"`
	ReceiptHash       string  `json:"receipt_hash,omitempty"`
	ChainMerkleRoot   string  `json:"chain_merkle_root,omitempty"`
	WireAttested      bool    `json:"wire_attested,omitempty"`
	Accepted          bool    `json:"accepted,omitempty"`
	CostUSD           float64 `json:"cost_usd,omitempty"`
	EVUSD             float64 `json:"ev_usd,omitempty"`
	CumulativeCostUSD float64 `json:"cumulative_cost_usd"`
	CumulativeEVUSD   float64 `json:"cumulative_ev_usd"`
	FenceEpoch        uint64  `json:"fence_epoch,omitempty"`
	Posterior         float64 `json:"posterior,omitempty"`
}

// ProjectTimeline is returned by GET /api/v1/projects/{slug}/timeline for /swarm Flight-Recorder replay.
type ProjectTimeline struct {
	ProjectSlug     string          `json:"project_slug"`
	Count           int             `json:"count"`
	ChainMerkleRoot string          `json:"chain_merkle_root,omitempty"`
	TotalCostUSD    float64         `json:"total_cost_usd"`
	TotalEVUSD      float64         `json:"total_ev_usd"`
	WireAttested    int             `json:"wire_attested_count"`
	Events          []TimelineEvent `json:"events"`
}

func (e *Engine) registerV4Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/swarm/config", e.handleSwarmConfigGet)
	mux.HandleFunc("PUT /api/v1/swarm/config", e.handleSwarmConfigPut)
	mux.HandleFunc("GET /api/v1/projects/{slug}/timeline", e.handleProjectTimelineGet)
	mux.HandleFunc("POST /api/v1/mesh/revoke", e.handleMeshDispatch)
	mux.HandleFunc("POST /api/v1/mesh/witness", e.handleMeshDispatch)
}

func rejectQueryAuthToken(w http.ResponseWriter, r *http.Request) bool {
	if _, err := mesh.ExtractRequestToken(r); errors.Is(err, mesh.ErrQueryTokenForbidden) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "auth tokens are forbidden in URL query parameters; use Authorization: Bearer header"))
		return true
	}
	return false
}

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
		in.RoleModels = envelope.RoleModels
		in.ProviderHourlyCaps = envelope.ProviderHourlyCaps
		if envelope.EmergencyStop != nil {
			in.EmergencyStop = *envelope.EmergencyStop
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

func (e *Engine) applyStoredRoleModels(req *planner.PlanRequest) {
	if e == nil || e.hive == nil || req == nil {
		return
	}
	cfg, err := e.hive.GetRuntimeConfig()
	if err != nil || len(cfg.RoleModels) == 0 {
		return
	}
	if req.RoleModels == nil {
		req.RoleModels = make(map[string]string, len(cfg.RoleModels))
	}
	for role, model := range cfg.RoleModels {
		if strings.TrimSpace(req.RoleModels[role]) == "" && strings.TrimSpace(model) != "" {
			req.RoleModels[role] = model
		}
	}
}

func resolveHTTPProvider(explicit string, req *planner.PlanRequest) string {
	if p := strings.TrimSpace(explicit); p != "" {
		return p
	}
	if req != nil {
		if m := strings.TrimSpace(req.RoutineProfileID); m != "" && !strings.EqualFold(m, "auto") {
			return hive.NormalizeProvider(m)
		}
		if m := strings.TrimSpace(req.FlagshipProfileID); m != "" && !strings.EqualFold(m, "auto") {
			return hive.NormalizeProvider(m)
		}
		if m := strings.TrimSpace(req.RoleModels["default"]); m != "" {
			return hive.NormalizeProvider(m)
		}
	}
	return "global"
}

func (e *Engine) enforceProviderBudgetHTTP(w http.ResponseWriter, provider string, estCostUSD float64) (string, bool) {
	prov := strings.TrimSpace(provider)
	if prov == "" {
		prov = "global"
	}
	if e == nil || e.hive == nil {
		return prov, true
	}
	chk, err := e.hive.CheckProviderBudgetErr(prov, estCostUSD, time.Now().UTC())
	if err == nil {
		return chk.Provider, true
	}
	switch {
	case errors.Is(err, hive.ErrEmergencyStopActive):
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":        apperr.New(codeEmergencyStopActive, err.Error(), "Disable emergency_stop via PUT /api/v1/swarm/config to resume.", false),
			"budget_check": chk,
		})
	case errors.Is(err, hive.ErrProviderHourlyBudgetExceeded):
		retrySec := max(1, chk.RetryAfterSec)
		w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":           apperr.New(codeProviderHourlyBudgetExceeded, err.Error(), "Wait for the rolling 60-minute window or increase provider_hourly_caps via PUT /api/v1/swarm/config.", true),
			"retry_after_sec": retrySec,
			"budget_check":    chk,
		})
	default:
		writeDetailError(w, http.StatusInternalServerError, apperr.New(codeRuntimeConfigStorageError, err.Error(), "Inspect _global/swarm_config.json and _global/provider_budget.json.", false))
	}
	return "", false
}

func (e *Engine) recordProviderSpendHTTP(provider string, costUSD float64) {
	if e == nil || e.hive == nil || costUSD <= 0 {
		return
	}
	_ = e.hive.RecordProviderSpend(provider, costUSD, time.Now().UTC())
}

func (e *Engine) handleProjectTimelineGet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if rejectQueryAuthToken(w, r) {
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	slug := strings.TrimSpace(r.PathValue("slug"))
	if slug == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "project slug is required", "", false))
		return
	}
	if strings.ContainsAny(slug, `/\`) || strings.Contains(slug, "..") {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, hive.ErrInvalidProjectSlug.Error(), "Pass a valid project slug without path separators.", false))
		return
	}

	_, memErr := e.hive.LoadExisting("", slug)
	receipts, proofErr := e.hive.ListProofReceipts(slug)
	if proofErr != nil {
		writeProofError(w, proofErr)
		return
	}
	board, boardErr := e.hive.SwarmBoardStatus("", slug)
	if boardErr != nil && !errors.Is(boardErr, hive.ErrProjectNotFound) {
		writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, boardErr.Error(), "Check project board storage.", false))
		return
	}
	graphSnap, _, graphErr := e.hive.ProjectGraph(slug)

	hasBoardData := len(board.Tasks) > 0 || len(board.Messages) > 0
	hasGraphData := graphErr == nil && len(graphSnap.Nodes) > 0
	if errors.Is(memErr, hive.ErrProjectNotFound) && len(receipts) == 0 && !hasBoardData && !hasGraphData {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, "project not found: "+slug, "Record findings, tasks, or proof receipts first.", false))
		return
	}

	events := make([]TimelineEvent, 0, len(board.Tasks)+len(board.Messages)+len(receipts)+len(graphSnap.Nodes))
	for _, t := range board.Tasks {
		resumeTS := ""
		if t.ResumeBody != nil {
			resumeTS = t.ResumeBody.UpdatedAt
		}
		ts := firstNonEmptyHTTP(t.CompletedUTC, resumeTS, t.ClaimedUTC, t.CreatedUTC)
		col := strings.ToLower(strings.TrimSpace(t.Column))
		kind := "task." + firstNonEmptyHTTP(col, "todo")
		zone := "bandit"
		switch col {
		case "done":
			zone = "vault"
		case "in_progress":
			zone = "exploit"
		}
		detail := t.Description
		if t.ResumeBody != nil && t.ResumeBody.LastStep != "" {
			detail = "resumed: " + t.ResumeBody.LastStep
		}
		events = append(events, TimelineEvent{
			TimestampUTC: ts,
			Kind:         kind,
			Title:        firstNonEmptyHTTP(t.Title, t.ID),
			Detail:       detail,
			AgentID:      t.OwnerAgentID,
			Zone:         zone,
			CostUSD:      t.CostUSD,
			FenceEpoch:   t.FenceEpoch,
		})
	}
	for _, msg := range board.Messages {
		events = append(events, TimelineEvent{
			TimestampUTC: msg.CreatedUTC,
			Kind:         "board." + firstNonEmptyHTTP(msg.Kind, "note"),
			Title:        firstNonEmptyHTTP(msg.FromAgent, "swarm") + " -> " + firstNonEmptyHTTP(msg.ToAgent, "all"),
			Detail:       msg.Body,
			AgentID:      msg.FromAgent,
			Zone:         "recon",
		})
	}
	var latestMerkle string
	wireCount := 0
	for _, rec := range receipts {
		if rec.ChainMerkleRoot != "" {
			latestMerkle = rec.ChainMerkleRoot
		}
		wire := rec.WireWitness != nil
		if wire {
			wireCount++
		}
		evUSD := 0.0
		if rec.Verdict.Accepted && rec.Verdict.ExpectedValueUSD > 0 {
			evUSD = rec.Verdict.ExpectedValueUSD
		}
		title := firstNonEmptyHTTP(rec.Verdict.ResolvedAssetTier, "cpr1 receipt #"+strconv.FormatUint(rec.Seq, 10))
		if wire && rec.WireWitness.CaptureID != "" {
			title = title + " · wire " + rec.WireWitness.CaptureID
		}
		events = append(events, TimelineEvent{
			TimestampUTC:    rec.TimestampUTC,
			Kind:            "proof.sealed",
			Title:           title,
			Detail:          firstNonEmptyHTTP(rec.Verdict.Reason, rec.RulesetVersion),
			Zone:            "vault",
			ReceiptHash:     rec.ReceiptHash,
			ChainMerkleRoot: rec.ChainMerkleRoot,
			WireAttested:    wire,
			Accepted:        rec.Verdict.Accepted,
			EVUSD:           evUSD,
		})
	}
	if hasGraphData {
		for _, node := range graphSnap.Nodes {
			events = append(events, TimelineEvent{
				TimestampUTC: "",
				Kind:         "graph.node",
				Title:        firstNonEmptyHTTP(node.Label, node.ID),
				Detail:       node.Layer,
				Zone:         "recon",
				NodeID:       node.ID,
				Accepted:     node.Observed && node.Posterior >= 0.85,
				Posterior:    node.Posterior,
			})
		}
	}

	sort.SliceStable(events, func(i, j int) bool {
		ti, tj := events[i].TimestampUTC, events[j].TimestampUTC
		if ti != tj {
			if ti == "" {
				return false
			}
			if tj == "" {
				return true
			}
			return ti < tj
		}
		if events[i].Kind != events[j].Kind {
			return events[i].Kind < events[j].Kind
		}
		return events[i].Title < events[j].Title
	})
	if len(events) > maxTimelineEvents {
		events = events[len(events)-maxTimelineEvents:]
	}

	cumCost, cumEV := 0.0, 0.0
	for i := range events {
		events[i].Seq = i + 1
		if events[i].CostUSD > 0 {
			cumCost += events[i].CostUSD
		}
		if events[i].EVUSD > 0 && (events[i].Kind == "proof.sealed" || events[i].Kind == "task.done") {
			cumEV += events[i].EVUSD
		}
		events[i].CumulativeCostUSD = math.Round(cumCost*10000) / 10000
		events[i].CumulativeEVUSD = math.Round(cumEV*100) / 100
	}

	writeJSON(w, http.StatusOK, ProjectTimeline{
		ProjectSlug:     slug,
		Count:           len(events),
		ChainMerkleRoot: latestMerkle,
		TotalCostUSD:    math.Round(cumCost*10000) / 10000,
		TotalEVUSD:      math.Round(cumEV*100) / 100,
		WireAttested:    wireCount,
		Events:          events,
	})
}

func (e *Engine) handleDefaultMeshSync(_ context.Context, req mesh.SyncRequest) (mesh.SyncResponse, error) {
	if e == nil || e.hive == nil {
		return mesh.SyncResponse{OK: false, Code: "MESH_SYNC_UNCONFIGURED", Error: "hive store unavailable", HTTPStatus: http.StatusNotImplemented}, nil
	}
	lower := strings.ToLower(strings.TrimSpace(req.Op))
	switch {
	case strings.HasPrefix(lower, "task.") || strings.HasPrefix(lower, "board."):
		return e.syncMeshTask(lower, req), nil
	case strings.HasPrefix(lower, "proof."):
		return e.syncMeshProof(lower, req), nil
	case strings.HasPrefix(lower, "graph."):
		return e.syncMeshGraph(req), nil
	case strings.HasPrefix(lower, "restore.") || strings.HasPrefix(lower, "session."):
		return e.syncMeshRestore(lower, req), nil
	case strings.HasPrefix(lower, "memory."):
		return e.syncMeshMemory(lower, req), nil
	case strings.HasPrefix(lower, "brainstorm."):
		return e.syncMeshBrainstorm(req), nil
	case strings.HasPrefix(lower, "rci."):
		return e.syncMeshRCI(lower, req), nil
	case strings.HasPrefix(lower, "lesson."):
		return e.syncMeshLesson(lower, req), nil
	case lower == "crdt.merge" || strings.HasPrefix(lower, "crdt."):
		return e.syncMeshCRDT(req), nil
	default:
		return mesh.SyncResponse{
			OK:         false,
			Code:       "MESH_SYNC_UNCONFIGURED",
			Error:      "sync handler not configured for op: " + req.Op,
			HTTPStatus: http.StatusNotImplemented,
		}, nil
	}
}

func (e *Engine) syncMeshMemory(op string, req mesh.SyncRequest) mesh.SyncResponse {
	if op == "memory.finish" {
		var in struct {
			Project   string                  `json:"project"`
			TargetURL string                  `json:"target_url"`
			Budget    hive.SessionBudgetState `json:"budget"`
		}
		if len(req.Payload) > 0 {
			if err := json.Unmarshal(req.Payload, &in); err != nil {
				return mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "invalid memory.finish payload", HTTPStatus: http.StatusBadRequest}
			}
		}
		verdict, err := e.hive.EvaluateFinishGate(in.TargetURL, firstNonEmptyHTTP(in.Project, req.Project), in.Budget)
		if err != nil {
			return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
		}
		raw, _ := json.Marshal(verdict)
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
	}
	var in hive.RecordInput
	if len(req.Payload) > 0 {
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "invalid memory.record payload", HTTPStatus: http.StatusBadRequest}
		}
	}
	in.Project = firstNonEmptyHTTP(in.Project, req.Project)
	in.AgentID = firstNonEmptyHTTP(in.AgentID, req.NodeID)
	res, err := e.hive.Record(in)
	if err != nil {
		return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
	}
	e.publishSwarmEvent("finding.recorded", map[string]any{
		"project_slug": res.ProjectSlug,
		"finding":      res.RecordedFinding,
	})
	raw, _ := json.Marshal(res)
	return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
}

func (e *Engine) syncMeshBrainstorm(req mesh.SyncRequest) mesh.SyncResponse {
	var in hive.BrainstormInput
	if len(req.Payload) > 0 {
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "invalid brainstorm payload", HTTPStatus: http.StatusBadRequest}
		}
	}
	in.Project = firstNonEmptyHTTP(in.Project, req.Project)
	in.AgentID = firstNonEmptyHTTP(in.AgentID, req.NodeID)
	bar, err := e.hive.Brainstorm(in)
	if err != nil {
		status, code := http.StatusBadRequest, apperr.CodeInvalidArgument
		if errors.Is(err, hive.ErrBrainstormNotFound) {
			status, code = http.StatusNotFound, apperr.CodeBrainstormNotFound
		} else if errors.Is(err, hive.ErrAlreadySpokeInRound) {
			status, code = http.StatusConflict, apperr.CodeAlreadySpokeInRound
		}
		return mesh.SyncResponse{OK: false, Code: code, Error: err.Error(), HTTPStatus: status}
	}
	raw, _ := json.Marshal(bar)
	return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
}

func (e *Engine) syncMeshRCI(op string, req mesh.SyncRequest) mesh.SyncResponse {
	if e.rci == nil {
		return mesh.SyncResponse{OK: false, Code: apperr.CodeInternalError, Error: "rci engine unavailable", HTTPStatus: http.StatusInternalServerError}
	}
	var in struct {
		Action         string                     `json:"action"`
		Project        string                     `json:"project"`
		TargetURL      string                     `json:"target_url"`
		Session        *validator.SessionSnapshot `json:"session"`
		AutoBrainstorm bool                       `json:"auto_brainstorm"`
		ExportRCI2     bool                       `json:"export_rci2"`
	}
	if len(req.Payload) > 0 {
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "invalid rci payload", HTTPStatus: http.StatusBadRequest}
		}
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		if op == "rci.status" || op == "rci.diagnose" || op == "rci.reset" {
			_, action, _ = strings.Cut(op, ".")
		} else {
			action = "cycle"
		}
	}
	proj := firstNonEmptyHTTP(in.Project, req.Project)
	slug := hive.SlugifyTarget(in.TargetURL, proj)
	switch action {
	case "status":
		st, err := e.rci.Status(slug)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, rci.ErrStateNotFound) {
				status = http.StatusNotFound
			}
			return mesh.SyncResponse{OK: false, Code: apperr.CodeProjectNotFound, Error: err.Error(), HTTPStatus: status}
		}
		raw, _ := json.Marshal(st)
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
	case "reset":
		st, err := e.rci.Reset(slug)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, rci.ErrStateNotFound) {
				status = http.StatusNotFound
			}
			return mesh.SyncResponse{OK: false, Code: apperr.CodeProjectNotFound, Error: err.Error(), HTTPStatus: status}
		}
		raw, _ := json.Marshal(st)
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
	case "diagnose":
		pm, err := e.hive.LoadExisting(in.TargetURL, proj)
		if err != nil {
			if errors.Is(err, hive.ErrProjectNotFound) && in.Session != nil {
				pm = hive.ProjectMemory{ProjectSlug: slug, TargetURL: in.TargetURL}
			} else if errors.Is(err, hive.ErrProjectNotFound) {
				return mesh.SyncResponse{OK: false, Code: apperr.CodeProjectNotFound, Error: err.Error(), HTTPStatus: http.StatusNotFound}
			} else {
				return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
			}
		}
		raw, _ := json.Marshal(rci.Diagnose(pm, in.Session))
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
	case "cycle":
		pm, err := e.hive.LoadExisting(in.TargetURL, proj)
		if err != nil {
			if errors.Is(err, hive.ErrProjectNotFound) && in.Session != nil {
				pm, err = e.hive.LoadOrInitWithMode(in.TargetURL, proj, "")
			}
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, hive.ErrProjectNotFound) {
					status = http.StatusNotFound
				}
				return mesh.SyncResponse{OK: false, Code: apperr.CodeProjectNotFound, Error: err.Error(), HTTPStatus: status}
			}
		}
		rep, err := e.rci.Cycle(rci.CycleInput{
			Memory:     pm,
			Session:    in.Session,
			ExportRCI2: in.ExportRCI2,
		})
		if err != nil {
			return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
		}
		e.applyRCIPolicyClosedLoop(pm.ProjectSlug, rep.Policy)
		if in.AutoBrainstorm {
			rci.PostCycleBrainstorm(e.hive, e.rci, in.TargetURL, proj, &rep)
		}
		raw, _ := json.Marshal(rep)
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
	default:
		return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: "invalid rci action: " + action, HTTPStatus: http.StatusBadRequest}
	}
}

func (e *Engine) syncMeshLesson(op string, req mesh.SyncRequest) mesh.SyncResponse {
	var env struct {
		hive.LessonInput
		Action string `json:"action"`
	}
	if len(req.Payload) > 0 {
		if err := json.Unmarshal(req.Payload, &env); err != nil {
			return mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "invalid lesson payload", HTTPStatus: http.StatusBadRequest}
		}
	}
	action := strings.ToLower(strings.TrimSpace(env.Action))
	if op == "lesson.list" || action == "list" || (action == "" && strings.TrimSpace(env.Mistake) == "" && strings.TrimSpace(env.CorrectUsage) == "") {
		list, err := e.hive.ListLessons()
		if err != nil {
			return mesh.SyncResponse{OK: false, Code: apperr.CodeInternalError, Error: err.Error(), HTTPStatus: http.StatusInternalServerError}
		}
		raw, _ := json.Marshal(map[string]any{"lessons": list, "cheatsheet": e.hive.TopCheatsheetLines(10)})
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
	}
	env.AgentID = firstNonEmptyHTTP(env.AgentID, req.NodeID)
	res, err := e.hive.RecordLesson(env.LessonInput)
	if err != nil {
		return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
	}
	raw, _ := json.Marshal(map[string]any{"lesson": res, "cheatsheet": e.hive.TopCheatsheetLines(10)})
	return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
}

func (e *Engine) syncMeshCRDT(req mesh.SyncRequest) mesh.SyncResponse {
	var incoming mesh.CRDTState
	if len(req.Payload) > 0 {
		if err := json.Unmarshal(req.Payload, &incoming); err != nil {
			return mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "invalid crdt.merge payload", HTTPStatus: http.StatusBadRequest}
		}
	}
	proj := firstNonEmptyHTTP(incoming.Project, req.Project, "default")
	incoming.Project = proj

	e.crdtMu.Lock()
	if e.crdtStates == nil {
		e.crdtStates = make(map[string]mesh.CRDTState)
	}
	merged, changed := mesh.MergeCRDT(e.crdtStates[proj], incoming)
	e.crdtStates[proj] = merged
	e.crdtMu.Unlock()

	if changed {
		e.publishSwarmEvent("crdt.merged", map[string]any{
			"project_slug": proj,
			"node_id":      req.NodeID,
			"tasks":        len(merged.Tasks),
			"findings":     len(merged.Findings),
			"graph_nodes":  len(merged.GraphNodes),
		})
	}
	raw, _ := json.Marshal(mesh.CRDTMergeResponse{State: merged, Changed: changed})
	return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
}

func (e *Engine) handleDefaultMeshWitness(_ context.Context, _ string, payload json.RawMessage) (json.RawMessage, error) {
	priv, err := e.loadOrCreateWitnessKey()
	if err != nil {
		return nil, err
	}
	var env struct {
		Receipt *proof.Receipt `json:"receipt"`
		Bundle  *proof.Bundle  `json:"bundle"`
		Kind    string         `json:"kind"`
	}
	if err := json.Unmarshal(payload, &env); err == nil {
		kind := firstNonEmptyHTTP(env.Kind, "coordinator_witness")
		if env.Receipt != nil && env.Receipt.ReceiptHash != "" {
			att, signErr := proof.SignReceiptWitness(priv, *env.Receipt, kind, "coordinator", time.Now().UTC())
			if signErr != nil {
				return nil, signErr
			}
			return json.Marshal(att)
		}
		if env.Bundle != nil && env.Bundle.ChainMerkleRoot != "" {
			att, signErr := proof.SignBundleWitness(priv, *env.Bundle, kind, "coordinator", time.Now().UTC())
			if signErr != nil {
				return nil, signErr
			}
			return json.Marshal(att)
		}
	}
	var rawRec proof.Receipt
	if err := json.Unmarshal(payload, &rawRec); err == nil && rawRec.ReceiptHash != "" {
		att, signErr := proof.SignReceiptWitness(priv, rawRec, "coordinator_witness", "coordinator", time.Now().UTC())
		if signErr != nil {
			return nil, signErr
		}
		return json.Marshal(att)
	}
	return nil, errors.New("witness payload must contain a sealed cpr1 receipt or bundle")
}

func (e *Engine) loadOrCreateWitnessKey() (ed25519.PrivateKey, error) {
	e.witnessMu.Lock()
	defer e.witnessMu.Unlock()
	if len(e.witnessKey) == ed25519.PrivateKeySize {
		return e.witnessKey, nil
	}
	baseDir := ""
	if e.hive != nil {
		baseDir = strings.TrimSpace(e.hive.BaseDir())
	}
	if baseDir != "" {
		keyPath := filepath.Join(baseDir, "_global", "witness.ed25519.key")
		if info, err := os.Lstat(keyPath); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return nil, errors.New("witness key path must be a regular file")
			}
			raw, readErr := os.ReadFile(keyPath)
			if readErr != nil {
				return nil, readErr
			}
			decoded, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
			if decErr != nil || len(decoded) != ed25519.SeedSize {
				return nil, errors.New("corrupted witness ed25519 key")
			}
			e.witnessKey = ed25519.NewKeyFromSeed(decoded)
			return e.witnessKey, nil
		}
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := apperr.WriteFileAtomic(keyPath, []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
			return nil, err
		}
		e.witnessKey = ed25519.NewKeyFromSeed(seed)
		return e.witnessKey, nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	e.witnessKey = priv
	return priv, nil
}

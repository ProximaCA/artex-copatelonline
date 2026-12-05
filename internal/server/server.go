// Package server exposes the embedded Copatel Online web console, Streamable HTTP MCP, and Day-1 telemetry API.
package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mcp"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/telemetry"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
	"github.com/ProximaCA/artex-copatelonline/internal/version"
)

const (
	maxRequestBytes  = 1 << 20 // 1 MiB
	maxValidateBytes = 2 << 20 // 2 MiB (matches CLI, MCP, and nginx client_max_body_size)
)

//go:embed ui.html
var embeddedUI []byte

//go:embed stats.html
var embeddedStatsUI []byte

//go:embed skill.md
var embeddedSkill string

//go:embed agents.md
var embeddedAgentsDoc string

// EmbeddedSkillMarkdown returns the built-in MatrixGuard agent skill template.
func EmbeddedSkillMarkdown() string {
	return embeddedSkill
}

// EmbeddedAgentsMarkdown returns the built-in Lego quickstart guide for AI agents.
func EmbeddedAgentsMarkdown() string {
	return embeddedAgentsDoc
}

// Options configures optional dependencies for Engine.
type Options struct {
	Version      string
	AdminToken   string
	BindHost     string
	AllowedHosts []string
	Bridge       *bridge.Client
	Telemetry    *telemetry.Tracker
	Registry     *validator.Registry
	Hive         *hive.Store
	RCI          *rci.Engine
}

// Engine serves the Copatel Online console, Streamable HTTP MCP, planning API, and Day-1 telemetry.
type Engine struct {
	version      string
	adminToken   string
	allowedHosts map[string]struct{}
	allowAnyHost bool
	artex        *bridge.Client
	telemetry    *telemetry.Tracker
	registry     *validator.Registry
	hive         *hive.Store
	rci          *rci.Engine
	mcpServer    *mcp.Server
}

// New constructs an Engine with default in-memory telemetry and session registry.
func New(artex *bridge.Client) *Engine {
	tr, _ := telemetry.New("")
	return NewWithOptions(Options{
		Version:   version.Default,
		Bridge:    artex,
		Telemetry: tr,
		Registry:  validator.NewRegistry(),
	})
}

// NewWithOptions constructs an Engine from explicit Options.
func NewWithOptions(opts Options) *Engine {
	if opts.Bridge == nil {
		opts.Bridge = bridge.NewClient("", "")
	}
	if opts.Telemetry == nil {
		opts.Telemetry, _ = telemetry.New("")
	}
	if opts.Registry == nil {
		opts.Registry = validator.NewRegistry()
	}
	if opts.Hive == nil {
		opts.Hive, _ = hive.NewStore("")
	}
	if opts.RCI == nil {
		opts.RCI = rci.NewEngine(opts.Hive.BaseDir())
	}
	opts.Version = version.Resolve(opts.Version)

	allowed, allowAny := mcp.BuildAllowedHosts(opts.BindHost, opts.AllowedHosts)
	eng := &Engine{
		version:      opts.Version,
		adminToken:   strings.TrimSpace(opts.AdminToken),
		allowedHosts: allowed,
		allowAnyHost: allowAny,
		artex:        opts.Bridge,
		telemetry:    opts.Telemetry,
		registry:     opts.Registry,
		hive:         opts.Hive,
		rci:          opts.RCI,
	}
	eng.attachMCPServer(opts)
	return eng
}

func (e *Engine) attachMCPServer(opts Options) {
	e.mcpServer = mcp.New(mcp.Config{
		Version:      opts.Version,
		SkillDoc:     embeddedSkill,
		AgentsDoc:    embeddedAgentsDoc,
		Bridge:       opts.Bridge,
		Registry:     opts.Registry,
		Hive:         opts.Hive,
		RCI:          opts.RCI,
		Telemetry:    opts.Telemetry,
		BindHost:     opts.BindHost,
		AllowedHosts: opts.AllowedHosts,
		AdminAuth:    e.authorizedBridgeDispatch,
		ProjectAuth:  e.authorizedProjectAccess,
	})
}

// Handler returns the root HTTP mux for the Copatel Online server.
func (e *Engine) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", e.handleUI)
	mux.HandleFunc("GET /healthz", e.handleHealth)

	// Agent Lego discovery & Streamable HTTP MCP.
	mux.Handle("GET /mcp", e.mcpServer)
	mux.Handle("POST /mcp", e.mcpServer)
	mux.HandleFunc("GET /llms.txt", e.handleAgentsDoc("llms_txt_fetch"))
	mux.HandleFunc("GET /AGENTS.md", e.handleAgentsDoc("agents_md_fetch"))
	mux.HandleFunc("GET /skill.md", e.handleSkillDoc)

	// Day-1 zero-auth agent track link, SVG counter badge, and analytics endpoints.
	mux.HandleFunc("GET /t/ping", e.handleTrackPing)
	mux.HandleFunc("GET /t/badge.svg", e.handleBadgeSVG)
	mux.HandleFunc("GET /stats", e.handleStatsUI)
	mux.HandleFunc("GET /api/v1/stats", e.handleStatsJSON)

	// Interactive Pixel-Art Swarm HQ, 3-column Kanban taskbar, RPG profiles & business analytics.
	mux.HandleFunc("GET /swarm", e.handleSwarmUI)
	mux.HandleFunc("GET /api/v1/swarm/overview", e.handleSwarmOverview)
	mux.HandleFunc("GET /api/v1/swarm/profile", e.handleSwarmProfileGet)
	mux.HandleFunc("POST /api/v1/swarm/profile", e.handleSwarmProfilePost)
	mux.HandleFunc("GET /api/v1/projects/{slug}/board", e.handleProjectBoardGet)
	mux.HandleFunc("POST /api/v1/projects/board", e.handleProjectBoardPost)

	// Core Copatel API.
	mux.HandleFunc("GET /api/v1/profiles", e.handleProfiles)
	mux.HandleFunc("POST /api/v1/plan", e.handlePlan)
	mux.HandleFunc("POST /api/v1/validate", e.handleValidate)
	mux.HandleFunc("POST /api/v1/launch", e.handleLaunch)
	mux.HandleFunc("POST /api/v1/sessions/restore", e.handleSessionRestore)
	mux.HandleFunc("GET /api/v1/sessions/{id}", e.handleSessionStatus)
	mux.HandleFunc("POST /api/v1/sessions/{id}/authorize", e.handleAuthorize)
	mux.HandleFunc("GET /api/v1/projects/{slug}", e.handleProjectGet)
	mux.HandleFunc("POST /api/v1/projects/record", e.handleProjectRecord)
	mux.HandleFunc("POST /api/v1/projects/finish-check", e.handleProjectFinishCheck)
	mux.HandleFunc("POST /api/v1/projects/brainstorm", e.handleProjectBrainstorm)
	mux.HandleFunc("POST /api/v1/projects/rci", e.handleProjectRCI)
	mux.HandleFunc("POST /api/v1/projects/rci/cycle", e.handleProjectRCICycle)
	mux.HandleFunc("GET /api/v1/projects/{slug}/rci", e.handleProjectRCIStatus)
	mux.HandleFunc("GET /api/v1/lessons", e.handleLessonsList)
	mux.HandleFunc("POST /api/v1/lessons", e.handleLessonsRecord)
	return e.allowedHostGuard(mux)
}

func (e *Engine) allowedHostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code, msg := mcp.ValidateRequestOriginAndHost(r, e.allowedHosts, e.allowAnyHost); code != 0 {
			writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (e *Engine) handleUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(embeddedUI)
}

func (e *Engine) handleHealth(w http.ResponseWriter, r *http.Request) {
	configured := e.artex.Enabled()
	connected := false
	var bridgeErr string
	var bridgeCode string
	if configured {
		pctx, cancel := context.WithTimeout(r.Context(), 800*time.Millisecond)
		_, err := e.artex.FetchProfiles(pctx)
		cancel()
		if err != nil {
			d := apperr.ClassifyBridgeError(err, false)
			bridgeErr = err.Error()
			bridgeCode = d.Code
		} else {
			connected = true
		}
	}
	payload := map[string]any{
		"ok":               true,
		"version":          e.version,
		"artex_configured": configured,
		"artex_connected":  connected,
		"active_sessions":  e.registry.Count(),
	}
	if bridgeErr != "" {
		payload["bridge_error"] = bridgeErr
		payload["bridge_error_code"] = bridgeCode
	}
	writeJSON(w, http.StatusOK, payload)
}

func (e *Engine) handleAgentsDoc(eventName string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		e.telemetry.TrackHTTP(r, eventName, "", r.URL.Path)
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = io.WriteString(w, embeddedAgentsDoc)
	}
}

func (e *Engine) handleSkillDoc(w http.ResponseWriter, r *http.Request) {
	e.telemetry.TrackHTTP(r, "skill_fetch", "", "/skill.md")
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(w, embeddedSkill)
}

func (e *Engine) handleTrackPing(w http.ResponseWriter, r *http.Request) {
	rec := e.telemetry.TrackHTTP(r, "ping_link", "", "")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"tracked":      true,
		"agent_family": rec.AgentFamily,
	})
}

func (e *Engine) handleBadgeSVG(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("track") == "1" {
		e.telemetry.TrackHTTP(r, "badge_view", "", "")
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	_, _ = io.WriteString(w, e.telemetry.BadgeSVG())
}

func (e *Engine) handleStatsUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(embeddedStatsUI)
}

func (e *Engine) handleStatsJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !e.authorizedAdmin(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	writeJSON(w, http.StatusOK, e.telemetry.Snapshot())
}

func (e *Engine) authorizedAdmin(r *http.Request) bool {
	if e.adminToken == "" {
		return true
	}
	if r == nil {
		return false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return false
	}
	candidate := strings.TrimSpace(auth[7:])
	if candidate == "" {
		return false
	}
	expectedDigest := sha256.Sum256([]byte(e.adminToken))
	candidateDigest := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(candidateDigest[:], expectedDigest[:]) == 1
}

func (e *Engine) authorizedBridgeDispatch(r *http.Request) bool {
	if e.adminToken == "" {
		return false
	}
	return e.authorizedAdmin(r)
}

func (e *Engine) authorizedProjectAccess(r *http.Request) bool {
	if e.adminToken == "" {
		return false
	}
	return e.authorizedAdmin(r)
}

func (e *Engine) handleProfiles(w http.ResponseWriter, r *http.Request) {
	configured := e.artex.Enabled()
	pctx, cancel := context.WithTimeout(r.Context(), 800*time.Millisecond)
	profiles, err := e.artex.FetchProfiles(pctx)
	cancel()
	resp := map[string]any{
		"artex_configured": configured,
		"artex_connected":  configured && err == nil,
	}
	if err != nil {
		d := apperr.ClassifyBridgeError(err, false)
		profiles = planner.DefaultCatalog()
		resp["bridge_error"] = err.Error()
		resp["bridge_error_code"] = d.Code
	}
	resp["profiles"] = profiles
	writeJSON(w, http.StatusOK, resp)
}

func (e *Engine) handlePlan(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	var req planner.PlanRequest
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "Send a valid JSON object matching PlanRequest.", false))
		return
	}
	if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "budget_usd, token_budget, and max_workers must be non-negative", "Provide non-negative numeric values.", false))
		return
	}
	if r.URL.Query().Get("source") != "ui" {
		e.telemetry.TrackHTTP(r, "api_plan", "", req.BudgetMode)
	}
	profiles := e.artex.FetchProfilesCached(r.Context())
	plan := planner.Compute(req, profiles)
	writeJSON(w, http.StatusOK, map[string]any{
		"plan": plan,
	})
}

func (e *Engine) handleValidate(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	var bundle validator.EvidenceBundle
	if err := decodeBoundedJSONLimit(w, r, maxValidateBytes, &bundle); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "Send a valid JSON object matching EvidenceBundle (up to 2 MiB).", false))
		return
	}
	e.telemetry.TrackHTTP(r, "api_validate", "", bundle.Layer)
	var evalOpts validator.EvalOptions
	if e.authorizedProjectAccess(r) && e.rci != nil {
		slugs := []string{hive.SlugifyTarget(bundle.TargetURL, "")}
		if e.hive != nil {
			slugs = append(slugs, e.hive.MatchingProjectSlugs(bundle.TargetURL)...)
		}
		for _, slug := range slugs {
			if pol, ok := e.rci.ActivePolicy(slug); ok && pol.RequireBaselineProof {
				evalOpts.RequireBaselineProof = true
				break
			}
		}
	}
	verdict := validator.EvaluateWithOptions(bundle, evalOpts)
	if e.hive != nil && e.authorizedProjectAccess(r) {
		if err := e.hive.RecordProofVerdict(bundle.TargetURL, verdict.Accepted, verdict.Reason); err != nil {
			e.telemetry.TrackHTTP(r, "hive_persist_error", "", "validate")
		}
		if verdict.Accepted {
			_ = e.refreshHTTPCheckpoint("", bundle.TargetURL, "", "", "verified HTTP proof")
		}
	}
	writeJSON(w, http.StatusOK, verdict)
}

func (e *Engine) handleLaunch(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if e.artex.Enabled() && !e.authorizedBridgeDispatch(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required to dispatch tasks to bridged ARTEX server"))
		return
	}
	var req planner.PlanRequest
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "Send a valid JSON object with target_url (or alias target/url) or restore_token.", false))
		return
	}
	if strings.TrimSpace(req.RestoreToken) != "" && !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required to restore a session"))
		return
	}
	if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "budget_usd, token_budget, and max_workers must be non-negative", "Provide non-negative numeric values.", false))
		return
	}
	if strings.TrimSpace(req.TargetURL) != "" {
		cleanTarget, err := mcp.ValidateTargetURL(req.TargetURL)
		if err != nil {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "Provide an http:// or https:// target URL with a non-empty host.", false))
			return
		}
		req.TargetURL = cleanTarget
	}
	if handled, fallbackReason := e.tryRestoreInHTTPLaunch(w, r, req); handled {
		return
	} else {
		e.finishHTTPLaunch(w, r, req, fallbackReason)
	}
}

func (e *Engine) finishHTTPLaunch(w http.ResponseWriter, r *http.Request, req planner.PlanRequest, fallbackReason string) {
	if strings.TrimSpace(req.TargetURL) == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "target_url is required", "Provide target_url (aliases target or url are also accepted).", false))
		return
	}

	var (
		profiles []planner.ModelProfile
		res      bridge.LaunchResult
	)
	if e.artex.Enabled() {
		var err error
		profiles, err = e.artex.FetchProfiles(r.Context())
		if err != nil {
			d := apperr.ClassifyBridgeError(err, false)
			if !req.FallbackLocal {
				writeDetailError(w, http.StatusBadGateway, d)
				return
			}
			plan := planner.Compute(req, planner.DefaultCatalog())
			sess := e.registry.Create(plan)
			res.ProjectBrief = e.attachProjectBrief(sess, req, plan, r)
			bs := e.artex.ProbeSessionBridge(r.Context(), false, "")
			res.SessionID = sess.ID
			res.Plan = plan
			res.ARTEXBridge = &bs
			e.attachLaunchRestoreHook(sess, req, &res, fallbackReason, r)
			e.telemetry.TrackHTTP(r, "api_launch", "", plan.Regime)
			writeJSON(w, http.StatusCreated, res)
			return
		}
		plan := planner.Compute(req, profiles)
		taskID, err := e.artex.DispatchTask(r.Context(), req.Name, req, plan)
		if err != nil {
			d := apperr.ClassifyBridgeError(err, true)
			if !req.FallbackLocal {
				writeDetailError(w, http.StatusBadGateway, d)
				return
			}
			sess := e.registry.Create(plan)
			res.ProjectBrief = e.attachProjectBrief(sess, req, plan, r)
			bs := e.artex.ProbeSessionBridge(r.Context(), false, "")
			res.SessionID = sess.ID
			res.Plan = plan
			res.ARTEXBridge = &bs
			e.attachLaunchRestoreHook(sess, req, &res, fallbackReason, r)
			e.telemetry.TrackHTTP(r, "api_launch", "", plan.Regime)
			writeJSON(w, http.StatusCreated, res)
			return
		}
		sess := e.registry.Create(plan)
		sess.SetARTEXTask(taskID)
		res.ProjectBrief = e.attachProjectBrief(sess, req, plan, r)
		res.DispatchedToARTEX = true
		res.TaskID = taskID
		res.SessionID = sess.ID
		res.Plan = plan
		res.ARTEXBridge = &validator.BridgeStatus{
			Configured:   true,
			Connected:    true,
			Degraded:     false,
			Status:       "connected",
			TaskID:       taskID,
			TaskState:    "dispatched",
			CheckedAtUTC: time.Now().UTC().Format(time.RFC3339),
		}
		e.attachLaunchRestoreHook(sess, req, &res, fallbackReason, r)
		e.telemetry.TrackHTTP(r, "api_launch", "", plan.Regime)
		writeJSON(w, http.StatusCreated, res)
		return
	}

	plan := planner.Compute(req, planner.DefaultCatalog())
	sess := e.registry.Create(plan)
	res.ProjectBrief = e.attachProjectBrief(sess, req, plan, r)
	res.SessionID = sess.ID
	res.Plan = plan
	e.attachLaunchRestoreHook(sess, req, &res, fallbackReason, r)
	e.telemetry.TrackHTTP(r, "api_launch", "", plan.Regime)
	writeJSON(w, http.StatusCreated, res)
}

func (e *Engine) attachProjectBrief(sess *validator.Session, req planner.PlanRequest, plan planner.SwarmPlan, r *http.Request) *hive.ProjectBrief {
	slug := hive.SlugifyTarget(req.TargetURL, req.Project)
	sess.SetTargetProject(req.TargetURL, slug)
	if e.hive == nil || !e.authorizedProjectAccess(r) {
		return nil
	}
	brief := e.hive.BriefForSession(req.TargetURL, req.Project, plan.RecommendedWorkers, req.TaskMode, req.Description)
	return &brief
}

func (e *Engine) handleSessionStatus(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	sess, ok := e.registry.Get(id)
	if !ok {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found", "Verify the session ID returned by /api/v1/launch or copatel_session_start.", false))
		return
	}
	snap := sess.Snapshot()
	if !e.authorizedProjectAccess(r) {
		snap.ProjectSlug = ""
	}
	dispatched, taskID := sess.ARTEXTask()
	bs := e.artex.ProbeSessionBridge(r.Context(), dispatched, taskID)
	snap.ARTEXBridge = &bs
	writeJSON(w, http.StatusOK, snap)
}

type authorizeRequest struct {
	Wave         int      `json:"wave"`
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
}

func (a authorizeRequest) resolvedBranch() string {
	for _, v := range []string{a.BranchKey, a.Branch, a.TargetID} {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func (a authorizeRequest) resolvedEndpoint() string {
	for _, v := range []string{a.Endpoint, a.Route, a.Path} {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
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

func (e *Engine) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	sess, ok := e.registry.Get(id)
	if !ok {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found", "Verify the session ID returned by /api/v1/launch or copatel_session_start.", false))
		return
	}

	var req authorizeRequest
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "Send a valid JSON object matching authorize parameters.", false))
		return
	}
	branch := req.resolvedBranch()
	ep := req.resolvedEndpoint()
	if e.authorizedProjectAccess(r) {
		targetURL, projSlug, pctx := e.buildAuthorizeContext(sess, req.Wave, req.Method, branch, ep)
		dec := sess.AuthorizeWithContext(req.Wave, req.Method, req.AssetTier, branch, req.resolvedCost(), req.resolvedEV(), req.Tokens, req.MadeProgress, req.Hypothesis, pctx)
		if e.hive != nil && (targetURL != "" || projSlug != "") {
			e.hive.RecordProbeOutcome(targetURL, projSlug, ep, dec.Wave, dec.Allowed)
		}
		if dec.Allowed || dec.Escalation != nil {
			summary := "authorized probe spend"
			if dec.Escalation != nil {
				summary = "m3 circuit breaker tripped"
			}
			_ = e.refreshHTTPCheckpoint(id, targetURL, projSlug, "", summary)
		}
		writeJSON(w, http.StatusOK, dec)
		return
	}
	dec := sess.Authorize(req.Wave, req.Method, req.AssetTier, branch, req.resolvedCost(), req.resolvedEV(), req.Tokens, req.MadeProgress, req.Hypothesis)
	writeJSON(w, http.StatusOK, dec)
}

func (e *Engine) buildAuthorizeContext(sess *validator.Session, wave int, method, branchKey, endpoint string) (string, string, validator.ProbeContext) {
	targetURL, projSlug := sess.TargetProject()
	var pmPtr *hive.ProjectMemory
	if e.hive != nil && (targetURL != "" || projSlug != "") {
		if loaded, err := e.hive.LoadExisting(targetURL, projSlug); err == nil {
			pmPtr = &loaded
			if projSlug == "" {
				projSlug = loaded.ProjectSlug
			}
		}
	}
	var polPtr *rci.HarnessPolicy
	if e.rci != nil && projSlug != "" {
		if pol, ok := e.rci.ActivePolicy(projSlug); ok {
			polPtr = &pol
		}
	}
	return targetURL, projSlug, rci.BuildProbeContext(pmPtr, polPtr, wave, method, branchKey, endpoint)
}

func (e *Engine) resolveProjectTarget(targetURL, project, sessionID string) (string, string, bool) {
	cleanTarget := strings.TrimSpace(targetURL)
	cleanProj := strings.TrimSpace(project)
	cleanSID := strings.TrimSpace(sessionID)
	if cleanTarget == "" && cleanProj == "" && cleanSID != "" {
		sess, ok := e.registry.Get(cleanSID)
		if !ok {
			return "", "", true
		}
		cleanTarget, cleanProj = sess.TargetProject()
	}
	return cleanTarget, cleanProj, false
}

func (e *Engine) handleProjectGet(w http.ResponseWriter, r *http.Request) {
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	slug := strings.TrimSpace(r.PathValue("slug"))
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		target = strings.TrimSpace(r.URL.Query().Get("url"))
	}
	workers := 10
	if rawWorkers := strings.TrimSpace(r.URL.Query().Get("workers")); rawWorkers != "" {
		parsedWorkers, err := strconv.Atoi(rawWorkers)
		if err != nil || parsedWorkers < 1 {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "workers must be a positive integer", "", false))
			return
		}
		workers = parsedWorkers
	}
	pm, err := e.hive.LoadExisting(target, slug)
	if err != nil {
		if errors.Is(err, hive.ErrProjectNotFound) {
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record a finding or initialize project memory first.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	q := r.URL.Query()
	mode := strings.TrimSpace(q.Get("task_mode"))
	if mode == "" {
		mode = strings.TrimSpace(q.Get("mode"))
	}
	if mode == "" {
		mode = pm.EffectiveMode()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"memory":            pm,
		"colony_roles":      hive.AssignColonyRolesForMode(workers, mode),
		"global_cheatsheet": e.hive.TopCheatsheetLines(8),
	})
}

func (e *Engine) handleProjectRecord(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	var in hive.RecordInput
	if err := decodeBoundedJSON(w, r, &in); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	var sessMissed bool
	in.TargetURL, in.Project, sessMissed = e.resolveProjectTarget(in.TargetURL, in.Project, in.SessionID)
	if sessMissed {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+strings.TrimSpace(in.SessionID), "Start a new session via /api/v1/launch or pass target_url/project explicitly.", false))
		return
	}
	if in.TargetURL == "" && in.Project == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "", false))
		return
	}
	res, err := e.hive.Record(in)
	if err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	if res.RecordedFinding != nil || res.ResolvedItemID != "" || len(res.NewLeads) > 0 || len(res.NewChains) > 0 {
		res.SessionResume = e.refreshHTTPCheckpoint(in.SessionID, in.TargetURL, res.ProjectSlug, in.TaskMode, "recorded findings/leads")
	}
	writeJSON(w, http.StatusOK, res)
}

func (e *Engine) handleProjectFinishCheck(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	var req struct {
		Project   string `json:"project"`
		ProjectID string `json:"project_id"`
		TargetURL string `json:"target_url"`
		Target    string `json:"target"`
		URL       string `json:"url"`
		SessionID string `json:"session_id"`
		ID        string `json:"id"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	sid := strings.TrimSpace(req.SessionID)
	if sid == "" {
		sid = strings.TrimSpace(req.ID)
	}
	rawTarget := strings.TrimSpace(req.TargetURL)
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.Target)
	}
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.URL)
	}
	rawProj := strings.TrimSpace(req.Project)
	if rawProj == "" {
		rawProj = strings.TrimSpace(req.ProjectID)
	}
	targetURL, proj, sessMissed := e.resolveProjectTarget(rawTarget, rawProj, sid)
	if sessMissed {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Start a new session via /api/v1/launch or pass target_url/project explicitly.", false))
		return
	}
	var budget hive.SessionBudgetState
	if sid != "" {
		if sess, ok := e.registry.Get(sid); ok {
			snap := sess.Snapshot()
			budget = hive.SessionBudgetState{
				Attached:       true,
				TotalBudgetUSD: snap.Plan.TotalBudgetUSD,
				RemainingUSD:   snap.RemainingTotal,
				Wave2SpentUSD:  snap.Wave2SpentUSD,
				EnableChains:   snap.Plan.EnableChains,
			}
		}
	}
	if targetURL == "" && proj == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "", false))
		return
	}
	verdict, err := e.hive.EvaluateFinishGate(targetURL, proj, budget)
	if err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	writeJSON(w, http.StatusOK, verdict)
}

func (e *Engine) handleProjectBrainstorm(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	var in hive.BrainstormInput
	if err := decodeBoundedJSON(w, r, &in); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	var sessMissed bool
	in.TargetURL, in.Project, sessMissed = e.resolveProjectTarget(in.TargetURL, in.Project, in.SessionID)
	if sessMissed {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+strings.TrimSpace(in.SessionID), "Start a new session via /api/v1/launch or pass target_url/project explicitly.", false))
		return
	}
	if in.TargetURL == "" && in.Project == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "", false))
		return
	}
	bar, err := e.hive.Brainstorm(in)
	if err != nil {
		switch {
		case errors.Is(err, hive.ErrBrainstormNotFound):
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeBrainstormNotFound, err.Error(), "Call brainstorm with action=open first.", false))
		case errors.Is(err, hive.ErrAlreadySpokeInRound):
			writeDetailError(w, http.StatusConflict, apperr.New(apperr.CodeAlreadySpokeInRound, err.Error(), "Each agent speaks once per round without interrupting.", false))
		default:
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		}
		return
	}
	writeJSON(w, http.StatusOK, bar)
}

func (e *Engine) handleProjectRCI(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	var req struct {
		Project   string `json:"project"`
		ProjectID string `json:"project_id"`
		TargetURL string `json:"target_url"`
		Target    string `json:"target"`
		URL       string `json:"url"`
		SessionID string `json:"session_id"`
		ID        string `json:"id"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	rawTarget := strings.TrimSpace(req.TargetURL)
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.Target)
	}
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.URL)
	}
	rawProj := strings.TrimSpace(req.Project)
	if rawProj == "" {
		rawProj = strings.TrimSpace(req.ProjectID)
	}
	rawSID := strings.TrimSpace(req.SessionID)
	if rawSID == "" {
		rawSID = strings.TrimSpace(req.ID)
	}
	targetURL, proj, sessMissed := e.resolveProjectTarget(rawTarget, rawProj, rawSID)
	if sessMissed {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+rawSID, "Start a new session via /api/v1/launch or pass target_url/project explicitly.", false))
		return
	}
	if targetURL == "" && proj == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "", false))
		return
	}
	bundle, err := e.hive.ExportRCIBundle(targetURL, proj)
	if err != nil {
		if errors.Is(err, hive.ErrProjectNotFound) {
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record engineering improvement signals first.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (e *Engine) handleProjectRCIStatus(w http.ResponseWriter, r *http.Request) {
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	rawSlug := strings.TrimSpace(r.PathValue("slug"))
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		target = strings.TrimSpace(r.URL.Query().Get("url"))
	}
	slug := hive.SlugifyTarget(target, rawSlug)
	st, err := e.rci.Status(slug)
	if err != nil {
		if errors.Is(err, rci.ErrStateNotFound) {
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Run POST /api/v1/projects/rci/cycle first.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (e *Engine) handleLessonsList(w http.ResponseWriter, r *http.Request) {
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	lessons, err := e.hive.ListLessons()
	if err != nil {
		writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Check server global lessons storage.", false))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lessons":    lessons,
		"cheatsheet": e.hive.TopCheatsheetLines(10),
	})
}

func (e *Engine) handleLessonsRecord(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	var in hive.LessonInput
	if err := decodeBoundedJSON(w, r, &in); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	in.AutoCaptured = false
	saved, err := e.hive.RecordLesson(in)
	if err != nil {
		if errors.Is(err, hive.ErrLessonStorage) {
			writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Check server global lessons storage.", false))
			return
		}
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "Provide mistake and correct_usage fields.", false))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lesson":     saved,
		"cheatsheet": e.hive.TopCheatsheetLines(10),
	})
}

func (e *Engine) handleProjectRCICycle(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required"))
		return
	}
	var req struct {
		Action         string `json:"action"`
		Project        string `json:"project"`
		ProjectID      string `json:"project_id"`
		TargetURL      string `json:"target_url"`
		Target         string `json:"target"`
		URL            string `json:"url"`
		SessionID      string `json:"session_id"`
		ID             string `json:"id"`
		AutoBrainstorm bool   `json:"auto_brainstorm"`
		ExportRCI2     bool   `json:"export_rci2"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload: "+err.Error(), "", false))
		return
	}
	rawTarget := strings.TrimSpace(req.TargetURL)
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.Target)
	}
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.URL)
	}
	rawProj := strings.TrimSpace(req.Project)
	if rawProj == "" {
		rawProj = strings.TrimSpace(req.ProjectID)
	}
	rawSID := strings.TrimSpace(req.SessionID)
	if rawSID == "" {
		rawSID = strings.TrimSpace(req.ID)
	}
	targetURL, proj, sessMissed := e.resolveProjectTarget(rawTarget, rawProj, rawSID)
	if sessMissed {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+rawSID, "Start a new session via /api/v1/launch or pass target_url/project explicitly.", false))
		return
	}
	if targetURL == "" && proj == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeMissingTargetURL, "session_id, target_url, or project is required", "", false))
		return
	}
	var (
		activeSess *validator.Session
		snapPtr    *validator.SessionSnapshot
	)
	if rawSID != "" {
		if sess, ok := e.registry.Get(rawSID); ok {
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
	switch action {
	case "status":
		st, err := e.rci.Status(slug)
		if err != nil {
			if errors.Is(err, rci.ErrStateNotFound) {
				writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Run action=cycle first.", false))
				return
			}
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
			return
		}
		writeJSON(w, http.StatusOK, st)
	case "reset":
		st, err := e.rci.Reset(slug)
		if err != nil {
			if errors.Is(err, rci.ErrStateNotFound) {
				writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Run action=cycle first.", false))
				return
			}
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
			return
		}
		if activeSess != nil {
			_ = activeSess.RebalanceWaveCaps(0)
			_ = e.refreshHTTPCheckpoint(rawSID, targetURL, slug, "", "reset RCI wave caps")
		}
		writeJSON(w, http.StatusOK, st)
	case "diagnose":
		pm, err := e.hive.LoadExisting(targetURL, proj)
		if err != nil {
			if errors.Is(err, hive.ErrProjectNotFound) && snapPtr != nil {
				pm = hive.ProjectMemory{ProjectSlug: slug, TargetURL: targetURL}
			} else if errors.Is(err, hive.ErrProjectNotFound) {
				writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record findings or pass an active session_id.", false))
				return
			} else {
				writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
				return
			}
		}
		writeJSON(w, http.StatusOK, rci.Diagnose(pm, snapPtr))
	case "cycle":
		pm, err := e.hive.LoadExisting(targetURL, proj)
		if err != nil {
			if errors.Is(err, hive.ErrProjectNotFound) && snapPtr != nil {
				pm, err = e.hive.LoadOrInitWithMode(targetURL, proj, "")
			}
			if err != nil {
				if errors.Is(err, hive.ErrProjectNotFound) {
					writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record findings or pass an active session_id first.", false))
					return
				}
				writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
				return
			}
		}
		rep, err := e.rci.Cycle(rci.CycleInput{
			Memory:     pm,
			Session:    snapPtr,
			ExportRCI2: req.ExportRCI2,
		})
		if err != nil {
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
			return
		}
		if activeSess != nil {
			updatedPlan := activeSess.RebalanceWaveCaps(pm.Stats.PendingChains)
			if pm.Stats.PendingChains > 0 && updatedPlan.EnableChains {
				rep.RebalancedPlan = &updatedPlan
			}
		}
		if req.AutoBrainstorm {
			rci.PostCycleBrainstorm(e.hive, e.rci, targetURL, proj, &rep)
		}
		_ = e.refreshHTTPCheckpoint(rawSID, targetURL, pm.ProjectSlug, pm.TaskMode, "completed RCI cycle")
		writeJSON(w, http.StatusOK, rep)
	default:
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "invalid action: "+req.Action, "Expected cycle, diagnose, status, or reset.", false))
	}
}

func (e *Engine) checkJSONPostGuard(r *http.Request) (int, string) {
	if code, msg := mcp.ValidateRequestOriginAndHost(r, e.allowedHosts, e.allowAnyHost); code != 0 {
		return code, msg
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if !strings.HasPrefix(ct, "application/json") {
		return http.StatusUnsupportedMediaType, "Content-Type must be application/json"
	}
	return 0, ""
}

func decodeBoundedJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	return decodeBoundedJSONLimit(w, r, maxRequestBytes, dst)
}

func decodeBoundedJSONLimit(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	reader := http.MaxBytesReader(w, r.Body, limit)
	defer func() { _ = reader.Close() }()
	dec := json.NewDecoder(reader)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	payload, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("{\"error\":\"response serialization error\"}\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = w.Write(payload)
	_, _ = w.Write([]byte("\n"))
}

func writeDetailError(w http.ResponseWriter, statusCode int, d apperr.Detail) {
	writeJSON(w, statusCode, d.ToHTTP())
}

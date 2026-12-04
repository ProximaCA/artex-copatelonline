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
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/mcp"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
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
	}
	eng.mcpServer = mcp.New(mcp.Config{
		Version:      opts.Version,
		SkillDoc:     embeddedSkill,
		AgentsDoc:    embeddedAgentsDoc,
		Bridge:       opts.Bridge,
		Registry:     opts.Registry,
		Telemetry:    opts.Telemetry,
		BindHost:     opts.BindHost,
		AllowedHosts: opts.AllowedHosts,
		AdminAuth:    eng.authorizedBridgeDispatch,
	})
	return eng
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

	// Core Copatel API.
	mux.HandleFunc("GET /api/v1/profiles", e.handleProfiles)
	mux.HandleFunc("POST /api/v1/plan", e.handlePlan)
	mux.HandleFunc("POST /api/v1/validate", e.handleValidate)
	mux.HandleFunc("POST /api/v1/launch", e.handleLaunch)
	mux.HandleFunc("GET /api/v1/sessions/{id}", e.handleSessionStatus)
	mux.HandleFunc("POST /api/v1/sessions/{id}/authorize", e.handleAuthorize)
	return e.allowedHostGuard(mux)
}

func (e *Engine) allowedHostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code, msg := mcp.ValidateRequestOriginAndHost(r, e.allowedHosts, e.allowAnyHost); code != 0 {
			writeError(w, code, msg)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (e *Engine) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(embeddedUI)
}

func (e *Engine) handleHealth(w http.ResponseWriter, r *http.Request) {
	configured := e.artex.Enabled()
	connected := false
	var bridgeErr string
	if configured {
		pctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		_, err := e.artex.FetchProfiles(pctx)
		cancel()
		if err != nil {
			bridgeErr = err.Error()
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

func (e *Engine) handleStatsUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !e.authorizedAdmin(r) {
		writeError(w, http.StatusUnauthorized, "admin token required (Authorization: Bearer)")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(embeddedStatsUI)
}

func (e *Engine) handleStatsJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !e.authorizedAdmin(r) {
		writeError(w, http.StatusUnauthorized, "admin token required (Authorization: Bearer)")
		return
	}
	writeJSON(w, http.StatusOK, e.telemetry.Snapshot())
}

func (e *Engine) authorizedAdmin(r *http.Request) bool {
	if e.adminToken == "" {
		return true
	}
	var candidate string
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		candidate = strings.TrimSpace(auth[7:])
	}
	if candidate == "" {
		if c, err := r.Cookie("copatel_admin"); err == nil {
			candidate = strings.TrimSpace(c.Value)
		}
	}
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

func (e *Engine) handleProfiles(w http.ResponseWriter, r *http.Request) {
	configured := e.artex.Enabled()
	profiles, err := e.artex.FetchProfiles(r.Context())
	resp := map[string]any{
		"artex_configured": configured,
		"artex_connected":  configured && err == nil,
	}
	if err != nil {
		profiles = planner.DefaultCatalog()
		resp["bridge_error"] = err.Error()
	}
	resp["profiles"] = profiles
	writeJSON(w, http.StatusOK, resp)
}

func (e *Engine) handlePlan(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeError(w, code, msg)
		return
	}
	var req planner.PlanRequest
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}
	if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
		writeError(w, http.StatusBadRequest, "budget_usd, token_budget, and max_workers must be non-negative")
		return
	}
	if r.URL.Query().Get("source") != "ui" {
		e.telemetry.TrackHTTP(r, "api_plan", "", req.BudgetMode)
	}
	profiles := planner.DefaultCatalog()
	if e.artex.Enabled() {
		pctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		if fetched, err := e.artex.FetchProfiles(pctx); err == nil && len(fetched) > 0 {
			profiles = fetched
		}
		cancel()
	}
	plan := planner.Compute(req, profiles)
	writeJSON(w, http.StatusOK, map[string]any{
		"plan": plan,
	})
}

func (e *Engine) handleValidate(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeError(w, code, msg)
		return
	}
	var bundle validator.EvidenceBundle
	if err := decodeBoundedJSONLimit(w, r, maxValidateBytes, &bundle); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}
	e.telemetry.TrackHTTP(r, "api_validate", "", bundle.Layer)
	writeJSON(w, http.StatusOK, validator.Evaluate(bundle))
}

func (e *Engine) handleLaunch(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeError(w, code, msg)
		return
	}
	if e.artex.Enabled() && !e.authorizedBridgeDispatch(r) {
		writeError(w, http.StatusUnauthorized, "admin token required to dispatch tasks to bridged ARTEX server")
		return
	}
	var req planner.PlanRequest
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}
	if strings.TrimSpace(req.TargetURL) == "" {
		writeError(w, http.StatusBadRequest, "target_url is required")
		return
	}
	if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
		writeError(w, http.StatusBadRequest, "budget_usd, token_budget, and max_workers must be non-negative")
		return
	}

	var profiles []planner.ModelProfile
	if e.artex.Enabled() {
		var err error
		profiles, err = e.artex.FetchProfiles(r.Context())
		if err != nil {
			writeError(w, http.StatusBadGateway, "ARTEX bridge unreachable: "+err.Error())
			return
		}
	} else {
		profiles = planner.DefaultCatalog()
	}
	plan := planner.Compute(req, profiles)
	var res bridge.LaunchResult
	if e.artex.Enabled() {
		taskID, err := e.artex.DispatchTask(r.Context(), req.Name, req, plan)
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		res.DispatchedToARTEX = true
		res.TaskID = taskID
	}

	sess := e.registry.Create(plan)
	res.SessionID = sess.ID
	res.Plan = plan
	e.telemetry.TrackHTTP(r, "api_launch", "", plan.Regime)
	writeJSON(w, http.StatusCreated, res)
}

func (e *Engine) handleSessionStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sess, ok := e.registry.Get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	writeJSON(w, http.StatusOK, sess.Snapshot())
}

type authorizeRequest struct {
	Wave         int     `json:"wave"`
	Method       string  `json:"method"`
	AssetTier    string  `json:"asset_tier"`
	BranchKey    string  `json:"branch_key"`
	CostUSD      float64 `json:"cost_usd"`
	EstimatedEV  float64 `json:"estimated_ev_usd"`
	Tokens       int64   `json:"tokens"`
	MadeProgress bool    `json:"made_progress"`
	Hypothesis   string  `json:"hypothesis"`
}

func (e *Engine) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeError(w, code, msg)
		return
	}
	id := r.PathValue("id")
	sess, ok := e.registry.Get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}

	var req authorizeRequest
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}
	dec := sess.Authorize(req.Wave, req.Method, req.AssetTier, req.BranchKey, req.CostUSD, req.EstimatedEV, req.Tokens, req.MadeProgress, req.Hypothesis)
	writeJSON(w, http.StatusOK, dec)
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

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

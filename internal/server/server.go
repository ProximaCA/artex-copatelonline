// Package server exposes the embedded Copatel Online web console, Streamable HTTP MCP, and Day-1 telemetry API.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mcp"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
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
	Version         string
	AdminToken      string
	BindHost        string
	AllowedHosts    []string
	Bridge          *bridge.Client
	Telemetry       *telemetry.Tracker
	Registry        *validator.Registry
	Hive            *hive.Store
	RCI             *rci.Engine
	Broker          *mesh.Broker
	MeshCoordinator *mesh.Coordinator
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
	broker       *mesh.Broker
	meshMu       sync.RWMutex
	meshCoord    *mesh.Coordinator
	meshHandler  http.Handler
	crdtMu       sync.Mutex
	crdtStates   *apperr.FIFO[string, mesh.CRDTState]
	witnessMu    sync.Mutex
	witnessKey   ed25519.PrivateKey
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

	broker := opts.Broker
	if broker == nil {
		broker = mesh.NewBroker(mesh.BrokerConfig{})
	}

	var meshHandler http.Handler
	if opts.MeshCoordinator != nil {
		meshHandler = opts.MeshCoordinator.Handler()
	}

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
		broker:       broker,
		meshCoord:    opts.MeshCoordinator,
		meshHandler:  meshHandler,
		crdtStates:   apperr.NewFIFO[string, mesh.CRDTState](maxCRDTProjects),
	}
	eng.attachMCPServer(opts)
	if opts.MeshCoordinator != nil {
		opts.MeshCoordinator.SetFallbackHandlers(eng.handleDefaultMeshSync, eng.handleDefaultMeshWitness)
	}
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
	e.registerV3Routes(mux)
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
		profiles = bridge.DefaultProfiles()
		resp["bridge_error"] = err.Error()
		resp["bridge_error_code"] = d.Code
	}
	resp["profiles"] = profiles
	writeJSON(w, http.StatusOK, resp)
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

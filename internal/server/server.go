// Package server exposes the embedded Copatel Online web console and HTTP JSON API.
package server

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const (
	maxRequestBytes = 1 << 20 // 1 MiB
	maxLiveSessions = 1024
)

//go:embed ui.html
var embeddedUI []byte

//go:embed skill.md
var embeddedSkill string

// EmbeddedSkillMarkdown returns the built-in MatrixGuard agent skill template.
func EmbeddedSkillMarkdown() string {
	return embeddedSkill
}

// Engine serves the Copatel Online console, planning endpoints, and stateful guard sessions.
type Engine struct {
	artex    *bridge.Client
	mu       sync.RWMutex
	order    []string
	sessions map[string]*validator.Session
}

// New constructs an HTTP Engine with an optional remote ARTEX bridge client.
func New(artex *bridge.Client) *Engine {
	return &Engine{
		artex:    artex,
		sessions: make(map[string]*validator.Session),
	}
}

// Handler returns the root HTTP mux for the Copatel Online server.
func (e *Engine) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", e.handleUI)
	mux.HandleFunc("GET /healthz", e.handleHealth)
	mux.HandleFunc("GET /api/v1/profiles", e.handleProfiles)
	mux.HandleFunc("POST /api/v1/plan", e.handlePlan)
	mux.HandleFunc("POST /api/v1/validate", e.handleValidate)
	mux.HandleFunc("POST /api/v1/launch", e.handleLaunch)
	mux.HandleFunc("POST /api/v1/sessions/{id}/authorize", e.handleAuthorize)
	return mux
}

func (e *Engine) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(embeddedUI)
}

func (e *Engine) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"artex_connected": e.artex.Enabled(),
	})
}

func (e *Engine) handleProfiles(w http.ResponseWriter, r *http.Request) {
	profiles, err := e.artex.FetchProfiles(r.Context())
	if err != nil {
		profiles = planner.DefaultCatalog()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"artex_connected": e.artex.Enabled(),
		"profiles":        profiles,
	})
}

func (e *Engine) handlePlan(w http.ResponseWriter, r *http.Request) {
	var req planner.PlanRequest
	if err := decodeBoundedJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}
	if req.BudgetUSD < 0 || req.TokenBudget < 0 || req.MaxWorkers < 0 {
		writeError(w, http.StatusBadRequest, "budget_usd, token_budget, and max_workers must be non-negative")
		return
	}
	profiles, err := e.artex.FetchProfiles(r.Context())
	if err != nil {
		profiles = planner.DefaultCatalog()
	}
	plan := planner.Compute(req, profiles)
	writeJSON(w, http.StatusOK, map[string]any{
		"plan": plan,
	})
}

func (e *Engine) handleValidate(w http.ResponseWriter, r *http.Request) {
	var bundle validator.EvidenceBundle
	if err := decodeBoundedJSON(w, r, &bundle); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, validator.Evaluate(bundle))
}

type launchRequest struct {
	planner.PlanRequest
	Name string `json:"name,omitempty"`
}

func (e *Engine) handleLaunch(w http.ResponseWriter, r *http.Request) {
	var req launchRequest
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

	profiles, err := e.artex.FetchProfiles(r.Context())
	if err != nil {
		profiles = planner.DefaultCatalog()
	}
	plan := planner.Compute(req.PlanRequest, profiles)
	sessID := newSessionID()

	res := bridge.LaunchResult{
		SessionID: sessID,
		Plan:      plan,
	}
	if e.artex.Enabled() {
		taskID, err := e.artex.DispatchTask(r.Context(), req.Name, req.PlanRequest, plan)
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		res.DispatchedToARTEX = true
		res.TaskID = taskID
	}

	e.storeSession(sessID, validator.NewSession(sessID, plan))
	writeJSON(w, http.StatusCreated, res)
}

func (e *Engine) storeSession(id string, sess *validator.Session) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.order) >= maxLiveSessions {
		oldest := e.order[0]
		e.order = e.order[1:]
		delete(e.sessions, oldest)
	}
	e.order = append(e.order, id)
	e.sessions[id] = sess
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
	id := r.PathValue("id")
	e.mu.RLock()
	sess, ok := e.sessions[id]
	e.mu.RUnlock()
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

func decodeBoundedJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	reader := http.MaxBytesReader(w, r.Body, maxRequestBytes)
	defer func() { _ = reader.Close() }()
	dec := json.NewDecoder(reader)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func newSessionID() string {
	var buf [6]byte
	_, _ = rand.Read(buf[:])
	return "copatel-" + hex.EncodeToString(buf[:])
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
	w.WriteHeader(code)
	_, _ = w.Write(payload)
	_, _ = w.Write([]byte("\n"))
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

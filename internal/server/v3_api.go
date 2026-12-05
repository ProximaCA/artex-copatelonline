package server

import (
	"embed"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

//go:embed swarm/*
var embeddedSwarmFS embed.FS

const swarmCinemaCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src blob:; connect-src 'self'; frame-ancestors 'none'"

var allowedSwarmAssets = map[string]string{
	"swarm.css":       "text/css; charset=utf-8",
	"swarm-colony.js": "application/javascript; charset=utf-8",
	"swarm-graph.js":  "application/javascript; charset=utf-8",
	"swarm-export.js": "application/javascript; charset=utf-8",
}

// Broker returns the unified in-process SSE event broker shared by /swarm Cinema and Mesh federation.
func (e *Engine) Broker() *mesh.Broker {
	return e.broker
}

// AttachMeshCoordinator attaches or replaces the Mesh Coordinator served under /api/v1/mesh/*.
func (e *Engine) AttachMeshCoordinator(coord *mesh.Coordinator) {
	var handler http.Handler
	if coord != nil {
		handler = coord.Handler()
	}
	e.meshMu.Lock()
	e.meshCoord = coord
	e.meshHandler = handler
	e.meshMu.Unlock()
}

// Close releases background stream resources owned by the Engine.
func (e *Engine) Close() {
	if e.broker != nil {
		e.broker.Close()
	}
}

func (e *Engine) meshDispatchHandler() http.Handler {
	e.meshMu.RLock()
	defer e.meshMu.RUnlock()
	return e.meshHandler
}

func (e *Engine) publishSwarmEvent(eventType string, payload any) {
	if e == nil || e.broker == nil {
		return
	}
	e.broker.Publish("swarm", eventType, payload)
}

func (e *Engine) registerV3Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /swarm/assets/{file}", e.handleSwarmAsset)
	mux.HandleFunc("GET /api/v1/swarm/stream", e.handleSwarmStream)
	mux.HandleFunc("POST /api/v1/swarm/board", e.handleProjectBoardPost)

	mux.HandleFunc("GET /api/v1/projects/{slug}/proofs", e.handleProjectProofsList)
	mux.HandleFunc("POST /api/v1/projects/{slug}/proofs/export", e.handleProjectProofsExport)

	mux.HandleFunc("POST /api/v1/mesh/join", e.handleMeshDispatch)
	mux.HandleFunc("POST /api/v1/mesh/heartbeat", e.handleMeshDispatch)
	mux.HandleFunc("GET /api/v1/mesh/status", e.handleMeshDispatch)
	mux.HandleFunc("GET /api/v1/mesh/nodes", e.handleMeshDispatch)
	mux.HandleFunc("GET /api/v1/mesh/events", e.handleMeshDispatch)
	mux.HandleFunc("POST /api/v1/mesh/rpc", e.handleMeshDispatch)
}

func (e *Engine) handleSwarmUI(w http.ResponseWriter, _ *http.Request) {
	raw, err := embeddedSwarmFS.ReadFile("swarm/swarm.html")
	if err != nil {
		writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, "embedded swarm UI missing", "", false))
		return
	}
	w.Header().Set("Content-Security-Policy", swarmCinemaCSP)
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(raw)
}

func (e *Engine) handleSwarmAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("file"))
	mimeType, ok := allowedSwarmAssets[name]
	if !ok {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeInvalidArgument, "unknown swarm asset", "", false))
		return
	}
	raw, err := embeddedSwarmFS.ReadFile("swarm/" + name)
	if err != nil {
		writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeInvalidArgument, "swarm asset not found", "", false))
		return
	}
	w.Header().Set("Content-Security-Policy", swarmCinemaCSP)
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Type", mimeType)
	_, _ = w.Write(raw)
}

func (e *Engine) handleSwarmStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	// Actively reject any credential placed in URL query parameters (even if a valid header is also sent).
	if _, err := mesh.ExtractRequestToken(r); errors.Is(err, mesh.ErrQueryTokenForbidden) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "auth tokens are forbidden in URL query parameters; use Authorization: Bearer header"))
		return
	}
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	if e.broker == nil {
		writeDetailError(w, http.StatusServiceUnavailable, apperr.New(apperr.CodeInternalError, "event broker unavailable", "", true))
		return
	}
	e.broker.ServeSSE(w, r, "swarm")
}

func (e *Engine) handleMeshDispatch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	handler := e.meshDispatchHandler()
	if handler == nil {
		writeDetailError(w, http.StatusServiceUnavailable, apperr.New("MESH_DISABLED", "mesh coordinator is not enabled on this server", "Start Copatel with mesh coordinator enabled.", false))
		return
	}
	handler.ServeHTTP(w, r)
}

func (e *Engine) handleProjectProofsList(w http.ResponseWriter, r *http.Request) {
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
	receipts, err := e.hive.ListProofReceipts(slug)
	if err != nil {
		writeProofError(w, err)
		return
	}
	if receipts == nil {
		receipts = []proof.Receipt{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"project_slug": slug,
		"count":        len(receipts),
		"receipts":     receipts,
	})
}

func (e *Engine) handleProjectProofsExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !e.authorizedProjectAccess(r) {
		writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required (Authorization: Bearer)"))
		return
	}
	if code, msg := e.checkJSONPostGuard(r); code != 0 {
		writeDetailError(w, code, apperr.FromHTTPGuard(code, msg))
		return
	}
	slug := strings.TrimSpace(r.PathValue("slug"))
	if slug == "" {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, "project slug is required", "", false))
		return
	}

	var req struct {
		Redact bool `json:"redact"`
	}
	if err := decodeBoundedJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidJSON, "invalid JSON payload", "Send {} or {\"redact\": true|false}.", false))
		return
	}

	bundle, err := e.hive.ExportProofBundle(slug, req.Redact)
	if err != nil {
		writeProofError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func writeProofError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, hive.ErrInvalidProjectSlug):
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "Pass a valid project slug without path separators.", false))
	case errors.Is(err, proof.ErrVaultStorage):
		writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Inspect project proof vault integrity and permissions.", false))
	default:
		writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "", false))
	}
}

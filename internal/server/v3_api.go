package server

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

//go:embed swarm/*
var embeddedSwarmFS embed.FS

const (
	swarmCinemaCSP        = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src blob:; connect-src 'self'; frame-ancestors 'none'"
	codeMeshEpochStale    = "MESH_EPOCH_STALE"
	codeInvalidPolicyMode = "INVALID_POLICY_MODE"
)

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
// When a remote node invokes POST /api/v1/mesh/rpc for task/board, proof, graph, or restore ops without
// a caller-supplied callback on the Coordinator, Engine automatically fulfills the sync against e.hive.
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

	mux.HandleFunc("GET /api/v1/projects/{slug}/graph", e.handleProjectGraphGet)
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

func (e *Engine) handleProjectGraphGet(w http.ResponseWriter, r *http.Request) {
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
	snap, summary, err := e.hive.ProjectGraph(slug)
	if err != nil {
		switch {
		case errors.Is(err, hive.ErrInvalidProjectSlug):
			writeDetailError(w, http.StatusBadRequest, apperr.New(apperr.CodeInvalidArgument, err.Error(), "Pass a valid project slug without path separators.", false))
		case errors.Is(err, hive.ErrProjectNotFound):
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeProjectNotFound, err.Error(), "Record findings or initialize project memory first.", false))
		default:
			writeDetailError(w, http.StatusInternalServerError, apperr.New(apperr.CodeInternalError, err.Error(), "Inspect project graph storage integrity and permissions.", false))
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"project":  slug,
		"snapshot": snap,
		"summary":  summary,
	})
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

func (e *Engine) handleMeshDispatch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	handler := e.meshDispatchHandler()
	if handler == nil {
		writeDetailError(w, http.StatusServiceUnavailable, apperr.New("MESH_DISABLED", "mesh coordinator is not enabled on this server", "Start Copatel with mesh coordinator enabled.", false))
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/api/v1/mesh/rpc" || e.hive == nil {
		handler.ServeHTTP(w, r)
		return
	}
	if _, tokErr := mesh.ExtractRequestToken(r); tokErr != nil {
		handler.ServeHTTP(w, r)
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "failed to read rpc body"})
		return
	}
	if int64(len(rawBody)) > maxRequestBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, mesh.SyncResponse{OK: false, Code: "MESH_PAYLOAD_TOO_LARGE", Error: "rpc payload exceeds 1 MiB limit"})
		return
	}

	cloned := r.Clone(r.Context())
	cloned.Body = io.NopCloser(bytes.NewReader(rawBody))
	capResp := &meshResponseCapture{header: make(http.Header)}
	handler.ServeHTTP(capResp, cloned)

	// Only fall back to default Engine hive sync callbacks when Coordinator authenticated the node
	// and explicitly reported MESH_SYNC_UNCONFIGURED (preserving any caller-overridden OnSync* hooks).
	if capResp.status != http.StatusNotImplemented || !isMeshSyncUnconfigured(capResp.body.Bytes()) {
		capResp.writeTo(w)
		return
	}

	var syncReq mesh.SyncRequest
	if err := json.Unmarshal(rawBody, &syncReq); err != nil {
		capResp.writeTo(w)
		return
	}
	tok, tokErr := mesh.ExtractRequestToken(r)
	if tokErr != nil {
		capResp.writeTo(w)
		return
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 4 || parts[0] != mesh.TokenPrefix {
		capResp.writeTo(w)
		return
	}
	syncReq.NodeID = parts[1]

	resp, handled := e.handleDefaultMeshSync(r.Context(), syncReq)
	if !handled {
		capResp.writeTo(w)
		return
	}
	code := resp.HTTPStatus
	if code == 0 {
		if resp.OK {
			code = http.StatusOK
		} else {
			code = http.StatusBadRequest
		}
	}
	writeJSON(w, code, resp)
}

func (e *Engine) handleDefaultMeshSync(_ context.Context, req mesh.SyncRequest) (mesh.SyncResponse, bool) {
	lower := strings.ToLower(strings.TrimSpace(req.Op))
	switch {
	case strings.HasPrefix(lower, "task.") || strings.HasPrefix(lower, "board."):
		return e.syncMeshTask(lower, req), true
	case strings.HasPrefix(lower, "proof."):
		return e.syncMeshProof(lower, req), true
	case strings.HasPrefix(lower, "graph."):
		return e.syncMeshGraph(req), true
	case strings.HasPrefix(lower, "restore.") || strings.HasPrefix(lower, "session."):
		return e.syncMeshRestore(lower, req), true
	default:
		return mesh.SyncResponse{}, false
	}
}

func (e *Engine) syncMeshTask(op string, req mesh.SyncRequest) mesh.SyncResponse {
	var in hive.BoardInput
	if len(req.Payload) > 0 {
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "invalid board payload", HTTPStatus: http.StatusBadRequest}
		}
	}
	in.Project = firstNonEmptyHTTP(in.Project, req.Project)
	in.AgentID = firstNonEmptyHTTP(in.AgentID, req.NodeID)
	if in.FenceEpoch == 0 {
		in.FenceEpoch = req.FenceEpoch
	}
	if strings.TrimSpace(in.Action) == "" {
		if _, suffix, ok := strings.Cut(op, "."); ok {
			in.Action = suffix
		}
	}

	res, err := e.hive.SwarmBoardOp(in)
	if err != nil {
		if errors.Is(err, hive.ErrStaleFenceEpoch) {
			return mesh.SyncResponse{OK: false, Code: codeMeshEpochStale, Error: err.Error(), HTTPStatus: http.StatusConflict}
		}
		var conflict *hive.TaskClaimConflictError
		if errors.As(err, &conflict) {
			return mesh.SyncResponse{OK: false, Code: apperr.CodeTaskAlreadyClaimed, Error: err.Error(), HTTPStatus: http.StatusConflict}
		}
		if errors.Is(err, hive.ErrTaskNotFound) {
			return mesh.SyncResponse{OK: false, Code: apperr.CodeTaskNotFound, Error: err.Error(), HTTPStatus: http.StatusNotFound}
		}
		return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
	}

	e.publishSwarmEvent("board.delta", map[string]any{
		"project_slug": res.ProjectSlug,
		"action":       res.Action,
		"task":         res.Task,
		"stats":        res.Board.Stats,
	})
	raw, _ := json.Marshal(res)
	var epoch uint64
	if res.Task != nil {
		epoch = res.Task.FenceEpoch
	}
	return mesh.SyncResponse{OK: true, FenceEpoch: epoch, Data: raw, HTTPStatus: http.StatusOK}
}

func (e *Engine) syncMeshProof(op string, req mesh.SyncRequest) mesh.SyncResponse {
	var params struct {
		Project string            `json:"project"`
		Redact  bool              `json:"redact"`
		Append  proof.AppendInput `json:"append"`
	}
	if len(req.Payload) > 0 {
		if err := json.Unmarshal(req.Payload, &params); err != nil {
			return mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "invalid proof payload", HTTPStatus: http.StatusBadRequest}
		}
	}
	slug := firstNonEmptyHTTP(params.Project, req.Project)
	if slug == "" {
		return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: "project slug is required", HTTPStatus: http.StatusBadRequest}
	}

	switch op {
	case "proof.append", "proof.seal":
		vault, err := e.hive.OpenProofVault(slug)
		if err != nil {
			return proofErrToSyncResp(err)
		}
		rec, err := vault.Append(params.Append)
		if err != nil {
			return proofErrToSyncResp(err)
		}
		e.publishSwarmEvent("proof_sealed", map[string]any{
			"project_slug": slug,
			"receipt_hash": rec.ReceiptHash,
			"seq":          rec.Seq,
			"accepted":     rec.Verdict.Accepted,
		})
		raw, _ := json.Marshal(rec)
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}

	case "proof.list":
		receipts, err := e.hive.ListProofReceipts(slug)
		if err != nil {
			return proofErrToSyncResp(err)
		}
		if receipts == nil {
			receipts = []proof.Receipt{}
		}
		raw, _ := json.Marshal(map[string]any{"project_slug": slug, "count": len(receipts), "receipts": receipts})
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}

	default:
		bundle, err := e.hive.ExportProofBundle(slug, params.Redact)
		if err != nil {
			return proofErrToSyncResp(err)
		}
		raw, _ := json.Marshal(bundle)
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
	}
}

func (e *Engine) syncMeshGraph(req mesh.SyncRequest) mesh.SyncResponse {
	var params struct {
		Project string `json:"project"`
	}
	if len(req.Payload) > 0 {
		if err := json.Unmarshal(req.Payload, &params); err != nil {
			return mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "invalid graph payload", HTTPStatus: http.StatusBadRequest}
		}
	}
	slug := firstNonEmptyHTTP(params.Project, req.Project)
	snap, summary, err := e.hive.ProjectGraph(slug)
	if err != nil {
		switch {
		case errors.Is(err, hive.ErrInvalidProjectSlug):
			return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
		case errors.Is(err, hive.ErrProjectNotFound):
			return mesh.SyncResponse{OK: false, Code: apperr.CodeProjectNotFound, Error: err.Error(), HTTPStatus: http.StatusNotFound}
		default:
			return mesh.SyncResponse{OK: false, Code: apperr.CodeInternalError, Error: err.Error(), HTTPStatus: http.StatusInternalServerError}
		}
	}
	raw, _ := json.Marshal(map[string]any{"project": slug, "snapshot": snap, "summary": summary})
	return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
}

func (e *Engine) syncMeshRestore(op string, req mesh.SyncRequest) mesh.SyncResponse {
	if op == "restore.checkpoint" || op == "session.checkpoint" {
		var in hive.CheckpointInput
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "invalid checkpoint payload", HTTPStatus: http.StatusBadRequest}
		}
		in.Now = time.Time{}
		in.Project = firstNonEmptyHTTP(in.Project, req.Project)
		hook, err := e.hive.UpsertCheckpoint(in)
		if err != nil {
			return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
		}
		raw, _ := json.Marshal(hook)
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
	}

	var in hive.RestoreInput
	if err := json.Unmarshal(req.Payload, &in); err != nil {
		return mesh.SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: "invalid restore payload", HTTPStatus: http.StatusBadRequest}
	}
	in.Project = firstNonEmptyHTTP(in.Project, req.Project)
	res, err := e.hive.VerifyAndRestoreCheckpoint(in)
	if err != nil {
		status := http.StatusBadRequest
		code := apperr.CodeInvalidArgument
		switch {
		case errors.Is(err, hive.ErrInvalidRestoreToken):
			status = http.StatusUnauthorized
			code = apperr.CodeInvalidRestoreToken
		case errors.Is(err, hive.ErrRestoreTokenExpired):
			status = http.StatusUnauthorized
			code = apperr.CodeRestoreTokenExpired
		case errors.Is(err, hive.ErrExplorationNotFound):
			status = http.StatusNotFound
			code = apperr.CodeExplorationNotFound
		}
		return mesh.SyncResponse{OK: false, Code: code, Error: err.Error(), HTTPStatus: status}
	}
	raw, _ := json.Marshal(res)
	return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
}

func proofErrToSyncResp(err error) mesh.SyncResponse {
	switch {
	case errors.Is(err, hive.ErrInvalidProjectSlug):
		return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
	case errors.Is(err, proof.ErrVaultStorage):
		return mesh.SyncResponse{OK: false, Code: apperr.CodeInternalError, Error: err.Error(), HTTPStatus: http.StatusInternalServerError}
	default:
		return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
	}
}

type meshResponseCapture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *meshResponseCapture) Header() http.Header { return c.header }

func (c *meshResponseCapture) WriteHeader(code int) {
	if c.status == 0 {
		c.status = code
	}
}

func (c *meshResponseCapture) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(p)
}

func (c *meshResponseCapture) writeTo(w http.ResponseWriter) {
	for k, vals := range c.header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	code := c.status
	if code == 0 {
		code = http.StatusOK
	}
	w.WriteHeader(code)
	_, _ = w.Write(c.body.Bytes())
}

func isMeshSyncUnconfigured(raw []byte) bool {
	var env struct {
		Code string `json:"code"`
	}
	return json.Unmarshal(raw, &env) == nil && env.Code == "MESH_SYNC_UNCONFIGURED"
}

func validatePolicyMode(mode bandit.PolicyMode) (bandit.PolicyMode, error) {
	norm := bandit.PolicyMode(strings.ToLower(strings.TrimSpace(string(mode))))
	if norm == "" {
		return "", nil
	}
	switch norm {
	case bandit.PolicyThompsonWhittle, bandit.PolicyUCBEV, bandit.PolicyStaticLegacy:
		return norm, nil
	default:
		return "", errors.New("invalid policy_mode: must be thompson_whittle, ucb_ev, or static_legacy")
	}
}

func (e *Engine) applyActiveRCIPolicyToSession(sess *validator.Session, projSlug string) int {
	if e == nil || e.rci == nil || sess == nil || strings.TrimSpace(projSlug) == "" {
		return 0
	}
	if pol, ok := e.rci.ActivePolicy(projSlug); ok {
		return sess.ApplyBanditPolicy(func(b *bandit.Engine) int {
			return rci.ApplyPolicyToBandit(b, pol)
		})
	}
	return 0
}

func (e *Engine) applyRCIPolicyClosedLoop(projSlug string, pol rci.HarnessPolicy) {
	slug := strings.TrimSpace(projSlug)
	if e == nil || slug == "" {
		return
	}
	if e.registry != nil {
		if count := e.registry.Count(); count > 0 {
			for _, snap := range e.registry.Snapshots(count) {
				if snap.ProjectSlug != slug {
					continue
				}
				if sess, ok := e.registry.Get(snap.ID); ok && sess != nil {
					sess.ApplyBanditPolicy(func(b *bandit.Engine) int {
						return rci.ApplyPolicyToBandit(b, pol)
					})
				}
			}
		}
	}
	if e.hive != nil {
		_, _ = e.hive.ApplyProjectGraphPolicy(slug, func(g *graph.Hypergraph) int {
			return rci.ApplyPolicyToGraph(g, pol)
		})
	}
}

func (e *Engine) hydrateSessionV3(sess *validator.Session, projSlug, expID string, r *http.Request) {
	slug := strings.TrimSpace(projSlug)
	if e == nil || sess == nil || slug == "" {
		return
	}
	if e.hive != nil && e.authorizedProjectAccess(r) {
		if vault, err := e.hive.OpenProofVault(slug); err == nil && vault != nil {
			sess.AttachProofVault(vault, slug, expID)
		}
	}
	e.applyActiveRCIPolicyToSession(sess, slug)
}

func (e *Engine) hydrateRestoredSessionV3(sess *validator.Session, projSlug, expID string, r *http.Request) {
	slug := strings.TrimSpace(projSlug)
	if e == nil || sess == nil || slug == "" {
		return
	}
	if e.hive != nil && e.authorizedProjectAccess(r) {
		if vault, err := e.hive.OpenProofVault(slug); err == nil && vault != nil {
			sess.AttachProofVault(vault, slug, expID)
		}
	}
	// WR-01: Only apply active RCI BanditPriorNudges when restoring a legacy checkpoint that lacked
	// an already-nudged/observed BanditSnapshot, preventing additive compounding across warm restores.
	if !hasSavedBanditAdaptation(sess) {
		if applied := e.applyActiveRCIPolicyToSession(sess, slug); applied > 0 && e.hive != nil && e.authorizedProjectAccess(r) {
			_ = e.refreshHTTPCheckpoint(sess.ID, "", slug, "", "hydrated RCI bandit priors on legacy restore")
		}
	}
}

func hasSavedBanditAdaptation(sess *validator.Session) bool {
	if sess == nil {
		return false
	}
	snap := sess.BanditSnapshot()
	if snap.TotalPulls > 0 {
		return true
	}
	for _, arm := range snap.Arms {
		defA, defB, _ := bandit.DefaultArmPrior(arm.Key)
		if arm.Pulls > 0 || arm.Alpha != arm.PriorAlpha || arm.Beta != arm.PriorBeta ||
			arm.PriorAlpha != defA || arm.PriorBeta != defB {
			return true
		}
	}
	return false
}

func (e *Engine) evaluateValidateRequest(
	w http.ResponseWriter,
	r *http.Request,
	rawPayload json.RawMessage,
	bundle validator.EvidenceBundle,
	evalOpts validator.EvalOptions,
	authed bool,
) (validator.Verdict, string, string, bool) {
	var meta struct {
		ProjectSlug string `json:"project_slug"`
		Project     string `json:"project"`
		SessionID   string `json:"session_id"`
		ID          string `json:"id"`
	}
	_ = json.Unmarshal(rawPayload, &meta)

	var (
		sess        *validator.Session
		resolvedSID string
	)
	if sid := firstNonEmptyHTTP(meta.SessionID, meta.ID); sid != "" {
		if !authed {
			writeDetailError(w, http.StatusUnauthorized, apperr.FromHTTPGuard(http.StatusUnauthorized, "admin token required to validate against a session"))
			return validator.Verdict{}, "", "", false
		}
		if e.registry == nil {
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Verify the session ID returned by /api/v1/launch.", false))
			return validator.Verdict{}, "", "", false
		}
		found, ok := e.registry.Get(sid)
		if !ok || found == nil {
			writeDetailError(w, http.StatusNotFound, apperr.New(apperr.CodeSessionNotFound, "session not found: "+sid, "Verify the session ID returned by /api/v1/launch.", false))
			return validator.Verdict{}, "", "", false
		}
		sess = found
		resolvedSID = found.ID
	}

	sealSlug := ""
	if authed && e.hive != nil {
		sealSlug = firstNonEmptyHTTP(meta.ProjectSlug, meta.Project)
		if sealSlug == "" && sess != nil {
			_, sealSlug = sess.TargetProject()
		}
		if sealSlug != "" {
			vault, vErr := e.hive.OpenProofVault(sealSlug)
			if vErr != nil {
				writeProofError(w, vErr)
				return validator.Verdict{}, "", "", false
			}
			evalOpts.ProofVault = vault
			evalOpts.ProjectSlug = sealSlug
		}
	}

	if sess != nil {
		return sess.EvaluateWithOptions(bundle, evalOpts), resolvedSID, sealSlug, true
	}
	return validator.EvaluateWithOptions(bundle, evalOpts), resolvedSID, sealSlug, true
}

package server

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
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
	"swarm.css":         "text/css; charset=utf-8",
	"swarm-colony.js":   "application/javascript; charset=utf-8",
	"swarm-graph.js":    "application/javascript; charset=utf-8",
	"swarm-controls.js": "application/javascript; charset=utf-8",
	"swarm-export.js":   "application/javascript; charset=utf-8",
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
		coord.SetFallbackHandlers(e.handleDefaultMeshSync, e.handleDefaultMeshWitness)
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
	e.registerV4Routes(mux)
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
	handler.ServeHTTP(w, r)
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
		Project           string            `json:"project"`
		Redact            bool              `json:"redact"`
		SecondControlBody string            `json:"second_control_body,omitempty"`
		Append            proof.AppendInput `json:"append"`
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
		verifiedInput, badResp := e.reevaluateMeshProofAppend(slug, params.Append, params.SecondControlBody)
		if badResp != nil {
			return *badResp
		}
		vault, err := e.hive.OpenProofVault(slug)
		if err != nil {
			return proofErrToSyncResp(err)
		}
		rec, err := vault.Append(verifiedInput)
		if err != nil {
			return proofErrToSyncResp(err)
		}
		e.publishSwarmEvent("proof_sealed", map[string]any{
			"project_slug":       slug,
			"receipt_hash":       rec.ReceiptHash,
			"seq":                rec.Seq,
			"accepted":           rec.Verdict.Accepted,
			"expected_value_usd": rec.Verdict.ExpectedValueUSD,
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

func (e *Engine) reevaluateMeshProofAppend(slug string, in proof.AppendInput, secondControlBody string) (proof.AppendInput, *mesh.SyncResponse) {
	if in.WireWitness != nil && !isValidProxyWireWitness(in.WireWitness) {
		return proof.AppendInput{}, &mesh.SyncResponse{
			OK:         false,
			Code:       "MESH_INVALID_WIRE_WITNESS",
			Error:      "wire_witness must declare capture_source=proxy_wire with valid 64-hex SHA-256 wire digests",
			HTTPStatus: http.StatusBadRequest,
		}
	}
	evBundle := validator.EvidenceBundle{
		TargetURL:         in.Evidence.TargetURL,
		Layer:             in.Evidence.Layer,
		Method:            in.Evidence.Method,
		HTTPMethod:        in.Evidence.HTTPMethod,
		StatusCode:        in.Evidence.StatusCode,
		RequestRaw:        in.Evidence.RequestRaw,
		ResponseBody:      in.Evidence.ResponseBody,
		ResponseHeader:    in.Evidence.ResponseHeaders,
		SecondControlBody: secondControlBody,
	}
	if in.Evidence.Baseline != nil {
		evBundle.Baseline = &validator.ControlSample{
			StatusCode:   in.Evidence.Baseline.StatusCode,
			ResponseBody: in.Evidence.Baseline.ResponseBody,
			PrincipalID:  in.Evidence.Baseline.PrincipalID,
		}
	}
	var evalOpts validator.EvalOptions
	if e.rci != nil {
		if pol, ok := e.rci.ActivePolicy(slug); ok && pol.RequireBaselineProof {
			evalOpts.RequireBaselineProof = true
		}
	}
	v := validator.EvaluateWithOptions(evBundle, evalOpts)
	if in.Verdict.Accepted && !v.Accepted {
		return proof.AppendInput{}, &mesh.SyncResponse{
			OK:         false,
			Code:       "MESH_FORGED_VERDICT",
			Error:      "coordinator validator rejected claimed accepted verdict: " + v.Reason,
			HTTPStatus: http.StatusBadRequest,
		}
	}
	out := in
	out.Verdict = proof.VerdictInput{
		Accepted:              v.Accepted,
		Reason:                v.Reason,
		ResolvedAssetTier:     v.ResolvedAssetTier,
		CriticalityConfidence: v.CriticalityConfidence,
		CalibratedLossUSD:     v.CalibratedLossUSD,
		ExpectedValueUSD:      v.ExpectedValueUSD,
		GoodhartRatio:         v.GoodhartRatio,
		SignalsMatched:        slices.Clone(v.SignalsMatched),
	}
	return out, nil
}

func isValidProxyWireWitness(w *proof.WireWitness) bool {
	return w != nil && proof.IsValidProxyWireWitness(*w)
}

func decodeHexDigest32(h string) ([32]byte, error) {
	var out [32]byte
	if len(h) != 64 {
		return out, errors.New("invalid 32-byte hex digest")
	}
	raw, err := hex.DecodeString(h)
	if err != nil || len(raw) != 32 {
		return out, errors.New("invalid hex digest")
	}
	copy(out[:], raw)
	return out, nil
}

func sha256TaggedProof(dst string, parts ...[]byte) [32]byte {
	h := sha256.New()
	_, _ = io.WriteString(h, dst)
	var lenBuf [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(p)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (e *Engine) verifyWitnessReceipt(rec proof.Receipt) error {
	if rec.Version != proof.ReceiptVersion || rec.Seq == 0 || rec.TimestampUnixNS > math.MaxInt64 {
		return fmt.Errorf("%w: invalid receipt header or sequence", mesh.ErrInvalidWitnessPayload)
	}
	if rec.TimestampUTC != time.Unix(0, int64(rec.TimestampUnixNS)).UTC().Format(time.RFC3339Nano) {
		return fmt.Errorf("%w: timestamp_utc mismatch", mesh.ErrInvalidWitnessPayload)
	}
	pubRaw, err := hex.DecodeString(strings.TrimSpace(rec.SignerPubKey))
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid signer_pubkey", mesh.ErrInvalidWitnessPayload)
	}
	sigRaw, err := hex.DecodeString(strings.TrimSpace(rec.Signature))
	if err != nil || len(sigRaw) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid ed25519 signature", mesh.ErrInvalidWitnessPayload)
	}
	evRoot, err := decodeHexDigest32(rec.EvidenceMerkleRoot)
	if err != nil || len(rec.EvidenceChunks) != 4 {
		return fmt.Errorf("%w: invalid evidence chunks or merkle root", mesh.ErrInvalidWitnessPayload)
	}
	labels := [4]string{proof.ChunkRequestLine, proof.ChunkHeaders, proof.ChunkStatusMeta, proof.ChunkBodyDiff}
	var leaves [4][32]byte
	for i, c := range rec.EvidenceChunks {
		if c.Label != labels[i] {
			return fmt.Errorf("%w: unexpected evidence chunk label %q", mesh.ErrInvalidWitnessPayload, c.Label)
		}
		leaf, lerr := decodeHexDigest32(c.LeafHash)
		if lerr != nil {
			return fmt.Errorf("%w: invalid chunk leaf hash", mesh.ErrInvalidWitnessPayload)
		}
		if !c.Redacted && !proof.VerifyChunkOpening(c, c.Content, c.SaltHex) {
			return fmt.Errorf("%w: chunk %s opening verification failed", mesh.ErrInvalidWitnessPayload, c.Label)
		}
		path := make([][32]byte, len(c.MerklePath))
		for j, p := range c.MerklePath {
			d, perr := decodeHexDigest32(p)
			if perr != nil {
				return fmt.Errorf("%w: invalid chunk merkle audit path", mesh.ErrInvalidWitnessPayload)
			}
			path[j] = d
		}
		if !proof.VerifyMerkleAuditPath(leaf, i, 4, path, evRoot) {
			return fmt.Errorf("%w: chunk %s merkle proof failed", mesh.ErrInvalidWitnessPayload, c.Label)
		}
		leaves[i] = leaf
	}
	if root := proof.ComputeMerkleRoot(leaves[:]); subtle.ConstantTimeCompare(root[:], evRoot[:]) != 1 {
		return fmt.Errorf("%w: evidence_merkle_root mismatch", mesh.ErrInvalidWitnessPayload)
	}
	reqHash := sha256TaggedProof("cpr1:req:\x00", leaves[0][:], leaves[1][:])
	respHash := sha256TaggedProof("cpr1:resp:\x00", evRoot[:])
	baseHash, berr := decodeHexDigest32(rec.BaselineDiffHash)
	prevHash, perr := decodeHexDigest32(rec.PrevReceiptHash)
	chainRoot, cerr := decodeHexDigest32(rec.ChainMerkleRoot)
	if berr != nil || perr != nil || cerr != nil || hex.EncodeToString(reqHash[:]) != rec.ReqHash || hex.EncodeToString(respHash[:]) != rec.RespDiffHash {
		return fmt.Errorf("%w: receipt hash commitment mismatch", mesh.ErrInvalidWitnessPayload)
	}
	canonVerdict, verr := proof.CanonicalJSON(rec.Verdict)
	if verr != nil {
		return fmt.Errorf("%w: non-canonical verdict", mesh.ErrInvalidWitnessPayload)
	}
	verdictHash := sha256TaggedProof("cpr1:verdict:\x00", canonVerdict, []byte(strings.TrimSpace(rec.RulesetVersion)))
	if hex.EncodeToString(verdictHash[:]) != rec.VerdictHash {
		return fmt.Errorf("%w: verdict_hash mismatch", mesh.ErrInvalidWitnessPayload)
	}
	var wireHash *[32]byte
	if rec.WireWitness != nil {
		if !isValidProxyWireWitness(rec.WireWitness) {
			return fmt.Errorf("%w: invalid wire_witness attestation", mesh.ErrInvalidWitnessPayload)
		}
		canonWire, werr := proof.CanonicalJSON(*rec.WireWitness)
		if werr != nil {
			return fmt.Errorf("%w: non-canonical wire_witness", mesh.ErrInvalidWitnessPayload)
		}
		wh := sha256TaggedProof("cpr1:wire:\x00", canonWire)
		wireHash = &wh
	}
	if rec.Seq == 1 && rec.PrevReceiptHash != proof.GenesisHash(rec.ProjectSlug, rec.ExplorationID) {
		return fmt.Errorf("%w: genesis prev_receipt_hash mismatch", mesh.ErrInvalidWitnessPayload)
	}
	var recBuf [len("cpr1:receipt:\x00") + 32*6 + 16]byte
	n := copy(recBuf[:], "cpr1:receipt:\x00")
	n += copy(recBuf[n:], prevHash[:])
	binary.BigEndian.PutUint64(recBuf[n:], rec.Seq)
	n += 8
	n += copy(recBuf[n:], reqHash[:])
	n += copy(recBuf[n:], respHash[:])
	n += copy(recBuf[n:], baseHash[:])
	binary.BigEndian.PutUint64(recBuf[n:], rec.TimestampUnixNS)
	n += 8
	n += copy(recBuf[n:], verdictHash[:])
	if wireHash != nil {
		n += copy(recBuf[n:], wireHash[:])
	}
	expRecHash := sha256.Sum256(recBuf[:n])
	if hex.EncodeToString(expRecHash[:]) != rec.ReceiptHash {
		return fmt.Errorf("%w: receipt_hash mismatch", mesh.ErrInvalidWitnessPayload)
	}
	if rec.Seq == 1 {
		leaf0 := proof.MerkleLeafHash(expRecHash[:])
		if subtle.ConstantTimeCompare(leaf0[:], chainRoot[:]) != 1 {
			return fmt.Errorf("%w: seq=1 chain_merkle_root mismatch", mesh.ErrInvalidWitnessPayload)
		}
	}
	var sigPayload [len("cpr1:sig:\x00") + 64]byte
	sn := copy(sigPayload[:], "cpr1:sig:\x00")
	sn += copy(sigPayload[sn:], expRecHash[:])
	copy(sigPayload[sn:], chainRoot[:])
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), sigPayload[:], sigRaw) {
		return fmt.Errorf("%w: receipt ed25519 signature verification failed", mesh.ErrInvalidWitnessPayload)
	}
	if e != nil && e.hive != nil && strings.TrimSpace(rec.ProjectSlug) != "" {
		if existing, lerr := e.hive.ListProofReceipts(rec.ProjectSlug); lerr == nil && rec.Seq <= uint64(len(existing)) {
			loc := existing[rec.Seq-1]
			if loc.ReceiptHash != rec.ReceiptHash || loc.ChainMerkleRoot != rec.ChainMerkleRoot || loc.SignerPubKey != rec.SignerPubKey {
				return fmt.Errorf("%w: receipt conflicts with coordinator vault chain", mesh.ErrInvalidWitnessPayload)
			}
		}
	}
	return nil
}

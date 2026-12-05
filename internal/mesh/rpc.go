package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// ErrInvalidWitnessPayload indicates a submitted receipt or bundle failed cryptographic verification before witness co-signing.
var ErrInvalidWitnessPayload = errors.New("invalid witness payload")

// SyncRequest carries an authenticated mesh synchronization RPC payload from a worker node.
type SyncRequest struct {
	NodeID     string          `json:"node_id,omitempty"`
	Op         string          `json:"op"`
	Project    string          `json:"project,omitempty"`
	FenceEpoch uint64          `json:"fence_epoch,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
}

// SyncResponse is returned by pluggable Coordinator sync callbacks for POST /api/v1/mesh/rpc.
type SyncResponse struct {
	OK         bool            `json:"ok"`
	FenceEpoch uint64          `json:"fence_epoch,omitempty"`
	Code       string          `json:"code,omitempty"`
	Error      string          `json:"error,omitempty"`
	HTTPStatus int             `json:"-"`
	Data       json.RawMessage `json:"data,omitempty"`
}

// SyncHandler processes a domain-specific mesh RPC without coupling internal/mesh to storage packages.
type SyncHandler func(ctx context.Context, req SyncRequest) (SyncResponse, error)

// WitnessSignResponse wraps a coordinator witness co-signature returned by POST /api/v1/mesh/witness.
type WitnessSignResponse struct {
	OK        bool            `json:"ok"`
	NodeID    string          `json:"node_id"`
	SignedAt  time.Time       `json:"signed_at"`
	Signature json.RawMessage `json:"signature"`
}

// SetFallbackHandlers registers default RPC sync and witness co-signing callbacks invoked only when
// no explicit domain callback was configured on CoordinatorConfig.
func (c *Coordinator) SetFallbackHandlers(onSync SyncHandler, onWitness func(ctx context.Context, nodeID string, payload json.RawMessage) (json.RawMessage, error)) {
	if c == nil {
		return
	}
	c.fallbackMu.Lock()
	c.onFallbackSync = onSync
	c.onFallbackWitness = onWitness
	c.fallbackMu.Unlock()
}

func (c *Coordinator) fallbackSyncHandler() SyncHandler {
	c.fallbackMu.RLock()
	fn := c.onFallbackSync
	c.fallbackMu.RUnlock()
	return fn
}

func (c *Coordinator) fallbackWitnessHandler() func(ctx context.Context, nodeID string, payload json.RawMessage) (json.RawMessage, error) {
	c.fallbackMu.RLock()
	fn := c.onFallbackWitness
	c.fallbackMu.RUnlock()
	return fn
}

func (c *Coordinator) handleRPC(w http.ResponseWriter, r *http.Request) {
	nodeID, _, status, apiErr := c.authenticateNode(r)
	if status != 0 {
		writeMeshJSON(w, status, apiErr)
		return
	}

	var req SyncRequest
	if err := decodeMeshJSON(w, r, &req); err != nil {
		writeMeshJSON(w, http.StatusBadRequest, apiError{Code: "MESH_INVALID_JSON", Error: "invalid rpc payload"})
		return
	}
	req.Op = strings.TrimSpace(req.Op)
	if req.Op == "" {
		writeMeshJSON(w, http.StatusBadRequest, apiError{Code: "MESH_INVALID_OP", Error: "rpc op is required"})
		return
	}
	// Pin NodeID strictly to the cryptographically authenticated token identity.
	req.NodeID = nodeID

	if strings.EqualFold(req.Op, "node.heartbeat") {
		var hb HeartbeatRequest
		if len(req.Payload) > 0 {
			if err := json.Unmarshal(req.Payload, &hb); err != nil {
				writeMeshJSON(w, http.StatusBadRequest, apiError{Code: "MESH_INVALID_JSON", Error: "invalid heartbeat rpc payload"})
				return
			}
		}
		if hb.ActiveTasks < 0 {
			hb.ActiveTasks = 0
		}
		now := c.nowFn().UTC()
		snap, ok := c.touchNode(nodeID, now, hb.ActiveTasks, hb.Addr, hb.Capabilities)
		if !ok {
			writeMeshJSON(w, http.StatusServiceUnavailable, apiError{Code: "MESH_CAPACITY_EXCEEDED", Error: "coordinator node capacity reached"})
			return
		}
		c.broker.Publish("mesh", "node.heartbeat", snap)
		rawSnap, _ := json.Marshal(snap)
		writeMeshJSON(w, http.StatusOK, SyncResponse{OK: true, Data: rawSnap})
		return
	}

	handler := c.resolveSyncHandler(req.Op)
	if handler == nil {
		handler = c.fallbackSyncHandler()
	}
	if handler == nil {
		writeMeshJSON(w, http.StatusNotImplemented, SyncResponse{
			OK:    false,
			Code:  "MESH_SYNC_UNCONFIGURED",
			Error: "sync handler not configured for op: " + req.Op,
		})
		return
	}

	resp, err := handler(r.Context(), req)
	if err != nil {
		code := resp.HTTPStatus
		if code == 0 {
			code = http.StatusInternalServerError
		}
		if resp.Code == "" {
			resp.Code = "MESH_SYNC_ERROR"
		}
		if resp.Error == "" {
			resp.Error = err.Error()
		}
		resp.OK = false
		writeMeshJSON(w, code, resp)
		return
	}

	code := resp.HTTPStatus
	if code == 0 {
		if resp.OK {
			code = http.StatusOK
		} else {
			code = http.StatusConflict
		}
	}
	writeMeshJSON(w, code, resp)
}

func (c *Coordinator) resolveSyncHandler(op string) SyncHandler {
	lower := strings.ToLower(op)
	switch {
	case strings.HasPrefix(lower, "task.") || strings.HasPrefix(lower, "board."):
		return c.onSyncTask
	case strings.HasPrefix(lower, "proof."):
		return c.onSyncProof
	case strings.HasPrefix(lower, "graph."):
		return c.onSyncGraph
	case strings.HasPrefix(lower, "restore.") || strings.HasPrefix(lower, "session."):
		return c.onSyncRestore
	case lower == "crdt.merge" || strings.HasPrefix(lower, "crdt."):
		return c.onCRDTMerge
	default:
		return nil
	}
}

func (c *Coordinator) handleWitness(w http.ResponseWriter, r *http.Request) {
	nodeID, _, status, apiErr := c.authenticateNode(r)
	if status != 0 {
		writeMeshJSON(w, status, apiErr)
		return
	}
	witnessFn := c.onWitnessSign
	if witnessFn == nil {
		witnessFn = c.fallbackWitnessHandler()
	}
	if witnessFn == nil {
		writeMeshJSON(w, http.StatusNotImplemented, apiError{
			Code:  "MESH_WITNESS_UNCONFIGURED",
			Error: "witness co-signing is not configured",
		})
		return
	}

	reader := http.MaxBytesReader(w, r.Body, maxMeshBodyBytes)
	defer func() { _ = reader.Close() }()
	raw, err := io.ReadAll(reader)
	if err != nil {
		writeMeshJSON(w, http.StatusBadRequest, apiError{Code: "MESH_INVALID_JSON", Error: "invalid witness request body"})
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		writeMeshJSON(w, http.StatusBadRequest, apiError{Code: "MESH_INVALID_JSON", Error: "witness payload must be valid JSON"})
		return
	}

	sig, err := witnessFn(r.Context(), nodeID, json.RawMessage(trimmed))
	if err != nil {
		if errors.Is(err, ErrInvalidWitnessPayload) {
			writeMeshJSON(w, http.StatusBadRequest, apiError{Code: "MESH_INVALID_WITNESS", Error: err.Error()})
			return
		}
		writeMeshJSON(w, http.StatusInternalServerError, apiError{Code: "MESH_WITNESS_SIGN_FAILED", Error: err.Error()})
		return
	}
	cleanSig := bytes.TrimSpace(sig)
	if len(cleanSig) == 0 || !json.Valid(cleanSig) {
		writeMeshJSON(w, http.StatusInternalServerError, apiError{Code: "MESH_WITNESS_SIGN_FAILED", Error: "witness handler produced invalid JSON"})
		return
	}

	now := c.nowFn().UTC()
	c.broker.Publish("mesh", "witness.signed", map[string]any{
		"node_id":   nodeID,
		"signed_at": now.Format(time.RFC3339),
	})
	writeMeshJSON(w, http.StatusOK, WitnessSignResponse{
		OK:        true,
		NodeID:    nodeID,
		SignedAt:  now,
		Signature: json.RawMessage(cleanSig),
	})
}

func decodeMeshJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	reader := http.MaxBytesReader(w, r.Body, maxMeshBodyBytes)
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

func writeMeshJSON(w http.ResponseWriter, code int, v any) {
	payload, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("{\"code\":\"MESH_ENCODE_ERROR\",\"error\":\"response serialization error\"}\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = w.Write(payload)
	_, _ = w.Write([]byte("\n"))
}

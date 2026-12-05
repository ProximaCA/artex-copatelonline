package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRevocationFileName is the default filename used to persist revoked mesh nodes.
	DefaultRevocationFileName = "revoked_nodes.json"

	maxRevocationFileBytes = 1 << 20 // 1 MiB
	maxRevokeReasonLen     = 256
)

// RevocationEntry records when and why a mesh worker node was permanently revoked.
type RevocationEntry struct {
	NodeID    string    `json:"node_id"`
	Reason    string    `json:"reason,omitempty"`
	RevokedAt time.Time `json:"revoked_at"`
}

// RevokeRequest is the JSON payload accepted by POST /api/v1/mesh/revoke.
type RevokeRequest struct {
	NodeID string `json:"node_id"`
	Reason string `json:"reason,omitempty"`
}

// RevokeResponse is returned by POST /api/v1/mesh/revoke upon recording a revocation.
type RevokeResponse struct {
	Revoked bool            `json:"revoked"`
	Entry   RevocationEntry `json:"entry"`
}

type revocationFileDoc struct {
	Version int               `json:"version"`
	Revoked []RevocationEntry `json:"revoked"`
}

// RevocationList stores revoked mesh worker node IDs with optional atomic 0600 disk persistence.
type RevocationList struct {
	mu      sync.RWMutex
	path    string
	nowFn   func() time.Time
	entries map[string]RevocationEntry
}

// NewRevocationList initializes a RevocationList, loading existing entries from path when provided.
// If path does not yet exist, it is created lazily on the first RevokeNode call.
func NewRevocationList(path string) (*RevocationList, error) {
	cleanPath := strings.TrimSpace(path)
	entries := make(map[string]RevocationEntry)
	if cleanPath != "" {
		info, err := os.Lstat(cleanPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("%w: unable to inspect revocation file", ErrRevocationStorage)
			}
		} else {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return nil, fmt.Errorf("%w: revocation file must be a regular file", ErrRevocationStorage)
			}
			raw, readErr := readBoundedRegularFile(cleanPath, maxRevocationFileBytes, ErrRevocationStorage)
			if readErr != nil {
				return nil, readErr
			}
			if len(strings.TrimSpace(string(raw))) > 0 {
				var doc revocationFileDoc
				if err := json.Unmarshal(raw, &doc); err != nil {
					return nil, fmt.Errorf("%w: corrupted revocation file", ErrRevocationStorage)
				}
				for _, entry := range doc.Revoked {
					id := strings.TrimSpace(entry.NodeID)
					if err := ValidateNodeID(id); err != nil {
						return nil, fmt.Errorf("%w: invalid node_id in revocation file", ErrRevocationStorage)
					}
					entry.NodeID = id
					entry.Reason = clampString(entry.Reason, maxRevokeReasonLen)
					entries[id] = entry
				}
			}
		}
	}
	return &RevocationList{
		path:    cleanPath,
		nowFn:   time.Now,
		entries: entries,
	}, nil
}

func (r *RevocationList) setClock(nowFn func() time.Time) {
	if r == nil || nowFn == nil {
		return
	}
	r.mu.Lock()
	r.nowFn = nowFn
	r.mu.Unlock()
}

// RevokeNode records nodeID as revoked and atomically persists the updated list when file-backed.
func (r *RevocationList) RevokeNode(nodeID, reason string) (RevocationEntry, error) {
	if r == nil {
		return RevocationEntry{}, fmt.Errorf("%w: revocation list is nil", ErrRevocationStorage)
	}
	cleanID := strings.TrimSpace(nodeID)
	if err := ValidateNodeID(cleanID); err != nil {
		return RevocationEntry{}, err
	}
	cleanReason := clampString(reason, maxRevokeReasonLen)

	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now().UTC()
	if r.nowFn != nil {
		now = r.nowFn().UTC()
	}
	entry := RevocationEntry{
		NodeID:    cleanID,
		Reason:    cleanReason,
		RevokedAt: now.Truncate(time.Second),
	}

	if r.path != "" {
		nextList := make([]RevocationEntry, 0, len(r.entries)+1)
		for id, existing := range r.entries {
			if id == cleanID {
				continue
			}
			nextList = append(nextList, existing)
		}
		nextList = append(nextList, entry)
		sort.Slice(nextList, func(i, j int) bool {
			return nextList[i].NodeID < nextList[j].NodeID
		})
		payload, err := json.MarshalIndent(revocationFileDoc{
			Version: 1,
			Revoked: nextList,
		}, "", "  ")
		if err != nil {
			return RevocationEntry{}, fmt.Errorf("%w: marshal revocation list", ErrRevocationStorage)
		}
		payload = append(payload, '\n')
		if err := writeFileAtomic0600(r.path, ".mesh-revoked-*", payload, ErrRevocationStorage); err != nil {
			return RevocationEntry{}, err
		}
	}

	r.entries[cleanID] = entry
	return entry, nil
}

// IsRevoked reports whether nodeID is currently present in the revocation list.
func (r *RevocationList) IsRevoked(nodeID string) bool {
	if r == nil {
		return false
	}
	cleanID := strings.TrimSpace(nodeID)
	if cleanID == "" {
		return false
	}
	r.mu.RLock()
	_, ok := r.entries[cleanID]
	r.mu.RUnlock()
	return ok
}

// Entries returns a deterministic sorted snapshot of all revoked node entries.
func (r *RevocationList) Entries() []RevocationEntry {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	out := make([]RevocationEntry, 0, len(r.entries))
	for _, entry := range r.entries {
		out = append(out, entry)
	}
	r.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

func readBoundedRegularFile(path string, maxBytes int64, storageErr error) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: unable to open file", storageErr)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: path must be a regular file", storageErr)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: unable to read file", storageErr)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%w: file exceeds maximum size", storageErr)
	}
	return raw, nil
}

// RevokeNode permanently revokes nodeID on the Coordinator, updates node status, and broadcasts node.revoked.
func (c *Coordinator) RevokeNode(nodeID, reason string) (RevocationEntry, error) {
	if c == nil || c.revocations == nil {
		return RevocationEntry{}, fmt.Errorf("%w: coordinator revocation store unavailable", ErrRevocationStorage)
	}
	if c.revocationErr != nil {
		return RevocationEntry{}, c.revocationErr
	}
	entry, err := c.revocations.RevokeNode(nodeID, reason)
	if err != nil {
		return RevocationEntry{}, err
	}

	c.mu.Lock()
	if info, ok := c.nodes[entry.NodeID]; ok {
		info.Status = NodeStatusRevoked
		info.ActiveTasks = 0
	}
	c.mu.Unlock()

	c.cancelNodeSSEStreams(entry.NodeID)
	c.broker.Publish("mesh", "node.revoked", entry)
	return entry, nil
}

func (c *Coordinator) registerSSECancel(nodeID string, cancel context.CancelFunc) (uint64, bool) {
	c.sseMu.Lock()
	defer c.sseMu.Unlock()
	if c.IsRevoked(nodeID) {
		return 0, false
	}
	c.sseNextID++
	id := c.sseNextID
	if c.sseCancels == nil {
		c.sseCancels = make(map[string]map[uint64]context.CancelFunc)
	}
	byNode := c.sseCancels[nodeID]
	if byNode == nil {
		byNode = make(map[uint64]context.CancelFunc)
		c.sseCancels[nodeID] = byNode
	}
	byNode[id] = cancel
	return id, true
}

func (c *Coordinator) unregisterSSECancel(nodeID string, id uint64) {
	c.sseMu.Lock()
	if byNode := c.sseCancels[nodeID]; byNode != nil {
		delete(byNode, id)
		if len(byNode) == 0 {
			delete(c.sseCancels, nodeID)
		}
	}
	c.sseMu.Unlock()
}

func (c *Coordinator) cancelNodeSSEStreams(nodeID string) {
	c.sseMu.Lock()
	byNode := c.sseCancels[nodeID]
	delete(c.sseCancels, nodeID)
	c.sseMu.Unlock()
	for _, cancel := range byNode {
		cancel()
	}
}

func (c *Coordinator) cancelAllSSEStreams() {
	c.sseMu.Lock()
	all := c.sseCancels
	c.sseCancels = make(map[string]map[uint64]context.CancelFunc)
	c.sseMu.Unlock()
	for _, byNode := range all {
		for _, cancel := range byNode {
			cancel()
		}
	}
}

// IsRevoked reports whether nodeID has been revoked on this Coordinator.
func (c *Coordinator) IsRevoked(nodeID string) bool {
	if c == nil || c.revocations == nil {
		return false
	}
	return c.revocations.IsRevoked(nodeID)
}

func (c *Coordinator) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if c.revocationErr != nil || !c.hasJoinSecret() {
		writeMeshJSON(w, http.StatusUnauthorized, apiError{Code: "MESH_AUTH_FAILED", Error: ErrAuthDisabled.Error()})
		return
	}
	tok, err := ExtractRequestToken(r)
	if err != nil {
		writeMeshJSON(w, http.StatusUnauthorized, classifyAuthError(err))
		return
	}
	if !c.verifyJoinSecret(tok) {
		writeMeshJSON(w, http.StatusUnauthorized, apiError{Code: "MESH_AUTH_FAILED", Error: ErrInvalidJoinSecret.Error()})
		return
	}

	var req RevokeRequest
	if err := decodeMeshJSON(w, r, &req); err != nil {
		writeMeshJSON(w, http.StatusBadRequest, apiError{Code: "MESH_INVALID_JSON", Error: "invalid revoke request payload"})
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if err := ValidateNodeID(req.NodeID); err != nil {
		writeMeshJSON(w, http.StatusBadRequest, apiError{Code: "MESH_INVALID_NODE_ID", Error: err.Error()})
		return
	}

	entry, err := c.RevokeNode(req.NodeID, req.Reason)
	if err != nil {
		writeMeshJSON(w, http.StatusInternalServerError, apiError{Code: "MESH_REVOCATION_FAILED", Error: err.Error()})
		return
	}
	writeMeshJSON(w, http.StatusOK, RevokeResponse{
		Revoked: true,
		Entry:   entry,
	})
}

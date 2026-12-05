package mesh

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultLeaseTTL is the default worker heartbeat lease duration before expiration.
	DefaultLeaseTTL = 60 * time.Second
	// DefaultMaxNodes caps the number of registered mesh nodes tracked by a Coordinator.
	DefaultMaxNodes = 256

	// NodeStatusOnline indicates a worker node with an active unexpired lease.
	NodeStatusOnline = "online"
	// NodeStatusExpired indicates a worker node whose lease expired without renewal.
	NodeStatusExpired = "expired"
	// NodeStatusRevoked indicates a worker node permanently revoked by the Coordinator.
	NodeStatusRevoked = "revoked"

	maxMeshBodyBytes    = 1 << 20 // 1 MiB
	maxCapabilitiesLen  = 32
	maxCapabilityStrLen = 64
	maxAddrLen          = 256
	maxRoleLen          = 32
)

// NodeInfo captures the live registration and lease state of a federated mesh worker node.
type NodeInfo struct {
	NodeID         string    `json:"node_id"`
	Addr           string    `json:"addr,omitempty"`
	Role           string    `json:"role,omitempty"`
	Capabilities   []string  `json:"capabilities,omitempty"`
	JoinedAt       time.Time `json:"joined_at"`
	LastSeen       time.Time `json:"last_seen"`
	LeaseExpiresAt time.Time `json:"lease_expires_at"`
	Status         string    `json:"status"`
	ActiveTasks    int       `json:"active_tasks"`
}

// JoinRequest is the payload sent by a worker node to POST /api/v1/mesh/join.
type JoinRequest struct {
	NodeID       string   `json:"node_id"`
	Addr         string   `json:"addr,omitempty"`
	Role         string   `json:"role,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// JoinResponse is returned by POST /api/v1/mesh/join upon successful enrollment.
type JoinResponse struct {
	NodeToken       string     `json:"node_token"`
	ExpiresAt       time.Time  `json:"expires_at"`
	LeaseTTLSeconds int        `json:"lease_ttl_seconds"`
	Node            NodeInfo   `json:"node"`
	Nodes           []NodeInfo `json:"nodes"`
}

// HeartbeatRequest is the payload sent by a worker node to POST /api/v1/mesh/heartbeat.
type HeartbeatRequest struct {
	ActiveTasks  int      `json:"active_tasks"`
	Addr         string   `json:"addr,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// HeartbeatResponse is returned by POST /api/v1/mesh/heartbeat with optional proactive token rotation.
type HeartbeatResponse struct {
	Node             NodeInfo   `json:"node"`
	ServerTime       time.Time  `json:"server_time"`
	RotatedToken     string     `json:"rotated_token,omitempty"`
	RotatedExpiresAt *time.Time `json:"rotated_expires_at,omitempty"`
}

// StatusResponse is returned by GET /api/v1/mesh/status and GET /api/v1/mesh/nodes.
type StatusResponse struct {
	ServerTime        time.Time  `json:"server_time"`
	TotalNodes        int        `json:"total_nodes"`
	OnlineNodes       int        `json:"online_nodes"`
	ActiveSubscribers int        `json:"active_subscribers"`
	LatestEventID     uint64     `json:"latest_event_id"`
	Nodes             []NodeInfo `json:"nodes"`
}

// CoordinatorConfig configures a Coordinator's authentication, event broker, lease timings, and sync hooks.
type CoordinatorConfig struct {
	Auth           *NodeAuth
	JoinSecret     string
	Broker         *Broker
	LeaseTTL       time.Duration
	TokenTTL       time.Duration
	MaxNodes       int
	Now            func() time.Time
	RevocationList *RevocationList
	RevocationFile string
	OnSyncTask     SyncHandler
	OnSyncProof    SyncHandler
	OnSyncGraph    SyncHandler
	OnSyncRestore  SyncHandler
	OnCRDTMerge    SyncHandler
	OnWitnessSign  func(ctx context.Context, nodeID string, payload json.RawMessage) (json.RawMessage, error)
}

// Coordinator serves the fail-closed mesh HTTP API, tracks worker leases, and broadcasts lifecycle events.
type Coordinator struct {
	auth           *NodeAuth
	joinSecretHash []byte
	broker         *Broker
	leaseTTL       time.Duration
	tokenTTL       time.Duration
	maxNodes       int
	nowFn          func() time.Time
	revocations    *RevocationList
	revocationErr  error
	onSyncTask     SyncHandler
	onSyncProof    SyncHandler
	onSyncGraph    SyncHandler
	onSyncRestore  SyncHandler
	onCRDTMerge    SyncHandler
	onWitnessSign  func(ctx context.Context, nodeID string, payload json.RawMessage) (json.RawMessage, error)

	fallbackMu        sync.RWMutex
	onFallbackSync    SyncHandler
	onFallbackWitness func(ctx context.Context, nodeID string, payload json.RawMessage) (json.RawMessage, error)

	mu    sync.RWMutex
	nodes map[string]*NodeInfo

	sseMu      sync.Mutex
	sseCancels map[string]map[uint64]context.CancelFunc
	sseNextID  uint64
}

// ConfigureServerProtocols configures an http.Server for HTTP/1.1, HTTP/2 over TLS, and optional unencrypted HTTP/2 (h2c).
func ConfigureServerProtocols(srv *http.Server, allowH2C bool) {
	if srv == nil {
		return
	}
	p := &http.Protocols{}
	p.SetHTTP1(true)
	p.SetHTTP2(true)
	if allowH2C {
		p.SetUnencryptedHTTP2(true)
	}
	srv.Protocols = p
}

// NewCoordinator constructs a fail-closed Mesh Coordinator.
// If neither Auth nor JoinSecret is provided, all mesh routes fail closed with 401 MESH_AUTH_FAILED.
func NewCoordinator(cfg CoordinatorConfig) *Coordinator {
	broker := cfg.Broker
	if broker == nil {
		broker = NewBroker(BrokerConfig{Now: cfg.Now})
	}
	leaseTTL := cfg.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = DefaultLeaseTTL
	}
	tokenTTL := cfg.TokenTTL
	if tokenTTL <= 0 {
		tokenTTL = DefaultTokenTTL
	}
	if tokenTTL > MaxTokenTTL {
		tokenTTL = MaxTokenTTL
	}
	maxNodes := cfg.MaxNodes
	if maxNodes <= 0 {
		maxNodes = DefaultMaxNodes
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var joinHash []byte
	if trimmed := strings.TrimSpace(cfg.JoinSecret); trimmed != "" {
		sum := sha256.Sum256([]byte(trimmed))
		joinHash = sum[:]
	}

	auth := cfg.Auth
	if auth == nil && len(joinHash) == sha256.Size {
		ephemeral := make([]byte, KeySize)
		if _, err := rand.Read(ephemeral); err == nil {
			auth, _ = NewNodeAuth(ephemeral)
		}
	}

	revocations := cfg.RevocationList
	var revErr error
	if revocations == nil {
		if strings.TrimSpace(cfg.RevocationFile) != "" {
			revocations, revErr = NewRevocationList(cfg.RevocationFile)
		} else {
			revocations, _ = NewRevocationList("")
		}
	}
	if revocations != nil && cfg.Now != nil {
		revocations.setClock(nowFn)
	}
	if auth != nil && revocations != nil {
		auth.SetRevocationList(revocations)
	}

	return &Coordinator{
		auth:           auth,
		joinSecretHash: joinHash,
		broker:         broker,
		leaseTTL:       leaseTTL,
		tokenTTL:       tokenTTL,
		maxNodes:       maxNodes,
		nowFn:          nowFn,
		revocations:    revocations,
		revocationErr:  revErr,
		onSyncTask:     cfg.OnSyncTask,
		onSyncProof:    cfg.OnSyncProof,
		onSyncGraph:    cfg.OnSyncGraph,
		onSyncRestore:  cfg.OnSyncRestore,
		onCRDTMerge:    cfg.OnCRDTMerge,
		onWitnessSign:  cfg.OnWitnessSign,
		nodes:          make(map[string]*NodeInfo),
		sseCancels:     make(map[string]map[uint64]context.CancelFunc),
	}
}

// Broker returns the unified SSE Broker owned by this Coordinator.
func (c *Coordinator) Broker() *Broker {
	return c.broker
}

// Close shuts down the Coordinator's Broker so active SSE streams terminate cleanly.
func (c *Coordinator) Close() {
	c.cancelAllSSEStreams()
	if c.broker != nil {
		c.broker.Close()
	}
}

// RegisterRoutes mounts all Coordinator endpoints on mux.
func (c *Coordinator) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/mesh/join", c.handleJoin)
	mux.HandleFunc("POST /api/v1/mesh/heartbeat", c.handleHeartbeat)
	mux.HandleFunc("GET /api/v1/mesh/status", c.handleStatus)
	mux.HandleFunc("GET /api/v1/mesh/nodes", c.handleStatus)
	mux.HandleFunc("GET /api/v1/mesh/events", c.handleEvents)
	mux.HandleFunc("POST /api/v1/mesh/rpc", c.handleRPC)
	mux.HandleFunc("POST /api/v1/mesh/revoke", c.handleRevoke)
	mux.HandleFunc("POST /api/v1/mesh/witness", c.handleWitness)
}

// Handler returns a standalone http.Handler serving all Coordinator routes.
func (c *Coordinator) Handler() http.Handler {
	mux := http.NewServeMux()
	c.RegisterRoutes(mux)
	return mux
}

// ReapExpired marks all online nodes whose leases have expired at or before now and publishes node.expired events.
func (c *Coordinator) ReapExpired(now time.Time) []NodeInfo {
	if now.IsZero() {
		now = c.nowFn().UTC()
	} else {
		now = now.UTC()
	}

	c.mu.Lock()
	expired := c.reapExpiredLocked(now)
	c.mu.Unlock()

	c.publishExpired(expired)
	return expired
}

func (c *Coordinator) reapExpiredLocked(now time.Time) []NodeInfo {
	var expired []NodeInfo
	for _, n := range c.nodes {
		if n.Status == NodeStatusOnline && !now.Before(n.LeaseExpiresAt) {
			n.Status = NodeStatusExpired
			n.ActiveTasks = 0
			expired = append(expired, cloneNodeInfo(n))
		}
	}
	return expired
}

func (c *Coordinator) evictOldestExpiredLocked() bool {
	var oldestID string
	var oldestSeen time.Time
	for id, n := range c.nodes {
		if n.Status != NodeStatusExpired && n.Status != NodeStatusRevoked {
			continue
		}
		if oldestID == "" || n.LastSeen.Before(oldestSeen) || (n.LastSeen.Equal(oldestSeen) && id < oldestID) {
			oldestID = id
			oldestSeen = n.LastSeen
		}
	}
	if oldestID == "" {
		return false
	}
	delete(c.nodes, oldestID)
	return true
}

func (c *Coordinator) ensureCapacityLocked(now time.Time) ([]NodeInfo, bool) {
	if len(c.nodes) < c.maxNodes {
		return nil, true
	}
	reaped := c.reapExpiredLocked(now)
	for len(c.nodes) >= c.maxNodes {
		if !c.evictOldestExpiredLocked() {
			return reaped, false
		}
	}
	return reaped, true
}

func (c *Coordinator) publishExpired(expired []NodeInfo) {
	if len(expired) == 0 {
		return
	}
	sort.Slice(expired, func(i, j int) bool {
		return expired[i].NodeID < expired[j].NodeID
	})
	for _, node := range expired {
		c.broker.Publish("mesh", "node.expired", node)
	}
}

// SnapshotNodes returns a deterministic sorted copy of all tracked nodes after reaping expired leases.
func (c *Coordinator) SnapshotNodes() []NodeInfo {
	c.ReapExpired(c.nowFn().UTC())
	c.mu.RLock()
	out := make([]NodeInfo, 0, len(c.nodes))
	for _, n := range c.nodes {
		out = append(out, cloneNodeInfo(n))
	}
	c.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

func (c *Coordinator) hasJoinSecret() bool {
	if len(c.joinSecretHash) == sha256.Size {
		return true
	}
	return c.auth != nil && c.auth.HasJoinSecret()
}

func (c *Coordinator) verifyJoinSecret(candidate string) bool {
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" {
		return false
	}
	if len(c.joinSecretHash) == sha256.Size {
		sum := sha256.Sum256([]byte(trimmed))
		return subtle.ConstantTimeCompare(sum[:], c.joinSecretHash) == 1
	}
	return c.auth != nil && c.auth.VerifyJoinSecret(trimmed)
}

func (c *Coordinator) authenticateNode(r *http.Request) (string, time.Time, int, apiError) {
	if c.auth == nil || c.revocationErr != nil {
		return "", time.Time{}, http.StatusUnauthorized, apiError{Code: "MESH_AUTH_FAILED", Error: ErrAuthDisabled.Error()}
	}
	tok, err := ExtractRequestToken(r)
	if err != nil {
		return "", time.Time{}, http.StatusUnauthorized, classifyAuthError(err)
	}
	nodeID, exp, err := c.auth.VerifyTokenDetailed(tok, c.nowFn().UTC())
	if err != nil {
		return "", time.Time{}, http.StatusUnauthorized, classifyAuthError(err)
	}
	if c.IsRevoked(nodeID) {
		return "", time.Time{}, http.StatusUnauthorized, classifyAuthError(ErrNodeRevoked)
	}
	return nodeID, exp, 0, apiError{}
}

func (c *Coordinator) authenticateNodeOrSecret(r *http.Request) (string, time.Time, int, apiError) {
	if (c.auth == nil && !c.hasJoinSecret()) || c.revocationErr != nil {
		return "", time.Time{}, http.StatusUnauthorized, apiError{Code: "MESH_AUTH_FAILED", Error: ErrAuthDisabled.Error()}
	}
	tok, err := ExtractRequestToken(r)
	if err != nil {
		return "", time.Time{}, http.StatusUnauthorized, classifyAuthError(err)
	}
	if c.auth != nil {
		nodeID, exp, verifyErr := c.auth.VerifyTokenDetailed(tok, c.nowFn().UTC())
		if verifyErr == nil {
			if c.IsRevoked(nodeID) {
				return "", time.Time{}, http.StatusUnauthorized, classifyAuthError(ErrNodeRevoked)
			}
			return nodeID, exp, 0, apiError{}
		}
		if errors.Is(verifyErr, ErrNodeRevoked) {
			return "", time.Time{}, http.StatusUnauthorized, classifyAuthError(verifyErr)
		}
	}
	if c.verifyJoinSecret(tok) {
		return "coordinator-admin", time.Time{}, 0, apiError{}
	}
	return "", time.Time{}, http.StatusUnauthorized, apiError{Code: "MESH_AUTH_FAILED", Error: "invalid or expired mesh credentials"}
}

func (c *Coordinator) handleJoin(w http.ResponseWriter, r *http.Request) {
	if c.auth == nil || !c.hasJoinSecret() || c.revocationErr != nil {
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

	var req JoinRequest
	if err := decodeMeshJSON(w, r, &req); err != nil {
		writeMeshJSON(w, http.StatusBadRequest, apiError{Code: "MESH_INVALID_JSON", Error: "invalid join request payload"})
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if err := ValidateNodeID(req.NodeID); err != nil {
		writeMeshJSON(w, http.StatusBadRequest, apiError{Code: "MESH_INVALID_NODE_ID", Error: err.Error()})
		return
	}
	if c.IsRevoked(req.NodeID) {
		writeMeshJSON(w, http.StatusUnauthorized, classifyAuthError(ErrNodeRevoked))
		return
	}

	now := c.nowFn().UTC()
	c.ReapExpired(now)
	nodeToken, exp, err := c.auth.MintTokenAt(req.NodeID, c.tokenTTL, now)
	if err != nil {
		writeMeshJSON(w, http.StatusInternalServerError, apiError{Code: "MESH_TOKEN_MINT_FAILED", Error: "failed to mint node token"})
		return
	}

	caps := sanitizeCapabilities(req.Capabilities)
	addr := clampString(req.Addr, maxAddrLen)
	role := clampString(req.Role, maxRoleLen)
	if role == "" {
		role = "worker"
	}

	c.mu.Lock()
	existing, exists := c.nodes[req.NodeID]
	var reapedOnCap []NodeInfo
	if !exists && len(c.nodes) >= c.maxNodes {
		var hasRoom bool
		reapedOnCap, hasRoom = c.ensureCapacityLocked(now)
		if !hasRoom {
			c.mu.Unlock()
			c.publishExpired(reapedOnCap)
			writeMeshJSON(w, http.StatusServiceUnavailable, apiError{Code: "MESH_CAPACITY_EXCEEDED", Error: "coordinator node capacity reached"})
			return
		}
	}
	joinedAt := now
	if exists {
		joinedAt = existing.JoinedAt
	}
	info := &NodeInfo{
		NodeID:         req.NodeID,
		Addr:           addr,
		Role:           role,
		Capabilities:   caps,
		JoinedAt:       joinedAt,
		LastSeen:       now,
		LeaseExpiresAt: now.Add(c.leaseTTL),
		Status:         NodeStatusOnline,
	}
	c.nodes[req.NodeID] = info
	nodeSnap := cloneNodeInfo(info)
	allNodes := make([]NodeInfo, 0, len(c.nodes))
	for _, n := range c.nodes {
		allNodes = append(allNodes, cloneNodeInfo(n))
	}
	c.mu.Unlock()

	sort.Slice(allNodes, func(i, j int) bool {
		return allNodes[i].NodeID < allNodes[j].NodeID
	})
	c.publishExpired(reapedOnCap)
	c.broker.Publish("mesh", "node.joined", nodeSnap)

	writeMeshJSON(w, http.StatusOK, JoinResponse{
		NodeToken:       nodeToken,
		ExpiresAt:       exp,
		LeaseTTLSeconds: int(c.leaseTTL / time.Second),
		Node:            nodeSnap,
		Nodes:           allNodes,
	})
}

func (c *Coordinator) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	nodeID, exp, status, apiErr := c.authenticateNode(r)
	if status != 0 {
		writeMeshJSON(w, status, apiErr)
		return
	}

	var req HeartbeatRequest
	if err := decodeMeshJSON(w, r, &req); err != nil {
		writeMeshJSON(w, http.StatusBadRequest, apiError{Code: "MESH_INVALID_JSON", Error: "invalid heartbeat payload"})
		return
	}
	if req.ActiveTasks < 0 {
		req.ActiveTasks = 0
	}

	now := c.nowFn().UTC()
	nodeSnap, ok := c.touchNode(nodeID, now, req.ActiveTasks, req.Addr, req.Capabilities)
	if !ok {
		writeMeshJSON(w, http.StatusServiceUnavailable, apiError{Code: "MESH_CAPACITY_EXCEEDED", Error: "coordinator node capacity reached"})
		return
	}

	resp := HeartbeatResponse{
		Node:       nodeSnap,
		ServerTime: now,
	}
	if exp.Sub(now) <= c.tokenTTL/2 {
		if rotated, rotExp, err := c.auth.MintTokenAt(nodeID, c.tokenTTL, now); err == nil {
			resp.RotatedToken = rotated
			resp.RotatedExpiresAt = &rotExp
		}
	}

	c.broker.Publish("mesh", "node.heartbeat", nodeSnap)
	writeMeshJSON(w, http.StatusOK, resp)
}

func (c *Coordinator) touchNode(nodeID string, now time.Time, activeTasks int, addr string, caps []string) (NodeInfo, bool) {
	c.mu.Lock()
	info, exists := c.nodes[nodeID]
	var reaped []NodeInfo
	if !exists {
		var hasRoom bool
		reaped, hasRoom = c.ensureCapacityLocked(now)
		if !hasRoom {
			c.mu.Unlock()
			c.publishExpired(reaped)
			return NodeInfo{}, false
		}
		info = &NodeInfo{
			NodeID:   nodeID,
			Role:     "worker",
			JoinedAt: now,
		}
		c.nodes[nodeID] = info
	}
	if cleanAddr := clampString(addr, maxAddrLen); cleanAddr != "" {
		info.Addr = cleanAddr
	}
	if len(caps) > 0 {
		info.Capabilities = sanitizeCapabilities(caps)
	}
	info.ActiveTasks = activeTasks
	info.LastSeen = now
	info.LeaseExpiresAt = now.Add(c.leaseTTL)
	info.Status = NodeStatusOnline
	snap := cloneNodeInfo(info)
	c.mu.Unlock()
	c.publishExpired(reaped)
	return snap, true
}

func (c *Coordinator) handleStatus(w http.ResponseWriter, r *http.Request) {
	if _, _, status, apiErr := c.authenticateNodeOrSecret(r); status != 0 {
		writeMeshJSON(w, status, apiErr)
		return
	}
	now := c.nowFn().UTC()
	nodes := c.SnapshotNodes()
	online := 0
	for _, n := range nodes {
		if n.Status == NodeStatusOnline {
			online++
		}
	}
	writeMeshJSON(w, http.StatusOK, StatusResponse{
		ServerTime:        now,
		TotalNodes:        len(nodes),
		OnlineNodes:       online,
		ActiveSubscribers: c.broker.SubscriberCount(),
		LatestEventID:     c.broker.LatestID(),
		Nodes:             nodes,
	})
}

func (c *Coordinator) handleEvents(w http.ResponseWriter, r *http.Request) {
	nodeID, exp, status, apiErr := c.authenticateNodeOrSecret(r)
	if status != 0 {
		writeMeshJSON(w, status, apiErr)
		return
	}
	ctx := r.Context()
	if nodeID != "coordinator-admin" {
		var cancel context.CancelFunc
		if !exp.IsZero() {
			remaining := exp.Sub(c.nowFn().UTC())
			if remaining <= 0 {
				writeMeshJSON(w, http.StatusUnauthorized, classifyAuthError(ErrTokenExpired))
				return
			}
			ctx, cancel = context.WithTimeout(ctx, remaining)
		} else {
			ctx, cancel = context.WithCancel(ctx)
		}
		streamID, ok := c.registerSSECancel(nodeID, cancel)
		if !ok {
			cancel()
			writeMeshJSON(w, http.StatusUnauthorized, classifyAuthError(ErrNodeRevoked))
			return
		}
		defer func() {
			c.unregisterSSECancel(nodeID, streamID)
			cancel()
		}()
	}
	topic := strings.TrimSpace(r.URL.Query().Get("topic"))
	c.broker.ServeSSE(w, r.WithContext(ctx), topic)
}

func cloneNodeInfo(n *NodeInfo) NodeInfo {
	cp := *n
	if len(n.Capabilities) > 0 {
		cp.Capabilities = make([]string, len(n.Capabilities))
		copy(cp.Capabilities, n.Capabilities)
	}
	return cp
}

package mesh

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.RWMutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start.UTC()}
}

func (fc *fakeClock) Now() time.Time {
	fc.mu.RLock()
	defer fc.mu.RUnlock()
	return fc.now
}

func (fc *fakeClock) Advance(d time.Duration) {
	fc.mu.Lock()
	fc.now = fc.now.Add(d)
	fc.mu.Unlock()
}

func startTestServer(t *testing.T, handler http.Handler, allowH2C bool, writeTimeout time.Duration) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler:      handler,
		WriteTimeout: writeTimeout,
	}
	ConfigureServerProtocols(srv, allowH2C)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	cleanup := func() {
		_ = srv.Close()
		<-done
	}
	return "http://" + ln.Addr().String(), cleanup
}

func TestNodeAuthFailClosedAndKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys", "mesh.key")

	key1, err := LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKey create: %v", err)
	}
	if len(key1) != KeySize {
		t.Fatalf("expected key length %d, got %d", KeySize, len(key1))
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions on key file, got %o", perm)
	}

	key2, err := LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKey reload: %v", err)
	}
	if string(key1) != string(key2) {
		t.Fatalf("reloaded key mismatch")
	}

	// Corrupted key file must fail closed without leaking host path.
	corruptPath := filepath.Join(dir, "corrupt.key")
	if err := os.WriteFile(corruptPath, []byte("not-a-valid-key"), 0o600); err != nil {
		t.Fatalf("write corrupt key: %v", err)
	}
	if _, err := LoadOrCreateKey(corruptPath); !errors.Is(err, ErrKeyStorage) {
		t.Fatalf("expected ErrKeyStorage, got %v", err)
	} else if strings.Contains(err.Error(), dir) {
		t.Fatalf("error leaked host path: %v", err)
	}

	// Oversized key file (>256 bytes) and symlink key paths must be rejected fail-closed without path leakage.
	oversizedPath := filepath.Join(dir, "oversized.key")
	if err := os.WriteFile(oversizedPath, []byte(strings.Repeat("a", 512)), 0o600); err != nil {
		t.Fatalf("write oversized key: %v", err)
	}
	if _, err := LoadOrCreateKey(oversizedPath); !errors.Is(err, ErrKeyStorage) {
		t.Fatalf("expected ErrKeyStorage for oversized key, got %v", err)
	} else if strings.Contains(err.Error(), dir) {
		t.Fatalf("oversized key error leaked host path: %v", err)
	}

	symlinkPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(keyPath, symlinkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := LoadOrCreateKey(symlinkPath); !errors.Is(err, ErrKeyStorage) {
		t.Fatalf("expected ErrKeyStorage for symlink key, got %v", err)
	} else if strings.Contains(err.Error(), dir) {
		t.Fatalf("symlink key error leaked host path: %v", err)
	}

	danglingLink := filepath.Join(dir, "dangling.key")
	if err := os.Symlink(filepath.Join(dir, "nonexistent.key"), danglingLink); err != nil {
		t.Fatalf("create dangling symlink: %v", err)
	}
	if _, err := LoadOrCreateKey(danglingLink); !errors.Is(err, ErrKeyStorage) {
		t.Fatalf("expected ErrKeyStorage for dangling symlink key, got %v", err)
	}

	auth, err := NewNodeAuth(key1)
	if err != nil {
		t.Fatalf("NewNodeAuth: %v", err)
	}
	otherKey := make([]byte, KeySize)
	for i := range otherKey {
		otherKey[i] = byte(i + 1)
	}
	otherAuth, err := NewNodeAuth(otherKey)
	if err != nil {
		t.Fatalf("NewNodeAuth other: %v", err)
	}

	baseTime := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	tok, exp, err := auth.MintTokenAt("ci-runner-01", 30*time.Minute, baseTime)
	if err != nil {
		t.Fatalf("MintTokenAt: %v", err)
	}
	if !strings.HasPrefix(tok, "cmn1.ci-runner-01.") {
		t.Fatalf("unexpected token format: %s", tok)
	}
	if !exp.Equal(baseTime.Add(30 * time.Minute)) {
		t.Fatalf("unexpected expiry: %v", exp)
	}

	gotID, err := auth.VerifyToken(tok, baseTime.Add(5*time.Minute))
	if err != nil || gotID != "ci-runner-01" {
		t.Fatalf("VerifyToken valid failed: id=%q err=%v", gotID, err)
	}

	// Exact expiry boundary must fail closed.
	if _, err := auth.VerifyToken(tok, exp); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired at exact boundary, got %v", err)
	}
	if _, err := auth.VerifyToken(tok, exp.Add(time.Second)); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired past expiry, got %v", err)
	}

	// Wrong key must fail.
	if _, err := otherAuth.VerifyToken(tok, baseTime.Add(time.Minute)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for wrong key, got %v", err)
	}

	// Tampered payload and signature must fail.
	parts := strings.Split(tok, ".")
	tamperedNode := strings.Join([]string{parts[0], "ci-runner-02", parts[2], parts[3]}, ".")
	if _, err := auth.VerifyToken(tamperedNode, baseTime.Add(time.Minute)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for tampered node_id, got %v", err)
	}
	tamperedSig := tok[:len(tok)-1] + "0"
	if tamperedSig == tok {
		tamperedSig = tok[:len(tok)-1] + "1"
	}
	if _, err := auth.VerifyToken(tamperedSig, baseTime.Add(time.Minute)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for tampered sig, got %v", err)
	}

	// Strict nodeID charset validation.
	for _, bad := range []string{"", "../escape", "node.dot", "node space", "-leading-dash", strings.Repeat("a", MaxNodeIDLen+1)} {
		if _, err := auth.MintToken(bad, time.Minute); !errors.Is(err, ErrInvalidNodeID) {
			t.Fatalf("expected ErrInvalidNodeID for %q, got %v", bad, err)
		}
	}
	if _, err := auth.MintToken("valid-node", 0); !errors.Is(err, ErrInvalidTTL) {
		t.Fatalf("expected ErrInvalidTTL for zero ttl, got %v", err)
	}
	if _, err := (*NodeAuth)(nil).VerifyToken(tok, baseTime); !errors.Is(err, ErrAuthDisabled) {
		t.Fatalf("expected ErrAuthDisabled on nil auth, got %v", err)
	}
}

func TestCoordinatorAuthFailClosedAndNoQueryParamTokens(t *testing.T) {
	// 1. Empty secret / nil auth => 401 MESH_AUTH_FAILED on every route.
	unauthCoord := NewCoordinator(CoordinatorConfig{})
	defer unauthCoord.Close()
	unauthHandler := unauthCoord.Handler()
	routes := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/mesh/join"},
		{http.MethodPost, "/api/v1/mesh/heartbeat"},
		{http.MethodGet, "/api/v1/mesh/status"},
		{http.MethodGet, "/api/v1/mesh/nodes"},
		{http.MethodGet, "/api/v1/mesh/events"},
		{http.MethodPost, "/api/v1/mesh/rpc"},
	}
	for _, rt := range routes {
		req := httptest.NewRequest(rt.method, rt.path, strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		unauthHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s with empty secret: expected 401, got %d (%s)", rt.method, rt.path, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "MESH_AUTH_FAILED") {
			t.Fatalf("%s %s expected MESH_AUTH_FAILED, got %s", rt.method, rt.path, rec.Body.String())
		}
	}

	// 2. Configured coordinator must reject tokens in URL query parameters even when valid header is present.
	key, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "mesh.key"))
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	auth, err := NewNodeAuth(key)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	coord := NewCoordinator(CoordinatorConfig{
		Auth:       auth,
		JoinSecret: "super-secret-mesh-key",
	})
	defer coord.Close()
	h := coord.Handler()
	validTok, err := auth.MintToken("worker-1", time.Hour)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	for _, qp := range []string{"token", "mesh_token", "access_token", "secret", "auth", "key", "%74oken"} {
		// Query-only attempt must fail with 401.
		req1 := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/mesh/status?%s=%s", qp, validTok), nil)
		rec1 := httptest.NewRecorder()
		h.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusUnauthorized {
			t.Fatalf("query param %s only: expected 401, got %d", qp, rec1.Code)
		}

		// Query param alongside valid header must STILL fail closed with 401 MESH_QUERY_TOKEN_FORBIDDEN.
		req2 := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/mesh/events?%s=%s", qp, validTok), nil)
		req2.Header.Set("Authorization", "Bearer "+validTok)
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusUnauthorized || !strings.Contains(rec2.Body.String(), "MESH_QUERY_TOKEN_FORBIDDEN") {
			t.Fatalf("query param %s + header: expected 401 MESH_QUERY_TOKEN_FORBIDDEN, got %d %s", qp, rec2.Code, rec2.Body.String())
		}
	}

	// Malformed percent-encoding on a forbidden query param must still be rejected fail-closed.
	reqBadQuery := httptest.NewRequest(http.MethodGet, "/api/v1/mesh/events?token=%ZZ", nil)
	reqBadQuery.Header.Set("Authorization", "Bearer "+validTok)
	recBadQuery := httptest.NewRecorder()
	h.ServeHTTP(recBadQuery, reqBadQuery)
	if recBadQuery.Code != http.StatusUnauthorized || !strings.Contains(recBadQuery.Body.String(), "MESH_QUERY_TOKEN_FORBIDDEN") {
		t.Fatalf("malformed query token: expected 401 MESH_QUERY_TOKEN_FORBIDDEN, got %d %s", recBadQuery.Code, recBadQuery.Body.String())
	}

	// X-Copatel-Mesh-Token header must be accepted cleanly.
	reqHdr := httptest.NewRequest(http.MethodGet, "/api/v1/mesh/status", nil)
	reqHdr.Header.Set("X-Copatel-Mesh-Token", validTok)
	recHdr := httptest.NewRecorder()
	h.ServeHTTP(recHdr, reqHdr)
	if recHdr.Code != http.StatusOK {
		t.Fatalf("X-Copatel-Mesh-Token status: expected 200, got %d (%s)", recHdr.Code, recHdr.Body.String())
	}
}

func TestBrokerRingReplayLastEventIDAndSlowConsumerEviction(t *testing.T) {
	broker := NewBroker(BrokerConfig{
		RingCapacity:     DefaultRingCapacity,
		SubscriberBuffer: 4,
		DisableKeepalive: true,
	})
	defer broker.Close()

	// Publish 2,500 events to wrap the 2,048-event ring buffer.
	const total = 2500
	for i := 1; i <= total; i++ {
		ev := broker.Publish("mesh", "board.delta", map[string]int{"seq": i})
		if ev.ID != uint64(i) {
			t.Fatalf("expected monotonic ID %d, got %d", i, ev.ID)
		}
	}

	// Replay last 10 events cleanly.
	replayed := broker.ReplaySince(total - 10)
	if len(replayed) != 10 {
		t.Fatalf("expected 10 replayed events, got %d", len(replayed))
	}
	if replayed[0].ID != total-9 || replayed[9].ID != total {
		t.Fatalf("unexpected replay bounds: first=%d last=%d", replayed[0].ID, replayed[9].ID)
	}

	// Requesting an evicted ID (10 < oldestID=453) flags resync required.
	_, truncated := broker.ReplaySinceChecked(10)
	if !truncated {
		t.Fatalf("expected truncated=true for evicted Last-Event-ID=10")
	}

	// Exact latestID is caught up without resync; cursor ahead of latestID (e.g. coordinator restart or math.MaxUint64) requires resync.
	if evExact, truncExact := broker.ReplaySinceChecked(total); truncExact || len(evExact) != 0 {
		t.Fatalf("expected (nil, false) for exact latestID=%d, got (len=%d, truncated=%v)", total, len(evExact), truncExact)
	}
	evMax, truncatedMax := broker.ReplaySinceChecked(math.MaxUint64)
	if !truncatedMax || len(evMax) != 0 {
		t.Fatalf("expected (nil, true) for math.MaxUint64 Last-Event-ID, got (len=%d, truncated=%v)", len(evMax), truncatedMax)
	}
	maxCtx, maxCancel := context.WithCancel(context.Background())
	defer maxCancel()
	reqMax := httptest.NewRequest(http.MethodGet, "/api/v1/mesh/events", nil).WithContext(maxCtx)
	reqMax.Header.Set("Last-Event-ID", "18446744073709551615")
	recMax := httptest.NewRecorder()
	broker.ServeSSE(recMax, reqMax, "")
	if !strings.Contains(recMax.Body.String(), "event: resync_required") {
		t.Fatalf("math.MaxUint64 Last-Event-ID should trigger resync_required after restart, got: %s", recMax.Body.String())
	}

	// Slow consumer eviction must never block healthy subscribers or publishers.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	slowSub := broker.Subscribe(ctx, "mesh", broker.LatestID())
	defer slowSub.Close()
	healthySub := broker.Subscribe(ctx, "mesh", broker.LatestID())
	defer healthySub.Close()

	const burst = 20
	ackCh := make(chan uint64, 1)
	healthyDone := make(chan struct{})
	var healthyCount atomic.Int32
	go func() {
		defer close(healthyDone)
		for range burst {
			select {
			case ev := <-healthySub.Events():
				healthyCount.Add(1)
				ackCh <- ev.ID
			case <-ctx.Done():
				return
			}
		}
	}()

	for i := 0; i < burst; i++ {
		ev := broker.Publish("mesh", "graph.delta", map[string]int{"burst": i})
		select {
		case gotID := <-ackCh:
			if gotID != ev.ID {
				t.Fatalf("healthy subscriber got out-of-order ID %d, want %d", gotID, ev.ID)
			}
		case <-time.After(3 * time.Second):
			cancel()
			<-healthyDone
			t.Fatalf("healthy subscriber timed out at event %d/%d", i, burst)
		}
	}

	select {
	case <-healthyDone:
	case <-time.After(3 * time.Second):
		cancel()
		<-healthyDone
		t.Fatalf("healthy subscriber goroutine did not finish (got %d/%d)", healthyCount.Load(), burst)
	}
	if got := int(healthyCount.Load()); got != burst {
		t.Fatalf("healthy subscriber got %d/%d events", got, burst)
	}

	select {
	case <-slowSub.Evicted():
	case <-time.After(3 * time.Second):
		t.Fatalf("expected slow consumer to be evicted")
	}

	// Verify SSE HTTP handler emits event: resync_required for evicted Last-Event-ID.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/mesh/events", nil)
	req.Header.Set("Last-Event-ID", "10")
	rec := httptest.NewRecorder()
	broker.ServeSSE(rec, req, "")
	if !strings.Contains(rec.Body.String(), "event: resync_required") {
		t.Fatalf("expected resync_required SSE frame, got: %s", rec.Body.String())
	}
}

func TestSSESurvivesServerWriteTimeout(t *testing.T) {
	broker := NewBroker(BrokerConfig{
		KeepaliveInterval: 25 * time.Millisecond,
	})
	defer broker.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /sse", func(w http.ResponseWriter, r *http.Request) {
		broker.ServeSSE(w, r, "")
	})

	// Deliberately tight 80ms server WriteTimeout; ServeSSE clears it via ResponseController.SetWriteDeadline(time.Time{}).
	baseURL, cleanup := startTestServer(t, mux, false, 80*time.Millisecond)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/sse", nil)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	httpClient := &http.Client{Transport: NewTransport(false, nil)}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	scanner := bufio.NewScanner(resp.Body)
	keepalives := 0
	published := false
	gotPostTimeoutEvent := false

	for scanner.Scan() {
		line := scanner.Text()
		if line == ": keepalive" {
			keepalives++
			// 5 keepalives at 25ms = >=125ms > 80ms WriteTimeout, synchronized purely via wire frames.
			if keepalives == 5 && !published {
				published = true
				broker.Publish("mesh", "post.deadline", map[string]bool{"ok": true})
			}
		}
		if line == "event: post.deadline" {
			gotPostTimeoutEvent = true
			cancel()
			break
		}
	}

	if !gotPostTimeoutEvent {
		t.Fatalf("SSE stream died before receiving post-timeout event (keepalives=%d, err=%v)", keepalives, scanner.Err())
	}
}

func TestCoordinatorFourNodeConcurrentMeshAndLeaseExpiration(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC))
	keyPath := filepath.Join(t.TempDir(), "coord.key")
	auth, err := NewNodeAuthFromFile(keyPath)
	if err != nil {
		t.Fatalf("NewNodeAuthFromFile: %v", err)
	}

	var (
		rpcMu      sync.Mutex
		rpcOps     = make(map[string]int)
		epochCount atomic.Uint64
	)

	coord := NewCoordinator(CoordinatorConfig{
		Auth:       auth,
		JoinSecret: "cluster-secret-42",
		Broker:     NewBroker(BrokerConfig{DisableKeepalive: true, Now: clk.Now}),
		LeaseTTL:   30 * time.Second,
		TokenTTL:   2 * time.Hour,
		Now:        clk.Now,
		OnSyncTask: func(_ context.Context, req SyncRequest) (SyncResponse, error) {
			rpcMu.Lock()
			rpcOps[req.Op]++
			rpcMu.Unlock()
			if req.FenceEpoch > 0 && req.FenceEpoch < epochCount.Load() {
				return SyncResponse{
					OK:         false,
					Code:       "MESH_EPOCH_STALE",
					Error:      "stale fence epoch",
					FenceEpoch: epochCount.Load(),
					HTTPStatus: http.StatusConflict,
				}, nil
			}
			next := epochCount.Add(1)
			return SyncResponse{OK: true, FenceEpoch: next, Data: json.RawMessage(`{"claimed":true}`)}, nil
		},
		OnSyncProof: func(_ context.Context, req SyncRequest) (SyncResponse, error) {
			rpcMu.Lock()
			rpcOps[req.Op]++
			rpcMu.Unlock()
			return SyncResponse{OK: true, Data: json.RawMessage(`{"sealed":true}`)}, nil
		},
		OnSyncGraph: func(_ context.Context, req SyncRequest) (SyncResponse, error) {
			rpcMu.Lock()
			rpcOps[req.Op]++
			rpcMu.Unlock()
			return SyncResponse{OK: true, Data: json.RawMessage(`{"merged":true}`)}, nil
		},
		OnSyncRestore: func(_ context.Context, req SyncRequest) (SyncResponse, error) {
			rpcMu.Lock()
			rpcOps[req.Op]++
			rpcMu.Unlock()
			return SyncResponse{OK: true, Data: json.RawMessage(`{"restored":true}`)}, nil
		},
	})
	baseURL, cleanup := startTestServer(t, coord.Handler(), false, 10*time.Second)
	defer cleanup()
	defer coord.Close()

	const nodeCount = 4
	streamCtx, cancelStreams := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelStreams()

	clients := make([]*Client, nodeCount)
	readyCh := make(chan struct{}, nodeCount)
	broadcastCh := make(chan int, nodeCount)
	receivedCounts := make([]atomic.Int32, nodeCount)
	var streamWG sync.WaitGroup
	var joinWG sync.WaitGroup
	errCh := make(chan error, nodeCount*4)

	ops := []string{"board.claim", "proof.append", "graph.merge", "session.restore"}

	for i := 0; i < nodeCount; i++ {
		cl, err := NewClient(ClientConfig{
			CoordinatorURL: baseURL,
			JoinSecret:     "cluster-secret-42",
			NodeID:         fmt.Sprintf("worker-%02d", i+1),
			Addr:           fmt.Sprintf("10.0.0.%d:8790", i+1),
			Role:           "worker",
			Capabilities:   []string{"http", "bandit", "proof"},
			MaxReconnects:  1,
		})
		if err != nil {
			t.Fatalf("NewClient %d: %v", i, err)
		}
		clients[i] = cl

		joinWG.Add(1)
		go func(idx int, c *Client) {
			defer joinWG.Done()
			if _, err := c.Join(streamCtx); err != nil {
				errCh <- fmt.Errorf("join %d: %w", idx, err)
				return
			}
			// Open SSE stream before heartbeats/broadcasts.
			streamWG.Add(1)
			go func() {
				defer streamWG.Done()
				signaled := false
				_ = c.StreamEvents(streamCtx, func(ev Event) error {
					if !signaled {
						signaled = true
						readyCh <- struct{}{}
					}
					if ev.Type == "mesh.broadcast" {
						if receivedCounts[idx].Add(1) == 1 {
							broadcastCh <- idx
						}
					}
					return nil
				})
			}()

			if _, err := c.Heartbeat(streamCtx, idx+1); err != nil {
				errCh <- fmt.Errorf("heartbeat %d: %w", idx, err)
				return
			}
			// Intentionally attempt to spoof NodeID in request; coordinator must pin to authenticated token identity.
			rpcResp, err := c.SyncRPC(streamCtx, SyncRequest{
				NodeID: "spoofed-node",
				Op:     ops[idx],
			})
			if err != nil || !rpcResp.OK {
				errCh <- fmt.Errorf("sync rpc %d (%s): resp=%+v err=%v", idx, ops[idx], rpcResp, err)
			}
		}(i, cl)
	}

	joinWG.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent worker error: %v", err)
	}

	// Trigger a seed event so all 4 streams confirm receipt, then publish broadcast event.
	coord.Broker().Publish("mesh", "mesh.ready", map[string]bool{"ready": true})
	for i := 0; i < nodeCount; i++ {
		select {
		case <-readyCh:
		case <-streamCtx.Done():
			t.Fatalf("timed out waiting for SSE subscriber %d ready", i)
		}
	}

	coord.Broker().Publish("mesh", "mesh.broadcast", map[string]string{"msg": "all-nodes"})
	for i := 0; i < nodeCount; i++ {
		select {
		case <-broadcastCh:
		case <-streamCtx.Done():
			t.Fatalf("timed out waiting for node %d to receive broadcast", i)
		}
	}
	cancelStreams()
	streamWG.Wait()

	for i := 0; i < nodeCount; i++ {
		if receivedCounts[i].Load() < 1 {
			t.Fatalf("node %d did not receive broadcast event", i)
		}
	}

	// Verify status lists all 4 online nodes.
	status, err := clients[0].Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.TotalNodes != nodeCount || status.OnlineNodes != nodeCount {
		t.Fatalf("expected %d online nodes, got total=%d online=%d", nodeCount, status.TotalNodes, status.OnlineNodes)
	}

	// Verify stale FenceEpoch returns 409 MESH_EPOCH_STALE cleanly through SyncRPC.
	epochCount.Store(5)
	staleResp, err := clients[0].SyncRPC(context.Background(), SyncRequest{
		Op:         "board.claim",
		FenceEpoch: 2,
	})
	if err != nil {
		t.Fatalf("stale SyncRPC returned unexpected transport error: %v", err)
	}
	if staleResp.OK || staleResp.HTTPStatus != http.StatusConflict || staleResp.Code != "MESH_EPOCH_STALE" {
		t.Fatalf("expected 409 MESH_EPOCH_STALE, got %+v", staleResp)
	}

	// Verify token auto-rotation at 50% life during Heartbeat.
	oldTok := clients[0].NodeToken()
	clk.Advance(70 * time.Minute) // > 50% of 2h TokenTTL (also past 30s LeaseTTL for other nodes)
	hbResp, err := clients[0].Heartbeat(context.Background(), 2)
	if err != nil {
		t.Fatalf("Heartbeat rotation: %v", err)
	}
	if hbResp.RotatedToken == "" || hbResp.RotatedToken == oldTok {
		t.Fatalf("expected proactive token rotation past 50%% TTL")
	}
	if clients[0].NodeToken() != hbResp.RotatedToken {
		t.Fatalf("client did not adopt rotated token")
	}

	// Deterministic ReapExpired: workers 2..4 expired while worker-01 just renewed.
	expired := coord.ReapExpired(clk.Now())
	if len(expired) != 3 {
		t.Fatalf("expected 3 expired nodes, got %d (%+v)", len(expired), expired)
	}
	statusAfter, err := clients[0].Status(context.Background())
	if err != nil {
		t.Fatalf("Status after reap: %v", err)
	}
	if statusAfter.OnlineNodes != 1 {
		t.Fatalf("expected 1 online node after reap, got %d", statusAfter.OnlineNodes)
	}
}

func TestClientStreamEventsReconnectLastEventIDResume(t *testing.T) {
	var (
		connCount    atomic.Int32
		seenLastIDs  []string
		seenMu       sync.Mutex
		afterChReady = make(chan time.Time, 4)
	)
	for range 4 {
		afterChReady <- time.Now()
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenMu.Lock()
		seenLastIDs = append(seenLastIDs, r.Header.Get("Last-Event-ID"))
		seenMu.Unlock()

		n := connCount.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if n == 1 {
			// Deliver events 1 and 2, then abruptly drop the connection.
			_, _ = fmt.Fprint(w, "id: 1\nevent: board.delta\ndata: {\"id\":1,\"topic\":\"mesh\",\"type\":\"board.delta\",\"payload\":{\"n\":1}}\n\n")
			_, _ = fmt.Fprint(w, "id: 2\nevent: board.delta\ndata: {\"id\":2,\"topic\":\"mesh\",\"type\":\"board.delta\",\"payload\":{\"n\":2}}\n\n")
			return
		}
		// Second connection must present Last-Event-ID: 2; deliver event 3.
		_, _ = fmt.Fprint(w, "id: 3\nevent: board.delta\ndata: {\"id\":3,\"topic\":\"mesh\",\"type\":\"board.delta\",\"payload\":{\"n\":3}}\n\n")
	}))
	defer srv.Close()

	cl, err := NewClient(ClientConfig{
		CoordinatorURL: srv.URL,
		NodeToken:      "cmn1.worker-01.9999999999.0000000000000000000000000000000000000000000000000000000000000000",
		MaxReconnects:  2,
		After: func(time.Duration) <-chan time.Time {
			return afterChReady
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var gotIDs []uint64
	err = cl.StreamEvents(ctx, func(ev Event) error {
		gotIDs = append(gotIDs, ev.ID)
		if ev.ID == 3 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled after event 3, got %v", err)
	}
	if len(gotIDs) != 3 || gotIDs[0] != 1 || gotIDs[1] != 2 || gotIDs[2] != 3 {
		t.Fatalf("expected lossless sequence [1 2 3], got %v", gotIDs)
	}
	seenMu.Lock()
	defer seenMu.Unlock()
	if len(seenLastIDs) < 2 || seenLastIDs[0] != "" || seenLastIDs[1] != "2" {
		t.Fatalf("expected reconnect Last-Event-ID=2, got %v", seenLastIDs)
	}
}

func TestTransportH2CAndHTTP1(t *testing.T) {
	key, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "h2c.key"))
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	auth, err := NewNodeAuth(key)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	coord := NewCoordinator(CoordinatorConfig{
		Auth:       auth,
		JoinSecret: "h2c-secret",
		Broker:     NewBroker(BrokerConfig{DisableKeepalive: true}),
	})

	var (
		protoMu sync.Mutex
		protos  = make(map[string]int)
	)
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protoMu.Lock()
		protos[r.Header.Get("X-Test-Client")+":"+r.URL.Path] = r.ProtoMajor
		protoMu.Unlock()
		coord.Handler().ServeHTTP(w, r)
	})

	baseURL, cleanup := startTestServer(t, wrapped, true, 10*time.Second)
	defer cleanup()
	defer coord.Close()

	// 1. Explicit AllowH2C=true speaks native unencrypted HTTP/2 (ProtoMajor == 2) over http://127.0.0.1.
	h2cClient, err := NewClient(ClientConfig{
		CoordinatorURL: baseURL,
		JoinSecret:     "h2c-secret",
		NodeID:         "h2c-node",
		AllowH2C:       true,
	})
	if err != nil {
		t.Fatalf("NewClient h2c: %v", err)
	}
	h2cClient.rpcClient.Transport = &headerInjectorTransport{
		base:  h2cClient.rpcClient.Transport,
		label: "h2c",
	}
	if _, err := h2cClient.Join(context.Background()); err != nil {
		t.Fatalf("h2c Join: %v", err)
	}
	if _, err := h2cClient.Status(context.Background()); err != nil {
		t.Fatalf("h2c Status: %v", err)
	}

	// Verify h2c also streams SSE over HTTP/2 (ProtoMajor == 2) without hop-by-hop Connection header.
	h2cClient.streamClient.Transport = &headerInjectorTransport{
		base:  h2cClient.streamClient.Transport,
		label: "h2c",
	}
	sseHdrCtx, sseHdrCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sseHdrCancel()
	sseHdrReq, err := http.NewRequestWithContext(sseHdrCtx, http.MethodGet, baseURL+"/api/v1/mesh/events", nil)
	if err != nil {
		t.Fatalf("new h2c sse req: %v", err)
	}
	sseHdrReq.Header.Set("Authorization", "Bearer "+h2cClient.NodeToken())
	sseHdrResp, err := h2cClient.streamClient.Do(sseHdrReq)
	if err != nil {
		t.Fatalf("h2c sse header check: %v", err)
	}
	if connHdr := sseHdrResp.Header.Get("Connection"); connHdr != "" {
		_ = sseHdrResp.Body.Close()
		t.Fatalf("HTTP/2 SSE response must omit hop-by-hop Connection header, got %q", connHdr)
	}
	_ = sseHdrResp.Body.Close()

	sseCtx, sseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sseCancel()
	var gotH2CEvent atomic.Bool
	sseDone := make(chan error, 1)
	go func() {
		sseDone <- h2cClient.StreamEvents(sseCtx, func(ev Event) error {
			if ev.Type == "h2c.ping" {
				gotH2CEvent.Store(true)
				sseCancel()
			}
			return nil
		})
	}()
	coord.Broker().Publish("mesh", "h2c.ping", map[string]bool{"h2c": true})
	if err := <-sseDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("h2c StreamEvents failed: %v", err)
	}
	if !gotH2CEvent.Load() {
		t.Fatalf("h2c StreamEvents did not receive h2c.ping event")
	}

	// 2. Default AllowH2C=false speaks HTTP/1.1 (ProtoMajor == 1) over http://127.0.0.1.
	h1Client, err := NewClient(ClientConfig{
		CoordinatorURL: baseURL,
		JoinSecret:     "h2c-secret",
		NodeID:         "h1-node",
		AllowH2C:       false,
	})
	if err != nil {
		t.Fatalf("NewClient h1: %v", err)
	}
	h1Client.rpcClient.Transport = &headerInjectorTransport{
		base:  h1Client.rpcClient.Transport,
		label: "h1",
	}
	if _, err := h1Client.Join(context.Background()); err != nil {
		t.Fatalf("h1 Join: %v", err)
	}
	if _, err := h1Client.Status(context.Background()); err != nil {
		t.Fatalf("h1 Status: %v", err)
	}

	protoMu.Lock()
	defer protoMu.Unlock()
	if got := protos["h2c:/api/v1/mesh/join"]; got != 2 {
		t.Fatalf("expected HTTP/2 (ProtoMajor=2) for AllowH2C=true join, got %d", got)
	}
	if got := protos["h2c:/api/v1/mesh/status"]; got != 2 {
		t.Fatalf("expected HTTP/2 (ProtoMajor=2) for AllowH2C=true status, got %d", got)
	}
	if got := protos["h2c:/api/v1/mesh/events"]; got != 2 {
		t.Fatalf("expected HTTP/2 (ProtoMajor=2) for AllowH2C=true SSE events, got %d", got)
	}
	if got := protos["h1:/api/v1/mesh/join"]; got != 1 {
		t.Fatalf("expected HTTP/1.1 (ProtoMajor=1) for AllowH2C=false join, got %d", got)
	}
	if got := protos["h1:/api/v1/mesh/status"]; got != 1 {
		t.Fatalf("expected HTTP/1.1 (ProtoMajor=1) for AllowH2C=false status, got %d", got)
	}
}

type headerInjectorTransport struct {
	base  http.RoundTripper
	label string
}

func (h *headerInjectorTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	cloned := r.Clone(r.Context())
	cloned.Header.Set("X-Test-Client", h.label)
	return h.base.RoundTrip(cloned)
}

func TestClientResyncRequiredCursorAdvanceAndBackoffWR01(t *testing.T) {
	// 1. Coordinator restart: empty broker with Last-Event-ID > 0 must trigger resync_required.
	freshBroker := NewBroker(BrokerConfig{DisableKeepalive: true})
	defer freshBroker.Close()
	if _, trunc := freshBroker.ReplaySinceChecked(42); !trunc {
		t.Fatalf("expected truncated=true on empty broker when Last-Event-ID=42")
	}

	// 2. Client with stale/ahead cursor receives resync_required -> advances cursor from latest_id & honors backoff doubling.
	var (
		connCount    atomic.Int32
		seenLastIDs  []string
		seenBackoffs []time.Duration
		mu           sync.Mutex
	)
	ready := make(chan time.Time, 8)
	for range 8 {
		ready <- time.Now()
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenLastIDs = append(seenLastIDs, r.Header.Get("Last-Event-ID"))
		mu.Unlock()

		n := connCount.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		switch n {
		case 1:
			// Simulate coordinator restart with latest_id=0; client must reset cursor to 0 without resetting backoff.
			_, _ = fmt.Fprint(w, "event: resync_required\ndata: {\"reason\":\"lag_exceeded_ring\",\"latest_id\":0}\n\n")
		case 2:
			// Simulate another resync_required (no latest_id); backoff MUST double rather than tight-looping at 250ms.
			_, _ = fmt.Fprint(w, "event: resync_required\ndata: {\"reason\":\"slow_consumer\"}\n\n")
		default:
			_, _ = fmt.Fprint(w, "id: 1\nevent: board.delta\ndata: {\"id\":1,\"topic\":\"mesh\",\"type\":\"board.delta\",\"payload\":{\"ok\":true}}\n\n")
		}
	}))
	defer srv.Close()

	cl, err := NewClient(ClientConfig{
		CoordinatorURL: srv.URL,
		NodeToken:      "cmn1.worker-wr01.9999999999.0000000000000000000000000000000000000000000000000000000000000000",
		RetryBackoff:   100 * time.Millisecond,
		MaxReconnects:  4,
		After: func(d time.Duration) <-chan time.Time {
			mu.Lock()
			seenBackoffs = append(seenBackoffs, d)
			mu.Unlock()
			return ready
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	cl.SetLastEventID(500)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var gotNormal Event
	err = cl.StreamEvents(ctx, func(ev Event) error {
		if ev.Type == "board.delta" {
			gotNormal = ev
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled after recovery event, got %v", err)
	}
	if gotNormal.ID != 1 {
		t.Fatalf("expected post-resync event ID 1, got %+v", gotNormal)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenLastIDs) < 3 || seenLastIDs[0] != "500" || seenLastIDs[1] != "" {
		t.Fatalf("expected Last-Event-ID to reset from 500 -> \"\" on resync_required, got %v", seenLastIDs)
	}
	if len(seenBackoffs) < 2 || seenBackoffs[1] <= seenBackoffs[0] {
		t.Fatalf("expected exponential backoff on consecutive resync_required (no tight-loop), got %v", seenBackoffs)
	}
}

func TestCoordinatorEvictsExpiredNodesPastCapacityWR02(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC))
	key, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "cap.key"))
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	auth, err := NewNodeAuth(key)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}

	// 1. Verify active online nodes at MaxNodes still enforce 503, then evict cleanly once expired.
	smallCoord := NewCoordinator(CoordinatorConfig{
		Auth:       auth,
		JoinSecret: "cap-secret",
		Broker:     NewBroker(BrokerConfig{DisableKeepalive: true, Now: clk.Now}),
		LeaseTTL:   30 * time.Second,
		MaxNodes:   3,
		Now:        clk.Now,
	})
	defer smallCoord.Close()
	sh := smallCoord.Handler()

	joinNode := func(h http.Handler, nodeID string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mesh/join", strings.NewReader(fmt.Sprintf(`{"node_id":%q}`, nodeID)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer cap-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	for i := 1; i <= 3; i++ {
		if rec := joinNode(sh, fmt.Sprintf("active-%d", i)); rec.Code != http.StatusOK {
			t.Fatalf("active-%d join = %d: %s", i, rec.Code, rec.Body.String())
		}
	}
	if rec := joinNode(sh, "active-4"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("4th active node at MaxNodes=3 expected 503, got %d", rec.Code)
	}

	// Advance clock past LeaseTTL -> expired nodes must be evicted to admit new workers.
	clk.Advance(31 * time.Second)
	if rec := joinNode(sh, "ephemeral-4"); rec.Code != http.StatusOK {
		t.Fatalf("ephemeral-4 join after lease expiry expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Verify cycling 260 ephemeral workers past DefaultMaxNodes (256) never bricks the coordinator.
	fullCoord := NewCoordinator(CoordinatorConfig{
		Auth:       auth,
		JoinSecret: "cap-secret",
		Broker:     NewBroker(BrokerConfig{DisableKeepalive: true, Now: clk.Now}),
		LeaseTTL:   30 * time.Second,
		Now:        clk.Now,
	})
	defer fullCoord.Close()
	fh := fullCoord.Handler()

	for i := 1; i <= DefaultMaxNodes; i++ {
		if rec := joinNode(fh, fmt.Sprintf("ci-ephemeral-%03d", i)); rec.Code != http.StatusOK {
			t.Fatalf("join %d = %d: %s", i, rec.Code, rec.Body.String())
		}
	}
	clk.Advance(31 * time.Second)
	for i := DefaultMaxNodes + 1; i <= 265; i++ {
		if rec := joinNode(fh, fmt.Sprintf("ci-ephemeral-%03d", i)); rec.Code != http.StatusOK {
			t.Fatalf("post-expiry join %d expected 200, got %d (%s)", i, rec.Code, rec.Body.String())
		}
	}
}

func TestClientSyncRPCDomain4xxAndAuthFailureCR01(t *testing.T) {
	key, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "cr01.key"))
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	auth, err := NewNodeAuth(key)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	coord := NewCoordinator(CoordinatorConfig{
		Auth:       auth,
		JoinSecret: "cr01-secret",
		Broker:     NewBroker(BrokerConfig{DisableKeepalive: true}),
		OnSyncGraph: func(_ context.Context, _ SyncRequest) (SyncResponse, error) {
			return SyncResponse{OK: false, Code: "PROJECT_NOT_FOUND", Error: "project not found", HTTPStatus: http.StatusNotFound}, nil
		},
		OnSyncTask: func(_ context.Context, _ SyncRequest) (SyncResponse, error) {
			return SyncResponse{OK: false, Code: "INVALID_ARGUMENT", Error: "bad task input", HTTPStatus: http.StatusBadRequest}, nil
		},
		OnSyncRestore: func(_ context.Context, _ SyncRequest) (SyncResponse, error) {
			return SyncResponse{OK: false, Code: "INVALID_RESTORE_TOKEN", Error: "restore token mismatch", HTTPStatus: http.StatusUnauthorized}, nil
		},
	})
	baseURL, cleanup := startTestServer(t, coord.Handler(), false, 5*time.Second)
	defer cleanup()
	defer coord.Close()

	cl, err := NewClient(ClientConfig{
		CoordinatorURL: baseURL,
		JoinSecret:     "cr01-secret",
		NodeID:         "cr01-worker",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := cl.Join(context.Background()); err != nil {
		t.Fatalf("Join: %v", err)
	}

	// 1. 404 PROJECT_NOT_FOUND domain response returns (resp, nil).
	resp404, err := cl.SyncRPC(context.Background(), SyncRequest{Op: "graph.get", Project: "unseeded"})
	if err != nil {
		t.Fatalf("404 domain SyncRPC returned transport error: %v", err)
	}
	if resp404.OK || resp404.HTTPStatus != http.StatusNotFound || resp404.Code != "PROJECT_NOT_FOUND" {
		t.Fatalf("unexpected 404 domain SyncResponse: %+v", resp404)
	}

	// 2. 400 INVALID_ARGUMENT domain response returns (resp, nil).
	resp400, err := cl.SyncRPC(context.Background(), SyncRequest{Op: "task.op", Project: "p"})
	if err != nil {
		t.Fatalf("400 domain SyncRPC returned transport error: %v", err)
	}
	if resp400.OK || resp400.HTTPStatus != http.StatusBadRequest || resp400.Code != "INVALID_ARGUMENT" {
		t.Fatalf("unexpected 400 domain SyncResponse: %+v", resp400)
	}

	// 3. 401 INVALID_RESTORE_TOKEN domain response returns (resp, nil).
	resp401Domain, err := cl.SyncRPC(context.Background(), SyncRequest{Op: "restore.restore", Project: "p"})
	if err != nil {
		t.Fatalf("401 domain SyncRPC returned transport error: %v", err)
	}
	if resp401Domain.OK || resp401Domain.HTTPStatus != http.StatusUnauthorized || resp401Domain.Code != "INVALID_RESTORE_TOKEN" {
		t.Fatalf("unexpected 401 domain SyncResponse: %+v", resp401Domain)
	}

	// 4. 401 MESH_AUTH_FAILED (bad cmn1 node token) MUST still return a transport/auth error.
	badTokClient, err := NewClient(ClientConfig{
		CoordinatorURL: baseURL,
		NodeToken:      "cmn1.cr01-worker.9999999999.0000000000000000000000000000000000000000000000000000000000000000",
	})
	if err != nil {
		t.Fatalf("NewClient bad token: %v", err)
	}
	if _, err := badTokClient.SyncRPC(context.Background(), SyncRequest{Op: "graph.get", Project: "p"}); err == nil || !strings.Contains(err.Error(), "MESH_AUTH_FAILED") {
		t.Fatalf("expected MESH_AUTH_FAILED error on invalid cmn1 token, got %v", err)
	}
}

func TestMergeCRDTJoinSemilatticeProperties(t *testing.T) {
	stateA := CRDTState{
		Project: "proj-alpha",
		Tasks: map[string]CRDTTask{
			"T-1": {ID: "T-1", Status: "claimed", OwnerAgentID: "scout-1", FenceEpoch: 2, UpdatedUnixNS: 100, NodeID: "node-a"},
			"T-2": {ID: "T-2", Status: "todo", FenceEpoch: 1, UpdatedUnixNS: 100, NodeID: "node-a"},
			"T-3": {ID: "T-3", Status: "claimed", OwnerAgentID: "a", FenceEpoch: 3, UpdatedUnixNS: 500, NodeID: "node-a"},
		},
		Findings: map[string]CRDTItem{
			"F-1": {ID: "F-1", Kind: "bola", Summary: "invoice leak", HitCount: 2, UpdatedUnixNS: 10, NodeID: "node-a"},
		},
		Lessons: map[string]CRDTItem{
			"L-1": {ID: "L-1", Kind: "auth", Summary: "use header token", HitCount: 3, UpdatedUnixNS: 10, NodeID: "node-a"},
		},
		GraphNodes: map[string]CRDTNode{
			"N-1": {ID: "N-1", Label: "GET /invoices", ObservedAt: 100, EvidenceRefs: []string{"r1", "r2"}, Verified: false, Posterior: 0.65},
		},
		ProofRoots: map[string]string{
			"proj-alpha": "root-seq-2",
			"proj-beta":  "2:beta-root-old",
		},
		ProofSeqs: map[string]uint64{
			"proj-alpha": 2,
		},
	}

	stateB := CRDTState{
		Project: "proj-alpha",
		Tasks: map[string]CRDTTask{
			"T-1": {ID: "T-1", Status: "done", OwnerAgentID: "scout-2", FenceEpoch: 3, UpdatedUnixNS: 90, NodeID: "node-b"},
			"T-3": {ID: "T-3", Status: "done", OwnerAgentID: "b", FenceEpoch: 3, UpdatedUnixNS: 500, NodeID: "node-b"},
		},
		Findings: map[string]CRDTItem{
			"F-1": {ID: "F-1", Kind: "bola", Summary: "invoice leak verified", HitCount: 1, UpdatedUnixNS: 20, NodeID: "node-b"},
			"F-2": {ID: "F-2", Kind: "ssrf", Summary: "webhook ssrf", HitCount: 1, UpdatedUnixNS: 15, NodeID: "node-b"},
		},
		Lessons: map[string]CRDTItem{
			"L-1": {ID: "L-1", Kind: "auth", Summary: "use header token", HitCount: 7, UpdatedUnixNS: 5, NodeID: "node-b"},
		},
		GraphNodes: map[string]CRDTNode{
			"N-1": {ID: "N-1", Label: "", ObservedAt: 200, EvidenceRefs: []string{"r3", "r1"}, Verified: true, Posterior: 0.92},
			"N-2": {ID: "N-2", Label: "POST /payouts", ObservedAt: 150, EvidenceRefs: []string{"r4"}, Verified: true, Posterior: 0.95},
		},
		ProofRoots: map[string]string{
			"proj-alpha": "root-seq-5",
			"proj-beta":  "10:beta-root-new",
		},
		ProofSeqs: map[string]uint64{
			"proj-alpha": 5,
		},
	}

	stateC := CRDTState{
		Project: "proj-alpha",
		Tasks: map[string]CRDTTask{
			"T-2": {ID: "T-2", Status: "done", OwnerAgentID: "guard-3", FenceEpoch: 1, UpdatedUnixNS: 250, NodeID: "node-c"},
			"T-4": {ID: "T-4", Status: "todo", FenceEpoch: 1, UpdatedUnixNS: 1, NodeID: "node-c"},
		},
		Lessons: map[string]CRDTItem{
			"L-1": {ID: "L-1", Kind: "auth", Summary: "never query token", HitCount: 5, UpdatedUnixNS: 30, NodeID: "node-c"},
			"L-2": {ID: "L-2", Kind: "mesh", Summary: "sanitize node id", HitCount: 1, UpdatedUnixNS: 40, NodeID: "node-c"},
		},
		GraphNodes: map[string]CRDTNode{
			"N-1": {ID: "N-1", Label: "GET /invoices/{id}", ObservedAt: 150, EvidenceRefs: []string{"r2", "r5"}, Verified: false, Posterior: 0.80},
		},
		ProofRoots: map[string]string{
			"proj-alpha": "root-seq-4",
			"proj-gamma": "1:gamma-root",
		},
		ProofSeqs: map[string]uint64{
			"proj-alpha": 4,
		},
	}

	// Idempotence: Merge(A, A) == A and changed == false.
	aa, changedAA := MergeCRDT(stateA, stateA)
	if changedAA {
		t.Fatalf("expected Merge(A, A) changed=false, got true")
	}
	if !reflect.DeepEqual(aa, stateA) {
		t.Fatalf("idempotence violated: Merge(A, A)=%+v want %+v", aa, stateA)
	}

	// Commutativity: Merge(A, B) == Merge(B, A).
	ab, changedAB := MergeCRDT(stateA, stateB)
	ba, _ := MergeCRDT(stateB, stateA)
	if !changedAB {
		t.Fatalf("expected Merge(A, B) changed=true")
	}
	if !reflect.DeepEqual(ab, ba) {
		t.Fatalf("commutativity violated:\nAB=%+v\nBA=%+v", ab, ba)
	}

	// Associativity: Merge(Merge(A, B), C) == Merge(A, Merge(B, C)).
	abC, _ := MergeCRDT(ab, stateC)
	bc, _ := MergeCRDT(stateB, stateC)
	aBC, _ := MergeCRDT(stateA, bc)
	if !reflect.DeepEqual(abC, aBC) {
		t.Fatalf("associativity violated:\n(AB)C=%+v\nA(BC)=%+v", abC, aBC)
	}

	// Verify semantic invariants on merged state (AB)C.
	if abC.Tasks["T-1"].FenceEpoch != 3 || abC.Tasks["T-1"].Status != "done" {
		t.Fatalf("expected T-1 higher FenceEpoch to win, got %+v", abC.Tasks["T-1"])
	}
	if abC.Tasks["T-3"].NodeID != "node-b" {
		t.Fatalf("expected T-3 NodeID tie-break node-b > node-a, got %+v", abC.Tasks["T-3"])
	}
	if abC.Lessons["L-1"].HitCount != 7 {
		t.Fatalf("expected L-1 max HitCount=7, got %+v", abC.Lessons["L-1"])
	}
	if abC.GraphNodes["N-1"].ObservedAt != 200 || !abC.GraphNodes["N-1"].Verified || abC.GraphNodes["N-1"].Posterior != 0.92 {
		t.Fatalf("unexpected merged N-1: %+v", abC.GraphNodes["N-1"])
	}
	wantRefs := []string{"r1", "r2", "r3", "r5"}
	if !reflect.DeepEqual(abC.GraphNodes["N-1"].EvidenceRefs, wantRefs) {
		t.Fatalf("expected sorted union EvidenceRefs=%v, got %v", wantRefs, abC.GraphNodes["N-1"].EvidenceRefs)
	}
	if abC.ProofRoots["proj-alpha"] != "root-seq-5" || abC.ProofSeqs["proj-alpha"] != 5 {
		t.Fatalf("expected proj-alpha seq 5 root to win, got root=%q seq=%d", abC.ProofRoots["proj-alpha"], abC.ProofSeqs["proj-alpha"])
	}
	if abC.ProofRoots["proj-beta"] != "10:beta-root-new" {
		t.Fatalf("expected numeric prefix seq 10 > 2, got %q", abC.ProofRoots["proj-beta"])
	}

	// Re-merging converged state is a no-op (changed == false).
	again, changedAgain := MergeCRDT(abC, stateA)
	if changedAgain || !reflect.DeepEqual(again, abC) {
		t.Fatalf("expected converged re-merge to be idempotent no-op, changed=%v", changedAgain)
	}

	// Inputs must remain unmutated.
	if len(stateA.Tasks) != 3 || stateA.Tasks["T-1"].FenceEpoch != 2 || len(stateA.GraphNodes["N-1"].EvidenceRefs) != 2 {
		t.Fatalf("MergeCRDT mutated stateA: %+v", stateA)
	}
}

func TestClientMergeCRDTRPCRoundtrip(t *testing.T) {
	key, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "crdt.key"))
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	auth, err := NewNodeAuth(key)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}

	var stateMu sync.Mutex
	coordState := CRDTState{
		Project: "demo",
		Tasks: map[string]CRDTTask{
			"T-1": {ID: "T-1", Status: "claimed", FenceEpoch: 1, UpdatedUnixNS: 10, NodeID: "coord"},
		},
	}

	coord := NewCoordinator(CoordinatorConfig{
		Auth:       auth,
		JoinSecret: "crdt-secret",
		Broker:     NewBroker(BrokerConfig{DisableKeepalive: true}),
		OnCRDTMerge: func(_ context.Context, req SyncRequest) (SyncResponse, error) {
			var incoming CRDTState
			if err := json.Unmarshal(req.Payload, &incoming); err != nil {
				return SyncResponse{OK: false, Code: "MESH_INVALID_JSON", Error: err.Error(), HTTPStatus: http.StatusBadRequest}, nil
			}
			stateMu.Lock()
			merged, changed := MergeCRDT(coordState, incoming)
			coordState = merged
			stateMu.Unlock()
			raw, _ := json.Marshal(CRDTMergeResponse{State: merged, Changed: changed})
			return SyncResponse{OK: true, Data: raw}, nil
		},
	})
	baseURL, cleanup := startTestServer(t, coord.Handler(), false, 5*time.Second)
	defer cleanup()
	defer coord.Close()

	cl, err := NewClient(ClientConfig{
		CoordinatorURL: baseURL,
		JoinSecret:     "crdt-secret",
		NodeID:         "worker-crdt",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := cl.Join(context.Background()); err != nil {
		t.Fatalf("Join: %v", err)
	}

	delta := CRDTState{
		Project: "demo",
		Tasks: map[string]CRDTTask{
			"T-1": {ID: "T-1", Status: "done", FenceEpoch: 2, UpdatedUnixNS: 50, NodeID: "worker-crdt"},
		},
		Findings: map[string]CRDTItem{
			"F-9": {ID: "F-9", Kind: "idor", Summary: "confirmed", HitCount: 1, UpdatedUnixNS: 50, NodeID: "worker-crdt"},
		},
	}

	resp1, err := cl.MergeCRDT(context.Background(), delta)
	if err != nil {
		t.Fatalf("MergeCRDT #1: %v", err)
	}
	if !resp1.Changed || resp1.State.Tasks["T-1"].Status != "done" || resp1.State.Findings["F-9"].Summary != "confirmed" {
		t.Fatalf("unexpected MergeCRDT #1 response: %+v", resp1)
	}

	resp2, err := cl.MergeCRDT(context.Background(), delta)
	if err != nil {
		t.Fatalf("MergeCRDT #2: %v", err)
	}
	if resp2.Changed {
		t.Fatalf("expected idempotent repeat MergeCRDT changed=false, got true")
	}
}

func TestRevocationPersistenceAndFailClosed401(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "mesh.key")
	revPath := filepath.Join(dir, DefaultRevocationFileName)
	clk := newFakeClock(time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC))

	key, err := LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	auth, err := NewNodeAuth(key)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	auth.nowFn = clk.Now

	coord := NewCoordinator(CoordinatorConfig{
		Auth:           auth,
		JoinSecret:     "revoke-admin-secret",
		Broker:         NewBroker(BrokerConfig{DisableKeepalive: true, Now: clk.Now}),
		Now:            clk.Now,
		RevocationFile: revPath,
		OnSyncTask: func(_ context.Context, _ SyncRequest) (SyncResponse, error) {
			return SyncResponse{OK: true}, nil
		},
		OnWitnessSign: func(_ context.Context, nodeID string, payload json.RawMessage) (json.RawMessage, error) {
			return json.RawMessage(`{"witness":"ok","node":"` + nodeID + `"}`), nil
		},
	})
	baseURL, cleanup := startTestServer(t, coord.Handler(), false, 5*time.Second)
	defer cleanup()
	defer coord.Close()

	badWorker, err := NewClient(ClientConfig{
		CoordinatorURL: baseURL,
		JoinSecret:     "revoke-admin-secret",
		NodeID:         "worker-bad",
	})
	if err != nil {
		t.Fatalf("NewClient bad: %v", err)
	}
	goodWorker, err := NewClient(ClientConfig{
		CoordinatorURL: baseURL,
		JoinSecret:     "revoke-admin-secret",
		NodeID:         "worker-good",
	})
	if err != nil {
		t.Fatalf("NewClient good: %v", err)
	}
	if _, err := badWorker.Join(context.Background()); err != nil {
		t.Fatalf("badWorker Join: %v", err)
	}
	if _, err := goodWorker.Join(context.Background()); err != nil {
		t.Fatalf("goodWorker Join: %v", err)
	}

	// Non-admin worker token MUST NOT be permitted to call POST /api/v1/mesh/revoke.
	reqUnauthorized, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/api/v1/mesh/revoke", strings.NewReader(`{"node_id":"worker-good"}`))
	reqUnauthorized.Header.Set("Authorization", "Bearer "+badWorker.NodeToken())
	respUnauth, err := http.DefaultClient.Do(reqUnauthorized)
	if err != nil {
		t.Fatalf("unauthorized revoke request: %v", err)
	}
	_ = respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when worker token calls /revoke, got %d", respUnauth.StatusCode)
	}

	// Admin revokes worker-bad via Client.RevokeNode.
	adminClient, err := NewClient(ClientConfig{
		CoordinatorURL: baseURL,
		JoinSecret:     "revoke-admin-secret",
	})
	if err != nil {
		t.Fatalf("adminClient: %v", err)
	}
	revResp, err := adminClient.RevokeNode(context.Background(), "worker-bad", "compromised laptop")
	if err != nil {
		t.Fatalf("RevokeNode: %v", err)
	}
	if !revResp.Revoked || revResp.Entry.NodeID != "worker-bad" || revResp.Entry.Reason != "compromised laptop" {
		t.Fatalf("unexpected RevokeResponse: %+v", revResp)
	}

	// Verify 0600 permissions on revoked_nodes.json.
	info, err := os.Stat(revPath)
	if err != nil {
		t.Fatalf("stat revoked_nodes.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on revoked_nodes.json, got %o", info.Mode().Perm())
	}

	// VerifyToken directly returns ErrNodeRevoked.
	if _, err := auth.VerifyToken(badWorker.NodeToken(), clk.Now()); !errors.Is(err, ErrNodeRevoked) {
		t.Fatalf("expected ErrNodeRevoked from VerifyToken, got %v", err)
	}

	// Every mesh endpoint rejects active token / rejoin of worker-bad with 401 MESH_NODE_REVOKED.
	if _, err := badWorker.Heartbeat(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "401 MESH_NODE_REVOKED") {
		t.Fatalf("expected 401 MESH_NODE_REVOKED on Heartbeat, got %v", err)
	}
	if _, err := badWorker.SyncRPC(context.Background(), SyncRequest{Op: "task.sync"}); err == nil || !strings.Contains(err.Error(), "401 MESH_NODE_REVOKED") {
		t.Fatalf("expected 401 MESH_NODE_REVOKED on SyncRPC, got %v", err)
	}
	if _, err := badWorker.Join(context.Background()); err == nil || !strings.Contains(err.Error(), "401 MESH_NODE_REVOKED") {
		t.Fatalf("expected 401 MESH_NODE_REVOKED on Join, got %v", err)
	}
	if _, err := badWorker.RequestWitnessSign(context.Background(), json.RawMessage(`{"receipt":"abc"}`)); err == nil || !strings.Contains(err.Error(), "401 MESH_NODE_REVOKED") {
		t.Fatalf("expected 401 MESH_NODE_REVOKED on Witness, got %v", err)
	}

	// Check GET /api/v1/mesh/events and GET /api/v1/mesh/status directly for 401 MESH_NODE_REVOKED JSON body.
	for _, endpoint := range []string{"/api/v1/mesh/events", "/api/v1/mesh/status"} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+endpoint, nil)
		req.Header.Set("Authorization", "Bearer "+badWorker.NodeToken())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", endpoint, err)
		}
		var ae apiError
		_ = json.NewDecoder(resp.Body).Decode(&ae)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || ae.Code != "MESH_NODE_REVOKED" {
			t.Fatalf("GET %s: expected 401 MESH_NODE_REVOKED, got %d %+v", endpoint, resp.StatusCode, ae)
		}
	}

	// Sibling worker-good remains fully operational.
	if _, err := goodWorker.Heartbeat(context.Background(), 2); err != nil {
		t.Fatalf("goodWorker Heartbeat failed after sibling revoke: %v", err)
	}

	// Reload from disk into a fresh RevocationList and Coordinator and verify persistence.
	reloaded, err := NewRevocationList(revPath)
	if err != nil {
		t.Fatalf("reload RevocationList: %v", err)
	}
	if !reloaded.IsRevoked("worker-bad") || reloaded.IsRevoked("worker-good") {
		t.Fatalf("reloaded revocation state mismatch: entries=%+v", reloaded.Entries())
	}

	// Symlink at revoked_nodes.json MUST fail closed.
	symPath := filepath.Join(dir, "symlink_revoked.json")
	if err := os.Symlink(revPath, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := NewRevocationList(symPath); !errors.Is(err, ErrRevocationStorage) {
		t.Fatalf("expected ErrRevocationStorage for symlink revocation file, got %v", err)
	}
}

func TestWitnessCoSignRoundtripAndFailClosed(t *testing.T) {
	key, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "witness.key"))
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	auth, err := NewNodeAuth(key)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}

	// 1. Coordinator without OnWitnessSign fails closed with 501 MESH_WITNESS_UNCONFIGURED.
	unconfigured := NewCoordinator(CoordinatorConfig{
		Auth:       auth,
		JoinSecret: "witness-secret",
		Broker:     NewBroker(BrokerConfig{DisableKeepalive: true}),
	})
	urlUnconf, cleanUnconf := startTestServer(t, unconfigured.Handler(), false, 5*time.Second)
	defer cleanUnconf()
	defer unconfigured.Close()

	clUnconf, err := NewClient(ClientConfig{
		CoordinatorURL: urlUnconf,
		JoinSecret:     "witness-secret",
		NodeID:         "worker-w0",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := clUnconf.Join(context.Background()); err != nil {
		t.Fatalf("Join: %v", err)
	}
	if _, err := clUnconf.RequestWitnessSign(context.Background(), json.RawMessage(`{"receipt_hash":"abc"}`)); err == nil || !strings.Contains(err.Error(), "501 MESH_WITNESS_UNCONFIGURED") {
		t.Fatalf("expected 501 MESH_WITNESS_UNCONFIGURED, got %v", err)
	}

	// 2. Coordinator with OnWitnessSign signs payload and pins authenticated nodeID.
	var gotNodeID string
	coord := NewCoordinator(CoordinatorConfig{
		Auth:       auth,
		JoinSecret: "witness-secret",
		Broker:     NewBroker(BrokerConfig{DisableKeepalive: true}),
		OnWitnessSign: func(_ context.Context, nodeID string, payload json.RawMessage) (json.RawMessage, error) {
			gotNodeID = nodeID
			var m map[string]string
			if err := json.Unmarshal(payload, &m); err != nil {
				return nil, err
			}
			return json.Marshal(map[string]string{
				"witness_id":   "coord-primary",
				"node_id":      nodeID,
				"receipt_hash": m["receipt_hash"],
				"sig":          "ed25519-test-sig",
			})
		},
	})
	baseURL, cleanup := startTestServer(t, coord.Handler(), false, 5*time.Second)
	defer cleanup()
	defer coord.Close()

	cl, err := NewClient(ClientConfig{
		CoordinatorURL: baseURL,
		JoinSecret:     "witness-secret",
		NodeID:         "worker-w1",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := cl.Join(context.Background()); err != nil {
		t.Fatalf("Join: %v", err)
	}

	sigRaw, err := cl.RequestWitnessSign(context.Background(), json.RawMessage(`{"receipt_hash":"deadbeef"}`))
	if err != nil {
		t.Fatalf("RequestWitnessSign: %v", err)
	}
	if gotNodeID != "worker-w1" {
		t.Fatalf("expected pinned nodeID worker-w1, got %q", gotNodeID)
	}
	var att map[string]string
	if err := json.Unmarshal(sigRaw, &att); err != nil {
		t.Fatalf("unmarshal witness attestation: %v", err)
	}
	if att["witness_id"] != "coord-primary" || att["receipt_hash"] != "deadbeef" || att["sig"] != "ed25519-test-sig" {
		t.Fatalf("unexpected witness attestation: %+v", att)
	}

	// Invalid JSON payload is rejected before calling server.
	if _, err := cl.RequestWitnessSign(context.Background(), json.RawMessage(`{not-json`)); err == nil {
		t.Fatalf("expected error on invalid JSON witness payload")
	}
}

func TestSanitizeNodeID(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: "macbook.local", want: "macbook-local"},
		{in: "MacBook-Pro.local", want: "macbook-pro-local"},
		{in: "ip-10-0-1-42.ec2.internal", want: "ip-10-0-1-42-ec2-internal"},
		{in: "worker_01", want: "worker_01"},
		{in: "  ---___bad..host//name!!  ", want: "bad-host-name"},
		{in: "...", want: ""},
		{in: "---", want: ""},
		{in: "   ", want: ""},
		{in: "", want: ""},
		{in: strings.Repeat("a", 80) + ".local", want: strings.Repeat("a", MaxNodeIDLen)},
		{in: strings.Repeat("a", 63) + ".local", want: strings.Repeat("a", 63)},
	}
	for _, tc := range cases {
		got := SanitizeNodeID(tc.in)
		if got != tc.want {
			t.Fatalf("SanitizeNodeID(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if got != "" {
			if err := ValidateNodeID(got); err != nil {
				t.Fatalf("SanitizeNodeID(%q) = %q failed ValidateNodeID: %v", tc.in, got, err)
			}
		}
	}
}

func TestRevokeNodeCancelsActiveSSEStream(t *testing.T) {
	coord := NewCoordinator(CoordinatorConfig{
		JoinSecret: "sse-revoke-secret",
		Broker:     NewBroker(BrokerConfig{DisableKeepalive: true}),
	})
	baseURL, cleanup := startTestServer(t, coord.Handler(), false, 5*time.Second)
	defer cleanup()
	defer coord.Close()

	joinWorker := func(nodeID string) string {
		cl, err := NewClient(ClientConfig{CoordinatorURL: baseURL, JoinSecret: "sse-revoke-secret", NodeID: nodeID})
		if err != nil {
			t.Fatalf("NewClient(%s): %v", nodeID, err)
		}
		res, err := cl.Join(context.Background())
		if err != nil {
			t.Fatalf("Join(%s): %v", nodeID, err)
		}
		return res.NodeToken
	}
	tok1 := joinWorker("worker-sse-1")
	tok2 := joinWorker("worker-sse-2")

	openSSE := func(ctx context.Context, tok string) (*http.Response, *bufio.Scanner) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/mesh/events", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("open SSE: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("open SSE status = %d", resp.StatusCode)
		}
		sc := bufio.NewScanner(resp.Body)
		if !sc.Scan() || sc.Text() != ": connected" {
			t.Fatalf("expected initial SSE connected comment, got %q err=%v", sc.Text(), sc.Err())
		}
		return resp, sc
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp1, sc1 := openSSE(ctx, tok1)
	defer func() { _ = resp1.Body.Close() }()
	resp2, sc2 := openSSE(ctx, tok2)
	defer func() { _ = resp2.Body.Close() }()

	stream1Closed := make(chan struct{})
	go func() {
		defer close(stream1Closed)
		for sc1.Scan() {
		}
	}()

	if _, err := coord.RevokeNode("worker-sse-1", "compromised"); err != nil {
		t.Fatalf("RevokeNode: %v", err)
	}

	select {
	case <-stream1Closed:
	case <-time.After(2 * time.Second):
		t.Fatalf("WR-02: active SSE stream for revoked node worker-sse-1 did not close immediately")
	}

	// Unrevoked worker-sse-2 must still receive published events.
	coord.Broker().Publish("mesh", "post.revoke.ping", map[string]string{"ok": "yes"})
	gotPing := make(chan bool, 1)
	go func() {
		for sc2.Scan() {
			if strings.Contains(sc2.Text(), "post.revoke.ping") {
				gotPing <- true
				return
			}
		}
		gotPing <- false
	}()
	select {
	case ok := <-gotPing:
		if !ok {
			t.Fatalf("unrevoked worker-sse-2 stream closed unexpectedly")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("unrevoked worker-sse-2 did not receive live event")
	}
}

func TestMergeCRDTIdempotentOnNaNAndInf(t *testing.T) {
	s := CRDTState{
		Project: "nan-proj",
		GraphNodes: map[string]CRDTNode{
			"n-nan":  {ID: "n-nan", ObservedAt: 10, Posterior: math.NaN()},
			"n-inf":  {ID: "n-inf", ObservedAt: 10, Posterior: math.Inf(1)},
			"n-ninf": {ID: "n-ninf", ObservedAt: 10, Posterior: math.Inf(-1)},
		},
	}
	merged, changed := MergeCRDT(s, s)
	if changed {
		t.Fatalf("WR-08: MergeCRDT(s, s) with NaN/Inf posteriors must be idempotent (changed=false)")
	}
	for id, node := range merged.GraphNodes {
		if math.IsNaN(node.Posterior) || math.IsInf(node.Posterior, 0) || node.Posterior != 0 {
			t.Fatalf("expected sanitized 0 posterior for %s, got %v", id, node.Posterior)
		}
	}
	other := CRDTState{
		Project: "nan-proj",
		GraphNodes: map[string]CRDTNode{
			"n-nan": {ID: "n-nan", ObservedAt: 10, Posterior: 0.75},
		},
	}
	ab, _ := MergeCRDT(s, other)
	ba, _ := MergeCRDT(other, s)
	if !reflect.DeepEqual(ab, ba) || ab.GraphNodes["n-nan"].Posterior != 0.75 {
		t.Fatalf("WR-08: expected commutative merge with NaN/Inf, ab=%+v ba=%+v", ab, ba)
	}
}

func TestWitnessHandlerInvalidPayloadReturns400(t *testing.T) {
	coord := NewCoordinator(CoordinatorConfig{
		JoinSecret: "wit-400-secret",
		OnWitnessSign: func(_ context.Context, _ string, _ json.RawMessage) (json.RawMessage, error) {
			return nil, fmt.Errorf("%w: tampered receipt signature", ErrInvalidWitnessPayload)
		},
	})
	defer coord.Close()
	h := coord.Handler()

	joinReq := httptest.NewRequest(http.MethodPost, "/api/v1/mesh/join", strings.NewReader(`{"node_id":"w-400"}`))
	joinReq.Header.Set("Authorization", "Bearer wit-400-secret")
	joinRec := httptest.NewRecorder()
	h.ServeHTTP(joinRec, joinReq)
	var joinOut JoinResponse
	_ = json.Unmarshal(joinRec.Body.Bytes(), &joinOut)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/mesh/witness", strings.NewReader(`{"receipt_hash":"forged"}`))
	req.Header.Set("Authorization", "Bearer "+joinOut.NodeToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "MESH_INVALID_WITNESS") {
		t.Fatalf("expected 400 MESH_INVALID_WITNESS, got %d %s", rec.Code, rec.Body.String())
	}
}

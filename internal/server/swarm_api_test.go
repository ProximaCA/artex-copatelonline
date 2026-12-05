package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func TestSwarmHQEndpointAuthAndBoardLifecycle(t *testing.T) {
	store, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{
		Version:    "2.8.0-test",
		AdminToken: "super-secret-admin",
		Hive:       store,
	})
	h := eng.Handler()

	// 1. GET /swarm renders interactive pixel-art HTML with Referrer-Policy: no-referrer.
	reqUI := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/swarm", nil)
	recUI := httptest.NewRecorder()
	h.ServeHTTP(recUI, reqUI)
	if recUI.Code != http.StatusOK {
		t.Fatalf("GET /swarm status = %d, want 200", recUI.Code)
	}
	if recUI.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("GET /swarm missing Referrer-Policy: no-referrer")
	}
	if !strings.Contains(recUI.Body.String(), "COPATEL SWARM HQ") || !strings.Contains(recUI.Body.String(), "canvas id=\"arena\"") {
		t.Fatalf("GET /swarm missing expected pixel arena markup")
	}

	// 2. Fail-closed auth check on /api/v1/swarm/overview and /api/v1/projects/board.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/swarm/overview"},
		{http.MethodGet, "/api/v1/swarm/profile"},
		{http.MethodGet, "/api/v1/projects/demo/board"},
		{http.MethodPost, "/api/v1/projects/board"},
		{http.MethodPost, "/api/v1/swarm/profile"},
	} {
		req := httptest.NewRequest(tc.method, "http://127.0.0.1"+tc.path, bytes.NewBufferString(`{}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without Bearer = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// Also verify fail-closed when AdminToken is empty.
	engNoToken := NewWithOptions(Options{Version: "2.8.0-test", Hive: store})
	reqNoTok := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/overview", nil)
	recNoTok := httptest.NewRecorder()
	engNoToken.Handler().ServeHTTP(recNoTok, reqNoTok)
	if recNoTok.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/swarm/overview with empty adminToken = %d, want 401 fail-closed", recNoTok.Code)
	}

	// 3. Authenticated Kanban add -> claim -> conflict (409 TASK_ALREADY_CLAIMED) -> complete -> overview.
	postJSON := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer super-secret-admin")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	recAdd := postJSON("/api/v1/projects/board", `{"target_url":"https://api.corp.example","action":"add","title":"Verify BOLA on /api/v2/users","priority":"P0","role":"guard"}`)
	if recAdd.Code != http.StatusOK {
		t.Fatalf("board add = %d: %s", recAdd.Code, recAdd.Body.String())
	}
	var addOut hive.BoardResult
	_ = json.Unmarshal(recAdd.Body.Bytes(), &addOut)

	recClaim1 := postJSON("/api/v1/projects/board", `{"target_url":"https://api.corp.example","action":"claim","task_id":"`+addOut.Task.ID+`","agent_id":"guard-1","role":"guard"}`)
	if recClaim1.Code != http.StatusOK {
		t.Fatalf("board claim1 = %d: %s", recClaim1.Code, recClaim1.Body.String())
	}

	recConflict := postJSON("/api/v1/projects/board", `{"target_url":"https://api.corp.example","action":"claim","task_id":"`+addOut.Task.ID+`","agent_id":"scout-9"}`)
	if recConflict.Code != http.StatusConflict {
		t.Fatalf("board conflict = %d, want 409", recConflict.Code)
	}
	var errEnv apperr.HTTPEnvelope
	_ = json.Unmarshal(recConflict.Body.Bytes(), &errEnv)
	if errEnv.Code != apperr.CodeTaskAlreadyClaimed || !errEnv.Retryable {
		t.Fatalf("unexpected conflict envelope: %+v", errEnv)
	}

	recRename := postJSON("/api/v1/swarm/profile", `{"operator_name":"Chief Alchemist"}`)
	if recRename.Code != http.StatusOK {
		t.Fatalf("profile rename = %d: %s", recRename.Code, recRename.Body.String())
	}

	reqOv := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/overview", nil)
	reqOv.Header.Set("Authorization", "Bearer super-secret-admin")
	recOv := httptest.NewRecorder()
	h.ServeHTTP(recOv, reqOv)
	if recOv.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/swarm/overview = %d: %s", recOv.Code, recOv.Body.String())
	}
	var ov swarmOverviewEnvelope
	if err := json.Unmarshal(recOv.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ov.Operator.OperatorName != "Chief Alchemist" || len(ov.Agents) != 1 || ov.ActiveBoard.Stats.InProgressCount != 1 {
		t.Fatalf("unexpected overview payload: op=%q agents=%d in_progress=%d", ov.Operator.OperatorName, len(ov.Agents), ov.ActiveBoard.Stats.InProgressCount)
	}
}

func TestSwarmAPIStorageErrorsAndSwarmHTMLHardening(t *testing.T) {
	dir := t.TempDir()
	store, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{
		Version:    "2.8.0-test",
		AdminToken: "secret-tok",
		Hive:       store,
	})
	h := eng.Handler()

	// WR-09 & v3 Cinema: verify strict script-src 'self' CSP, zero inline <script>, and modular asset hygiene.
	reqUI := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/swarm", nil)
	recUI := httptest.NewRecorder()
	h.ServeHTTP(recUI, reqUI)
	if recUI.Code != http.StatusOK {
		t.Fatalf("GET /swarm status = %d, want 200", recUI.Code)
	}
	csp := recUI.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "default-src 'self'") {
		t.Fatalf("GET /swarm missing strict CSP, got %q", csp)
	}
	body := recUI.Body.String()
	if strings.Contains(body, "<script>") || strings.Contains(body, "onclick=") || strings.Contains(body, "onchange=") {
		t.Fatalf("GET /swarm must contain zero inline scripts or inline event handlers")
	}

	var allAssets strings.Builder
	for _, asset := range []struct {
		name string
		mime string
	}{
		{"swarm.css", "text/css"},
		{"swarm-colony.js", "application/javascript"},
		{"swarm-graph.js", "application/javascript"},
		{"swarm-export.js", "application/javascript"},
	} {
		reqA := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/swarm/assets/"+asset.name, nil)
		recA := httptest.NewRecorder()
		h.ServeHTTP(recA, reqA)
		if recA.Code != http.StatusOK {
			t.Fatalf("GET /swarm/assets/%s status = %d, want 200", asset.name, recA.Code)
		}
		if ct := recA.Header().Get("Content-Type"); !strings.Contains(ct, asset.mime) {
			t.Fatalf("GET /swarm/assets/%s Content-Type = %q, want %q", asset.name, ct, asset.mime)
		}
		if !strings.Contains(recA.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatalf("GET /swarm/assets/%s missing strict CSP", asset.name)
		}
		assetBody := recA.Body.String()
		for _, forbidden := range []string{"innerHTML", "eval(", "new Function", "http://", "https://"} {
			if strings.Contains(assetBody, forbidden) {
				t.Fatalf("asset %s contains forbidden pattern %q", asset.name, forbidden)
			}
		}
		allAssets.WriteString(assetBody)
	}
	combinedAssets := allAssets.String()
	for _, needle := range []string{
		`/(?:^#|[&#])key=([^&]+)/`,
		`document.activeElement !== opNameEl`,
		`refreshLive(false)`,
		`task.owner_agent_id`,
		`state.lastCamX`,
	} {
		if !strings.Contains(combinedAssets, needle) {
			t.Fatalf("modular swarm assets missing hardened JS invariant %q", needle)
		}
	}

	reqMissing := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/swarm/assets/missing.js", nil)
	recMissing := httptest.NewRecorder()
	h.ServeHTTP(recMissing, reqMissing)
	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("GET unknown swarm asset = %d, want 404", recMissing.Code)
	}

	// CR-04 & WR-11: corrupt memory.json sync and corrupt board.json overview return HTTP 500 without leaking host paths.
	slug := hive.SlugifyTarget("", "corrupt-http")
	projDir := filepath.Join(dir, slug)
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "memory.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt memory.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "board.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt board.json: %v", err)
	}

	reqSync := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/projects/board", bytes.NewBufferString(`{"project":"corrupt-http","action":"sync"}`))
	reqSync.Header.Set("Content-Type", "application/json")
	reqSync.Header.Set("Authorization", "Bearer secret-tok")
	recSync := httptest.NewRecorder()
	h.ServeHTTP(recSync, reqSync)
	if recSync.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/v1/projects/board sync corrupt memory = %d, want 500 (%s)", recSync.Code, recSync.Body.String())
	}
	if strings.Contains(recSync.Body.String(), dir) {
		t.Fatalf("sync 500 leaked host path %q: %s", dir, recSync.Body.String())
	}

	reqOv := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/overview?project=corrupt-http", nil)
	reqOv.Header.Set("Authorization", "Bearer secret-tok")
	recOv := httptest.NewRecorder()
	h.ServeHTTP(recOv, reqOv)
	if recOv.Code != http.StatusInternalServerError {
		t.Fatalf("GET /api/v1/swarm/overview corrupt board = %d, want 500 (%s)", recOv.Code, recOv.Body.String())
	}
	if strings.Contains(recOv.Body.String(), dir) {
		t.Fatalf("overview 500 leaked host path %q: %s", dir, recOv.Body.String())
	}
}

func TestSwarmStreamSSEFailClosedAndLiveBroadcast(t *testing.T) {
	store, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{
		Version:    "3.0.0-test",
		AdminToken: "stream-secret",
		Hive:       store,
		Broker:     mesh.NewBroker(mesh.BrokerConfig{DisableKeepalive: true}),
	})
	defer eng.Close()
	h := eng.Handler()

	// 1. Fail-closed auth without token, with empty AdminToken, and with query-param token.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/stream", nil)
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/swarm/stream unauth = %d, want 401", recNoAuth.Code)
	}

	reqQueryTok := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/stream?token=stream-secret", nil)
	reqQueryTok.Header.Set("Authorization", "Bearer stream-secret")
	recQueryTok := httptest.NewRecorder()
	h.ServeHTTP(recQueryTok, reqQueryTok)
	if recQueryTok.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/swarm/stream?token=... must fail closed with 401, got %d", recQueryTok.Code)
	}

	engNoTok := NewWithOptions(Options{Version: "3.0.0-test", Hive: store})
	defer engNoTok.Close()
	recEmpty := httptest.NewRecorder()
	engNoTok.Handler().ServeHTTP(recEmpty, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/stream", nil))
	if recEmpty.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/swarm/stream empty adminToken = %d, want 401", recEmpty.Code)
	}

	// 2. Real loopback HTTP server with tight WriteTimeout verifies live SSE broadcasts from board, validate, and record.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: h, WriteTimeout: 1500 * time.Millisecond}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(ln)
	}()
	defer func() {
		eng.Close()
		_ = srv.Close()
		<-srvDone
	}()

	baseURL := "http://" + ln.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/swarm/stream", nil)
	sseReq.Header.Set("Authorization", "Bearer stream-secret")
	sseResp, err := (&http.Client{}).Do(sseReq)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE response: status=%d ct=%q", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}

	connectedCh := make(chan struct{})
	seenEvents := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		connected := false
		for sc.Scan() {
			line := sc.Text()
			if !connected && line == ": connected" {
				connected = true
				close(connectedCh)
			}
			if strings.HasPrefix(line, "event: ") {
				seenEvents <- strings.TrimSpace(strings.TrimPrefix(line, "event: "))
			}
		}
	}()

	select {
	case <-connectedCh:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for SSE : connected handshake")
	}

	postAuth := func(path, payload string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer stream-secret")
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status = %d, want 200", path, resp.StatusCode)
		}
	}

	postAuth("/api/v1/swarm/board", `{"target_url":"https://sse.example.com","action":"add","title":"Audit auth","priority":"P0"}`)
	postAuth("/api/v1/validate", `{"target_url":"https://sse.example.com/api","layer":"L2_BACKEND","method":"M1_AUTH","http_method":"GET","status_code":200,"request_raw":"GET /api HTTP/1.1","response_body":"{\"ok\":true}"}`)
	postAuth("/api/v1/projects/record", `{"target_url":"https://sse.example.com","endpoint":"/api/orders","severity":"high","title":"Cross-tenant IDOR"}`)

	want := map[string]bool{"board.delta": false, "proof.validated": false, "finding.recorded": false}
	remaining := len(want)
	for remaining > 0 {
		select {
		case ev := <-seenEvents:
			if matched, ok := want[ev]; ok && !matched {
				want[ev] = true
				remaining--
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for SSE events; got state=%+v", want)
		}
	}
}

func TestProjectProofsEndpointsReadOnlyAndRedactedExport(t *testing.T) {
	dir := t.TempDir()
	store, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{
		Version:    "3.0.0-test",
		AdminToken: "proof-secret",
		Hive:       store,
	})
	defer eng.Close()
	h := eng.Handler()

	// 1. Fail-closed auth on both proof endpoints.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/projects/demo-proofs/proofs"},
		{http.MethodPost, "/api/v1/projects/demo-proofs/proofs/export"},
	} {
		req := httptest.NewRequest(tc.method, "http://127.0.0.1"+tc.path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s unauth = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// 2. Strictly read-only: querying/exporting nonexistent project creates ZERO disk entries.
	reqEmpty := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/projects/never-created/proofs", nil)
	reqEmpty.Header.Set("Authorization", "Bearer proof-secret")
	recEmpty := httptest.NewRecorder()
	h.ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusOK {
		t.Fatalf("GET empty proofs = %d: %s", recEmpty.Code, recEmpty.Body.String())
	}
	reqExpEmpty := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/projects/never-created/proofs/export", strings.NewReader(`{"redact":true}`))
	reqExpEmpty.Header.Set("Content-Type", "application/json")
	reqExpEmpty.Header.Set("Authorization", "Bearer proof-secret")
	recExpEmpty := httptest.NewRecorder()
	h.ServeHTTP(recExpEmpty, reqExpEmpty)
	if recExpEmpty.Code != http.StatusOK {
		t.Fatalf("POST empty export = %d: %s", recExpEmpty.Code, recExpEmpty.Body.String())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("read-only proof endpoints mutated filesystem: got %d entries", len(entries))
	}

	// 3. Invalid/reserved slug returns 400.
	reqBad := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/projects/_global/proofs", nil)
	reqBad.Header.Set("Authorization", "Bearer proof-secret")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("GET _global proofs = %d, want 400", recBad.Code)
	}

	// 4. Seal real Ed25519 cpr1 receipt and verify list + full & redacted offline-verifiable export.
	vault, err := store.OpenProofVault("demo-proofs")
	if err != nil {
		t.Fatalf("OpenProofVault: %v", err)
	}
	if _, err := vault.Append(proof.AppendInput{
		Evidence: proof.EvidenceInput{
			TargetURL:       "https://api.example.com/api/v2/invoices/1002",
			Layer:           "L2_BACKEND",
			Method:          "M1_AUTH",
			HTTPMethod:      "GET",
			StatusCode:      200,
			RequestRaw:      "GET /api/v2/invoices/1002 HTTP/1.1\r\nAuthorization: Bearer SECRET_TOKEN\r\n",
			ResponseBody:    `{"invoice_id":1002,"tenant":"victim-corp","balance":95000}`,
			ResponseHeaders: map[string]string{"Content-Type": "application/json"},
		},
		Verdict: proof.VerdictInput{
			Accepted:          true,
			ResolvedAssetTier: "A2_MED",
			CalibratedLossUSD: 4500,
			ExpectedValueUSD:  4500,
			GoodhartRatio:     1.0,
		},
	}); err != nil {
		t.Fatalf("vault.Append: %v", err)
	}

	reqList := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/projects/demo-proofs/proofs", nil)
	reqList.Header.Set("Authorization", "Bearer proof-secret")
	recList := httptest.NewRecorder()
	h.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("GET demo-proofs/proofs = %d: %s", recList.Code, recList.Body.String())
	}
	var listEnv struct {
		Count    int             `json:"count"`
		Receipts []proof.Receipt `json:"receipts"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &listEnv); err != nil || listEnv.Count != 1 || len(listEnv.Receipts) != 1 {
		t.Fatalf("unexpected proofs list: %+v err=%v", listEnv, err)
	}

	for _, redact := range []bool{false, true} {
		payload := `{"redact":false}`
		if redact {
			payload = `{"redact":true}`
		}
		reqExp := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/projects/demo-proofs/proofs/export", strings.NewReader(payload))
		reqExp.Header.Set("Content-Type", "application/json")
		reqExp.Header.Set("Authorization", "Bearer proof-secret")
		recExp := httptest.NewRecorder()
		h.ServeHTTP(recExp, reqExp)
		if recExp.Code != http.StatusOK {
			t.Fatalf("export redact=%v status = %d: %s", redact, recExp.Code, recExp.Body.String())
		}
		var bundle proof.Bundle
		if err := json.Unmarshal(recExp.Body.Bytes(), &bundle); err != nil {
			t.Fatalf("decode bundle redact=%v: %v", redact, err)
		}
		rep := proof.VerifyBundle(bundle, "")
		if !rep.Verified || rep.ExitCode != proof.ExitValid {
			t.Fatalf("exported bundle redact=%v failed offline VerifyBundle: %+v", redact, rep)
		}
		if redact && strings.Contains(recExp.Body.String(), "SECRET_TOKEN") {
			t.Fatalf("redacted proof export leaked raw request secret")
		}
	}
}

func TestMeshRoutesDisabledAndAttachedCoordinator(t *testing.T) {
	store, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{Version: "3.0.0-test", AdminToken: "admin-tok", Hive: store})
	defer eng.Close()
	h := eng.Handler()

	// Without attached mesh coordinator, /api/v1/mesh/* returns 503 JSON cleanly.
	recOff := httptest.NewRecorder()
	h.ServeHTTP(recOff, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/mesh/status", nil))
	if recOff.Code != http.StatusServiceUnavailable || !strings.Contains(recOff.Body.String(), "MESH_DISABLED") {
		t.Fatalf("mesh disabled expected 503 MESH_DISABLED, got %d %s", recOff.Code, recOff.Body.String())
	}

	// Attach fail-closed Coordinator and verify join + status end-to-end.
	coord := mesh.NewCoordinator(mesh.CoordinatorConfig{
		JoinSecret: "mesh-join-secret",
		Broker:     eng.Broker(),
	})
	eng.AttachMeshCoordinator(coord)

	reqJoin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/join", strings.NewReader(`{"node_id":"worker-eu-1","role":"worker"}`))
	reqJoin.Header.Set("Content-Type", "application/json")
	reqJoin.Header.Set("Authorization", "Bearer mesh-join-secret")
	recJoin := httptest.NewRecorder()
	h.ServeHTTP(recJoin, reqJoin)
	if recJoin.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/mesh/join = %d: %s", recJoin.Code, recJoin.Body.String())
	}
	var joinOut mesh.JoinResponse
	if err := json.Unmarshal(recJoin.Body.Bytes(), &joinOut); err != nil || !strings.HasPrefix(joinOut.NodeToken, "cmn1.worker-eu-1.") {
		t.Fatalf("unexpected join response: %+v err=%v", joinOut, err)
	}

	reqStat := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/mesh/status", nil)
	reqStat.Header.Set("Authorization", "Bearer "+joinOut.NodeToken)
	recStat := httptest.NewRecorder()
	h.ServeHTTP(recStat, reqStat)
	if recStat.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/mesh/status = %d: %s", recStat.Code, recStat.Body.String())
	}

	// Verify automatic hive sync callbacks (board/task + stale epoch 409, proof, graph, restore).
	callRPC := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/rpc", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+joinOut.NodeToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Task add -> claim (epoch 1) -> release (epoch 2) -> reclaim (epoch 3) -> stale epoch 1 rejected with 409 MESH_EPOCH_STALE.
	recAdd := callRPC(`{"op":"board.add","project":"mesh-proj","payload":{"title":"Mesh synced IDOR check","priority":"P0"}}`)
	if recAdd.Code != http.StatusOK {
		t.Fatalf("mesh rpc board.add = %d: %s", recAdd.Code, recAdd.Body.String())
	}
	var addSync mesh.SyncResponse
	_ = json.Unmarshal(recAdd.Body.Bytes(), &addSync)
	var addBoard hive.BoardResult
	_ = json.Unmarshal(addSync.Data, &addBoard)

	recClaim := callRPC(`{"op":"board.claim","project":"mesh-proj","payload":{"task_id":"` + addBoard.Task.ID + `"}}`)
	if recClaim.Code != http.StatusOK {
		t.Fatalf("mesh rpc board.claim = %d: %s", recClaim.Code, recClaim.Body.String())
	}
	var claimSync mesh.SyncResponse
	_ = json.Unmarshal(recClaim.Body.Bytes(), &claimSync)
	if claimSync.FenceEpoch == 0 {
		t.Fatalf("expected non-zero fence_epoch from mesh board.claim: %+v", claimSync)
	}
	_ = callRPC(`{"op":"board.release","project":"mesh-proj","payload":{"task_id":"` + addBoard.Task.ID + `"}}`)
	_ = callRPC(`{"op":"board.claim","project":"mesh-proj","payload":{"task_id":"` + addBoard.Task.ID + `"}}`)

	recStale := callRPC(`{"op":"board.complete","project":"mesh-proj","fence_epoch":1,"payload":{"task_id":"` + addBoard.Task.ID + `"}}`)
	if recStale.Code != http.StatusConflict || !strings.Contains(recStale.Body.String(), "MESH_EPOCH_STALE") {
		t.Fatalf("mesh rpc stale complete expected 409 MESH_EPOCH_STALE, got %d %s", recStale.Code, recStale.Body.String())
	}

	// 2. CR-06: Forged proof.append verdicts and invalid wire_witness are rejected with 400; valid verifiable evidence seals and redacts cleanly.
	recForgedProof := callRPC(`{"op":"proof.append","project":"mesh-proj","payload":{"append":{"evidence":{"target_url":"https://mesh.example/api","layer":"L2_BACKEND","method":"M1_AUTH","http_method":"GET","status_code":200,"request_raw":"GET /api HTTP/1.1\r\n","response_body":"{\"leak\":true}"},"verdict":{"accepted":true,"resolved_asset_tier":"A2_MED","calibrated_loss_usd":5000,"expected_value_usd":5000,"goodhart_ratio":1.0}}}}`)
	if recForgedProof.Code != http.StatusBadRequest || !strings.Contains(recForgedProof.Body.String(), "MESH_FORGED_VERDICT") {
		t.Fatalf("CR-06: forged proof.append expected 400 MESH_FORGED_VERDICT, got %d: %s", recForgedProof.Code, recForgedProof.Body.String())
	}
	recBadWire := callRPC(`{"op":"proof.append","project":"mesh-proj","payload":{"append":{"evidence":{"target_url":"https://mesh.example/api","layer":"L2_BACKEND","method":"M1_KNOWN_SIG","http_method":"GET","status_code":200,"request_raw":"GET /api HTTP/1.1\r\n","response_body":"{\"AccessKeyId\":\"AKIAIOSFODNN7EXAMPLE\",\"SecretAccessKey\":\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"}"},"wire_witness":{"capture_source":"forged_agent","wire_req_sha256":"short"}}}}`)
	if recBadWire.Code != http.StatusBadRequest || !strings.Contains(recBadWire.Body.String(), "MESH_INVALID_WIRE_WITNESS") {
		t.Fatalf("CR-06: invalid wire_witness expected 400 MESH_INVALID_WIRE_WITNESS, got %d: %s", recBadWire.Code, recBadWire.Body.String())
	}
	recProofAppend := callRPC(`{"op":"proof.append","project":"mesh-proj","payload":{"append":{"evidence":{"target_url":"https://mesh.example/api","layer":"L2_BACKEND","method":"M1_KNOWN_SIG","http_method":"GET","status_code":200,"request_raw":"GET /api HTTP/1.1\r\nAuthorization: Bearer TOPSECRET\r\n","response_body":"{\"AccessKeyId\":\"AKIAIOSFODNN7EXAMPLE\",\"SecretAccessKey\":\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"}"},"verdict":{"accepted":true}}}}`)
	if recProofAppend.Code != http.StatusOK {
		t.Fatalf("mesh rpc proof.append = %d: %s", recProofAppend.Code, recProofAppend.Body.String())
	}
	recProofExp := callRPC(`{"op":"proof.export","project":"mesh-proj","payload":{"redact":true}}`)
	if recProofExp.Code != http.StatusOK || strings.Contains(recProofExp.Body.String(), "TOPSECRET") {
		t.Fatalf("mesh rpc proof.export redact failed: code=%d body=%s", recProofExp.Code, recProofExp.Body.String())
	}

	// 3. Graph sync over mesh RPC (after recording a finding).
	if _, err := store.Record(hive.RecordInput{Project: "mesh-proj", Endpoint: "/api/debug", Severity: "high", Summary: "Config disclosure"}); err != nil {
		t.Fatalf("store.Record: %v", err)
	}
	recGraph := callRPC(`{"op":"graph.get","project":"mesh-proj"}`)
	if recGraph.Code != http.StatusOK || !strings.Contains(recGraph.Body.String(), `"snapshot"`) {
		t.Fatalf("mesh rpc graph.get = %d: %s", recGraph.Code, recGraph.Body.String())
	}

	// 4. Restore checkpoint upsert + verify over mesh RPC.
	recCp := callRPC(`{"op":"restore.checkpoint","project":"mesh-proj","payload":{"target_url":"https://mesh.example","session_id":"sess-mesh-1","summary":"pre-crash"}}`)
	if recCp.Code != http.StatusOK {
		t.Fatalf("mesh rpc restore.checkpoint = %d: %s", recCp.Code, recCp.Body.String())
	}
	var cpSync mesh.SyncResponse
	_ = json.Unmarshal(recCp.Body.Bytes(), &cpSync)
	var hook hive.RestoreHook
	_ = json.Unmarshal(cpSync.Data, &hook)

	recVerify := callRPC(`{"op":"restore.verify","project":"mesh-proj","payload":{"restore_token":"` + hook.RestoreToken + `","exploration_id":"` + hook.ExplorationID + `"}}`)
	if recVerify.Code != http.StatusOK {
		t.Fatalf("mesh rpc restore.verify = %d: %s", recVerify.Code, recVerify.Body.String())
	}

	// 5. Caller-overridden OnSyncTask on Coordinator must NOT be clobbered by default fallback.
	customCalled := false
	customCoord := mesh.NewCoordinator(mesh.CoordinatorConfig{
		JoinSecret: "custom-secret",
		Broker:     eng.Broker(),
		OnSyncTask: func(_ context.Context, _ mesh.SyncRequest) (mesh.SyncResponse, error) {
			customCalled = true
			return mesh.SyncResponse{OK: true, Data: json.RawMessage(`{"custom":true}`)}, nil
		},
	})
	eng.AttachMeshCoordinator(customCoord)
	reqCustomJoin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/join", strings.NewReader(`{"node_id":"worker-custom"}`))
	reqCustomJoin.Header.Set("Content-Type", "application/json")
	reqCustomJoin.Header.Set("Authorization", "Bearer custom-secret")
	recCustomJoin := httptest.NewRecorder()
	h.ServeHTTP(recCustomJoin, reqCustomJoin)
	var customJoin mesh.JoinResponse
	_ = json.Unmarshal(recCustomJoin.Body.Bytes(), &customJoin)

	reqCustomRPC := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/rpc", strings.NewReader(`{"op":"board.status","project":"mesh-proj"}`))
	reqCustomRPC.Header.Set("Content-Type", "application/json")
	reqCustomRPC.Header.Set("Authorization", "Bearer "+customJoin.NodeToken)
	recCustomRPC := httptest.NewRecorder()
	h.ServeHTTP(recCustomRPC, reqCustomRPC)
	if recCustomRPC.Code != http.StatusOK || !customCalled {
		t.Fatalf("expected caller-overridden OnSyncTask to run, code=%d called=%v", recCustomRPC.Code, customCalled)
	}
}

func TestProjectGraphEndpointReadOnlyFailClosedAndPopulated(t *testing.T) {
	dir := t.TempDir()
	store, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{Version: "3.0.0-test", AdminToken: "graph-secret", Hive: store})
	defer eng.Close()
	h := eng.Handler()

	// 1. Fail-closed auth check.
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/projects/demo/graph", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("GET graph unauth = %d, want 401", recUnauth.Code)
	}

	// 2. Invalid/reserved slug returns 400.
	reqBad := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/projects/_global/graph", nil)
	reqBad.Header.Set("Authorization", "Bearer graph-secret")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("GET _global graph = %d, want 400", recBad.Code)
	}

	// 3. Missing project returns 404 with zero disk side effects.
	reqMiss := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/projects/never-created/graph", nil)
	reqMiss.Header.Set("Authorization", "Bearer graph-secret")
	recMiss := httptest.NewRecorder()
	h.ServeHTTP(recMiss, reqMiss)
	if recMiss.Code != http.StatusNotFound {
		t.Fatalf("GET nonexistent graph = %d, want 404 (%s)", recMiss.Code, recMiss.Body.String())
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("read-only graph GET created disk entries: len=%d err=%v", len(entries), err)
	}

	// 4. Populate project memory and verify live graph snapshot & summary.
	reqRec := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/projects/record", strings.NewReader(`{"project":"alpha-graph","endpoint":"/api/public/debug-config","severity":"medium","title":"Signing salt disclosure"}`))
	reqRec.Header.Set("Content-Type", "application/json")
	reqRec.Header.Set("Authorization", "Bearer graph-secret")
	recRec := httptest.NewRecorder()
	h.ServeHTTP(recRec, reqRec)
	if recRec.Code != http.StatusOK {
		t.Fatalf("POST record = %d: %s", recRec.Code, recRec.Body.String())
	}

	reqGraph := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/projects/alpha-graph/graph", nil)
	reqGraph.Header.Set("Authorization", "Bearer graph-secret")
	recGraph := httptest.NewRecorder()
	h.ServeHTTP(recGraph, reqGraph)
	if recGraph.Code != http.StatusOK {
		t.Fatalf("GET populated graph = %d: %s", recGraph.Code, recGraph.Body.String())
	}
	var out struct {
		Project  string         `json:"project"`
		Snapshot graph.Snapshot `json:"snapshot"`
		Summary  graph.Summary  `json:"summary"`
	}
	if err := json.Unmarshal(recGraph.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode graph response: %v", err)
	}
	if out.Project != "alpha-graph" || out.Summary.NodeCount == 0 || len(out.Snapshot.Nodes) == 0 {
		t.Fatalf("unexpected graph response: %+v", out)
	}
}

func TestSwarmBoardStaleFenceEpochReturns409MeshEpochStale(t *testing.T) {
	store, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{Version: "3.0.0-test", AdminToken: "epoch-secret", Hive: store})
	defer eng.Close()
	h := eng.Handler()

	postBoard := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer epoch-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	recAdd := postBoard("/api/v1/swarm/board", `{"project":"epoch-proj","action":"add","title":"Check admin payout","priority":"P0"}`)
	if recAdd.Code != http.StatusOK {
		t.Fatalf("add = %d: %s", recAdd.Code, recAdd.Body.String())
	}
	var addOut hive.BoardResult
	_ = json.Unmarshal(recAdd.Body.Bytes(), &addOut)

	recClaim1 := postBoard("/api/v1/swarm/board", `{"project":"epoch-proj","action":"claim","task_id":"`+addOut.Task.ID+`","agent_id":"a1"}`)
	var c1 hive.BoardResult
	_ = json.Unmarshal(recClaim1.Body.Bytes(), &c1)
	if c1.Task.FenceEpoch == 0 {
		t.Fatalf("expected non-zero initial fence_epoch")
	}

	_ = postBoard("/api/v1/swarm/board", `{"project":"epoch-proj","action":"release","task_id":"`+addOut.Task.ID+`","agent_id":"a1"}`)
	_ = postBoard("/api/v1/swarm/board", `{"project":"epoch-proj","action":"claim","task_id":"`+addOut.Task.ID+`","agent_id":"a2"}`)

	for _, path := range []string{"/api/v1/swarm/board", "/api/v1/projects/board"} {
		recStale := postBoard(path, `{"project":"epoch-proj","action":"complete","task_id":"`+addOut.Task.ID+`","agent_id":"a2","fence_epoch":1}`)
		if recStale.Code != http.StatusConflict {
			t.Fatalf("%s stale epoch status = %d, want 409 (%s)", path, recStale.Code, recStale.Body.String())
		}
		var errEnv apperr.HTTPEnvelope
		_ = json.Unmarshal(recStale.Body.Bytes(), &errEnv)
		if errEnv.Code != "MESH_EPOCH_STALE" || !errEnv.Retryable {
			t.Fatalf("%s unexpected stale epoch envelope: %+v", path, errEnv)
		}
	}
}

func TestValidateAutoSealsProofReceiptAndBroadcastsEvent(t *testing.T) {
	dir := t.TempDir()
	store, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{
		Version:    "3.0.0-test",
		AdminToken: "val-secret",
		Hive:       store,
		Broker:     mesh.NewBroker(mesh.BrokerConfig{DisableKeepalive: true}),
	})
	defer eng.Close()
	h := eng.Handler()

	// 1. Validate without project_slug/session_id must NOT create any proof vault directories on disk.
	reqPlain := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/validate", strings.NewReader(`{"target_url":"https://plain.example/api","layer":"L2_BACKEND","method":"M1_AUTH","http_method":"GET","status_code":200,"request_raw":"GET /api HTTP/1.1","response_body":"{\"ok\":true}"}`))
	reqPlain.Header.Set("Content-Type", "application/json")
	reqPlain.Header.Set("Authorization", "Bearer val-secret")
	recPlain := httptest.NewRecorder()
	h.ServeHTTP(recPlain, reqPlain)
	if recPlain.Code != http.StatusOK {
		t.Fatalf("plain validate = %d: %s", recPlain.Code, recPlain.Body.String())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("validate without project_slug unexpectedly created %d dir entries", len(entries))
	}

	// 2. Validate with explicit project_slug auto-seals cpr1 receipt and broadcasts proof_sealed.
	sub := eng.Broker().Subscribe(context.Background(), "swarm", eng.Broker().LatestID())
	defer sub.Close()

	reqSeal := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/validate", strings.NewReader(`{
		"project_slug": "seal-proj",
		"target_url": "https://seal.example/api/v2/invoices/1002",
		"layer": "L2_BACKEND",
		"method": "M1_AUTH",
		"asset_tier": "A2_MED",
		"http_method": "GET",
		"status_code": 200,
		"request_raw": "GET /api/v2/invoices/1002 HTTP/1.1\r\nAuthorization: Bearer tenant-a\r\n",
		"response_body": "{\"invoice_id\":1002,\"tenant\":\"tenant-b\",\"ssn\":\"123-45-6789\",\"balance\":95000}",
		"baseline": {"status_code": 403, "response_body": "{\"error\":\"forbidden\"}"}
	}`))
	reqSeal.Header.Set("Content-Type", "application/json")
	reqSeal.Header.Set("Authorization", "Bearer val-secret")
	recSeal := httptest.NewRecorder()
	h.ServeHTTP(recSeal, reqSeal)
	if recSeal.Code != http.StatusOK {
		t.Fatalf("sealed validate = %d: %s", recSeal.Code, recSeal.Body.String())
	}
	var verdict validator.Verdict
	if err := json.Unmarshal(recSeal.Body.Bytes(), &verdict); err != nil {
		t.Fatalf("decode verdict: %v", err)
	}
	if verdict.Receipt == nil || verdict.Receipt.ReceiptHash == "" {
		t.Fatalf("expected auto-sealed cpr1 Receipt on Verdict, got %+v", verdict)
	}

	// Confirm proof_sealed event was published to Broker.
	sawSealed := false
	for !sawSealed {
		select {
		case ev := <-sub.Events():
			if ev.Type == "proof_sealed" {
				sawSealed = true
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for proof_sealed event on broker")
		}
	}

	// Verify exported bundle passes offline Ed25519 + RFC 6962 Merkle verification.
	reqExp := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/projects/seal-proj/proofs/export", strings.NewReader(`{"redact":false}`))
	reqExp.Header.Set("Content-Type", "application/json")
	reqExp.Header.Set("Authorization", "Bearer val-secret")
	recExp := httptest.NewRecorder()
	h.ServeHTTP(recExp, reqExp)
	if recExp.Code != http.StatusOK {
		t.Fatalf("export seal-proj = %d: %s", recExp.Code, recExp.Body.String())
	}
	var bundle proof.Bundle
	if err := json.Unmarshal(recExp.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("decode exported bundle: %v", err)
	}
	rep := proof.VerifyBundle(bundle, "")
	if !rep.Verified || rep.ExitCode != proof.ExitValid || rep.ReceiptsChecked != 1 {
		t.Fatalf("auto-sealed bundle failed offline verification: %+v", rep)
	}
}

func TestFixBCR04WR06WR07ServerParityAndClosedLoop(t *testing.T) {
	dir := t.TempDir()
	store, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{
		Version:    "3.0.0-test",
		AdminToken: "fixb-secret",
		Hive:       store,
		Broker:     mesh.NewBroker(mesh.BrokerConfig{DisableKeepalive: true}),
	})
	defer eng.Close()
	h := eng.Handler()

	postAuth := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer fixb-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. CR-04 (server): syncMeshRestore zeroes client-supplied Now so crt1 expiry cannot be forged to year 2099.
	coord := mesh.NewCoordinator(mesh.CoordinatorConfig{
		JoinSecret: "cr04-secret",
		Broker:     eng.Broker(),
	})
	eng.AttachMeshCoordinator(coord)
	reqJoin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/join", strings.NewReader(`{"node_id":"cr04-node"}`))
	reqJoin.Header.Set("Content-Type", "application/json")
	reqJoin.Header.Set("Authorization", "Bearer cr04-secret")
	recJoin := httptest.NewRecorder()
	h.ServeHTTP(recJoin, reqJoin)
	var joinOut mesh.JoinResponse
	_ = json.Unmarshal(recJoin.Body.Bytes(), &joinOut)

	reqForge := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/rpc", strings.NewReader(`{
		"op":"restore.checkpoint",
		"project":"cr04-proj",
		"payload":{"target_url":"https://cr04.example","session_id":"s-cr04","Now":"2099-01-01T00:00:00Z","now":"2099-01-01T00:00:00Z"}
	}`))
	reqForge.Header.Set("Content-Type", "application/json")
	reqForge.Header.Set("Authorization", "Bearer "+joinOut.NodeToken)
	recForge := httptest.NewRecorder()
	h.ServeHTTP(recForge, reqForge)
	if recForge.Code != http.StatusOK {
		t.Fatalf("CR-04 restore.checkpoint = %d: %s", recForge.Code, recForge.Body.String())
	}
	var cpSync mesh.SyncResponse
	_ = json.Unmarshal(recForge.Body.Bytes(), &cpSync)
	var hook hive.RestoreHook
	_ = json.Unmarshal(cpSync.Data, &hook)
	expTime, err := time.Parse(time.RFC3339, hook.ExpiresUTC)
	if err != nil {
		t.Fatalf("parse RestoreHook ExpiresUTC %q: %v", hook.ExpiresUTC, err)
	}
	if expTime.After(time.Now().UTC().Add(48 * time.Hour)) {
		t.Fatalf("CR-04 regression: client forged checkpoint expiry to %s", hook.ExpiresUTC)
	}

	// 2. WR-07: /api/v1/plan and /api/v1/launch reject invalid policy_mode with 400 INVALID_POLICY_MODE.
	for _, ep := range []string{"/api/v1/plan", "/api/v1/launch"} {
		recBadMode := postAuth(ep, `{"target_url":"https://parity.example","policy_mode":"typo_mode"}`)
		if recBadMode.Code != http.StatusBadRequest || !strings.Contains(recBadMode.Body.String(), "INVALID_POLICY_MODE") {
			t.Fatalf("WR-07 %s invalid policy_mode expected 400 INVALID_POLICY_MODE, got %d %s", ep, recBadMode.Code, recBadMode.Body.String())
		}
	}

	// 3. WR-07: /api/v1/validate returns 404 SESSION_NOT_FOUND for unknown session_id.
	recMissSess := postAuth("/api/v1/validate", `{"session_id":"copatel-unknown-404","target_url":"https://parity.example/api","layer":"L2_BACKEND","method":"M1_AUTH","http_method":"GET","status_code":200,"request_raw":"GET /api HTTP/1.1","response_body":"{\"ok\":true}"}`)
	if recMissSess.Code != http.StatusNotFound || !strings.Contains(recMissSess.Body.String(), apperr.CodeSessionNotFound) {
		t.Fatalf("WR-07 validate unknown session expected 404 SESSION_NOT_FOUND, got %d %s", recMissSess.Code, recMissSess.Body.String())
	}

	// 4. WR-07: Authenticated /api/v1/launch attaches proof vault; /api/v1/validate with ONLY session_id seals cpr1 & updates bandit.
	recLaunch := postAuth("/api/v1/launch", `{"target_url":"https://parity.example","project":"parity-proj","budget_usd":20,"policy_mode":"thompson_whittle"}`)
	if recLaunch.Code != http.StatusCreated {
		t.Fatalf("WR-07 launch = %d: %s", recLaunch.Code, recLaunch.Body.String())
	}
	var launched bridge.LaunchResult
	_ = json.Unmarshal(recLaunch.Body.Bytes(), &launched)
	sess, ok := eng.registry.Get(launched.SessionID)
	if !ok {
		t.Fatalf("launched session %q missing from registry", launched.SessionID)
	}

	findArm := func(snap bandit.Snapshot, key bandit.ArmKey) (bandit.ArmState, bool) {
		for _, a := range snap.Arms {
			if a.Key == key {
				return a, true
			}
		}
		return bandit.ArmState{}, false
	}

	// Authorize explicitly on L3_INFRA to verify WR-07 layer propagation into Bandit arm routing.
	recAuthL3 := postAuth("/api/v1/sessions/"+launched.SessionID+"/authorize", `{
		"wave": 1, "layer": "L3_INFRA", "method": "M2_CONFIG_ENUM", "asset_tier": "A2_MED",
		"cost_usd": 0.20, "estimated_ev_usd": 2000, "chain_depth": 2, "chain_delta_ev": 1500
	}`)
	if recAuthL3.Code != http.StatusOK {
		t.Fatalf("WR-07 authorize L3_INFRA = %d: %s", recAuthL3.Code, recAuthL3.Body.String())
	}
	snapAfterL3 := sess.BanditSnapshot()
	l3Arm := bandit.ArmKey{Layer: bandit.LayerInfra, Method: bandit.MethodConfigEnum, AssetTier: bandit.TierMed}
	if st, exists := findArm(snapAfterL3, l3Arm); !exists || st.Pulls == 0 {
		t.Fatalf("WR-07 expected L3_INFRA arm pull after explicit layer authorize, got %+v", snapAfterL3.Arms)
	}

	// Unauthenticated POST /api/v1/validate with an active authenticated session_id must fail closed (401),
	// write 0 receipts to the project's proof vault, and leave Bandit posteriors unchanged.
	beforeUnauthSnap := sess.BanditSnapshot()
	l2Arm := bandit.ArmKey{Layer: bandit.LayerBackend, Method: bandit.MethodKnownSig, AssetTier: bandit.TierMed}
	beforeUnauthL2, _ := findArm(beforeUnauthSnap, l2Arm)

	unauthValReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/validate", strings.NewReader(`{
		"session_id": "`+launched.SessionID+`",
		"target_url": "https://parity.example/api/v2/orders/99",
		"layer": "L2_BACKEND", "method": "M1_KNOWN_SIG", "asset_tier": "A2_MED",
		"http_method": "GET", "status_code": 200,
		"request_raw": "GET /api/v2/orders/99 HTTP/1.1\r\nAuthorization: Bearer userA\r\n",
		"response_body": "{\"order_id\":99,\"tenant\":\"userB\",\"ssn\":\"123-45-6789\",\"balance\":95000}",
		"baseline": {"status_code": 403, "response_body": "{\"error\":\"forbidden\"}"}
	}`))
	unauthValReq.Header.Set("Content-Type", "application/json")
	recUnauthVal := httptest.NewRecorder()
	h.ServeHTTP(recUnauthVal, unauthValReq)
	if recUnauthVal.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated validate with active session_id expected 401, got %d (%s)", recUnauthVal.Code, recUnauthVal.Body.String())
	}
	if receipts, rErr := store.ListProofReceipts("parity-proj"); rErr != nil || len(receipts) != 0 {
		t.Fatalf("unauthenticated validate must write 0 proof receipts, got len=%d err=%v", len(receipts), rErr)
	}
	afterUnauthL2, _ := findArm(sess.BanditSnapshot(), l2Arm)
	if afterUnauthL2.Alpha != beforeUnauthL2.Alpha || afterUnauthL2.Beta != beforeUnauthL2.Beta || afterUnauthL2.Pulls != beforeUnauthL2.Pulls {
		t.Fatalf("unauthenticated validate mutated Bandit state: before=%+v after=%+v", beforeUnauthL2, afterUnauthL2)
	}

	// Validate using ONLY session_id (no project_slug) -> must seal cpr1 via launch-attached vault & update Bandit posteriors.
	beforeValSnap := sess.BanditSnapshot()
	beforeL2, _ := findArm(beforeValSnap, l2Arm)

	recVal := postAuth("/api/v1/validate", `{
		"session_id": "`+launched.SessionID+`",
		"target_url": "https://parity.example/api/v2/orders/99",
		"layer": "L2_BACKEND", "method": "M1_KNOWN_SIG", "asset_tier": "A2_MED",
		"http_method": "GET", "status_code": 200,
		"request_raw": "GET /api/v2/orders/99 HTTP/1.1\r\nAuthorization: Bearer userA\r\n",
		"response_body": "{\"order_id\":99,\"tenant\":\"userB\",\"ssn\":\"123-45-6789\",\"balance\":95000}",
		"baseline": {"status_code": 403, "response_body": "{\"error\":\"forbidden\"}"}
	}`)
	if recVal.Code != http.StatusOK {
		t.Fatalf("WR-07 validate with session_id = %d: %s", recVal.Code, recVal.Body.String())
	}
	var verdict validator.Verdict
	_ = json.Unmarshal(recVal.Body.Bytes(), &verdict)
	if !verdict.Accepted || verdict.Receipt == nil || verdict.Receipt.ReceiptHash == "" {
		t.Fatalf("WR-07 expected accepted verdict with auto-sealed cpr1 receipt via session vault, got %+v", verdict)
	}
	afterValSnap := sess.BanditSnapshot()
	afterL2, _ := findArm(afterValSnap, l2Arm)
	if afterL2.Alpha <= beforeL2.Alpha {
		t.Fatalf("WR-07 expected session Bandit Alpha to increase after HTTP validate (before=%v after=%v)", beforeL2.Alpha, afterL2.Alpha)
	}

	// 5. WR-06: HTTP RCI cycle applies BanditPriorNudges to live sessions + GraphEdgeCalibration to project graph + hydrates new sessions.
	for _, body := range []string{
		`{"project":"parity-proj","target_url":"https://parity.example","layer":"L1_WEB","endpoint":"/api/public/debug-config","severity":"medium","summary":"Signing salt leak","verified":true}`,
		`{"project":"parity-proj","target_url":"https://parity.example","layer":"L2_BACKEND","endpoint":"/api/v2/orders/99","severity":"high","summary":"Cross-tenant IDOR","verified":true}`,
		`{"project":"parity-proj","target_url":"https://parity.example","layer":"L2_BACKEND","endpoint":"/api/v1/tokens/exchange","severity":"high","summary":"Token scope escalation","verified":true}`,
	} {
		if rec := postAuth("/api/v1/projects/record", body); rec.Code != http.StatusOK {
			t.Fatalf("seed record = %d: %s", rec.Code, rec.Body.String())
		}
	}
	// Burn 4 zero-yield probes on L1_WEB so RCI detects LOW_YIELD_ARM_WASTE.
	for i := 0; i < 4; i++ {
		_ = postAuth("/api/v1/sessions/"+launched.SessionID+"/authorize", `{"wave":1,"layer":"L1_WEB","method":"M1_KNOWN_SIG","asset_tier":"A1_LOW","cost_usd":0.25,"estimated_ev_usd":500,"endpoint":"/decoy"}`)
	}

	beforeCycleSnap := sess.BanditSnapshot()
	recCycle := postAuth("/api/v1/projects/rci/cycle", `{"action":"cycle","project":"parity-proj","session_id":"`+launched.SessionID+`"}`)
	if recCycle.Code != http.StatusOK {
		t.Fatalf("WR-06 rci cycle = %d: %s", recCycle.Code, recCycle.Body.String())
	}
	var cycleRep rci.CycleReport
	if err := json.Unmarshal(recCycle.Body.Bytes(), &cycleRep); err != nil {
		t.Fatalf("decode cycle report: %v", err)
	}
	if len(cycleRep.Policy.BanditPriorNudges) == 0 {
		t.Fatalf("expected RCI cycle to synthesize BanditPriorNudges, got policy=%+v", cycleRep.Policy)
	}

	afterCycleSnap := sess.BanditSnapshot()
	nudgedKey := cycleRep.Policy.BanditPriorNudges[0].Arm
	beforeNudge, _ := findArm(beforeCycleSnap, nudgedKey)
	afterNudge, _ := findArm(afterCycleSnap, nudgedKey)
	if afterNudge.Alpha == beforeNudge.Alpha && afterNudge.Beta == beforeNudge.Beta {
		t.Fatalf("WR-06 expected live session bandit arm %+v to reflect RCI nudge %+v (before=%+v after=%+v)",
			nudgedKey, cycleRep.Policy.BanditPriorNudges[0], beforeNudge, afterNudge)
	}

	// Verify graph closed-loop calibration helper directly against a policy with edge calibration.
	gBefore, _, err := store.ProjectGraph("parity-proj")
	if err != nil || len(gBefore.Edges) == 0 {
		t.Fatalf("expected project hypergraph with edges before calibration: edges=%d err=%v", len(gBefore.Edges), err)
	}
	edgeType := gBefore.Edges[0].EdgeType
	origWeight := gBefore.Edges[0].Weight
	calTarget := 0.25
	if origWeight < 0.3 {
		calTarget = 0.85
	}
	eng.applyRCIPolicyClosedLoop("parity-proj", rci.HarnessPolicy{
		GraphEdgeCalibration: map[string]float64{edgeType: calTarget},
	})
	gAfter, _, err := store.ProjectGraph("parity-proj")
	if err != nil || gAfter.Edges[0].Weight == origWeight {
		t.Fatalf("WR-06 expected ProjectGraph edge %q weight to update from %v -> %v, got %v (err=%v)", edgeType, origWeight, calTarget, gAfter.Edges[0].Weight, err)
	}

	// Verify a newly launched session for parity-proj auto-hydrates the persisted active RCI BanditPriorNudges.
	recLaunch2 := postAuth("/api/v1/launch", `{"target_url":"https://parity.example","project":"parity-proj","budget_usd":20,"policy_mode":"thompson_whittle"}`)
	if recLaunch2.Code != http.StatusCreated {
		t.Fatalf("WR-06 second launch = %d: %s", recLaunch2.Code, recLaunch2.Body.String())
	}
	var launched2 bridge.LaunchResult
	_ = json.Unmarshal(recLaunch2.Body.Bytes(), &launched2)
	sess2, ok := eng.registry.Get(launched2.SessionID)
	if !ok {
		t.Fatalf("second session missing")
	}
	freshDefault := bandit.NewEngine(bandit.Config{Mode: bandit.PolicyThompsonWhittle, TotalBudgetUSD: 20}).ExportSnapshot()
	freshArm, _ := findArm(freshDefault, nudgedKey)
	sess2Arm, _ := findArm(sess2.BanditSnapshot(), nudgedKey)
	if sess2Arm.Alpha == freshArm.Alpha && sess2Arm.Beta == freshArm.Beta {
		t.Fatalf("WR-06 expected newly launched session to hydrate active RCI BanditPriorNudges on arm %+v", nudgedKey)
	}

	// 6. WR-01 (Fix-C): 3 consecutive warm restores MUST keep nudged Bandit Alpha/Beta strictly invariant (no compounding).
	baseRestoreArm, _ := findArm(sess2.BanditSnapshot(), nudgedKey)
	curToken := launched2.RestoreToken
	curExpID := launched2.ExplorationID
	for round := 1; round <= 3; round++ {
		recRest := postAuth("/api/v1/sessions/restore", `{"exploration_id":"`+curExpID+`","restore_token":"`+curToken+`","project":"parity-proj"}`)
		if recRest.Code != http.StatusOK {
			t.Fatalf("WR-01 warm restore #%d = %d: %s", round, recRest.Code, recRest.Body.String())
		}
		var restOut bridge.LaunchResult
		if err := json.Unmarshal(recRest.Body.Bytes(), &restOut); err != nil {
			t.Fatalf("WR-01 decode restore #%d: %v", round, err)
		}
		rSess, ok := eng.registry.Get(restOut.SessionID)
		if !ok {
			t.Fatalf("WR-01 restored session #%d missing", round)
		}
		rArm, _ := findArm(rSess.BanditSnapshot(), nudgedKey)
		if rArm.Alpha != baseRestoreArm.Alpha || rArm.Beta != baseRestoreArm.Beta {
			t.Fatalf("WR-01 warm restore #%d compounded RCI priors on %+v: want (%.4f, %.4f), got (%.4f, %.4f)",
				round, nudgedKey, baseRestoreArm.Alpha, baseRestoreArm.Beta, rArm.Alpha, rArm.Beta)
		}
		curToken = restOut.RestoreToken
		curExpID = restOut.ExplorationID
	}

	// 7. WR-04 (Fix-C): HTTP POST /api/v1/validate persists updated session Bandit Alpha/Beta into warm checkpoint across restart.
	recW4Launch := postAuth("/api/v1/launch", `{"target_url":"https://wr04.example","project":"wr04-proj","budget_usd":20,"policy_mode":"thompson_whittle"}`)
	if recW4Launch.Code != http.StatusCreated {
		t.Fatalf("WR-04 launch = %d: %s", recW4Launch.Code, recW4Launch.Body.String())
	}
	var w4Launch bridge.LaunchResult
	_ = json.Unmarshal(recW4Launch.Body.Bytes(), &w4Launch)
	w4Sess, ok := eng.registry.Get(w4Launch.SessionID)
	if !ok {
		t.Fatalf("WR-04 session missing")
	}
	w4ArmKey := bandit.ArmKey{Layer: bandit.LayerBackend, Method: bandit.MethodKnownSig, AssetTier: bandit.TierMed}
	w4Before, _ := findArm(w4Sess.BanditSnapshot(), w4ArmKey)

	recW4Val := postAuth("/api/v1/validate", `{
		"session_id": "`+w4Launch.SessionID+`",
		"target_url": "https://other-host.example/api/v2/invoices/77",
		"layer": "L2_BACKEND", "method": "M1_KNOWN_SIG", "asset_tier": "A2_MED",
		"http_method": "GET", "status_code": 200,
		"request_raw": "GET /api/v2/invoices/77 HTTP/1.1\r\nAuthorization: Bearer userA\r\n",
		"response_body": "{\"invoice_id\":77,\"tenant\":\"userB\",\"ssn\":\"123-45-6789\",\"balance\":85000}",
		"baseline": {"status_code": 403, "response_body": "{\"error\":\"forbidden\"}"}
	}`)
	if recW4Val.Code != http.StatusOK {
		t.Fatalf("WR-04 validate = %d: %s", recW4Val.Code, recW4Val.Body.String())
	}
	w4AfterVal, _ := findArm(w4Sess.BanditSnapshot(), w4ArmKey)
	if w4AfterVal.Alpha <= w4Before.Alpha {
		t.Fatalf("WR-04 expected live session Alpha to rise after validate: before=%v after=%v", w4Before.Alpha, w4AfterVal.Alpha)
	}

	// Restore into a fresh Engine backed by the same Hive dir (simulating crash/restart) and assert persisted Bandit Alpha survived!
	storeRestart, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("WR-04 NewStore restart: %v", err)
	}
	engRestart := NewWithOptions(Options{Version: "3.0.0-test", AdminToken: "fixb-secret", Hive: storeRestart})
	defer engRestart.Close()
	reqW4Rest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/sessions/restore", strings.NewReader(`{"exploration_id":"`+w4Launch.ExplorationID+`","restore_token":"`+w4Launch.RestoreToken+`","project":"wr04-proj"}`))
	reqW4Rest.Header.Set("Content-Type", "application/json")
	reqW4Rest.Header.Set("Authorization", "Bearer fixb-secret")
	recW4Rest := httptest.NewRecorder()
	engRestart.Handler().ServeHTTP(recW4Rest, reqW4Rest)
	if recW4Rest.Code != http.StatusOK {
		t.Fatalf("WR-04 restore after crash = %d: %s", recW4Rest.Code, recW4Rest.Body.String())
	}
	var w4RestOut bridge.LaunchResult
	_ = json.Unmarshal(recW4Rest.Body.Bytes(), &w4RestOut)
	w4RestSess, ok := engRestart.registry.Get(w4RestOut.SessionID)
	if !ok {
		t.Fatalf("WR-04 restored session missing in restarted Engine")
	}
	w4RestArm, _ := findArm(w4RestSess.BanditSnapshot(), w4ArmKey)
	if w4RestArm.Alpha != w4AfterVal.Alpha || w4RestArm.Beta != w4AfterVal.Beta {
		t.Fatalf("WR-04 HTTP /api/v1/validate failed to persist updated Bandit posteriors into checkpoint: want (%.4f, %.4f), got (%.4f, %.4f)",
			w4AfterVal.Alpha, w4AfterVal.Beta, w4RestArm.Alpha, w4RestArm.Beta)
	}
}

func TestV4SwarmConfigRoleModelsAndStopCockHTTP(t *testing.T) {
	dir := t.TempDir()
	store, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{Version: "4.0.0-test", AdminToken: "v4-admin", Hive: store})
	defer eng.Close()
	h := eng.Handler()

	// 1. Fail-closed auth & query-token rejection on GET /api/v1/swarm/config.
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/config", nil))
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/swarm/config unauth = %d, want 401", recNoAuth.Code)
	}
	recQueryTok := httptest.NewRecorder()
	reqQT := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/config?token=v4-admin", nil)
	reqQT.Header.Set("Authorization", "Bearer v4-admin")
	h.ServeHTTP(recQueryTok, reqQT)
	if recQueryTok.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/swarm/config ?token= = %d, want 401", recQueryTok.Code)
	}

	// 2. Authenticated GET is strictly read-only (zero _global/ creation on disk).
	reqGet := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/swarm/config", nil)
	reqGet.Header.Set("Authorization", "Bearer v4-admin")
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/swarm/config = %d: %s", recGet.Code, recGet.Body.String())
	}
	if _, statErr := os.Stat(filepath.Join(dir, "_global")); !os.IsNotExist(statErr) {
		t.Fatalf("GET /api/v1/swarm/config must not create _global/ directory on disk")
	}

	// 3. PUT validates bad keys/negative caps (400) and persists valid RoleModels + ProviderHourlyCaps.
	putConfig := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "http://127.0.0.1/api/v1/swarm/config", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer v4-admin")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := putConfig(`{"provider_hourly_caps":{"anthropic":-5}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("negative cap expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := putConfig(`{"role_models":{"unknown_role":"gpt-4o"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown role expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	recPut := putConfig(`{"role_models":{"scout":"gemini-2.5-flash","alchemist":"claude-sonnet-4","default":"gpt-4o-mini"},"provider_hourly_caps":{"anthropic":1.0,"global":2.0},"emergency_stop":false}`)
	if recPut.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/swarm/config = %d: %s", recPut.Code, recPut.Body.String())
	}

	// 4. WR-03: Unauthenticated POST /api/v1/plan MUST NOT leak stored RoleModels; authenticated plan merges without clobbering caller overrides.
	reqPlanUnauth := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/plan", strings.NewReader(`{"target_url":"https://cfg.example","budget_usd":12,"role_models":{"scout":"custom-scout"}}`))
	reqPlanUnauth.Header.Set("Content-Type", "application/json")
	recPlanUnauth := httptest.NewRecorder()
	h.ServeHTTP(recPlanUnauth, reqPlanUnauth)
	if recPlanUnauth.Code != http.StatusOK {
		t.Fatalf("unauth POST /api/v1/plan = %d: %s", recPlanUnauth.Code, recPlanUnauth.Body.String())
	}
	var planUnauthEnv struct {
		Plan planner.SwarmPlan `json:"plan"`
	}
	_ = json.Unmarshal(recPlanUnauth.Body.Bytes(), &planUnauthEnv)
	if planUnauthEnv.Plan.RoleModels["alchemist"] != "" {
		t.Fatalf("WR-03: unauthenticated POST /api/v1/plan leaked stored role_models: %+v", planUnauthEnv.Plan.RoleModels)
	}

	reqPlan := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/plan", strings.NewReader(`{"target_url":"https://cfg.example","budget_usd":12,"role_models":{"scout":"custom-scout"}}`))
	reqPlan.Header.Set("Content-Type", "application/json")
	reqPlan.Header.Set("Authorization", "Bearer v4-admin")
	recPlan := httptest.NewRecorder()
	h.ServeHTTP(recPlan, reqPlan)
	if recPlan.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/plan = %d: %s", recPlan.Code, recPlan.Body.String())
	}
	var planEnv struct {
		Plan planner.SwarmPlan `json:"plan"`
	}
	_ = json.Unmarshal(recPlan.Body.Bytes(), &planEnv)
	if planEnv.Plan.RoleModels["scout"] != "custom-scout" || planEnv.Plan.RoleModels["alchemist"] != "claude-sonnet-4" {
		t.Fatalf("expected merged role_models on authenticated plan, got %+v", planEnv.Plan.RoleModels)
	}

	// 5. CR-03: Unauthenticated /authorize MUST fail closed (401) when hourly caps are active AND never create _global/provider_budget.json.
	reqLaunch := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/launch", strings.NewReader(`{"target_url":"https://cfg.example","project":"cfg-proj","budget_usd":20,"provider":"anthropic"}`))
	reqLaunch.Header.Set("Content-Type", "application/json")
	reqLaunch.Header.Set("Authorization", "Bearer v4-admin")
	recLaunch := httptest.NewRecorder()
	h.ServeHTTP(recLaunch, reqLaunch)
	if recLaunch.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/launch = %d: %s", recLaunch.Code, recLaunch.Body.String())
	}
	var launched bridge.LaunchResult
	_ = json.Unmarshal(recLaunch.Body.Bytes(), &launched)

	reqUnauthAuth := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/sessions/"+launched.SessionID+"/authorize",
		strings.NewReader(`{"wave":1,"method":"M1_KNOWN_SIG","provider":"anthropic","cost_usd":0.95,"estimated_ev_usd":5000}`))
	reqUnauthAuth.Header.Set("Content-Type", "application/json")
	recUnauthAuth := httptest.NewRecorder()
	h.ServeHTTP(recUnauthAuth, reqUnauthAuth)
	if recUnauthAuth.Code != http.StatusUnauthorized {
		t.Fatalf("CR-03: unauthenticated /authorize while hourly caps active expected 401, got %d %s", recUnauthAuth.Code, recUnauthAuth.Body.String())
	}
	if _, statErr := os.Stat(filepath.Join(dir, "_global", "provider_budget.json")); !os.IsNotExist(statErr) {
		t.Fatalf("unauthenticated /authorize must not create _global/provider_budget.json on disk")
	}

	// 6. Authenticated authorize enforces 429 PROVIDER_HOURLY_BUDGET_EXCEEDED + Retry-After header, and 100% cap blocks new /launch (CR-03).
	authProbe := func(cost string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/sessions/"+launched.SessionID+"/authorize",
			strings.NewReader(`{"wave":1,"method":"M1_KNOWN_SIG","provider":"anthropic","cost_usd":`+cost+`,"estimated_ev_usd":5000}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer v4-admin")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec1 := authProbe("0.60"); rec1.Code != http.StatusOK {
		t.Fatalf("first probe under $1/hr cap expected 200, got %d %s", rec1.Code, rec1.Body.String())
	}
	rec429 := authProbe("0.60")
	if rec429.Code != http.StatusTooManyRequests || !strings.Contains(rec429.Body.String(), codeProviderHourlyBudgetExceeded) || rec429.Header().Get("Retry-After") == "" {
		t.Fatalf("second probe exceeding $1/hr cap expected 429 + Retry-After, got %d hdr=%q body=%s", rec429.Code, rec429.Header().Get("Retry-After"), rec429.Body.String())
	}
	if recExact := authProbe("0.40"); recExact.Code != http.StatusOK {
		t.Fatalf("probe reaching exact $1.00/hr cap expected 200, got %d %s", recExact.Code, recExact.Body.String())
	}
	reqLaunchCap := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/launch", strings.NewReader(`{"target_url":"https://cfg.example","budget_usd":12,"provider":"anthropic"}`))
	reqLaunchCap.Header.Set("Content-Type", "application/json")
	reqLaunchCap.Header.Set("Authorization", "Bearer v4-admin")
	recLaunchCap := httptest.NewRecorder()
	h.ServeHTTP(recLaunchCap, reqLaunchCap)
	if recLaunchCap.Code != http.StatusTooManyRequests || !strings.Contains(recLaunchCap.Body.String(), codeProviderHourlyBudgetExceeded) {
		t.Fatalf("CR-03: launch at 100%% provider cap expected 429 PROVIDER_HOURLY_BUDGET_EXCEEDED, got %d %s", recLaunchCap.Code, recLaunchCap.Body.String())
	}

	// 7. Emergency stop toggle preserves existing RoleModels & ProviderHourlyCaps (WR-04) and blocks both /authorize and /launch with 503.
	if recES := putConfig(`{"emergency_stop":true}`); recES.Code != http.StatusOK || !strings.Contains(recES.Body.String(), `"claude-sonnet-4"`) || !strings.Contains(recES.Body.String(), `"anthropic":1`) {
		t.Fatalf("WR-04: PUT emergency_stop=true must preserve role_models and caps, got %d: %s", recES.Code, recES.Body.String())
	}
	if rec503Auth := authProbe("0.01"); rec503Auth.Code != http.StatusServiceUnavailable || !strings.Contains(rec503Auth.Body.String(), codeEmergencyStopActive) {
		t.Fatalf("authorize under E-STOP expected 503 EMERGENCY_STOP_ACTIVE, got %d %s", rec503Auth.Code, rec503Auth.Body.String())
	}
	reqLaunchES := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/launch", strings.NewReader(`{"target_url":"https://cfg.example","budget_usd":12}`))
	reqLaunchES.Header.Set("Content-Type", "application/json")
	reqLaunchES.Header.Set("Authorization", "Bearer v4-admin")
	recLaunchES := httptest.NewRecorder()
	h.ServeHTTP(recLaunchES, reqLaunchES)
	if recLaunchES.Code != http.StatusServiceUnavailable || !strings.Contains(recLaunchES.Body.String(), codeEmergencyStopActive) {
		t.Fatalf("launch under E-STOP expected 503 EMERGENCY_STOP_ACTIVE, got %d %s", recLaunchES.Code, recLaunchES.Body.String())
	}
}

func TestV4ProjectTimelineAndTaskBodyResumeHTTP(t *testing.T) {
	dir := t.TempDir()
	store, err := hive.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{Version: "4.0.0-test", AdminToken: "tl-secret", Hive: store})
	defer eng.Close()
	h := eng.Handler()

	// 1. Missing project timeline returns 404 without creating directories on disk.
	reqMiss := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/projects/ghost-proj/timeline", nil)
	reqMiss.Header.Set("Authorization", "Bearer tl-secret")
	recMiss := httptest.NewRecorder()
	h.ServeHTTP(recMiss, reqMiss)
	if recMiss.Code != http.StatusNotFound {
		t.Fatalf("missing timeline expected 404, got %d %s", recMiss.Code, recMiss.Body.String())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("timeline GET must be strictly read-only, found %d entries", len(entries))
	}

	// 2. Task-Body Resume lifecycle over HTTP: add -> claim -> checkpoint -> reclaim -> /api/v1/sessions/restore?task_id.
	postBoard := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/swarm/board", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer tl-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	recAdd := postBoard(`{"action":"add","project":"tl-proj","title":"Chain #30 payout BOLA","priority":"P0","role":"alchemist"}`)
	if recAdd.Code != http.StatusOK {
		t.Fatalf("board add = %d: %s", recAdd.Code, recAdd.Body.String())
	}
	var addOut hive.BoardResult
	_ = json.Unmarshal(recAdd.Body.Bytes(), &addOut)
	taskID := addOut.Task.ID

	if recClaim := postBoard(`{"action":"claim","project":"tl-proj","task_id":"` + taskID + `","agent_id":"worker-1"}`); recClaim.Code != http.StatusOK {
		t.Fatalf("board claim = %d: %s", recClaim.Code, recClaim.Body.String())
	}
	recCP := postBoard(`{"action":"checkpoint","project":"tl-proj","task_id":"` + taskID + `","agent_id":"worker-1","resume_body":{"facts":["found /api/v2/invoices BOLA"],"leads":["/api/internal/payouts"],"last_step":"token exchange verified","last_endpoint":"/api/v1/tokens/exchange"}}`)
	if recCP.Code != http.StatusOK {
		t.Fatalf("board checkpoint = %d: %s", recCP.Code, recCP.Body.String())
	}
	if recRel := postBoard(`{"action":"release","project":"tl-proj","task_id":"` + taskID + `","agent_id":"worker-1"}`); recRel.Code != http.StatusOK {
		t.Fatalf("board release = %d: %s", recRel.Code, recRel.Body.String())
	}
	recReclaim := postBoard(`{"action":"reclaim","project":"tl-proj","task_id":"` + taskID + `","agent_id":"worker-2"}`)
	if recReclaim.Code != http.StatusOK || !strings.Contains(recReclaim.Body.String(), "token exchange verified") {
		t.Fatalf("board reclaim must preserve resume_body, got %d: %s", recReclaim.Code, recReclaim.Body.String())
	}

	reqRestTask := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/sessions/restore", strings.NewReader(`{"project":"tl-proj","task_id":"`+taskID+`"}`))
	reqRestTask.Header.Set("Content-Type", "application/json")
	reqRestTask.Header.Set("Authorization", "Bearer tl-secret")
	recRestTask := httptest.NewRecorder()
	h.ServeHTTP(recRestTask, reqRestTask)
	if recRestTask.Code != http.StatusOK || !strings.Contains(recRestTask.Body.String(), "found /api/v2/invoices BOLA") {
		t.Fatalf("POST /api/v1/sessions/restore by task_id = %d: %s", recRestTask.Code, recRestTask.Body.String())
	}

	// 3. Seal a cpr1 receipt + verify GET /api/v1/projects/tl-proj/timeline returns chronological events + Merkle root.
	reqVal := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/validate", strings.NewReader(`{
		"project":"tl-proj","target_url":"https://tl.example/api/v2/invoices/1002",
		"layer":"L2_BACKEND","method":"M1_KNOWN_SIG","asset_tier":"A2_MED",
		"http_method":"GET","status_code":200,
		"request_raw":"GET /api/v2/invoices/1002 HTTP/1.1\r\nAuthorization: Bearer userA\r\n",
		"response_body":"{\"invoice_id\":1002,\"tenant\":\"userB\",\"balance\":45000}",
		"baseline":{"status_code":403,"response_body":"{\"error\":\"forbidden\"}"}
	}`))
	reqVal.Header.Set("Content-Type", "application/json")
	reqVal.Header.Set("Authorization", "Bearer tl-secret")
	recVal := httptest.NewRecorder()
	h.ServeHTTP(recVal, reqVal)
	if recVal.Code != http.StatusOK {
		t.Fatalf("validate = %d: %s", recVal.Code, recVal.Body.String())
	}

	reqTL := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/projects/tl-proj/timeline", nil)
	reqTL.Header.Set("Authorization", "Bearer tl-secret")
	recTL := httptest.NewRecorder()
	h.ServeHTTP(recTL, reqTL)
	if recTL.Code != http.StatusOK {
		t.Fatalf("GET timeline = %d: %s", recTL.Code, recTL.Body.String())
	}
	var tl ProjectTimeline
	if err := json.Unmarshal(recTL.Body.Bytes(), &tl); err != nil {
		t.Fatalf("decode timeline: %v", err)
	}
	if tl.Count < 2 || tl.ChainMerkleRoot == "" || tl.TotalEVUSD <= 0 {
		t.Fatalf("unexpected populated timeline: %+v", tl)
	}
}

func TestV4Mesh9DomainsCRDTRevocationAndWitness(t *testing.T) {
	store, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	eng := NewWithOptions(Options{Version: "4.0.0-test", AdminToken: "m4-admin", Hive: store})
	defer eng.Close()
	coord := mesh.NewCoordinator(mesh.CoordinatorConfig{
		JoinSecret: "m4-join-secret",
		Broker:     eng.Broker(),
	})
	eng.AttachMeshCoordinator(coord)
	h := eng.Handler()

	// Join worker via coordinator.
	reqJoin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/join", strings.NewReader(`{"node_id":"worker-v4","role":"worker"}`))
	reqJoin.Header.Set("Content-Type", "application/json")
	reqJoin.Header.Set("Authorization", "Bearer m4-join-secret")
	recJoin := httptest.NewRecorder()
	h.ServeHTTP(recJoin, reqJoin)
	if recJoin.Code != http.StatusOK {
		t.Fatalf("mesh join = %d: %s", recJoin.Code, recJoin.Body.String())
	}
	var joinOut mesh.JoinResponse
	_ = json.Unmarshal(recJoin.Body.Bytes(), &joinOut)

	callRPC := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/rpc", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+joinOut.NodeToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. memory.record + memory.finish + brainstorm.op + rci.cycle + lesson.op.
	if rec := callRPC(`{"op":"memory.record","project":"m4-proj","payload":{"target_url":"https://m4.example","endpoint":"/api/admin","severity":"high","summary":"Auth bypass"}}`); rec.Code != http.StatusOK {
		t.Fatalf("memory.record = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := callRPC(`{"op":"memory.finish","project":"m4-proj","payload":{"target_url":"https://m4.example"}}`); rec.Code != http.StatusOK {
		t.Fatalf("memory.finish = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := callRPC(`{"op":"brainstorm.op","project":"m4-proj","payload":{"action":"open","topic":"Escalate /api/admin"}}`); rec.Code != http.StatusOK {
		t.Fatalf("brainstorm.op = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := callRPC(`{"op":"rci.cycle","project":"m4-proj","payload":{"action":"cycle","target_url":"https://m4.example"}}`); rec.Code != http.StatusOK {
		t.Fatalf("rci.cycle = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := callRPC(`{"op":"lesson.op","payload":{"action":"record","tool":"copatel_validate","mistake":"forgot baseline","correct_usage":"include baseline 403"}}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"lesson"`) {
		t.Fatalf("lesson.op record = %d: %s", rec.Code, rec.Body.String())
	}

	// 2. crdt.merge idempotent convergence.
	crdtBody := `{"op":"crdt.merge","project":"m4-proj","payload":{"project":"m4-proj","tasks":{"T-1":{"id":"T-1","status":"done","fence_epoch":2,"updated_unix_ns":100,"node_id":"worker-v4"}}}}`
	recC1 := callRPC(crdtBody)
	if recC1.Code != http.StatusOK || !strings.Contains(recC1.Body.String(), `"changed":true`) {
		t.Fatalf("crdt.merge #1 = %d: %s", recC1.Code, recC1.Body.String())
	}
	recC2 := callRPC(crdtBody)
	if recC2.Code != http.StatusOK || !strings.Contains(recC2.Body.String(), `"changed":false`) {
		t.Fatalf("crdt.merge #2 repeat = %d: %s", recC2.Code, recC2.Body.String())
	}

	// 3. POST /api/v1/mesh/witness co-signs a real sealed cpr1 receipt and passes offline proof.VerifyReceiptWitness.
	vault, err := store.OpenProofVault("m4-proj")
	if err != nil {
		t.Fatalf("OpenProofVault: %v", err)
	}
	recSealed, err := vault.Append(proof.AppendInput{
		Evidence: proof.EvidenceInput{TargetURL: "https://m4.example/api/admin", Layer: "L2_BACKEND", Method: "M1_KNOWN_SIG", HTTPMethod: "GET", StatusCode: 200, RequestRaw: "GET /api/admin HTTP/1.1\r\n", ResponseBody: `{"ok":true}`},
		Verdict:  proof.VerdictInput{Accepted: true, ResolvedAssetTier: "A3_CRITICAL", CalibratedLossUSD: 15000, ExpectedValueUSD: 15000, GoodhartRatio: 1.0},
	})
	if err != nil {
		t.Fatalf("vault.Append: %v", err)
	}
	rawRec, _ := json.Marshal(recSealed)
	reqWit := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/witness", bytes.NewReader(rawRec))
	reqWit.Header.Set("Content-Type", "application/json")
	reqWit.Header.Set("Authorization", "Bearer "+joinOut.NodeToken)
	recWit := httptest.NewRecorder()
	h.ServeHTTP(recWit, reqWit)
	if recWit.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/mesh/witness = %d: %s", recWit.Code, recWit.Body.String())
	}
	var witOut mesh.WitnessSignResponse
	_ = json.Unmarshal(recWit.Body.Bytes(), &witOut)
	var att proof.WitnessAttestation
	if err := json.Unmarshal(witOut.Signature, &att); err != nil || !proof.VerifyReceiptWitness(recSealed, att) {
		t.Fatalf("offline VerifyReceiptWitness failed: err=%v att=%+v", err, att)
	}

	// 4. POST /api/v1/mesh/revoke immediately blocks active node token with 401 MESH_NODE_REVOKED.
	reqRev := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/mesh/revoke", strings.NewReader(`{"node_id":"worker-v4","reason":"rotated"}`))
	reqRev.Header.Set("Content-Type", "application/json")
	reqRev.Header.Set("Authorization", "Bearer m4-join-secret")
	recRev := httptest.NewRecorder()
	h.ServeHTTP(recRev, reqRev)
	if recRev.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/mesh/revoke = %d: %s", recRev.Code, recRev.Body.String())
	}
	if recAfter := callRPC(crdtBody); recAfter.Code != http.StatusUnauthorized || !strings.Contains(recAfter.Body.String(), "MESH_NODE_REVOKED") {
		t.Fatalf("revoked node RPC expected 401 MESH_NODE_REVOKED, got %d: %s", recAfter.Code, recAfter.Body.String())
	}
}

func TestV4SwarmCinemaStrictCSPAndControlsAsset(t *testing.T) {
	eng := NewWithOptions(Options{Version: "4.0.0-test", AdminToken: "csp-tok"})
	defer eng.Close()
	h := eng.Handler()

	recHTML := httptest.NewRecorder()
	h.ServeHTTP(recHTML, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/swarm", nil))
	if recHTML.Code != http.StatusOK {
		t.Fatalf("GET /swarm = %d", recHTML.Code)
	}
	csp := recHTML.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline' ; script") {
		t.Fatalf("unexpected /swarm CSP: %q", csp)
	}
	htmlBody := recHTML.Body.String()
	for _, want := range []string{"btn-emergency-stop", "role-scout", "provider-gauges", "replay-scrubber", "inspector-drawer", "sparkline-canvas", "/swarm/assets/swarm-controls.js"} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("/swarm HTML missing %q", want)
		}
	}

	for _, asset := range []string{"swarm.css", "swarm-colony.js", "swarm-graph.js", "swarm-controls.js", "swarm-export.js"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/swarm/assets/"+asset, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /swarm/assets/%s = %d", asset, rec.Code)
		}
		body := rec.Body.String()
		for _, banned := range []string{"innerHTML", "eval(", "|| 1420"} {
			if strings.Contains(body, banned) {
				t.Fatalf("asset %s contains forbidden pattern %q", asset, banned)
			}
		}
		if asset == "swarm-export.js" {
			for _, want := range []string{"envelope.payload", "if (!replayActive())", "sameProject"} {
				if !strings.Contains(body, want) {
					t.Fatalf("CR-08/IN-02: swarm-export.js missing %q", want)
				}
			}
		}
		if asset == "swarm-controls.js" {
			for _, want := range []string{"emergency_stop: estop", "savedRoles", "hasValidWireWitness"} {
				if !strings.Contains(body, want) {
					t.Fatalf("WR-04/WR-09: swarm-controls.js missing %q", want)
				}
			}
		}
		if asset == "swarm-colony.js" && !strings.Contains(body, "isValidProxyWireWitness") {
			t.Fatalf("WR-09: swarm-colony.js missing isValidProxyWireWitness")
		}
	}
}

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
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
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
	srv := &http.Server{Handler: h, WriteTimeout: 250 * time.Millisecond}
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
}

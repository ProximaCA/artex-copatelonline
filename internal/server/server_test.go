package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/telemetry"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func TestServerUIPlanMCPTelemetryAndAdminAuth(t *testing.T) {
	tr, _ := telemetry.New("")
	eng := NewWithOptions(Options{
		Version:    "v2.2.2",
		AdminToken: "secret-admin-key",
		Bridge:     bridge.NewClient("", ""),
		Telemetry:  tr,
		Registry:   validator.NewRegistry(),
	})
	ts := httptest.NewServer(eng.Handler())
	defer ts.Close()

	// 1. UI root, /llms.txt, /skill.md, /t/ping, and /t/badge.svg.
	for _, path := range []string{"/", "/llms.txt", "/AGENTS.md", "/skill.md", "/t/ping?agent=claude-code&ref=test", "/t/badge.svg"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: status=%v err=%v", path, resp, err)
		}
		_ = resp.Body.Close()
	}
	notFoundResp, err := http.Get(ts.URL + "/nonexistent-path")
	if err != nil || notFoundResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown route via GET /{$}, got %v", notFoundResp)
	}
	_ = notFoundResp.Body.Close()

	// 2. /stats serves the static HTML shell on browser navigation even when AdminToken is set,
	// while /api/v1/stats enforces Authorization: Bearer strictly (rejecting ?key= and ambient cookies).
	statsShell, err := http.Get(ts.URL + "/stats")
	if err != nil || statsShell.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 static HTML shell on GET /stats with AdminToken set, got %v (err=%v)", statsShell, err)
	}
	statsHTMLBytes, _ := io.ReadAll(statsShell.Body)
	_ = statsShell.Body.Close()
	statsHTML := string(statsHTMLBytes)
	if !strings.Contains(statsShell.Header.Get("Content-Type"), "text/html") || !strings.Contains(statsHTML, "hashchange") || !strings.Contains(statsHTML, "authNotice") {
		t.Fatalf("expected /stats HTML shell with hashchange + authNotice support, got Content-Type=%q", statsShell.Header.Get("Content-Type"))
	}

	unauth, err := http.Get(ts.URL + "/api/v1/stats")
	if err != nil || unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /api/v1/stats without token, got %v", unauth)
	}
	_ = unauth.Body.Close()

	queryLeak, err := http.Get(ts.URL + "/api/v1/stats?key=secret-admin-key")
	if err != nil || queryLeak.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when passing admin token via ?key= query string, got %v", queryLeak)
	}
	_ = queryLeak.Body.Close()

	cookieReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/stats", nil)
	cookieReq.AddCookie(&http.Cookie{Name: "copatel_admin", Value: "secret-admin-key"})
	cookieResp, err := http.DefaultClient.Do(cookieReq)
	if err != nil || cookieResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when passing ambient copatel_admin cookie without Authorization: Bearer, got %v", cookieResp)
	}
	_ = cookieResp.Body.Close()

	statsReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/stats", nil)
	statsReq.Header.Set("Authorization", "Bearer secret-admin-key")
	authStats, err := http.DefaultClient.Do(statsReq)
	if err != nil || authStats.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/stats with Authorization: Bearer, got %v", authStats)
	}
	var snap telemetry.Summary
	_ = json.NewDecoder(authStats.Body).Decode(&snap)
	_ = authStats.Body.Close()
	if snap.TotalEvents < 4 || snap.UniqueAgentsTotal < 1 {
		t.Fatalf("expected Day-1 events recorded, got %+v", snap)
	}

	// 3. Session started via Streamable HTTP /mcp is inspectable via GET /api/v1/sessions/{id}.
	mcpStart := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"copatel_session_start","arguments":{"target_url":"https://corp.example.com","budget_usd":1000,"max_workers":12}}}`
	mResp, err := http.Post(ts.URL+"/mcp", "application/json", strings.NewReader(mcpStart))
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /mcp failed: %v", err)
	}
	var mcpData struct {
		Result struct {
			Structured struct {
				SessionID string `json:"session_id"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	_ = json.NewDecoder(mResp.Body).Decode(&mcpData)
	_ = mResp.Body.Close()
	sessID := mcpData.Result.Structured.SessionID
	if !strings.HasPrefix(sessID, "copatel-") {
		t.Fatalf("unexpected MCP session id %q", sessID)
	}

	// Authorize Wave-1 probe via REST and inspect status via GET /api/v1/sessions/{id}.
	authReq := []byte(`{"wave":1,"method":"M1_KNOWN_SIG","asset_tier":"A2_MED","cost_usd":0.5,"estimated_ev_usd":5000,"tokens":600,"made_progress":true}`)
	aResp, err := http.Post(ts.URL+"/api/v1/sessions/"+sessID+"/authorize", "application/json", bytes.NewReader(authReq))
	if err != nil || aResp.StatusCode != http.StatusOK {
		t.Fatalf("POST authorize failed: %v", err)
	}
	_ = aResp.Body.Close()

	stResp, err := http.Get(ts.URL + "/api/v1/sessions/" + sessID)
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("GET session status failed: %v", err)
	}
	var sessSnap validator.SessionSnapshot
	_ = json.NewDecoder(stResp.Body).Decode(&sessSnap)
	_ = stResp.Body.Close()
	if sessSnap.Wave1SpentUSD != 0.5 || sessSnap.ProjectSlug != "" {
		t.Fatalf("expected Wave1SpentUSD=0.5 and unauthenticated ProjectSlug scrubbed, got %+v", sessSnap)
	}
	unauthMCPStatus := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"copatel_session_status","arguments":{"session_id":"` + sessID + `"}}}`
	mStResp, err := http.Post(ts.URL+"/mcp", "application/json", strings.NewReader(unauthMCPStatus))
	if err != nil || mStResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /mcp session_status failed: %v", err)
	}
	mStBytes, _ := io.ReadAll(mStResp.Body)
	_ = mStResp.Body.Close()
	if strings.Contains(string(mStBytes), `"project_slug"`) {
		t.Fatalf("expected unauthenticated HTTP MCP copatel_session_status to scrub project_slug, got %s", string(mStBytes))
	}

	// 4. Negative budget on /api/v1/plan returns 400 Bad Request.
	negResp, err := http.Post(ts.URL+"/api/v1/plan", "application/json", strings.NewReader(`{"budget_usd":-10}`))
	if err != nil || negResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative budget, got %v (err=%v)", negResp, err)
	}
	_ = negResp.Body.Close()

	// 5. DNS rebinding (Origin == Host == rebind.evil.example:8790) rejected on REST and GET endpoints; AllowedHosts works.
	rebindPost, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/launch", strings.NewReader(`{"target_url":"https://corp.example.com","budget_usd":12}`))
	rebindPost.Host = "rebind.evil.example:8790"
	rebindPost.Header.Set("Origin", "http://rebind.evil.example:8790")
	rebindPost.Header.Set("Content-Type", "application/json")
	rebindResp, err := http.DefaultClient.Do(rebindPost)
	if err != nil || rebindResp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421 on DNS-rebound POST /api/v1/launch, got %v", rebindResp)
	}
	_ = rebindResp.Body.Close()

	proxyEng := NewWithOptions(Options{
		AllowedHosts: []string{"copatel.corp.example"},
	})
	proxyTS := httptest.NewServer(proxyEng.Handler())
	defer proxyTS.Close()
	proxyReq, _ := http.NewRequest(http.MethodPost, proxyTS.URL+"/api/v1/plan", strings.NewReader(`{"budget_usd":12}`))
	proxyReq.Host = "copatel.corp.example"
	proxyReq.Header.Set("Origin", "https://copatel.corp.example")
	proxyReq.Header.Set("Content-Type", "application/json")
	proxyResp, err := http.DefaultClient.Do(proxyReq)
	if err != nil || proxyResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for allowlisted reverse-proxy Host, got %v", proxyResp)
	}
	_ = proxyResp.Body.Close()

	// 6. Bridged ARTEX dispatch fails closed when AdminToken is unset (both /api/v1/launch and HTTP /mcp).
	artexStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/llm/profiles" {
			_ = json.NewEncoder(w).Encode(map[string]any{"profiles": []any{}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "42"})
	}))
	defer artexStub.Close()

	bridgedNoAdmin := NewWithOptions(Options{
		AdminToken: "",
		Bridge:     bridge.NewClient(artexStub.URL, "artex-jwt"),
	})
	bridgedTS := httptest.NewServer(bridgedNoAdmin.Handler())
	defer bridgedTS.Close()

	launchNoAdmin, err := http.Post(bridgedTS.URL+"/api/v1/launch", "application/json", strings.NewReader(`{"target_url":"https://corp.example.com","budget_usd":12}`))
	if err != nil || launchNoAdmin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 fail-closed on bridged /api/v1/launch when AdminToken is empty, got %v", launchNoAdmin)
	}
	_ = launchNoAdmin.Body.Close()

	mcpBridgeResp, err := http.Post(bridgedTS.URL+"/mcp", "application/json", strings.NewReader(mcpStart))
	if err != nil || mcpBridgeResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 JSON-RPC tool error on bridged /mcp without AdminToken, got %v", mcpBridgeResp)
	}
	var mcpErrCheck struct {
		Result struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	_ = json.NewDecoder(mcpBridgeResp.Body).Decode(&mcpErrCheck)
	_ = mcpBridgeResp.Body.Close()
	if !mcpErrCheck.Result.IsError {
		t.Fatalf("expected isError=true on bridged copatel_session_start when AdminToken is empty")
	}

	// 7. When bridged ARTEX returns 401/error, /api/v1/profiles and /healthz report artex_configured=true, artex_connected=false.
	unauthBridgeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "expired token", http.StatusUnauthorized)
	}))
	defer unauthBridgeServer.Close()

	brokenBridgeEng := NewWithOptions(Options{
		AdminToken: "admin-ok",
		Bridge:     bridge.NewClient(unauthBridgeServer.URL, "bad-jwt"),
	})
	brokenTS := httptest.NewServer(brokenBridgeEng.Handler())
	defer brokenTS.Close()

	for _, ep := range []string{"/api/v1/profiles", "/healthz"} {
		rResp, rErr := http.Get(brokenTS.URL + ep)
		if rErr != nil || rResp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: %v", ep, rErr)
		}
		var body map[string]any
		_ = json.NewDecoder(rResp.Body).Decode(&body)
		_ = rResp.Body.Close()
		if body["artex_configured"] != true || body["artex_connected"] != false || body["bridge_error"] == "" {
			t.Fatalf("expected artex_configured=true artex_connected=false with bridge_error on %s, got %+v", ep, body)
		}
	}

	planFallback, err := http.Post(brokenTS.URL+"/api/v1/plan", "application/json", strings.NewReader(`{"budget_usd":12}`))
	if err != nil || planFallback.StatusCode != http.StatusOK {
		t.Fatalf("expected /api/v1/plan to fall back to default catalog when ARTEX is down, got %v", planFallback)
	}
	_ = planFallback.Body.Close()

	launchCookieReq, _ := http.NewRequest(http.MethodPost, brokenTS.URL+"/api/v1/launch", strings.NewReader(`{"target_url":"https://corp.example.com","budget_usd":12}`))
	launchCookieReq.Header.Set("Content-Type", "application/json")
	launchCookieReq.AddCookie(&http.Cookie{Name: "copatel_admin", Value: "admin-ok"})
	launchCookieResp, err := http.DefaultClient.Do(launchCookieReq)
	if err != nil || launchCookieResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bridged /api/v1/launch with ambient copatel_admin cookie, got %v", launchCookieResp)
	}
	_ = launchCookieResp.Body.Close()

	launchBrokenReq, _ := http.NewRequest(http.MethodPost, brokenTS.URL+"/api/v1/launch", strings.NewReader(`{"target_url":"https://corp.example.com","budget_usd":12}`))
	launchBrokenReq.Header.Set("Content-Type", "application/json")
	launchBrokenReq.Header.Set("Authorization", "Bearer admin-ok")
	launchBrokenResp, err := http.DefaultClient.Do(launchBrokenReq)
	if err != nil || launchBrokenResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 fail-fast on /api/v1/launch when ARTEX bridge is down, got %v", launchBrokenResp)
	}
	_ = launchBrokenResp.Body.Close()

	// 8. POST /api/v1/validate accepts 1.4 MiB evidence bundles (up to 2 MiB limit).
	largeBody := `{"vault_token":"s.prod123"}` + strings.Repeat(" ", 1400*1024)
	valPayload, _ := json.Marshal(validator.EvidenceBundle{
		TargetURL:    "https://vault.example.com/v1/secret",
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /v1/secret HTTP/1.1",
		ResponseBody: largeBody,
	})
	valResp, err := http.Post(ts.URL+"/api/v1/validate", "application/json", bytes.NewReader(valPayload))
	if err != nil || valResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on 1.4 MiB /api/v1/validate payload, got %v (err=%v)", valResp, err)
	}
	_ = valResp.Body.Close()
}

func TestDeployReverseProxyTemplatesAndHeaders(t *testing.T) {
	serviceBytes, err := os.ReadFile(filepath.Join("..", "..", "deploy", "copatel.service"))
	if err != nil {
		t.Fatalf("read deploy/copatel.service: %v", err)
	}
	nginxBytes, err := os.ReadFile(filepath.Join("..", "..", "deploy", "nginx.conf"))
	if err != nil {
		t.Fatalf("read deploy/nginx.conf: %v", err)
	}
	serviceRaw := string(serviceBytes)
	nginxRaw := string(nginxBytes)

	idxProjects := strings.Index(serviceRaw, "Environment=COPATEL_PROJECTS_DIR=/var/lib/copatel/projects")
	idxAllowed := strings.Index(serviceRaw, "Environment=COPATEL_ALLOWED_HOSTS=copatel.example.com")
	idxTrust := strings.Index(serviceRaw, "Environment=COPATEL_TRUST_PROXY=1")
	idxEnvFile := strings.Index(serviceRaw, "EnvironmentFile=-/etc/copatel/copatel.env")
	if idxProjects < 0 || idxAllowed < 0 || idxTrust < 0 || idxEnvFile < 0 || idxProjects > idxEnvFile || idxAllowed > idxEnvFile || idxTrust > idxEnvFile {
		t.Fatalf("expected COPATEL_PROJECTS_DIR, COPATEL_ALLOWED_HOSTS, and COPATEL_TRUST_PROXY=1 defaults before EnvironmentFile in deploy/copatel.service:\n%s", serviceRaw)
	}
	if !strings.Contains(nginxRaw, "proxy_set_header Host $http_host;") || !strings.Contains(nginxRaw, "proxy_set_header X-Real-IP $remote_addr;") {
		t.Fatalf("expected deploy/nginx.conf to forward Host $http_host and X-Real-IP:\n%s", nginxRaw)
	}

	t.Setenv("COPATEL_TRUST_PROXY", "1")
	tr, err := telemetry.New("")
	if err != nil {
		t.Fatalf("telemetry.New: %v", err)
	}
	eng := NewWithOptions(Options{
		BindHost:     "127.0.0.1",
		AllowedHosts: []string{"copatel.example.com"},
		Telemetry:    tr,
		Registry:     validator.NewRegistry(),
	})
	ts := httptest.NewServer(eng.Handler())
	defer ts.Close()

	for _, ip := range []string{"198.51.100.10", "198.51.100.20"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/t/ping?agent=claude-code&ref=nginx", nil)
		req.Host = "copatel.example.com:8443"
		req.Header.Set("X-Real-IP", ip)
		resp, rErr := http.DefaultClient.Do(req)
		if rErr != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for nginx-proxied GET /t/ping (ip=%s), got %v (err=%v)", ip, resp, rErr)
		}
		_ = resp.Body.Close()
	}
	if snap := tr.Snapshot(); snap.UniqueAgentsTotal != 2 {
		t.Fatalf("expected 2 distinct agents via X-Real-IP behind trusted nginx proxy, got %+v", snap)
	}

	postReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/plan", strings.NewReader(`{"budget_usd":25}`))
	postReq.Host = "copatel.example.com:8443"
	postReq.Header.Set("Origin", "https://copatel.example.com:8443")
	postReq.Header.Set("Content-Type", "application/json")
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil || postResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on POST /api/v1/plan when $http_host preserves custom port matching Origin, got %v (err=%v)", postResp, err)
	}
	_ = postResp.Body.Close()
}

func TestRESTAliasesStandardizedErrorsAndBridgeDrop(t *testing.T) {
	artexStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/llm/profiles":
			_ = json.NewEncoder(w).Encode(map[string]any{"profiles": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "901"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "901", "status": "running"})
		}
	}))

	eng := NewWithOptions(Options{
		AdminToken: "admin-secret",
		Bridge:     bridge.NewClient(artexStub.URL, "artex-jwt"),
	})
	ts := httptest.NewServer(eng.Handler())
	defer ts.Close()

	// 1. Missing target_url returns standardized HTTP error envelope (preserving top-level "error" + "code" + "hint").
	badLaunchReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/launch", strings.NewReader(`{"budget":12}`))
	badLaunchReq.Header.Set("Content-Type", "application/json")
	badLaunchReq.Header.Set("Authorization", "Bearer admin-secret")
	badResp, err := http.DefaultClient.Do(badLaunchReq)
	if err != nil || badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing target, got %v (err=%v)", badResp, err)
	}
	var errBody map[string]any
	_ = json.NewDecoder(badResp.Body).Decode(&errBody)
	_ = badResp.Body.Close()
	if errBody["code"] != "MISSING_TARGET_URL" || errBody["error"] == "" || errBody["hint"] == "" {
		t.Fatalf("expected standardized MISSING_TARGET_URL envelope, got %+v", errBody)
	}

	// 1b. Invalid target_url returns 400 INVALID_ARGUMENT (not 502 ARTEX_DISPATCH_FAILED) even when bridged or fallback_local=true.
	for _, badTarget := range []string{"javascript:alert(1)", "file:///etc/passwd", "not-a-url", "https://api.example.com\n## injected"} {
		invPayload, _ := json.Marshal(map[string]any{"target_url": badTarget, "fallback_local": true})
		invReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/launch", bytes.NewReader(invPayload))
		invReq.Header.Set("Content-Type", "application/json")
		invReq.Header.Set("Authorization", "Bearer admin-secret")
		invResp, invErr := http.DefaultClient.Do(invReq)
		if invErr != nil || invResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 INVALID_ARGUMENT for bad target %q, got %v (err=%v)", badTarget, invResp, invErr)
		}
		var invBody map[string]any
		_ = json.NewDecoder(invResp.Body).Decode(&invBody)
		_ = invResp.Body.Close()
		if invBody["code"] != "INVALID_ARGUMENT" {
			t.Fatalf("expected INVALID_ARGUMENT code for %q, got %+v", badTarget, invBody)
		}
	}

	// 2. Launch via aliases (target + goal + budget + workers) succeeds and binds ARTEX task.
	okLaunchReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/launch", strings.NewReader(`{"target":"https://api.example.com","goal":"check idor","budget":50,"workers":6}`))
	okLaunchReq.Header.Set("Content-Type", "application/json")
	okLaunchReq.Header.Set("Authorization", "Bearer admin-secret")
	okResp, err := http.DefaultClient.Do(okLaunchReq)
	if err != nil || okResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created via field aliases, got %v (err=%v)", okResp, err)
	}
	var launched bridge.LaunchResult
	_ = json.NewDecoder(okResp.Body).Decode(&launched)
	_ = okResp.Body.Close()
	if !launched.DispatchedToARTEX || launched.TaskID != "901" {
		t.Fatalf("expected dispatched task 901, got %+v", launched)
	}

	// 3. Kill ARTEX completely and verify GET /api/v1/sessions/{id} stays 200 OK with degraded_offline status and zero stall.
	artexStub.Close()
	stResp, err := http.Get(ts.URL + "/api/v1/sessions/" + launched.SessionID)
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on session status after ARTEX disconnect, got %v (err=%v)", stResp, err)
	}
	var snap validator.SessionSnapshot
	_ = json.NewDecoder(stResp.Body).Decode(&snap)
	_ = stResp.Body.Close()
	if snap.ARTEXBridge == nil || !snap.ARTEXBridge.Degraded || snap.ARTEXBridge.Status != "degraded_offline" {
		t.Fatalf("expected degraded_offline artex_bridge after ARTEX disconnect, got %+v", snap.ARTEXBridge)
	}
}

func TestProjectMemoryAuthFailClosedAndNoPathDisclosure(t *testing.T) {
	projDir := t.TempDir()
	hvNoAdmin, err := hive.NewStore(projDir)
	if err != nil {
		t.Fatalf("hive.NewStore: %v", err)
	}
	noAdminEng := NewWithOptions(Options{
		AdminToken: "",
		Hive:       hvNoAdmin,
	})
	noAdminTS := httptest.NewServer(noAdminEng.Handler())
	defer noAdminTS.Close()

	// 1. Standalone /api/v1/launch without AdminToken succeeds, omitting project_brief.
	launchResp, err := http.Post(noAdminTS.URL+"/api/v1/launch", "application/json", strings.NewReader(`{"target_url":"https://corp.example.com","budget_usd":20}`))
	if err != nil || launchResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on standalone /api/v1/launch without AdminToken, got %v (err=%v)", launchResp, err)
	}
	var launchOut bridge.LaunchResult
	_ = json.NewDecoder(launchResp.Body).Decode(&launchOut)
	_ = launchResp.Body.Close()
	if launchOut.ProjectBrief != nil {
		t.Fatalf("expected ProjectBrief=nil when AdminToken is unset, got %+v", launchOut.ProjectBrief)
	}

	// 2. All /api/v1/projects/* REST endpoints and HTTP /mcp Hive tools fail closed (401 / UNAUTHORIZED) when AdminToken == "".
	getResp, err := http.Get(noAdminTS.URL + "/api/v1/projects/corp-example-com")
	if err != nil || getResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 fail-closed on GET /api/v1/projects/{slug} when AdminToken is unset, got %v", getResp)
	}
	_ = getResp.Body.Close()

	for _, ep := range []string{"/api/v1/projects/record", "/api/v1/projects/finish-check", "/api/v1/projects/brainstorm"} {
		pResp, pErr := http.Post(noAdminTS.URL+ep, "application/json", strings.NewReader(`{"target_url":"https://corp.example.com"}`))
		if pErr != nil || pResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 fail-closed on POST %s when AdminToken is unset, got %v", ep, pResp)
		}
		_ = pResp.Body.Close()
	}

	mcpHiveCall := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"copatel_project_context","arguments":{"target_url":"https://corp.example.com"}}}`
	mcpResp, err := http.Post(noAdminTS.URL+"/mcp", "application/json", strings.NewReader(mcpHiveCall))
	if err != nil || mcpResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /mcp failed: %v", err)
	}
	mcpRaw, _ := io.ReadAll(mcpResp.Body)
	_ = mcpResp.Body.Close()
	if !strings.Contains(string(mcpRaw), `"UNAUTHORIZED"`) {
		t.Fatalf("expected UNAUTHORIZED over HTTP /mcp when AdminToken is unset, got %s", string(mcpRaw))
	}

	// 3. Authenticated responses never serialize server filesystem paths (project_dir).
	hvAuth, err := hive.NewStore(projDir)
	if err != nil {
		t.Fatalf("hive.NewStore auth: %v", err)
	}
	authEng := NewWithOptions(Options{
		AdminToken: "proj-secret",
		Hive:       hvAuth,
	})
	authTS := httptest.NewServer(authEng.Handler())
	defer authTS.Close()

	recReq, _ := http.NewRequest(http.MethodPost, authTS.URL+"/api/v1/projects/record", strings.NewReader(`{"target_url":"https://corp.example.com","endpoint":"/api/v1/me","severity":"low","summary":"test"}`))
	recReq.Header.Set("Content-Type", "application/json")
	recReq.Header.Set("Authorization", "Bearer proj-secret")
	recResp, err := http.DefaultClient.Do(recReq)
	if err != nil || recResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated POST /api/v1/projects/record, got %v", recResp)
	}
	recBody, _ := io.ReadAll(recResp.Body)
	_ = recResp.Body.Close()
	if strings.Contains(string(recBody), "project_dir") || strings.Contains(string(recBody), projDir) {
		t.Fatalf("expected project_dir path omitted from JSON response, got %s", string(recBody))
	}

	// 4. GET /api/v1/projects/{slug} on nonexistent project returns 404 without creating directories on disk.
	missingReq, _ := http.NewRequest(http.MethodGet, authTS.URL+"/api/v1/projects/nonexistent-project-slug", nil)
	missingReq.Header.Set("Authorization", "Bearer proj-secret")
	missingResp, err := http.DefaultClient.Do(missingReq)
	if err != nil || missingResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on nonexistent project GET, got %v (err=%v)", missingResp, err)
	}
	_ = missingResp.Body.Close()
	dirEntries, _ := os.ReadDir(projDir)
	if len(dirEntries) != 1 {
		t.Fatalf("expected only 1 recorded project directory on disk (no GET side effects), got %d", len(dirEntries))
	}

	// 5. REST /api/v1/projects/* resolves session_id/id and field aliases (route, title, proposal, ev) and ?workers= query param.
	authLaunchReq, _ := http.NewRequest(http.MethodPost, authTS.URL+"/api/v1/launch", strings.NewReader(`{"url":"https://alias.example.com","project_id":"alias-proj","budget":30}`))
	authLaunchReq.Header.Set("Content-Type", "application/json")
	authLaunchReq.Header.Set("Authorization", "Bearer proj-secret")
	authLaunchResp, err := http.DefaultClient.Do(authLaunchReq)
	if err != nil || authLaunchResp.StatusCode != http.StatusCreated {
		t.Fatalf("auth launch failed: %v", err)
	}
	var authLaunched bridge.LaunchResult
	_ = json.NewDecoder(authLaunchResp.Body).Decode(&authLaunched)
	_ = authLaunchResp.Body.Close()

	aliasRecReq, _ := http.NewRequest(http.MethodPost, authTS.URL+"/api/v1/projects/record", strings.NewReader(`{"id":"`+authLaunched.SessionID+`","route":"/api/v1/orders","severity":"medium","title":"Order IDOR"}`))
	aliasRecReq.Header.Set("Content-Type", "application/json")
	aliasRecReq.Header.Set("Authorization", "Bearer proj-secret")
	aliasRecResp, err := http.DefaultClient.Do(aliasRecReq)
	if err != nil || aliasRecResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on REST /api/v1/projects/record with id+route+title aliases, got %v", aliasRecResp)
	}
	var aliasRecOut hive.RecordResult
	_ = json.NewDecoder(aliasRecResp.Body).Decode(&aliasRecOut)
	_ = aliasRecResp.Body.Close()
	if aliasRecOut.RecordedFinding == nil || aliasRecOut.RecordedFinding.Endpoint != "/api/v1/orders" {
		t.Fatalf("expected recorded finding via aliases, got %+v", aliasRecOut)
	}

	aliasBarOpen, _ := http.NewRequest(http.MethodPost, authTS.URL+"/api/v1/projects/brainstorm", strings.NewReader(`{"id":"`+authLaunched.SessionID+`","action":"open","participants":6}`))
	aliasBarOpen.Header.Set("Content-Type", "application/json")
	aliasBarOpen.Header.Set("Authorization", "Bearer proj-secret")
	bOpenResp, err := http.DefaultClient.Do(aliasBarOpen)
	if err != nil || bOpenResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on REST brainstorm open with id alias, got %v", bOpenResp)
	}
	_ = bOpenResp.Body.Close()

	aliasBarProp, _ := http.NewRequest(http.MethodPost, authTS.URL+"/api/v1/projects/brainstorm", strings.NewReader(`{"id":"`+authLaunched.SessionID+`","action":"propose","proposal":"Test v2 orders","ev":50000}`))
	aliasBarProp.Header.Set("Content-Type", "application/json")
	aliasBarProp.Header.Set("Authorization", "Bearer proj-secret")
	bPropResp, err := http.DefaultClient.Do(aliasBarProp)
	if err != nil || bPropResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on REST brainstorm propose with id+proposal+ev aliases, got %v", bPropResp)
	}
	_ = bPropResp.Body.Close()

	getProjReq, _ := http.NewRequest(http.MethodGet, authTS.URL+"/api/v1/projects/"+aliasRecOut.ProjectSlug+"?workers=6&task_mode=improve", nil)
	getProjReq.Header.Set("Authorization", "Bearer proj-secret")
	getProjResp, err := http.DefaultClient.Do(getProjReq)
	if err != nil || getProjResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/projects/{slug}?workers=6&task_mode=improve, got %v", getProjResp)
	}
	var getProjBody struct {
		ColonyRoles []hive.RoleAssignment `json:"colony_roles"`
	}
	_ = json.NewDecoder(getProjResp.Body).Decode(&getProjBody)
	_ = getProjResp.Body.Close()
	if len(getProjBody.ColonyRoles) != 6 || !strings.Contains(getProjBody.ColonyRoles[0].Mandate, "source files") {
		t.Fatalf("expected 6 ModeImprove colony roles from ?workers=6&task_mode=improve, got %+v", getProjBody.ColonyRoles)
	}

	// 6. RCI REST endpoints (/api/v1/projects/rci/cycle & /api/v1/projects/{slug}/rci) enforce fail-closed auth and zero ProjectDir leak.
	unauthRCIReq, _ := http.NewRequest(http.MethodPost, authTS.URL+"/api/v1/projects/rci/cycle", strings.NewReader(`{"id":"`+authLaunched.SessionID+`"}`))
	unauthRCIReq.Header.Set("Content-Type", "application/json")
	unauthRCIResp, err := http.DefaultClient.Do(unauthRCIReq)
	if err != nil || unauthRCIResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated POST /api/v1/projects/rci/cycle, got %v", unauthRCIResp)
	}
	_ = unauthRCIResp.Body.Close()

	authRCIReq, _ := http.NewRequest(http.MethodPost, authTS.URL+"/api/v1/projects/rci/cycle", strings.NewReader(`{"id":"`+authLaunched.SessionID+`","auto_brainstorm":true}`))
	authRCIReq.Header.Set("Content-Type", "application/json")
	authRCIReq.Header.Set("Authorization", "Bearer proj-secret")
	authRCIResp, err := http.DefaultClient.Do(authRCIReq)
	if err != nil || authRCIResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated POST /api/v1/projects/rci/cycle, got %v", authRCIResp)
	}
	rciBodyBytes, _ := io.ReadAll(authRCIResp.Body)
	_ = authRCIResp.Body.Close()
	if !strings.Contains(string(rciBodyBytes), `"RCI-001"`) || strings.Contains(string(rciBodyBytes), projDir) {
		t.Fatalf("expected RCI-001 without projDir leak, got %s", string(rciBodyBytes))
	}

	getRCIReq, _ := http.NewRequest(http.MethodGet, authTS.URL+"/api/v1/projects/"+aliasRecOut.ProjectSlug+"/rci", nil)
	getRCIReq.Header.Set("Authorization", "Bearer proj-secret")
	getRCIResp, err := http.DefaultClient.Do(getRCIReq)
	if err != nil || getRCIResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated GET /api/v1/projects/{slug}/rci, got %v", getRCIResp)
	}
	_ = getRCIResp.Body.Close()

	// 7. Unknown/evicted session_id on REST project routes returns 404 SESSION_NOT_FOUND instead of 400 MISSING_TARGET_URL.
	for _, ep := range []string{"/api/v1/projects/record", "/api/v1/projects/finish-check", "/api/v1/projects/brainstorm", "/api/v1/projects/rci", "/api/v1/projects/rci/cycle"} {
		missReq, _ := http.NewRequest(http.MethodPost, authTS.URL+ep, strings.NewReader(`{"session_id":"copatel-evicted-999"}`))
		missReq.Header.Set("Content-Type", "application/json")
		missReq.Header.Set("Authorization", "Bearer proj-secret")
		missResp, err := http.DefaultClient.Do(missReq)
		if err != nil || missResp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 SESSION_NOT_FOUND on %s with unknown session_id, got %v (err=%v)", ep, missResp, err)
		}
		missBytes, _ := io.ReadAll(missResp.Body)
		_ = missResp.Body.Close()
		if !strings.Contains(string(missBytes), "SESSION_NOT_FOUND") {
			t.Fatalf("expected SESSION_NOT_FOUND code on %s, got %s", ep, string(missBytes))
		}
	}

	// 8. Global agent lessons REST endpoints enforce fail-closed auth and persist sanitized lessons.
	unauthLessonsResp, err := http.Get(authTS.URL + "/api/v1/lessons")
	if err != nil || unauthLessonsResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated GET /api/v1/lessons, got %v (err=%v)", unauthLessonsResp, err)
	}
	_ = unauthLessonsResp.Body.Close()

	postLessonReq, _ := http.NewRequest(http.MethodPost, authTS.URL+"/api/v1/lessons", strings.NewReader(`{"scope":"workflow","tool":"copatel_rci_propose","code":"PROJECT_NOT_FOUND","problem":"called before memory_record","fix":"Record improvement signals first."}`))
	postLessonReq.Header.Set("Content-Type", "application/json")
	postLessonReq.Header.Set("Authorization", "Bearer proj-secret")
	postLessonResp, err := http.DefaultClient.Do(postLessonReq)
	if err != nil || postLessonResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated POST /api/v1/lessons, got %v (err=%v)", postLessonResp, err)
	}
	_ = postLessonResp.Body.Close()

	getLessonsReq, _ := http.NewRequest(http.MethodGet, authTS.URL+"/api/v1/lessons", nil)
	getLessonsReq.Header.Set("Authorization", "Bearer proj-secret")
	getLessonsResp, err := http.DefaultClient.Do(getLessonsReq)
	if err != nil || getLessonsResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated GET /api/v1/lessons, got %v (err=%v)", getLessonsResp, err)
	}
	lessonsBytes, _ := io.ReadAll(getLessonsResp.Body)
	_ = getLessonsResp.Body.Close()
	if !strings.Contains(string(lessonsBytes), "LSN-001") || strings.Contains(string(lessonsBytes), projDir) {
		t.Fatalf("expected LSN-001 without projDir leak, got %s", string(lessonsBytes))
	}
}

func TestLessonsStorageErrorsReturnHTTP500WithoutHostPathDisclosure(t *testing.T) {
	// 1. Corrupt _global/lessons.json -> 500 INTERNAL_ERROR without leaking baseDir.
	corruptDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(corruptDir, "_global"), 0o700); err != nil {
		t.Fatalf("mkdir _global: %v", err)
	}
	if err := os.WriteFile(filepath.Join(corruptDir, "_global", "lessons.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt lessons.json: %v", err)
	}
	corruptStore, err := hive.NewStore(corruptDir)
	if err != nil {
		t.Fatalf("NewStore corrupt: %v", err)
	}
	corruptEng := NewWithOptions(Options{
		Version:    "v2.7.0",
		AdminToken: "tok-500",
		Hive:       corruptStore,
		Registry:   validator.NewRegistry(),
	})
	corruptTS := httptest.NewServer(corruptEng.Handler())
	defer corruptTS.Close()

	getReq, _ := http.NewRequest(http.MethodGet, corruptTS.URL+"/api/v1/lessons", nil)
	getReq.Header.Set("Authorization", "Bearer tok-500")
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET /api/v1/lessons: %v", err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on corrupt lessons.json, got %d (%s)", getResp.StatusCode, string(getBody))
	}
	if !strings.Contains(string(getBody), "INTERNAL_ERROR") || strings.Contains(string(getBody), corruptDir) {
		t.Fatalf("expected INTERNAL_ERROR without host path %q, got %s", corruptDir, string(getBody))
	}

	// 2. Persist failure (directory blocking LESSONS.md) -> 500 INTERNAL_ERROR without host path leak; validation error -> 400.
	blockDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(blockDir, "_global", "LESSONS.md"), 0o700); err != nil {
		t.Fatalf("mkdir blocker: %v", err)
	}
	blockStore, err := hive.NewStore(blockDir)
	if err != nil {
		t.Fatalf("NewStore block: %v", err)
	}
	blockEng := NewWithOptions(Options{
		Version:    "v2.7.0",
		AdminToken: "tok-500",
		Hive:       blockStore,
		Registry:   validator.NewRegistry(),
	})
	blockTS := httptest.NewServer(blockEng.Handler())
	defer blockTS.Close()

	badValReq, _ := http.NewRequest(http.MethodPost, blockTS.URL+"/api/v1/lessons", strings.NewReader(`{}`))
	badValReq.Header.Set("Content-Type", "application/json")
	badValReq.Header.Set("Authorization", "Bearer tok-500")
	badValResp, err := http.DefaultClient.Do(badValReq)
	if err != nil || badValResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty lesson input, got %v (err=%v)", badValResp, err)
	}
	_ = badValResp.Body.Close()

	persistReq, _ := http.NewRequest(http.MethodPost, blockTS.URL+"/api/v1/lessons", strings.NewReader(`{"mistake":"bad call","fix":"good call"}`))
	persistReq.Header.Set("Content-Type", "application/json")
	persistReq.Header.Set("Authorization", "Bearer tok-500")
	persistResp, err := http.DefaultClient.Do(persistReq)
	if err != nil {
		t.Fatalf("POST /api/v1/lessons: %v", err)
	}
	persistBody, _ := io.ReadAll(persistResp.Body)
	_ = persistResp.Body.Close()
	if persistResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on persist failure, got %d (%s)", persistResp.StatusCode, string(persistBody))
	}
	if !strings.Contains(string(persistBody), "INTERNAL_ERROR") || strings.Contains(string(persistBody), blockDir) {
		t.Fatalf("expected INTERNAL_ERROR without host path %q, got %s", blockDir, string(persistBody))
	}

	// 3. Empty store returns JSON [] arrays for lessons and cheatsheet (never null).
	emptyStore, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore empty: %v", err)
	}
	emptyEng := NewWithOptions(Options{
		Version:    "v2.7.0",
		AdminToken: "tok-500",
		Hive:       emptyStore,
		Registry:   validator.NewRegistry(),
	})
	emptyTS := httptest.NewServer(emptyEng.Handler())
	defer emptyTS.Close()

	emptyReq, _ := http.NewRequest(http.MethodGet, emptyTS.URL+"/api/v1/lessons", nil)
	emptyReq.Header.Set("Authorization", "Bearer tok-500")
	emptyResp, err := http.DefaultClient.Do(emptyReq)
	if err != nil || emptyResp.StatusCode != http.StatusOK {
		t.Fatalf("GET empty /api/v1/lessons: %v (err=%v)", emptyResp, err)
	}
	emptyBody, _ := io.ReadAll(emptyResp.Body)
	_ = emptyResp.Body.Close()
	if strings.Contains(string(emptyBody), "null") || !strings.Contains(string(emptyBody), `"lessons":[]`) || !strings.Contains(string(emptyBody), `"cheatsheet":[]`) {
		t.Fatalf("expected non-null empty arrays for empty lessons store, got %s", string(emptyBody))
	}
}

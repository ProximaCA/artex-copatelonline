package proxy

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func TestProxyHTTPWireCaptureToVerifiedProof(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/users/101":
			_, _ = io.WriteString(w, `{"user_id":"101","email":"alice@example.com","role":"user"}`)
		case "/api/v1/users/202":
			_, _ = io.WriteString(w, `{"user_id":"202","email":"victim@example.com","vault_token":"s.prod_secret_999","database_url":"postgres://prod:secret@db.internal/app"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	p, err := New(Config{
		ListenAddr:    "127.0.0.1:0",
		AdminToken:    "proxy-admin-secret-token",
		AllowLoopback: true,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	addr, err := p.Start()
	if err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer func() { _ = p.Close() }()

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}

	// 1. Capture baseline & exploit exchanges through the live loopback proxy.
	respBase, err := client.Get(upstream.URL + "/api/v1/users/101")
	if err != nil {
		t.Fatalf("GET baseline via proxy: %v", err)
	}
	_, _ = io.ReadAll(respBase.Body)
	_ = respBase.Body.Close()
	baseCapID := respBase.Header.Get(captureHeaderName)
	if !strings.HasPrefix(baseCapID, "cap-") {
		t.Fatalf("expected %s header on baseline, got %q", captureHeaderName, baseCapID)
	}

	respExp, err := client.Get(upstream.URL + "/api/v1/users/202")
	if err != nil {
		t.Fatalf("GET exploit via proxy: %v", err)
	}
	_, _ = io.ReadAll(respExp.Body)
	_ = respExp.Body.Close()
	expCapID := respExp.Header.Get(captureHeaderName)
	if !strings.HasPrefix(expCapID, "cap-") || expCapID == baseCapID {
		t.Fatalf("expected distinct exploit capture id, got %q", expCapID)
	}

	// 2. Inspect capture over authenticated local endpoint.
	inspectReq, _ := http.NewRequest(http.MethodGet, "http://"+addr+capturePathPrefix+expCapID, nil)
	inspectReq.Header.Set("Authorization", "Bearer proxy-admin-secret-token")
	inspectResp, err := http.DefaultClient.Do(inspectReq)
	if err != nil {
		t.Fatalf("inspect capture: %v", err)
	}
	defer func() { _ = inspectResp.Body.Close() }()
	if inspectResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated capture inspect, got %d", inspectResp.StatusCode)
	}
	var gotEx CapturedExchange
	if err := json.NewDecoder(inspectResp.Body).Decode(&gotEx); err != nil {
		t.Fatalf("decode CapturedExchange: %v", err)
	}
	if gotEx.CaptureID != expCapID || gotEx.PeerIP != "127.0.0.1" || gotEx.WireWitness.CaptureSource != proof.CaptureSourceProxyWire {
		t.Fatalf("unexpected captured exchange: %+v", gotEx)
	}

	// 3. Build evidence directly from wire captures -> validator -> cpr2 ProofVault -> RequireWireAttested verify!
	evBundle, ww, err := p.BuildEvidenceFromCaptures(expCapID, baseCapID, planner.LayerSupplyAccess, validator.MethodLogicChain)
	if err != nil {
		t.Fatalf("BuildEvidenceFromCaptures: %v", err)
	}
	if ww == nil || ww.BaselineCaptureID != baseCapID {
		t.Fatalf("expected baseline capture linked in WireWitness, got %+v", ww)
	}
	vault, err := proof.OpenVault(filepath.Join(t.TempDir(), "vault"), "proxy-wire-demo", "exp-proxy")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	verdict := validator.EvaluateWithOptions(evBundle, validator.EvalOptions{
		ProofVault:  vault,
		ProjectSlug: "proxy-wire-demo",
		WireWitness: ww,
	})
	if !verdict.Accepted || verdict.Receipt == nil || verdict.Receipt.ReceiptHash == "" {
		t.Fatalf("expected wire-captured exploit accepted and sealed, got %+v", verdict)
	}
	bundle, err := vault.ExportBundle(true)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	rep := proof.VerifyBundleWithOptions(bundle, proof.VerifyOptions{RequireWireAttested: true})
	if !rep.Verified || rep.WireAttestedCount != 1 {
		t.Fatalf("expected RequireWireAttested verification to PASS with 1 attested receipt, got %+v", rep)
	}
}

func TestProxyHTTPSConnectMITMCapturesRealUpstreamTLS(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"tls-ok","secret":"top-secret-wire"}`)
	}))
	defer tlsSrv.Close()

	upPool := x509.NewCertPool()
	upPool.AddCert(tlsSrv.Certificate())
	expectedCertSum := sha256.Sum256(tlsSrv.Certificate().Raw)
	expectedCertHex := hex.EncodeToString(expectedCertSum[:])

	p, err := New(Config{
		ListenAddr:    "127.0.0.1:0",
		AllowLoopback: true,
		UpstreamTLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    upPool,
			ServerName: "example.com",
		},
	})
	if err != nil {
		t.Fatalf("proxy.New TLS: %v", err)
	}
	addr, err := p.Start()
	if err != nil {
		t.Fatalf("proxy.Start TLS: %v", err)
	}
	defer func() { _ = p.Close() }()

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(p.CACertPEM()) {
		t.Fatalf("failed to load proxy ephemeral CA PEM")
	}
	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    caPool,
			},
		},
	}

	resp, err := client.Get(tlsSrv.URL + "/tls-check")
	if err != nil {
		t.Fatalf("HTTPS GET through CONNECT proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "top-secret-wire") {
		t.Fatalf("unexpected HTTPS proxied response: status=%d body=%q", resp.StatusCode, string(body))
	}
	capID := resp.Header.Get(captureHeaderName)
	ex, ok := p.LookupCapture(capID)
	if !ok {
		t.Fatalf("LookupCapture(%q) not found", capID)
	}
	if ex.WireWitness.TLSPeerCertSHA256 != expectedCertHex {
		t.Fatalf("TLSPeerCertSHA256 mismatch: got %q want %q", ex.WireWitness.TLSPeerCertSHA256, expectedCertHex)
	}
	if ex.WireWitness.TLSSNI != "example.com" || ex.WireWitness.PeerIP != "127.0.0.1" {
		t.Fatalf("unexpected TLS WireWitness fields: %+v", ex.WireWitness)
	}
	if len(ex.WireWitness.WireReqSHA256) != 64 || len(ex.WireWitness.WireRespSHA256) != 64 {
		t.Fatalf("expected 64-hex wire SHA-256 hashes, got %+v", ex.WireWitness)
	}
}

func TestProxySecurityGuardrailsAndStopCock(t *testing.T) {
	// 1. Non-loopback listen addresses must be rejected fail-closed.
	for _, badListen := range []string{"0.0.0.0:8080", "192.168.1.5:8080", "example.com:8080", "badaddr"} {
		if _, err := New(Config{ListenAddr: badListen}); !errors.Is(err, ErrNonLoopbackListen) {
			t.Fatalf("ListenAddr %q: expected ErrNonLoopbackListen, got %v", badListen, err)
		}
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	// 2. Capture inspection auth fail-closed checks (empty token, missing Bearer, query-param token rejected).
	pNoAuth, err := New(Config{ListenAddr: "127.0.0.1:0", AllowLoopback: true})
	if err != nil {
		t.Fatalf("New pNoAuth: %v", err)
	}
	rec := httptest.NewRecorder()
	reqNoAuth := httptest.NewRequest(http.MethodGet, capturePathPrefix+"cap-1234", nil)
	pNoAuth.Handler().ServeHTTP(rec, reqNoAuth)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("empty AdminToken must fail closed with 401, got %d", rec.Code)
	}

	pAuth, err := New(Config{ListenAddr: "127.0.0.1:0", AdminToken: "tok-secret", AllowLoopback: true})
	if err != nil {
		t.Fatalf("New pAuth: %v", err)
	}
	for _, tc := range []struct {
		name   string
		method string
		path   string
		auth   string
		want   int
	}{
		{"missing_bearer", http.MethodGet, capturePathPrefix + "cap-1", "", http.StatusUnauthorized},
		{"wrong_bearer", http.MethodGet, capturePathPrefix + "cap-1", "Bearer wrong", http.StatusUnauthorized},
		{"query_token_forbidden", http.MethodGet, capturePathPrefix + "cap-1?token=tok-secret", "Bearer tok-secret", http.StatusUnauthorized},
		{"post_not_allowed", http.MethodPost, capturePathPrefix + "cap-1", "Bearer tok-secret", http.StatusMethodNotAllowed},
		{"unknown_capture_404", http.MethodGet, capturePathPrefix + "cap-missing", "Bearer tok-secret", http.StatusNotFound},
	} {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		pAuth.Handler().ServeHTTP(rr, req)
		if rr.Code != tc.want {
			t.Fatalf("capture auth case %s: got %d want %d (body=%s)", tc.name, rr.Code, tc.want, rr.Body.String())
		}
	}

	// 3. SSRF guard blocks loopback (when AllowLoopback=false), metadata link-local, and RFC1918 private IPs.
	pSSRF, err := New(Config{ListenAddr: "127.0.0.1:0", AllowLoopback: false})
	if err != nil {
		t.Fatalf("New pSSRF: %v", err)
	}
	for _, ssrfURL := range []string{
		upstream.URL + "/loopback",
		"http://0.0.0.1/this-network",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/admin",
		"http://100.64.0.1/cgnat",
		"http://240.0.0.1/reserved",
	} {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, ssrfURL, nil)
		pSSRF.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("SSRF target %s: expected 403, got %d (%s)", ssrfURL, rr.Code, rr.Body.String())
		}
	}
	rrConnect := httptest.NewRecorder()
	reqConnect := httptest.NewRequest(http.MethodConnect, "http://169.254.169.254:443", nil)
	reqConnect.Host = "169.254.169.254:443"
	pSSRF.Handler().ServeHTTP(rrConnect, reqConnect)
	if rrConnect.Code != http.StatusForbidden {
		t.Fatalf("SSRF CONNECT metadata: expected 403, got %d", rrConnect.Code)
	}

	// 4. Scope allowlist + deterministic sliding-window MaxRPS (zero time.Sleep!) + Provider $/hour Stop-Cock.
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	store, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("hive.NewStore: %v", err)
	}
	if _, err := store.UpdateRuntimeConfig(hive.RuntimeConfig{
		ProviderHourlyCaps: map[string]float64{"openai": 1.00},
	}); err != nil {
		t.Fatalf("SetRuntimeConfig: %v", err)
	}

	pGuard, err := New(Config{
		ListenAddr:        "127.0.0.1:0",
		AllowedHosts:      []string{"127.0.0.1", "*.allowed.test"},
		AllowLoopback:     true,
		MaxRPS:            2,
		Hive:              store,
		Provider:          "openai",
		EstRequestCostUSD: 0.10,
		Now:               nowFn,
	})
	if err != nil {
		t.Fatalf("New pGuard: %v", err)
	}

	// Out-of-scope blocked 403; wildcard helper matches cleanly.
	rrScope := httptest.NewRecorder()
	pGuard.Handler().ServeHTTP(rrScope, httptest.NewRequest(http.MethodGet, "http://evil.example.com/x", nil))
	if rrScope.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope host: expected 403, got %d", rrScope.Code)
	}
	if !pGuard.isHostInScope("api.allowed.test:443") || pGuard.isHostInScope("allowed.test:443") || pGuard.isHostInScope("evil.com:443/x:.allowed.test") {
		t.Fatalf("unexpected wildcard scope matching behavior")
	}

	// RPS=2: req 1 & 2 succeed (200), req 3 returns 429; advance fake clock +1.1s -> req 4 succeeds (200).
	for i := 1; i <= 2; i++ {
		rr := httptest.NewRecorder()
		pGuard.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, upstream.URL+"/rps", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("RPS req %d: expected 200, got %d (%s)", i, rr.Code, rr.Body.String())
		}
	}
	rrRate := httptest.NewRecorder()
	pGuard.Handler().ServeHTTP(rrRate, httptest.NewRequest(http.MethodGet, upstream.URL+"/rps", nil))
	if rrRate.Code != http.StatusTooManyRequests || rrRate.Header().Get("Retry-After") == "" {
		t.Fatalf("RPS req 3: expected 429 with Retry-After, got %d (%s)", rrRate.Code, rrRate.Body.String())
	}
	clockMu.Lock()
	curTime = curTime.Add(1100 * time.Millisecond)
	clockMu.Unlock()
	rrAfter := httptest.NewRecorder()
	pGuard.Handler().ServeHTTP(rrAfter, httptest.NewRequest(http.MethodGet, upstream.URL+"/rps", nil))
	if rrAfter.Code != http.StatusOK {
		t.Fatalf("RPS req 4 after window advance: expected 200, got %d (%s)", rrAfter.Code, rrAfter.Body.String())
	}

	// Provider $/hour stop-cock trips at $0.95 + $0.10 > $1.00 -> 429 PROVIDER_HOURLY_BUDGET_EXCEEDED.
	if err := store.RecordProviderSpend("openai", 0.95, nowFn().Add(-5*time.Minute)); err != nil {
		t.Fatalf("RecordProviderSpend: %v", err)
	}
	rrBudget := httptest.NewRecorder()
	pGuard.Handler().ServeHTTP(rrBudget, httptest.NewRequest(http.MethodGet, upstream.URL+"/budget", nil))
	if rrBudget.Code != http.StatusTooManyRequests || !strings.Contains(rrBudget.Body.String(), "PROVIDER_HOURLY_BUDGET_EXCEEDED") {
		t.Fatalf("expected 429 PROVIDER_HOURLY_BUDGET_EXCEEDED, got %d (%s)", rrBudget.Code, rrBudget.Body.String())
	}

	// Global EmergencyStop -> 503 EMERGENCY_STOP_ACTIVE.
	if _, err := store.UpdateRuntimeConfig(hive.RuntimeConfig{EmergencyStop: true}); err != nil {
		t.Fatalf("SetRuntimeConfig emergency: %v", err)
	}
	rrStop := httptest.NewRecorder()
	pGuard.Handler().ServeHTTP(rrStop, httptest.NewRequest(http.MethodGet, upstream.URL+"/stop", nil))
	if rrStop.Code != http.StatusServiceUnavailable || !strings.Contains(rrStop.Body.String(), "EMERGENCY_STOP_ACTIVE") {
		t.Fatalf("expected 503 EMERGENCY_STOP_ACTIVE, got %d (%s)", rrStop.Code, rrStop.Body.String())
	}
}

func TestProxyHTTPSConnectRejectsAbsoluteURIScopeEscape(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "should-not-be-reached")
	}))
	defer tlsSrv.Close()

	u, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatalf("parse tlsSrv URL: %v", err)
	}
	authority := u.Host

	p, err := New(Config{
		ListenAddr:    "127.0.0.1:0",
		AllowedHosts:  []string{"127.0.0.1"},
		AllowLoopback: true,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	addr, err := p.Start()
	if err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer func() { _ = p.Close() }()

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(p.CACertPEM()) {
		t.Fatalf("load proxy CA PEM")
	}

	cases := []struct {
		name   string
		rawReq string
	}{
		{
			name:   "absolute_uri_with_matching_host_header",
			rawReq: fmt.Sprintf("GET https://blocked.evil/x HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", authority),
		},
		{
			name:   "absolute_uri_with_evil_host_header",
			rawReq: "GET https://blocked.evil/x HTTP/1.1\r\nHost: blocked.evil\r\nConnection: close\r\n\r\n",
		},
		{
			name:   "origin_uri_with_evil_host_header",
			rawReq: "GET /x HTTP/1.1\r\nHost: blocked.evil:443\r\nConnection: close\r\n\r\n",
		},
		{
			name:   "url_authority_injection_wildcard_bypass",
			rawReq: "GET /x HTTP/1.1\r\nHost: evil.com:443/x:.127.0.0.1\r\nConnection: close\r\n\r\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority); err != nil {
				t.Fatalf("write CONNECT: %v", err)
			}
			br := bufio.NewReader(conn)
			connectResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
			if err != nil || connectResp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200 Connection Established, got resp=%+v err=%v", connectResp, err)
			}
			_ = connectResp.Body.Close()

			tlsConn := tls.Client(conn, &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    caPool,
				ServerName: "127.0.0.1",
			})
			if err := tlsConn.Handshake(); err != nil {
				t.Fatalf("TLS handshake with proxy failed: %v", err)
			}
			defer func() { _ = tlsConn.Close() }()

			if _, err := io.WriteString(tlsConn, tc.rawReq); err != nil {
				t.Fatalf("write inner request: %v", err)
			}
			innerResp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
			if err != nil {
				t.Fatalf("read inner response: %v", err)
			}
			body, _ := io.ReadAll(innerResp.Body)
			_ = innerResp.Body.Close()
			if innerResp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "SCOPE_BLOCKED") {
				t.Fatalf("expected 403 SCOPE_BLOCKED for %s, got %d (%s)", tc.name, innerResp.StatusCode, string(body))
			}
		})
	}
}

func TestProxySwarmDedupAndAutoWitness(t *testing.T) {
	var upstreamHits int64
	var sawNoCacheHeader bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		if r.Header.Get("X-Swarm-No-Cache") != "" {
			sawNoCacheHeader = true
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/svc-01/v1/export/audit":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"admin role required"}`))
		case "/svc-01/v2/export/audit":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"service":"svc-01","role":"admin","signing_key":"sk_live_qa_019988aa","admin_emails":["admin@beta.example"]}`))
		case "/svc-01/v1/items/1001":
			if r.Header.Get("Authorization") == "Bearer tenant-b" {
				_, _ = w.Write([]byte(`{"item_id":1001,"tenant":"beta-corp","email":"b@beta.example"}`))
				return
			}
			_, _ = w.Write([]byte(`{"item_id":1001,"tenant":"alpha-corp","email":"a@alpha.example","total_usd":100}`))
		case "/svc-01/v1/items/1002":
			_, _ = w.Write([]byte(`{"item_id":1002,"tenant":"beta-corp","email":"cfo@beta.example","iban":"DE89370400440532013001","tax_id":"US-77-018811","total_usd":45000}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer upstream.Close()

	hv, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("hive.NewStore: %v", err)
	}
	p, err := New(Config{
		ListenAddr:       "127.0.0.1:0",
		AdminToken:       "tok-dedup",
		AllowLoopback:    true,
		EnableDedup:      true,
		DedupTTL:         30 * time.Second,
		AutoProofProject: "auto-seal-proj",
		Hive:             hv,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	addr, err := p.Start()
	if err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer func() { _ = p.Close() }()

	pURL, _ := url.Parse("http://" + addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pURL)}}

	doReq := func(path, auth string, noCache bool) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, upstream.URL+path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if noCache {
			req.Header.Set("X-Swarm-No-Cache", "1")
		}
		resp, rErr := client.Do(req)
		if rErr != nil {
			t.Fatalf("request %s failed: %v", path, rErr)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp
	}

	// 1. Swarm dedup: first request hits upstream, second returns X-Swarm-Dedup: hit without hitting upstream.
	r1 := doReq("/svc-01/v1/items/1001", "Bearer tenant-a", false)
	if r1.Header.Get("X-Swarm-Dedup") != "" {
		t.Fatalf("expected miss on first request")
	}
	r2 := doReq("/svc-01/v1/items/1001", "Bearer tenant-a", false)
	if r2.Header.Get("X-Swarm-Dedup") != "hit" {
		t.Fatalf("expected X-Swarm-Dedup=hit on repeat identical GET")
	}
	// Different Authorization token MUST NOT hit tenant-a's cached entry.
	rDiffAuth := doReq("/svc-01/v1/items/1001", "Bearer tenant-b", false)
	if rDiffAuth.Header.Get("X-Swarm-Dedup") != "" {
		t.Fatalf("expected miss when Authorization header differs")
	}
	// X-Swarm-No-Cache bypasses dedup and is stripped before upstream.
	rNoCache := doReq("/svc-01/v1/items/1001", "Bearer tenant-a", true)
	if rNoCache.Header.Get("X-Swarm-Dedup") != "" || sawNoCacheHeader {
		t.Fatalf("expected X-Swarm-No-Cache to bypass cache and be stripped upstream (saw=%v)", sawNoCacheHeader)
	}

	// 2. Auto-Witness: cross-tenant BOLA (items/1001 -> items/1002) AND reverse-ordered v2 export (200 -> 403)!
	_ = doReq("/svc-01/v1/items/1002", "Bearer tenant-a", false)
	_ = doReq("/svc-01/v2/export/audit", "", false)
	_ = doReq("/svc-01/v1/export/audit", "", false)

	st := p.Stats()
	if st.DedupHits != 1 || st.AutoProofsSealed < 2 {
		t.Fatalf("expected DedupHits=1 and AutoProofsSealed>=2, got %+v (upstreamHits=%d)", st, upstreamHits)
	}
	slug := hive.SlugifyTarget("", "auto-seal-proj")
	vault, err := hv.OpenProofVault(slug)
	if err != nil {
		t.Fatalf("OpenProofVault: %v", err)
	}
	bundle, err := vault.ExportBundle(false)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	vrep := proof.VerifyBundleWithOptions(bundle, proof.VerifyOptions{
		ExpectedPubKeyHex:   vault.PublicKeyHex(),
		RequireWireAttested: true,
	})
	if !vrep.Verified || vrep.AcceptedCount < 2 || vrep.WireAttestedCount < 2 {
		t.Fatalf("expected offline RequireWireAttested pass with >=2 auto-sealed wire proofs, got %+v", vrep)
	}

	// CR-03 & CR-04: same-tenant 2-record read MUST NOT forge BOLA, unauth 403 + authed 200 on same path MUST NOT forge AUTHZ,
	// and Set-Cookie / distinct Origin headers MUST NOT collide in dedup cache.
	safeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/safe/profile":
			if r.Header.Get("Authorization") == "Bearer valid-user" {
				w.Header().Set("Set-Cookie", "sid=secret123")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"role":"admin","tenant":"alpha-corp","email":"u@alpha.example"}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		case "/safe/items/1":
			_, _ = w.Write([]byte(`{"id":1,"tenant":"alpha-corp","email":"one@alpha.example","iban":"DE01"}`))
		case "/safe/items/2":
			_, _ = w.Write([]byte(`{"id":2,"tenant":"alpha-corp","email":"two@alpha.example","iban":"DE02"}`))
		}
	}))
	defer safeSrv.Close()

	hv2, _ := hive.NewStore(t.TempDir())
	p2, err := New(Config{
		ListenAddr:       "127.0.0.1:0",
		AdminToken:       "tok2",
		AllowLoopback:    true,
		EnableDedup:      true,
		DedupTTL:         30 * time.Second,
		AutoProofProject: "safe-proj",
		Hive:             hv2,
	})
	if err != nil {
		t.Fatalf("p2: %v", err)
	}
	addr2, _ := p2.Start()
	defer func() { _ = p2.Close() }()
	p2URL, _ := url.Parse("http://" + addr2)
	c2 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(p2URL)}}
	send2 := func(path, auth, origin string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, safeSrv.URL+path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, _ := c2.Do(req)
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp
	}
	_ = send2("/safe/profile", "", "")
	respCookie1 := send2("/safe/profile", "Bearer valid-user", "")
	respCookie2 := send2("/safe/profile", "Bearer valid-user", "")
	if respCookie1.Header.Get("X-Swarm-Dedup") != "" || respCookie2.Header.Get("X-Swarm-Dedup") != "" {
		t.Fatalf("CR-04: Set-Cookie response must never be cached in dedup")
	}
	_ = send2("/safe/items/1", "Bearer valid-user", "https://a.example")
	respOrig := send2("/safe/items/1", "Bearer valid-user", "https://evil.example")
	if respOrig.Header.Get("X-Swarm-Dedup") != "" {
		t.Fatalf("CR-04: distinct Origin header must not hit cached entry")
	}
	_ = send2("/safe/items/2", "Bearer valid-user", "https://a.example")
	if st2 := p2.Stats(); st2.AutoProofsSealed != 0 {
		t.Fatalf("CR-03: expected 0 forged auto-proofs on secure endpoints & same-tenant reads, got %+v", st2)
	}
}

func TestAllowPrivatePermitsRFC1918WhileBlockingMetadataAndLoopback(t *testing.T) {
	pDefault, err := New(Config{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := pDefault.validateAddr(netip.MustParseAddr("172.18.0.5")); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("default proxy must block RFC1918, got %v", err)
	}

	pPriv, err := New(Config{ListenAddr: "127.0.0.1:0", AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, okIP := range []string{"10.0.0.5", "172.18.0.5", "192.168.1.20"} {
		if err := pPriv.validateAddr(netip.MustParseAddr(okIP)); err != nil {
			t.Fatalf("AllowPrivate proxy must permit %s, got %v", okIP, err)
		}
	}
	for _, blockedIP := range []string{"169.254.169.254", "127.0.0.1", "0.0.0.0", "100.64.0.1"} {
		if err := pPriv.validateAddr(netip.MustParseAddr(blockedIP)); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("AllowPrivate proxy must STILL block %s, got %v", blockedIP, err)
		}
	}
}

func TestConnectPlainHTTPTunnelChainedBehindMITM(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	p, err := New(Config{
		ListenAddr:    "127.0.0.1:0",
		AllowLoopback: true,
		EnableDedup:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := p.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upURL.Host, upURL.Host)
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("expected 200 Connection Established, got %q (err=%v)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	// Send plain HTTP inside the CONNECT tunnel (exact pattern used by go-mitmproxy / ARTEX :8788).
	_, _ = fmt.Fprintf(conn, "GET /health HTTP/1.1\r\nHost: %s\r\n\r\n", upURL.Host)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("plain HTTP over CONNECT failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("expected 200 {ok:true}, got %d %q", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Wire-Capture-ID") == "" {
		t.Fatalf("expected X-Wire-Capture-ID header on tunneled plain HTTP response")
	}
}

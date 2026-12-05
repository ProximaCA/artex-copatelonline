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

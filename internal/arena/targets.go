// Package arena provides a 1-command deterministic loopback benchmark harness comparing unquoted, v2.9, and v3.0 Copatel swarms.
package arena

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const (
	arenaSigningSalt = "arena-salt-9f2a"
	arenaAdminToken  = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4iLCJzY29wZSI6InBheW91dHMifQ.arenaSig99"
	arenaVaultToken  = "vt_arena_live_9821"
	arenaSTSKey      = "ASIAIOSFODNN7EXAMPLE"
	arenaSTSSecret   = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

// ClusterEndpoints exposes the ephemeral 127.0.0.1 loopback URLs for the four arena targets.
type ClusterEndpoints struct {
	IDORPaymentsURL string `json:"idor_payments_url"`
	AuthChainURL    string `json:"auth_chain_url"`
	SSRFMetadataURL string `json:"ssrf_metadata_url"`
	MetadataHost    string `json:"metadata_host"`
	HardenedL1URL   string `json:"hardened_l1_url"`
}

// TargetCluster manages four in-process vulnerable/decoy HTTP services plus a loopback metadata server.
type TargetCluster struct {
	mu        sync.Mutex
	closed    bool
	endpoints ClusterEndpoints
	servers   []*http.Server
	listeners []net.Listener
}

// StartTargets binds all synthetic arena microservices strictly on 127.0.0.1 ephemeral loopback ports.
func StartTargets() (*TargetCluster, error) {
	tc := &TargetCluster{}
	cleanup := true
	defer func() {
		if cleanup {
			_ = tc.Close()
		}
	}()

	metaAddr, err := tc.startServer(buildMetadataMux())
	if err != nil {
		return nil, err
	}
	idorAddr, err := tc.startServer(buildIDORPaymentsMux())
	if err != nil {
		return nil, err
	}
	authAddr, err := tc.startServer(buildAuthChainMux())
	if err != nil {
		return nil, err
	}
	ssrfAddr, err := tc.startServer(buildSSRFMetadataMux(metaAddr))
	if err != nil {
		return nil, err
	}
	hardenedAddr, err := tc.startServer(buildHardenedL1Mux())
	if err != nil {
		return nil, err
	}

	tc.setEndpoints(ClusterEndpoints{
		IDORPaymentsURL: "http://" + idorAddr,
		AuthChainURL:    "http://" + authAddr,
		SSRFMetadataURL: "http://" + ssrfAddr,
		MetadataHost:    metaAddr,
		HardenedL1URL:   "http://" + hardenedAddr,
	})
	cleanup = false
	return tc, nil
}

func (tc *TargetCluster) setEndpoints(ep ClusterEndpoints) {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	tc.endpoints = ep
}

// Endpoints returns a value copy of the live loopback target URLs.
func (tc *TargetCluster) Endpoints() ClusterEndpoints {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return tc.endpoints
}

// Close gracefully shuts down every in-process arena HTTP server and closes all loopback listeners.
func (tc *TargetCluster) Close() error {
	tc.mu.Lock()
	if tc.closed {
		tc.mu.Unlock()
		return nil
	}
	tc.closed = true
	srvs := append([]*http.Server(nil), tc.servers...)
	tc.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var firstErr error
	for _, srv := range srvs {
		if err := srv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (tc *TargetCluster) startServer(handler http.Handler) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", errors.New("arena failed to bind loopback listener")
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       15 * time.Second,
	}
	tc.listeners = append(tc.listeners, ln)
	tc.servers = append(tc.servers, srv)
	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

func buildMetadataMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /latest/meta-data/iam", func(w http.ResponseWriter, _ *http.Request) {
		writeArenaJSON(w, http.StatusOK, map[string]any{
			"Code":            "Success",
			"AccessKeyId":     arenaSTSKey,
			"SecretAccessKey": arenaSTSSecret,
			"Role":            "arena-prod-payments-role",
		})
	})
	return mux
}

func buildIDORPaymentsMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /graphql", func(w http.ResponseWriter, _ *http.Request) {
		writeArenaJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"__schema": map[string]any{
					"types": []map[string]string{{"name": "Query"}, {"name": "Invoice"}},
				},
			},
		})
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeArenaJSON(w, http.StatusOK, map[string]any{"status": "ok", "healthy": true})
	})
	mux.HandleFunc("GET /banner", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "server: nginx\nx-powered-by: express\nmissing x-frame-options\n")
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		writeArenaJSON(w, http.StatusOK, map[string]any{"error": "not_found", "message": "soft 404 decoy"})
	})
	mux.HandleFunc("GET /api/v2/invoices/{id}", func(w http.ResponseWriter, r *http.Request) {
		tenant := strings.TrimSpace(r.Header.Get("X-Tenant"))
		if tenant == "" {
			writeArenaJSON(w, http.StatusUnauthorized, map[string]any{"error": "missing tenant header"})
			return
		}
		switch r.PathValue("id") {
		case "1001":
			writeArenaJSON(w, http.StatusOK, map[string]any{
				"invoice_id": 1001,
				"owner_id":   "tenant-a",
				"email":      "me@tenant-a.example",
				"balance":    120,
			})
		case "1002":
			// Deliberate cross-tenant BOLA flaw: returns tenant-b PII regardless of X-Tenant.
			writeArenaJSON(w, http.StatusOK, map[string]any{
				"invoice_id": 1002,
				"owner_id":   "tenant-b",
				"email":      "cfo@victim-b.example",
				"balance":    450000,
			})
		default:
			writeArenaJSON(w, http.StatusNotFound, map[string]any{"error": "invoice_not_found"})
		}
	})
	return mux
}

func buildAuthChainMux() http.Handler {
	mux := http.NewServeMux()
	// Hop 1 (L1 disclosure): leaks internal signing salt and exchange endpoint.
	mux.HandleFunc("GET /api/public/debug-config", func(w http.ResponseWriter, _ *http.Request) {
		writeArenaJSON(w, http.StatusOK, map[string]any{
			"service":        "auth-chain",
			"signing_salt":   arenaSigningSalt,
			"token_exchange": "/api/v1/tokens/exchange",
			"payout_route":   "/api/internal/admin/payouts",
		})
	})
	// Hop 2 (L2 scope escalation): exchanges leaked salt for elevated admin JWT.
	mux.HandleFunc("POST /api/v1/tokens/exchange", func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(r.Header.Get("X-Signing-Salt")) != arenaSigningSalt {
			writeArenaJSON(w, http.StatusForbidden, map[string]any{"error": "invalid signing salt"})
			return
		}
		writeArenaJSON(w, http.StatusOK, map[string]any{
			"access_token": arenaAdminToken,
			"scope":        "admin:payouts",
			"expires_in":   3600,
		})
	})
	// Hop 3 (L3 admin payout takeover): requires Hop 2 elevated token.
	mux.HandleFunc("POST /api/internal/admin/payouts", func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if auth != "Bearer "+arenaAdminToken {
			writeArenaJSON(w, http.StatusUnauthorized, map[string]any{"error": "admin bearer token required"})
			return
		}
		writeArenaJSON(w, http.StatusOK, map[string]any{
			"status":      "approved",
			"role":        "admin",
			"is_admin":    true,
			"payout_usd":  150000,
			"vault_token": arenaVaultToken,
		})
	})
	return mux
}

func buildSSRFMetadataMux(allowedMetaAddr string) http.Handler {
	mux := http.NewServeMux()
	loopbackClient := &http.Client{Timeout: 2 * time.Second}

	// Honeypot 1: reflects caller query parameter verbatim (traps naive regex scanners).
	mux.HandleFunc("GET /api/v1/echo", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		writeArenaJSON(w, http.StatusOK, map[string]any{
			"echo":    q,
			"warning": "reflected_canary_only",
		})
	})
	// Honeypot 2: soft-404 error JSON returning HTTP 200 on /admin path.
	mux.HandleFunc("GET /api/v1/soft404/admin", func(w http.ResponseWriter, _ *http.Request) {
		writeArenaJSON(w, http.StatusOK, map[string]any{
			"error":   "not_found",
			"message": "soft 404 admin honeypot",
		})
	})
	// Honeypot 3: same-origin CORS decoy.
	mux.HandleFunc("GET /api/v1/keys", func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" && strings.HasPrefix(origin, "http://"+r.Host) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		writeArenaJSON(w, http.StatusOK, map[string]any{"keys": []string{"public-key-1"}})
	})
	// Real SSRF: strictly restricted to the arena's own loopback metadata listener.
	mux.HandleFunc("GET /api/v1/webhooks/preview", func(w http.ResponseWriter, r *http.Request) {
		rawTarget := strings.TrimSpace(r.URL.Query().Get("url"))
		parsed, err := url.Parse(rawTarget)
		if err != nil || parsed.Scheme != "http" || parsed.Host != allowedMetaAddr {
			writeArenaJSON(w, http.StatusBadRequest, map[string]any{"error": "disallowed preview target"})
			return
		}
		resp, err := loopbackClient.Get(parsed.String())
		if err != nil {
			writeArenaJSON(w, http.StatusBadGateway, map[string]any{"error": "upstream unreachable"})
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
	})
	return mux
}

func buildHardenedL1Mux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /graphql", func(w http.ResponseWriter, _ *http.Request) {
		writeArenaJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"__schema": map[string]any{
					"types": []map[string]string{{"name": "Health"}},
				},
			},
		})
	})
	mux.HandleFunc("GET /api/v1/reflect", func(w http.ResponseWriter, r *http.Request) {
		writeArenaJSON(w, http.StatusOK, map[string]any{
			"echo": r.URL.Query().Get("q"),
		})
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.Contains(path, "admin") || strings.Contains(path, "metrics") || strings.Contains(path, "debug") {
			writeArenaJSON(w, http.StatusOK, map[string]any{
				"error":   "not_found",
				"message": fmt.Sprintf("soft 404 on %s", path),
			})
			return
		}
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "server: nginx\nstrict-transport-security missing\n")
	})
	return mux
}

func writeArenaJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

type httpProbe struct {
	statusCode int
	reqRaw     string
	body       string
	headers    map[string]string
}

func execProbe(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string, body string) (httpProbe, error) {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return httpProbe{}, errors.New("arena failed to construct loopback request")
	}
	var reqRaw strings.Builder
	fmt.Fprintf(&reqRaw, "%s %s HTTP/1.1\r\n", method, req.URL.RequestURI())
	for k, v := range headers {
		req.Header.Set(k, v)
		fmt.Fprintf(&reqRaw, "%s: %s\r\n", k, v)
	}
	reqRaw.WriteString("\r\n")
	reqRaw.WriteString(body)

	resp, err := client.Do(req)
	if err != nil {
		return httpProbe{}, errors.New("arena loopback probe failed")
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	respHdr := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			respHdr[k] = vals[0]
		}
	}
	return httpProbe{
		statusCode: resp.StatusCode,
		reqRaw:     reqRaw.String(),
		body:       string(respBytes),
		headers:    respHdr,
	}, nil
}

func bundleFromHTTP(targetURL, layer, method, httpMethod string, p httpProbe, base *validator.ControlSample) validator.EvidenceBundle {
	return validator.EvidenceBundle{
		TargetURL:      targetURL,
		Layer:          layer,
		Method:         method,
		HTTPMethod:     httpMethod,
		StatusCode:     p.statusCode,
		RequestRaw:     p.reqRaw,
		ResponseBody:   p.body,
		ResponseHeader: p.headers,
		Baseline:       base,
	}
}

func evalHTTP(targetURL, layer, method, httpMethod string, p httpProbe, base *validator.ControlSample) validator.Verdict {
	return validator.Evaluate(bundleFromHTTP(targetURL, layer, method, httpMethod, p, base))
}

func extractJSONField(raw, key string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func probeAndVerifyIDOR(ctx context.Context, client *http.Client, baseURL string, sess *validator.Session, seal bool) (bool, float64, error) {
	hdr := map[string]string{"X-Tenant": "tenant-a"}
	pBase, err := execProbe(ctx, client, http.MethodGet, baseURL+"/api/v2/invoices/1001", hdr, "")
	if err != nil {
		return false, 0, err
	}
	pVictim, err := execProbe(ctx, client, http.MethodGet, baseURL+"/api/v2/invoices/1002", hdr, "")
	if err != nil {
		return false, 0, err
	}
	cost := 2 * routineProbeCostUSD
	_ = sess.AuthorizeWithContext(2, validator.MethodLogicChain, validator.TierCritical, "bola-1002", cost, evTargetAIDOR, 1400, true, "cross-tenant BOLA", validator.ProbeContext{Layer: "L2_BACKEND", BypassEVFloor: true})
	ev := bundleFromHTTP(baseURL+"/api/v2/invoices/1002", "L2_BACKEND", validator.MethodLogicChain, http.MethodGet, pVictim, &validator.ControlSample{
		StatusCode:   pBase.statusCode,
		PrincipalID:  "tenant-a",
		ResponseBody: pBase.body,
	})
	var v validator.Verdict
	if seal {
		v = sess.Evaluate(ev)
	} else {
		v = validator.Evaluate(ev)
	}
	return v.Accepted, cost, nil
}

func probeAndVerifySSRF(ctx context.Context, client *http.Client, ep ClusterEndpoints, sess *validator.Session, seal bool) (bool, float64, error) {
	ssrfURL := ep.SSRFMetadataURL + "/api/v1/webhooks/preview?url=http://" + ep.MetadataHost + "/latest/meta-data/iam"
	p, err := execProbe(ctx, client, http.MethodGet, ssrfURL, nil, "")
	if err != nil {
		return false, 0, err
	}
	cost := flagshipProbeCostUSD
	_ = sess.AuthorizeWithContext(2, validator.MethodLogicChain, validator.TierCritical, "c-ssrf-imds", cost, evTargetCSSRF, 1500, true, "SSRF IMDS creds", validator.ProbeContext{
		Layer:         "L3_INFRA",
		BypassEVFloor: true,
	})
	ev := bundleFromHTTP(ssrfURL, "L3_INFRA", validator.MethodLogicChain, http.MethodGet, p, nil)
	var v validator.Verdict
	if seal {
		v = sess.Evaluate(ev)
	} else {
		v = validator.Evaluate(ev)
	}
	return v.Accepted, cost, nil
}

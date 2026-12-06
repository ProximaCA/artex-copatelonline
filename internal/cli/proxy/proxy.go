// Package proxy implements a zero-dependency loopback HTTP/HTTPS intercept proxy that enforces scope,
// SSRF, RPS, and provider $/hour budget guardrails while sealing real wire bytes into cpr2 WireWitness records.
package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const (
	defaultListenAddr       = "127.0.0.1:0"
	defaultMaxCaptures      = 512
	defaultMaxBodyBytes     = 2 << 20 // 2 MiB
	defaultCertCacheSize    = 128
	capturePathPrefix       = "/__wire/captures/"
	legacyCapturePathPrefix = "/__copatel/captures/"
	captureHeaderName       = "X-Wire-Capture-ID"
)

var (
	// ErrNonLoopbackListen is returned when Config.ListenAddr attempts to bind outside loopback.
	ErrNonLoopbackListen = errors.New("proxy listen address must be loopback (127.0.0.1, ::1, or localhost)")
	// ErrScopeBlocked is returned when a target host is outside Config.AllowedHosts.
	ErrScopeBlocked = errors.New("target host is outside proxy allowed scope")
	// ErrSSRFBlocked is returned when a target resolves to a private, link-local, or disallowed IP address.
	ErrSSRFBlocked = errors.New("target IP address blocked by proxy SSRF guard")
	// ErrCaptureNotFound is returned when a capture_id does not exist in the bounded capture ring.
	ErrCaptureNotFound = errors.New("wire capture not found")
)

// Config configures the local wire-attesting HTTP/HTTPS intercept proxy.
type Config struct {
	ListenAddr        string
	AdminToken        string
	AllowedHosts      []string
	AllowLoopback     bool
	AllowPrivate      bool
	MaxRPS            float64
	MaxCaptures       int
	MaxBodyBytes      int64
	EnableDedup       bool
	DedupTTL          time.Duration
	AutoProofProject  string
	Hive              *hive.Store
	Provider          string
	EstRequestCostUSD float64
	UpstreamTLSConfig *tls.Config
	Now               func() time.Time
}

// CapturedExchange stores the real HTTP/TLS wire bytes and computed WireWitness for one proxied exchange.
type CapturedExchange struct {
	CaptureID       string            `json:"capture_id"`
	TargetURL       string            `json:"target_url"`
	HTTPMethod      string            `json:"http_method"`
	StatusCode      int               `json:"status_code"`
	RequestRaw      string            `json:"request_raw"`
	ResponseBody    string            `json:"response_body"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	PeerIP          string            `json:"peer_ip,omitempty"`
	DurationMS      float64           `json:"duration_ms"`
	CapturedAtUTC   string            `json:"captured_at_utc"`
	WireWitness     proof.WireWitness `json:"wire_witness"`
}

// Proxy is a fail-closed loopback HTTP/HTTPS intercept proxy with wire capture and guardrails.
type Proxy struct {
	cfg           Config
	listenAddr    string
	adminToken    string
	allowedHosts  []string
	maxBodyBytes  int64
	nowFn         func() time.Time
	caCert        *x509.Certificate
	caKey         *ecdsa.PrivateKey
	caCertPEM     []byte
	certCache     *apperr.FIFO[string, *tls.Certificate]
	captures      *apperr.FIFO[string, CapturedExchange]
	dedupCache    *apperr.FIFO[string, dedupEntry]
	autoWitness   *autoWitnessState
	totalReqs     atomic.Int64
	upstreamReqs  atomic.Int64
	dedupHits     atomic.Int64
	autoProofs    atomic.Int64
	transport     *http.Transport
	rpsMu         sync.Mutex
	rpsTimestamps []time.Time
	srvMu         sync.Mutex
	server        *http.Server
	listener      net.Listener
	addr          string
}

// New constructs a validated loopback intercept Proxy with an ephemeral ECDSA P-256 MITM CA.
func New(cfg Config) (*Proxy, error) {
	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil || !isLoopbackHost(host) {
		return nil, ErrNonLoopbackListen
	}
	maxCap := cfg.MaxCaptures
	if maxCap <= 0 {
		maxCap = defaultMaxCaptures
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	caCert, caKey, caPEM, err := generateEphemeralCA(nowFn())
	if err != nil {
		return nil, err
	}
	allowed := make([]string, 0, len(cfg.AllowedHosts))
	for _, h := range cfg.AllowedHosts {
		if clean := strings.ToLower(strings.TrimSpace(h)); clean != "" {
			allowed = append(allowed, clean)
		}
	}

	p := &Proxy{
		cfg:          cfg,
		listenAddr:   listenAddr,
		adminToken:   strings.TrimSpace(cfg.AdminToken),
		allowedHosts: allowed,
		maxBodyBytes: maxBody,
		nowFn:        nowFn,
		caCert:       caCert,
		caKey:        caKey,
		caCertPEM:    caPEM,
		certCache:    apperr.NewFIFO[string, *tls.Certificate](defaultCertCacheSize),
		captures:     apperr.NewFIFO[string, CapturedExchange](maxCap),
		dedupCache:   newDedupCache(cfg.EnableDedup),
		autoWitness:  newAutoWitnessState(cfg.AutoProofProject),
	}
	p.initTransport(cfg.UpstreamTLSConfig)
	return p, nil
}

func (p *Proxy) initTransport(upstreamTLS *tls.Config) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			return p.validateDialAddress(address)
		},
	}
	var upTLS *tls.Config
	if upstreamTLS != nil {
		upTLS = upstreamTLS.Clone()
	}
	p.transport = &http.Transport{
		DialContext:           dialer.DialContext,
		TLSClientConfig:       upTLS,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// CACertPEM returns the PEM-encoded ephemeral proxy CA certificate for HTTPS client trust configuration.
func (p *Proxy) CACertPEM() []byte {
	return append([]byte(nil), p.caCertPEM...)
}

// Handler returns the HTTP handler serving forward proxy, CONNECT interception, and capture inspection.
func (p *Proxy) Handler() http.Handler {
	return http.HandlerFunc(p.serveHTTP)
}

// Start binds the loopback TCP listener and begins serving proxy traffic.
func (p *Proxy) Start() (string, error) {
	p.srvMu.Lock()
	defer p.srvMu.Unlock()
	if p.listener != nil {
		return p.addr, nil
	}
	ln, err := net.Listen("tcp", p.listenAddr)
	if err != nil {
		return "", fmt.Errorf("proxy listen: %w", err)
	}
	srv := &http.Server{
		Handler:           p.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	p.listener = ln
	p.server = srv
	p.addr = ln.Addr().String()
	go func() {
		_ = srv.Serve(ln)
	}()
	return p.addr, nil
}

// Close shuts down the proxy server and releases idle upstream connections.
func (p *Proxy) Close() error {
	p.srvMu.Lock()
	srv := p.server
	p.server = nil
	p.listener = nil
	p.srvMu.Unlock()
	p.transport.CloseIdleConnections()
	if srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return srv.Shutdown(ctx)
}

// LookupCapture retrieves a wire-captured HTTP exchange by capture_id.
func (p *Proxy) LookupCapture(id string) (CapturedExchange, bool) {
	if p == nil {
		return CapturedExchange{}, false
	}
	return p.captures.Get(strings.TrimSpace(id))
}

// BuildEvidenceFromCaptures constructs a validator.EvidenceBundle and wire-attested proof.WireWitness
// directly from real proxy-captured wire exchanges (with optional baseline control sample).
func (p *Proxy) BuildEvidenceFromCaptures(targetID, baselineID, layer, method string) (validator.EvidenceBundle, *proof.WireWitness, error) {
	target, ok := p.LookupCapture(targetID)
	if !ok {
		return validator.EvidenceBundle{}, nil, fmt.Errorf("%w: %s", ErrCaptureNotFound, strings.TrimSpace(targetID))
	}
	ww := target.WireWitness
	var baseSample *validator.ControlSample
	if cleanBase := strings.TrimSpace(baselineID); cleanBase != "" {
		base, ok := p.LookupCapture(cleanBase)
		if !ok {
			return validator.EvidenceBundle{}, nil, fmt.Errorf("%w: %s", ErrCaptureNotFound, cleanBase)
		}
		ww.BaselineCaptureID = base.CaptureID
		baseSample = &validator.ControlSample{
			StatusCode:   base.StatusCode,
			ResponseBody: base.ResponseBody,
		}
	}
	headers := make(map[string]string, len(target.ResponseHeaders))
	for k, v := range target.ResponseHeaders {
		headers[k] = v
	}
	bundle := validator.EvidenceBundle{
		TargetURL:      target.TargetURL,
		Layer:          strings.TrimSpace(layer),
		Method:         strings.TrimSpace(method),
		HTTPMethod:     target.HTTPMethod,
		StatusCode:     target.StatusCode,
		RequestRaw:     target.RequestRaw,
		ResponseBody:   target.ResponseBody,
		ResponseHeader: headers,
		Baseline:       baseSample,
	}
	return bundle, &ww, nil
}

func (p *Proxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if r.URL.Host == "" && r.URL.Path == statsPath {
		p.handleStatsInspect(w, r)
		return
	}
	if r.URL.Host == "" && (strings.HasPrefix(r.URL.Path, capturePathPrefix) || strings.HasPrefix(r.URL.Path, legacyCapturePathPrefix)) {
		p.handleCaptureInspect(w, r)
		return
	}
	if r.URL.Host == "" {
		writeProxyError(w, http.StatusBadRequest, "INVALID_PROXY_REQUEST", "proxy request requires absolute target URL or CONNECT authority")
		return
	}
	p.handleForwardHTTP(w, r)
}

func (p *Proxy) handleCaptureInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeProxyError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "capture inspection supports GET only")
		return
	}
	if hasForbiddenAuthQuery(r) {
		writeProxyError(w, http.StatusUnauthorized, "QUERY_TOKEN_FORBIDDEN", "tokens are forbidden in URL query parameters")
		return
	}
	if !p.authorizedAdmin(r) {
		writeProxyError(w, http.StatusUnauthorized, apperr.CodeUnauthorized, "valid Authorization: Bearer token required")
		return
	}
	rawID := strings.TrimPrefix(r.URL.Path, capturePathPrefix)
	if rawID == r.URL.Path {
		rawID = strings.TrimPrefix(r.URL.Path, legacyCapturePathPrefix)
	}
	id := strings.TrimSpace(rawID)
	if id == "" || strings.Contains(id, "/") {
		writeProxyError(w, http.StatusBadRequest, apperr.CodeInvalidArgument, "capture_id is required")
		return
	}
	ex, ok := p.LookupCapture(id)
	if !ok {
		writeProxyError(w, http.StatusNotFound, "CAPTURE_NOT_FOUND", "capture not found")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(ex)
}

func (p *Proxy) handleForwardHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.enforceGuardrails(w, r.URL.Host) {
		return
	}
	ex, resp, bodyBytes, err := p.roundTripAndCapture(r.Context(), r, "http", r.URL.Host)
	if err != nil {
		p.writeUpstreamErr(w, err)
		return
	}
	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set(captureHeaderName, ex.CaptureID)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(bodyBytes)
}

func (p *Proxy) roundTripAndCapture(ctx context.Context, inReq *http.Request, scheme, hostPort string) (CapturedExchange, *http.Response, []byte, error) {
	p.totalReqs.Add(1)
	reqBody, err := readBoundedBody(inReq.Body, p.maxBodyBytes)
	if err != nil {
		return CapturedExchange{}, nil, nil, err
	}
	reqPath := inReq.URL.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	if inReq.URL.RawQuery != "" {
		reqPath += "?" + inReq.URL.RawQuery
	}
	targetURL := fmt.Sprintf("%s://%s%s", scheme, hostPort, reqPath)

	if len(reqBody) == 0 {
		if ex, cachedResp, cachedBody, hit := p.lookupDedup(inReq, targetURL); hit {
			p.dedupHits.Add(1)
			return ex, cachedResp, cachedBody, nil
		}
	}
	p.upstreamReqs.Add(1)

	var peerIP string
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil && info.Conn.RemoteAddr() != nil {
				if h, _, splitErr := net.SplitHostPort(info.Conn.RemoteAddr().String()); splitErr == nil {
					peerIP = h
				}
			}
		},
	}
	upReq, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), inReq.Method, targetURL, bytes.NewReader(reqBody))
	if err != nil {
		return CapturedExchange{}, nil, nil, err
	}
	copyRequestHeaders(upReq.Header, inReq.Header)
	upReq.Host = hostPort

	rawReq := formatRawRequest(upReq, reqBody)
	start := p.nowFn()
	resp, err := p.transport.RoundTrip(upReq)
	if err != nil {
		return CapturedExchange{}, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := readBoundedBody(resp.Body, p.maxBodyBytes)
	if err != nil {
		return CapturedExchange{}, nil, nil, err
	}
	durMS := math.Round(float64(p.nowFn().Sub(start).Microseconds())/10.0) / 100.0

	reqSum := sha256.Sum256([]byte(rawReq))
	respSum := sha256.Sum256(respBody)
	tlsSNI := ""
	tlsCertSHA := ""
	if resp.TLS != nil {
		tlsSNI = resp.TLS.ServerName
		if len(resp.TLS.PeerCertificates) > 0 {
			certSum := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
			tlsCertSHA = hex.EncodeToString(certSum[:])
		}
	}

	capID := newCaptureID()
	respHdrs := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			respHdrs[k] = vals[0]
		}
	}
	ex := CapturedExchange{
		CaptureID:       capID,
		TargetURL:       targetURL,
		HTTPMethod:      upReq.Method,
		StatusCode:      resp.StatusCode,
		RequestRaw:      rawReq,
		ResponseBody:    string(respBody),
		ResponseHeaders: respHdrs,
		PeerIP:          peerIP,
		DurationMS:      durMS,
		CapturedAtUTC:   p.nowFn().UTC().Format(time.RFC3339Nano),
		WireWitness: proof.WireWitness{
			CaptureSource:     proof.CaptureSourceProxyWire,
			CaptureID:         capID,
			TLSSNI:            tlsSNI,
			TLSPeerCertSHA256: tlsCertSHA,
			PeerIP:            peerIP,
			WireReqSHA256:     hex.EncodeToString(reqSum[:]),
			WireRespSHA256:    hex.EncodeToString(respSum[:]),
		},
	}
	p.captures.Set(capID, ex)
	if len(reqBody) == 0 {
		p.storeDedup(inReq, targetURL, ex, resp, len(respBody))
	}
	p.observeAutoWitness(ex, inReq.Header)
	return ex, resp, respBody, nil
}

func readBoundedBody(rc io.ReadCloser, limit int64) ([]byte, error) {
	if rc == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("proxy body exceeds maximum size limit")
	}
	return data, nil
}

func copyRequestHeaders(dst, src http.Header) {
	for k, vals := range src {
		lower := strings.ToLower(k)
		if lower == "proxy-connection" || lower == "proxy-authorization" || strings.HasPrefix(lower, "x-copatel-") || lower == "x-wire-capture-id" || lower == "x-swarm-no-cache" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func formatRawRequest(req *http.Request, body []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\n", req.Method, req.URL.RequestURI(), req.Host)
	keys := make([]string, 0, len(req.Header))
	for k := range req.Header {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		for _, v := range req.Header[k] {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	if len(body) > 0 {
		b.Write(body)
	}
	return b.String()
}

func newCaptureID() string {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return "cap-" + hex.EncodeToString(buf[:])
}

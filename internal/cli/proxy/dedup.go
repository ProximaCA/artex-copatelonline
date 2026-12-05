package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const (
	defaultDedupTTL     = 60 * time.Second
	defaultDedupEntries = 2048
	maxDedupBodyBytes   = 256 << 10 // 256 KiB cap prevents unbounded heap growth in swarm dedup cache
	dedupHeaderName     = "X-Swarm-Dedup"
	noCacheHeaderName   = "X-Swarm-No-Cache"
	statsPath           = "/__wire/stats"
	maxAutoBuckets      = 512
)

// Stats summarizes live proxy traffic, swarm dedup savings, and auto-sealed wire proofs.
type Stats struct {
	TotalRequests    int64  `json:"total_requests"`
	UpstreamRequests int64  `json:"upstream_requests"`
	DedupHits        int64  `json:"dedup_hits"`
	AutoProofsSealed int64  `json:"auto_proofs_sealed"`
	DedupEnabled     bool   `json:"dedup_enabled"`
	AutoProofProject string `json:"auto_proof_project,omitempty"`
}

type dedupEntry struct {
	exchange   CapturedExchange
	statusCode int
	headers    http.Header
	expiresAt  time.Time
}

type autoBaselineRecord struct {
	first      CapturedExchange
	secondBody string
}

type autoWitnessState struct {
	mu             sync.Mutex
	projectSlug    string
	deniedByFamily map[string]CapturedExchange
	okByFamily     map[string]CapturedExchange
	okByCollection map[string]*autoBaselineRecord
	sealedKeys     *apperr.FIFO[string, struct{}]
}

func newDedupCache(enabled bool) *apperr.FIFO[string, dedupEntry] {
	if !enabled {
		return nil
	}
	return apperr.NewFIFO[string, dedupEntry](defaultDedupEntries)
}

func newAutoWitnessState(projectSlug string) *autoWitnessState {
	clean := strings.TrimSpace(projectSlug)
	if clean == "" {
		return nil
	}
	return &autoWitnessState{
		projectSlug:    clean,
		deniedByFamily: make(map[string]CapturedExchange),
		okByFamily:     make(map[string]CapturedExchange),
		okByCollection: make(map[string]*autoBaselineRecord),
		sealedKeys:     apperr.NewFIFO[string, struct{}](maxAutoBuckets),
	}
}

// Stats returns a thread-safe snapshot of proxy traffic, swarm dedup hits, and auto-sealed proofs.
func (p *Proxy) Stats() Stats {
	if p == nil {
		return Stats{}
	}
	return Stats{
		TotalRequests:    p.totalReqs.Load(),
		UpstreamRequests: p.upstreamReqs.Load(),
		DedupHits:        p.dedupHits.Load(),
		AutoProofsSealed: p.autoProofs.Load(),
		DedupEnabled:     p.dedupCache != nil,
		AutoProofProject: strings.TrimSpace(p.cfg.AutoProofProject),
	}
}

func (p *Proxy) handleStatsInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeProxyError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "stats inspection supports GET only")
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
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(p.Stats())
}

func isDedupVolatileOrHopHeader(lower string) bool {
	switch lower {
	case "connection", "proxy-connection", "proxy-authorization", "keep-alive",
		"transfer-encoding", "upgrade", "te", "trailer", "user-agent",
		"x-request-id", "x-bench-agent", "x-wire-capture-id", "x-swarm-no-cache":
		return true
	default:
		return strings.HasPrefix(lower, "x-copatel-")
	}
}

func canonicalAuthFingerprint(hdr http.Header) string {
	h := sha256.New()
	for _, k := range []string{"Authorization", "Cookie", "X-Api-Key", "X-Auth-Token", "X-Access-Token", "X-Tenant-Id", "X-Org-Id"} {
		vals := hdr.Values(k)
		if len(vals) == 0 {
			continue
		}
		_, _ = h.Write([]byte(strings.ToLower(k) + ":"))
		for _, v := range vals {
			_, _ = h.Write([]byte(strings.TrimSpace(v) + "\x00"))
		}
		_, _ = h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func dedupCacheKey(method, targetURL string, hdr http.Header) string {
	h := sha256.New()
	_, _ = h.Write([]byte(strings.ToUpper(method) + "\x00" + targetURL + "\x00"))
	keys := make([]string, 0, len(hdr))
	for k := range hdr {
		if !isDedupVolatileOrHopHeader(strings.ToLower(k)) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		_, _ = h.Write([]byte(strings.ToLower(k) + ":"))
		for _, v := range hdr.Values(k) {
			_, _ = h.Write([]byte(strings.TrimSpace(v) + "\x00"))
		}
		_, _ = h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func isDedupEligibleRequest(r *http.Request) bool {
	if r == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return false
	}
	if len(r.Header.Values("Range")) > 0 || len(r.Header.Values(noCacheHeaderName)) > 0 {
		return false
	}
	for _, cc := range r.Header.Values("Cache-Control") {
		low := strings.ToLower(cc)
		if strings.Contains(low, "no-store") || strings.Contains(low, "no-cache") {
			return false
		}
	}
	return true
}

func isDedupCacheableResponse(resp *http.Response, bodyLen int) bool {
	if resp == nil || bodyLen > maxDedupBodyBytes {
		return false
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusMovedPermanently, http.StatusFound,
		http.StatusForbidden, http.StatusNotFound, http.StatusGone:
	default:
		return false
	}
	if len(resp.Header.Values("Set-Cookie")) > 0 {
		return false
	}
	for _, v := range resp.Header.Values("Vary") {
		if strings.Contains(v, "*") {
			return false
		}
	}
	for _, cc := range resp.Header.Values("Cache-Control") {
		low := strings.ToLower(cc)
		if strings.Contains(low, "no-store") || strings.Contains(low, "private") {
			return false
		}
	}
	return true
}

func (p *Proxy) lookupDedup(inReq *http.Request, targetURL string) (CapturedExchange, *http.Response, []byte, bool) {
	if p.dedupCache == nil || !isDedupEligibleRequest(inReq) {
		return CapturedExchange{}, nil, nil, false
	}
	key := dedupCacheKey(inReq.Method, targetURL, inReq.Header)
	entry, ok := p.dedupCache.Get(key)
	if !ok || p.nowFn().After(entry.expiresAt) {
		return CapturedExchange{}, nil, nil, false
	}
	hdrs := entry.headers.Clone()
	hdrs.Set(dedupHeaderName, "hit")
	bodyCopy := []byte(entry.exchange.ResponseBody)
	resp := &http.Response{
		StatusCode:    entry.statusCode,
		Status:        http.StatusText(entry.statusCode),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdrs,
		ContentLength: int64(len(bodyCopy)),
	}
	return entry.exchange, resp, bodyCopy, true
}

func (p *Proxy) storeDedup(inReq *http.Request, targetURL string, ex CapturedExchange, resp *http.Response, bodyLen int) {
	if p.dedupCache == nil || !isDedupEligibleRequest(inReq) || !isDedupCacheableResponse(resp, bodyLen) {
		return
	}
	ttl := p.cfg.DedupTTL
	if ttl <= 0 {
		ttl = defaultDedupTTL
	}
	key := dedupCacheKey(inReq.Method, targetURL, inReq.Header)
	p.dedupCache.Set(key, dedupEntry{
		exchange:   ex,
		statusCode: resp.StatusCode,
		headers:    resp.Header.Clone(),
		expiresAt:  p.nowFn().Add(ttl),
	})
}

var (
	versionSegRE = regexp.MustCompile(`/(?:v\d+|api/v\d+)/`)
	idSegmentRE  = regexp.MustCompile(`^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$`)
)

func resourceFamilyKey(rawURL string) (hostPort, versionlessPath, collectionPath string, hasItemID bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", "", "", false
	}
	hostPort = strings.ToLower(u.Host)
	cleanPath := u.Path
	if cleanPath == "" {
		cleanPath = "/"
	}
	versionlessPath = versionSegRE.ReplaceAllString(cleanPath, "/v*/")
	parts := strings.Split(strings.TrimSuffix(cleanPath, "/"), "/")
	if len(parts) >= 2 && idSegmentRE.MatchString(parts[len(parts)-1]) {
		hasItemID = true
		collectionPath = strings.Join(parts[:len(parts)-1], "/")
	}
	return hostPort, versionlessPath, collectionPath, hasItemID
}

func extractPrincipalHint(body string) string {
	var obj map[string]any
	if err := json.Unmarshal([]byte(body), &obj); err != nil {
		return ""
	}
	for _, k := range []string{"tenant", "tenant_id", "owner", "owner_id", "principal", "principal_id", "account", "user", "username"} {
		if v, ok := obj[k]; ok {
			if s, ok := v.(string); ok {
				if clean := strings.TrimSpace(s); len(clean) >= 2 && len(clean) <= 128 {
					return clean
				}
			}
		}
	}
	return ""
}

func (p *Proxy) observeAutoWitness(ex CapturedExchange, reqHdr http.Header) {
	if p.autoWitness == nil || p.cfg.Hive == nil {
		return
	}
	hostPort, versionlessPath, collPath, hasItemID := resourceFamilyKey(ex.TargetURL)
	if hostPort == "" {
		return
	}
	verb := strings.ToUpper(strings.TrimSpace(ex.HTTPMethod))
	authFP := canonicalAuthFingerprint(reqHdr)
	famKey := hostPort + "|" + verb + "|" + versionlessPath + "|" + authFP

	aw := p.autoWitness
	aw.mu.Lock()
	if ex.StatusCode == http.StatusUnauthorized || ex.StatusCode == http.StatusForbidden {
		if len(aw.deniedByFamily) >= maxAutoBuckets {
			for k := range aw.deniedByFamily {
				delete(aw.deniedByFamily, k)
				break
			}
		}
		aw.deniedByFamily[famKey] = ex
		var priorOK *CapturedExchange
		var priorSealKey string
		if prevOK, ok := aw.okByFamily[famKey]; ok && !strings.EqualFold(prevOK.TargetURL, ex.TargetURL) {
			sk := verb + "|" + prevOK.TargetURL + "|" + authFP + "|authz"
			if _, already := aw.sealedKeys.Get(sk); !already {
				cp := prevOK
				priorOK = &cp
				priorSealKey = sk
			}
		}
		aw.mu.Unlock()
		if priorOK != nil {
			p.tryAutoSeal(*priorOK, ex, "", "", "authz", priorSealKey)
		}
		return
	}
	if ex.StatusCode != http.StatusOK {
		aw.mu.Unlock()
		return
	}
	if len(aw.okByFamily) >= maxAutoBuckets {
		for k := range aw.okByFamily {
			delete(aw.okByFamily, k)
			break
		}
	}
	aw.okByFamily[famKey] = ex

	var (
		authzBase   *CapturedExchange
		bolaBase    *CapturedExchange
		bolaSecond  string
		sealAuthKey = verb + "|" + ex.TargetURL + "|" + authFP + "|authz"
		sealBOLAKey = verb + "|" + ex.TargetURL + "|" + authFP + "|bola"
	)
	if _, already := aw.sealedKeys.Get(sealAuthKey); !already {
		if b, ok := aw.deniedByFamily[famKey]; ok && !strings.EqualFold(b.TargetURL, ex.TargetURL) {
			cp := b
			authzBase = &cp
		}
	}
	if hasItemID && collPath != "" {
		collKey := hostPort + "|" + verb + "|" + collPath + "|" + authFP
		rec, exists := aw.okByCollection[collKey]
		if !exists {
			if len(aw.okByCollection) >= maxAutoBuckets {
				for k := range aw.okByCollection {
					delete(aw.okByCollection, k)
					break
				}
			}
			aw.okByCollection[collKey] = &autoBaselineRecord{first: ex}
		} else if strings.EqualFold(rec.first.TargetURL, ex.TargetURL) {
			if rec.secondBody == "" {
				rec.secondBody = ex.ResponseBody
			}
		} else if _, already := aw.sealedKeys.Get(sealBOLAKey); !already {
			cp := rec.first
			bolaBase = &cp
			bolaSecond = rec.secondBody
		}
	}
	aw.mu.Unlock()

	if authzBase != nil {
		p.tryAutoSeal(ex, *authzBase, "", "", "authz", sealAuthKey)
	}
	if bolaBase != nil {
		basePrincipal := extractPrincipalHint(bolaBase.ResponseBody)
		probePrincipal := extractPrincipalHint(ex.ResponseBody)
		if basePrincipal != "" && probePrincipal != "" && !strings.EqualFold(basePrincipal, probePrincipal) {
			p.tryAutoSeal(ex, *bolaBase, basePrincipal, bolaSecond, "bola", sealBOLAKey)
		}
	}
}

func (p *Proxy) tryAutoSeal(ex, base CapturedExchange, principalID, secondBody, method, sealKey string) {
	slug := hive.SlugifyTarget("", p.autoWitness.projectSlug)
	vault, err := p.cfg.Hive.OpenProofVault(slug)
	if err != nil || vault == nil {
		return
	}
	ww := ex.WireWitness
	ww.BaselineCaptureID = base.CaptureID
	headers := make(map[string]string, len(ex.ResponseHeaders))
	for k, v := range ex.ResponseHeaders {
		headers[k] = v
	}
	bundle := validator.EvidenceBundle{
		TargetURL:         ex.TargetURL,
		Layer:             "L1_WEB",
		Method:            method,
		HTTPMethod:        ex.HTTPMethod,
		StatusCode:        ex.StatusCode,
		RequestRaw:        ex.RequestRaw,
		ResponseBody:      ex.ResponseBody,
		ResponseHeader:    headers,
		SecondControlBody: secondBody,
		Baseline: &validator.ControlSample{
			StatusCode:   base.StatusCode,
			ResponseBody: base.ResponseBody,
			PrincipalID:  principalID,
		},
	}
	// Pre-evaluate without vault first so rejected candidates never write noise receipts to the vault.
	preview := validator.EvaluateWithOptions(bundle, validator.EvalOptions{WireWitness: &ww})
	if !preview.Accepted {
		return
	}
	p.autoWitness.mu.Lock()
	if _, already := p.autoWitness.sealedKeys.Get(sealKey); already {
		p.autoWitness.mu.Unlock()
		return
	}
	p.autoWitness.sealedKeys.Set(sealKey, struct{}{})
	p.autoWitness.mu.Unlock()

	verdict := validator.EvaluateWithOptions(bundle, validator.EvalOptions{
		ProofVault:    vault,
		ProjectSlug:   slug,
		ExplorationID: hive.DefaultExplorationID(slug),
		WireWitness:   &ww,
	})
	if verdict.Accepted {
		p.autoProofs.Add(1)
		_ = p.cfg.Hive.RecordProofVerdictForProject(ex.TargetURL, slug, true, verdict.Reason)
	}
}

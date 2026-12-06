package proxy

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
)

var forbiddenAuthQueryKeys = map[string]struct{}{
	"token":        {},
	"auth":         {},
	"key":          {},
	"secret":       {},
	"access_token": {},
	"api_key":      {},
}

func (p *Proxy) enforceGuardrails(w http.ResponseWriter, hostPort string) bool {
	status, code, msg, retryAfter := p.checkGuardrails(hostPort)
	if status == 0 {
		return true
	}
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
	writeProxyError(w, status, code, msg)
	return false
}

func (p *Proxy) checkGuardrails(hostPort string) (status int, code, msg string, retryAfter int) {
	if !p.isHostInScope(hostPort) {
		return http.StatusForbidden, "SCOPE_BLOCKED", ErrScopeBlocked.Error(), 0
	}
	if p.cfg.Hive != nil {
		prov := apperr.FirstNonEmpty(p.cfg.Provider, "global")
		chk, err := p.cfg.Hive.CheckProviderBudgetErr(prov, p.cfg.EstRequestCostUSD, p.nowFn().UTC())
		if err != nil {
			switch {
			case errors.Is(err, hive.ErrEmergencyStopActive):
				return http.StatusServiceUnavailable, "EMERGENCY_STOP_ACTIVE", err.Error(), 0
			case errors.Is(err, hive.ErrProviderHourlyBudgetExceeded):
				return http.StatusTooManyRequests, "PROVIDER_HOURLY_BUDGET_EXCEEDED", err.Error(), max(1, chk.RetryAfterSec)
			default:
				return http.StatusServiceUnavailable, "RUNTIME_CONFIG_STORAGE_ERROR", err.Error(), 0
			}
		}
	}
	if !p.allowRPS() {
		return http.StatusTooManyRequests, "PROXY_RATE_LIMITED", "proxy sliding-window RPS limit exceeded", 1
	}
	return 0, "", "", 0
}

func (p *Proxy) isHostInScope(hostPort string) bool {
	if len(p.allowedHosts) == 0 {
		return true
	}
	if strings.ContainsAny(hostPort, "/?#@ \t\r\n") {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(hostPort))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	for _, pat := range p.allowedHosts {
		if pat == host || pat == strings.ToLower(strings.TrimSpace(hostPort)) {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:]
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		}
	}
	return false
}

func (p *Proxy) allowRPS() bool {
	if p.cfg.MaxRPS <= 0 {
		return true
	}
	limit := max(1, int(math.Floor(p.cfg.MaxRPS)))
	now := p.nowFn()
	cutoff := now.Add(-time.Second)

	p.rpsMu.Lock()
	defer p.rpsMu.Unlock()
	kept := p.rpsTimestamps[:0]
	for _, ts := range p.rpsTimestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	p.rpsTimestamps = kept
	if len(p.rpsTimestamps) >= limit {
		return false
	}
	p.rpsTimestamps = append(p.rpsTimestamps, now)
	return true
}

func (p *Proxy) checkHostIPs(ctx context.Context, host string) error {
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	if addr, err := netip.ParseAddr(clean); err == nil {
		return p.validateAddr(addr)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", clean)
	if err != nil {
		return fmt.Errorf("resolve host: %w", err)
	}
	for _, ip := range ips {
		if err := p.validateAddr(ip); err != nil {
			return err
		}
	}
	return nil
}

func (p *Proxy) validateDialAddress(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return ErrSSRFBlocked
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return ErrSSRFBlocked
	}
	return p.validateAddr(addr)
}

func (p *Proxy) validateAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if addr.IsLoopback() {
		if p.cfg.AllowLoopback {
			return nil
		}
		return ErrSSRFBlocked
	}
	if addr.IsPrivate() {
		if p.cfg.AllowPrivate {
			return nil
		}
		return ErrSSRFBlocked
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return ErrSSRFBlocked
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 || b[0] >= 240 || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) {
			return ErrSSRFBlocked
		}
	}
	return nil
}

func (p *Proxy) authorizedAdmin(r *http.Request) bool {
	if p.adminToken == "" {
		return false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return false
	}
	cand := strings.TrimSpace(auth[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(cand), []byte(p.adminToken)) == 1
}

func (p *Proxy) writeUpstreamErr(w http.ResponseWriter, err error) {
	status := p.mapUpstreamErrStatus(err)
	code := "UPSTREAM_ERROR"
	if status == http.StatusForbidden {
		code = "SSRF_BLOCKED"
	}
	writeProxyError(w, status, code, err.Error())
}

func (p *Proxy) mapUpstreamErrStatus(err error) int {
	if errors.Is(err, ErrSSRFBlocked) {
		return http.StatusForbidden
	}
	return http.StatusBadGateway
}

func hasForbiddenAuthQuery(r *http.Request) bool {
	for k := range r.URL.Query() {
		if _, bad := forbiddenAuthQueryKeys[strings.ToLower(strings.TrimSpace(k))]; bad {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	clean := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if clean == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(clean)
	return err == nil && addr.IsLoopback()
}

func writeProxyError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "error": msg})
}

func writeConnError(conn net.Conn, status int, code, msg string) {
	body := fmt.Sprintf(`{"code":%q,"error":%q}`, code, msg)
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}

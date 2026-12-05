package validator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

const (
	wireCapturePathPrefix    = "/__wire/captures/"
	maxWireCaptureFetchBytes = 4 << 20 // 4 MiB
	wireCaptureFetchTimeout  = 5 * time.Second
)

// ErrNonLoopbackProxyURL is returned when a wire proxy URL points outside loopback.
var ErrNonLoopbackProxyURL = errors.New("proxy_url must be loopback (127.0.0.1, ::1, or localhost)")

// ErrWireCaptureNotFound is returned when the local wire proxy does not hold the requested capture ID.
var ErrWireCaptureNotFound = errors.New("wire capture not found")

type wireCapturedExchange struct {
	CaptureID       string            `json:"capture_id"`
	TargetURL       string            `json:"target_url"`
	HTTPMethod      string            `json:"http_method"`
	StatusCode      int               `json:"status_code"`
	RequestRaw      string            `json:"request_raw"`
	ResponseBody    string            `json:"response_body"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	WireWitness     proof.WireWitness `json:"wire_witness"`
}

// ResolveWireProxyTarget enforces operator-pinned COPATEL_PROXY_URL and prevents exfiltrating env tokens to caller-supplied URLs.
func ResolveWireProxyTarget(callerURL, callerToken, envURL, envToken string) (string, string, error) {
	cleanEnvURL := strings.TrimSpace(envURL)
	cleanCallerURL := strings.TrimSpace(callerURL)
	cleanCallerTok := strings.TrimSpace(callerToken)
	cleanEnvTok := strings.TrimSpace(envToken)

	if cleanEnvURL != "" {
		pinnedBase, err := validateLoopbackWireProxyURL(cleanEnvURL)
		if err != nil {
			return "", "", fmt.Errorf("invalid COPATEL_PROXY_URL: %w", err)
		}
		if cleanCallerURL != "" {
			callerBase, cErr := validateLoopbackWireProxyURL(cleanCallerURL)
			if cErr != nil || !strings.EqualFold(callerBase, pinnedBase) {
				return "", "", errors.New("proxy_url override rejected: server is pinned to COPATEL_PROXY_URL")
			}
		}
		tok := cleanCallerTok
		if tok == "" {
			tok = cleanEnvTok
		}
		return pinnedBase, tok, nil
	}
	callerBase, err := validateLoopbackWireProxyURL(cleanCallerURL)
	if err != nil {
		return "", "", err
	}
	// Never attach ambient env tokens to an unpinned caller-supplied proxy_url.
	return callerBase, cleanCallerTok, nil
}

// FetchWireEvidence loads target (and optional baseline) wire captures from a local loopback wire proxy
// and returns a populated EvidenceBundle alongside its verified proof.WireWitness.
func FetchWireEvidence(ctx context.Context, proxyURL, bearerToken, targetID, baselineID, layer, method string) (EvidenceBundle, *proof.WireWitness, error) {
	return FetchWireEvidenceWithSecondControl(ctx, proxyURL, bearerToken, targetID, baselineID, "", layer, method)
}

// FetchWireEvidenceWithSecondControl loads target, optional baseline, and optional second control wire captures
// (for volatile JSON field masking) from a local loopback wire proxy.
func FetchWireEvidenceWithSecondControl(ctx context.Context, proxyURL, bearerToken, targetID, baselineID, secondControlID, layer, method string) (EvidenceBundle, *proof.WireWitness, error) {
	target, err := fetchSingleWireCapture(ctx, proxyURL, bearerToken, targetID)
	if err != nil {
		return EvidenceBundle{}, nil, err
	}
	var baseSample *ControlSample
	ww := target.WireWitness
	if cleanBase := strings.TrimSpace(baselineID); cleanBase != "" {
		base, bErr := fetchSingleWireCapture(ctx, proxyURL, bearerToken, cleanBase)
		if bErr != nil {
			return EvidenceBundle{}, nil, fmt.Errorf("baseline capture: %w", bErr)
		}
		ww.BaselineCaptureID = base.CaptureID
		baseSample = &ControlSample{
			StatusCode:   base.StatusCode,
			ResponseBody: base.ResponseBody,
		}
	}
	secondBody := ""
	if cleanSecond := strings.TrimSpace(secondControlID); cleanSecond != "" {
		cleanBase := strings.TrimSpace(baselineID)
		if cleanBase == "" {
			return EvidenceBundle{}, nil, errors.New("second_control_capture_id requires baseline_capture_id")
		}
		if strings.EqualFold(cleanSecond, cleanBase) || strings.EqualFold(cleanSecond, strings.TrimSpace(targetID)) {
			return EvidenceBundle{}, nil, errors.New("second_control_capture_id must be distinct from capture_id and baseline_capture_id")
		}
		sec, sErr := fetchSingleWireCapture(ctx, proxyURL, bearerToken, cleanSecond)
		if sErr != nil {
			return EvidenceBundle{}, nil, fmt.Errorf("second control capture: %w", sErr)
		}
		secondBody = sec.ResponseBody
	}
	headers := make(map[string]string, len(target.ResponseHeaders))
	for k, v := range target.ResponseHeaders {
		headers[k] = v
	}
	bundle := EvidenceBundle{
		TargetURL:         target.TargetURL,
		Layer:             strings.TrimSpace(layer),
		Method:            strings.TrimSpace(method),
		HTTPMethod:        target.HTTPMethod,
		StatusCode:        target.StatusCode,
		RequestRaw:        target.RequestRaw,
		ResponseBody:      target.ResponseBody,
		ResponseHeader:    headers,
		Baseline:          baseSample,
		SecondControlBody: secondBody,
	}
	return bundle, &ww, nil
}

func fetchSingleWireCapture(ctx context.Context, proxyURL, bearerToken, captureID string) (wireCapturedExchange, error) {
	base, err := validateLoopbackWireProxyURL(proxyURL)
	if err != nil {
		return wireCapturedExchange{}, err
	}
	cleanID := strings.TrimSpace(captureID)
	if cleanID == "" || strings.ContainsAny(cleanID, "/\\?#") {
		return wireCapturedExchange{}, fmt.Errorf("%w: invalid capture_id", ErrWireCaptureNotFound)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, wireCaptureFetchTimeout)
	defer cancel()

	endpoint := base + wireCapturePathPrefix + url.PathEscape(cleanID)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return wireCapturedExchange{}, err
	}
	if tok := strings.TrimSpace(bearerToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	dialer := &net.Dialer{
		Timeout: wireCaptureFetchTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				return ErrNonLoopbackProxyURL
			}
			addr, parseErr := netip.ParseAddr(host)
			if parseErr != nil || !addr.Unmap().IsLoopback() {
				return ErrNonLoopbackProxyURL
			}
			return nil
		},
	}
	client := &http.Client{
		Timeout: wireCaptureFetchTimeout,
		Transport: &http.Transport{
			Proxy:             nil,
			DialContext:       dialer.DialContext,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return wireCapturedExchange{}, fmt.Errorf("fetch wire capture from proxy: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxWireCaptureFetchBytes+1))
	if readErr != nil {
		return wireCapturedExchange{}, fmt.Errorf("read wire capture response: %w", readErr)
	}
	if int64(len(raw)) > maxWireCaptureFetchBytes {
		return wireCapturedExchange{}, errors.New("wire capture response exceeds size limit")
	}
	switch resp.StatusCode {
	case http.StatusOK:
		var ex wireCapturedExchange
		if err := json.Unmarshal(raw, &ex); err != nil {
			return wireCapturedExchange{}, fmt.Errorf("decode wire capture JSON: %w", err)
		}
		if err := verifyWireExchangeIntegrity(cleanID, ex); err != nil {
			return wireCapturedExchange{}, err
		}
		return ex, nil
	case http.StatusNotFound:
		return wireCapturedExchange{}, fmt.Errorf("%w: %s", ErrWireCaptureNotFound, cleanID)
	case http.StatusUnauthorized, http.StatusForbidden:
		return wireCapturedExchange{}, errors.New("proxy capture API unauthorized: check proxy_token / COPATEL_PROXY_TOKEN")
	default:
		return wireCapturedExchange{}, fmt.Errorf("proxy capture API returned HTTP %d", resp.StatusCode)
	}
}

func verifyWireExchangeIntegrity(expectedID string, ex wireCapturedExchange) error {
	if ex.CaptureID != expectedID || ex.WireWitness.CaptureID != expectedID {
		return errors.New("proxy capture ID mismatch")
	}
	if !proof.IsValidProxyWireWitness(ex.WireWitness) {
		return errors.New("proxy returned invalid wire witness payload")
	}
	reqSum := sha256.Sum256([]byte(ex.RequestRaw))
	if !strings.EqualFold(hex.EncodeToString(reqSum[:]), ex.WireWitness.WireReqSHA256) {
		return errors.New("proxy capture request digest mismatch")
	}
	respSum := sha256.Sum256([]byte(ex.ResponseBody))
	if !strings.EqualFold(hex.EncodeToString(respSum[:]), ex.WireWitness.WireRespSHA256) {
		return errors.New("proxy capture response digest mismatch")
	}
	return nil
}

func validateLoopbackWireProxyURL(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", errors.New("proxy_url is required (or set COPATEL_PROXY_URL)")
	}
	if !strings.Contains(clean, "://") {
		clean = "http://" + clean
	}
	u, err := url.Parse(clean)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("invalid proxy_url")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", ErrNonLoopbackProxyURL
		}
	}
	return u.Scheme + "://" + u.Host, nil
}

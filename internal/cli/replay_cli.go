package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const maxReplayBodyBytes = 2 << 20 // 2 MiB

// ReplayFindingOutcome summarizes live replay verification for one finding from a cpr1/cpr2 bundle.
type ReplayFindingOutcome struct {
	Seq            uint64 `json:"seq"`
	Method         string `json:"method"`
	HTTPMethod     string `json:"http_method"`
	TargetURL      string `json:"target_url"`
	OriginalStatus int    `json:"original_status"`
	LiveStatus     int    `json:"live_status"`
	Status         string `json:"status"` // FIXED | STILL_VULNERABLE | ERROR
	Detail         string `json:"detail,omitempty"`
	DurationMS     int64  `json:"duration_ms"`
}

// ReplayReport is the structured result of `copatel replay`.
type ReplayReport struct {
	BundleVerified bool                   `json:"bundle_verified"`
	TargetOverride string                 `json:"target_override,omitempty"`
	Total          int                    `json:"total"`
	Fixed          int                    `json:"fixed"`
	Vulnerable     int                    `json:"vulnerable"`
	Errors         int                    `json:"errors"`
	Findings       []ReplayFindingOutcome `json:"findings"`
}

type headerSliceFlag []string

func (h *headerSliceFlag) String() string { return strings.Join(*h, ", ") }

func (h *headerSliceFlag) Set(v string) error {
	if strings.ContainsAny(v, "\r\n\x00") {
		return errors.New("invalid --header: control characters (CR/LF/NUL) are forbidden")
	}
	k, val, ok := strings.Cut(v, ":")
	if !ok {
		return fmt.Errorf("invalid --header %q (expected Key: Value)", v)
	}
	cleanKey := strings.TrimSpace(k)
	if !isValidRFC7230Token(cleanKey) {
		return fmt.Errorf("invalid --header name %q", cleanKey)
	}
	if strings.EqualFold(cleanKey, "host") {
		return errors.New("invalid --header Host: use --target to override target host")
	}
	*h = append(*h, cleanKey+": "+strings.TrimSpace(val))
	return nil
}

func isValidRFC7230Token(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func runReplay(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "path to verified cpr1/cpr2 proof bundle JSON ('-' reads stdin)")
	targetOverride := fs.String("target", "", "optional base URL override (e.g. https://pr-42.staging.example.com)")
	expectFixed := fs.Bool("expect-fixed", false, "CI/PR gate: exit 0 only if every replayed finding is FIXED (exit 1 otherwise)")
	allowLoopback := fs.Bool("allow-loopback", false, "allow replaying against loopback targets (disabled by default for SSRF defense)")
	requireWire := fs.Bool("require-wire-attested", false, "require wire proxy attestation on accepted bundle receipts before replaying")
	timeout := fs.Duration("timeout", 10*time.Second, "per-request replay HTTP timeout")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON replay report")
	var hdrOverrides headerSliceFlag
	fs.Var(&hdrOverrides, "header", "optional request header override 'Key: Value' (repeatable)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*bundlePath) == "" {
		return errors.New("replay requires --bundle <path>")
	}
	if *timeout <= 0 {
		return errors.New("replay --timeout must be positive")
	}

	bundle, err := loadAndDecodeBundle(*bundlePath, stdin)
	if err != nil {
		return err
	}
	vrep := proof.VerifyBundleWithOptions(bundle, proof.VerifyOptions{
		RequireWireAttested: *requireWire,
	})
	if !vrep.Verified {
		return &ExitError{Code: vrep.ExitCode, Err: fmt.Errorf("%s: %s", vrep.Code, strings.Join(vrep.Errors, "; "))}
	}

	var baseOverride *url.URL
	if cleanTarget := strings.TrimSpace(*targetOverride); cleanTarget != "" {
		u, uErr := url.Parse(cleanTarget)
		if uErr != nil || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid --target %q (must be http:// or https:// URL)", cleanTarget)
		}
		baseOverride = u
	}

	specs := proof.ExtractUniqueReplaySpecs(bundle)
	client := buildReplayHTTPClient(*timeout, *allowLoopback)
	report := ReplayReport{
		BundleVerified: true,
		TargetOverride: strings.TrimSpace(*targetOverride),
		Total:          len(specs),
		Findings:       make([]ReplayFindingOutcome, 0, len(specs)),
	}

	for _, sp := range specs {
		outcome := replaySingleFinding(context.Background(), client, sp, baseOverride, hdrOverrides)
		report.Findings = append(report.Findings, outcome)
		switch outcome.Status {
		case "FIXED":
			report.Fixed++
		case "STILL_VULNERABLE":
			report.Vulnerable++
		default:
			report.Errors++
		}
	}

	if *jsonOut {
		enc, _ := json.MarshalIndent(report, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(enc))
	} else {
		_, _ = fmt.Fprintf(stdout, "replay: total=%d fixed=%d vulnerable=%d errors=%d\n",
			report.Total, report.Fixed, report.Vulnerable, report.Errors)
		for _, f := range report.Findings {
			_, _ = fmt.Fprintf(stdout, "  [%s] seq=%d %s %s (orig=%d live=%d, %dms) %s\n",
				f.Status, f.Seq, f.HTTPMethod, f.TargetURL, f.OriginalStatus, f.LiveStatus, f.DurationMS, f.Detail)
		}
	}

	if *expectFixed {
		if report.Total == 0 {
			return &ExitError{
				Code: 1,
				Err:  errors.New("replay --expect-fixed failed: bundle contains 0 accepted findings to verify"),
			}
		}
		if report.Vulnerable > 0 || report.Errors > 0 {
			return &ExitError{
				Code: 1,
				Err:  fmt.Errorf("replay --expect-fixed failed: %d still vulnerable, %d errors", report.Vulnerable, report.Errors),
			}
		}
	}
	return nil
}

func runExportRepro(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("export-repro", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "path to verified cpr1/cpr2 proof bundle JSON ('-' reads stdin)")
	format := fs.String("format", "curl", "export format: curl | pytest | go-test")
	outPath := fs.String("out", "", "optional output file path (defaults to stdout)")
	requireWire := fs.Bool("require-wire-attested", false, "require wire proxy attestation on accepted receipts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*bundlePath) == "" {
		return errors.New("export-repro requires --bundle <path>")
	}
	bundle, err := loadAndDecodeBundle(*bundlePath, stdin)
	if err != nil {
		return err
	}
	vrep := proof.VerifyBundleWithOptions(bundle, proof.VerifyOptions{
		RequireWireAttested: *requireWire,
	})
	if !vrep.Verified {
		return &ExitError{Code: vrep.ExitCode, Err: fmt.Errorf("%s: %s", vrep.Code, strings.Join(vrep.Errors, "; "))}
	}
	outBytes, err := proof.ExportRepro(bundle, *format)
	if err != nil {
		return err
	}
	if cleanOut := strings.TrimSpace(*outPath); cleanOut != "" {
		cleanOut = filepath.Clean(cleanOut)
		if fi, sErr := os.Lstat(cleanOut); sErr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("export-repro refusing to write through symlink")
		}
		perm := os.FileMode(0o600)
		if strings.EqualFold(strings.TrimSpace(*format), "curl") || strings.EqualFold(strings.TrimSpace(*format), "sh") {
			perm = 0o700
		}
		if wErr := apperr.WriteFileAtomic(cleanOut, outBytes, perm); wErr != nil {
			return fmt.Errorf("write --out: %w", wErr)
		}
		return nil
	}
	_, err = stdout.Write(outBytes)
	return err
}

func replaySingleFinding(ctx context.Context, client *http.Client, sp proof.ReplaySpec, baseOverride *url.URL, overrides []string) ReplayFindingOutcome {
	out := ReplayFindingOutcome{
		Seq:            sp.Seq,
		Method:         sp.Method,
		HTTPMethod:     sp.HTTPMethod,
		TargetURL:      sp.TargetURL,
		OriginalStatus: sp.OriginalStatusCode,
	}
	if sp.Redacted {
		out.Status = "ERROR"
		out.Detail = "receipt headers/body redacted; full bundle required for replay"
		return out
	}
	if sp.HTTPMethod == http.MethodPost || sp.HTTPMethod == http.MethodPut || sp.HTTPMethod == http.MethodPatch {
		out.Status = "ERROR"
		out.Detail = fmt.Sprintf("cannot deterministically replay %s request without stored request body", sp.HTTPMethod)
		return out
	}
	u, err := url.Parse(sp.TargetURL)
	if err != nil || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		out.Status = "ERROR"
		out.Detail = "invalid or non-HTTP receipt target_url"
		return out
	}
	if baseOverride != nil {
		u.Scheme = baseOverride.Scheme
		u.Host = baseOverride.Host
		u.User = nil
	}
	targetURL := u.String()
	out.TargetURL = targetURL

	req, err := http.NewRequestWithContext(ctx, sp.HTTPMethod, targetURL, nil)
	if err != nil {
		out.Status = "ERROR"
		out.Detail = err.Error()
		return out
	}
	for k, v := range sp.RequestHeaders {
		if isValidRFC7230Token(k) && !strings.EqualFold(k, "host") && !strings.ContainsAny(v, "\r\n\x00") {
			req.Header.Set(k, v)
		}
	}
	for _, h := range overrides {
		k, v, ok := strings.Cut(h, ":")
		if ok && strings.TrimSpace(k) != "" {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}

	start := time.Now()
	resp, err := client.Do(req)
	out.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		out.Status = "ERROR"
		out.Detail = err.Error()
		return out
	}
	defer func() { _ = resp.Body.Close() }()
	bodyRaw, rErr := io.ReadAll(io.LimitReader(resp.Body, maxReplayBodyBytes+1))
	if rErr != nil {
		out.Status = "ERROR"
		out.Detail = rErr.Error()
		return out
	}
	if len(bodyRaw) > maxReplayBodyBytes {
		out.Status = "ERROR"
		out.Detail = "live response exceeded 2 MiB replay limit"
		return out
	}
	out.LiveStatus = resp.StatusCode
	liveBody := string(bodyRaw)

	// Access denied / removed endpoints confirm remediation.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
		out.Status = "FIXED"
		out.Detail = fmt.Sprintf("endpoint returned HTTP %d", resp.StatusCode)
		return out
	}
	// Broken/rate-limited/redirecting staging servers MUST fail closed as ERROR, never false FIXED!
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusBadRequest || (resp.StatusCode >= 300 && resp.StatusCode < 400) {
		out.Status = "ERROR"
		out.Detail = fmt.Sprintf("inconclusive live HTTP %d (server error, rate-limit, or redirect)", resp.StatusCode)
		return out
	}

	respHdrs := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			respHdrs[k] = vals[0]
		}
	}
	reqRaw := serializeReplayRawRequest(req)
	ev := validator.EvidenceBundle{
		TargetURL:      targetURL,
		Layer:          sp.Layer,
		Method:         sp.Method,
		HTTPMethod:     req.Method,
		StatusCode:     resp.StatusCode,
		RequestRaw:     reqRaw,
		ResponseBody:   liveBody,
		ResponseHeader: respHdrs,
	}
	if sp.BaselinePresent && (sp.BaselineStatusCode == http.StatusUnauthorized || sp.BaselineStatusCode == http.StatusForbidden) {
		ev.Baseline = &validator.ControlSample{
			StatusCode:   sp.BaselineStatusCode,
			ResponseBody: `{"error":"forbidden"}`,
		}
	}
	v := validator.Evaluate(ev)
	if v.Accepted {
		out.Status = "STILL_VULNERABLE"
		out.Detail = "reproduced signals: " + strings.Join(v.SignalsMatched, ",")
		return out
	}
	if resp.StatusCode == http.StatusOK && sp.OriginalStatusCode == http.StatusOK && matchesOriginalLeakPayload(sp.OriginalBody, liveBody) {
		out.Status = "STILL_VULNERABLE"
		out.Detail = "live HTTP 200 response still exposes original sensitive record fields"
		return out
	}
	out.Status = "FIXED"
	out.Detail = fmt.Sprintf("no exploit indicators matched (HTTP %d)", resp.StatusCode)
	return out
}

func serializeReplayRawRequest(req *http.Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\n", req.Method, req.URL.RequestURI(), req.URL.Host)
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
	return b.String()
}

func flattenJSONScalars(v any, prefix string, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			next := strings.ToLower(k)
			if prefix != "" {
				next = prefix + "." + next
			}
			flattenJSONScalars(val, next, out)
		}
	case []any:
		for i, val := range x {
			if i >= 16 {
				break
			}
			flattenJSONScalars(val, fmt.Sprintf("%s[%d]", prefix, i), out)
		}
	case string:
		if clean := strings.TrimSpace(x); clean != "" {
			out[prefix] = clean
		}
	case float64, bool:
		out[prefix] = fmt.Sprint(x)
	}
}

func matchesOriginalLeakPayload(origBody, liveBody string) bool {
	var origAny, liveAny any
	if json.Unmarshal([]byte(origBody), &origAny) != nil || json.Unmarshal([]byte(liveBody), &liveAny) != nil {
		return false
	}
	origFlat := make(map[string]string)
	liveFlat := make(map[string]string)
	flattenJSONScalars(origAny, "", origFlat)
	flattenJSONScalars(liveAny, "", liveFlat)
	sensitiveTokens := []string{"tenant", "email", "contact", "iban", "tax_id", "bank_routing", "signing_key", "admin_emails", "ssn", "accounts", "owner", "secret", "password", "token"}
	for path, ov := range origFlat {
		lv, ok := liveFlat[path]
		if !ok || lv != ov {
			continue
		}
		for _, tok := range sensitiveTokens {
			if strings.Contains(path, tok) {
				return true
			}
		}
	}
	return false
}

func buildReplayHTTPClient(timeout time.Duration, allowLoopback bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			return validateReplayDialAddress(address, allowLoopback)
		},
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:       dialer.DialContext,
			ForceAttemptHTTP2: false,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func validateReplayDialAddress(address string, allowLoopback bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("replay dial address blocked")
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return errors.New("replay dial non-IP blocked")
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return errors.New("loopback replay blocked (pass --allow-loopback to permit)")
	}
	if addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return errors.New("private/link-local replay address blocked by SSRF guard")
	}
	if addr.Is4() {
		b := addr.As4()
		// Block 0.0.0.0/8, 100.64.0.0/10 (CGNAT/Alibaba IMDS), 198.18.0.0/15 (benchmark), 240.0.0.0/4 & broadcast.
		if b[0] == 0 || b[0] >= 240 ||
			(b[0] == 100 && b[1] >= 64 && b[1] <= 127) ||
			(b[0] == 198 && (b[1] == 18 || b[1] == 19)) {
			return errors.New("reserved/CGNAT replay address blocked by SSRF guard")
		}
	}
	if addr.Is6() {
		b := addr.As16()
		// Block RFC 6052 well-known NAT64 prefix 64:ff9b::/96.
		if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
			b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
			b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 {
			return errors.New("NAT64 replay address blocked by SSRF guard")
		}
	}
	return nil
}

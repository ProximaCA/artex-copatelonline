package proof

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// ReplaySpec contains the reconstructed HTTP request and verdict metadata extracted from a verified cpr1/cpr2 receipt.
type ReplaySpec struct {
	Seq                uint64            `json:"seq"`
	ReceiptHash        string            `json:"receipt_hash"`
	TargetURL          string            `json:"target_url"`
	HTTPMethod         string            `json:"http_method"`
	RequestHeaders     map[string]string `json:"request_headers,omitempty"`
	Layer              string            `json:"layer"`
	Method             string            `json:"method"`
	OriginalStatusCode int               `json:"original_status_code"`
	OriginalBody       string            `json:"original_body,omitempty"`
	BaselinePresent    bool              `json:"baseline_present"`
	BaselineStatusCode int               `json:"baseline_status_code"`
	SignalsMatched     []string          `json:"signals_matched,omitempty"`
	Redacted           bool              `json:"redacted,omitempty"`
}

// ExtractReplaySpec reconstructs a ReplaySpec from a receipt's 4-chunk evidence tree.
func ExtractReplaySpec(rec Receipt) ReplaySpec {
	spec := ReplaySpec{
		Seq:            rec.Seq,
		ReceiptHash:    rec.ReceiptHash,
		HTTPMethod:     "GET",
		RequestHeaders: make(map[string]string),
		SignalsMatched: append([]string(nil), rec.Verdict.SignalsMatched...),
	}
	for _, ch := range rec.EvidenceChunks {
		if ch.Redacted {
			if ch.Label == ChunkHeaders || ch.Label == ChunkBodyDiff {
				spec.Redacted = true
			}
			continue
		}
		switch ch.Label {
		case ChunkRequestLine:
			var rl struct {
				HTTPMethod string `json:"http_method"`
				TargetURL  string `json:"target_url"`
			}
			if json.Unmarshal([]byte(ch.Content), &rl) == nil {
				if strings.TrimSpace(rl.HTTPMethod) != "" {
					spec.HTTPMethod = strings.ToUpper(strings.TrimSpace(rl.HTTPMethod))
				}
				spec.TargetURL = strings.TrimSpace(rl.TargetURL)
			}
		case ChunkHeaders:
			var hdr struct {
				RequestHeaders map[string]string `json:"request_headers"`
			}
			if json.Unmarshal([]byte(ch.Content), &hdr) == nil {
				for k, v := range hdr.RequestHeaders {
					lk := strings.ToLower(strings.TrimSpace(k))
					if lk == "" || isReplayHopHeader(lk) {
						continue
					}
					spec.RequestHeaders[lk] = v
				}
			}
		case ChunkStatusMeta:
			var sm struct {
				BaselinePresent    bool   `json:"baseline_present"`
				BaselineStatusCode int    `json:"baseline_status_code"`
				Layer              string `json:"layer"`
				Method             string `json:"method"`
				StatusCode         int    `json:"status_code"`
			}
			if json.Unmarshal([]byte(ch.Content), &sm) == nil {
				spec.BaselinePresent = sm.BaselinePresent
				spec.BaselineStatusCode = sm.BaselineStatusCode
				spec.Layer = sm.Layer
				spec.Method = sm.Method
				spec.OriginalStatusCode = sm.StatusCode
			}
		case ChunkBodyDiff:
			var bd struct {
				ResponseBody string `json:"response_body"`
			}
			if json.Unmarshal([]byte(ch.Content), &bd) == nil {
				spec.OriginalBody = bd.ResponseBody
			}
		}
	}
	return spec
}

// ExtractUniqueReplaySpecs returns deduplicated ReplaySpecs for all accepted receipts in bundle.
func ExtractUniqueReplaySpecs(bundle Bundle) []ReplaySpec {
	var out []ReplaySpec
	seen := make(map[string]struct{})
	for _, rec := range bundle.Receipts {
		if !rec.Verdict.Accepted {
			continue
		}
		sp := ExtractReplaySpec(rec)
		if sp.TargetURL == "" {
			continue
		}
		key := sp.HTTPMethod + "|" + sp.TargetURL + "|" + sp.Method
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, sp)
	}
	return out
}

// ExportRepro generates a standalone white-label reproduction script or regression test suite ("curl", "pytest", or "go-test")
// from the accepted unredacted findings in bundle.
func ExportRepro(bundle Bundle, format string) ([]byte, error) {
	specs := ExtractUniqueReplaySpecs(bundle)
	if len(specs) == 0 {
		return nil, errors.New("bundle contains no accepted findings with replayable target URLs")
	}
	for _, sp := range specs {
		if sp.Redacted {
			return nil, fmt.Errorf("receipt %d is redacted; unredacted bundle is required for export-repro", sp.Seq)
		}
		if _, _, ok := splitHTTPBaseAndPath(sp.TargetURL); !ok {
			return nil, fmt.Errorf("receipt %d has non-HTTP target_url %q", sp.Seq, sp.TargetURL)
		}
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "curl", "sh":
		return renderCurlRepro(specs), nil
	case "pytest", "python":
		return renderPytestRepro(specs), nil
	case "go-test", "go":
		return renderGoTestRepro(specs), nil
	default:
		return nil, fmt.Errorf("unsupported export-repro format %q (expected curl, pytest, or go-test)", format)
	}
}

func isReplayHopHeader(lowerKey string) bool {
	switch lowerKey {
	case "host", "content-length", "connection", "proxy-connection", "proxy-authorization",
		"transfer-encoding", "keep-alive", "te", "trailer", "upgrade", "accept-encoding",
		"x-wire-capture-id", "x-swarm-no-cache":
		return true
	default:
		return strings.HasPrefix(lowerKey, "x-copatel-")
	}
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func sanitizeCommentLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\x00' || r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func splitHTTPBaseAndPath(rawURL string) (base, pathQuery string, ok bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Opaque != "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", false
	}
	pq := u.EscapedPath()
	if pq == "" {
		pq = "/"
	}
	if u.RawQuery != "" {
		pq += "?" + u.RawQuery
	}
	return u.Scheme + "://" + u.Host, pq, true
}

func sortedHeaderKeys(h map[string]string) []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func renderCurlRepro(specs []ReplaySpec) []byte {
	var b bytes.Buffer
	b.WriteString("#!/usr/bin/env sh\nset -eu\n")
	b.WriteString("TARGET_BASE_URL=\"${TARGET_BASE_URL:-}\"\n\n")
	for i, sp := range specs {
		origBase, pq, _ := splitHTTPBaseAndPath(sp.TargetURL)
		label := sanitizeCommentLine(fmt.Sprintf("%s %s (%s/%s, original HTTP %d)", sp.HTTPMethod, pq, sp.Layer, sp.Method, sp.OriginalStatusCode))
		fmt.Fprintf(&b, "# Finding %d: %s\n", i+1, label)
		fmt.Fprintf(&b, "printf '=== Finding %%d: %%s ===\\n' %d %s\n", i+1, shellSingleQuote(sp.HTTPMethod+" "+pq))
		fmt.Fprintf(&b, "_base=\"${TARGET_BASE_URL}\"\nif [ -z \"$_base\" ]; then _base=%s; fi\n", shellSingleQuote(origBase))
		fmt.Fprintf(&b, "curl -sS -i -X %s", shellSingleQuote(sp.HTTPMethod))
		for _, k := range sortedHeaderKeys(sp.RequestHeaders) {
			fmt.Fprintf(&b, " \\\n  -H %s", shellSingleQuote(k+": "+sp.RequestHeaders[k]))
		}
		fmt.Fprintf(&b, " \\\n  \"${_base}\"%s\nprintf '\\n\\n'\n\n", shellSingleQuote(pq))
	}
	return b.Bytes()
}

func renderPytestRepro(specs []ReplaySpec) []byte {
	var b bytes.Buffer
	b.WriteString("# Auto-generated security regression tests verifying findings are fixed.\n")
	b.WriteString("import os\nimport urllib.error\nimport urllib.request\n\n")
	b.WriteString("TARGET_BASE_URL = os.environ.get(\"TARGET_BASE_URL\", \"\").rstrip(\"/\")\n\n")
	b.WriteString("class _NoRedirect(urllib.request.HTTPRedirectHandler):\n")
	b.WriteString("    def redirect_request(self, req, fp, code, msg, headers, newurl):\n")
	b.WriteString("        return None\n\n")
	b.WriteString("_OPENER = urllib.request.build_opener(_NoRedirect())\n\n")
	b.WriteString("def _send(default_base, method, path, headers):\n")
	b.WriteString("    base = TARGET_BASE_URL or default_base\n")
	b.WriteString("    req = urllib.request.Request(base + path, method=method, headers=headers)\n")
	b.WriteString("    try:\n")
	b.WriteString("        with _OPENER.open(req, timeout=10) as resp:\n")
	b.WriteString("            return resp.status, resp.read().decode(\"utf-8\", errors=\"replace\")\n")
	b.WriteString("    except urllib.error.HTTPError as exc:\n")
	b.WriteString("        return exc.code, exc.read().decode(\"utf-8\", errors=\"replace\")\n\n")
	for i, sp := range specs {
		origBase, pq, _ := splitHTTPBaseAndPath(sp.TargetURL)
		hdrMap := sp.RequestHeaders
		if hdrMap == nil {
			hdrMap = map[string]string{}
		}
		var dictBuf strings.Builder
		dictBuf.WriteByte('{')
		for idx, k := range sortedHeaderKeys(hdrMap) {
			if idx > 0 {
				dictBuf.WriteString(", ")
			}
			dictBuf.WriteString(strconv.QuoteToASCII(k))
			dictBuf.WriteString(": ")
			dictBuf.WriteString(strconv.QuoteToASCII(hdrMap[k]))
		}
		dictBuf.WriteByte('}')
		fmt.Fprintf(&b, "# Verify %s\n", sanitizeCommentLine(sp.HTTPMethod+" "+pq+" ("+sp.Method+")"))
		fmt.Fprintf(&b, "def test_finding_%02d_fixed():\n", i+1)
		fmt.Fprintf(&b, "    status, _ = _send(%s, %s, %s, %s)\n",
			strconv.QuoteToASCII(origBase),
			strconv.QuoteToASCII(sp.HTTPMethod),
			strconv.QuoteToASCII(pq),
			dictBuf.String())
		b.WriteString("    assert status in (401, 403, 404), f\"Expected 401/403/404 after fix, got HTTP {status}\"\n\n")
	}
	return b.Bytes()
}

func renderGoTestRepro(specs []ReplaySpec) []byte {
	var b bytes.Buffer
	b.WriteString("package repro_test\n\nimport (\n\t\"net/http\"\n\t\"os\"\n\t\"strings\"\n\t\"testing\"\n\t\"time\"\n)\n\n")
	b.WriteString("func TestFindingRegressions(t *testing.T) {\n")
	b.WriteString("\tbaseOverride := strings.TrimRight(os.Getenv(\"TARGET_BASE_URL\"), \"/\")\n")
	b.WriteString("\tclient := &http.Client{\n\t\tTimeout: 10 * time.Second,\n\t\tCheckRedirect: func(*http.Request, []*http.Request) error {\n\t\t\treturn http.ErrUseLastResponse\n\t\t},\n\t}\n")
	b.WriteString("\tcases := []struct {\n\t\tname    string\n\t\tbase    string\n\t\tmethod  string\n\t\tpath    string\n\t\theaders map[string]string\n\t}{\n")
	for i, sp := range specs {
		origBase, pq, _ := splitHTTPBaseAndPath(sp.TargetURL)
		fmt.Fprintf(&b, "\t\t{\n\t\t\tname:   %q,\n\t\t\tbase:   %q,\n\t\t\tmethod: %q,\n\t\t\tpath:   %q,\n\t\t\theaders: map[string]string{",
			fmt.Sprintf("finding_%02d_%s", i+1, sanitizeCommentLine(strings.ToLower(sp.Method))), origBase, sp.HTTPMethod, pq)
		for idx, k := range sortedHeaderKeys(sp.RequestHeaders) {
			if idx > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "%q: %q", k, sp.RequestHeaders[k])
		}
		b.WriteString("},\n\t\t},\n")
	}
	b.WriteString("\t}\n\tfor _, tc := range cases {\n\t\tt.Run(tc.name, func(t *testing.T) {\n")
	b.WriteString("\t\t\tbase := tc.base\n\t\t\tif baseOverride != \"\" {\n\t\t\t\tbase = baseOverride\n\t\t\t}\n")
	b.WriteString("\t\t\treq, err := http.NewRequest(tc.method, base+tc.path, nil)\n\t\t\tif err != nil {\n\t\t\t\tt.Fatalf(\"new request: %v\", err)\n\t\t\t}\n")
	b.WriteString("\t\t\tfor k, v := range tc.headers {\n\t\t\t\treq.Header.Set(k, v)\n\t\t\t}\n")
	b.WriteString("\t\t\tresp, err := client.Do(req)\n\t\t\tif err != nil {\n\t\t\t\tt.Fatalf(\"replay failed: %v\", err)\n\t\t\t}\n")
	b.WriteString("\t\t\t_ = resp.Body.Close()\n")
	b.WriteString("\t\t\tif resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusNotFound {\n")
	b.WriteString("\t\t\t\tt.Fatalf(\"expected 401/403/404 after fix, got HTTP %d\", resp.StatusCode)\n\t\t\t}\n\t\t})\n\t}\n}\n")
	return b.Bytes()
}

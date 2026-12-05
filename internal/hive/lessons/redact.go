// Package lessons manages privacy-scrubbed global agent cheat-sheets, error-pattern fingerprinting, and secret/PII redaction.
package lessons

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	reAnyURI       = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s)"'>\]]+`)
	rePEMBlock     = regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	rePEMHeader    = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:\s+(?:(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset):\s*[^\s]+|[A-Za-z0-9+/=]{2,}))*`)
	reAuthHeader   = regexp.MustCompile(`(?i)['"]?\bauthorization\b['"]?\s*[:=]\s*['"]?(?:(?:bearer|basic|token|digest|apikey|negotiate)\s+)?['"]?[^\s,;"'\])}]+['"]?`)
	reAuthScheme   = regexp.MustCompile(`(?i)\bbearer\s+['"]?[^\s,;"'\])}]+['"]?`)
	reBasicAuth    = regexp.MustCompile(`(?i)\bbasic\s+['"]?([A-Za-z0-9+/=_-]{6,})['"]?`)
	reSecretKV     = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_])['"]?(?:[A-Za-z0-9_.-]*[_.-])?(?:x-api-key|api[_-]?key|auth[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|vault[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?id|set-cookie|cookie|token|secret|password|passwd|pwd|apikey|credentials?)(?:[_.-][A-Za-z0-9_.-]*)?['"]?\s*[:=]\s*['"]?[^\s,;'")\]}]+['"]?`)
	reTokenPrefix  = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{6,}|(?i:sk_live_|sk_test_|rk_live_|rk_test_)[^\s,;'")\]]+|gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|(?i:akia|asia)[0-9A-Za-z]{12,}|(?i:aiza)[0-9A-Za-z_-]{10,}|xox[baprs]-[A-Za-z0-9-]+|hvs\.[A-Za-z0-9_-]{4,}|eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]+)?|crt1\.[0-9]{1,12}\.[A-Fa-f0-9]{32}\b|cmn1\.[A-Za-z0-9_-]{1,64}\.[0-9]{1,12}\.[A-Fa-f0-9]{64}\b)`)
	reEmail        = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b`)
	reWindowsPath  = regexp.MustCompile(`(?i)\b[a-z]:[\\/][^\s,;'")\]}]+`)
	reUNCPath      = regexp.MustCompile(`\\\\[^\s,;'")\]}]+`)
	reEmbeddedUnix = regexp.MustCompile(`(?i)(^|[\s=:(,'"])(?:~/(?:[^\s,;'")\]}]+)|/(?:users|home|var|etc|tmp|private|opt|root|mnt|volumes)/[^\s,;'")\]}]+)`)
	reIPv4         = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/\d{1,2})?\b`)
	reIPv6         = regexp.MustCompile(`(?i)\[[0-9a-f:.]+(?:%[A-Za-z0-9_.-]+)?\](?::\d{1,5})?|(^|[^A-Za-z0-9_:])(?:::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5}(?::(?:\d{1,3}\.){3}\d{1,3})?|(?:\d{1,3}\.){3}\d{1,3})\b|[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}(?::(?:\d{1,3}\.){3}\d{1,3})?(?:\b|$)|[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6}::)(?:%[A-Za-z0-9_.-]+)?(?:/\d{1,3})?`)
	reHostCand     = regexp.MustCompile(`\b[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+(?::\d{1,5})?\b`)
	reSafeSeg      = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	reSafeLineSeg  = regexp.MustCompile(`^[A-Za-z0-9._-]+(?::\d{1,6}(?:-\d{1,6})?)?$`)
)

var markdownInlineReplacer = strings.NewReplacer(
	"`", "'",
	"\\", `\\`,
	"<", "&lt;",
	">", "&gt;",
	"*", `\*`,
	"_", `\_`,
	"[", `\[`,
	"]", `\]`,
)

// IsAllowedCopatelRepoURI reports whether u points cleanly at the canonical Copatel repository without query/fragment parameters.
func IsAllowedCopatelRepoURI(u string) bool {
	lower := strings.ToLower(strings.TrimSpace(u))
	const repoBase = "https://github.com/proximaca/artex-copatelonline"
	if lower == repoBase {
		return true
	}
	return strings.HasPrefix(lower, repoBase+"/") && !strings.ContainsAny(u, "?#@")
}

// NormalizeEndpoint canonicalizes an HTTP route or repository file path into a clean leading-slash path.
func NormalizeEndpoint(endpoint, targetURL string) string {
	raw := SanitizeSingleLine(endpoint, 512)
	if raw == "" {
		tRaw := SanitizeSingleLine(targetURL, 512)
		if tRaw != "" {
			if !strings.Contains(tRaw, "://") && !strings.ContainsAny(tRaw, " \t") {
				tRaw = "https://" + tRaw
			}
			if parsed, err := url.Parse(tRaw); err == nil && parsed.Path != "" && parsed.Path != "/" {
				raw = parsed.Path
			}
		}
	}
	if raw == "" {
		return ""
	}
	lowerRaw := strings.ToLower(raw)
	if strings.HasPrefix(lowerRaw, "http://") || strings.HasPrefix(lowerRaw, "https://") {
		if parsed, err := url.Parse(raw); err == nil {
			raw = parsed.Path
		}
		if raw == "" {
			return ""
		}
	} else {
		for strings.HasPrefix(raw, "./") {
			raw = strings.TrimPrefix(raw, "./")
		}
		if parsed, err := url.Parse(raw); err == nil && parsed.Path != "" {
			raw = parsed.Path
		} else if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
			raw = raw[:idx]
		}
	}
	for strings.HasPrefix(raw, "./") {
		raw = strings.TrimPrefix(raw, "./")
	}
	for strings.HasPrefix(raw, "/./") {
		raw = "/" + strings.TrimPrefix(raw, "/./")
	}
	if raw == "" || raw == "." || raw == "/." {
		return ""
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	for len(raw) > 1 && strings.HasSuffix(raw, "/") {
		raw = strings.TrimSuffix(raw, "/")
	}
	return SanitizeSingleLine(raw, 256)
}

// SanitizeRCIEndpoint validates that raw is a safe relative repository source path allowed in anonymized RCI² bundles.
func SanitizeRCIEndpoint(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "..") || strings.Contains(trimmed, "\\") {
		return "", false
	}
	lowerRaw := strings.ToLower(trimmed)
	for _, hostLocalPref := range []string{
		"/users/", "/home/", "/var/", "/etc/", "/tmp/", "/private/", "/opt/", "/root/", "/mnt/", "/volumes/", "c:/",
	} {
		if strings.HasPrefix(lowerRaw, hostLocalPref) {
			return "", false
		}
	}
	if strings.Contains(lowerRaw, "://") {
		return "", false
	}
	clean := NormalizeEndpoint(trimmed, "")
	if clean == "" || clean == "/" || strings.ContainsAny(clean, "?#") {
		return "", false
	}
	segs := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for i, seg := range segs {
		if seg == "" {
			return "", false
		}
		if i == len(segs)-1 {
			if !reSafeLineSeg.MatchString(seg) {
				return "", false
			}
		} else if !reSafeSeg.MatchString(seg) {
			return "", false
		}
	}
	if len(segs) == 1 {
		switch clean {
		case "/Dockerfile", "/docker-compose.yml", "/README.md", "/AGENTS.md", "/.golangci.yml", "/.goreleaser.yaml":
			return clean, true
		}
		if strings.HasSuffix(strings.ToLower(segs[0]), ".go") {
			return clean, true
		}
		return "", false
	}
	switch segs[0] {
	case "internal", "cmd", "pkg", "src", "skills", "deploy", "spec", ".github":
	default:
		return "", false
	}
	lastSeg := segs[len(segs)-1]
	baseLast := lastSeg
	if colon := strings.IndexByte(baseLast, ':'); colon > 0 {
		baseLast = baseLast[:colon]
	}
	lastLower := strings.ToLower(baseLast)
	for _, ext := range []string{
		".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".css", ".rs", ".java", ".c", ".cpp", ".rb",
		".md", ".yml", ".yaml", ".json", ".service", ".conf", ".html",
	} {
		if strings.HasSuffix(lastLower, ext) {
			return clean, true
		}
	}
	// Allow clean repo package/directory references under known Copatel internal/<pkg> directories (never tenant API paths).
	if segs[0] == "internal" && !strings.Contains(lastSeg, ".") && !strings.Contains(lastSeg, ":") {
		switch segs[1] {
		case "apperr", "arena", "artex", "bandit", "cli", "graph", "hive", "mcp", "mesh", "planner", "proof", "rci", "server", "validator":
			if len(segs) == 2 || (segs[1] == "hive" && len(segs) == 3 && (segs[2] == "rpg" || segs[2] == "lessons")) {
				return clean, true
			}
		}
	}
	return "", false
}

// RedactSensitiveText scrubs credentials, bearer tokens, emails, IPs, hostnames, and host-local paths from s.
func RedactSensitiveText(s string, maxBytes int) string {
	return RedactSensitiveTextWithOptions(s, maxBytes, false)
}

// SanitizeBoardText scrubs sensitive material from swarm board text while preserving safe relative HTTP routes.
func SanitizeBoardText(raw string, maxBytes int) string {
	return SanitizeSingleLine(RedactSensitiveTextWithOptions(raw, maxBytes, true), maxBytes)
}

// IsSafeRelativeBoardRoute reports whether core is a clean relative HTTP route safe to preserve in board messages.
func IsSafeRelativeBoardRoute(core string) bool {
	if !strings.HasPrefix(core, "/") || len(core) <= 1 || strings.HasPrefix(core, "//") {
		return false
	}
	if strings.Contains(core, "..") || strings.ContainsAny(core, "\\?#@") {
		return false
	}
	lower := strings.ToLower(core)
	for _, hostPref := range []string{
		"/users/", "/home/", "/var/", "/etc/", "/tmp/", "/private/",
		"/opt/", "/root/", "/mnt/", "/volumes/", "/proc/", "/sys/",
		"/usr/", "/bin/", "/sbin/", "/lib/", "/dev/",
	} {
		if strings.HasPrefix(lower, hostPref) || lower == strings.TrimSuffix(hostPref, "/") {
			return false
		}
	}
	for _, seg := range strings.Split(strings.TrimPrefix(core, "/"), "/") {
		if seg == "" {
			continue
		}
		if IsSensitiveHostname(seg) {
			return false
		}
	}
	return true
}

// RedactSensitiveTextWithOptions scrubs secrets/PII/hosts from s, optionally preserving relative routes.
func RedactSensitiveTextWithOptions(s string, maxBytes int, allowRelativeRoutes bool) string {
	clean := SanitizeSingleLine(s, max(4096, maxBytes*8))

	clean = reAnyURI.ReplaceAllStringFunc(clean, func(m string) string {
		trimmed := strings.TrimRight(m, ".,;:")
		suffix := m[len(trimmed):]
		if IsAllowedCopatelRepoURI(trimmed) {
			return m
		}
		return "[redacted-url]" + suffix
	})
	clean = rePEMBlock.ReplaceAllString(clean, "[redacted-secret]")
	clean = rePEMHeader.ReplaceAllString(clean, "[redacted-secret]")
	clean = reAuthHeader.ReplaceAllString(clean, "[redacted-secret]")
	clean = reAuthScheme.ReplaceAllString(clean, "[redacted-secret]")
	clean = reBasicAuth.ReplaceAllStringFunc(clean, func(m string) string {
		parts := reBasicAuth.FindStringSubmatch(m)
		if len(parts) == 2 && looksLikeBasicAuthCred(parts[1]) {
			return "[redacted-secret]"
		}
		return m
	})
	clean = reSecretKV.ReplaceAllString(clean, "${1}[redacted-secret]")
	clean = reTokenPrefix.ReplaceAllString(clean, "[redacted-secret]")
	clean = reEmail.ReplaceAllString(clean, "[redacted-email]")
	clean = reUNCPath.ReplaceAllString(clean, "[redacted-endpoint]")
	clean = reWindowsPath.ReplaceAllString(clean, "[redacted-endpoint]")
	clean = reEmbeddedUnix.ReplaceAllString(clean, "${1}[redacted-endpoint]")

	words := strings.Fields(clean)
	for i, w := range words {
		leadTrim := strings.TrimLeft(w, "([{'\"")
		lead := w[:len(w)-len(leadTrim)]
		core := strings.TrimRight(leadTrim, ".,;:)]}'\"")
		trail := leadTrim[len(core):]
		if strings.HasPrefix(core, "//") && len(core) > 2 {
			words[i] = lead + "[redacted-endpoint]" + trail
		} else if strings.HasPrefix(core, "/") && len(core) > 1 {
			if safePath, ok := SanitizeRCIEndpoint(core); ok {
				words[i] = lead + safePath + trail
			} else if allowRelativeRoutes && IsSafeRelativeBoardRoute(core) {
				words[i] = lead + core + trail
			} else {
				words[i] = lead + "[redacted-endpoint]" + trail
			}
		} else if strings.HasPrefix(core, "internal/") || strings.HasPrefix(core, "cmd/") || strings.HasPrefix(core, "pkg/") || strings.HasPrefix(core, "spec/") {
			if _, ok := SanitizeRCIEndpoint("/" + core); ok {
				words[i] = lead + core + trail
			}
		}
	}
	clean = strings.Join(words, " ")

	clean = reIPv6.ReplaceAllStringFunc(clean, func(m string) string {
		prefix := ""
		cand := m
		if len(cand) > 0 && !isIPv6StartChar(cand[0]) {
			prefix = cand[:1]
			cand = cand[1:]
		}
		if isIPv6Literal(cand) {
			return prefix + "[redacted-ip]"
		}
		return m
	})
	clean = reIPv4.ReplaceAllStringFunc(clean, func(m string) string {
		hostPart := m
		if idx := strings.IndexAny(hostPart, ":/"); idx >= 0 {
			hostPart = hostPart[:idx]
		}
		octets := strings.Split(hostPart, ".")
		if len(octets) != 4 {
			return m
		}
		for _, oc := range octets {
			n, err := strconv.Atoi(oc)
			if err != nil || n < 0 || n > 255 {
				return m
			}
		}
		return "[redacted-ip]"
	})
	clean = reHostCand.ReplaceAllStringFunc(clean, func(m string) string {
		if IsSensitiveHostname(m) {
			return "[redacted-host]"
		}
		return m
	})

	return TruncateRedactedSafe(clean, maxBytes)
}

func isIPv6StartChar(b byte) bool {
	return b == '[' || b == ':' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isIPv6Literal(s string) bool {
	if strings.HasPrefix(s, "[") {
		if ap, err := netip.ParseAddrPort(s); err == nil && ap.Addr().Is6() {
			return true
		}
		if strings.HasSuffix(s, "]") {
			if addr, err := netip.ParseAddr(s[1 : len(s)-1]); err == nil && addr.Is6() {
				return true
			}
		}
		return false
	}
	if strings.Contains(s, "/") {
		if pfx, err := netip.ParsePrefix(s); err == nil && pfx.Addr().Is6() {
			return true
		}
		return false
	}
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Is6()
}

func isPureLowerASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

func hasASCIIAlpha(s string) bool {
	for i := range len(s) {
		if (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') {
			return true
		}
	}
	return false
}

// IsSensitiveHostname reports whether cand looks like a target/internal hostname rather than a source filename or numeric metric range.
func IsSensitiveHostname(cand string) bool {
	host := cand
	hasPort := false
	if idx := strings.LastIndexByte(host, ':'); idx >= 0 {
		hasPort = true
		host = host[:idx]
	}
	lower := strings.ToLower(host)
	if lower == "github.com" {
		return false
	}
	for _, ext := range []string{
		".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".rs", ".java", ".c", ".cpp", ".h", ".rb",
		".md", ".json", ".jsonl", ".yml", ".yaml", ".toml", ".mod", ".sum", ".html", ".css",
		".svg", ".txt", ".sql", ".proto", ".env", ".tmp", ".salt", ".service", ".conf",
	} {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}
	if hasPort {
		return true
	}
	labels := strings.Split(lower, ".")
	if len(labels) < 2 {
		return false
	}
	allDigits := true
	for _, lb := range labels {
		for i := range len(lb) {
			if lb[i] < '0' || lb[i] > '9' {
				allDigits = false
				break
			}
		}
	}
	if allDigits {
		return false
	}
	tld := labels[len(labels)-1]
	switch tld {
	case "internal", "local", "lan", "corp", "intranet", "priv", "private", "home", "arpa",
		"localhost", "svc", "cluster", "test", "example", "invalid", "onion",
		"com", "org", "net", "io", "dev", "app", "ai", "co", "cloud", "tech", "xyz",
		"me", "info", "biz", "edu", "gov", "mil", "eu", "uk", "de", "fr", "ru", "cn",
		"jp", "br", "in", "au", "ca", "ch", "nl", "se", "no", "fi", "dk", "pl", "it",
		"es", "kr", "sg", "hk", "tw", "il", "ae", "za", "us", "online", "site", "store", "pro", "gg":
		return true
	}
	// Require a pure alphabetic TLD (>= 2 chars) and alphabetic host label so numeric ranges like "6.6k-7.3k" are never misclassified.
	if host == lower && len(labels) >= 3 && len(tld) >= 2 && isPureLowerASCII(tld) && hasASCIIAlpha(labels[0]) {
		return true
	}
	return false
}

// TruncateRedactedSafe truncates s to maxBytes without cutting a [redacted-...] placeholder in half.
func TruncateRedactedSafe(s string, maxBytes int) string {
	out := TruncateUTF8(s, maxBytes)
	if openIdx := strings.LastIndex(out, "[redacted-"); openIdx >= 0 {
		if !strings.Contains(out[openIdx:], "]") {
			out = strings.TrimSpace(out[:openIdx])
		}
	}
	return out
}

// TruncateWordSafe truncates s to at most maxBytes on a word boundary and appends "..." when shortened.
func TruncateWordSafe(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if maxBytes <= 0 || len(trimmed) <= maxBytes {
		return trimmed
	}
	if maxBytes <= 3 {
		return TruncateRedactedSafe(trimmed, maxBytes)
	}
	cut := TruncateRedactedSafe(trimmed, maxBytes-3)
	if len(cut) < len(trimmed) {
		if sp := strings.LastIndexByte(cut, ' '); sp >= maxBytes/2 {
			cut = strings.TrimSpace(cut[:sp])
		}
		cut = strings.TrimRight(cut, ",;:-(")
		if cut != "" {
			return cut + "..."
		}
	}
	return cut
}

// SanitizeSingleLine strips control/format characters, collapses whitespace, and truncates to maxBytes.
func SanitizeSingleLine(s string, maxBytes int) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || r == '\u0085' || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	return TruncateUTF8(strings.Join(strings.Fields(clean), " "), maxBytes)
}

// SanitizeMarkdownCode formats s as safe single-line inline code content.
func SanitizeMarkdownCode(s string, maxBytes int) string {
	return strings.ReplaceAll(SanitizeSingleLine(s, maxBytes), "`", "'")
}

// SanitizeMarkdownInline escapes inline Markdown/HTML metacharacters safely on one line.
func SanitizeMarkdownInline(s string, maxBytes int) string {
	return markdownInlineReplacer.Replace(SanitizeSingleLine(s, maxBytes))
}

// TruncateUTF8 truncates s cleanly at a UTF-8 rune boundary within maxBytes.
func TruncateUTF8(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxBytes {
		return strings.Clone(trimmed)
	}
	for maxBytes > 0 && !utf8.RuneStart(trimmed[maxBytes]) {
		maxBytes--
	}
	return strings.Clone(strings.TrimSpace(trimmed[:maxBytes]))
}

// SanitizeIdentifier validates and scrubs an identifier while rejecting redacted secrets.
func SanitizeIdentifier(raw string, maxBytes int) string {
	redacted := RedactSensitiveText(raw, max(maxBytes, 512))
	if strings.Contains(redacted, "[redacted-") {
		return ""
	}
	clean := SanitizeSingleLine(redacted, maxBytes)
	if clean == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		}
	}
	return TruncateUTF8(b.String(), maxBytes)
}

// SanitizeText scrubs sensitive tokens/hosts from raw and returns a single-line bounded string.
func SanitizeText(raw string, maxBytes int) string {
	return SanitizeSingleLine(RedactSensitiveText(raw, maxBytes), maxBytes)
}

// SanitizeRFC3339 validates and normalizes an RFC 3339 timestamp to UTC.
func SanitizeRFC3339(raw string) string {
	clean := strings.TrimSpace(raw)
	if clean == "" || len(clean) > 48 {
		return ""
	}
	ts, err := time.Parse(time.RFC3339, clean)
	if err != nil {
		return ""
	}
	return ts.UTC().Format(time.RFC3339)
}

// SafeStorageErr wraps low-level I/O or JSON errors without leaking host filesystem paths.
func SafeStorageErr(sentinel error, op, logicalPath string, err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Err != nil {
		return fmt.Errorf("%w: %s %s: %s", sentinel, op, logicalPath, pathErr.Err.Error())
	}
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) && linkErr.Err != nil {
		return fmt.Errorf("%w: %s %s: %s", sentinel, op, logicalPath, linkErr.Err.Error())
	}
	var synErr *json.SyntaxError
	if errors.As(err, &synErr) {
		return fmt.Errorf("%w: %s %s: %s", sentinel, op, logicalPath, synErr.Error())
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return fmt.Errorf("%w: %s %s: %s", sentinel, op, logicalPath, typeErr.Error())
	}
	return fmt.Errorf("%w: %s %s: %s", sentinel, op, logicalPath, RedactSensitiveText(err.Error(), 240))
}

// WriteFileAtomic writes content atomically with 0600 permissions and fsync before rename.
func WriteFileAtomic(targetPath string, content []byte) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".copatel-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// SyncDir flushes directory metadata for dir to durable storage.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// ReadGlobalJSONReadOnly reads and decodes <baseDir>/_global/<fileName> into dst without creating directories.
func ReadGlobalJSONReadOnly(baseDir, fileName string, sentinel error, dst any) (bool, error) {
	path := filepath.Join(baseDir, "_global", fileName)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, SafeStorageErr(sentinel, "stat", "_global/"+fileName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, SafeStorageErr(sentinel, "invalid", "_global/"+fileName, errors.New("non-regular file"))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, SafeStorageErr(sentinel, "read", "_global/"+fileName, err)
	}
	if uErr := json.Unmarshal(raw, dst); uErr != nil {
		return false, SafeStorageErr(sentinel, "corrupt", "_global/"+fileName, uErr)
	}
	return true, nil
}

// WriteGlobalJSONAtomic writes v as indented JSON to <baseDir>/_global/<fileName> with atomic rename and dir fsync.
func WriteGlobalJSONAtomic(baseDir, fileName string, sentinel error, v any) error {
	if baseDir == "" {
		return nil
	}
	dir := filepath.Join(baseDir, "_global")
	info, statErr := os.Stat(dir)
	dirExisted := statErr == nil && info.IsDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return SafeStorageErr(sentinel, "mkdir", "_global", err)
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err == nil {
		err = WriteFileAtomic(filepath.Join(dir, fileName), append(raw, '\n'))
	}
	if err != nil {
		if !dirExisted {
			_ = os.Remove(dir)
		}
		return SafeStorageErr(sentinel, "write", "_global/"+fileName, err)
	}
	_ = SyncDir(dir)
	return nil
}

// ResourcePrefix extracts the parent resource scope path from a normalized endpoint.
func ResourcePrefix(endpoint string) string {
	segs := strings.Split(strings.Trim(endpoint, "/"), "/")
	if len(segs) == 0 || segs[0] == "" {
		return ""
	}
	if len(segs) >= 2 {
		return "/" + strings.Join(segs[:len(segs)-1], "/")
	}
	if IsBackendSourceFile("/" + segs[0]) {
		return "/"
	}
	return "/" + segs[0]
}

// NormalizeSeverity canonicalizes a finding severity label.
func NormalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info", "informational":
		return "info"
	case "low":
		return "low"
	case "med", "medium", "moderate":
		return "medium"
	case "high":
		return "high"
	case "crit", "critical":
		return "critical"
	default:
		return ""
	}
}

// NormalizeResolution canonicalizes a lead or chain resolution status.
func NormalizeResolution(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "verified", "confirmed", "accepted":
		return "verified"
	default:
		return "ruled_out"
	}
}

// InferCategory resolves a finding category from explicit input, summary text, endpoint path, and task mode.
func InferCategory(explicit, summary, endpoint, mode string) string {
	if clean := strings.ToLower(SanitizeSingleLine(explicit, 48)); clean != "" {
		return clean
	}
	joined := strings.ToLower(summary + " " + endpoint)
	if mode == "improve" {
		switch {
		case strings.Contains(joined, "perf") || strings.Contains(joined, "latency") || strings.Contains(joined, "alloc") || strings.Contains(joined, "bottleneck") || strings.Contains(joined, "amplification"):
			return "perf_bottleneck"
		case strings.Contains(joined, "race") || strings.Contains(joined, "deadlock") || strings.Contains(joined, "mutex") || strings.Contains(joined, "contention"):
			return "lock_contention"
		case strings.Contains(joined, "unbounded") || strings.Contains(joined, "evict") || strings.Contains(joined, "memory leak") || strings.Contains(joined, "oom") || strings.Contains(joined, "cap"):
			return "resource_bound"
		case strings.Contains(joined, "coupling") || strings.Contains(joined, "refactor") || strings.Contains(joined, "architect"):
			return "domain_coupling"
		case strings.Contains(joined, "reliab") || strings.Contains(joined, "retry") || strings.Contains(joined, "timeout") || strings.Contains(joined, "circuit") || strings.Contains(joined, "fallback"):
			return "reliability_gap"
		case strings.Contains(joined, "ergonom") || strings.Contains(joined, "cli") || strings.Contains(joined, "alias") || strings.Contains(joined, "ux") || strings.Contains(joined, "dx"):
			return "dx_friction"
		case strings.Contains(joined, "coverage") || strings.Contains(joined, "benchmark") || strings.Contains(joined, "test"):
			return "test_gap"
		}
		if IsSourceCodePath(endpoint) {
			return "domain_coupling"
		}
	}
	switch {
	case strings.Contains(joined, "ssrf") || strings.Contains(joined, "fetch") || strings.Contains(joined, "metadata"):
		return "ssrf_primitive"
	case strings.Contains(joined, "webhook") || strings.Contains(joined, "callback"):
		return "webhook_callback"
	case strings.Contains(joined, "redirect"):
		return "open_redirect"
	case strings.Contains(joined, "idor") || strings.Contains(joined, "bola") || strings.Contains(joined, "tenant"):
		return "idor_read"
	case strings.Contains(joined, "cors"):
		return "cors_misconfig"
	case strings.Contains(joined, "token") || strings.Contains(joined, "jwt") || strings.Contains(joined, "cookie") || strings.Contains(joined, "secret"):
		return "token_leak"
	case strings.Contains(joined, "auth") || strings.Contains(joined, "role") || strings.Contains(joined, "permission") || strings.Contains(joined, "acl"):
		return "auth_weakness"
	case strings.Contains(joined, "config") || strings.Contains(joined, "debug") || strings.Contains(joined, "env") || strings.Contains(joined, "swagger") || strings.Contains(joined, "openapi"):
		return "config_exposure"
	case strings.Contains(joined, "update") || strings.Contains(joined, "delete") || strings.Contains(joined, "transfer") || strings.Contains(joined, "checkout"):
		return "state_mutation"
	default:
		return "route_disclosure"
	}
}

// IsEngineeringCategory reports whether cat belongs to engineering self-improvement categories.
func IsEngineeringCategory(cat string) bool {
	switch cat {
	case "perf_bottleneck", "io_amplification", "concurrency_hazard", "lock_contention", "resource_bound", "domain_coupling", "reliability_gap", "arch_coupling", "dx_friction", "test_gap":
		return true
	default:
		return false
	}
}

// IsBackendSourceFile reports whether ep looks like a backend source file path.
func IsBackendSourceFile(ep string) bool {
	lower := strings.ToLower(strings.TrimSpace(ep))
	for _, ext := range []string{".go", ".py", ".ts", ".tsx", ".rs", ".java", ".c", ".cpp", ".rb"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	for _, pref := range []string{"/cmd/", "/pkg/", "/src/"} {
		if strings.HasPrefix(lower, pref) {
			return true
		}
	}
	return false
}

// IsSourceCodePath reports whether ep looks like any source-code file path.
func IsSourceCodePath(ep string) bool {
	if IsBackendSourceFile(ep) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(ep))
	for _, ext := range []string{".js", ".jsx"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return strings.HasPrefix(lower, "/internal/")
}

// DeriveTestSiblingPath returns the conventional sibling test file path for a source file, or empty if already a test.
func DeriveTestSiblingPath(trimmed, lastSeg string) string {
	lower := strings.ToLower(lastSeg)
	switch {
	case strings.HasSuffix(lower, "_test.go") || strings.HasPrefix(lower, "test_") || strings.Contains(lower, ".test."):
		return ""
	case strings.HasSuffix(lower, ".go"):
		return trimmed[:len(trimmed)-3] + "_test.go"
	case strings.HasSuffix(lower, ".py"):
		dir := trimmed[:len(trimmed)-len(lastSeg)]
		return dir + "test_" + lastSeg
	case strings.HasSuffix(lower, ".ts"):
		return trimmed[:len(trimmed)-3] + ".test.ts"
	default:
		return ""
	}
}

// LooksLikeObjectID reports whether a URL path segment resembles a numeric or UUID object identifier.
func LooksLikeObjectID(seg string) bool {
	s := strings.TrimSpace(seg)
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	allDigits := true
	for _, r := range s {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	if len(s) == 36 && strings.Count(s, "-") == 4 {
		hexCount := 0
		for _, r := range strings.ToLower(s) {
			if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
				hexCount++
			} else if r != '-' {
				return false
			}
		}
		return hexCount == 32
	}
	return false
}

// looksLikeBasicAuthCred distinguishes Base64 HTTP Basic auth credentials (e.g. dXNlcjpwYXNz, dXNlcjpw, YTpi)
// from plain lowercase English words following "basic " (e.g. "basic health", "basic counters").
func looksLikeBasicAuthCred(tok string) bool {
	if len(tok) < 6 {
		return false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		decoded, err := enc.DecodeString(tok)
		if err != nil || len(decoded) < 3 {
			continue
		}
		hasColon := false
		allPrintable := true
		for _, b := range decoded {
			if b == ':' {
				hasColon = true
			}
			if b < 0x20 || b > 0x7e {
				allPrintable = false
				break
			}
		}
		if hasColon && allPrintable {
			return true
		}
	}
	if len(tok) < 8 {
		return false
	}
	var hasUpper, hasLower, hasDigit, hasB64Sym bool
	for _, r := range tok {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		case r == '+' || r == '/' || r == '=':
			hasB64Sym = true
		}
	}
	if hasB64Sym || (hasUpper && hasLower && hasDigit) {
		return true
	}
	if hasUpper && (hasLower || hasDigit) && len(tok) >= 12 {
		return true
	}
	return hasDigit && hasLower && len(tok) >= 12
}

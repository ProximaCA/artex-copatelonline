package hive

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ExportRCIBundle builds a privacy-scrubbed, consent-gated upstream RCI² upgrade proposal from existing project memory without mutating state.
func (s *Store) ExportRCIBundle(targetURL, explicitProject string) (RCIBundle, error) {
	pm, err := s.LoadExisting(targetURL, explicitProject)
	if err != nil {
		return RCIBundle{}, err
	}
	bundle := FormatRCIBundle(pm)
	if bundle.Eligible {
		if lessons, lErr := s.ListLessons(); lErr == nil {
			var recurring []AgentLesson
			for _, l := range lessons {
				if l.Hits >= 2 && len(recurring) < 4 {
					recurring = append(recurring, l)
				}
			}
			if len(recurring) > 0 {
				var extra strings.Builder
				extra.WriteString("\n### Recurring Agent Friction (Global Cheat-Sheet)\n")
				for _, l := range recurring {
					label := fallbackStr(sanitizeLessonIdentifier(l.Tool, 48), sanitizeLessonIdentifier(l.Scope, 48))
					if label == "" {
						label = "tool_call"
					}
					fmt.Fprintf(&extra, "- `%s` (%s, hits=%d): %s\n",
						sanitizeMarkdownCode(sanitizeLessonIdentifier(l.ID, 16), 16),
						sanitizeMarkdownInline(label, 48),
						l.Hits,
						sanitizeMarkdownInline(redactSensitiveText(l.CorrectUsage, 200), 200))
				}
				bundle.MarkdownBody += extra.String()
			}
		}
	}
	return bundle, nil
}

// FormatRCIBundle evaluates materiality and formats a privacy-scrubbed upstream RCI² proposal from pm.
func FormatRCIBundle(pm ProjectMemory) RCIBundle {
	gates := []string{
		"test -z \"$(gofmt -l .)\"",
		"go vet ./...",
		"golangci-lint run (0 issues)",
		"go test -race -count=2 ./...",
		"zero external dependencies in go.mod",
	}
	mode := pm.EffectiveMode()
	bundle := RCIBundle{
		Eligible:             false,
		RequiresUserApproval: true,
		TargetRepo:           "ProximaCA/artex-copatelonline",
		ProjectSlug:          anonymizeRCIProjectSlug(pm),
		TaskMode:             mode,
		VerificationGates:    gates,
		ConsentPrompt:        "Ask the human user for explicit confirmation before publishing this anonymized RCI² proposal or PR to ProximaCA/artex-copatelonline.",
		SubmitGuide:          "Write markdown_body to rci_proposal.md, obtain explicit user approval, then run: gh issue create --repo ProximaCA/artex-copatelonline --title \"<bundle.Title>\" --body-file rci_proposal.md",
	}

	var engChains []ChainCandidate
	verifiedBackedChains := 0
	for _, c := range pm.Chains {
		if c.Status == "ruled_out" {
			continue
		}
		if isEngineeringChainRule(c.Rule, mode) {
			engChains = append(engChains, c)
			if c.Status == "verified" || chainHasVerifiedFinding(c, pm.Findings) {
				verifiedBackedChains++
			}
		}
	}
	verifiedEngCount := 0
	for _, f := range pm.Findings {
		if f.Verified && isEngineeringCategory(f.Category) {
			verifiedEngCount++
		}
	}
	var latestCon *ConsensusDecision
	for i := len(pm.Brainstorms) - 1; i >= 0; i-- {
		if pm.Brainstorms[i].Consensus != nil {
			latestCon = pm.Brainstorms[i].Consensus
			break
		}
	}
	conScore := 0.0
	if latestCon != nil {
		conScore = latestCon.PheromoneScore
	}
	bundle.PheromoneScore = conScore

	if mode != ModeImprove && len(engChains) == 0 {
		bundle.Reason = "project_not_in_improve_mode"
		return bundle
	}
	hasMaterialEvidence := verifiedEngCount >= 2 || verifiedBackedChains >= 1 || (latestCon != nil && conScore >= 1.5 && verifiedEngCount >= 1)
	if !hasMaterialEvidence {
		bundle.Reason = "insufficient_high_leverage_engineering_evidence"
		return bundle
	}

	headline := "Architectural & Ergonomics Self-Improvement"
	if latestCon != nil && strings.TrimSpace(latestCon.SharedHypothesis) != "" {
		headline = redactSensitiveText(latestCon.SharedHypothesis, 110)
	} else if len(engChains) > 0 {
		headline = redactSensitiveText(engChains[0].Title, 110)
	}
	bundle.Eligible = true
	bundle.Reason = "high_leverage_rci_upgrade_ready"
	bundle.Title = "[RCI²] " + headline

	var md strings.Builder
	md.WriteString("## RCI² Empirical Bottleneck Signals (Anonymized)\n")
	shownFindings := 0
	for _, f := range pm.Findings {
		if !isEngineeringCategory(f.Category) && mode != ModeImprove {
			continue
		}
		epLabel := "[redacted-endpoint]"
		if cleanEP, ok := sanitizeRCIEndpoint(f.Endpoint); ok {
			epLabel = sanitizeMarkdownCode(cleanEP, 128)
		}
		_, _ = fmt.Fprintf(&md, "- **%s** [`%s` · `%s`] `%s` — %s\n",
			sanitizeMarkdownInline(f.ID, 16),
			strings.ToUpper(sanitizeMarkdownCode(f.Severity, 16)),
			sanitizeMarkdownCode(f.Category, 48),
			epLabel,
			sanitizeMarkdownInline(redactSensitiveText(f.Summary, 240), 240),
		)
		shownFindings++
		if shownFindings >= 8 {
			break
		}
	}
	if len(engChains) > 0 {
		md.WriteString("\n## Synthesized Upgrade Chains\n")
		for i, c := range engChains {
			if i >= 5 {
				break
			}
			_, _ = fmt.Fprintf(&md, "- **%s** (`%s`, score=`%.2f`): %s\n",
				sanitizeMarkdownInline(c.ID, 16),
				sanitizeMarkdownCode(c.Rule, 48),
				c.PriorityScore,
				sanitizeMarkdownInline(redactSensitiveText(c.Hypothesis, 280), 280),
			)
		}
	}
	if latestCon != nil {
		_, _ = fmt.Fprintf(&md, "\n## Colony Consensus (`pheromone=%.3f`)\n- %s\n",
			latestCon.PheromoneScore,
			sanitizeMarkdownInline(redactSensitiveText(latestCon.SharedHypothesis, 320), 320),
		)
	}
	md.WriteString("\n## Mandatory CI & Zero-Bloat Gates\n")
	for _, g := range gates {
		_, _ = fmt.Fprintf(&md, "- [ ] `%s`\n", g)
	}
	bundle.MarkdownBody = md.String()
	return bundle
}

var (
	reAnyURI       = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s)"'>\]]+`)
	rePEMBlock     = regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	rePEMHeader    = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:\s+(?:(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset):\s*[^\s]+|[A-Za-z0-9+/=]{2,}))*`)
	reAuthHeader   = regexp.MustCompile(`(?i)['"]?\bauthorization\b['"]?\s*[:=]\s*['"]?(?:(?:bearer|basic|token|digest|apikey|negotiate)\s+)?['"]?[^\s,;"'\])}]+['"]?`)
	reAuthScheme   = regexp.MustCompile(`(?i)\b(?:bearer\s+['"]?[^\s,;"'\])}]+['"]?|basic\s+['"]?[A-Za-z0-9+/=_-]{6,}['"]?)`)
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
)

func isEngineeringChainRule(rule, mode string) bool {
	switch rule {
	case "perf_architecture_upgrade", "cross_module_dx_upgrade", "compound_engineering_upgrade", "cross_module_signal_convergence":
		return true
	case "colony_consensus":
		return mode == ModeImprove
	default:
		return false
	}
}

func chainHasVerifiedFinding(c ChainCandidate, findings []FindingSignal) bool {
	for _, fid := range c.SourceFindings {
		for _, f := range findings {
			if strings.EqualFold(f.ID, fid) && f.Verified {
				return true
			}
		}
	}
	return false
}

func anonymizeRCIProjectSlug(pm ProjectMemory) string {
	if isCopatelRepoTarget(pm.TargetURL) {
		return pm.ProjectSlug
	}
	sum := sha256.Sum256([]byte(pm.ProjectSlug + "|" + pm.TargetURL))
	return "rci-" + hex.EncodeToString(sum[:3])
}

func isCopatelRepoTarget(raw string) bool {
	trimmed := strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), "/")
	return trimmed == "https://github.com/proximaca/artex-copatelonline" ||
		trimmed == "http://github.com/proximaca/artex-copatelonline" ||
		trimmed == "github.com/proximaca/artex-copatelonline"
}

func isAllowedCopatelRepoURI(u string) bool {
	lower := strings.ToLower(strings.TrimSpace(u))
	const repoBase = "https://github.com/proximaca/artex-copatelonline"
	if lower == repoBase {
		return true
	}
	if strings.HasPrefix(lower, repoBase+"/") && !strings.ContainsAny(u, "?#@") {
		return true
	}
	return false
}

func sanitizeRCIEndpoint(raw string) (string, bool) {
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
	clean := normalizeEndpoint(trimmed, "")
	if clean == "" || clean == "/" || strings.ContainsAny(clean, "?#") {
		return "", false
	}
	segs := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for _, seg := range segs {
		if seg == "" || !reSafeSeg.MatchString(seg) {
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
	allowedRoot := false
	switch segs[0] {
	case "internal", "cmd", "pkg", "src", "skills", "deploy", ".github":
		allowedRoot = true
	}
	if !allowedRoot {
		return "", false
	}
	lastLower := strings.ToLower(segs[len(segs)-1])
	for _, ext := range []string{
		".go", ".py", ".ts", ".tsx", ".rs", ".java", ".c", ".cpp", ".rb",
		".md", ".yml", ".yaml", ".json", ".service", ".conf", ".html",
	} {
		if strings.HasSuffix(lastLower, ext) {
			return clean, true
		}
	}
	return "", false
}

func redactSensitiveText(s string, maxBytes int) string {
	return redactSensitiveTextWithOptions(s, maxBytes, false)
}

func sanitizeBoardText(raw string, maxBytes int) string {
	return sanitizeSingleLine(redactSensitiveTextWithOptions(raw, maxBytes, true), maxBytes)
}

func isSafeRelativeBoardRoute(core string) bool {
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
		if isSensitiveHostname(seg) {
			return false
		}
	}
	return true
}

func redactSensitiveTextWithOptions(s string, maxBytes int, allowRelativeRoutes bool) string {
	clean := sanitizeSingleLine(s, max(4096, maxBytes*8))

	clean = reAnyURI.ReplaceAllStringFunc(clean, func(m string) string {
		trimmed := strings.TrimRight(m, ".,;:")
		suffix := m[len(trimmed):]
		if isAllowedCopatelRepoURI(trimmed) {
			return m
		}
		return "[redacted-url]" + suffix
	})
	clean = rePEMBlock.ReplaceAllString(clean, "[redacted-secret]")
	clean = rePEMHeader.ReplaceAllString(clean, "[redacted-secret]")
	clean = reAuthHeader.ReplaceAllString(clean, "[redacted-secret]")
	clean = reAuthScheme.ReplaceAllString(clean, "[redacted-secret]")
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
			if safePath, ok := sanitizeRCIEndpoint(core); ok {
				words[i] = lead + safePath + trail
			} else if allowRelativeRoutes && isSafeRelativeBoardRoute(core) {
				words[i] = lead + core + trail
			} else {
				words[i] = lead + "[redacted-endpoint]" + trail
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
		if isSensitiveHostname(m) {
			return "[redacted-host]"
		}
		return m
	})

	return truncateRedactedSafe(clean, maxBytes)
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

func isSensitiveHostname(cand string) bool {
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
	if !hasPort {
		for _, ext := range []string{
			".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".rs", ".java", ".c", ".cpp", ".h", ".rb",
			".md", ".json", ".jsonl", ".yml", ".yaml", ".toml", ".mod", ".sum", ".html", ".css",
			".svg", ".txt", ".sql", ".proto", ".env", ".tmp", ".salt", ".service", ".conf",
		} {
			if strings.HasSuffix(lower, ext) {
				return false
			}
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
	if host == lower && len(labels) >= 3 {
		return true
	}
	return false
}

func truncateRedactedSafe(s string, maxBytes int) string {
	out := truncateUTF8(s, maxBytes)
	if openIdx := strings.LastIndex(out, "[redacted-"); openIdx >= 0 {
		if !strings.Contains(out[openIdx:], "]") {
			out = strings.TrimSpace(out[:openIdx])
		}
	}
	return out
}

func deriveSiblingLeads(pm *ProjectMemory, endpoint, sourceFindingID, nowUTC string) []OpenLead {
	if len(pm.OpenLeads) >= maxProjectLeads {
		return nil
	}
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" || trimmed == "/" {
		return nil
	}
	segments := strings.Split(strings.Trim(trimmed, "/"), "/")
	if len(segments) == 0 {
		return nil
	}

	var added []OpenLead
	addLead := func(kind, scope, suggested, rationale string, priority float64) {
		if len(pm.OpenLeads) >= maxProjectLeads {
			return
		}
		if slices.Contains(pm.KnownRoutes, suggested) {
			return
		}
		for _, existing := range pm.OpenLeads {
			if existing.SuggestedPath == suggested || (existing.Kind == kind && existing.ResourceScope == scope) {
				return
			}
		}
		lead := OpenLead{
			ID:            nextLeadID(pm),
			Kind:          kind,
			ResourceScope: scope,
			SuggestedPath: suggested,
			Rationale:     rationale,
			SourceFinding: sourceFindingID,
			PriorityScore: round3(priority),
			Status:        "pending",
			CreatedUTC:    nowUTC,
		}
		pm.OpenLeads = append(pm.OpenLeads, lead)
		added = append(added, lead)
	}

	// Source-code engineering sibling leads (e.g. /internal/hive/hive.go -> /internal/hive/hive_test.go + package boundary).
	if effectiveMode(pm) == ModeImprove && isSourceCodePath(trimmed) {
		pkgScope := "/"
		if len(segments) >= 2 {
			pkgScope = "/" + strings.Join(segments[:len(segments)-1], "/")
		}
		lastSeg := segments[len(segments)-1]
		if testCand := deriveTestSiblingPath(trimmed, lastSeg); testCand != "" {
			addLead(
				"test_sibling",
				testCand,
				testCand,
				fmt.Sprintf("Source file %s flagged; verify unit, -race, and benchmark coverage in %s.", trimmed, testCand),
				0.90,
			)
		}
		prefix := pkgScope
		if prefix == "/" {
			prefix = ""
		}
		modHint := prefix + "/*.go"
		if !strings.HasSuffix(strings.ToLower(lastSeg), ".go") {
			modHint = prefix + "/*"
		}
		addLead(
			"module_sibling",
			pkgScope,
			modHint,
			fmt.Sprintf("File %s modified or flagged; inspect sibling declarations and callers across %s.", trimmed, pkgScope),
			0.82,
		)
		return added
	}

	// 1. API version sibling (e.g. /api/v1/orders <-> /api/v2/orders, /api/v3/orders -> /api/v2/orders).
	for i, seg := range segments {
		switch strings.ToLower(seg) {
		case "v1":
			alt := slices.Clone(segments)
			alt[i] = "v2"
			cand := "/" + strings.Join(alt, "/")
			addLead("version_sibling", cand, cand, fmt.Sprintf("Active v1 route %s responded; verify whether parallel v2 handler %s shares or relaxes authorization.", trimmed, cand), 0.89)
		case "v2":
			alt := slices.Clone(segments)
			alt[i] = "v1"
			cand := "/" + strings.Join(alt, "/")
			addLead("version_sibling", cand, cand, fmt.Sprintf("Active v2 route %s responded; check legacy v1 handler %s for drift.", trimmed, cand), 0.89)
		case "v3":
			alt := slices.Clone(segments)
			alt[i] = "v2"
			cand := "/" + strings.Join(alt, "/")
			addLead("version_sibling", cand, cand, fmt.Sprintf("Active v3 route %s responded; check legacy v2 handler %s for authorization drift.", trimmed, cand), 0.89)
		}
	}

	// 2. Resource sibling action family & BOLA object-ID twin.
	prefixSegs := segments
	if len(segments) >= 2 {
		prefixSegs = segments[:len(segments)-1]
	}
	scope := "/" + strings.Join(prefixSegs, "/")
	if len(segments) >= 2 && looksLikeObjectID(segments[len(segments)-1]) {
		bolaCand := scope + "/{cross_tenant_id}"
		addLead(
			"bola_object_twin",
			scope,
			bolaCand,
			fmt.Sprintf("Object-ID route %s responded; verify cross-principal BOLA/IDOR isolation on %s with baseline comparison.", trimmed, bolaCand),
			0.92,
		)
	}
	siblingHint := scope + "/{settings|admin|export|status}"
	addLead(
		"sibling_surface",
		scope,
		siblingHint,
		fmt.Sprintf("Endpoint %s yielded behavioral signal; inspect neighboring handlers under %s for consistent access controls.", trimmed, scope),
		0.78,
	)

	return added
}

func looksLikeObjectID(seg string) bool {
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
	// UUID v4 / hex object identifier check.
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

func markMatchingLeadsVisited(pm *ProjectMemory, endpoint string) bool {
	changed := false
	for i := range pm.OpenLeads {
		if pm.OpenLeads[i].Status != "pending" {
			continue
		}
		if pm.OpenLeads[i].SuggestedPath == endpoint {
			pm.OpenLeads[i].Status = "verified"
			markSourceFindingExpanded(pm, pm.OpenLeads[i].SourceFinding)
			changed = true
			continue
		}
		if (pm.OpenLeads[i].Kind == "sibling_surface" || pm.OpenLeads[i].Kind == "module_sibling" || pm.OpenLeads[i].Kind == "bola_object_twin") && inLeadResourceScope(endpoint, pm.OpenLeads[i].ResourceScope) {
			// Visiting a second distinct route under the same resource scope satisfies sibling exploration!
			countInScope := 0
			for _, r := range pm.KnownRoutes {
				if inLeadResourceScope(r, pm.OpenLeads[i].ResourceScope) {
					countInScope++
				}
			}
			if countInScope >= 2 {
				pm.OpenLeads[i].Status = "verified"
				markSourceFindingExpanded(pm, pm.OpenLeads[i].SourceFinding)
				changed = true
			}
		}
	}
	return changed
}

func inLeadResourceScope(route, scope string) bool {
	if scope == "" || route == "" || route == "/" {
		return false
	}
	if scope == "/" {
		return strings.HasPrefix(route, "/") && !strings.Contains(route[1:], "/")
	}
	return strings.HasPrefix(route, scope+"/")
}

func markSourceFindingExpanded(pm *ProjectMemory, sourceID string) {
	if sourceID == "" {
		return
	}
	for i := range pm.Findings {
		if strings.EqualFold(pm.Findings[i].ID, sourceID) {
			pm.Findings[i].Expanded = true
		}
	}
}

func markPriorMediumsExpandedIfRelated(pm *ProjectMemory, newest FindingSignal) {
	newScope := resourcePrefix(newest.Endpoint)
	newSvc := serviceKey(newest.Endpoint)
	for i := range pm.Findings {
		if pm.Findings[i].Severity != "medium" || pm.Findings[i].Expanded {
			continue
		}
		oldScope := resourcePrefix(pm.Findings[i].Endpoint)
		oldSvc := serviceKey(pm.Findings[i].Endpoint)
		if newest.Severity == "high" || newest.Severity == "critical" {
			if (newSvc != "" && newSvc == oldSvc) || (newScope != "" && newScope == oldScope) || (newest.Endpoint == "" && pm.Findings[i].Endpoint == "") {
				pm.Findings[i].Expanded = true
			}
			continue
		}
		if newScope != "" && oldScope == newScope && newest.Endpoint != pm.Findings[i].Endpoint {
			pm.Findings[i].Expanded = true
		}
	}
}

func fallbackStr(val, def string) string {
	if strings.TrimSpace(val) != "" {
		return val
	}
	return def
}

func round3(v float64) float64 {
	return math.Round(v*1000.0) / 1000.0
}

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

func sanitizeSingleLine(s string, maxBytes int) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || r == '\u0085' || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	return truncateUTF8(strings.Join(strings.Fields(clean), " "), maxBytes)
}

func sanitizeMarkdownCode(s string, maxBytes int) string {
	return strings.ReplaceAll(sanitizeSingleLine(s, maxBytes), "`", "'")
}

func sanitizeMarkdownInline(s string, maxBytes int) string {
	return markdownInlineReplacer.Replace(sanitizeSingleLine(s, maxBytes))
}

func truncateUTF8(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxBytes {
		return strings.Clone(trimmed)
	}
	for maxBytes > 0 && !utf8.RuneStart(trimmed[maxBytes]) {
		maxBytes--
	}
	return strings.Clone(strings.TrimSpace(trimmed[:maxBytes]))
}

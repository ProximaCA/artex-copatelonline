package hive

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ProximaCA/artex-copatelonline/internal/planner"
)

// ProjectBrief is a compact onboarding summary attached automatically to copatel_session_start responses.
type ProjectBrief struct {
	ProjectSlug        string        `json:"project_slug"`
	TaskMode           string        `json:"task_mode,omitempty"`
	ProjectDir         string        `json:"-"`
	Stats              ProjectStats  `json:"stats"`
	BoardSummary       *BoardStats   `json:"board_summary,omitempty"`
	KnownRoutes        []string      `json:"known_routes,omitempty"`
	TopUnclaimedTasks  []string      `json:"top_unclaimed_tasks,omitempty"`
	TopPendingChains   []string      `json:"top_pending_chains,omitempty"`
	TopPendingLeads    []string      `json:"top_pending_leads,omitempty"`
	LatestConsensus    string        `json:"latest_consensus,omitempty"`
	RecommendedActions []string      `json:"recommended_actions,omitempty"`
	GlobalCheatsheet   []string      `json:"global_cheatsheet,omitempty"`
	ColonyRoster       []RoleSummary `json:"colony_roster,omitempty"`
}

// RoleSummary condenses how many worker slots are assigned to each colony caste.
type RoleSummary struct {
	Role  string `json:"role"`
	Count int    `json:"count"`
}

// SessionBudgetState supplies optional runtime Wave-1/Wave-2 spend context to EvaluateFinishGate.
type SessionBudgetState struct {
	Attached       bool
	TotalBudgetUSD float64
	RemainingUSD   float64
	Wave2SpentUSD  float64
	EnableChains   bool
}

// FinishVerdict reports whether an agent or swarm is allowed to conclude or must continue investigating open signals.
type FinishVerdict struct {
	CanStop         bool         `json:"can_stop"`
	ProjectSlug     string       `json:"project_slug"`
	Reason          string       `json:"reason"`
	BlockingReasons []string     `json:"blocking_reasons,omitempty"`
	NextDirectives  []string     `json:"next_directives,omitempty"`
	Stats           ProjectStats `json:"stats"`
}

// BriefForLaunch loads existing project memory (if any) and returns a compact onboarding brief for newly spawned agents.
func (s *Store) BriefForLaunch(targetURL, explicitProject string, workerCount int) ProjectBrief {
	return s.BriefForLaunchWithMode(targetURL, explicitProject, workerCount, "")
}

// BriefForLaunchWithMode loads existing project memory (if any) and returns a mode-aware onboarding brief for newly spawned agents.
func (s *Store) BriefForLaunchWithMode(targetURL, explicitProject string, workerCount int, taskMode string) ProjectBrief {
	return s.BriefForSession(targetURL, explicitProject, workerCount, taskMode, "")
}

// BriefForSession loads existing project memory (if any) and resolves TaskMode from explicitTaskMode, persisted project state, or objective.
func (s *Store) BriefForSession(targetURL, explicitProject string, workerCount int, explicitTaskMode, objective string) ProjectBrief {
	pm, err := s.LoadExisting(targetURL, explicitProject)
	var resolvedMode string
	switch {
	case strings.TrimSpace(explicitTaskMode) != "":
		resolvedMode = InferTaskMode(explicitTaskMode, "")
	case err == nil && (pm.TaskMode != "" || effectiveMode(&pm) == ModeImprove):
		resolvedMode = effectiveMode(&pm)
	default:
		resolvedMode = InferTaskMode("", objective)
	}
	roster := AssignColonyRolesForMode(workerCount, resolvedMode)
	cheatsheet := s.TopCheatsheetLines(5)
	boardStats, unclaimedTasks := s.BoardBriefSnapshot(targetURL, explicitProject, 4)
	if err != nil {
		slug := SlugifyTarget(targetURL, explicitProject)
		return ProjectBrief{
			ProjectSlug:       slug,
			TaskMode:          resolvedMode,
			BoardSummary:      boardStats,
			TopUnclaimedTasks: unclaimedTasks,
			GlobalCheatsheet:  cheatsheet,
			ColonyRoster:      SummarizeRoles(roster),
		}
	}
	routes := pm.KnownRoutes
	if len(routes) > 64 {
		routes = routes[len(routes)-64:]
	}
	pmCopy := pm
	if pmCopy.TaskMode == "" {
		pmCopy.TaskMode = resolvedMode
	}
	brief := ProjectBrief{
		ProjectSlug:       pm.ProjectSlug,
		TaskMode:          resolvedMode,
		ProjectDir:        pm.ProjectDir,
		Stats:             pm.Stats,
		BoardSummary:      boardStats,
		KnownRoutes:       slices.Clone(routes),
		TopUnclaimedTasks: unclaimedTasks,
		GlobalCheatsheet:  cheatsheet,
		ColonyRoster:      SummarizeRoles(roster),
	}
	for _, c := range sortedPendingChains(pm.Chains) {
		if len(brief.TopPendingChains) < 3 {
			brief.TopPendingChains = append(brief.TopPendingChains, fmt.Sprintf("%s: %s (%s)", c.ID, c.Title, strings.Join(c.SourceFindings, "+")))
		}
	}
	for _, l := range sortedPendingLeads(pm.OpenLeads) {
		if len(brief.TopPendingLeads) < 3 {
			brief.TopPendingLeads = append(brief.TopPendingLeads, fmt.Sprintf("%s: %s", l.ID, l.SuggestedPath))
		}
	}
	for i := len(pm.Brainstorms) - 1; i >= 0; i-- {
		if pm.Brainstorms[i].Consensus != nil {
			brief.LatestConsensus = pm.Brainstorms[i].Consensus.SharedHypothesis
			break
		}
	}
	brief.RecommendedActions = computeDirectives(&pmCopy)
	return brief
}

// EvaluateFinishGate checks whether an agent/swarm may stop or must continue investigating unchained mediums and sibling leads.
func (s *Store) EvaluateFinishGate(targetURL, explicitProject string, budget SessionBudgetState) (FinishVerdict, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pm, err := s.loadExistingLocked(targetURL, explicitProject)
	if errors.Is(err, ErrProjectNotFound) {
		empty := ProjectMemory{ProjectSlug: SlugifyTarget(targetURL, explicitProject)}
		pm = &empty
	} else if err != nil {
		return FinishVerdict{}, err
	}
	recomputeStats(pm)

	verdict := FinishVerdict{
		ProjectSlug: pm.ProjectSlug,
		Stats:       pm.Stats,
	}

	hasBudget := true
	if budget.Attached && budget.TotalBudgetUSD > 0 {
		floor := math.Min(0.75, budget.TotalBudgetUSD*0.12)
		ratio := budget.RemainingUSD / budget.TotalBudgetUSD
		if budget.RemainingUSD <= floor || ratio <= 0.12 {
			hasBudget = false
		}
	}

	if !hasBudget {
		verdict.CanStop = true
		verdict.Reason = "budget_exhausted_clean_stop"
		return verdict, nil
	}

	var reasons []string
	if pm.Stats.PendingChains > 0 {
		reasons = append(reasons, fmt.Sprintf("%d synthesized medium/low->critical chain candidate(s) remain unverified", pm.Stats.PendingChains))
	}
	if pm.Stats.UnexpandedMediums > 0 {
		reasons = append(reasons, fmt.Sprintf("%d medium finding(s) have not been expanded into deeper chain or sibling checks", pm.Stats.UnexpandedMediums))
	}
	if pm.Stats.PendingLeads > 0 {
		reasons = append(reasons, fmt.Sprintf("%d sibling endpoint lead(s) derived from active routes remain unchecked", pm.Stats.PendingLeads))
	}

	totalSignals := pm.Stats.LowCount + pm.Stats.MediumCount + pm.Stats.HighCriticalCount
	if pm.Stats.HighCriticalCount == 0 && totalSignals > 0 && totalSignals <= 3 && budget.Attached && budget.EnableChains && budget.TotalBudgetUSD >= 5.0 && budget.Wave2SpentUSD <= 0 {
		reasons = append(reasons, "shallow surface stop blocked: only low/medium findings recorded while Wave-2 M3 chain reserve is untouched")
	}

	if len(reasons) > 0 {
		verdict.CanStop = false
		verdict.Reason = "premature_stop_blocked_open_signals"
		verdict.BlockingReasons = reasons
		verdict.NextDirectives = computeDirectives(pm)
		return verdict, nil
	}

	verdict.CanStop = true
	verdict.Reason = "all_synthesized_chains_and_leads_resolved"
	return verdict, nil
}

func renderContextMarkdown(pm *ProjectMemory) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "# Project Context: %s\n\n", sanitizeMarkdownInline(pm.ProjectSlug, 64))
	if cleanTarget := sanitizeMarkdownCode(pm.TargetURL, 512); cleanTarget != "" {
		_, _ = fmt.Fprintf(&b, "- **Target**: `%s`\n", cleanTarget)
	}
	_, _ = fmt.Fprintf(&b, "- **Updated**: `%s`\n", sanitizeMarkdownCode(pm.UpdatedUTC, 64))
	_, _ = fmt.Fprintf(&b, "- **Signals**: `%d` low · `%d` medium (`%d` unexpanded) · `%d` high/critical · `%d` pending chains · `%d` sibling leads\n\n",
		pm.Stats.LowCount, pm.Stats.MediumCount, pm.Stats.UnexpandedMediums, pm.Stats.HighCriticalCount, pm.Stats.PendingChains, pm.Stats.PendingLeads)

	if len(pm.Chains) > 0 {
		b.WriteString("## Synthesized Chain Candidates (Low/Medium -> Critical)\n")
		for _, c := range pm.Chains {
			_, _ = fmt.Fprintf(&b, "- **[%s] %s** (`%s`, sources: `%s`, score=`%.2f`): %s\n",
				strings.ToUpper(sanitizeMarkdownInline(c.Status, 32)),
				sanitizeMarkdownInline(c.ID, 32),
				sanitizeMarkdownCode(c.Title, 160),
				sanitizeMarkdownCode(strings.Join(c.SourceFindings, "+"), 128),
				c.PriorityScore,
				sanitizeMarkdownInline(c.Hypothesis, maxTextBytes),
			)
		}
		b.WriteString("\n")
	}

	if len(pm.OpenLeads) > 0 {
		b.WriteString("## Open Sibling Surface Leads\n")
		for _, l := range pm.OpenLeads {
			_, _ = fmt.Fprintf(&b, "- **[%s] %s** (`%s`): %s\n",
				strings.ToUpper(sanitizeMarkdownInline(l.Status, 32)),
				sanitizeMarkdownInline(l.ID, 32),
				sanitizeMarkdownCode(l.SuggestedPath, 256),
				sanitizeMarkdownInline(l.Rationale, maxTextBytes),
			)
		}
		b.WriteString("\n")
	}

	if len(pm.Findings) > 0 {
		b.WriteString("## Recorded Findings Ledger\n")
		for _, f := range pm.Findings {
			_, _ = fmt.Fprintf(&b, "- **%s** [`%s` · `%s` · `%s`] `%s` — %s\n",
				sanitizeMarkdownInline(f.ID, 32),
				strings.ToUpper(sanitizeMarkdownCode(f.Severity, 16)),
				sanitizeMarkdownCode(f.Category, 48),
				sanitizeMarkdownCode(f.Layer, 32),
				sanitizeMarkdownCode(f.Endpoint, 256),
				sanitizeMarkdownInline(f.Summary, maxTextBytes),
			)
		}
		b.WriteString("\n")
	}

	for i := len(pm.Brainstorms) - 1; i >= 0; i-- {
		if pm.Brainstorms[i].Consensus != nil {
			con := pm.Brainstorms[i].Consensus
			_, _ = fmt.Fprintf(&b, "## Latest Colony Consensus (%s)\n- **Hypothesis**: %s\n",
				sanitizeMarkdownInline(pm.Brainstorms[i].ID, 32),
				sanitizeMarkdownInline(con.SharedHypothesis, maxTextBytes),
			)
			for _, sl := range con.RoleSlices {
				_, _ = fmt.Fprintf(&b, "  - `%s` (%s): %s\n",
					sanitizeMarkdownCode(sl.Role, 32),
					sanitizeMarkdownInline(sl.ModelTier, 32),
					sanitizeMarkdownInline(sl.Directive, maxTextBytes+128),
				)
			}
			break
		}
	}
	return b.String()
}

func addRouteIfMissing(pm *ProjectMemory, route string) bool {
	if route == "" || len(pm.KnownRoutes) >= maxProjectRoutes || slices.Contains(pm.KnownRoutes, route) {
		return false
	}
	pm.KnownRoutes = append(pm.KnownRoutes, route)
	return true
}

// NormalizeRoute canonicalizes an HTTP route or file path using the same rules as ProjectMemory.KnownRoutes.
func NormalizeRoute(endpoint string) string {
	return normalizeEndpoint(endpoint, "")
}

func normalizeEndpoint(endpoint, targetURL string) string {
	raw := sanitizeSingleLine(endpoint, 512)
	if raw == "" {
		tRaw := sanitizeSingleLine(targetURL, 512)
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
	return sanitizeSingleLine(raw, 256)
}

func resourcePrefix(endpoint string) string {
	segs := strings.Split(strings.Trim(endpoint, "/"), "/")
	if len(segs) == 0 || segs[0] == "" {
		return ""
	}
	if len(segs) >= 2 {
		return "/" + strings.Join(segs[:len(segs)-1], "/")
	}
	if isBackendSourceFile("/" + segs[0]) {
		return "/"
	}
	return "/" + segs[0]
}

func normalizeSeverity(s string) string {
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

func normalizeResolution(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "verified", "confirmed", "accepted":
		return "verified"
	default:
		return "ruled_out"
	}
}

func inferCategory(explicit, summary, endpoint, mode string) string {
	if clean := strings.ToLower(sanitizeSingleLine(explicit, 48)); clean != "" {
		return clean
	}
	joined := strings.ToLower(summary + " " + endpoint)
	if mode == ModeImprove {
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
		if isSourceCodePath(endpoint) {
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

func effectiveMode(pm *ProjectMemory) string {
	if pm == nil {
		return ModeSecurity
	}
	if pm.TaskMode == ModeImprove {
		return ModeImprove
	}
	if pm.TaskMode == ModeSecurity {
		return ModeSecurity
	}
	for _, f := range pm.Findings {
		if isEngineeringCategory(f.Category) || isBackendSourceFile(f.Endpoint) {
			return ModeImprove
		}
	}
	return ModeSecurity
}

func isEngineeringCategory(cat string) bool {
	switch cat {
	case "perf_bottleneck", "io_amplification", "concurrency_hazard", "lock_contention", "resource_bound", "domain_coupling", "reliability_gap", "arch_coupling", "dx_friction", "test_gap":
		return true
	default:
		return false
	}
}

func isBackendSourceFile(ep string) bool {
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

func isSourceCodePath(ep string) bool {
	if isBackendSourceFile(ep) {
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

func deriveTestSiblingPath(trimmed, lastSeg string) string {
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

func normalizeLayer(explicit, endpoint, category string) string {
	norm := strings.ToUpper(strings.TrimSpace(explicit))
	switch norm {
	case planner.LayerWeb, planner.LayerBackend, planner.LayerInfra, planner.LayerSupplyAccess:
		return norm
	}
	lower := strings.ToLower(endpoint + " " + category)
	switch {
	case strings.Contains(lower, "token_leak") || strings.Contains(lower, "oauth") || strings.Contains(lower, "iam") || strings.Contains(lower, "vault"):
		return planner.LayerSupplyAccess
	case strings.Contains(lower, "ssrf") || strings.Contains(lower, "infra") || strings.Contains(lower, "internal"):
		return planner.LayerInfra
	case strings.Contains(lower, "/api") || strings.Contains(lower, "graphql") || strings.Contains(lower, "idor"):
		return planner.LayerBackend
	default:
		return planner.LayerWeb
	}
}

func cloneProjectMemory(pm *ProjectMemory) ProjectMemory {
	out := *pm
	out.KnownRoutes = slices.Clone(pm.KnownRoutes)
	out.Findings = slices.Clone(pm.Findings)
	out.OpenLeads = slices.Clone(pm.OpenLeads)
	out.Chains = make([]ChainCandidate, len(pm.Chains))
	for i, c := range pm.Chains {
		c.SourceFindings = slices.Clone(c.SourceFindings)
		out.Chains[i] = c
	}
	out.Brainstorms = make([]BarSession, len(pm.Brainstorms))
	for i := range pm.Brainstorms {
		out.Brainstorms[i] = cloneBarSession(&pm.Brainstorms[i])
	}
	if pm.Telemetry != nil {
		telCopy := *pm.Telemetry
		if pm.Telemetry.ProofRejectReasons != nil {
			telCopy.ProofRejectReasons = make(map[string]int, len(pm.Telemetry.ProofRejectReasons))
			for k, v := range pm.Telemetry.ProofRejectReasons {
				telCopy.ProofRejectReasons[k] = v
			}
		}
		out.Telemetry = &telCopy
	}
	return out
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

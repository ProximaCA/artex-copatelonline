package hive

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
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
	pm, err := s.loadExistingLocked(targetURL, explicitProject)
	if errors.Is(err, ErrProjectNotFound) {
		empty := ProjectMemory{ProjectSlug: SlugifyTarget(targetURL, explicitProject)}
		pm = &empty
	} else if err != nil {
		s.mu.Unlock()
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
		s.mu.Unlock()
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

	// Evaluate causal hypergraph VoI over open unverified impact targets when project signals exist.
	var voiHints []string
	if len(pm.Findings) > 0 && (pm.Stats.PendingChains > 0 || pm.Stats.UnexpandedMediums > 0 || pm.Stats.PendingLeads > 0) {
		g := s.graphs[pm.ProjectSlug]
		if g == nil {
			g = buildProjectHypergraph(pm)
		}
		g.Propagate()
		shadowPrice := bandit.BaseShadowPrice
		if budget.Attached && budget.RemainingUSD > 0 {
			shadowPrice = bandit.InitialShadowPrice(budget.RemainingUSD)
		}
		snap := g.ExportSnapshot()
		var cands []graph.ProbeCandidate
		for _, n := range snap.Nodes {
			if !n.Observed && n.Kind != graph.KindImpact && n.Kind != graph.KindAsset {
				cands = append(cands, graph.ProbeCandidate{
					NodeID:        n.ID,
					ProbeCostUSD:  bandit.DefaultRoutineCostUSD,
					VerifyCostUSD: bandit.DefaultFlagshipCost,
				})
			}
		}
		if !g.CanStop(cands, shadowPrice, bandit.DefaultFlagshipCost) {
			if ranked := g.RankProbes(cands, shadowPrice); len(ranked) > 0 && ranked[0].ShouldProbe {
				if ranked[0].TargetNodeID != "" && ranked[0].TargetNodeID != ranked[0].NodeID {
					voiHints = append(voiHints, fmt.Sprintf("[Hypergraph VoI] Prioritize probe %s -> %s (VoI=$%.0f at lambda=%.0f).", ranked[0].NodeID, ranked[0].TargetNodeID, ranked[0].VoIRiskUSD, shadowPrice))
				} else {
					voiHints = append(voiHints, fmt.Sprintf("[Hypergraph VoI] Prioritize probe %s (VoI=$%.0f at lambda=%.0f).", ranked[0].NodeID, ranked[0].VoIRiskUSD, shadowPrice))
				}
			}
		}
	}

	resolvedLinked := make(map[string]struct{}, len(pm.Chains)+len(pm.OpenLeads))
	for _, c := range pm.Chains {
		if c.Status != "pending" && c.ID != "" {
			resolvedLinked[strings.ToUpper(c.ID)] = struct{}{}
		}
	}
	for _, l := range pm.OpenLeads {
		if l.Status != "pending" && l.ID != "" {
			resolvedLinked[strings.ToUpper(l.ID)] = struct{}{}
		}
	}
	directives := computeDirectives(pm)
	slug := pm.ProjectSlug
	s.mu.Unlock()

	if board, bErr := s.SwarmBoardStatus(targetURL, slug); bErr == nil {
		activeTasks := 0
		for _, t := range board.Tasks {
			if t.Column != "done" && !t.Blocked {
				if t.LinkedItemID != "" {
					if _, resolved := resolvedLinked[strings.ToUpper(t.LinkedItemID)]; resolved {
						continue
					}
				}
				activeTasks++
			}
		}
		if activeTasks > 0 {
			reasons = append(reasons, fmt.Sprintf("%d active swarm Kanban task(s) remain todo/in_progress", activeTasks))
			directives = append(directives, fmt.Sprintf("[Swarm Board] %d active Kanban task(s) still open; run copatel_swarm_board(action=\"sync\") or finish them via action=\"complete\"/\"block\" before stopping.", activeTasks))
		}
	}

	if len(reasons) > 0 {
		verdict.CanStop = false
		verdict.Reason = "premature_stop_blocked_open_signals"
		verdict.BlockingReasons = reasons
		verdict.NextDirectives = append(directives, voiHints...)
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
	if len(pm.GraphEdgeCalibrations) > 0 {
		out.GraphEdgeCalibrations = make(map[string]float64, len(pm.GraphEdgeCalibrations))
		for k, v := range pm.GraphEdgeCalibrations {
			out.GraphEdgeCalibrations[k] = v
		}
	}
	if pm.EnvProfile != nil {
		ep := *pm.EnvProfile
		ep.Principals = slices.Clone(pm.EnvProfile.Principals)
		ep.StackHints = slices.Clone(pm.EnvProfile.StackHints)
		out.EnvProfile = &ep
	}
	if len(pm.DeadEnds) > 0 {
		out.DeadEnds = slices.Clone(pm.DeadEnds)
	}
	return out
}

func findDuplicateFindingIndex(pm *ProjectMemory, endpoint, category, summary string) int {
	for i := range pm.Findings {
		f := &pm.Findings[i]
		if endpoint != "" && f.Endpoint == endpoint && f.Category == category {
			return i
		}
		if endpoint == "" && f.Endpoint == "" && f.Category == category && strings.EqualFold(f.Summary, summary) {
			return i
		}
	}
	return -1
}

func severityRank(sev string) int {
	switch sev {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func serviceKey(endpoint string) string {
	segs := strings.Split(strings.Trim(strings.ToLower(strings.TrimSpace(endpoint)), "/"), "/")
	skip := map[string]bool{
		"api": true, "internal": true, "cmd": true, "pkg": true, "src": true,
		"v1": true, "v2": true, "v3": true, "v4": true, "rest": true, "graphql": true,
	}
	for _, s := range segs {
		if s == "" || skip[s] {
			continue
		}
		return s
	}
	return ""
}

func isLowStaticNoise(f FindingSignal) bool {
	if f.Verified || (f.Severity != "low" && f.Severity != "info") {
		return false
	}
	switch serviceKey(f.Endpoint) {
	case "docs", "static", "cdn", "blog", "assets", "public":
		return true
	default:
		return false
	}
}

func recomputeStats(pm *ProjectMemory) {
	var st ProjectStats
	st.TotalRoutes = len(pm.KnownRoutes)
	for _, f := range pm.Findings {
		switch f.Severity {
		case "low":
			st.LowCount++
		case "medium":
			st.MediumCount++
			if !f.Expanded {
				st.UnexpandedMediums++
			}
		case "high", "critical":
			st.HighCriticalCount++
		}
	}
	for _, l := range pm.OpenLeads {
		if l.Status == "pending" {
			st.PendingLeads++
		}
	}
	for _, c := range pm.Chains {
		if c.Status == "pending" {
			st.PendingChains++
		}
	}
	for _, b := range pm.Brainstorms {
		if b.Status == "open" {
			st.ActiveBrainstorms++
		}
	}
	pm.Stats = st
}

func sortedPendingChains(chains []ChainCandidate) []ChainCandidate {
	var out []ChainCandidate
	for _, c := range chains {
		if c.Status == "pending" {
			cp := c
			cp.SourceFindings = slices.Clone(c.SourceFindings)
			out = append(out, cp)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].PriorityScore != out[j].PriorityScore {
			return out[i].PriorityScore > out[j].PriorityScore
		}
		return out[i].HopCount > out[j].HopCount
	})
	return out
}

func sortedPendingLeads(leads []OpenLead) []OpenLead {
	var out []OpenLead
	for _, l := range leads {
		if l.Status == "pending" {
			out = append(out, l)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].PriorityScore > out[j].PriorityScore
	})
	return out
}

func computeDirectives(pm *ProjectMemory) []string {
	var out []string
	for _, c := range sortedPendingChains(pm.Chains) {
		if len(out) < 3 {
			out = append(out, fmt.Sprintf("[Wave 2 · Alchemist] Investigate %s (%s) combining %s -> resolve via copatel_memory_record(resolve_id=%q).", c.ID, c.Title, strings.Join(c.SourceFindings, "+"), c.ID))
		}
	}
	for _, f := range pm.Findings {
		if f.Severity == "medium" && !f.Expanded && len(out) < 4 {
			out = append(out, fmt.Sprintf("[Forager] Expand medium signal %s (%s) across adjacent workflows/auth states instead of stopping early.", f.ID, fallbackStr(f.Endpoint, f.Category)))
		}
	}
	for _, l := range sortedPendingLeads(pm.OpenLeads) {
		if len(out) < 5 {
			out = append(out, fmt.Sprintf("[Scout/Forager] Audit sibling surface %s (%s) -> mark resolved via copatel_memory_record(resolve_id=%q).", l.ID, l.SuggestedPath, l.ID))
		}
	}
	if pm.Stats.MediumCount+pm.Stats.LowCount >= 2 && len(pm.Brainstorms) == 0 && len(out) < 5 {
		out = append(out, "[Colony Bar] Open a multi-agent brainstorm via copatel_hive_brainstorm(action=\"open\") to combine low/medium clues.")
	}
	return out
}

func buildProjectHypergraph(pm *ProjectMemory) *graph.Hypergraph {
	g := graph.New()
	if pm == nil {
		return g
	}
	var disclosures, accessWeaknesses, callbacks, mutations, mediums []FindingSignal
	var perfSignals, concurrencyAndBounds, archAndReliab, dxAndTests []FindingSignal
	layerSet := make(map[string]FindingSignal)
	findingNode := make(map[string]string, len(pm.Findings))

	for _, f := range pm.Findings {
		if f.Severity == "info" || isLowStaticNoise(f) {
			continue
		}
		if nodeID, _, err := g.IngestLegacyFinding(f.Endpoint, f.Category, f.Layer, f.Severity, f.Verified, f.ID, 0); err == nil && nodeID != "" {
			findingNode[f.ID] = nodeID
		}
		sev := f.Severity
		if sev == "medium" {
			mediums = append(mediums, f)
		}
		if sev != "low" && sev != "medium" && sev != "high" {
			continue
		}
		if f.Layer != "" {
			if _, exists := layerSet[f.Layer]; !exists {
				layerSet[f.Layer] = f
			}
		}
		switch f.Category {
		case "config_exposure", "route_disclosure", "token_leak", "cors_misconfig":
			disclosures = append(disclosures, f)
		case "idor_read", "auth_weakness", "session_weakness":
			accessWeaknesses = append(accessWeaknesses, f)
		case "ssrf_primitive", "webhook_callback", "open_redirect":
			callbacks = append(callbacks, f)
		case "state_mutation", "business_logic":
			mutations = append(mutations, f)
		case "perf_bottleneck", "io_amplification":
			perfSignals = append(perfSignals, f)
		case "concurrency_hazard", "lock_contention", "resource_bound":
			concurrencyAndBounds = append(concurrencyAndBounds, f)
		case "domain_coupling", "reliability_gap", "arch_coupling":
			archAndReliab = append(archAndReliab, f)
		case "dx_friction", "test_gap":
			dxAndTests = append(dxAndTests, f)
		}
	}

	wire := func(edgeID, edgeType, label, layer string, tails []FindingSignal, weight float64) {
		var tailIDs []string
		for _, f := range tails {
			nid := findingNode[f.ID]
			if nid == "" {
				continue
			}
			if !slices.Contains(tailIDs, nid) {
				tailIDs = append(tailIDs, nid)
			}
		}
		if len(tailIDs) < 2 {
			return
		}
		impactID := "impact:" + edgeID
		if _, ok := g.GetNode(impactID); !ok {
			if g.NodeCount() >= graph.MaxNodes {
				return
			}
			ev := bandit.CalibratedRewardUSD(bandit.ArmKey{Layer: layer, Method: bandit.MethodLogicChain, AssetTier: bandit.TierCritical}, len(tailIDs))
			_ = g.AddNode(graph.Node{
				ID: impactID, Kind: graph.KindImpact, Surface: label, Label: label,
				LogOdds: -4.0, ImpactUSD: ev, ImpactDepth: len(tailIDs), AssetTier: bandit.TierCritical, Layer: layer,
			})
		}
		_ = g.AddHyperedge(graph.Hyperedge{
			ID: edgeID, TailIDs: tailIDs, HeadID: impactID, EdgeType: edgeType,
			Weight: weight, Confidence: 0.90, LeakProb: graph.DefaultLeakProb,
		})
	}

	impactPool := append(slices.Clone(mutations), callbacks...)
	if len(disclosures) > 0 && len(accessWeaknesses) > 0 && len(impactPool) > 0 {
		for _, a := range accessWeaknesses {
			if d, okD := pickBestGraphPartner(a, disclosures, true); okD {
				if imp, okI := pickBestGraphPartner(a, impactPool, true); okI && d.ID != imp.ID {
					wire("x3:"+d.ID+":"+a.ID+":"+imp.ID, "three_hop_kill_chain", "Three-Hop Discovery-to-Impact Kill Chain", a.Layer, []FindingSignal{d, a, imp}, 0.74)
				}
			}
		}
	}
	engPool := append(slices.Clone(concurrencyAndBounds), archAndReliab...)
	for _, pf := range perfSignals {
		if peer, ok := pickBestGraphPartner(pf, engPool, true); ok {
			wire("eng_perf:"+pf.ID+":"+peer.ID, "perf_architecture_upgrade", "Performance & Concurrency Architecture Upgrade Chain", pf.Layer, []FindingSignal{pf, peer}, 0.78)
		}
	}
	dxPool := append(slices.Clone(archAndReliab), dxAndTests...)
	for _, dx := range dxAndTests {
		if peer, ok := pickBestGraphPartner(dx, dxPool, true); ok {
			wire("eng_dx:"+peer.ID+":"+dx.ID, "cross_module_dx_upgrade", "Cross-Module Architecture & Ergonomics Upgrade Chain", dx.Layer, []FindingSignal{peer, dx}, 0.72)
		}
	}
	peerPool := append(slices.Clone(accessWeaknesses), disclosures...)
	for _, cb := range callbacks {
		if peer, ok := pickBestGraphPartner(cb, peerPool, true); ok {
			wire("xcb:"+cb.ID+":"+peer.ID, "callback_to_internal_surface", "Outbound Callback-to-Internal Control Plane Chain", cb.Layer, []FindingSignal{cb, peer}, 0.68)
		}
	}
	for _, m := range mutations {
		allowGlobal := false
		for _, d := range disclosures {
			if d.Category == "token_leak" || d.Category == "cors_misconfig" {
				allowGlobal = true
				break
			}
		}
		if d, ok := pickBestGraphPartner(m, disclosures, allowGlobal); ok {
			wire("xdm:"+d.ID+":"+m.ID, "disclosure_plus_state_mutation", "State-Mutation Integrity Escalation Chain", m.Layer, []FindingSignal{d, m}, 0.64)
		}
	}
	isImprove := effectiveMode(pm) == ModeImprove
	for i := 0; i < len(mediums); i++ {
		for j := i + 1; j < len(mediums); j++ {
			m1, m2 := mediums[i], mediums[j]
			if m1.Endpoint != "" && m1.Endpoint == m2.Endpoint {
				continue
			}
			if s1, s2 := serviceKey(m1.Endpoint), serviceKey(m2.Endpoint); s1 != "" && s2 != "" && s1 != s2 {
				continue
			}
			rule, label := "multi_medium_compound", "Compound Multi-Medium Business Logic Chain"
			if isImprove || isEngineeringCategory(m1.Category) || isEngineeringCategory(m2.Category) {
				rule, label = "compound_engineering_upgrade", "Compound Multi-Signal Engineering Upgrade Chain"
			}
			wire("med:"+m1.ID+":"+m2.ID, rule, label, m1.Layer, []FindingSignal{m1, m2}, 0.66)
		}
	}
	if g.EdgeCount() == 0 && len(mediums) >= 1 && len(layerSet) >= 2 {
		var conv []FindingSignal
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for lk := range layerSet {
				if !yield(lk) {
					return
				}
			}
		}) {
			conv = append(conv, layerSet[k])
		}
		conv = append(conv, mediums[0])
		rule, label := "cross_layer_signal_convergence", "Cross-Layer Multi-Signal Escalation Hypothesis"
		if isImprove {
			rule, label = "cross_module_signal_convergence", "Cross-Module Multi-Package Upgrade Hypothesis"
		}
		wire("conv:"+mediums[0].ID, rule, label, mediums[0].Layer, conv, 0.62)
	}

	// Reflect resolved chain verdicts back onto impact head nodes so CanStop reflects resolved work.
	snap := g.ExportSnapshot()
	nodeMap := make(map[string]graph.Node, len(snap.Nodes))
	for _, n := range snap.Nodes {
		nodeMap[n.ID] = n
	}
	for _, c := range pm.Chains {
		if c.Status == "pending" {
			continue
		}
		for _, e := range snap.Edges {
			if slices.Equal(edgeSourceFindings(e, nodeMap), c.SourceFindings) {
				if c.Status == "verified" {
					_, _ = g.FuseObservation(e.HeadID, graph.MaxLogOdds, true, c.ID)
				} else {
					_, _ = g.FuseObservation(e.HeadID, -6.0, true, c.ID)
				}
			}
		}
	}
	applyGraphEdgeCalibrations(g, pm.GraphEdgeCalibrations)
	return g
}

func pickBestGraphPartner(anchor FindingSignal, candidates []FindingSignal, allowCrossService bool) (FindingSignal, bool) {
	anchorSvc := serviceKey(anchor.Endpoint)
	var best FindingSignal
	bestScore := -1.0
	for _, c := range candidates {
		if c.ID == anchor.ID || isLowStaticNoise(c) {
			continue
		}
		candSvc := serviceKey(c.Endpoint)
		sameSvc := anchorSvc != "" && candSvc != "" && anchorSvc == candSvc
		if !sameSvc && !allowCrossService {
			if c.Category != "token_leak" && c.Category != "cors_misconfig" {
				continue
			}
		}
		score := 0.72
		if sameSvc {
			score += 0.14
		}
		if anchor.Severity == "medium" || c.Severity == "medium" {
			score += 0.06
		}
		if anchor.Verified || c.Verified {
			score += 0.04
		}
		if score > bestScore {
			bestScore = score
			best = c
		}
	}
	return best, bestScore > 0
}

func edgeSourceFindings(e graph.Hyperedge, nodeMap map[string]graph.Node) []string {
	var ids []string
	for _, tid := range e.TailIDs {
		n, ok := nodeMap[tid]
		if !ok {
			continue
		}
		for _, ref := range n.EvidenceRefs {
			if strings.HasPrefix(ref, "F-") {
				ids = append(ids, ref)
				break
			}
		}
	}
	sort.Strings(ids)
	return slices.Compact(ids)
}

func projectHypergraphChains(pm *ProjectMemory, g *graph.Hypergraph, nowUTC string) []ChainCandidate {
	snap := g.ExportSnapshot()
	if len(snap.Edges) == 0 {
		return nil
	}
	nodeMap := make(map[string]graph.Node, len(snap.Nodes))
	for _, n := range snap.Nodes {
		nodeMap[n.ID] = n
	}
	edges := slices.Clone(snap.Edges)
	sort.Slice(edges, func(i, j int) bool {
		ri, rj := chainRulePriority(edges[i].EdgeType), chainRulePriority(edges[j].EdgeType)
		if ri != rj {
			return ri > rj
		}
		pi, pj := nodeMap[edges[i].HeadID].Posterior, nodeMap[edges[j].HeadID].Posterior
		if pi != pj {
			return pi > pj
		}
		return edges[i].ID < edges[j].ID
	})

	var added []ChainCandidate
	for _, e := range edges {
		if len(pm.Chains) >= maxProjectChains {
			break
		}
		sources := edgeSourceFindings(e, nodeMap)
		if len(sources) < 2 {
			continue
		}
		dup := false
		for _, existing := range pm.Chains {
			if slices.Equal(existing.SourceFindings, sources) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		head := nodeMap[e.HeadID]
		title, hyp, basePrio := chainRuleMeta(e.EdgeType, sources)
		score := math.Min(0.99, basePrio+0.04*head.Posterior)
		cand := ChainCandidate{
			ID:             nextChainID(pm),
			Title:          title,
			Rule:           e.EdgeType,
			TargetSeverity: "critical",
			RecommendedW2:  "M3_LOGIC_CHAIN",
			SourceFindings: sources,
			HopCount:       len(sources),
			Hypothesis:     hyp,
			PriorityScore:  round3(score),
			Status:         "pending",
			CreatedUTC:     nowUTC,
		}
		pm.Chains = append(pm.Chains, cand)
		ret := cand
		ret.SourceFindings = slices.Clone(cand.SourceFindings)
		added = append(added, ret)
	}
	return added
}

func chainRulePriority(rule string) int {
	switch rule {
	case "three_hop_kill_chain":
		return 90
	case "perf_architecture_upgrade":
		return 85
	case "cross_module_dx_upgrade":
		return 80
	case "disclosure_plus_access_pivot":
		return 75
	case "callback_to_internal_surface":
		return 70
	case "disclosure_plus_state_mutation":
		return 65
	case "compound_engineering_upgrade", "multi_medium_compound":
		return 60
	default:
		return 50
	}
}

func chainRuleMeta(rule string, sources []string) (title, hypothesis string, baseScore float64) {
	joined := strings.Join(sources, " -> ")
	switch rule {
	case "three_hop_kill_chain":
		return "Three-Hop Discovery-to-Impact Kill Chain", fmt.Sprintf("Compose 3-hop causal hypergraph path %s to verify end-to-end privilege or data-plane compromise.", joined), 0.95
	case "perf_architecture_upgrade":
		return "Performance & Concurrency Architecture Upgrade Chain", fmt.Sprintf("Unify bottleneck and structural signals (%s) into one atomic refactor verified by go test -race and benchmarks.", joined), 0.92
	case "cross_module_dx_upgrade":
		return "Cross-Module Architecture & Ergonomics Upgrade Chain", fmt.Sprintf("Combine %s into a cohesive end-to-end capability with CLI/MCP parity and regression tests.", joined), 0.90
	case "disclosure_plus_access_pivot":
		return "Disclosure-to-Access Escalation Chain", fmt.Sprintf("Correlate disclosure and access-control signals (%s) via causal hypergraph to verify boundary bypass.", joined), 0.91
	case "callback_to_internal_surface":
		return "Outbound Callback-to-Internal Control Plane Chain", fmt.Sprintf("Combine outbound callback behavior with internal surface signals (%s) to verify cross-layer reachability.", joined), 0.90
	case "disclosure_plus_state_mutation":
		return "State-Mutation Integrity Escalation Chain", fmt.Sprintf("Verify whether leaked state enables unauthorized mutation across %s.", joined), 0.89
	case "compound_engineering_upgrade":
		return "Compound Multi-Signal Engineering Upgrade Chain", fmt.Sprintf("Compose medium engineering signals (%s) within shared package state into one cohesive refactor verified by go test -race.", joined), 0.88
	case "multi_medium_compound":
		return "Compound Multi-Medium Business Logic Chain", fmt.Sprintf("Compose medium signals (%s) across shared workflow state to test critical impact.", joined), 0.88
	case "cross_module_signal_convergence":
		return "Cross-Module Multi-Package Upgrade Hypothesis", "Multiple engineering signals span distinct packages; unify contracts and verify end-to-end invariants with go test -race in Wave 2.", 0.85
	default:
		return "Cross-Layer Multi-Signal Escalation Hypothesis", fmt.Sprintf("Verify causal multi-hop escalation across %s in Wave 2.", joined), 0.85
	}
}

func applyGraphEdgeCalibrations(g *graph.Hypergraph, cal map[string]float64) {
	if g == nil || len(cal) == 0 {
		return
	}
	for _, edge := range g.ExportSnapshot().Edges {
		w, ok := cal[edge.ID]
		if !ok {
			w, ok = cal[edge.EdgeType]
		}
		if !ok || math.IsNaN(w) || math.IsInf(w, 0) || w <= 0 || math.Abs(w-edge.Weight) < 1e-9 {
			continue
		}
		updated := edge
		updated.Weight = w
		_ = g.AddHyperedge(updated)
	}
}

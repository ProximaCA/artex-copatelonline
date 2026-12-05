package hive

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
)

func synthesizeChains(pm *ProjectMemory, nowUTC string) []ChainCandidate {
	var disclosures, accessWeaknesses, callbacks, mutations, mediums []FindingSignal
	var perfSignals, concurrencyAndBounds, archAndReliab, dxAndTests []FindingSignal
	layerSet := make(map[string]string)

	for _, f := range pm.Findings {
		if isLowStaticNoise(f) {
			continue
		}
		sev := f.Severity
		if sev == "medium" {
			mediums = append(mediums, f)
		}
		if sev != "low" && sev != "medium" && sev != "high" {
			continue
		}
		if f.Layer != "" {
			layerSet[f.Layer] = f.ID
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

	var added []ChainCandidate
	tryAdd := func(rule, title, hypothesis string, sources []string, score float64) {
		if len(pm.Chains) >= maxProjectChains || len(sources) < 2 {
			return
		}
		sorted := slices.Clone(sources)
		sort.Strings(sorted)
		sorted = slices.Compact(sorted)
		if len(sorted) < 2 {
			return
		}
		for _, existing := range pm.Chains {
			if slices.Equal(existing.SourceFindings, sorted) {
				return
			}
		}
		cand := ChainCandidate{
			ID:             nextChainID(pm),
			Title:          title,
			Rule:           rule,
			TargetSeverity: "critical",
			RecommendedW2:  "M3_LOGIC_CHAIN",
			SourceFindings: sorted,
			HopCount:       len(sorted),
			Hypothesis:     hypothesis,
			PriorityScore:  round3(score),
			Status:         "pending",
			CreatedUTC:     nowUTC,
		}
		pm.Chains = append(pm.Chains, cand)
		retCand := cand
		retCand.SourceFindings = slices.Clone(cand.SourceFindings)
		added = append(added, retCand)
	}

	// 0. Three-Hop Discovery-to-Impact Kill Chain: Disclosure + Access Weakness + Mutation/Callback.
	impactPool := append(slices.Clone(mutations), callbacks...)
	if len(disclosures) > 0 && len(accessWeaknesses) > 0 && len(impactPool) > 0 {
		for _, a := range accessWeaknesses {
			bestD, dScore, okD := bestPartnerFor(a, disclosures, true)
			bestI, iScore, okI := bestPartnerFor(a, impactPool, true)
			if okD && okI && bestD.ID != bestI.ID {
				combined := math.Min(0.99, (dScore+iScore)/2.0+0.03)
				tryAdd(
					"three_hop_kill_chain",
					"Three-Hop Discovery-to-Impact Kill Chain",
					fmt.Sprintf("Compose 3-hop path across %s (%s) -> %s (%s) -> %s (%s) to verify full end-to-end privilege or data-plane compromise.", bestD.ID, fallbackStr(bestD.Endpoint, "disclosure"), a.ID, fallbackStr(a.Endpoint, "access"), bestI.ID, fallbackStr(bestI.Endpoint, "impact")),
					[]string{bestD.ID, a.ID, bestI.ID},
					combined,
				)
			}
		}
	}

	// 1. Engineering Self-Improvement: Performance/I/O + Concurrency/Resource Bounds or Architecture (runs before generic compound rule).
	engPool := append(slices.Clone(concurrencyAndBounds), archAndReliab...)
	for _, pf := range perfSignals {
		if bestPeer, score, ok := bestPartnerFor(pf, engPool, true); ok {
			tryAdd(
				"perf_architecture_upgrade",
				"Performance & Concurrency Architecture Upgrade Chain",
				fmt.Sprintf("Unify bottleneck %s (%s) with structural constraint %s (%s) into one atomic refactor verified by go test -race and benchmarks.", pf.ID, fallbackStr(pf.Endpoint, pf.Category), bestPeer.ID, fallbackStr(bestPeer.Endpoint, bestPeer.Category)),
				[]string{pf.ID, bestPeer.ID},
				score,
			)
		}
	}

	// 2. Engineering Self-Improvement: Domain/Reliability Coupling + DX/CLI/Test Ergonomics across modules.
	dxPeerPool := append(slices.Clone(archAndReliab), dxAndTests...)
	for _, dx := range dxAndTests {
		if bestPeer, score, ok := bestPartnerFor(dx, dxPeerPool, true); ok {
			tryAdd(
				"cross_module_dx_upgrade",
				"Cross-Module Architecture & Ergonomics Upgrade Chain",
				fmt.Sprintf("Combine %s (%s) and %s (%s) into a cohesive end-to-end capability with full CLI/MCP parity and regression tests.", bestPeer.ID, fallbackStr(bestPeer.Endpoint, bestPeer.Category), dx.ID, fallbackStr(dx.Endpoint, dx.Category)),
				[]string{bestPeer.ID, dx.ID},
				score,
			)
		}
	}

	// 3. Disclosure + Access Weakness: pair every access weakness with its highest-affinity disclosure (preferring same microservice).
	for _, a := range accessWeaknesses {
		if bestD, score, ok := bestPartnerFor(a, disclosures, false); ok {
			tryAdd(
				"disclosure_plus_access_pivot",
				"Disclosure-to-Access Escalation Chain",
				fmt.Sprintf("Correlate metadata/config signal (%s on %s) with access-control weakness (%s on %s) to verify cross-tenant or administrative boundary bypass.", bestD.ID, fallbackStr(bestD.Endpoint, "surface"), a.ID, fallbackStr(a.Endpoint, "endpoint")),
				[]string{bestD.ID, a.ID},
				score,
			)
		}
	}

	// 4. Callback/SSRF + Internal Disclosure or Access Weakness: prefer same-service partner first, falling back to cross-layer internal targets.
	peerPool := append(slices.Clone(accessWeaknesses), disclosures...)
	for _, cb := range callbacks {
		if bestP, score, ok := bestPartnerFor(cb, peerPool, true); ok {
			tryAdd(
				"callback_to_internal_surface",
				"Outbound Callback-to-Internal Control Plane Chain",
				fmt.Sprintf("Combine outbound callback/redirect behavior (%s on %s) with route/access signal (%s on %s) to verify cross-layer boundary reachability.", cb.ID, fallbackStr(cb.Endpoint, "callback"), bestP.ID, fallbackStr(bestP.Endpoint, "surface")),
				[]string{cb.ID, bestP.ID},
				score,
			)
		}
	}

	// 5. Disclosure + State Mutation: prefer same-service partner (or global token/CORS leak).
	for _, m := range mutations {
		allowGlobal := false
		for _, d := range disclosures {
			if d.Category == "token_leak" || d.Category == "cors_misconfig" {
				allowGlobal = true
				break
			}
		}
		if bestD, score, ok := bestPartnerFor(m, disclosures, allowGlobal); ok {
			tryAdd(
				"disclosure_plus_state_mutation",
				"State-Mutation Integrity Escalation Chain",
				fmt.Sprintf("Verify whether leaked identifiers/Origin behavior (%s) enable unauthorized state transition on %s (%s).", bestD.ID, fallbackStr(m.Endpoint, "mutating route"), m.ID),
				[]string{bestD.ID, m.ID},
				score,
			)
		}
	}

	// 6. Same-service Multi-Medium Compound: pair distinct medium findings within the same service/package boundary.
	isImprove := effectiveMode(pm) == ModeImprove
	for i := 0; i < len(mediums); i++ {
		for j := i + 1; j < len(mediums); j++ {
			m1, m2 := mediums[i], mediums[j]
			if m1.Endpoint != "" && m1.Endpoint == m2.Endpoint {
				continue
			}
			s1, s2 := serviceKey(m1.Endpoint), serviceKey(m2.Endpoint)
			if s1 != "" && s2 != "" && s1 != s2 {
				continue
			}
			if isImprove || isEngineeringCategory(m1.Category) || isEngineeringCategory(m2.Category) {
				tryAdd(
					"compound_engineering_upgrade",
					"Compound Multi-Signal Engineering Upgrade Chain",
					fmt.Sprintf("Compose medium engineering signals %s (%s) and %s (%s) within shared package state into one cohesive refactor verified by go test -race.", m1.ID, fallbackStr(m1.Endpoint, m1.Category), m2.ID, fallbackStr(m2.Endpoint, m2.Category)),
					[]string{m1.ID, m2.ID},
					0.91,
				)
				continue
			}
			tryAdd(
				"multi_medium_compound",
				"Compound Multi-Medium Business Logic Chain",
				fmt.Sprintf("Compose medium signals %s (%s) and %s (%s) across shared workflow state to test whether combined impact reaches critical severity.", m1.ID, fallbackStr(m1.Endpoint, m1.Category), m2.ID, fallbackStr(m2.Endpoint, m2.Category)),
				[]string{m1.ID, m2.ID},
				0.91,
			)
		}
	}

	if len(pm.Chains) == 0 && len(mediums) >= 1 && len(layerSet) >= 2 {
		var ids []string
		for _, id := range layerSet {
			ids = append(ids, id)
		}
		ids = append(ids, mediums[0].ID)
		if isImprove {
			tryAdd(
				"cross_module_signal_convergence",
				"Cross-Module Multi-Package Upgrade Hypothesis",
				"Multiple engineering signals span distinct packages; unify contracts and verify end-to-end invariants with go test -race in Wave 2.",
				ids,
				0.86,
			)
		} else {
			tryAdd(
				"cross_layer_signal_convergence",
				"Cross-Layer Multi-Signal Escalation Hypothesis",
				"Multiple low/medium signals span distinct architecture layers; verify end-to-end invariant across Web/API/Infra boundaries in Wave 2.",
				ids,
				0.86,
			)
		}
	}

	return added
}

func bestPartnerFor(anchor FindingSignal, candidates []FindingSignal, allowCrossServiceFallback bool) (FindingSignal, float64, bool) {
	anchorSvc := serviceKey(anchor.Endpoint)
	var best FindingSignal
	bestScore := -1.0

	for _, c := range candidates {
		if c.ID == anchor.ID || isLowStaticNoise(c) {
			continue
		}
		if anchor.Endpoint != "" && anchor.Endpoint == c.Endpoint && anchor.Category == c.Category {
			continue
		}
		candSvc := serviceKey(c.Endpoint)
		sameSvc := anchorSvc != "" && candSvc != "" && anchorSvc == candSvc
		globalPrim := c.Category == "token_leak" || c.Category == "cors_misconfig" || anchorSvc == "" || candSvc == ""

		if !sameSvc && !globalPrim && !allowCrossServiceFallback {
			continue
		}

		score := 0.84
		if sameSvc {
			score = 0.95
		} else if globalPrim {
			score = 0.90
		}
		if anchor.Verified && c.Verified {
			score += 0.03
		}
		if c.Severity == "medium" || c.Severity == "high" {
			score += 0.01
		}
		if score > bestScore {
			bestScore = score
			best = c
		}
	}
	if bestScore < 0 {
		return FindingSignal{}, 0, false
	}
	return best, math.Min(0.99, bestScore), true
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

func resolveItem(pm *ProjectMemory, id, status string) bool {
	matched, _ := resolveItemWithChange(pm, id, status)
	return matched
}

func resolveItemWithChange(pm *ProjectMemory, id, status string) (bool, bool) {
	target := strings.TrimSpace(id)
	for i := range pm.Chains {
		if strings.EqualFold(pm.Chains[i].ID, target) {
			prev := pm.Chains[i].Status
			pm.Chains[i].Status = status
			changed := prev != status
			if changed {
				tel := ensureTelemetry(pm)
				switch status {
				case "verified":
					tel.ChainsVerified++
				case "ruled_out":
					tel.ChainsRuledOut++
				}
			}
			for _, fid := range pm.Chains[i].SourceFindings {
				for j := range pm.Findings {
					if strings.EqualFold(pm.Findings[j].ID, fid) {
						pm.Findings[j].Expanded = true
					}
				}
			}
			return true, changed
		}
	}
	for i := range pm.OpenLeads {
		if strings.EqualFold(pm.OpenLeads[i].ID, target) {
			prev := pm.OpenLeads[i].Status
			pm.OpenLeads[i].Status = status
			changed := prev != status
			if changed {
				tel := ensureTelemetry(pm)
				switch status {
				case "verified":
					tel.LeadsVerified++
				case "ruled_out":
					tel.LeadsRuledOut++
				}
			}
			if src := pm.OpenLeads[i].SourceFinding; src != "" {
				for j := range pm.Findings {
					if strings.EqualFold(pm.Findings[j].ID, src) {
						pm.Findings[j].Expanded = true
					}
				}
			}
			return true, changed
		}
	}
	for i := range pm.Findings {
		if strings.EqualFold(pm.Findings[i].ID, target) {
			changed := !pm.Findings[i].Expanded
			pm.Findings[i].Expanded = true
			return true, changed
		}
	}
	return false, false
}

func recomputeStats(pm *ProjectMemory) {
	var st ProjectStats
	st.TotalRoutes = len(pm.KnownRoutes)
	for _, f := range pm.Findings {
		switch f.Severity {
		case "low", "info":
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

func parseIDNumber(id, prefix string) int {
	if !strings.HasPrefix(id, prefix) {
		return 0
	}
	suffix := id[len(prefix):]
	if suffix == "" {
		return 0
	}
	n := 0
	for i := range len(suffix) {
		c := suffix[i]
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func nextFindingID(pm *ProjectMemory) string {
	maxNum := 0
	for _, f := range pm.Findings {
		maxNum = max(maxNum, parseIDNumber(f.ID, "F-"))
	}
	return fmt.Sprintf("F-%03d", maxNum+1)
}

func nextLeadID(pm *ProjectMemory) string {
	maxNum := 0
	for _, l := range pm.OpenLeads {
		maxNum = max(maxNum, parseIDNumber(l.ID, "LEAD-"))
	}
	return fmt.Sprintf("LEAD-%03d", maxNum+1)
}

func nextChainID(pm *ProjectMemory) string {
	maxNum := 0
	for _, c := range pm.Chains {
		maxNum = max(maxNum, parseIDNumber(c.ID, "CHAIN-"))
	}
	return fmt.Sprintf("CHAIN-%03d", maxNum+1)
}

func evictOldestFinding(pm *ProjectMemory) {
	if len(pm.Findings) == 0 {
		return
	}
	evictIdx := 0
	for i, f := range pm.Findings {
		if f.Severity == "low" || f.Severity == "info" {
			evictIdx = i
			break
		}
	}
	evictedID := pm.Findings[evictIdx].ID
	pm.Findings = slices.Delete(pm.Findings, evictIdx, evictIdx+1)
	for i := range pm.OpenLeads {
		if strings.EqualFold(pm.OpenLeads[i].SourceFinding, evictedID) {
			pm.OpenLeads[i].SourceFinding = ""
		}
	}
}

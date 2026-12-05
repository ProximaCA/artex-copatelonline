package graph

import (
	"math"
	"math/bits"
	"sort"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
)

// ScreeningStep describes one ordered precursor probe in a Smith-Kadane conjunctive screening plan.
type ScreeningStep struct {
	NodeID       string  `json:"node_id"`
	Prob         float64 `json:"prob"`
	ProbeCostUSD float64 `json:"probe_cost_usd"`
	SmithRatio   float64 `json:"smith_ratio"`
}

// ChainScreeningPlan captures the exact Smith-Kadane optimal multi-step screening order and VoI
// for a conjunctive hyperedge whose prerequisites individually fail myopic 1-step VoI.
type ChainScreeningPlan struct {
	EdgeID              string          `json:"edge_id"`
	TargetNodeID        string          `json:"target_node_id"`
	TargetImpactUSD     float64         `json:"target_impact_usd"`
	EdgeWeight          float64         `json:"edge_weight"`
	Steps               []ScreeningStep `json:"steps"`
	ExpectedNetRiskUSD  float64         `json:"expected_net_risk_usd"`
	ExpectedNetSpendUSD float64         `json:"expected_net_spend_usd"`
	ShouldProbe         bool            `json:"should_probe"`
}

// LookaheadVoI computes exact Smith-Kadane O(k log k) multi-step conjunctive screening plans
// using default routine probe ($0.05) and flagship verification ($0.75) costs.
func (g *Hypergraph) LookaheadVoI(shadowPrice float64) []ChainScreeningPlan {
	return g.LookaheadVoIWithCosts(shadowPrice, bandit.DefaultRoutineCostUSD, bandit.DefaultFlagshipCost)
}

// LookaheadVoIWithCosts computes exact Smith-Kadane multi-step conjunctive screening plans for custom costs.
func (g *Hypergraph) LookaheadVoIWithCosts(shadowPrice, probeCostUSD, verifyCostUSD float64) []ChainScreeningPlan {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.dirtyProp {
		g.propagateLocked()
	}
	dg := g.ensureDenseLocked()
	lam := clampRange(sanitizePositiveNum(shadowPrice, bandit.BaseShadowPrice), bandit.MinShadowPrice, bandit.MaxShadowPrice)
	cProbe := clampRange(sanitizePositiveNum(probeCostUSD, bandit.DefaultRoutineCostUSD), bandit.MinProbeCostUSD, bandit.MaxProbeCostUSD)
	cVer := clampRange(sanitizePositiveNum(verifyCostUSD, bandit.DefaultFlagshipCost), bandit.MinProbeCostUSD, bandit.MaxProbeCostUSD)
	return dg.lookaheadPlans(lam, cProbe, cVer)
}

// ComputeBanzhafCredit computes deterministic, idempotent normalized causal lift attribution
// psi(u -> target) = max(0, P(target=1 | u=1) - P(target=1 | u=0)) over all ancestors of targetID.
func (g *Hypergraph) ComputeBanzhafCredit(targetID string) map[string]float64 {
	cleanID := sanitizeText(targetID, 128)
	if cleanID == "" {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.dirtyProp {
		g.propagateLocked()
	}
	dg := g.ensureDenseLocked()
	tIdx, ok := dg.idxByID[cleanID]
	if !ok {
		return nil
	}

	raw := make(map[string]float64)
	totalLift := 0.0
	anc := dg.anc[tIdx]
	for w := range 8 {
		for word := anc[w]; word != 0; word &= word - 1 {
			uIdx := (w << 6) + bits.TrailingZeros64(word)
			if uIdx >= tIdx {
				continue
			}
			_, p1, p0, _ := dg.conditionalTargetGivenNode(tIdx, uIdx, dg.pScratch, dg.cutMaskPos, &dg.subScratch)
			lift := math.Max(0, p1-p0)
			if lift > 1e-12 {
				raw[dg.ids[uIdx]] = lift
				totalLift += lift
			}
		}
	}
	if totalLift <= 1e-12 {
		return nil
	}
	out := make(map[string]float64, len(raw))
	for id, lift := range raw {
		out[id] = lift / totalLift
	}
	return out
}

func (dg *denseGraph) lookaheadPlans(lam, defaultProbeCost, verifyCost float64) []ChainScreeningPlan {
	var plans []ChainScreeningPlan
	for _, edge := range dg.allEdges {
		if len(edge.tails) < 2 {
			continue
		}
		targetIdx := edge.head
		if dg.impact[targetIdx] <= 0 || dg.observed[targetIdx] {
			// Check if head directly feeds an unverified impact target downstream.
			altIdx := dg.bestUnverifiedImpactTarget(edge.head)
			if altIdx < 0 || dg.impact[altIdx] <= 0 {
				continue
			}
			targetIdx = altIdx
		}
		if dg.observed[targetIdx] || dg.impact[targetIdx] <= 0 {
			continue
		}
		if plan, ok := dg.evalConjunctiveEdgePlan(edge, targetIdx, lam, defaultProbeCost, verifyCost); ok {
			plans = append(plans, plan)
		}
	}
	sort.Slice(plans, func(i, j int) bool {
		if plans[i].ExpectedNetRiskUSD != plans[j].ExpectedNetRiskUSD {
			return plans[i].ExpectedNetRiskUSD > plans[j].ExpectedNetRiskUSD
		}
		return plans[i].EdgeID < plans[j].EdgeID
	})
	return plans
}

func (dg *denseGraph) bestLookaheadForProbe(probeIdx int, lam, probeCost, verifyCost float64) (ChainScreeningPlan, bool) {
	plans := dg.lookaheadPlans(lam, probeCost, verifyCost)
	probeID := dg.ids[probeIdx]
	for _, p := range plans {
		if len(p.Steps) > 0 && p.Steps[0].NodeID == probeID {
			return p, true
		}
	}
	return ChainScreeningPlan{}, false
}

func (dg *denseGraph) evalConjunctiveEdgePlan(edge denseEdge, targetIdx int, lam, probeCost, verifyCost float64) (ChainScreeningPlan, bool) {
	qEff := edge.q
	if targetIdx != edge.head {
		// Propagate conservative effective link weight from edge.head to targetIdx.
		_, p1, p0, _ := dg.conditionalTargetGivenNode(targetIdx, edge.head, dg.pScratch, dg.cutMaskPos, &dg.subScratch)
		qEff *= math.Max(0, p1-p0)
	}
	if qEff <= 1e-12 {
		return ChainScreeningPlan{}, false
	}

	confirmedFactor := 1.0
	steps := make([]ScreeningStep, 0, len(edge.tails))
	for _, u := range edge.tails {
		p := clampRange(dg.pFinal[u], 0, 1)
		if p <= 1e-12 {
			return ChainScreeningPlan{}, false
		}
		if dg.observed[u] || p >= 1.0-1e-9 {
			confirmedFactor *= p
			continue
		}
		ratio := probeCost / math.Max(1e-6, 1.0-p)
		steps = append(steps, ScreeningStep{
			NodeID:       dg.ids[u],
			Prob:         p,
			ProbeCostUSD: probeCost,
			SmithRatio:   ratio,
		})
	}
	if len(steps) < 2 {
		return ChainScreeningPlan{}, false
	}

	// Smith-Kadane optimal conjunctive screening order: ascending c_i / (1 - p_i).
	sort.Slice(steps, func(i, j int) bool {
		if steps[i].SmithRatio != steps[j].SmithRatio {
			return steps[i].SmithRatio < steps[j].SmithRatio
		}
		return steps[i].NodeID < steps[j].NodeID
	})

	targetVal := dg.impact[targetIdx]
	verifyRiskCost := lam * verifyCost
	terminalVal := math.Max(0, qEff*confirmedFactor*targetVal-verifyRiskCost)
	if terminalVal <= 0 {
		netRisk := -lam * steps[0].ProbeCostUSD
		return ChainScreeningPlan{
			EdgeID:              edge.id,
			TargetNodeID:        dg.ids[targetIdx],
			TargetImpactUSD:     targetVal,
			EdgeWeight:          qEff,
			Steps:               steps,
			ExpectedNetRiskUSD:  netRisk,
			ExpectedNetSpendUSD: netRisk / lam,
			ShouldProbe:         false,
		}, true
	}

	// Exact backward induction along the optimal screening prefix.
	val := terminalVal
	for i := len(steps) - 1; i >= 1; i-- {
		val = math.Max(0, steps[i].Prob*val-lam*steps[i].ProbeCostUSD)
	}
	baselineVal := math.Max(0, dg.pFinal[targetIdx]*targetVal-verifyRiskCost)
	netRisk := steps[0].Prob*val - lam*steps[0].ProbeCostUSD - baselineVal
	return ChainScreeningPlan{
		EdgeID:              edge.id,
		TargetNodeID:        dg.ids[targetIdx],
		TargetImpactUSD:     targetVal,
		EdgeWeight:          qEff,
		Steps:               steps,
		ExpectedNetRiskUSD:  netRisk,
		ExpectedNetSpendUSD: netRisk / lam,
		ShouldProbe:         netRisk > 0,
	}, true
}

func (dg *denseGraph) bestUnverifiedImpactTarget(startIdx int) int {
	bestIdx, bestImpact := -1, 0.0
	for v := startIdx + 1; v < dg.n; v++ {
		if !dg.observed[v] && dg.anc[v].has(startIdx) && dg.impact[v] > bestImpact {
			bestImpact, bestIdx = dg.impact[v], v
		}
	}
	return bestIdx
}

func (dg *denseGraph) scoreSingleTargetProbe(uIdx, tIdx int, sens, fpr, cProbe, cVer, lam float64, pScratch []float64, cutMaskPos []int, subNodes *[]int) ProbeScore {
	pU, pGivenU1, pGivenU0, pi0 := dg.conditionalTargetGivenNode(tIdx, uIdx, pScratch, cutMaskPos, subNodes)
	rhoPos := clampRange(pU*sens+(1.0-pU)*fpr, 0, 1)
	pUPos, pUNeg := pU, pU
	if rhoPos > 1e-15 {
		pUPos = clampRange((pU*sens)/rhoPos, 0, 1)
	}
	if 1.0-rhoPos > 1e-15 {
		pUNeg = clampRange((pU*(1.0-sens))/(1.0-rhoPos), 0, 1)
	}
	piPos := clampRange(pUPos*pGivenU1+(1.0-pUPos)*pGivenU0, 0, 1)
	piNeg := clampRange(pUNeg*pGivenU1+(1.0-pUNeg)*pGivenU0, 0, 1)
	if piPos < piNeg {
		piPos, piNeg, rhoPos = piNeg, piPos, 1.0-rhoPos
	}
	deltaEV, voiRisk, voiSpend := bandit.ClosedFormVoI(pi0, rhoPos, piPos, piNeg, dg.impact[tIdx], cVer, cProbe, lam)
	return ProbeScore{
		NodeID: dg.ids[uIdx], TargetNodeID: dg.ids[tIdx], PriorCritProb: pi0,
		PostPosCritProb: piPos, PostNegCritProb: piNeg, PredictPosProb: rhoPos,
		DeltaEVRiskUSD: deltaEV, VoIRiskUSD: voiRisk, VoISpendUSD: voiSpend, ShouldProbe: voiRisk > 0,
	}
}

func (dg *denseGraph) scorePortfolioProbe(uIdx int, sens, fpr, cProbe, cVer, lam float64, pScratch []float64, cutMaskPos []int, subNodes *[]int) ProbeScore {
	var targets []int
	for v := uIdx + 1; v < dg.n; v++ {
		if dg.anc[v].has(uIdx) && !dg.observed[v] && dg.impact[v] > 0 {
			targets = append(targets, v)
		}
	}
	if len(targets) == 0 {
		tIdx := dg.bestReachableImpactTarget(uIdx)
		return dg.scoreSingleTargetProbe(uIdx, tIdx, sens, fpr, cProbe, cVer, lam, pScratch, cutMaskPos, subNodes)
	}
	if len(targets) == 1 {
		return dg.scoreSingleTargetProbe(uIdx, targets[0], sens, fpr, cProbe, cVer, lam, pScratch, cutMaskPos, subNodes)
	}

	var best ProbeScore
	bestDelta := -1.0
	totalDelta := 0.0
	for _, tIdx := range targets {
		sc := dg.scoreSingleTargetProbe(uIdx, tIdx, sens, fpr, cProbe, cVer, lam, pScratch, cutMaskPos, subNodes)
		totalDelta += sc.DeltaEVRiskUSD
		if sc.DeltaEVRiskUSD > bestDelta || (sc.DeltaEVRiskUSD == bestDelta && dg.impact[tIdx] > dg.impact[dg.idxByID[best.TargetNodeID]]) {
			bestDelta = sc.DeltaEVRiskUSD
			best = sc
		}
	}
	best.DeltaEVRiskUSD = totalDelta
	best.VoIRiskUSD = totalDelta - lam*cProbe
	best.VoISpendUSD = best.VoIRiskUSD / lam
	best.ShouldProbe = best.VoIRiskUSD > 0
	return best
}

// tarjanPrunedScope runs Tarjan articulation/bridge DFS on Anc(target) U {target} to prune
// biconnectedly separated ancestor subtrees (except any subtree containing forceInclude).
// Articulation ancestors on the pruned boundary are recorded in boundary so propagation reads
// their already-exact marginals pFinal[a] in O(1) without re-conditioning upstream diamonds.
func (dg *denseGraph) tarjanPrunedScope(target, forceInclude int) (localScope, boundary nodeBitset) {
	scope := dg.anc[target]
	scope.set(target)

	type uEdge struct {
		to  int
		eid int
	}
	var nodesBuf [MaxNodes]int
	m := 0
	for w := range 8 {
		for word := scope[w]; word != 0; word &= word - 1 {
			idx := (w << 6) + bits.TrailingZeros64(word)
			if idx <= target {
				nodesBuf[m] = idx
				m++
			}
		}
	}
	if m <= 2 {
		return scope, boundary
	}

	var adj [MaxNodes][]uEdge
	nextEID := 0
	for i := range m {
		w := nodesBuf[i]
		for _, edge := range dg.inEdges[w] {
			for _, u := range edge.tails {
				if scope.has(u) {
					eid := nextEID
					nextEID++
					adj[w] = append(adj[w], uEdge{to: u, eid: eid})
					adj[u] = append(adj[u], uEdge{to: w, eid: eid})
				}
			}
		}
	}

	var disc, low [MaxNodes]int
	var dfsOrder [MaxNodes]int
	timer, ordLen := 0, 0
	pruned := nodeBitset{}

	var dfs func(u, parentEID int)
	dfs = func(u, parentEID int) {
		timer++
		disc[u], low[u] = timer, timer
		dfsOrder[ordLen] = u
		ordLen++
		var biconnCand nodeBitset
		hasBiconnCand := false
		for _, e := range adj[u] {
			if e.eid == parentEID {
				continue
			}
			v := e.to
			if disc[v] == 0 {
				subStart := ordLen
				dfs(v, e.eid)
				if low[v] < low[u] {
					low[u] = low[v]
				}
				if low[v] < disc[u] {
					continue
				}
				hasForced := false
				if forceInclude >= 0 {
					for k := subStart; k < ordLen; k++ {
						if dfsOrder[k] == forceInclude {
							hasForced = true
							break
						}
					}
				}
				if hasForced {
					continue
				}
				if low[v] > disc[u] {
					// Bridge (u, v): v separates subtree dfsOrder[subStart:ordLen] from scope cleanly
					// without freezing u (preserving all other unpruned parents of u).
					boundary.set(v)
					for k := subStart; k < ordLen; k++ {
						if dfsOrder[k] != v {
							pruned.set(dfsOrder[k])
						}
					}
				} else if u != target && u != forceInclude {
					// Multi-edge separated component attached at articulation point u:
					// defer freezing u until we verify ALL incoming parents of u lie in separated components.
					hasBiconnCand = true
					for k := subStart; k < ordLen; k++ {
						biconnCand.set(dfsOrder[k])
					}
				}
			} else if disc[v] < low[u] {
				low[u] = disc[v]
			}
		}
		if hasBiconnCand {
			allIncomingCovered := true
			for _, edge := range dg.inEdges[u] {
				for _, tail := range edge.tails {
					if scope.has(tail) && !biconnCand.has(tail) {
						allIncomingCovered = false
						break
					}
				}
				if !allIncomingCovered {
					break
				}
			}
			if allIncomingCovered {
				boundary.set(u)
				for w := range 8 {
					pruned[w] |= biconnCand[w]
				}
			}
		}
	}
	dfs(target, -1)

	for w := range 8 {
		localScope[w] = scope[w] &^ pruned[w]
		boundary[w] &= localScope[w]
	}
	localScope.set(target)
	return localScope, boundary
}

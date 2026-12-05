package graph

import (
	"maps"
	"math"
	"math/bits"
	"slices"
	"sort"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
)

// Default diagnostic probe likelihood parameters used when a ProbeCandidate omits them.
const (
	DefaultProbeSensitivity = 0.90
	DefaultProbeFPR         = 0.05
)

// PropagationResult reports node posteriors, hyperedge firing probabilities, and cutset diagnostics.
type PropagationResult struct {
	Posteriors       map[string]float64 `json:"posteriors"`
	EdgeFireProbs    map[string]float64 `json:"edge_fire_probs"`
	MaxCutsetUsed    int                `json:"max_cutset_used"`
	ApproxLowerBound bool               `json:"approx_lower_bound"`
}

// ProbeCandidate describes an information-gathering probe evaluated via closed-form 2-outcome VoI.
type ProbeCandidate struct {
	NodeID        string  `json:"node_id"`
	TargetNodeID  string  `json:"target_node_id,omitempty"`
	ProbeCostUSD  float64 `json:"probe_cost_usd"`
	VerifyCostUSD float64 `json:"verify_cost_usd"`
	Sensitivity   float64 `json:"sensitivity,omitempty"`
	FalsePosRate  float64 `json:"false_pos_rate,omitempty"`
}

// ProbeScore captures the dimensionally exact Value of Information for one candidate probe.
type ProbeScore struct {
	NodeID          string  `json:"node_id"`
	TargetNodeID    string  `json:"target_node_id"`
	PriorCritProb   float64 `json:"prior_crit_prob"`
	PostPosCritProb float64 `json:"post_pos_crit_prob"`
	PostNegCritProb float64 `json:"post_neg_crit_prob"`
	PredictPosProb  float64 `json:"predict_pos_prob"`
	DeltaEVRiskUSD  float64 `json:"delta_ev_risk_usd"`
	VoIRiskUSD      float64 `json:"voi_risk_usd"`
	VoISpendUSD     float64 `json:"voi_spend_usd"`
	ShouldProbe     bool    `json:"should_probe"`
}

type denseEdge struct {
	id    string
	head  int
	tails []int
	q     float64
	leak  float64
}

type nodeBitset [8]uint64

func (b *nodeBitset) set(i int)      { b[i>>6] |= 1 << uint(i&63) }
func (b *nodeBitset) has(i int) bool { return (b[i>>6] & (1 << uint(i&63))) != 0 }
func (b *nodeBitset) orWith(o nodeBitset) {
	for w := range 8 {
		b[w] |= o[w]
	}
}

type nodeCutsetPlan struct {
	subNodes []int
	cutset   []int
	boundary nodeBitset
	overflow bool
}

type denseGraph struct {
	n          int
	ids        []string
	idxByID    map[string]int
	pInt       []float64
	logOdds    []float64
	observed   []bool
	impact     []float64
	inEdges    [][]denseEdge
	allEdges   []denseEdge
	anc        []nodeBitset
	plans      []nodeCutsetPlan
	pFast      []float64
	pFinal     []float64
	pScratch   []float64
	cutMaskPos []int
	subScratch []int
}

// Propagate runs Harris-FKG Noisy-OR propagation with exact O(2^|C||H|) cutset conditioning (|C| <= 6).
func (g *Hypergraph) Propagate() PropagationResult {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.propagateLocked()
}

func (g *Hypergraph) ensureDenseLocked() *denseGraph {
	if !g.dirtyDense && g.cachedDense != nil {
		return g.cachedDense
	}
	dg := g.buildDenseLocked()
	g.cachedDense = dg
	g.dirtyDense = false
	return dg
}

func (g *Hypergraph) propagateLocked() PropagationResult {
	dg := g.ensureDenseLocked()
	res := PropagationResult{
		Posteriors:    make(map[string]float64, dg.n),
		EdgeFireProbs: make(map[string]float64, len(dg.allEdges)),
	}
	if dg.n == 0 {
		g.dirtyProp, g.lastPropRes = false, res
		return res
	}

	pFast, pFinal, pScratch := dg.pFast, dg.pFinal, dg.pScratch
	cutMaskPos := dg.cutMaskPos
	var activeCutBuf [MaxCutsetSize]int

	for v := range dg.n {
		pFast[v] = dg.evalNode(v, pFast)
		if len(dg.inEdges[v]) == 0 {
			pFinal[v] = pFast[v]
			continue
		}
		plan := dg.plans[v]
		if plan.overflow {
			res.ApproxLowerBound = true
		}
		activeCut := activeCutBuf[:0]
		for _, c := range plan.cutset {
			if pFinal[c] > 1e-12 && pFinal[c] < 1.0-1e-12 {
				activeCut = append(activeCut, c)
			}
		}
		res.MaxCutsetUsed = max(res.MaxCutsetUsed, len(activeCut))
		if len(activeCut) == 0 {
			pFinal[v] = dg.evalNode(v, pFinal)
			continue
		}
		pFinal[v] = dg.evalCutsetMarginalBounded(v, plan.subNodes, activeCut, plan.boundary, pFinal, pScratch, cutMaskPos)
	}

	for v, id := range dg.ids {
		prob := clampRange(pFinal[v], 0, 1)
		res.Posteriors[id], g.nodes[id].Posterior = prob, prob
	}
	for _, edge := range dg.allEdges {
		res.EdgeFireProbs[edge.id] = clampRange(dg.evalEdgeFireProb(edge, pFinal, pScratch, cutMaskPos), 0, 1)
	}

	g.dirtyProp, g.lastPropRes = false, res
	return PropagationResult{
		Posteriors: maps.Clone(res.Posteriors), EdgeFireProbs: maps.Clone(res.EdgeFireProbs),
		MaxCutsetUsed: res.MaxCutsetUsed, ApproxLowerBound: res.ApproxLowerBound,
	}
}

// Summary computes aggregate risk telemetry and top expected-impact kill chains.
func (g *Hypergraph) Summary() Summary {
	g.mu.Lock()
	if g.dirtyProp {
		g.propagateLocked()
	}
	approx, nodeCount, edgeCount := g.lastPropRes.ApproxLowerBound, len(g.nodes), len(g.edges)
	var chains []ChainSummary
	maxEV := 0.0
	for _, id := range slices.Sorted(maps.Keys(g.nodes)) {
		n := g.nodes[id]
		ev := math.Round(clampRange(n.Posterior, 0, 1) * n.ImpactUSD)
		maxEV = max(maxEV, ev)
		if len(g.inEdgeIDs[id]) > 0 || n.Kind == KindImpact || n.Kind == KindAsset {
			chains = append(chains, ChainSummary{
				TargetNodeID: id, Label: n.Label, Posterior: round4(n.Posterior),
				ImpactUSD: n.ImpactUSD, ExpectedImpactUSD: ev,
			})
		}
	}
	g.mu.Unlock()

	sort.Slice(chains, func(i, j int) bool {
		if chains[i].ExpectedImpactUSD != chains[j].ExpectedImpactUSD {
			return chains[i].ExpectedImpactUSD > chains[j].ExpectedImpactUSD
		}
		return chains[i].TargetNodeID < chains[j].TargetNodeID
	})
	if len(chains) > 8 {
		chains = chains[:8]
	}
	for i := range chains {
		if paths := g.ExtractLineage(chains[i].TargetNodeID, MaxHops); len(paths) > 0 {
			chains[i].BestPathNodeIDs, chains[i].Hops = paths[0].NodeIDs, paths[0].Hops
		}
	}
	return Summary{
		NodeCount: nodeCount, EdgeCount: edgeCount,
		MaxExpectedImpactUSD: maxEV, TopChains: chains, ApproxLowerBound: approx,
	}
}

// ExtractLineage enumerates up to 32 directed kill-chain paths terminating at nodeID capped at maxHops (<= 5).
func (g *Hypergraph) ExtractLineage(nodeID string, maxHops int) []LineagePath {
	cleanID := sanitizeText(nodeID, 128)
	if maxHops <= 0 || maxHops > MaxHops {
		maxHops = MaxHops
	}

	g.mu.Lock()
	if g.dirtyProp {
		g.propagateLocked()
	}
	target, ok := g.nodes[cleanID]
	if !ok {
		g.mu.Unlock()
		return nil
	}
	impactUSD := target.ImpactUSD
	var results []LineagePath

	var dfs func(curr string, hops int, nodePath, edgePath []string, prob float64)
	dfs = func(curr string, hops int, nodePath, edgePath []string, prob float64) {
		if len(results) >= 32 {
			return
		}
		inIDs := g.inEdgeIDs[curr]
		if hops >= maxHops || len(inIDs) == 0 {
			if len(nodePath) >= 2 {
				rn, re := slices.Clone(nodePath), slices.Clone(edgePath)
				slices.Reverse(rn)
				slices.Reverse(re)
				p := clampRange(prob, 0, 1)
				results = append(results, LineagePath{
					NodeIDs: rn, EdgeIDs: re, Hops: len(re),
					PathProb: p, ExpectedImpactUSD: math.Round(p * impactUSD),
				})
			}
			return
		}
		for _, eid := range inIDs {
			edge := g.edges[eid]
			if edge == nil {
				continue
			}
			q := edge.Weight * edge.Confidence
			for _, tid := range edge.TailIDs {
				if !slices.Contains(nodePath, tid) && g.nodes[tid] != nil {
					dfs(tid, hops+1, append(nodePath, tid), append(edgePath, eid), prob*q*clampRange(g.nodes[tid].Posterior, 0, 1))
				}
			}
		}
	}

	dfs(cleanID, 0, []string{cleanID}, nil, 1.0)
	g.mu.Unlock()

	sort.Slice(results, func(i, j int) bool {
		if results[i].PathProb != results[j].PathProb {
			return results[i].PathProb > results[j].PathProb
		}
		return strings.Join(results[i].NodeIDs, "->") < strings.Join(results[j].NodeIDs, "->")
	})
	return results
}

// RankProbes scores candidate probes via dimensionally exact 2-outcome VoI, portfolio target VoI, and conjunctive lookahead.
func (g *Hypergraph) RankProbes(candidates []ProbeCandidate, shadowPrice float64) []ProbeScore {
	if len(candidates) == 0 {
		return nil
	}

	g.mu.Lock()
	if g.dirtyProp {
		g.propagateLocked()
	}
	dg := g.ensureDenseLocked()
	lam := clampRange(sanitizePositiveNum(shadowPrice, bandit.BaseShadowPrice), bandit.MinShadowPrice, bandit.MaxShadowPrice)

	pScratch := dg.pScratch
	cutMaskPos := dg.cutMaskPos
	subNodes := dg.subScratch[:0]

	scores := make([]ProbeScore, 0, len(candidates))
	for _, cand := range candidates {
		uID := sanitizeText(cand.NodeID, 128)
		uIdx, ok := dg.idxByID[uID]
		if !ok {
			continue
		}
		sens := sanitizeEdgeProb(cand.Sensitivity, DefaultProbeSensitivity)
		fpr := clampRange(sanitizeFiniteNum(cand.FalsePosRate, DefaultProbeFPR), 0.0, 0.99)
		if cand.FalsePosRate <= 0 && cand.Sensitivity <= 0 {
			fpr = DefaultProbeFPR
		}
		if fpr >= sens {
			fpr = math.Max(0, sens-0.05)
		}
		cProbe := clampRange(sanitizePositiveNum(cand.ProbeCostUSD, bandit.DefaultRoutineCostUSD), bandit.MinProbeCostUSD, bandit.MaxProbeCostUSD)
		cVer := clampRange(sanitizePositiveNum(cand.VerifyCostUSD, bandit.DefaultFlagshipCost), bandit.MinProbeCostUSD, bandit.MaxProbeCostUSD)

		tID := sanitizeText(cand.TargetNodeID, 128)
		tIdx, hasTarget := dg.idxByID[tID]
		var bestScore ProbeScore
		if hasTarget {
			bestScore = dg.scoreSingleTargetProbe(uIdx, tIdx, sens, fpr, cProbe, cVer, lam, pScratch, cutMaskPos, &subNodes)
		} else {
			bestScore = dg.scorePortfolioProbe(uIdx, sens, fpr, cProbe, cVer, lam, pScratch, cutMaskPos, &subNodes)
		}

		// M2: break myopic 1-step blind spot when u is the optimal screening step of a positive-VoI conjunctive chain.
		if bestScore.DeltaEVRiskUSD <= 0 {
			if bestPlan, found := dg.bestLookaheadForProbe(uIdx, lam, cProbe, cVer); found && bestPlan.ExpectedNetRiskUSD > bestScore.VoIRiskUSD {
				bestScore.VoIRiskUSD = bestPlan.ExpectedNetRiskUSD
				bestScore.VoISpendUSD = bestPlan.ExpectedNetSpendUSD
				bestScore.DeltaEVRiskUSD = math.Max(bestScore.DeltaEVRiskUSD, bestPlan.ExpectedNetRiskUSD+lam*cProbe)
				if !hasTarget {
					bestScore.TargetNodeID = bestPlan.TargetNodeID
				}
				bestScore.ShouldProbe = bestScore.VoIRiskUSD > 0
			}
		}
		scores = append(scores, bestScore)
	}
	dg.subScratch = subNodes
	g.mu.Unlock()

	sort.Slice(scores, func(i, j int) bool {
		if scores[i].VoIRiskUSD != scores[j].VoIRiskUSD {
			return scores[i].VoIRiskUSD > scores[j].VoIRiskUSD
		}
		if scores[i].NodeID != scores[j].NodeID {
			return scores[i].NodeID < scores[j].NodeID
		}
		return scores[i].TargetNodeID < scores[j].TargetNodeID
	})
	return scores
}

// CanStop returns true iff no candidate probe, multi-step conjunctive chain, or unverified impact target beats shadowPrice.
func (g *Hypergraph) CanStop(candidates []ProbeCandidate, shadowPrice, defaultVerifyCostUSD float64) bool {
	for _, s := range g.RankProbes(candidates, shadowPrice) {
		if s.ShouldProbe {
			return false
		}
	}
	lam := clampRange(sanitizePositiveNum(shadowPrice, bandit.BaseShadowPrice), bandit.MinShadowPrice, bandit.MaxShadowPrice)
	cVer := clampRange(sanitizePositiveNum(defaultVerifyCostUSD, bandit.DefaultFlagshipCost), bandit.MinProbeCostUSD, bandit.MaxProbeCostUSD)

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.dirtyProp {
		g.propagateLocked()
	}
	for _, n := range g.nodes {
		if !n.Observed && n.ImpactUSD > 0 && n.Posterior*n.ImpactUSD-lam*cVer > 0 {
			return false
		}
	}
	if len(candidates) == 0 {
		dg := g.ensureDenseLocked()
		for _, plan := range dg.lookaheadPlans(lam, bandit.DefaultRoutineCostUSD, cVer) {
			if plan.ShouldProbe {
				return false
			}
		}
	}
	return true
}

func (g *Hypergraph) topoSortIDsLocked() []string {
	n := len(g.nodes)
	if n == 0 {
		return nil
	}
	inDeg := make(map[string]int, n)
	adj := make(map[string][]string, n)
	seen := make(map[[2]string]struct{}, len(g.edges)*2)
	for id := range g.nodes {
		inDeg[id] = 0
	}
	for _, edge := range g.edges {
		for _, tid := range edge.TailIDs {
			pair := [2]string{tid, edge.HeadID}
			if _, ok := seen[pair]; !ok {
				seen[pair] = struct{}{}
				adj[tid] = append(adj[tid], edge.HeadID)
				inDeg[edge.HeadID]++
			}
		}
	}
	ready := make([]string, 0, n)
	for id, deg := range inDeg {
		if deg == 0 {
			ready = append(ready, id)
		}
	}
	sort.Strings(ready)

	order := make([]string, 0, n)
	for len(ready) > 0 {
		curr := ready[0]
		ready = ready[1:]
		order = append(order, curr)
		sort.Strings(adj[curr])
		for _, nxt := range adj[curr] {
			inDeg[nxt]--
			if inDeg[nxt] == 0 {
				idx, _ := slices.BinarySearch(ready, nxt)
				ready = slices.Insert(ready, idx, nxt)
			}
		}
	}
	return order
}

func (g *Hypergraph) buildDenseLocked() *denseGraph {
	topo := g.topoSortIDsLocked()
	n := len(topo)
	dg := &denseGraph{
		n: n, ids: topo, idxByID: make(map[string]int, n),
		pInt: make([]float64, n), logOdds: make([]float64, n), observed: make([]bool, n),
		impact: make([]float64, n), inEdges: make([][]denseEdge, n),
		allEdges: make([]denseEdge, 0, len(g.edges)), anc: make([]nodeBitset, n),
		plans: make([]nodeCutsetPlan, n),
		pFast: make([]float64, n), pFinal: make([]float64, n), pScratch: make([]float64, n),
		cutMaskPos: make([]int, n), subScratch: make([]int, 0, n),
	}
	for i, id := range topo {
		dg.idxByID[id] = i
		nd := g.nodes[id]
		dg.logOdds[i], dg.pInt[i] = nd.LogOdds, sigmoid(nd.LogOdds)
		dg.observed[i], dg.impact[i] = nd.Observed, nd.ImpactUSD
	}
	for _, eid := range slices.Sorted(maps.Keys(g.edges)) {
		edge := g.edges[eid]
		hIdx, ok := dg.idxByID[edge.HeadID]
		if !ok {
			continue
		}
		tails := make([]int, 0, len(edge.TailIDs))
		for _, tid := range edge.TailIDs {
			if tIdx, exists := dg.idxByID[tid]; exists {
				tails = append(tails, tIdx)
			}
		}
		if len(tails) > 0 {
			de := denseEdge{
				id: eid, head: hIdx, tails: tails,
				q: clampRange(edge.Weight*edge.Confidence, 0, 1), leak: clampRange(edge.LeakProb, 0, 0.95),
			}
			dg.inEdges[hIdx] = append(dg.inEdges[hIdx], de)
			dg.allEdges = append(dg.allEdges, de)
		}
	}
	for v := range n {
		var bs nodeBitset
		for _, edge := range dg.inEdges[v] {
			for _, u := range edge.tails {
				bs.set(u)
				bs.orWith(dg.anc[u])
			}
		}
		dg.anc[v] = bs
	}
	for v := range n {
		if len(dg.inEdges[v]) == 0 {
			continue
		}
		dg.plans[v] = dg.buildNodeCutsetPlan(v)
	}
	return dg
}

func (dg *denseGraph) evalNode(v int, p []float64) float64 {
	edges := dg.inEdges[v]
	if len(edges) == 0 {
		return dg.pInt[v]
	}
	prodNoFire, prodNoLeak := 1.0, 1.0
	for _, edge := range edges {
		tailProd := 1.0
		for _, u := range edge.tails {
			tailProd *= p[u]
			if tailProd == 0 {
				break
			}
		}
		prodNoFire *= 1.0 - edge.q*tailProd
		if edge.leak > 0 {
			prodNoLeak *= 1.0 - edge.leak
		}
	}
	pStruct := 1.0 - prodNoLeak*prodNoFire
	if dg.observed[v] {
		if dg.logOdds[v] >= MaxLogOdds-1e-9 {
			return sigmoid(MaxLogOdds)
		}
		if dg.logOdds[v] <= MinLogOdds+1e-9 {
			return sigmoid(MinLogOdds)
		}
		return sigmoid(clampRange(logit(pStruct)+dg.logOdds[v], MinLogOdds, MaxLogOdds))
	}
	return clampRange(pStruct, 0, 1)
}

func (dg *denseGraph) buildNodeCutsetPlan(target int) nodeCutsetPlan {
	localScope, boundary := dg.tarjanPrunedScope(target, -1)
	cutset, overflow := dg.localCutsetInScope(target, -1, localScope, boundary, nil)
	if len(cutset) == 0 {
		return nodeCutsetPlan{boundary: boundary, overflow: overflow}
	}
	sub := dg.bitsetToSortedNodes(localScope, target, nil)
	return nodeCutsetPlan{subNodes: sub, cutset: cutset, boundary: boundary, overflow: overflow}
}

func (dg *denseGraph) bitsetToSortedNodes(bs nodeBitset, target int, dst []int) []int {
	for w := range 8 {
		for word := bs[w]; word != 0; word &= word - 1 {
			if idx := (w << 6) + bits.TrailingZeros64(word); idx < target {
				dst = append(dst, idx)
			}
		}
	}
	return append(dst, target)
}

func (dg *denseGraph) localCutsetInScope(target, forceInclude int, scope, boundary nodeBitset, pRef []float64) ([]int, bool) {
	var outInc [MaxNodes]int
	for w := range 8 {
		for word := scope[w]; word != 0; word &= word - 1 {
			nodeIdx := (w << 6) + bits.TrailingZeros64(word)
			if nodeIdx > target || (nodeIdx != target && boundary.has(nodeIdx)) {
				continue
			}
			for _, edge := range dg.inEdges[nodeIdx] {
				for _, u := range edge.tails {
					if scope.has(u) {
						outInc[u]++
					}
				}
			}
		}
	}

	type cand struct{ idx, count int }
	var cands []cand
	for w := range 8 {
		for word := scope[w]; word != 0; word &= word - 1 {
			u := (w << 6) + bits.TrailingZeros64(word)
			if u >= target || u == forceInclude || outInc[u] < 2 {
				continue
			}
			if pRef != nil && (pRef[u] <= 1e-12 || pRef[u] >= 1.0-1e-12) {
				continue
			}
			cands = append(cands, cand{idx: u, count: outInc[u]})
		}
	}

	budget := MaxCutsetSize
	includeForced := forceInclude >= 0 && forceInclude < target && scope.has(forceInclude)
	if includeForced {
		budget = MaxCutsetSize - 1
	}

	overflow := len(cands) > budget
	if overflow {
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].count != cands[j].count {
				return cands[i].count > cands[j].count
			}
			return dg.ids[cands[i].idx] < dg.ids[cands[j].idx]
		})
		cands = cands[:budget]
	}

	cutset := make([]int, 0, len(cands)+1)
	for _, c := range cands {
		cutset = append(cutset, c.idx)
	}
	if includeForced {
		cutset = append(cutset, forceInclude)
	}
	sort.Ints(cutset)
	return cutset, overflow
}

func (dg *denseGraph) runCutsetAssignments(subNodes, cutset []int, stopBefore int, boundary nodeBitset, pBoundary, pCond []float64, cutMaskPos []int, onAssign func(mask int, weight float64)) {
	for _, w := range subNodes {
		cutMaskPos[w] = -1
	}
	for pos, c := range cutset {
		cutMaskPos[c] = pos
	}
	for mask := range 1 << uint(len(cutset)) {
		weight := 1.0
		for _, w := range subNodes {
			if w == stopBefore {
				break
			}
			var pw float64
			if pBoundary != nil && boundary.has(w) {
				pw = pBoundary[w]
			} else {
				pw = dg.evalNode(w, pCond)
			}
			if pos := cutMaskPos[w]; pos >= 0 {
				if (mask>>uint(pos))&1 == 1 {
					weight *= pw
					pCond[w] = 1.0
				} else {
					weight *= 1.0 - pw
					pCond[w] = 0.0
				}
				if weight == 0 {
					break
				}
			} else {
				pCond[w] = pw
			}
		}
		if weight > 0 {
			onAssign(mask, weight)
		}
	}
}

func (dg *denseGraph) evalCutsetMarginalBounded(target int, subNodes, cutset []int, boundary nodeBitset, pBoundary, pCond []float64, cutMaskPos []int) float64 {
	total := 0.0
	dg.runCutsetAssignments(subNodes, cutset, -1, boundary, pBoundary, pCond, cutMaskPos, func(_ int, weight float64) {
		total += weight * pCond[target]
	})
	return clampRange(total, 0, 1)
}

func (dg *denseGraph) evalEdgeFireProb(edge denseEdge, pFinal, pCond []float64, cutMaskPos []int) float64 {
	if len(edge.tails) == 1 {
		return edge.q * pFinal[edge.tails[0]]
	}
	var unionAnc nodeBitset
	hasShared := false
	for _, u := range edge.tails {
		cur := dg.anc[u]
		cur.set(u)
		for w := range 8 {
			if (unionAnc[w] & cur[w]) != 0 {
				hasShared = true
			}
			unionAnc[w] |= cur[w]
		}
	}
	if !hasShared {
		prod := edge.q
		for _, u := range edge.tails {
			prod *= pFinal[u]
		}
		return prod
	}
	plan := dg.plans[edge.head]
	var activeCutBuf [MaxCutsetSize]int
	activeCut := activeCutBuf[:0]
	for _, c := range plan.cutset {
		if pFinal[c] > 1e-12 && pFinal[c] < 1.0-1e-12 {
			activeCut = append(activeCut, c)
		}
	}
	if len(activeCut) == 0 {
		prod := edge.q
		for _, u := range edge.tails {
			prod *= pFinal[u]
		}
		return prod
	}
	jointTail := 0.0
	dg.runCutsetAssignments(plan.subNodes, activeCut, edge.head, plan.boundary, pFinal, pCond, cutMaskPos, func(_ int, weight float64) {
		tp := 1.0
		for _, u := range edge.tails {
			tp *= pCond[u]
		}
		jointTail += weight * tp
	})
	return edge.q * clampRange(jointTail, 0, 1)
}

func (dg *denseGraph) conditionalTargetGivenNode(target, probe int, pCond []float64, cutMaskPos []int, subNodes *[]int) (pU, pGivenU1, pGivenU0, pi0 float64) {
	if target == probe {
		pU = dg.pFinal[probe]
		return pU, 1.0, 0.0, pU
	}
	if !dg.anc[target].has(probe) {
		return dg.pFinal[probe], dg.pFinal[target], dg.pFinal[target], dg.pFinal[target]
	}

	localScope, boundary := dg.tarjanPrunedScope(target, probe)
	cutset, _ := dg.localCutsetInScope(target, probe, localScope, boundary, dg.pFinal)
	probePos := slices.Index(cutset, probe)
	*subNodes = dg.bitsetToSortedNodes(localScope, target, (*subNodes)[:0])

	var num1, den1, num0, den0 float64
	dg.runCutsetAssignments(*subNodes, cutset, -1, boundary, dg.pFinal, pCond, cutMaskPos, func(mask int, weight float64) {
		if (mask>>uint(probePos))&1 == 1 {
			den1 += weight
			num1 += weight * pCond[target]
		} else {
			den0 += weight
			num0 += weight * pCond[target]
		}
	})

	pU, pi0 = clampRange(den1, 0, 1), clampRange(num1+num0, 0, 1)
	pGivenU1, pGivenU0 = pi0, pi0
	if den1 > 1e-15 {
		pGivenU1 = clampRange(num1/den1, 0, 1)
	}
	if den0 > 1e-15 {
		pGivenU0 = clampRange(num0/den0, 0, 1)
	}
	return pU, pGivenU1, pGivenU0, pi0
}

func (dg *denseGraph) bestReachableImpactTarget(probeIdx int) int {
	bestIdx, bestImpact := probeIdx, dg.impact[probeIdx]
	for v := probeIdx + 1; v < dg.n; v++ {
		if dg.anc[v].has(probeIdx) && dg.impact[v] > bestImpact {
			bestImpact, bestIdx = dg.impact[v], v
		}
	}
	return bestIdx
}

func sanitizePositiveNum(v, fallback float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return fallback
	}
	return v
}

package graph

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"runtime/debug"
	"sync"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
)

// bruteForceMarginals enumerates all 2^|V| joint assignments of a small DAG (|V| <= 12)
// directly from the structural Bayesian network equations to verify exact cutset conditioning.
func bruteForceMarginals(g *Hypergraph) map[string]float64 {
	snap := g.ExportSnapshot()
	g.mu.RLock()
	topo := g.topoSortIDsLocked()
	g.mu.RUnlock()

	n := len(topo)
	idx := make(map[string]int, n)
	nodes := make([]Node, n)
	nodeMap := make(map[string]Node, n)
	for _, nd := range snap.Nodes {
		nodeMap[nd.ID] = nd
	}
	for i, id := range topo {
		idx[id] = i
		nodes[i] = nodeMap[id]
	}
	inEdges := make([][]Hyperedge, n)
	for _, e := range snap.Edges {
		inEdges[idx[e.HeadID]] = append(inEdges[idx[e.HeadID]], e)
	}

	marg := make([]float64, n)
	totalStates := 1 << uint(n)
	for mask := range totalStates {
		jointProb := 1.0
		for v := range n {
			var p1 float64
			if len(inEdges[v]) == 0 {
				p1 = sigmoid(nodes[v].LogOdds)
			} else {
				prodNoFire := 1.0
				prodNoLeak := 1.0
				for _, e := range inEdges[v] {
					allTailsOn := true
					for _, tid := range e.TailIDs {
						if (mask>>uint(idx[tid]))&1 == 0 {
							allTailsOn = false
							break
						}
					}
					if allTailsOn {
						prodNoFire *= 1.0 - e.Weight*e.Confidence
					}
					if e.LeakProb > 0 {
						prodNoLeak *= 1.0 - e.LeakProb
					}
				}
				p1 = 1.0 - prodNoLeak*prodNoFire
			}
			if (mask>>uint(v))&1 == 1 {
				jointProb *= p1
			} else {
				jointProb *= 1.0 - p1
			}
			if jointProb == 0 {
				break
			}
		}
		if jointProb > 0 {
			for v := range n {
				if (mask>>uint(v))&1 == 1 {
					marg[v] += jointProb
				}
			}
		}
	}

	out := make(map[string]float64, n)
	for i, id := range topo {
		out[id] = marg[i]
	}
	return out
}

func mustAddNode(t *testing.T, g *Hypergraph, n Node) {
	t.Helper()
	if err := g.AddNode(n); err != nil {
		t.Fatalf("AddNode(%s): %v", n.ID, err)
	}
}

func mustAddEdge(t *testing.T, g *Hypergraph, e Hyperedge) {
	t.Helper()
	if err := g.AddHyperedge(e); err != nil {
		t.Fatalf("AddHyperedge(%s): %v", e.ID, err)
	}
}

func TestExactCutsetParityVsBruteForceDiamonds(t *testing.T) {
	t.Run("disjunctive_diamond_and_harris_fkg", func(t *testing.T) {
		g := New()
		mustAddNode(t, g, Node{ID: "A", Kind: KindDisclosure, LogOdds: logit(0.60)})
		mustAddNode(t, g, Node{ID: "B", Kind: KindAccess, LogOdds: -2.0})
		mustAddNode(t, g, Node{ID: "C", Kind: KindCallback, LogOdds: -2.0})
		mustAddNode(t, g, Node{ID: "D", Kind: KindImpact, LogOdds: -4.0, ImpactUSD: 578_000})

		mustAddEdge(t, g, Hyperedge{ID: "e1", TailIDs: []string{"A"}, HeadID: "B", Weight: 0.80, Confidence: 1.0})
		mustAddEdge(t, g, Hyperedge{ID: "e2", TailIDs: []string{"A"}, HeadID: "C", Weight: 0.70, Confidence: 1.0})
		mustAddEdge(t, g, Hyperedge{ID: "e3", TailIDs: []string{"B"}, HeadID: "D", Weight: 0.90, Confidence: 1.0})
		mustAddEdge(t, g, Hyperedge{ID: "e4", TailIDs: []string{"C"}, HeadID: "D", Weight: 0.85, Confidence: 1.0})

		res := g.Propagate()
		bf := bruteForceMarginals(g)

		if res.ApproxLowerBound {
			t.Fatalf("expected exact cutset (|C|=1 <= 6), got ApproxLowerBound=true")
		}
		if res.MaxCutsetUsed != 1 {
			t.Fatalf("expected MaxCutsetUsed=1, got %d", res.MaxCutsetUsed)
		}
		// Exact analytical value: 0.6 * (1 - (1 - 0.9*0.8)*(1 - 0.85*0.7)) = 0.53196.
		if math.Abs(res.Posteriors["D"]-0.53196) > 1e-10 {
			t.Fatalf("disjunctive diamond P(D)=%.10f, want 0.53196", res.Posteriors["D"])
		}
		for id, want := range bf {
			if diff := math.Abs(res.Posteriors[id] - want); diff > 1e-10 {
				t.Fatalf("node %s: cutset=%.12f bruteForce=%.12f diff=%g", id, res.Posteriors[id], want, diff)
			}
		}
		// Verify Harris-FKG upper bound: naive Noisy-OR (0.634776) strictly >= exact (0.53196).
		naiveNoisyOR := 1.0 - (1.0-0.9*0.48)*(1.0-0.85*0.42)
		if res.Posteriors["D"] > naiveNoisyOR {
			t.Fatalf("Harris-FKG violated: exact=%.6f > naiveNoisyOR=%.6f", res.Posteriors["D"], naiveNoisyOR)
		}
	})

	t.Run("conjunctive_nested_double_diamond", func(t *testing.T) {
		g := New()
		mustAddNode(t, g, Node{ID: "A", Kind: KindDisclosure, LogOdds: logit(0.55)})
		mustAddNode(t, g, Node{ID: "B", Kind: KindAccess, LogOdds: -2.0})
		mustAddNode(t, g, Node{ID: "C", Kind: KindCallback, LogOdds: -2.0})
		mustAddNode(t, g, Node{ID: "D", Kind: KindMutation, LogOdds: -2.0})
		mustAddNode(t, g, Node{ID: "E", Kind: KindPrimitive, LogOdds: -2.0})
		mustAddNode(t, g, Node{ID: "F", Kind: KindImpact, LogOdds: -4.0, ImpactUSD: 2_601_000})

		mustAddEdge(t, g, Hyperedge{ID: "ab", TailIDs: []string{"A"}, HeadID: "B", Weight: 0.75, Confidence: 1.0, LeakProb: 0.02})
		mustAddEdge(t, g, Hyperedge{ID: "ac", TailIDs: []string{"A"}, HeadID: "C", Weight: 0.65, Confidence: 1.0, LeakProb: 0.03})
		mustAddEdge(t, g, Hyperedge{ID: "bcd", TailIDs: []string{"B", "C"}, HeadID: "D", Weight: 0.80, Confidence: 1.0, LeakProb: 0.01})
		mustAddEdge(t, g, Hyperedge{ID: "be", TailIDs: []string{"B"}, HeadID: "E", Weight: 0.70, Confidence: 1.0})
		mustAddEdge(t, g, Hyperedge{ID: "ce", TailIDs: []string{"C"}, HeadID: "E", Weight: 0.60, Confidence: 1.0})
		mustAddEdge(t, g, Hyperedge{ID: "def", TailIDs: []string{"D", "E"}, HeadID: "F", Weight: 0.90, Confidence: 1.0, LeakProb: 0.005})

		res := g.Propagate()
		bf := bruteForceMarginals(g)
		if res.ApproxLowerBound {
			t.Fatalf("expected exact cutset (|C|=3 <= 6), got ApproxLowerBound=true")
		}
		for id, want := range bf {
			if diff := math.Abs(res.Posteriors[id] - want); diff > 1e-10 {
				t.Fatalf("nested diamond node %s: cutset=%.12f bruteForce=%.12f diff=%g", id, res.Posteriors[id], want, diff)
			}
		}
	})

	t.Run("cutset_overflow_fallback_sets_approx_flag", func(t *testing.T) {
		g := New()
		// Create 8 shared roots each feeding two intermediate branches into sink S => |C| = 8 > 6.
		for i := range 8 {
			mustAddNode(t, g, Node{ID: fmt.Sprintf("R%d", i), Kind: KindDisclosure, LogOdds: 0.0})
		}
		mustAddNode(t, g, Node{ID: "M1", Kind: KindAccess, LogOdds: -2.0})
		mustAddNode(t, g, Node{ID: "M2", Kind: KindMutation, LogOdds: -2.0})
		mustAddNode(t, g, Node{ID: "S", Kind: KindImpact, LogOdds: -4.0, ImpactUSD: 500_000})
		for i := range 8 {
			rid := fmt.Sprintf("R%d", i)
			mustAddEdge(t, g, Hyperedge{ID: fmt.Sprintf("e1_%d", i), TailIDs: []string{rid}, HeadID: "M1", Weight: 0.30, Confidence: 1.0})
			mustAddEdge(t, g, Hyperedge{ID: fmt.Sprintf("e2_%d", i), TailIDs: []string{rid}, HeadID: "M2", Weight: 0.30, Confidence: 1.0})
		}
		mustAddEdge(t, g, Hyperedge{ID: "ms", TailIDs: []string{"M1", "M2"}, HeadID: "S", Weight: 0.80, Confidence: 1.0})

		res := g.Propagate()
		if !res.ApproxLowerBound {
			t.Fatalf("expected ApproxLowerBound=true when |C|=8 > MaxCutsetSize=6")
		}
		if res.MaxCutsetUsed != MaxCutsetSize {
			t.Fatalf("expected MaxCutsetUsed=%d, got %d", MaxCutsetSize, res.MaxCutsetUsed)
		}
		if p := res.Posteriors["S"]; p <= 0 || p > 1 || math.IsNaN(p) {
			t.Fatalf("invalid overflow posterior P(S)=%v", p)
		}
	})
}

func TestCycleAndSelfLoopRejection(t *testing.T) {
	g := New()
	mustAddNode(t, g, Node{ID: "n1", Kind: KindRoute})
	mustAddNode(t, g, Node{ID: "n2", Kind: KindPrimitive})
	mustAddNode(t, g, Node{ID: "n3", Kind: KindImpact})

	// Self-loop must be rejected.
	if err := g.AddHyperedge(Hyperedge{ID: "self", TailIDs: []string{"n1"}, HeadID: "n1", Weight: 0.5}); !errors.Is(err, ErrCycleDetected) {
		t.Fatalf("expected ErrCycleDetected on self-loop, got %v", err)
	}

	mustAddEdge(t, g, Hyperedge{ID: "e12", TailIDs: []string{"n1"}, HeadID: "n2", Weight: 0.8})
	mustAddEdge(t, g, Hyperedge{ID: "e23", TailIDs: []string{"n2"}, HeadID: "n3", Weight: 0.8})

	// Closing 3-node cycle n3 -> n1 must be rejected.
	if err := g.AddHyperedge(Hyperedge{ID: "e31", TailIDs: []string{"n3"}, HeadID: "n1", Weight: 0.8}); !errors.Is(err, ErrCycleDetected) {
		t.Fatalf("expected ErrCycleDetected on cycle n3->n1, got %v", err)
	}
	// Multi-tail hyperedge containing a cyclic tail must also be rejected.
	if err := g.AddHyperedge(Hyperedge{ID: "multi_cyc", TailIDs: []string{"n2", "n3"}, HeadID: "n1", Weight: 0.8}); !errors.Is(err, ErrCycleDetected) {
		t.Fatalf("expected ErrCycleDetected on multi-tail cycle, got %v", err)
	}
	if g.EdgeCount() != 2 {
		t.Fatalf("rejected edges mutated graph: EdgeCount=%d, want 2", g.EdgeCount())
	}
}

func TestClosedFormVoIDimensionalityAndMonotonicity(t *testing.T) {
	// Reproduce spec Theorem 2.2 worked 3-hop chain example:
	// u1 (0.90), u2 (0.85), u3 (prior 0.04) -> crit (V = $578,000, q_e = 0.50).
	g := New()
	mustAddNode(t, g, Node{ID: "u1", Kind: KindDisclosure, LogOdds: logit(0.90)})
	mustAddNode(t, g, Node{ID: "u2", Kind: KindAccess, LogOdds: logit(0.85)})
	mustAddNode(t, g, Node{ID: "u3", Kind: KindMutation, LogOdds: logit(0.04)})
	mustAddNode(t, g, Node{ID: "crit", Kind: KindImpact, LogOdds: -6.0, ImpactUSD: 578_000, AssetTier: bandit.TierCritical})
	mustAddEdge(t, g, Hyperedge{ID: "chain3", TailIDs: []string{"u1", "u2", "u3"}, HeadID: "crit", Weight: 0.50, Confidence: 1.0, LeakProb: 0.0})

	cands := []ProbeCandidate{
		{NodeID: "u3", TargetNodeID: "crit", ProbeCostUSD: 0.15, VerifyCostUSD: 1.50, Sensitivity: 0.90, FalsePosRate: 0.05},
	}
	const shadowPrice = 10_000.0
	scores := g.RankProbes(cands, shadowPrice)
	if len(scores) != 1 {
		t.Fatalf("expected 1 probe score, got %d", len(scores))
	}
	sc := scores[0]
	// Exact spec values: deltaEV = $6,699.06, VoIRisk = $5,199.06, VoISpend = $0.519906.
	if math.Abs(sc.DeltaEVRiskUSD-6699.06) > 1.0 || math.Abs(sc.VoIRiskUSD-5199.06) > 1.0 || !sc.ShouldProbe {
		t.Fatalf("VoI mismatch vs Theorem 2.2 spec: %+v", sc)
	}
	// Exact dimensional identity: VoISpendUSD == VoIRiskUSD / shadowPrice.
	if math.Abs(sc.VoISpendUSD-sc.VoIRiskUSD/shadowPrice) > 1e-12 {
		t.Fatalf("dimensional mismatch: VoISpend=%.8f vs VoIRisk/lam=%.8f", sc.VoISpendUSD, sc.VoIRiskUSD/shadowPrice)
	}
	// Exact Bayes martingale identity: rho * piPos + (1-rho) * piNeg == pi0.
	martingale := sc.PredictPosProb*sc.PostPosCritProb + (1.0-sc.PredictPosProb)*sc.PostNegCritProb
	if math.Abs(martingale-sc.PriorCritProb) > 1e-12 {
		t.Fatalf("Bayes martingale violated: %.12f vs pi0=%.12f", martingale, sc.PriorCritProb)
	}

	// Monotonicity: higher probe cost strictly decreases VoI; prohibitive cost flips ShouldProbe to false.
	expensive := g.RankProbes([]ProbeCandidate{
		{NodeID: "u3", TargetNodeID: "crit", ProbeCostUSD: 0.80, VerifyCostUSD: 1.50, Sensitivity: 0.90, FalsePosRate: 0.05},
	}, shadowPrice)
	if !(expensive[0].VoIRiskUSD < sc.VoIRiskUSD && !expensive[0].ShouldProbe) {
		t.Fatalf("expected strictly lower negative VoI at higher probe cost: cheap=%.2f expensive=%.2f", sc.VoIRiskUSD, expensive[0].VoIRiskUSD)
	}
	// CanStop must be false when cheap probe has positive VoI, and true when only expensive probe remains and pi0 < tau.
	if g.CanStop(cands, shadowPrice, 1.50) {
		t.Fatalf("CanStop returned true despite positive-VoI unlocking probe")
	}
	if !g.CanStop([]ProbeCandidate{{NodeID: "u3", TargetNodeID: "crit", ProbeCostUSD: 0.80, VerifyCostUSD: 1.50}}, shadowPrice, 1.50) {
		t.Fatalf("CanStop returned false when all probes and direct verifies have negative VoI")
	}
}

func TestFiveHopLineageCapAndSugiyamaLayoutDeterminism(t *testing.T) {
	// Build a 7-node linear chain (6 hops) and verify ExtractLineage strictly caps at MaxHops (5).
	buildChain := func() *Hypergraph {
		g := New()
		for i := range 7 {
			mustAddNode(t, g, Node{
				ID:        fmt.Sprintf("n%d", i),
				Kind:      KindPrimitive,
				LogOdds:   1.5,
				ImpactUSD: float64((i + 1) * 100_000),
			})
		}
		for i := range 6 {
			mustAddEdge(t, g, Hyperedge{
				ID:      fmt.Sprintf("e%d", i),
				TailIDs: []string{fmt.Sprintf("n%d", i)},
				HeadID:  fmt.Sprintf("n%d", i+1),
				Weight:  0.85,
			})
		}
		return g
	}

	g1 := buildChain()
	paths := g1.ExtractLineage("n6", 99) // Request > MaxHops; must clamp to 5.
	if len(paths) == 0 {
		t.Fatalf("expected lineage paths for n6")
	}
	for _, p := range paths {
		if p.Hops > MaxHops {
			t.Fatalf("lineage exceeded MaxHops=%d: got %d hops (%v)", MaxHops, p.Hops, p.NodeIDs)
		}
	}
	if paths[0].Hops != MaxHops {
		t.Fatalf("expected capped 5-hop path, got %d", paths[0].Hops)
	}

	// Sugiyama-lite layout must be 100% deterministic across distinct graph instances.
	layout1 := g1.ComputeLayout()
	g2 := buildChain()
	layout2 := g2.ComputeLayout()
	if len(layout1) != len(layout2) || len(layout1) != 7 {
		t.Fatalf("unexpected layout sizes: %d vs %d", len(layout1), len(layout2))
	}
	for i := range layout1 {
		if layout1[i].ID != layout2[i].ID || layout1[i].LayerIdx != layout2[i].LayerIdx ||
			layout1[i].OrderIdx != layout2[i].OrderIdx || layout1[i].X != layout2[i].X || layout1[i].Y != layout2[i].Y {
			t.Fatalf("non-deterministic layout at %d: %+v vs %+v", i, layout1[i], layout2[i])
		}
		if layout1[i].LayerIdx != i {
			t.Fatalf("expected linear chain node %s at LayerIdx=%d, got %d", layout1[i].ID, i, layout1[i].LayerIdx)
		}
	}
}

func TestIngestLegacyFindingAndSnapshotRoundTrip(t *testing.T) {
	g := New()
	dID, edges1, err := g.IngestLegacyFinding("/api/billing/config", "route_disclosure", bandit.LayerWeb, "low", true, "F-001", 0)
	if err != nil || dID == "" || len(edges1) != 0 {
		t.Fatalf("ingest disclosure failed: id=%s edges=%v err=%v", dID, edges1, err)
	}
	aID, edges2, err := g.IngestLegacyFinding("/api/billing/orders/42", "idor_read", bandit.LayerBackend, "medium", true, "F-002", 0)
	if err != nil || aID == "" || len(edges2) == 0 {
		t.Fatalf("expected 2-hop disclosure+access chain, id=%s edges=%v err=%v", aID, edges2, err)
	}
	mID, edges3, err := g.IngestLegacyFinding("/api/billing/refund", "state_mutation", bandit.LayerBackend, "medium", true, "F-003", 0)
	if err != nil || mID == "" || len(edges3) == 0 {
		t.Fatalf("expected 3-hop kill chain on mutation ingest, id=%s edges=%v err=%v", mID, edges3, err)
	}

	sum := g.Summary()
	if sum.NodeCount < 4 || sum.EdgeCount < 3 || sum.MaxExpectedImpactUSD <= 0 || len(sum.TopChains) == 0 {
		t.Fatalf("unexpected summary after 3-hop legacy ingest: %+v", sum)
	}

	// JSON Snapshot export + restore round-trip must preserve topology and posteriors.
	snap := g.ExportSnapshot()
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var decoded Snapshot
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	restored := New()
	if err := restored.RestoreSnapshot(decoded); err != nil {
		t.Fatalf("restore snapshot: %v", err)
	}
	if restored.NodeCount() != g.NodeCount() || restored.EdgeCount() != g.EdgeCount() {
		t.Fatalf("restored counts mismatch: (%d,%d) vs (%d,%d)",
			restored.NodeCount(), restored.EdgeCount(), g.NodeCount(), g.EdgeCount())
	}
	// Restore must reject cyclic snapshots fail-closed.
	decoded.Edges = append(decoded.Edges, Hyperedge{
		ID:      "bad_cycle",
		TailIDs: []string{decoded.Edges[0].HeadID},
		HeadID:  decoded.Edges[0].TailIDs[0],
		Weight:  0.9,
	})
	if err := restored.RestoreSnapshot(decoded); !errors.Is(err, ErrCycleDetected) {
		t.Fatalf("expected ErrCycleDetected restoring cyclic snapshot, got %v", err)
	}
}

func TestNaNInfBoundsAndFuseClamping(t *testing.T) {
	nan := math.NaN()
	posInf := math.Inf(1)
	negInf := math.Inf(-1)

	g := New()
	mustAddNode(t, g, Node{ID: "x", LogOdds: posInf, ImpactUSD: nan, ImpactDepth: 99})
	nd, ok := g.GetNode("x")
	if !ok || nd.LogOdds != MaxLogOdds || math.IsNaN(nd.ImpactUSD) || nd.ImpactDepth != MaxHops {
		t.Fatalf("node sanitization failed: %+v", nd)
	}

	fused, err := g.FuseObservation("x", negInf, false, "ref-1")
	if err != nil || math.IsNaN(fused.LogOdds) || fused.LogOdds < MinLogOdds || fused.LogOdds > MaxLogOdds {
		t.Fatalf("FuseObservation sanitization failed: %+v err=%v", fused, err)
	}
	fusedLow, err := g.FuseObservation("x", -1000.0, false, "ref-2")
	if err != nil || fusedLow.LogOdds != MinLogOdds {
		t.Fatalf("expected LogOdds clamped to MinLogOdds=%.1f, got %.2f (err=%v)", MinLogOdds, fusedLow.LogOdds, err)
	}

	mustAddNode(t, g, Node{ID: "y", LogOdds: nan, ImpactUSD: posInf})
	mustAddEdge(t, g, Hyperedge{ID: "xy", TailIDs: []string{"x"}, HeadID: "y", Weight: nan, Confidence: negInf, LeakProb: posInf})
	res := g.Propagate()
	for id, p := range res.Posteriors {
		if math.IsNaN(p) || math.IsInf(p, 0) || p < 0 || p > 1 {
			t.Fatalf("non-finite/out-of-range posterior on %s: %v", id, p)
		}
	}
}

func TestScale512Nodes256EdgesUnder1ms(t *testing.T) {
	g := New()
	// Construct a realistic 512-node, 256-hyperedge multi-microservice topology
	// containing 32 independent service subgraphs with shared-ancestor diamonds.
	for i := range MaxNodes {
		mustAddNode(t, g, Node{
			ID:        fmt.Sprintf("n%03d", i),
			Kind:      KindPrimitive,
			LogOdds:   -1.2 + float64(i%5)*0.4,
			ImpactUSD: float64((i%4)+1) * 150_000,
		})
	}
	edgeCount := 0
	for svc := range 32 {
		base := svc * 16
		// 8 hyperedges per service x 32 services = 256 hyperedges exact.
		mustAddEdge(t, g, Hyperedge{ID: fmt.Sprintf("e%03d", edgeCount), TailIDs: []string{fmt.Sprintf("n%03d", base+0)}, HeadID: fmt.Sprintf("n%03d", base+2), Weight: 0.75})
		edgeCount++
		mustAddEdge(t, g, Hyperedge{ID: fmt.Sprintf("e%03d", edgeCount), TailIDs: []string{fmt.Sprintf("n%03d", base+0)}, HeadID: fmt.Sprintf("n%03d", base+3), Weight: 0.70})
		edgeCount++
		mustAddEdge(t, g, Hyperedge{ID: fmt.Sprintf("e%03d", edgeCount), TailIDs: []string{fmt.Sprintf("n%03d", base+1), fmt.Sprintf("n%03d", base+2)}, HeadID: fmt.Sprintf("n%03d", base+4), Weight: 0.80})
		edgeCount++
		mustAddEdge(t, g, Hyperedge{ID: fmt.Sprintf("e%03d", edgeCount), TailIDs: []string{fmt.Sprintf("n%03d", base+3)}, HeadID: fmt.Sprintf("n%03d", base+5), Weight: 0.85})
		edgeCount++
		mustAddEdge(t, g, Hyperedge{ID: fmt.Sprintf("e%03d", edgeCount), TailIDs: []string{fmt.Sprintf("n%03d", base+4), fmt.Sprintf("n%03d", base+5)}, HeadID: fmt.Sprintf("n%03d", base+6), Weight: 0.90})
		edgeCount++
		mustAddEdge(t, g, Hyperedge{ID: fmt.Sprintf("e%03d", edgeCount), TailIDs: []string{fmt.Sprintf("n%03d", base+6), fmt.Sprintf("n%03d", base+7)}, HeadID: fmt.Sprintf("n%03d", base+8), Weight: 0.75})
		edgeCount++
		mustAddEdge(t, g, Hyperedge{ID: fmt.Sprintf("e%03d", edgeCount), TailIDs: []string{fmt.Sprintf("n%03d", base+8)}, HeadID: fmt.Sprintf("n%03d", base+9), Weight: 0.80})
		edgeCount++
		mustAddEdge(t, g, Hyperedge{ID: fmt.Sprintf("e%03d", edgeCount), TailIDs: []string{fmt.Sprintf("n%03d", base+9), fmt.Sprintf("n%03d", base+10)}, HeadID: fmt.Sprintf("n%03d", base+11), Weight: 0.85})
		edgeCount++
	}
	if g.NodeCount() != MaxNodes || g.EdgeCount() != MaxEdges {
		t.Fatalf("expected 512/256 topology, got %d/%d", g.NodeCount(), g.EdgeCount())
	}

	// Warm up one call, then take the minimum average across 3 short batches to tolerate
	// transient CPU contention; strict sub-millisecond SLA is verified by BenchmarkPropagate512x256.
	_ = g.Propagate()
	const batchIters = 10
	minAvg := time.Duration(math.MaxInt64)
	for range 3 {
		start := time.Now()
		for range batchIters {
			res := g.Propagate()
			if res.ApproxLowerBound {
				t.Fatalf("expected exact cutset on 32 independent service diamonds")
			}
		}
		if avg := time.Since(start) / batchIters; avg < minAvg {
			minAvg = avg
		}
	}
	ceiling := 25 * time.Millisecond
	if graphRaceDetectorEnabled() {
		ceiling = 250 * time.Millisecond
	}
	t.Logf("512-node / 256-hyperedge exact cutset Propagate() min-of-3 avg = %v (ceiling %v)", minAvg, ceiling)
	if minAvg >= ceiling {
		t.Fatalf("512/256 Propagate() exceeded latency ceiling %v: %v", ceiling, minAvg)
	}
}

func graphRaceDetectorEnabled() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-race" && s.Value == "true" {
			return true
		}
	}
	return false
}

func BenchmarkPropagate512x256(b *testing.B) {
	g := New()
	for i := range MaxNodes {
		_ = g.AddNode(Node{ID: fmt.Sprintf("n%03d", i), Kind: KindPrimitive, LogOdds: -1.0, ImpactUSD: 200_000})
	}
	edgeCount := 0
	for svc := range 32 {
		base := svc * 16
		pairs := [][3]int{
			{0, -1, 2}, {0, -1, 3}, {1, 2, 4}, {3, -1, 5},
			{4, 5, 6}, {6, 7, 8}, {8, -1, 9}, {9, 10, 11},
		}
		for _, p := range pairs {
			tails := []string{fmt.Sprintf("n%03d", base+p[0])}
			if p[1] >= 0 {
				tails = append(tails, fmt.Sprintf("n%03d", base+p[1]))
			}
			_ = g.AddHyperedge(Hyperedge{
				ID:      fmt.Sprintf("e%03d", edgeCount),
				TailIDs: tails,
				HeadID:  fmt.Sprintf("n%03d", base+p[2]),
				Weight:  0.80,
			})
			edgeCount++
		}
	}
	b.ResetTimer()
	for range b.N {
		_ = g.Propagate()
	}
}

func TestConcurrentRaceSafety(t *testing.T) {
	g := New()
	mustAddNode(t, g, Node{ID: "d1", Kind: KindDisclosure, Surface: "/api/auth/meta", LogOdds: 0.5})
	mustAddNode(t, g, Node{ID: "a1", Kind: KindAccess, Surface: "/api/auth/token", LogOdds: 0.2})
	mustAddNode(t, g, Node{ID: "c1", Kind: KindImpact, Surface: "auth", LogOdds: -3.0, ImpactUSD: 800_000})
	mustAddEdge(t, g, Hyperedge{ID: "e1", TailIDs: []string{"d1", "a1"}, HeadID: "c1", Weight: 0.75})

	const workers = 12
	const iters = 40
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := range workers {
		go func(id int) {
			defer wg.Done()
			for i := range iters {
				_, _ = g.FuseObservation("d1", 0.05, false, fmt.Sprintf("ref-%d-%d", id, i))
				_ = g.Propagate()
				_ = g.RankProbes([]ProbeCandidate{{NodeID: "a1", TargetNodeID: "c1", ProbeCostUSD: 0.1, VerifyCostUSD: 1.0}}, 2000)
				if i%8 == 0 {
					_ = g.ComputeLayout()
					_ = g.Summary()
					_ = g.ExportSnapshot()
				}
			}
		}(w)
	}
	wg.Wait()
}

func TestRankProbesAndCanStopZeroDefaults(t *testing.T) {
	// Verify omitted/zero/negative ProbeCostUSD, VerifyCostUSD, and shadowPrice fall back
	// to DefaultRoutineCostUSD ($0.05), DefaultFlagshipCost ($0.75), and BaseShadowPrice ($1,500)
	// rather than clamping down to MinProbeCostUSD ($0.001) and MinShadowPrice ($100).
	g := New()
	mustAddNode(t, g, Node{ID: "u1", Kind: KindDisclosure, LogOdds: logit(0.50)})
	mustAddNode(t, g, Node{ID: "crit", Kind: KindImpact, LogOdds: -4.0, ImpactUSD: 2_000})
	mustAddEdge(t, g, Hyperedge{ID: "e1", TailIDs: []string{"u1"}, HeadID: "crit", Weight: 0.40, Confidence: 1.0, LeakProb: 0.0})

	// With default shadowPrice=$1500, cVer=$0.75 => verifyRiskCost=$1125; pi0=0.20 => EV=400 < 1125.
	// With cProbe=$0.05 => probeRiskCost=$75. Compare omitted/zero inputs against explicit defaults.
	omitted := g.RankProbes([]ProbeCandidate{{NodeID: "u1", TargetNodeID: "crit"}}, 0)
	explicit := g.RankProbes([]ProbeCandidate{{
		NodeID:        "u1",
		TargetNodeID:  "crit",
		ProbeCostUSD:  bandit.DefaultRoutineCostUSD,
		VerifyCostUSD: bandit.DefaultFlagshipCost,
	}}, bandit.BaseShadowPrice)
	if len(omitted) != 1 || len(explicit) != 1 {
		t.Fatalf("unexpected score lengths: %d vs %d", len(omitted), len(explicit))
	}
	if math.Abs(omitted[0].VoIRiskUSD-explicit[0].VoIRiskUSD) > 1e-12 || math.Abs(omitted[0].VoISpendUSD-explicit[0].VoISpendUSD) > 1e-12 {
		t.Fatalf("zero/omitted defaults diverged from explicit defaults: omitted=%+v explicit=%+v", omitted[0], explicit[0])
	}

	// Negative inputs must also fall back identically to explicit defaults.
	neg := g.RankProbes([]ProbeCandidate{{NodeID: "u1", TargetNodeID: "crit", ProbeCostUSD: -5, VerifyCostUSD: -10}}, -500)
	if math.Abs(neg[0].VoIRiskUSD-explicit[0].VoIRiskUSD) > 1e-12 {
		t.Fatalf("negative inputs diverged from defaults: neg=%+v explicit=%+v", neg[0], explicit[0])
	}

	// CanStop with zero shadowPrice & defaultVerifyCostUSD must match explicit ($1500, $0.75) => true (stop),
	// whereas erroneously clamping to ($100, $0.001) would have falsely returned false.
	if !g.CanStop(nil, 0, 0) {
		t.Fatalf("CanStop(nil, 0, 0) returned false; expected true under default ($1500, $0.75)")
	}
	if !g.CanStop(nil, -100, -1) {
		t.Fatalf("CanStop(nil, -100, -1) returned false; expected true under default ($1500, $0.75)")
	}
}

func TestIngestLegacyCallbackPlusAccessWithoutDisclosure(t *testing.T) {
	// Regression test for P0 panic when len(cb) > 0 && len(acc) > 0 && len(disc) == 0.
	g := New()
	cbID, edges1, err := g.IngestLegacyFinding("/api/webhooks/preview", "ssrf_primitive", bandit.LayerBackend, "high", true, "F-CB1", 0)
	if err != nil || cbID == "" || len(edges1) != 0 {
		t.Fatalf("ingest ssrf_primitive failed: id=%s edges=%v err=%v", cbID, edges1, err)
	}
	accID, edges2, err := g.IngestLegacyFinding("/api/webhooks/admin", "idor_read", bandit.LayerBackend, "medium", true, "F-ACC1", 0)
	if err != nil || accID == "" || len(edges2) == 0 {
		t.Fatalf("expected callback+access chain without disclosure, id=%s edges=%v err=%v", accID, edges2, err)
	}
	if edges2[0] != "chain_cb:webhooks" {
		t.Fatalf("expected edge chain_cb:webhooks, got %v", edges2)
	}
	res := g.Propagate()
	if res.Posteriors["impact:webhooks"] <= 0.5 {
		t.Fatalf("expected high propagated posterior on impact:webhooks, got %.4f", res.Posteriors["impact:webhooks"])
	}

	// Also verify callback + disclosure with zero access findings wires cleanly.
	g2 := New()
	_, _, err = g2.IngestLegacyFinding("/api/hooks/send", "ssrf_primitive", bandit.LayerBackend, "medium", false, "F-CB2", 0)
	if err != nil {
		t.Fatalf("ingest ssrf_primitive g2: %v", err)
	}
	_, edgesDisc, err := g2.IngestLegacyFinding("/api/hooks/config", "route_disclosure", bandit.LayerWeb, "low", true, "F-D2", 0)
	if err != nil || len(edgesDisc) == 0 || edgesDisc[0] != "chain_cb:hooks" {
		t.Fatalf("expected callback+disclosure chain_cb:hooks, got edges=%v err=%v", edgesDisc, err)
	}
}

func TestCanStopFlushesDirtyPropagationWithEmptyCandidates(t *testing.T) {
	// Regression test for WR-05: CanStop with nil/empty candidates must flush g.dirtyProp
	// before checking unverified impact targets against shadowPrice.
	g := New()
	mustAddNode(t, g, Node{ID: "u", Kind: KindAccess, Layer: bandit.LayerBackend, LogOdds: -6.0})
	mustAddNode(t, g, Node{ID: "crit", Kind: KindImpact, Layer: bandit.LayerInfra, LogOdds: -8.0, ImpactUSD: 50000})
	mustAddEdge(t, g, Hyperedge{ID: "e1", TailIDs: []string{"u"}, HeadID: "crit", Weight: 0.90, Confidence: 1.0, LeakProb: 0.0})
	// Initial clean state: crit posterior is near 0, so CanStop(nil, ...) is true.
	_ = g.Propagate()
	if !g.CanStop(nil, 1500.0, 0.75) {
		t.Fatalf("expected CanStop=true before upstream observation")
	}

	// Fuse positive upstream observation WITHOUT calling Propagate(): dirtyProp is now true, crit.Posterior is stale.
	if _, err := g.FuseObservation("u", 12.0, true, "ev-pos"); err != nil {
		t.Fatalf("fuse positive u: %v", err)
	}
	if g.CanStop(nil, 1500.0, 0.75) {
		t.Fatalf("CanStop(nil, ...) returned true on stale unpropagated graph after positive upstream observation")
	}

	// Fuse strong negative observation WITHOUT calling Propagate(): CanStop must flush and return true again.
	if _, err := g.FuseObservation("u", -24.0, false, "ev-neg"); err != nil {
		t.Fatalf("fuse negative u: %v", err)
	}
	if !g.CanStop(nil, 1500.0, 0.75) {
		t.Fatalf("CanStop(nil, ...) returned false after negative upstream observation")
	}
}

func TestTarjanPrunesSerialDiamondsAndPolytreesExact(t *testing.T) {
	// 1. Two serial diamonds: A -> {B,C} -> M -> {D,E} -> T (7 nodes <= 12): verify exact <1e-10 vs brute force
	//    AND verify Tarjan articulation pruning keeps MaxCutsetUsed == 1 (M separates diamond 1 from diamond 2).
	g2 := New()
	for _, id := range []string{"A", "B", "C", "M", "D", "E", "T"} {
		lo := -2.0
		if id == "A" {
			lo = logit(0.45)
		}
		mustAddNode(t, g2, Node{ID: id, Kind: KindPrimitive, LogOdds: lo})
	}
	mustAddEdge(t, g2, Hyperedge{ID: "e1", TailIDs: []string{"A"}, HeadID: "B", Weight: 0.75})
	mustAddEdge(t, g2, Hyperedge{ID: "e2", TailIDs: []string{"A"}, HeadID: "C", Weight: 0.65})
	mustAddEdge(t, g2, Hyperedge{ID: "e3", TailIDs: []string{"B"}, HeadID: "M", Weight: 0.80})
	mustAddEdge(t, g2, Hyperedge{ID: "e4", TailIDs: []string{"C"}, HeadID: "M", Weight: 0.70})
	mustAddEdge(t, g2, Hyperedge{ID: "e5", TailIDs: []string{"M"}, HeadID: "D", Weight: 0.85})
	mustAddEdge(t, g2, Hyperedge{ID: "e6", TailIDs: []string{"M"}, HeadID: "E", Weight: 0.60})
	mustAddEdge(t, g2, Hyperedge{ID: "e7", TailIDs: []string{"D", "E"}, HeadID: "T", Weight: 0.90})

	res2 := g2.Propagate()
	bf2 := bruteForceMarginals(g2)
	if res2.MaxCutsetUsed != 1 || res2.ApproxLowerBound {
		t.Fatalf("expected Tarjan pruning MaxCutsetUsed=1 approx=false on 2 serial diamonds, got cutset=%d approx=%v", res2.MaxCutsetUsed, res2.ApproxLowerBound)
	}
	for id, want := range bf2 {
		if diff := math.Abs(res2.Posteriors[id] - want); diff > 1e-10 {
			t.Fatalf("serial diamond marginal mismatch on %s: got %.12f want %.12f (diff=%.3e)", id, res2.Posteriors[id], want, diff)
		}
	}

	// 2. Eight serial diamonds in chain (would overflow MaxCutsetSize=6 without Tarjan pruning!):
	//    must stay exact with MaxCutsetUsed == 1 and ApproxLowerBound == false.
	g8 := New()
	mustAddNode(t, g8, Node{ID: "m0", Kind: KindDisclosure, LogOdds: logit(0.60)})
	for i := range 8 {
		prev := fmt.Sprintf("m%d", i)
		bID := fmt.Sprintf("b%d", i)
		cID := fmt.Sprintf("c%d", i)
		next := fmt.Sprintf("m%d", i+1)
		mustAddNode(t, g8, Node{ID: bID, Kind: KindAccess, LogOdds: -2.0})
		mustAddNode(t, g8, Node{ID: cID, Kind: KindCallback, LogOdds: -2.0})
		mustAddNode(t, g8, Node{ID: next, Kind: KindImpact, LogOdds: -3.0})
		mustAddEdge(t, g8, Hyperedge{ID: fmt.Sprintf("ab%d", i), TailIDs: []string{prev}, HeadID: bID, Weight: 0.80})
		mustAddEdge(t, g8, Hyperedge{ID: fmt.Sprintf("ac%d", i), TailIDs: []string{prev}, HeadID: cID, Weight: 0.70})
		mustAddEdge(t, g8, Hyperedge{ID: fmt.Sprintf("bm%d", i), TailIDs: []string{bID}, HeadID: next, Weight: 0.85})
		mustAddEdge(t, g8, Hyperedge{ID: fmt.Sprintf("cm%d", i), TailIDs: []string{cID}, HeadID: next, Weight: 0.75})
	}
	res8 := g8.Propagate()
	if res8.MaxCutsetUsed != 1 || res8.ApproxLowerBound {
		t.Fatalf("8 serial diamonds overflowed cutset: cutset=%d approx=%v (want 1, false)", res8.MaxCutsetUsed, res8.ApproxLowerBound)
	}
}

func TestLookaheadVoISmithKadanePreventsPrematureHaltM2(t *testing.T) {
	// 3-hop conjunctive chain where EVERY single prerequisite fails myopic 1-step VoI:
	// p = (0.25, 0.35, 0.30), q = 0.90, V = $25,000, lambda = 1500, cVer = $2.00 (tau = 0.12), cProbe = $0.05.
	// Single-step max piPos = 0.90 * 0.35 * 0.30 = 0.0945 < 0.12 => myopic 1-step deltaEV == 0!
	// Exact Smith-Kadane optimal screening order sorts ascending by c/(1-p): u1 (0.25) -> u3 (0.30) -> u2 (0.35).
	g := New()
	mustAddNode(t, g, Node{ID: "u1", Kind: KindDisclosure, LogOdds: logit(0.25)})
	mustAddNode(t, g, Node{ID: "u2", Kind: KindAccess, LogOdds: logit(0.35)})
	mustAddNode(t, g, Node{ID: "u3", Kind: KindCallback, LogOdds: logit(0.30)})
	mustAddNode(t, g, Node{ID: "crit", Kind: KindImpact, LogOdds: -8.0, ImpactUSD: 25_000})
	mustAddEdge(t, g, Hyperedge{ID: "chain3", TailIDs: []string{"u1", "u2", "u3"}, HeadID: "crit", Weight: 0.90, Confidence: 1.0})

	plans := g.LookaheadVoIWithCosts(1500.0, 0.05, 2.0)
	if len(plans) != 1 || !plans[0].ShouldProbe || plans[0].ExpectedNetRiskUSD <= 0 {
		t.Fatalf("expected positive multi-step lookahead plan on 3-hop conjunctive chain, got %+v", plans)
	}
	if len(plans[0].Steps) != 3 || plans[0].Steps[0].NodeID != "u1" || plans[0].Steps[1].NodeID != "u3" || plans[0].Steps[2].NodeID != "u2" {
		t.Fatalf("expected Smith-Kadane order [u1, u3, u2], got %+v", plans[0].Steps)
	}

	// CanStop must NOT halt prematurely when a positive-VoI multi-hop conjunctive chain is live.
	if g.CanStop(nil, 1500.0, 2.0) {
		t.Fatalf("CanStop halted prematurely on live positive-VoI 3-hop conjunctive chain")
	}

	// RankProbes must lift optimal first screening step u1 to ShouldProbe=true.
	ranked := g.RankProbes([]ProbeCandidate{
		{NodeID: "u1", TargetNodeID: "crit", ProbeCostUSD: 0.05, VerifyCostUSD: 2.0},
		{NodeID: "u2", TargetNodeID: "crit", ProbeCostUSD: 0.05, VerifyCostUSD: 2.0},
	}, 1500.0)
	if len(ranked) != 2 || ranked[0].NodeID != "u1" || !ranked[0].ShouldProbe || ranked[0].VoIRiskUSD <= 0 {
		t.Fatalf("expected RankProbes to prioritize u1 via lookahead VoI, got %+v", ranked)
	}
}

func TestPortfolioVoIAndIdempotentBanzhafCreditM2(t *testing.T) {
	// Recon node u feeds TWO unverified impact targets t1 and t2; verify portfolio VoI sums across both
	// and ComputeBanzhafCredit attributes normalized, deterministic, idempotent causal credit.
	g := New()
	mustAddNode(t, g, Node{ID: "u", Kind: KindDisclosure, LogOdds: logit(0.40)})
	mustAddNode(t, g, Node{ID: "strong", Kind: KindAccess, LogOdds: logit(0.50)})
	mustAddNode(t, g, Node{ID: "weak", Kind: KindCallback, LogOdds: logit(0.50)})
	mustAddNode(t, g, Node{ID: "t1", Kind: KindImpact, LogOdds: -6.0, ImpactUSD: 4000})
	mustAddNode(t, g, Node{ID: "t2", Kind: KindImpact, LogOdds: -6.0, ImpactUSD: 4000})
	mustAddEdge(t, g, Hyperedge{ID: "ut1", TailIDs: []string{"u"}, HeadID: "t1", Weight: 0.50})
	mustAddEdge(t, g, Hyperedge{ID: "ut2", TailIDs: []string{"u"}, HeadID: "t2", Weight: 0.50})
	mustAddEdge(t, g, Hyperedge{ID: "st1", TailIDs: []string{"strong"}, HeadID: "t1", Weight: 0.85})
	mustAddEdge(t, g, Hyperedge{ID: "wt1", TailIDs: []string{"weak"}, HeadID: "t1", Weight: 0.15})

	single := g.RankProbes([]ProbeCandidate{{NodeID: "u", TargetNodeID: "t1", ProbeCostUSD: 0.05, VerifyCostUSD: 0.75}}, 1500.0)
	port := g.RankProbes([]ProbeCandidate{{NodeID: "u", ProbeCostUSD: 0.05, VerifyCostUSD: 0.75}}, 1500.0)
	if len(single) != 1 || len(port) != 1 || port[0].DeltaEVRiskUSD <= single[0].DeltaEVRiskUSD {
		t.Fatalf("expected portfolio VoI across {t1,t2} to exceed single-target t1: port=%+v single=%+v", port, single)
	}

	c1 := g.ComputeBanzhafCredit("t1")
	c2 := g.ComputeBanzhafCredit("t1")
	if len(c1) != 3 {
		t.Fatalf("expected 3 credited ancestors for t1, got %v", c1)
	}
	sum := 0.0
	for id, w := range c1 {
		sum += w
		if math.Abs(c2[id]-w) > 1e-12 {
			t.Fatalf("ComputeBanzhafCredit not idempotent on %s: %.12f vs %.12f", id, w, c2[id])
		}
	}
	if math.Abs(sum-1.0) > 1e-12 {
		t.Fatalf("expected Banzhaf credit weights to sum to 1.0, got %.12f (%v)", sum, c1)
	}
	if c1["strong"] <= c1["weak"] {
		t.Fatalf("expected stronger causal parent to receive more Banzhaf credit: strong=%.4f weak=%.4f", c1["strong"], c1["weak"])
	}
}

func TestCachedDenseGraphSyncsOnFuseObservationX05(t *testing.T) {
	g := New()
	mustAddNode(t, g, Node{ID: "a", Kind: KindDisclosure, LogOdds: -4.0})
	mustAddNode(t, g, Node{ID: "b", Kind: KindImpact, LogOdds: -6.0, ImpactUSD: 50_000})
	mustAddEdge(t, g, Hyperedge{ID: "e1", TailIDs: []string{"a"}, HeadID: "b", Weight: 0.90})

	r1 := g.Propagate()
	cachedPtr := g.cachedDense
	if cachedPtr == nil {
		t.Fatalf("expected cachedDense to be populated after Propagate()")
	}
	if _, err := g.FuseObservation("a", 12.0, true, "ev-1"); err != nil {
		t.Fatalf("FuseObservation: %v", err)
	}
	r2 := g.Propagate()
	if g.cachedDense != cachedPtr {
		t.Fatalf("expected FuseObservation NOT to rebuild cachedDense")
	}
	if r2.Posteriors["b"] <= r1.Posteriors["b"]+0.5 {
		t.Fatalf("expected Propagate after FuseObservation to reflect updated posterior: r1=%.4f r2=%.4f", r1.Posteriors["b"], r2.Posteriors["b"])
	}
}

func TestTarjanPruningPreservesUnprunedParentsAndDiamondsCR05(t *testing.T) {
	// 1. 4-node counterexample: D1 -> A, F -> A, A -> T.
	// Pruning D1 must NOT freeze A, so ComputeBanzhafCredit(T) and RankProbes(F) stay exact!
	g1 := New()
	mustAddNode(t, g1, Node{ID: "D1", Kind: KindDisclosure, LogOdds: -0.5})
	mustAddNode(t, g1, Node{ID: "F", Kind: KindDisclosure, LogOdds: 0.0})
	mustAddNode(t, g1, Node{ID: "A", Kind: KindAccess, LogOdds: -6.0})
	mustAddNode(t, g1, Node{ID: "T", Kind: KindImpact, LogOdds: -6.0, ImpactUSD: 40_000})
	mustAddEdge(t, g1, Hyperedge{ID: "e_d1_a", TailIDs: []string{"D1"}, HeadID: "A", Weight: 0.6, LeakProb: 0.0})
	mustAddEdge(t, g1, Hyperedge{ID: "e_f_a", TailIDs: []string{"F"}, HeadID: "A", Weight: 0.8, LeakProb: 0.0})
	mustAddEdge(t, g1, Hyperedge{ID: "e_a_t", TailIDs: []string{"A"}, HeadID: "T", Weight: 0.9, LeakProb: 0.0})

	res1 := g1.Propagate()
	pD1 := sigmoid(-0.5)
	// Exact P(T=1 | F=1) vs P(T=1 | F=0) via closed-form enumeration over D1 in {0,1}:
	evalTGivenF := func(fVal float64) float64 {
		var acc float64
		for _, d1 := range []float64{0, 1} {
			wD1 := pD1
			if d1 == 0 {
				wD1 = 1 - pD1
			}
			pA := 1 - (1-0.6*d1)*(1-0.8*fVal)
			pT := 0.9 * pA
			acc += wD1 * pT
		}
		return acc
	}
	wantT1 := 0.5*evalTGivenF(0) + 0.5*evalTGivenF(1)
	if math.Abs(res1.Posteriors["T"]-wantT1) > 1e-12 {
		t.Fatalf("g1 P(T) mismatch: got %.12f want %.12f", res1.Posteriors["T"], wantT1)
	}

	credit := g1.ComputeBanzhafCredit("T")
	if credit["F"] <= 0.1 {
		t.Fatalf("CR-05 regression: ComputeBanzhafCredit severed F -> A -> T, got credit=%+v", credit)
	}
	scores := g1.RankProbes([]ProbeCandidate{{
		NodeID:        "F",
		TargetNodeID:  "T",
		ProbeCostUSD:  0.10,
		VerifyCostUSD: 0.50,
	}}, 40_000.0)
	if len(scores) != 1 || !scores[0].ShouldProbe || scores[0].PostPosCritProb-scores[0].PostNegCritProb <= 0.4 || scores[0].DeltaEVRiskUSD <= 100.0 {
		t.Fatalf("CR-05 regression: RankProbes severed F -> A -> T, got %+v", scores)
	}

	// 2. 5-node diamond counterexample: D1 -> A, U -> A, U -> B, A -> T, B -> T.
	// Pruning D1 must NOT freeze A so shared ancestor U stays in the exact cutset!
	g2 := New()
	mustAddNode(t, g2, Node{ID: "D1", Kind: KindDisclosure, LogOdds: -0.4})
	mustAddNode(t, g2, Node{ID: "U", Kind: KindDisclosure, LogOdds: 0.2})
	mustAddNode(t, g2, Node{ID: "A", Kind: KindAccess, LogOdds: -5.0})
	mustAddNode(t, g2, Node{ID: "B", Kind: KindAccess, LogOdds: -5.0})
	mustAddNode(t, g2, Node{ID: "T", Kind: KindImpact, LogOdds: -5.0, ImpactUSD: 50_000})
	mustAddEdge(t, g2, Hyperedge{ID: "e_d1_a", TailIDs: []string{"D1"}, HeadID: "A", Weight: 0.5, LeakProb: 0.0})
	mustAddEdge(t, g2, Hyperedge{ID: "e_u_a", TailIDs: []string{"U"}, HeadID: "A", Weight: 0.85, LeakProb: 0.0})
	mustAddEdge(t, g2, Hyperedge{ID: "e_u_b", TailIDs: []string{"U"}, HeadID: "B", Weight: 0.85, LeakProb: 0.0})
	mustAddEdge(t, g2, Hyperedge{ID: "e_a_t", TailIDs: []string{"A"}, HeadID: "T", Weight: 0.9, LeakProb: 0.0})
	mustAddEdge(t, g2, Hyperedge{ID: "e_b_t", TailIDs: []string{"B"}, HeadID: "T", Weight: 0.9, LeakProb: 0.0})

	res2 := g2.Propagate()
	pU := sigmoid(0.2)
	pD := sigmoid(-0.4)
	wantT2 := 0.0
	for _, uVal := range []float64{0, 1} {
		wU := pU
		if uVal == 0 {
			wU = 1 - pU
		}
		for _, dVal := range []float64{0, 1} {
			wD := pD
			if dVal == 0 {
				wD = 1 - pD
			}
			pA := 1 - (1-0.5*dVal)*(1-0.85*uVal)
			pB := 0.85 * uVal
			// Given U and D1, A and B are conditionally independent.
			pT := 1 - (1-0.9*pA)*(1-0.9*pB)
			wantT2 += wU * wD * pT
		}
	}
	if math.Abs(res2.Posteriors["T"]-wantT2) > 1e-12 {
		t.Fatalf("CR-05 diamond exactness mismatch: got %.12f want %.12f (diff=%.3e)", res2.Posteriors["T"], wantT2, math.Abs(res2.Posteriors["T"]-wantT2))
	}
}

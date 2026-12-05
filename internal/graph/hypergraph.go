// Package graph implements a bounded Bayesian Causal Kill-Chain Hypergraph
// with exact cycle-cutset conditioning, Harris-FKG Noisy-OR propagation,
// closed-form Value-of-Information (VoI) probe ranking, and Sugiyama-lite layout.
package graph

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
)

// Structural bounds and numerical clamps preventing unbounded growth or divergence.
const (
	MaxNodes          = 512
	MaxEdges          = 256
	MaxHops           = 5
	MaxCutsetSize     = 6
	MaxEvidenceRefs   = 32
	MaxTailNodes      = 8
	MinLogOdds        = -12.0
	MaxLogOdds        = 12.0
	DefaultLeakProb   = 0.005
	DefaultWeight     = 0.80
	DefaultConfidence = 1.0
	MaxImpactUSD      = 100_000_000.0
)

// Canonical node kinds across discovery, boundary, primitive, and asset layers.
const (
	KindRoute      = "route"
	KindBoundary   = "boundary"
	KindPrimitive  = "primitive"
	KindAsset      = "asset"
	KindDisclosure = "disclosure"
	KindAccess     = "access"
	KindCallback   = "callback"
	KindMutation   = "mutation"
	KindImpact     = "impact"
)

// Sentinel errors returned on structural or validation failures.
var (
	ErrCycleDetected    = errors.New("hyperedge introduces a cycle or self-loop")
	ErrCapacityExceeded = errors.New("hypergraph capacity exceeded")
	ErrNodeNotFound     = errors.New("hypergraph node not found")
	ErrInvalidHyperedge = errors.New("invalid hyperedge definition")
	ErrInvalidNode      = errors.New("invalid hypergraph node")
	ErrInvalidSnapshot  = errors.New("invalid hypergraph snapshot")
)

var (
	legacyKindMap = map[string]string{
		"config_exposure": KindDisclosure, "route_disclosure": KindDisclosure,
		"token_leak": KindDisclosure, "cors_misconfig": KindDisclosure, KindDisclosure: KindDisclosure,
		"idor_read": KindAccess, "auth_weakness": KindAccess, "session_weakness": KindAccess, KindAccess: KindAccess,
		"ssrf_primitive": KindCallback, "webhook_callback": KindCallback, "open_redirect": KindCallback, KindCallback: KindCallback,
		"state_mutation": KindMutation, "business_logic": KindMutation, KindMutation: KindMutation,
	}
	validLayerMap = map[string]string{
		bandit.LayerWeb: bandit.LayerWeb, bandit.LayerBackend: bandit.LayerBackend,
		bandit.LayerInfra: bandit.LayerInfra, bandit.LayerSupplyAccess: bandit.LayerSupplyAccess,
	}
	sevLogOddsMap = map[string]float64{"critical": 2.2, "high": 1.6, "medium": 0.85, "low": 0.0}
	sevTierMap    = map[string]string{"critical": bandit.TierCritical, "high": bandit.TierCritical, "low": bandit.TierLow, "info": bandit.TierLow}
)

// Node represents a security capability, route, trust boundary, or impact asset in the causal hypergraph.
type Node struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	Surface      string   `json:"surface"`
	Label        string   `json:"label"`
	LogOdds      float64  `json:"log_odds"`
	Posterior    float64  `json:"posterior"`
	ImpactUSD    float64  `json:"impact_usd"`
	ImpactDepth  int      `json:"impact_depth"`
	AssetTier    string   `json:"asset_tier"`
	Layer        string   `json:"layer"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
	Observed     bool     `json:"observed"`
	LayerIdx     int      `json:"layer_idx"`
	OrderIdx     int      `json:"order_idx"`
	X            float64  `json:"x"`
	Y            float64  `json:"y"`
}

// Hyperedge represents a conjunctive (AND-gate) causal exploit mechanism from TailIDs to HeadID.
type Hyperedge struct {
	ID         string   `json:"id"`
	TailIDs    []string `json:"tail_ids"`
	HeadID     string   `json:"head_id"`
	EdgeType   string   `json:"edge_type"`
	Weight     float64  `json:"weight"`
	Confidence float64  `json:"confidence"`
	LeakProb   float64  `json:"leak_prob"`
}

// LineagePath describes one directed multi-hop kill-chain path terminating at a target node.
type LineagePath struct {
	NodeIDs           []string `json:"node_ids"`
	EdgeIDs           []string `json:"edge_ids"`
	Hops              int      `json:"hops"`
	PathProb          float64  `json:"path_prob"`
	ExpectedImpactUSD float64  `json:"expected_impact_usd"`
}

// ChainSummary ranks a high-impact terminal node and its strongest lineage for operator telemetry.
type ChainSummary struct {
	TargetNodeID      string   `json:"target_node_id"`
	Label             string   `json:"label"`
	Posterior         float64  `json:"posterior"`
	ImpactUSD         float64  `json:"impact_usd"`
	ExpectedImpactUSD float64  `json:"expected_impact_usd"`
	BestPathNodeIDs   []string `json:"best_path_node_ids,omitempty"`
	Hops              int      `json:"hops"`
}

// Summary captures aggregate kill-chain risk and propagation fidelity across the hypergraph.
type Summary struct {
	NodeCount            int            `json:"node_count"`
	EdgeCount            int            `json:"edge_count"`
	MaxExpectedImpactUSD float64        `json:"max_expected_impact_usd"`
	TopChains            []ChainSummary `json:"top_chains,omitempty"`
	ApproxLowerBound     bool           `json:"approx_lower_bound"`
}

// Snapshot stores the full serializable hypergraph topology and Bayesian beliefs for persistence.
type Snapshot struct {
	Nodes []Node      `json:"nodes"`
	Edges []Hyperedge `json:"edges"`
}

// Hypergraph manages a thread-safe, acyclic, bounded Bayesian causal kill-chain graph.
type Hypergraph struct {
	mu           sync.RWMutex
	nodes        map[string]*Node
	edges        map[string]*Hyperedge
	inEdgeIDs    map[string][]string
	outEdgeIDs   map[string][]string
	dirtyProp    bool
	dirtyLayout  bool
	dirtyDense   bool
	cachedDense  *denseGraph
	lastPropRes  PropagationResult
	edgeSeqCount int
}

// New constructs an empty thread-safe Bayesian Causal Kill-Chain Hypergraph.
func New() *Hypergraph {
	return &Hypergraph{
		nodes: make(map[string]*Node), edges: make(map[string]*Hyperedge),
		inEdgeIDs: make(map[string][]string), outEdgeIDs: make(map[string][]string),
		dirtyProp: true, dirtyLayout: true, dirtyDense: true,
	}
}

// AddNode inserts or updates a node while enforcing capacity and clamping all numeric attributes.
func (g *Hypergraph) AddNode(n Node) error {
	cleanID := sanitizeText(n.ID, 128)
	if cleanID == "" {
		return ErrInvalidNode
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	existing, exists := g.nodes[cleanID]
	if !exists && len(g.nodes) >= MaxNodes {
		return ErrCapacityExceeded
	}
	sanitized := sanitizeNode(n, cleanID)
	if exists {
		if len(sanitized.EvidenceRefs) == 0 && len(existing.EvidenceRefs) > 0 {
			sanitized.EvidenceRefs = slices.Clone(existing.EvidenceRefs)
		}
		sanitized.LayerIdx, sanitized.OrderIdx = existing.LayerIdx, existing.OrderIdx
		sanitized.X, sanitized.Y = existing.X, existing.Y
	}
	g.nodes[cleanID] = &sanitized
	g.dirtyProp, g.dirtyLayout, g.dirtyDense = true, true, true
	return nil
}

// GetNode returns a deep copy of a node by identifier.
func (g *Hypergraph) GetNode(id string) (Node, bool) {
	cleanID := sanitizeText(id, 128)
	g.mu.RLock()
	defer g.mu.RUnlock()
	n, ok := g.nodes[cleanID]
	if !ok {
		return Node{}, false
	}
	return cloneNode(*n), true
}

// NodeCount returns the current number of nodes in the hypergraph.
func (g *Hypergraph) NodeCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.nodes)
}

// EdgeCount returns the current number of hyperedges in the hypergraph.
func (g *Hypergraph) EdgeCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.edges)
}

// AddHyperedge validates acyclicity, rejects self-loops and cycles, and inserts a conjunctive hyperedge.
func (g *Hypergraph) AddHyperedge(e Hyperedge) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.addHyperedgeLocked(e)
}

func (g *Hypergraph) addHyperedgeLocked(e Hyperedge) error {
	headID := sanitizeText(e.HeadID, 128)
	if headID == "" || len(e.TailIDs) == 0 {
		return ErrInvalidHyperedge
	}
	if _, ok := g.nodes[headID]; !ok {
		return ErrNodeNotFound
	}

	tails := make([]string, 0, min(len(e.TailIDs), MaxTailNodes))
	for _, raw := range e.TailIDs {
		tid := sanitizeText(raw, 128)
		if tid == "" {
			return ErrInvalidHyperedge
		}
		if tid == headID {
			return ErrCycleDetected
		}
		if _, ok := g.nodes[tid]; !ok {
			return ErrNodeNotFound
		}
		if !slices.Contains(tails, tid) {
			tails = append(tails, tid)
			if len(tails) >= MaxTailNodes {
				break
			}
		}
	}
	if len(tails) == 0 {
		return ErrInvalidHyperedge
	}
	sort.Strings(tails)

	edgeID := sanitizeText(e.ID, 128)
	if edgeID == "" {
		g.edgeSeqCount++
		edgeID = fmt.Sprintf("he-%04d", g.edgeSeqCount)
	}
	_, replacing := g.edges[edgeID]
	if !replacing && len(g.edges) >= MaxEdges {
		return ErrCapacityExceeded
	}
	if g.reachesAnyLocked(headID, tails, edgeID) {
		return ErrCycleDetected
	}
	if replacing {
		old := g.edges[edgeID]
		g.inEdgeIDs[old.HeadID] = slices.DeleteFunc(g.inEdgeIDs[old.HeadID], func(s string) bool { return s == edgeID })
		for _, tid := range old.TailIDs {
			g.outEdgeIDs[tid] = slices.DeleteFunc(g.outEdgeIDs[tid], func(s string) bool { return s == edgeID })
		}
		delete(g.edges, edgeID)
	}

	edgeType := sanitizeText(e.EdgeType, 64)
	if edgeType == "" {
		edgeType = "causal_chain"
	}
	g.edges[edgeID] = &Hyperedge{
		ID: edgeID, TailIDs: tails, HeadID: headID, EdgeType: edgeType,
		Weight:     sanitizeEdgeProb(e.Weight, DefaultWeight),
		Confidence: sanitizeEdgeProb(e.Confidence, DefaultConfidence),
		LeakProb:   clampRange(sanitizeFiniteNum(e.LeakProb, 0.0), 0.0, 0.95),
	}
	g.inEdgeIDs[headID] = append(g.inEdgeIDs[headID], edgeID)
	sort.Strings(g.inEdgeIDs[headID])
	for _, tid := range tails {
		g.outEdgeIDs[tid] = append(g.outEdgeIDs[tid], edgeID)
		sort.Strings(g.outEdgeIDs[tid])
	}
	g.dirtyProp, g.dirtyLayout, g.dirtyDense = true, true, true
	return nil
}

func (g *Hypergraph) reachesAnyLocked(start string, targets []string, ignoreEdgeID string) bool {
	visited := map[string]struct{}{start: {}}
	stack := []string{start}
	for len(stack) > 0 {
		curr := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, eid := range g.outEdgeIDs[curr] {
			if eid == ignoreEdgeID || g.edges[eid] == nil {
				continue
			}
			next := g.edges[eid].HeadID
			if slices.Contains(targets, next) {
				return true
			}
			if _, seen := visited[next]; !seen {
				visited[next] = struct{}{}
				stack = append(stack, next)
			}
		}
	}
	return false
}

// FuseObservation updates a node's Bayesian log-odds clamped strictly to [-12, +12] and attaches evidence.
func (g *Hypergraph) FuseObservation(nodeID string, deltaLogOdds float64, confirmed bool, evidenceRef string) (Node, error) {
	cleanID := sanitizeText(nodeID, 128)
	g.mu.Lock()
	defer g.mu.Unlock()

	n, ok := g.nodes[cleanID]
	if !ok {
		return Node{}, ErrNodeNotFound
	}
	switch {
	case math.IsNaN(deltaLogOdds):
		if confirmed {
			n.LogOdds = MaxLogOdds
		}
	case math.IsInf(deltaLogOdds, 1), confirmed && deltaLogOdds == 0:
		n.LogOdds = MaxLogOdds
	case math.IsInf(deltaLogOdds, -1):
		n.LogOdds = MinLogOdds
	default:
		n.LogOdds = clampRange(n.LogOdds+deltaLogOdds, MinLogOdds, MaxLogOdds)
	}
	n.Observed = true
	n.Posterior = sigmoid(n.LogOdds)
	appendUniqueRef(&n.EvidenceRefs, evidenceRef)
	if g.cachedDense != nil && !g.dirtyDense {
		if idx, exists := g.cachedDense.idxByID[cleanID]; exists {
			g.cachedDense.logOdds[idx] = n.LogOdds
			g.cachedDense.pInt[idx] = n.Posterior
			g.cachedDense.observed[idx] = true
		}
	}
	g.dirtyProp = true
	return cloneNode(*n), nil
}

// IngestLegacyFinding maps a v2.9.0 finding signal into nodes and conjunctive kill-chain hyperedges,
// enabling Wave 2B to delete internal/hive/chains.go with full multi-hop synthesis parity.
func (g *Hypergraph) IngestLegacyFinding(surface, kind, layer, severity string, confirmed bool, evidenceRef string, impactUSD float64) (nodeID string, addedEdges []string, err error) {
	cleanSurface := sanitizeText(surface, 160)
	cleanKind := orDefault(strings.ToLower(strings.TrimSpace(kind)), KindPrimitive)
	cleanLayer, sev := normalizeLayerStr(layer), strings.ToLower(strings.TrimSpace(severity))
	svcKey := extractServiceKey(cleanSurface)
	roleClass := orDefault(legacyKindMap[cleanKind], KindPrimitive)
	nodeID = sanitizeText(fmt.Sprintf("%s:%s:%s", roleClass, svcKey, cleanKind), 128)
	if nodeID == "" {
		return "", nil, ErrInvalidNode
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if existing, exists := g.nodes[nodeID]; !exists {
		if len(g.nodes) >= MaxNodes {
			return "", nil, ErrCapacityExceeded
		}
		tier := orDefault(sevTierMap[sev], bandit.TierMed)
		imp := clampRange(sanitizeFiniteNum(impactUSD, 0), 0, MaxImpactUSD)
		if imp == 0 {
			imp = bandit.CalibratedRewardUSD(bandit.ArmKey{Layer: cleanLayer, Method: bandit.MethodConfigEnum, AssetTier: tier}, 1)
		}
		lo, ok := sevLogOddsMap[sev]
		if !ok {
			lo = -1.0
		}
		if confirmed {
			lo = MaxLogOdds
		}
		n := sanitizeNode(Node{
			ID: nodeID, Kind: roleClass, Surface: cleanSurface, Label: fmt.Sprintf("%s on %s", cleanKind, orDefault(cleanSurface, svcKey)),
			LogOdds: lo, ImpactUSD: imp, AssetTier: tier, Layer: cleanLayer, Observed: confirmed,
		}, nodeID)
		appendUniqueRef(&n.EvidenceRefs, evidenceRef)
		g.nodes[nodeID] = &n
	} else {
		if confirmed {
			existing.LogOdds, existing.Observed = MaxLogOdds, true
		} else {
			existing.LogOdds = clampRange(existing.LogOdds+0.75, MinLogOdds, MaxLogOdds)
		}
		existing.Posterior = sigmoid(existing.LogOdds)
		appendUniqueRef(&existing.EvidenceRefs, evidenceRef)
	}

	addedEdges = g.wireLegacyChainsLocked(svcKey, cleanLayer)
	g.dirtyProp, g.dirtyLayout, g.dirtyDense = true, true, true
	return nodeID, addedEdges, nil
}

func (g *Hypergraph) wireLegacyChainsLocked(svcKey, layer string) []string {
	buckets := map[string][]string{}
	for _, id := range slices.Sorted(maps.Keys(g.nodes)) {
		n := g.nodes[id]
		if n.Kind == KindImpact || n.Kind == KindAsset {
			continue
		}
		if extractServiceKey(n.Surface) == svcKey || strings.Contains(id, "token_leak") || strings.Contains(id, "cors_misconfig") {
			buckets[n.Kind] = append(buckets[n.Kind], id)
		}
	}
	disc, acc, cb, mut := buckets[KindDisclosure], buckets[KindAccess], buckets[KindCallback], buckets[KindMutation]
	impactID := sanitizeText("impact:"+svcKey, 128)

	var added []string
	tryWire := func(edgeID, edgeType string, tails []string, weight float64) {
		if _, exists := g.edges[edgeID]; exists {
			return
		}
		if _, ok := g.nodes[impactID]; !ok {
			if len(g.nodes) >= MaxNodes {
				return
			}
			critEV := bandit.CalibratedRewardUSD(bandit.ArmKey{Layer: layer, Method: bandit.MethodLogicChain, AssetTier: bandit.TierCritical}, len(tails))
			imp := sanitizeNode(Node{
				ID: impactID, Kind: KindImpact, Surface: svcKey, Label: fmt.Sprintf("Critical compromise (%s)", svcKey),
				LogOdds: -4.0, ImpactUSD: critEV, ImpactDepth: len(tails), AssetTier: bandit.TierCritical, Layer: layer,
			}, impactID)
			g.nodes[impactID] = &imp
		}
		if err := g.addHyperedgeLocked(Hyperedge{
			ID: edgeID, TailIDs: tails, HeadID: impactID, EdgeType: edgeType,
			Weight: weight, Confidence: 0.90, LeakProb: DefaultLeakProb,
		}); err == nil {
			added = append(added, edgeID)
		}
	}

	impactPool := append(slices.Clone(mut), cb...)
	if len(disc) > 0 && len(acc) > 0 && len(impactPool) > 0 {
		tryWire(sanitizeText("chain3:"+svcKey, 128), "three_hop_kill_chain", []string{disc[0], acc[0], impactPool[0]}, 0.72)
	}
	if len(disc) > 0 && len(acc) > 0 {
		tryWire(sanitizeText("chain_da:"+svcKey, 128), "disclosure_plus_access_pivot", []string{disc[0], acc[0]}, 0.65)
	}
	if len(cb) > 0 && (len(acc) > 0 || len(disc) > 0) {
		var peer string
		if len(acc) > 0 {
			peer = acc[0]
		} else {
			peer = disc[0]
		}
		tryWire(sanitizeText("chain_cb:"+svcKey, 128), "callback_to_internal_surface", []string{cb[0], peer}, 0.68)
	}
	if len(disc) > 0 && len(mut) > 0 {
		tryWire(sanitizeText("chain_dm:"+svcKey, 128), "disclosure_plus_state_mutation", []string{disc[0], mut[0]}, 0.64)
	}
	return added
}

// ComputeLayout executes a deterministic Sugiyama-lite layered layout and returns sorted node snapshots.
func (g *Hypergraph) ComputeLayout() []Node {
	g.mu.Lock()
	defer g.mu.Unlock()

	if !g.dirtyLayout {
		return g.sortedNodeCopiesLocked()
	}
	topo := g.topoSortIDsLocked()
	if len(topo) == 0 {
		return nil
	}

	layerOf := make(map[string]int, len(topo))
	maxLayer := 0
	for _, id := range topo {
		rank := 0
		for _, eid := range g.inEdgeIDs[id] {
			for _, tid := range g.edges[eid].TailIDs {
				rank = max(rank, layerOf[tid]+1)
			}
		}
		layerOf[id] = rank
		maxLayer = max(maxLayer, rank)
	}

	layers := make([][]string, maxLayer+1)
	for _, id := range topo {
		layers[layerOf[id]] = append(layers[layerOf[id]], id)
	}
	orderOf := make(map[string]int, len(topo))
	for l := range layers {
		sort.Strings(layers[l])
		for idx, id := range layers[l] {
			orderOf[id] = idx
		}
	}

	for range 2 {
		for l := 1; l <= maxLayer; l++ {
			bary := make(map[string]float64, len(layers[l]))
			for _, id := range layers[l] {
				sum, cnt := 0.0, 0
				for _, eid := range g.inEdgeIDs[id] {
					for _, tid := range g.edges[eid].TailIDs {
						sum += float64(orderOf[tid])
						cnt++
					}
				}
				bary[id] = float64(orderOf[id])
				if cnt > 0 {
					bary[id] = sum / float64(cnt)
				}
			}
			sort.Slice(layers[l], func(i, j int) bool {
				if bary[layers[l][i]] != bary[layers[l][j]] {
					return bary[layers[l][i]] < bary[layers[l][j]]
				}
				return layers[l][i] < layers[l][j]
			})
			for idx, id := range layers[l] {
				orderOf[id] = idx
			}
		}
	}

	for l, bucket := range layers {
		x := 0.0
		if maxLayer > 0 {
			x = float64(l) / float64(maxLayer)
		}
		for idx, id := range bucket {
			n := g.nodes[id]
			n.LayerIdx, n.OrderIdx = l, idx
			n.X, n.Y = round4(x), round4(float64(idx+1)/float64(len(bucket)+1))
		}
	}
	g.dirtyLayout = false
	return g.sortedNodeCopiesLocked()
}

// ExportSnapshot returns a deterministic JSON-serializable deep copy of the hypergraph.
func (g *Hypergraph) ExportSnapshot() Snapshot {
	g.mu.RLock()
	defer g.mu.RUnlock()

	edges := make([]Hyperedge, 0, len(g.edges))
	for _, id := range slices.Sorted(maps.Keys(g.edges)) {
		edges = append(edges, cloneHyperedge(*g.edges[id]))
	}
	return Snapshot{Nodes: g.sortedNodeCopiesLocked(), Edges: edges}
}

// RestoreSnapshot replaces hypergraph state from a validated Snapshot, rejecting cycles or invalid bounds.
func (g *Hypergraph) RestoreSnapshot(snap Snapshot) error {
	if len(snap.Nodes) > MaxNodes || len(snap.Edges) > MaxEdges {
		return ErrCapacityExceeded
	}
	tmp := New()
	for _, n := range snap.Nodes {
		if err := tmp.AddNode(n); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidSnapshot, err)
		}
	}
	for _, e := range snap.Edges {
		if err := tmp.AddHyperedge(e); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidSnapshot, err)
		}
	}
	tmp.Propagate()
	tmp.ComputeLayout()

	g.mu.Lock()
	defer g.mu.Unlock()
	g.nodes, g.edges = tmp.nodes, tmp.edges
	g.inEdgeIDs, g.outEdgeIDs = tmp.inEdgeIDs, tmp.outEdgeIDs
	g.dirtyProp, g.dirtyLayout, g.dirtyDense = false, false, false
	g.cachedDense = tmp.cachedDense
	g.lastPropRes, g.edgeSeqCount = tmp.lastPropRes, len(tmp.edges)
	return nil
}

func (g *Hypergraph) sortedNodeCopiesLocked() []Node {
	if len(g.nodes) == 0 {
		return nil
	}
	out := make([]Node, 0, len(g.nodes))
	for _, id := range slices.Sorted(maps.Keys(g.nodes)) {
		out = append(out, cloneNode(*g.nodes[id]))
	}
	return out
}

func sanitizeNode(n Node, cleanID string) Node {
	lo := clampLogOdds(n.LogOdds, -2.0)
	refs := make([]string, 0, min(len(n.EvidenceRefs), MaxEvidenceRefs))
	for _, r := range n.EvidenceRefs {
		appendUniqueRef(&refs, r)
	}
	return Node{
		ID:           cleanID,
		Kind:         orDefault(strings.ToLower(strings.TrimSpace(n.Kind)), KindPrimitive),
		Surface:      sanitizeText(n.Surface, 160),
		Label:        orDefault(sanitizeText(n.Label, 180), cleanID),
		LogOdds:      lo,
		Posterior:    sigmoid(lo),
		ImpactUSD:    clampRange(sanitizeFiniteNum(n.ImpactUSD, 0), 0, MaxImpactUSD),
		ImpactDepth:  max(0, min(MaxHops, n.ImpactDepth)),
		AssetTier:    orDefault(strings.ToUpper(strings.TrimSpace(n.AssetTier)), bandit.TierMed),
		Layer:        normalizeLayerStr(n.Layer),
		EvidenceRefs: refs,
		Observed:     n.Observed,
	}
}

func orDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func appendUniqueRef(refs *[]string, raw string) {
	if ref := sanitizeText(raw, 128); ref != "" && !slices.Contains(*refs, ref) && len(*refs) < MaxEvidenceRefs {
		*refs = append(*refs, ref)
	}
}

func cloneNode(n Node) Node                { n.EvidenceRefs = slices.Clone(n.EvidenceRefs); return n }
func cloneHyperedge(e Hyperedge) Hyperedge { e.TailIDs = slices.Clone(e.TailIDs); return e }
func round4(v float64) float64             { return math.Round(v*10_000.0) / 10_000.0 }
func sigmoid(x float64) float64 {
	return 1.0 / (1.0 + math.Exp(-clampRange(sanitizeFiniteNum(x, 0), -30.0, 30.0)))
}
func logit(p float64) float64 {
	cp := clampRange(sanitizeFiniteNum(p, 0.5), 1e-12, 1.0-1e-12)
	return math.Log(cp / (1.0 - cp))
}

func clampLogOdds(v, fallback float64) float64 {
	if math.IsNaN(v) {
		return fallback
	}
	return clampRange(v, MinLogOdds, MaxLogOdds)
}

func sanitizeText(raw string, maxBytes int) string {
	s := strings.TrimSpace(raw)
	if len(s) > maxBytes {
		s = s[:maxBytes]
	}
	return strings.TrimSpace(s)
}

func sanitizeFiniteNum(v, fallback float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fallback
	}
	return v
}

func sanitizeEdgeProb(v, fallback float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return fallback
	}
	return math.Min(1.0, v)
}

func clampRange(v, lo, hi float64) float64 {
	if math.IsNaN(v) || v < lo {
		return lo
	}
	if math.IsInf(v, 1) || v > hi {
		return hi
	}
	return v
}

func normalizeLayerStr(layer string) string {
	if mapped, ok := validLayerMap[strings.ToUpper(strings.TrimSpace(layer))]; ok {
		return mapped
	}
	return bandit.LayerBackend
}

func extractServiceKey(surface string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(strings.ToLower(surface)), "https://"), "http://")
	if idx := strings.IndexByte(s, '?'); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(strings.Trim(s, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		return "default"
	}
	if len(parts) >= 2 && (parts[0] == "api" || parts[0] == "v1" || parts[0] == "v2") {
		return parts[1]
	}
	return parts[0]
}

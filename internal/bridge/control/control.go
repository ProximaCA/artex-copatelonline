// Package control provides unified transport-agnostic control-plane domain helpers shared across CLI, HTTP, and MCP.
package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const (
	defaultPolicyMaxKL  = 0.50
	maxBanditNudgeDelta = 2.0
)

// TimelineEvent represents one chronological Flight-Recorder event reconstructed from existing persisted artifacts.
type TimelineEvent struct {
	ID                string  `json:"id"`
	Kind              string  `json:"kind"` // proof | task_created | task_claimed | task_completed | relay_message | graph_snapshot
	TimestampUTC      string  `json:"timestamp_utc"`
	TimestampUnixNS   int64   `json:"timestamp_unix_ns"`
	Actor             string  `json:"actor,omitempty"`
	Role              string  `json:"role,omitempty"`
	Title             string  `json:"title"`
	Detail            string  `json:"detail,omitempty"`
	Accepted          bool    `json:"accepted,omitempty"`
	WireAttested      bool    `json:"wire_attested,omitempty"`
	CostUSD           float64 `json:"cost_usd,omitempty"`
	EVUSD             float64 `json:"ev_usd,omitempty"`
	CumulativeCostUSD float64 `json:"cumulative_cost_usd"`
	CumulativeEVUSD   float64 `json:"cumulative_ev_usd"`
	RefHash           string  `json:"ref_hash,omitempty"`
}

// Timeline holds a read-only chronological Flight-Recorder replay view for one project.
type Timeline struct {
	ProjectSlug     string          `json:"project_slug"`
	EventCount      int             `json:"event_count"`
	ProofCount      int             `json:"proof_count"`
	TaskCount       int             `json:"task_count"`
	GraphNodes      int             `json:"graph_nodes"`
	GraphEdges      int             `json:"graph_edges"`
	TotalCostUSD    float64         `json:"total_cost_usd"`
	TotalEVUSD      float64         `json:"total_ev_usd"`
	ChainMerkleRoot string          `json:"chain_merkle_root,omitempty"`
	Events          []TimelineEvent `json:"events"`
}

// Plane coordinates shared domain operations across CLI, HTTP, and MCP adapters without transport coupling.
type Plane struct {
	store *hive.Store
	nowFn func() time.Time
}

// NewPlane creates a ControlPlane bound to store with an optional deterministic clock.
func NewPlane(store *hive.Store, nowFn func() time.Time) *Plane {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Plane{
		store: store,
		nowFn: nowFn,
	}
}

// ResolveRoleModels merges persisted global RoleModels with explicit per-request overrides cleanly (read-only).
func (p *Plane) ResolveRoleModels(reqOverrides map[string]string) map[string]string {
	var store *hive.Store
	if p != nil {
		store = p.store
	}
	return ResolveRoleModels(store, reqOverrides)
}

// EnforceProviderBudget checks the rolling 60-minute provider $/hour stop-cock and global emergency stop fail-closed.
func (p *Plane) EnforceProviderBudget(provider string, estCostUSD float64) (hive.ProviderBudgetCheck, error) {
	if p == nil {
		return EnforceProviderBudget(nil, provider, estCostUSD)
	}
	return enforceProviderBudgetAt(p.store, provider, estCostUSD, p.nowFn().UTC())
}

// BuildProjectTimeline constructs a strictly read-only Flight-Recorder Timeline for projectSlug.
func (p *Plane) BuildProjectTimeline(projectSlug string) (Timeline, error) {
	var store *hive.Store
	if p != nil {
		store = p.store
	}
	return BuildProjectTimeline(store, projectSlug)
}

// ApplyRCIPolicyIdempotent applies an RCI HarnessPolicy idempotently to a live session bandit and persisted project graph.
func (p *Plane) ApplyRCIPolicyIdempotent(sess *validator.Session, slug string, pol rci.HarnessPolicy) (int, int) {
	var store *hive.Store
	if p != nil {
		store = p.store
	}
	return ApplyRCIPolicyIdempotent(sess, store, slug, pol)
}

// ResolveRoleModels merges persisted _global/swarm_config.json RoleModels with explicit per-request overrides (strictly read-only).
func ResolveRoleModels(store *hive.Store, reqOverrides map[string]string) map[string]string {
	merged := make(map[string]string)
	if store != nil {
		if cfg, err := store.GetRuntimeConfig(); err == nil && len(cfg.RoleModels) > 0 {
			for k, v := range cfg.RoleModels {
				nk := strings.ToLower(strings.TrimSpace(k))
				nv := strings.TrimSpace(v)
				if nk != "" && nv != "" {
					merged[nk] = nv
				}
			}
		}
	}
	for k, v := range reqOverrides {
		nk := strings.ToLower(strings.TrimSpace(k))
		nv := strings.TrimSpace(v)
		if nk != "" && nv != "" {
			merged[nk] = nv
		}
	}
	if len(merged) == 0 {
		return nil
	}
	return maps.Clone(merged)
}

// EnforceProviderBudget checks global emergency stop and rolling 60-minute provider $/hour caps fail-closed.
func EnforceProviderBudget(store *hive.Store, provider string, estCostUSD float64) (hive.ProviderBudgetCheck, error) {
	return enforceProviderBudgetAt(store, provider, estCostUSD, time.Now().UTC())
}

func enforceProviderBudgetAt(store *hive.Store, provider string, estCostUSD float64, now time.Time) (hive.ProviderBudgetCheck, error) {
	if store == nil {
		return hive.ProviderBudgetCheck{Allowed: true, Provider: hive.NormalizeProvider(provider)}, nil
	}
	return store.CheckProviderBudgetErr(provider, estCostUSD, now)
}

// BuildProjectTimeline assembles a strictly read-only deterministic chronological Flight-Recorder event list
// from existing receipts.jsonl, board.json/swarm_board.wal, and graph.json without creating directories or files.
func BuildProjectTimeline(store *hive.Store, projectSlug string) (Timeline, error) {
	if store == nil {
		return Timeline{}, errors.New("hive store is not configured")
	}
	slug := strings.TrimSpace(projectSlug)
	if slug == "" {
		return Timeline{}, hive.ErrInvalidProjectSlug
	}
	// Strictly verify project existence read-only (zero orphan directories on missing slug).
	pm, err := store.LoadExisting("", slug)
	if err != nil {
		return Timeline{}, err
	}
	canonSlug := pm.ProjectSlug
	events := make([]TimelineEvent, 0, 32)

	// 1. Cryptographic proof receipts (receipts.jsonl).
	receipts, rErr := store.ListProofReceipts(canonSlug)
	if rErr != nil && !errors.Is(rErr, hive.ErrProjectNotFound) {
		return Timeline{}, rErr
	}
	chainRoot := ""
	for _, rec := range receipts {
		chainRoot = rec.ChainMerkleRoot
		wireAttested := rec.WireWitness != nil && strings.EqualFold(strings.TrimSpace(rec.WireWitness.CaptureSource), proof.CaptureSourceProxyWire)
		evUSD := 0.0
		if rec.Verdict.Accepted {
			evUSD = rec.Verdict.ExpectedValueUSD
		}
		target := extractProofTarget(rec)
		events = append(events, TimelineEvent{
			ID:              fmt.Sprintf("proof-%04d", rec.Seq),
			Kind:            "proof",
			TimestampUTC:    rec.TimestampUTC,
			TimestampUnixNS: parseEventTimeNS(rec.TimestampUTC, int64(rec.TimestampUnixNS)),
			Role:            hive.RoleGuard,
			Title:           fmt.Sprintf("Proof #%d (%s)", rec.Seq, rec.Verdict.Reason),
			Detail:          fmt.Sprintf("%s tier=%s accepted=%t", target, rec.Verdict.ResolvedAssetTier, rec.Verdict.Accepted),
			Accepted:        rec.Verdict.Accepted,
			WireAttested:    wireAttested,
			EVUSD:           evUSD,
			RefHash:         rec.ReceiptHash,
		})
	}

	// 2. Swarm Kanban board tasks & relay messages (read-only SwarmBoardStatus).
	taskCount := 0
	if board, bErr := store.SwarmBoardStatus("", canonSlug); bErr == nil {
		taskCount = len(board.Tasks)
		for _, t := range board.Tasks {
			if t.CreatedUTC != "" {
				events = append(events, TimelineEvent{
					ID:              t.ID + ":created",
					Kind:            "task_created",
					TimestampUTC:    t.CreatedUTC,
					TimestampUnixNS: parseEventTimeNS(t.CreatedUTC, 0),
					Role:            t.Role,
					Title:           fmt.Sprintf("[%s] %s", t.Priority, t.Title),
					Detail:          fmt.Sprintf("column=%s linked=%s", t.Column, t.LinkedItemID),
				})
			}
			if t.ClaimedUTC != "" {
				events = append(events, TimelineEvent{
					ID:              t.ID + ":claimed",
					Kind:            "task_claimed",
					TimestampUTC:    t.ClaimedUTC,
					TimestampUnixNS: parseEventTimeNS(t.ClaimedUTC, 0),
					Actor:           t.OwnerAgentID,
					Role:            t.Role,
					Title:           fmt.Sprintf("Claimed %s: %s", t.ID, t.Title),
					Detail:          fmt.Sprintf("epoch=%d", t.FenceEpoch),
				})
			}
			if t.CompletedUTC != "" {
				events = append(events, TimelineEvent{
					ID:              t.ID + ":completed",
					Kind:            "task_completed",
					TimestampUTC:    t.CompletedUTC,
					TimestampUnixNS: parseEventTimeNS(t.CompletedUTC, 0),
					Actor:           t.OwnerAgentID,
					Role:            t.Role,
					Title:           fmt.Sprintf("Completed %s (%s)", t.ID, t.Resolution),
					Detail:          t.Title,
					Accepted:        strings.EqualFold(t.Resolution, "verified"),
					CostUSD:         t.CostUSD,
				})
			}
		}
		for _, m := range board.Messages {
			events = append(events, TimelineEvent{
				ID:              m.ID,
				Kind:            "relay_message",
				TimestampUTC:    m.CreatedUTC,
				TimestampUnixNS: parseEventTimeNS(m.CreatedUTC, 0),
				Actor:           m.FromAgent,
				Role:            m.Role,
				Title:           fmt.Sprintf("[%s] %s -> %s", m.Kind, m.FromAgent, m.ToAgent),
				Detail:          m.Body,
			})
		}
	}

	// 3. Causal Hypergraph snapshot metadata (graph.json).
	graphNodes, graphEdges := 0, 0
	if gSnap, gSum, gErr := store.ProjectGraph(canonSlug); gErr == nil {
		graphNodes = len(gSnap.Nodes)
		graphEdges = len(gSnap.Edges)
		if graphNodes > 0 || graphEdges > 0 {
			ts := pm.UpdatedUTC
			if ts == "" {
				ts = pm.CreatedUTC
			}
			topChain := ""
			if len(gSum.TopChains) > 0 {
				topChain = gSum.TopChains[0].TargetNodeID
			}
			events = append(events, TimelineEvent{
				ID:              "graph-snapshot",
				Kind:            "graph_snapshot",
				TimestampUTC:    ts,
				TimestampUnixNS: parseEventTimeNS(ts, 0),
				Title:           fmt.Sprintf("Causal Hypergraph (%d nodes, %d edges)", graphNodes, graphEdges),
				Detail:          fmt.Sprintf("max_expected_impact_usd=%.2f top_target=%s", gSum.MaxExpectedImpactUSD, topChain),
			})
		}
	}

	// Sort deterministically by timestamp, then kind, then ID.
	sort.Slice(events, func(i, j int) bool {
		if events[i].TimestampUnixNS != events[j].TimestampUnixNS {
			return events[i].TimestampUnixNS < events[j].TimestampUnixNS
		}
		if events[i].Kind != events[j].Kind {
			return events[i].Kind < events[j].Kind
		}
		return events[i].ID < events[j].ID
	})

	cumCost, cumEV := 0.0, 0.0
	for i := range events {
		cumCost = roundMicro(cumCost + events[i].CostUSD)
		cumEV = roundMicro(cumEV + events[i].EVUSD)
		events[i].CumulativeCostUSD = cumCost
		events[i].CumulativeEVUSD = cumEV
	}

	return Timeline{
		ProjectSlug:     canonSlug,
		EventCount:      len(events),
		ProofCount:      len(receipts),
		TaskCount:       taskCount,
		GraphNodes:      graphNodes,
		GraphEdges:      graphEdges,
		TotalCostUSD:    cumCost,
		TotalEVUSD:      cumEV,
		ChainMerkleRoot: chainRoot,
		Events:          events,
	}, nil
}

// ApplyRCIPolicyIdempotent applies an RCI HarnessPolicy idempotently to a live session's bandit engine
// (via KL-trust-region anchored priors) and to the project's persisted hypergraph.
// Repeated calls with the same HarnessPolicy produce identical Beta priors and hyperedge weights.
func ApplyRCIPolicyIdempotent(sess *validator.Session, store *hive.Store, slug string, pol rci.HarnessPolicy) (banditApplied, graphApplied int) {
	if sess != nil && len(pol.BanditPriorNudges) > 0 {
		nudges := slices.Clone(pol.BanditPriorNudges)
		sort.Slice(nudges, func(i, j int) bool {
			ai, aj := nudges[i].Arm.Normalize(), nudges[j].Arm.Normalize()
			if ai.Layer != aj.Layer {
				return ai.Layer < aj.Layer
			}
			if ai.Method != aj.Method {
				return ai.Method < aj.Method
			}
			return ai.AssetTier < aj.AssetTier
		})
		banditApplied = sess.ApplyBanditPolicy(func(b *bandit.Engine) int {
			applied := 0
			for _, n := range nudges {
				key := n.Arm.Normalize()
				dA := clampNudge(n.DeltaAlpha)
				dB := clampNudge(n.DeltaBeta)
				dEV := 0.0
				if !math.IsNaN(n.ChainDeltaEV) && !math.IsInf(n.ChainDeltaEV, 0) && n.ChainDeltaEV > 0 {
					dEV = math.Min(bandit.MaxChainDeltaEVUSD, n.ChainDeltaEV)
				}
				if dA == 0 && dB == 0 && dEV == 0 {
					continue
				}
				baseA, baseB, _ := bandit.DefaultArmPrior(key)
				targetA := math.Max(bandit.MinBetaParam, baseA+dA)
				targetB := math.Max(bandit.MinBetaParam, baseB+dB)
				ok := false
				if dA != 0 || dB != 0 {
					ok = b.ApplyAnchoredPrior(key, targetA, targetB, defaultPolicyMaxKL)
				}
				if dEV > 0 {
					if b.ApplyPriorNudge(key, 0, 0, dEV) {
						ok = true
					}
				}
				if ok {
					applied++
				}
			}
			return applied
		})
	}
	if store != nil && strings.TrimSpace(slug) != "" && len(pol.GraphEdgeCalibration) > 0 {
		if n, err := store.ApplyProjectGraphPolicy(slug, func(g *graph.Hypergraph) int {
			return rci.ApplyPolicyToGraph(g, pol)
		}); err == nil {
			graphApplied = n
		}
	}
	return banditApplied, graphApplied
}

func clampNudge(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v > maxBanditNudgeDelta {
		return maxBanditNudgeDelta
	}
	if v < -maxBanditNudgeDelta {
		return -maxBanditNudgeDelta
	}
	return v
}

func parseEventTimeNS(rfc3339 string, fallbackNS int64) int64 {
	if fallbackNS > 0 {
		return fallbackNS
	}
	trimmed := strings.TrimSpace(rfc3339)
	if trimmed == "" {
		return 0
	}
	if ts, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		return ts.UnixNano()
	}
	if ts, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return ts.UnixNano()
	}
	return 0
}

func extractProofTarget(rec proof.Receipt) string {
	for _, ch := range rec.EvidenceChunks {
		if ch.Label == proof.ChunkRequestLine {
			var req struct {
				HTTPMethod string `json:"http_method"`
				TargetURL  string `json:"target_url"`
			}
			if json.Unmarshal([]byte(ch.Content), &req) == nil && req.TargetURL != "" {
				return strings.TrimSpace(req.HTTPMethod + " " + req.TargetURL)
			}
		}
	}
	return rec.ProjectSlug
}

func roundMicro(v float64) float64 {
	return math.Round(v*1_000_000.0) / 1_000_000.0
}

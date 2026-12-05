// Package rci implements a closed-loop Recursive Criticism and Improvement (RCI) engine for the vulnerability-discovery harness.
package rci

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const (
	maxCachedStates          = 512
	maxDiskStates            = 512
	maxCyclesPerProject      = 64
	maxCooldownRoutes        = 64
	maxDirectives            = 8
	maxNoteBytes             = 512
	maxBanditNudges          = 16
	maxGraphEdgeCalibrations = 32
)

// Anti-collapse bounds enforced when RCI mutates bandit priors or hypergraph edge weights.
const (
	MinNudgeDelta      = -2.0
	MaxNudgeDelta      = 4.0
	MinGraphEdgeWeight = 0.05
	MaxGraphEdgeWeight = 0.99
)

// BottleneckWave1Noise indicates Wave-1 budget is burning on low-signal or duplicate surface probes.
const BottleneckWave1Noise = "wave1_noise_saturation"

// BottleneckChainBacklog indicates synthesized high/critical chains remain unverified in Wave 2.
const BottleneckChainBacklog = "unverified_chain_backlog"

// BottleneckLeadStarvation indicates sibling API/BOLA leads or medium findings remain unexpanded.
const BottleneckLeadStarvation = "sibling_lead_starvation"

// BottleneckProofFidelity indicates candidate findings are failing HTTP evidence validation or lacking proof.
const BottleneckProofFidelity = "proof_fidelity_gap"

// BottleneckM3Friction indicates multi-hop logic chains tripped the static M3 turn/token ceiling.
const BottleneckM3Friction = "m3_circuit_friction"

// BottleneckConsensusDrift indicates multi-agent proposals or chains lack a converged brainstorm plan.
const BottleneckConsensusDrift = "consensus_drift"

// BottleneckLowYieldArmWaste indicates a bandit arm or layer is burning probe budget with repeated zero hits.
const BottleneckLowYieldArmWaste = "LOW_YIELD_ARM_WASTE"

// BottleneckHighYieldArmUnderfunded indicates a consistently productive bandit arm or layer is receiving too few probes.
const BottleneckHighYieldArmUnderfunded = "HIGH_YIELD_ARM_UNDERFUNDED"

// BottleneckNoisyChainLeak indicates synthesized hyperedge kill chains are repeatedly failing verification.
const BottleneckNoisyChainLeak = "NOISY_CHAIN_LEAK"

// BanditPriorNudge specifies a bounded, anti-collapse prior update for one (Layer x Method x AssetTier) arm.
type BanditPriorNudge struct {
	Arm          bandit.ArmKey `json:"arm"`
	DeltaAlpha   float64       `json:"delta_alpha"`
	DeltaBeta    float64       `json:"delta_beta"`
	ChainDeltaEV float64       `json:"chain_delta_ev_usd,omitempty"`
	Reason       string        `json:"reason,omitempty"`
}

// ErrStateNotFound is returned by read-only RCI queries when no RCI state exists for the target slug.
var ErrStateNotFound = errors.New("rci harness state not found")

// Bottleneck describes a specific efficiency or recall failure mode detected in the active vulnerability harness.
type Bottleneck struct {
	Code        string `json:"code"`
	Severity    string `json:"severity"` // low | medium | high
	Penalty     int    `json:"penalty"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
}

// HarnessPolicy defines the adaptive runtime parameters applied to probe authorization and swarm castes.
type HarnessPolicy struct {
	Generation            int                `json:"generation"`
	ChainEVMultiplier     float64            `json:"chain_ev_multiplier"`
	LeadEVMultiplier      float64            `json:"lead_ev_multiplier"`
	BypassFloorOnOpenWork bool               `json:"bypass_floor_on_open_work"`
	Wave1ItemGateScale    float64            `json:"wave1_item_gate_scale"`
	ForceWave2Promote     bool               `json:"force_wave2_promote"`
	ElasticM3Turns        int                `json:"elastic_m3_turns"`
	ElasticM3Tokens       int64              `json:"elastic_m3_tokens"`
	RequireBaselineProof  bool               `json:"require_baseline_proof"`
	CooldownRoutes        []string           `json:"cooldown_routes,omitempty"`
	CasteDirectives       map[string]string  `json:"caste_directives"`
	BanditPriorNudges     []BanditPriorNudge `json:"bandit_prior_nudges,omitempty"`
	GraphEdgeCalibration  map[string]float64 `json:"graph_edge_calibration,omitempty"`
	UpdatedUTC            string             `json:"updated_utc"`
}

// ProbeDirective specifies a prioritized next verification action emitted by an RCI cycle.
type ProbeDirective struct {
	TargetID      string  `json:"target_id"`
	Wave          int     `json:"wave"`
	Method        string  `json:"method"`
	Role          string  `json:"role"`
	SuggestedPath string  `json:"suggested_path,omitempty"`
	PriorityScore float64 `json:"priority_score"`
	Rationale     string  `json:"rationale"`
}

// VerificationDelta measures empirical harness progress between consecutive RCI cycles.
type VerificationDelta struct {
	PrevScore             int `json:"prev_score"`
	ScoreDelta            int `json:"score_delta"`
	VerifiedFindingsDelta int `json:"verified_findings_delta"`
	VerifiedChainsDelta   int `json:"verified_chains_delta"`
	ResolvedLeadsDelta    int `json:"resolved_leads_delta"`
}

// Diagnostic summarizes a read-only critique of the current vulnerability-discovery harness state.
type Diagnostic struct {
	ProjectSlug       string             `json:"project_slug"`
	HarnessScore      int                `json:"harness_score"`
	VerifiedFindings  int                `json:"verified_findings"`
	VerifiedChains    int                `json:"verified_chains"`
	ResolvedLeads     int                `json:"resolved_leads"`
	Bottlenecks       []Bottleneck       `json:"bottlenecks,omitempty"`
	RecommendedProbes []ProbeDirective   `json:"recommended_probes,omitempty"`
	RebalancedPlan    *planner.SwarmPlan `json:"rebalanced_plan,omitempty"`
	EvaluatedUTC      string             `json:"evaluated_utc"`
}

// CycleReport captures one complete Critique -> Hypothesis -> Policy Mutation -> Verification Delta round.
type CycleReport struct {
	CycleID           string             `json:"cycle_id"`
	ProjectSlug       string             `json:"project_slug"`
	HarnessScore      int                `json:"harness_score"`
	Bottlenecks       []Bottleneck       `json:"bottlenecks,omitempty"`
	Hypothesis        string             `json:"hypothesis"`
	Policy            HarnessPolicy      `json:"policy"`
	Delta             VerificationDelta  `json:"delta"`
	RecommendedProbes []ProbeDirective   `json:"recommended_probes,omitempty"`
	RebalancedPlan    *planner.SwarmPlan `json:"rebalanced_plan,omitempty"`
	BrainstormID      string             `json:"brainstorm_id,omitempty"`
	UpstreamRCI2      *hive.RCIBundle    `json:"upstream_rci2,omitempty"`
	RolledBack        bool               `json:"rolled_back,omitempty"`
	CreatedUTC        string             `json:"created_utc"`
}

// ProjectState stores the persisted RCI evolution history and active HarnessPolicy for one target project.
type ProjectState struct {
	ProjectSlug      string        `json:"project_slug"`
	ProjectDir       string        `json:"-"`
	TotalCycles      int           `json:"total_cycles"`
	LastVerifiedFind int           `json:"last_verified_findings"`
	LastVerifiedChn  int           `json:"last_verified_chains"`
	LastResolvedLead int           `json:"last_resolved_leads"`
	BestScore        int           `json:"best_score,omitempty"`
	BestPolicy       HarnessPolicy `json:"best_policy,omitempty"`
	ActivePolicy     HarnessPolicy `json:"active_policy"`
	Cycles           []CycleReport `json:"cycles,omitempty"`
	UpdatedUTC       string        `json:"updated_utc"`
}

// CycleInput supplies immutable snapshots of project memory and session budget to execute an RCI cycle.
type CycleInput struct {
	Memory     hive.ProjectMemory
	Session    *validator.SessionSnapshot
	ExportRCI2 bool
}

// DefaultPolicy returns the baseline Generation-0 vulnerability-harness policy before any RCI mutations.
func DefaultPolicy() HarnessPolicy {
	return DefaultPolicyForMode(hive.ModeSecurity)
}

// DefaultPolicyForMode returns the baseline Generation-0 HarnessPolicy tailored to security or engineering improvement mode.
func DefaultPolicyForMode(taskMode string) HarnessPolicy {
	directives := map[string]string{
		hive.RoleScout:     "Map high-tier endpoints and record structured low/medium signals with exact routes.",
		hive.RoleForager:   "Expand sibling API versions and BOLA object-ID twins before moving to cold surfaces.",
		hive.RoleAlchemist: "Correlate multi-hop disclosure + auth + mutation signals into Wave-2 M3 chains.",
		hive.RoleCritic:    "Challenge unverified rumors and reject GraphQL introspection-only or banner decoys.",
		hive.RoleGuard:     "Attach differential Baseline ControlSample on BOLA/authz checks and enforce finish gate.",
	}
	if hive.InferTaskMode(taskMode, "") == hive.ModeImprove {
		directives = map[string]string{
			hive.RoleScout:     "Map hot paths, package boundaries, and structural bottlenecks with exact relative source paths.",
			hive.RoleForager:   "Inspect sibling *_test.go files and adjacent callers across package boundaries before cold files.",
			hive.RoleAlchemist: "Synthesize accumulated perf/DX/coupling signals into unified high-leverage engineering upgrades.",
			hive.RoleCritic:    "Challenge over-engineered changes, YAGNI bloat, external deps, and public API regressions.",
			hive.RoleGuard:     "Verify every engineering change with go test -race, benchmarks, golangci-lint, and finish gate.",
		}
	}
	return HarnessPolicy{
		Generation:            0,
		ChainEVMultiplier:     1.35,
		LeadEVMultiplier:      1.25,
		BypassFloorOnOpenWork: true,
		Wave1ItemGateScale:    1.0,
		ForceWave2Promote:     false,
		ElasticM3Turns:        2,
		ElasticM3Tokens:       16000,
		RequireBaselineProof:  false,
		CasteDirectives:       directives,
	}
}

// Diagnose performs a stateless critique of project memory and optional session spend without mutating state.
func Diagnose(pm hive.ProjectMemory, snap *validator.SessionSnapshot) Diagnostic {
	nowUTC := time.Now().UTC().Format(time.RFC3339)
	verifiedFindings := 0
	unverifiedFindings := 0
	for _, f := range pm.Findings {
		if f.Verified {
			verifiedFindings++
		} else {
			unverifiedFindings++
		}
	}
	verifiedChains := 0
	pendingChains := 0
	for _, c := range pm.Chains {
		switch c.Status {
		case "verified":
			verifiedChains++
		case "pending":
			pendingChains++
		}
	}
	resolvedLeads := 0
	pendingLeads := 0
	for _, l := range pm.OpenLeads {
		switch l.Status {
		case "verified", "ruled_out":
			resolvedLeads++
		case "pending":
			pendingLeads++
		}
	}

	var bottlenecks []Bottleneck
	isImprove := pm.EffectiveMode() == hive.ModeImprove

	// 1. Wave-1 noise saturation.
	w1Ratio := 0.0
	hasBudgetLeft := true
	if snap != nil && snap.Plan.Wave1CapUSD > 0 {
		w1Ratio = snap.Wave1SpentUSD / snap.Plan.Wave1CapUSD
		if snap.Plan.TotalBudgetUSD > 0 {
			hasBudgetLeft = (snap.RemainingTotal / snap.Plan.TotalBudgetUSD) > 0.12
		}
	}
	dupProbes := 0
	deniedProbes := 0
	if pm.Telemetry != nil {
		dupProbes = pm.Telemetry.DuplicateProbes
		deniedProbes = pm.Telemetry.ProbesDenied
	}
	if (w1Ratio >= 0.70 && pm.Stats.HighCriticalCount == 0 && verifiedChains == 0) || (dupProbes >= 2 && verifiedChains == 0) {
		pen := 18
		sev := "medium"
		if w1Ratio >= 0.85 || dupProbes >= 4 {
			pen = 24
			sev = "high"
		}
		rem := "Tighten Wave-1 per-item cost gate, place exhausted clean routes on cooldown, and redirect budget to open leads/chains."
		if isImprove {
			rem = "Tighten Wave-1 analysis gate, place already-audited source files on cooldown, and focus on pending engineering leads/chains."
		}
		bottlenecks = append(bottlenecks, Bottleneck{
			Code:        BottleneckWave1Noise,
			Severity:    sev,
			Penalty:     pen,
			Evidence:    fmt.Sprintf("wave1_burn=%.0f%% duplicate_probes=%d denied=%d high_critical=%d", w1Ratio*100, dupProbes, deniedProbes, pm.Stats.HighCriticalCount),
			Remediation: rem,
		})
	}

	// 2. Unverified chain backlog.
	w2IdleWithChains := pendingChains > 0 && snap != nil && snap.Plan.EnableChains && snap.Wave2SpentUSD <= 0 && hasBudgetLeft
	if w2IdleWithChains || pendingChains >= 2 {
		pen := 20
		sev := "high"
		if pendingChains == 1 && !w2IdleWithChains {
			pen = 12
			sev = "medium"
		}
		w2Spent := 0.0
		if snap != nil {
			w2Spent = snap.Wave2SpentUSD
		}
		rem := "Boost CHAIN-* EV multiplier, sweep unspent Wave-1 budget into Wave-2 reserve, and promote shallow probes to Wave-2 M3_LOGIC_CHAIN."
		if isImprove {
			rem = "Boost engineering CHAIN-* priority, reallocate budget to Wave-2 synthesis, and verify architectural upgrade hypotheses with tests/benchmarks."
		}
		bottlenecks = append(bottlenecks, Bottleneck{
			Code:        BottleneckChainBacklog,
			Severity:    sev,
			Penalty:     pen,
			Evidence:    fmt.Sprintf("pending_chains=%d verified_chains=%d wave2_spent_usd=%.2f", pendingChains, verifiedChains, w2Spent),
			Remediation: rem,
		})
	}

	// 3. Sibling lead & medium expansion starvation.
	if hasBudgetLeft && (pendingLeads >= 3 || pm.Stats.UnexpandedMediums > 0) {
		pen := 14
		sev := "medium"
		if pm.Stats.UnexpandedMediums >= 2 || pendingLeads >= 5 {
			pen = 20
			sev = "high"
		}
		rem := "Exempt pending LEAD-* and medium-expansion probes from Scarcity EV floor and prioritize BOLA/version twins."
		if isImprove {
			rem = "Exempt pending *_test.go and module_sibling leads from scarcity floor and close unexpanded engineering findings."
		}
		bottlenecks = append(bottlenecks, Bottleneck{
			Code:        BottleneckLeadStarvation,
			Severity:    sev,
			Penalty:     pen,
			Evidence:    fmt.Sprintf("pending_leads=%d unexpanded_mediums=%d", pendingLeads, pm.Stats.UnexpandedMediums),
			Remediation: rem,
		})
	}

	// 4. Proof fidelity gap.
	proofRej := 0
	proofAcc := 0
	if pm.Telemetry != nil {
		proofRej = pm.Telemetry.ProofRejected
		proofAcc = pm.Telemetry.ProofAccepted
	}
	totalFindings := verifiedFindings + unverifiedFindings
	if (proofRej >= 2 && proofRej > proofAcc) || (totalFindings >= 2 && unverifiedFindings*100/totalFindings >= 50) {
		rem := "Require differential Baseline ControlSample (401/403 or cross-principal 200) on BOLA/state-mutation checks and filter introspection decoys."
		if isImprove {
			rem = "Attach concrete go test -race, benchmark delta, or lint verification outputs to every engineering finding before marking verified."
		}
		bottlenecks = append(bottlenecks, Bottleneck{
			Code:        BottleneckProofFidelity,
			Severity:    "medium",
			Penalty:     15,
			Evidence:    fmt.Sprintf("verified_findings=%d/%d proof_accepted=%d proof_rejected=%d", verifiedFindings, totalFindings, proofAcc, proofRej),
			Remediation: rem,
		})
	}

	// 5. M3 circuit-breaker friction on multi-hop chains.
	if snap != nil && len(snap.Escalations) > 0 {
		bottlenecks = append(bottlenecks, Bottleneck{
			Code:        BottleneckM3Friction,
			Severity:    "high",
			Penalty:     16,
			Evidence:    fmt.Sprintf("m3_escalations=%d active_branches=%d", len(snap.Escalations), snap.ActiveBranches),
			Remediation: "Grant elastic M3 turn/token headroom (+2..4 turns) exclusively on branches reporting made_progress=true.",
		})
	}

	// 6. Colony consensus drift.
	hasConsensus := false
	openRichBar := false
	for _, b := range pm.Brainstorms {
		if b.Consensus != nil {
			hasConsensus = true
		}
		if b.Status == "open" && len(b.Proposals) >= 2 {
			openRichBar = true
		}
	}
	if openRichBar || (pendingChains >= 2 && !hasConsensus) {
		rem := "Converge colony brainstorm proposals to align Scout/Forager/Alchemist/Guard slices on the top-priority chain."
		if isImprove {
			rem = "Converge colony brainstorm proposals to align engineering slices on the highest-leverage refactoring or performance upgrade."
		}
		bottlenecks = append(bottlenecks, Bottleneck{
			Code:        BottleneckConsensusDrift,
			Severity:    "low",
			Penalty:     10,
			Evidence:    fmt.Sprintf("pending_chains=%d open_unconverged_bar=%v has_consensus=%v", pendingChains, openRichBar, hasConsensus),
			Remediation: rem,
		})
	}

	// 7. Bandit arm misallocation & noisy causal hyperedge leak diagnostics (v3.0).
	bottlenecks = append(bottlenecks, diagnoseBanditAndGraphBottlenecks(pm, snap, verifiedFindings, verifiedChains)...)

	penaltySum := 0
	for _, b := range bottlenecks {
		penaltySum += b.Penalty
	}
	bonus := minInt(18, verifiedChains*6+pm.Stats.HighCriticalCount*3)
	if hasConsensus {
		bonus = minInt(20, bonus+3)
	}
	score := clampInt(100-penaltySum+bonus, 5, 100)

	var rebalanced *planner.SwarmPlan
	if snap != nil && pendingChains > 0 && snap.Plan.EnableChains {
		rb := planner.RebalanceWaveBudget(snap.Plan, snap.Wave1SpentUSD, pendingChains)
		rebalanced = &rb
	}

	return Diagnostic{
		ProjectSlug:       sanitizeLine(pm.ProjectSlug, 128),
		HarnessScore:      score,
		VerifiedFindings:  verifiedFindings,
		VerifiedChains:    verifiedChains,
		ResolvedLeads:     resolvedLeads,
		Bottlenecks:       bottlenecks,
		RecommendedProbes: buildProbeDirectives(pm),
		RebalancedPlan:    rebalanced,
		EvaluatedUTC:      nowUTC,
	}
}

// BuildProbeContext translates ProjectMemory obligations and optional evolved HarnessPolicy into a validator.ProbeContext.
func BuildProbeContext(pm *hive.ProjectMemory, policy *HarnessPolicy, wave int, method, branchKey, endpoint string) validator.ProbeContext {
	pol := DefaultPolicy()
	hasEvolvedPolicy := false
	if policy != nil && policy.Generation > 0 {
		pol = *policy
		hasEvolvedPolicy = true
	}

	var pctx validator.ProbeContext
	if hasEvolvedPolicy && pol.Wave1ItemGateScale > 0 && pol.Wave1ItemGateScale != 1.0 {
		pctx.Wave1ItemGateScale = pol.Wave1ItemGateScale
	}
	if pm == nil {
		if hasEvolvedPolicy && strings.EqualFold(strings.TrimSpace(method), validator.MethodLogicChain) {
			pctx.EVMultiplier = pol.ChainEVMultiplier
			pctx.ExtraM3Turns = pol.ElasticM3Turns
			pctx.ExtraM3Tokens = pol.ElasticM3Tokens
		}
		return pctx
	}

	cleanBranch := strings.TrimSpace(branchKey)
	cleanEP := normalizeRoutePath(endpoint)

	// 1. Check cooldown on saturated clean routes and confirmed dead-end endpoints (unless an active Wave-2 chain targets them).
	if cleanEP != "" && slices.Contains(pol.CooldownRoutes, cleanEP) && !endpointMatchesOpenWork(pm, cleanEP) {
		pctx.CooldownBlocked = true
		return pctx
	}
	if cleanEP != "" && endpointIsDeadEnd(pm, cleanEP, method) && !matchesAnyPendingWave2Chain(pm, cleanBranch, cleanEP, wave, method) {
		pctx.CooldownBlocked = true
		return pctx
	}

	// 2. Match open synthesized chains (by ID in branchKey or by source finding endpoint in Wave 2 / M3).
	isChainProbe := wave >= 2 || strings.EqualFold(strings.TrimSpace(method), validator.MethodLogicChain)
	for _, ch := range pm.Chains {
		if ch.Status != "pending" {
			continue
		}
		if !isChainProbe && cleanBranch != "" && containsBoundedID(cleanBranch, ch.ID) {
			pctx.ForceWave2Promote = true
			pctx.MatchedItemID = ch.ID
			return pctx
		}
		if matchesChain(pm, ch, cleanBranch, cleanEP, wave, method) {
			mult := pol.ChainEVMultiplier
			if ch.HopCount >= 3 {
				mult = math.Min(2.50, mult+0.15)
			}
			if hasConvergedConsensusFor(pm, ch.SourceFindings) {
				mult = math.Min(2.50, mult+0.15)
			}
			pctx.EVMultiplier = round2(mult)
			pctx.BypassEVFloor = pol.BypassFloorOnOpenWork
			pctx.ExtraM3Turns = pol.ElasticM3Turns
			pctx.ExtraM3Tokens = pol.ElasticM3Tokens
			pctx.MatchedItemID = ch.ID
			return pctx
		}
	}

	// 3. Match open sibling/BOLA/version leads (only unvisited routes satisfy scope-wildcard leads).
	alreadyVisited := cleanEP != "" && slices.Contains(pm.KnownRoutes, cleanEP)
	for _, ld := range pm.OpenLeads {
		if ld.Status != "pending" {
			continue
		}
		if matchesLead(ld, cleanBranch, cleanEP, alreadyVisited) {
			pctx.EVMultiplier = round2(pol.LeadEVMultiplier)
			pctx.BypassEVFloor = pol.BypassFloorOnOpenWork
			pctx.MatchedItemID = ld.ID
			return pctx
		}
	}

	// 4. Promote shallow Wave-1 probes when RCI policy detected Wave-2 chain backlog.
	if hasEvolvedPolicy && pol.ForceWave2Promote && wave <= 1 && pm.Stats.PendingChains > 0 {
		pctx.ForceWave2Promote = true
		return pctx
	}

	// 5. Mild EV decay on already-visited clean routes with zero open obligations.
	if cleanEP != "" && slices.Contains(pm.KnownRoutes, cleanEP) && !endpointMatchesOpenWork(pm, cleanEP) {
		pctx.EVMultiplier = 0.75
	}
	return pctx
}

func buildProbeDirectives(pm hive.ProjectMemory) []ProbeDirective {
	var out []ProbeDirective

	pendingChains := make([]hive.ChainCandidate, 0, len(pm.Chains))
	for _, c := range pm.Chains {
		if c.Status == "pending" {
			pendingChains = append(pendingChains, c)
		}
	}
	sort.SliceStable(pendingChains, func(i, j int) bool {
		if pendingChains[i].PriorityScore != pendingChains[j].PriorityScore {
			return pendingChains[i].PriorityScore > pendingChains[j].PriorityScore
		}
		return pendingChains[i].HopCount > pendingChains[j].HopCount
	})
	for _, c := range pendingChains {
		if len(out) >= maxDirectives {
			return out
		}
		ep := primaryEndpointForChain(pm, c)
		out = append(out, ProbeDirective{
			TargetID:      c.ID,
			Wave:          2,
			Method:        validator.MethodLogicChain,
			Role:          hive.RoleAlchemist,
			SuggestedPath: ep,
			PriorityScore: c.PriorityScore,
			Rationale:     sanitizeLine(c.Hypothesis, 240),
		})
	}

	pendingLeads := make([]hive.OpenLead, 0, len(pm.OpenLeads))
	for _, l := range pm.OpenLeads {
		if l.Status == "pending" {
			pendingLeads = append(pendingLeads, l)
		}
	}
	sort.SliceStable(pendingLeads, func(i, j int) bool {
		return pendingLeads[i].PriorityScore > pendingLeads[j].PriorityScore
	})
	for _, l := range pendingLeads {
		if len(out) >= maxDirectives {
			return out
		}
		score := l.PriorityScore
		if score <= 0 {
			score = 0.78
		}
		out = append(out, ProbeDirective{
			TargetID:      l.ID,
			Wave:          1,
			Method:        validator.MethodConfigEnum,
			Role:          hive.RoleForager,
			SuggestedPath: l.SuggestedPath,
			PriorityScore: score,
			Rationale:     sanitizeLine(l.Rationale, 240),
		})
	}
	return out
}

func primaryEndpointForChain(pm hive.ProjectMemory, ch hive.ChainCandidate) string {
	for _, fid := range ch.SourceFindings {
		for _, f := range pm.Findings {
			if strings.EqualFold(f.ID, fid) && f.Endpoint != "" {
				return f.Endpoint
			}
		}
	}
	return ""
}

func collectSaturatedCleanRoutes(pm hive.ProjectMemory) []string {
	var cooled []string
	for _, r := range pm.KnownRoutes {
		if len(cooled) >= maxCooldownRoutes {
			break
		}
		if !endpointMatchesOpenWork(&pm, r) && !endpointHasVerifiedHigh(&pm, r) {
			cooled = append(cooled, r)
		}
	}
	return cooled
}

func endpointHasVerifiedHigh(pm *hive.ProjectMemory, ep string) bool {
	for _, f := range pm.Findings {
		if f.Endpoint == ep && f.Verified && (f.Severity == "high" || f.Severity == "critical") {
			return true
		}
	}
	return false
}

func endpointMatchesOpenWork(pm *hive.ProjectMemory, ep string) bool {
	alreadyVisited := slices.Contains(pm.KnownRoutes, ep)
	for _, c := range pm.Chains {
		if c.Status != "pending" {
			continue
		}
		for _, fid := range c.SourceFindings {
			for _, f := range pm.Findings {
				if strings.EqualFold(f.ID, fid) && f.Endpoint == ep {
					return true
				}
			}
		}
	}
	for _, l := range pm.OpenLeads {
		if l.Status != "pending" {
			continue
		}
		if l.SuggestedPath == ep {
			return true
		}
		if !alreadyVisited && l.ResourceScope != "" && l.ResourceScope != "/" && strings.HasPrefix(ep, l.ResourceScope+"/") {
			return true
		}
	}
	for _, f := range pm.Findings {
		if f.Endpoint == ep && (!f.Verified || (f.Severity == "medium" && !f.Expanded)) {
			return true
		}
	}
	return false
}

func matchesChain(pm *hive.ProjectMemory, ch hive.ChainCandidate, branchKey, cleanEP string, wave int, method string) bool {
	if wave < 2 && !strings.EqualFold(strings.TrimSpace(method), validator.MethodLogicChain) {
		return false
	}
	if branchKey != "" && containsBoundedID(branchKey, ch.ID) {
		return true
	}
	if cleanEP != "" {
		for _, fid := range ch.SourceFindings {
			for _, f := range pm.Findings {
				if strings.EqualFold(f.ID, fid) && f.Endpoint != "" && f.Endpoint == cleanEP {
					return true
				}
			}
		}
	}
	return false
}

func endpointIsDeadEnd(pm *hive.ProjectMemory, cleanEP, method string) bool {
	m := strings.TrimSpace(method)
	for _, d := range pm.DeadEnds {
		if normalizeRoutePath(d.Endpoint) != cleanEP {
			continue
		}
		if d.Method == "" || m == "" || strings.EqualFold(d.Method, m) {
			return true
		}
	}
	return false
}

func matchesAnyPendingWave2Chain(pm *hive.ProjectMemory, branchKey, cleanEP string, wave int, method string) bool {
	for _, ch := range pm.Chains {
		if ch.Status == "pending" && matchesChain(pm, ch, branchKey, cleanEP, wave, method) {
			return true
		}
	}
	return false
}

func matchesLead(ld hive.OpenLead, branchKey, cleanEP string, alreadyVisited bool) bool {
	if branchKey != "" && containsBoundedID(branchKey, ld.ID) {
		return true
	}
	if cleanEP == "" {
		return false
	}
	if ld.SuggestedPath == cleanEP {
		return true
	}
	if !alreadyVisited && ld.ResourceScope != "" && ld.ResourceScope != "/" && strings.HasPrefix(cleanEP, ld.ResourceScope+"/") {
		return true
	}
	return false
}

func containsBoundedID(text, targetID string) bool {
	if text == "" || targetID == "" || len(text) < len(targetID) {
		return false
	}
	upperText := strings.ToUpper(text)
	upperID := strings.ToUpper(targetID)
	isAlphaNum := func(b byte) bool {
		return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
	}
	offset := 0
	for offset <= len(upperText)-len(upperID) {
		idx := strings.Index(upperText[offset:], upperID)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		end := pos + len(upperID)
		leftOK := pos == 0 || !isAlphaNum(upperText[pos-1])
		rightOK := end == len(upperText) || !isAlphaNum(upperText[end])
		if leftOK && rightOK {
			return true
		}
		offset = pos + 1
	}
	return false
}

func hasConvergedConsensusFor(pm *hive.ProjectMemory, sourceIDs []string) bool {
	for _, b := range pm.Brainstorms {
		if b.Consensus == nil {
			continue
		}
		if len(b.Consensus.SourceFindings) == 0 {
			return true
		}
		for _, sf := range b.Consensus.SourceFindings {
			if slices.Contains(sourceIDs, sf) {
				return true
			}
		}
	}
	return false
}

func normalizeRoutePath(raw string) string {
	return hive.NormalizeRoute(raw)
}

func diagnoseBanditAndGraphBottlenecks(pm hive.ProjectMemory, snap *validator.SessionSnapshot, verifiedFindings, verifiedChains int) []Bottleneck {
	var out []Bottleneck

	// A. Chronic zero-yield arm waste (from BanditSnapshot or repeated duplicate probes with zero verified hits).
	wasteArms := 0
	wasteSpend := 0.0
	underfundedArms := 0
	if snap != nil && snap.BanditSnapshot != nil && len(snap.BanditSnapshot.Arms) > 0 {
		totalPulls := max(int64(1), snap.BanditSnapshot.TotalPulls)
		for _, arm := range snap.BanditSnapshot.Arms {
			if arm.Pulls >= 4 && arm.Hits == 0 {
				wasteArms++
				wasteSpend += float64(arm.Pulls) * arm.CostMean
			}
			if arm.Hits >= 2 && arm.Pulls > 0 {
				hitRate := float64(arm.Hits) / float64(arm.Pulls)
				pullShare := float64(arm.Pulls) / float64(totalPulls)
				if hitRate >= 0.40 && pullShare < 0.25 {
					underfundedArms++
				}
			}
		}
	}

	dupProbes := 0
	if pm.Telemetry != nil {
		dupProbes = pm.Telemetry.DuplicateProbes
	}
	unverifiedByLayer := make(map[string]int)
	verifiedByLayer := make(map[string]int)
	for _, f := range pm.Findings {
		layer := strings.ToUpper(strings.TrimSpace(f.Layer))
		if layer == "" {
			layer = planner.LayerBackend
		}
		if f.Verified {
			verifiedByLayer[layer]++
		} else {
			unverifiedByLayer[layer]++
		}
	}
	hasUnverifiedLayerCluster := false
	for layer, cnt := range unverifiedByLayer {
		if cnt >= 2 && verifiedByLayer[layer] == 0 {
			hasUnverifiedLayerCluster = true
			break
		}
	}

	if wasteArms > 0 || (dupProbes >= 3 && verifiedFindings == 0 && hasUnverifiedLayerCluster) {
		sev, pen := "medium", 12
		if wasteArms >= 2 || wasteSpend >= 1.50 {
			sev, pen = "high", 16
		}
		out = append(out, Bottleneck{
			Code:        BottleneckLowYieldArmWaste,
			Severity:    sev,
			Penalty:     pen,
			Evidence:    fmt.Sprintf("low_yield_arms=%d wasted_usd=%.2f dup_probes=%d", wasteArms, wasteSpend, dupProbes),
			Remediation: "Apply bounded negative DeltaAlpha / positive DeltaBeta prior nudges to damp dead arms and shift budget toward productive layers.",
		})
	}

	hasProductiveLayerUnderfunded := false
	if underfundedArms == 0 && snap != nil && snap.Wave1SpentUSD > 0 && (pm.Stats.PendingChains > 0 || pm.Stats.PendingLeads > 0) {
		for _, cnt := range verifiedByLayer {
			if cnt >= 2 {
				hasProductiveLayerUnderfunded = true
				break
			}
		}
	}
	if underfundedArms > 0 || hasProductiveLayerUnderfunded {
		out = append(out, Bottleneck{
			Code:        BottleneckHighYieldArmUnderfunded,
			Severity:    "medium",
			Penalty:     10,
			Evidence:    fmt.Sprintf("underfunded_high_yield_arms=%d verified_findings=%d", underfundedArms, verifiedFindings),
			Remediation: "Boost high-yield bandit arm priors via bounded positive DeltaAlpha nudges to accelerate exploitation.",
		})
	}

	// B. Noisy hyperedge chain leak when synthesized chains repeatedly fail verification.
	ruledOutChains := 0
	for _, c := range pm.Chains {
		if strings.EqualFold(strings.TrimSpace(c.Status), "ruled_out") {
			ruledOutChains++
		}
	}
	if ruledOutChains >= 2 && ruledOutChains > verifiedChains {
		out = append(out, Bottleneck{
			Code:        BottleneckNoisyChainLeak,
			Severity:    "medium",
			Penalty:     12,
			Evidence:    fmt.Sprintf("ruled_out_chains=%d verified_chains=%d", ruledOutChains, verifiedChains),
			Remediation: "Attenuate noisy hyperedge weights via bounded GraphEdgeCalibration ([0.05, 0.99]) to curb false chain synthesis.",
		})
	}

	return out
}

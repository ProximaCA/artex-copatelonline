// Package rci implements a closed-loop Recursive Criticism and Improvement (RCI) engine for the vulnerability-discovery harness.
package rci

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const (
	maxCachedStates     = 512
	maxDiskStates       = 512
	maxCyclesPerProject = 64
	maxCooldownRoutes   = 64
	maxDirectives       = 8
	maxNoteBytes        = 512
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
	Generation            int               `json:"generation"`
	ChainEVMultiplier     float64           `json:"chain_ev_multiplier"`
	LeadEVMultiplier      float64           `json:"lead_ev_multiplier"`
	BypassFloorOnOpenWork bool              `json:"bypass_floor_on_open_work"`
	Wave1ItemGateScale    float64           `json:"wave1_item_gate_scale"`
	ForceWave2Promote     bool              `json:"force_wave2_promote"`
	ElasticM3Turns        int               `json:"elastic_m3_turns"`
	ElasticM3Tokens       int64             `json:"elastic_m3_tokens"`
	RequireBaselineProof  bool              `json:"require_baseline_proof"`
	CooldownRoutes        []string          `json:"cooldown_routes,omitempty"`
	CasteDirectives       map[string]string `json:"caste_directives"`
	UpdatedUTC            string            `json:"updated_utc"`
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

// Engine manages bounded, thread-safe RCI harness state across projects.
type Engine struct {
	mu      sync.Mutex
	baseDir string
	order   []string
	states  map[string]*ProjectState
}

// NewEngine initializes a bounded RCI Engine optionally backed by projectsDir on disk.
func NewEngine(projectsDir string) *Engine {
	clean := strings.TrimSpace(projectsDir)
	if clean != "" {
		clean = filepath.Clean(clean)
	}
	return &Engine{
		baseDir: clean,
		states:  make(map[string]*ProjectState),
	}
}

// DefaultPolicy returns the baseline Generation-0 vulnerability-harness policy before any RCI mutations.
func DefaultPolicy() HarnessPolicy {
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
		CasteDirectives: map[string]string{
			hive.RoleScout:     "Map high-tier endpoints and record structured low/medium signals with exact routes.",
			hive.RoleForager:   "Expand sibling API versions and BOLA object-ID twins before moving to cold surfaces.",
			hive.RoleAlchemist: "Correlate multi-hop disclosure + auth + mutation signals into Wave-2 M3 chains.",
			hive.RoleCritic:    "Challenge unverified rumors and reject GraphQL introspection-only or banner decoys.",
			hive.RoleGuard:     "Attach differential Baseline ControlSample on BOLA/authz checks and enforce finish gate.",
		},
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
		bottlenecks = append(bottlenecks, Bottleneck{
			Code:        BottleneckWave1Noise,
			Severity:    sev,
			Penalty:     pen,
			Evidence:    fmt.Sprintf("wave1_burn=%.0f%% duplicate_probes=%d denied=%d high_critical=%d", w1Ratio*100, dupProbes, deniedProbes, pm.Stats.HighCriticalCount),
			Remediation: "Tighten Wave-1 per-item cost gate, place exhausted clean routes on cooldown, and redirect budget to open leads/chains.",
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
		bottlenecks = append(bottlenecks, Bottleneck{
			Code:        BottleneckChainBacklog,
			Severity:    sev,
			Penalty:     pen,
			Evidence:    fmt.Sprintf("pending_chains=%d verified_chains=%d wave2_spent_usd=%.2f", pendingChains, verifiedChains, w2Spent),
			Remediation: "Boost CHAIN-* EV multiplier, sweep unspent Wave-1 budget into Wave-2 reserve, and promote shallow probes to Wave-2 M3_LOGIC_CHAIN.",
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
		bottlenecks = append(bottlenecks, Bottleneck{
			Code:        BottleneckLeadStarvation,
			Severity:    sev,
			Penalty:     pen,
			Evidence:    fmt.Sprintf("pending_leads=%d unexpanded_mediums=%d", pendingLeads, pm.Stats.UnexpandedMediums),
			Remediation: "Exempt pending LEAD-* and medium-expansion probes from Scarcity EV floor and prioritize BOLA/version twins.",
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
		bottlenecks = append(bottlenecks, Bottleneck{
			Code:        BottleneckProofFidelity,
			Severity:    "medium",
			Penalty:     15,
			Evidence:    fmt.Sprintf("verified_findings=%d/%d proof_accepted=%d proof_rejected=%d", verifiedFindings, totalFindings, proofAcc, proofRej),
			Remediation: "Require differential Baseline ControlSample (401/403 or cross-principal 200) on BOLA/state-mutation checks and filter introspection decoys.",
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
		bottlenecks = append(bottlenecks, Bottleneck{
			Code:        BottleneckConsensusDrift,
			Severity:    "low",
			Penalty:     10,
			Evidence:    fmt.Sprintf("pending_chains=%d open_unconverged_bar=%v has_consensus=%v", pendingChains, openRichBar, hasConsensus),
			Remediation: "Converge colony brainstorm proposals to align Scout/Forager/Alchemist/Guard slices on the top-priority chain.",
		})
	}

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

// Cycle executes a persisted Critique -> Hypothesis -> Policy Mutation -> Verification Delta round.
func (e *Engine) Cycle(in CycleInput) (CycleReport, error) {
	slug := sanitizeSlug(in.Memory.ProjectSlug)
	if slug == "" {
		slug = hive.SlugifyTarget(in.Memory.TargetURL, "")
	}
	if slug == "" {
		return CycleReport{}, errors.New("project_slug or target_url is required for RCI cycle")
	}

	diag := Diagnose(in.Memory, in.Session)
	nowUTC := time.Now().UTC().Format(time.RFC3339)

	e.mu.Lock()
	defer e.mu.Unlock()

	st, existedBefore, rollback, err := e.beginTxLocked(slug)
	if err != nil {
		return CycleReport{}, err
	}

	prevScore := 100
	if len(st.Cycles) > 0 {
		prevScore = st.Cycles[len(st.Cycles)-1].HarnessScore
	} else if st.TotalCycles == 0 {
		prevScore = diag.HarnessScore
	}

	delta := VerificationDelta{
		PrevScore:             prevScore,
		ScoreDelta:            diag.HarnessScore - prevScore,
		VerifiedFindingsDelta: diag.VerifiedFindings - st.LastVerifiedFind,
		VerifiedChainsDelta:   diag.VerifiedChains - st.LastVerifiedChn,
		ResolvedLeadsDelta:    diag.ResolvedLeads - st.LastResolvedLead,
	}

	nextPolicy := evolvePolicy(st.ActivePolicy, diag, in.Memory, nowUTC)
	cycleNum := st.TotalCycles + 1
	cycleID := fmt.Sprintf("RCI-%03d", cycleNum)
	hyp := synthesizeHypothesis(cycleID, diag, nextPolicy, delta)

	report := CycleReport{
		CycleID:           cycleID,
		ProjectSlug:       slug,
		HarnessScore:      diag.HarnessScore,
		Bottlenecks:       slices.Clone(diag.Bottlenecks),
		Hypothesis:        hyp,
		Policy:            clonePolicy(nextPolicy),
		Delta:             delta,
		RecommendedProbes: slices.Clone(diag.RecommendedProbes),
		RebalancedPlan:    diag.RebalancedPlan,
		CreatedUTC:        nowUTC,
	}
	if in.ExportRCI2 {
		bundle := hive.FormatRCIBundle(in.Memory)
		report.UpstreamRCI2 = &bundle
	}

	st.TotalCycles = cycleNum
	st.LastVerifiedFind = diag.VerifiedFindings
	st.LastVerifiedChn = diag.VerifiedChains
	st.LastResolvedLead = diag.ResolvedLeads
	st.ActivePolicy = nextPolicy
	st.UpdatedUTC = nowUTC
	if len(st.Cycles) >= maxCyclesPerProject {
		st.Cycles = append(slices.Clone(st.Cycles[1:]), report)
	} else {
		st.Cycles = append(st.Cycles, report)
	}

	if err := e.persistLocked(st); err != nil {
		rollback()
		if !existedBefore {
			e.evictSlugLocked(slug)
		}
		return CycleReport{}, err
	}
	return cloneReport(report), nil
}

// AttachBrainstormID records the hive brainstorm session ID associated with the latest RCI cycle.
func (e *Engine) AttachBrainstormID(slug, barID string) {
	cleanSlug := sanitizeSlug(slug)
	cleanBar := sanitizeLine(barID, 64)
	if e == nil || cleanSlug == "" || cleanBar == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.loadExistingLocked(cleanSlug)
	if err != nil || st == nil || len(st.Cycles) == 0 {
		return
	}
	backup := cloneState(st)
	st.Cycles[len(st.Cycles)-1].BrainstormID = cleanBar
	if err := e.persistLocked(st); err != nil {
		*st = backup
	}
}

// PostCycleBrainstorm posts the synthesized RCI cycle hypothesis to the project's colony brainstorm board and attaches the resulting brainstorm ID.
func PostCycleBrainstorm(store *hive.Store, eng *Engine, targetURL, proj string, rep *CycleReport) {
	if store == nil || rep == nil || len(rep.Bottlenecks) == 0 {
		return
	}
	bar, err := store.Brainstorm(hive.BrainstormInput{
		TargetURL: targetURL,
		Project:   proj,
		Action:    "status",
	})
	if err != nil || bar.Status != "open" {
		bar, err = store.Brainstorm(hive.BrainstormInput{
			TargetURL:    targetURL,
			Project:      proj,
			Action:       "open",
			Topic:        "RCI Vulnerability-Harness Policy Evolution (" + rep.CycleID + ")",
			Participants: 10,
			SharedTask:   true,
		})
		if err != nil {
			return
		}
	}
	agentID := strings.ToLower(strings.TrimSpace(rep.CycleID))
	if agentID == "" {
		agentID = "rci-cycle"
	}
	updated, err := store.Brainstorm(hive.BrainstormInput{
		TargetURL:    targetURL,
		Project:      proj,
		BarID:        bar.ID,
		Action:       "propose",
		AdvanceRound: false,
		AgentID:      agentID,
		Role:         hive.RoleAlchemist,
		Hypothesis:   rep.Hypothesis,
		Confidence:   0.92,
	})
	if err != nil || updated.ID == "" {
		return
	}
	if eng != nil {
		eng.AttachBrainstormID(rep.ProjectSlug, updated.ID)
	}
	rep.BrainstormID = updated.ID
}

// Status returns a deep copy of the persisted RCI ProjectState without creating directories or mutating disk.
func (e *Engine) Status(slug string) (ProjectState, error) {
	cleanSlug := sanitizeSlug(slug)
	if e == nil || cleanSlug == "" {
		return ProjectState{}, ErrStateNotFound
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.loadExistingLocked(cleanSlug)
	if err != nil {
		return ProjectState{}, err
	}
	return cloneState(st), nil
}

// ActivePolicy returns the active HarnessPolicy for slug if one has been evolved, or false when still at baseline.
func (e *Engine) ActivePolicy(slug string) (HarnessPolicy, bool) {
	cleanSlug := sanitizeSlug(slug)
	if e == nil || cleanSlug == "" {
		return HarnessPolicy{}, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.loadExistingLocked(cleanSlug)
	if err != nil || st == nil || st.ActivePolicy.Generation == 0 {
		return HarnessPolicy{}, false
	}
	return clonePolicy(st.ActivePolicy), true
}

// Reset restores the baseline Generation-0 policy for an initialized project state.
func (e *Engine) Reset(slug string) (ProjectState, error) {
	cleanSlug := sanitizeSlug(slug)
	if e == nil || cleanSlug == "" {
		return ProjectState{}, ErrStateNotFound
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.loadExistingLocked(cleanSlug)
	if err != nil {
		return ProjectState{}, err
	}
	backup := cloneState(st)
	nowUTC := time.Now().UTC().Format(time.RFC3339)
	base := DefaultPolicy()
	base.UpdatedUTC = nowUTC
	st.ActivePolicy = base
	st.UpdatedUTC = nowUTC
	if err := e.persistLocked(st); err != nil {
		*st = backup
		return ProjectState{}, err
	}
	return cloneState(st), nil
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

	// 1. Check cooldown on saturated clean routes.
	if cleanEP != "" && slices.Contains(pol.CooldownRoutes, cleanEP) && !endpointMatchesOpenWork(pm, cleanEP) {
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

func evolvePolicy(prev HarnessPolicy, diag Diagnostic, pm hive.ProjectMemory, nowUTC string) HarnessPolicy {
	base := DefaultPolicy()
	next := base
	if prev.Generation > 0 {
		next.Generation = prev.Generation
		next.ChainEVMultiplier = prev.ChainEVMultiplier
		next.LeadEVMultiplier = prev.LeadEVMultiplier
		next.Wave1ItemGateScale = prev.Wave1ItemGateScale
		next.ElasticM3Turns = prev.ElasticM3Turns
	}
	next.Generation++
	next.UpdatedUTC = nowUTC

	codes := make(map[string]bool, len(diag.Bottlenecks))
	for _, b := range diag.Bottlenecks {
		codes[b.Code] = true
	}

	if codes[BottleneckChainBacklog] {
		next.ChainEVMultiplier = round2(math.Min(2.25, math.Max(1.50, next.ChainEVMultiplier+0.20)))
		next.BypassFloorOnOpenWork = true
		if pm.Stats.PendingChains >= 2 || pm.Stats.PendingLeads == 0 {
			next.ForceWave2Promote = true
		} else {
			next.ForceWave2Promote = false
		}
		next.CasteDirectives[hive.RoleAlchemist] = fmt.Sprintf("Priority #1: execute Wave-2 M3_LOGIC_CHAIN verification on %d pending chain(s) before any new surface recon.", pm.Stats.PendingChains)
	} else {
		next.ForceWave2Promote = false
		if next.ChainEVMultiplier > base.ChainEVMultiplier {
			next.ChainEVMultiplier = round2(math.Max(base.ChainEVMultiplier, next.ChainEVMultiplier-0.20))
		} else {
			next.ChainEVMultiplier = base.ChainEVMultiplier
		}
	}

	if codes[BottleneckWave1Noise] {
		next.Wave1ItemGateScale = round2(math.Max(0.55, next.Wave1ItemGateScale*0.80))
		next.CooldownRoutes = collectSaturatedCleanRoutes(pm)
		next.CasteDirectives[hive.RoleScout] = "Halt cold Wave-1 route brute-forcing; restrict probes to high-tier auth/kms/billing boundaries and unvisited twin paths."
	} else {
		next.Wave1ItemGateScale = base.Wave1ItemGateScale
		next.CooldownRoutes = nil
	}

	if codes[BottleneckLeadStarvation] {
		next.LeadEVMultiplier = round2(math.Min(1.75, math.Max(1.35, next.LeadEVMultiplier+0.15)))
		next.BypassFloorOnOpenWork = true
		next.CasteDirectives[hive.RoleForager] = fmt.Sprintf("Drain %d pending sibling/BOLA lead(s) and %d unexpanded medium finding(s) with floor-exempt targeted probes.", pm.Stats.PendingLeads, pm.Stats.UnexpandedMediums)
	} else {
		if next.LeadEVMultiplier > base.LeadEVMultiplier {
			next.LeadEVMultiplier = round2(math.Max(base.LeadEVMultiplier, next.LeadEVMultiplier-0.15))
		} else {
			next.LeadEVMultiplier = base.LeadEVMultiplier
		}
	}

	if codes[BottleneckProofFidelity] {
		next.RequireBaselineProof = true
		next.CasteDirectives[hive.RoleGuard] = "Attach Baseline ControlSample (401/403 or cross-tenant 200) to every BOLA/state-mutation bundle and drop __schema-only decoys."
	} else {
		next.RequireBaselineProof = false
	}

	if codes[BottleneckM3Friction] {
		next.ElasticM3Turns = minInt(4, maxInt(3, next.ElasticM3Turns+1))
		next.ElasticM3Tokens = 32000
	} else {
		next.ElasticM3Turns = base.ElasticM3Turns
		next.ElasticM3Tokens = base.ElasticM3Tokens
	}

	if codes[BottleneckConsensusDrift] {
		next.CasteDirectives[hive.RoleCritic] = "Challenge low-evidence hypotheses and converge the open colony brainstorm so role slices lock onto one critical chain."
	}

	return next
}

func synthesizeHypothesis(cycleID string, diag Diagnostic, pol HarnessPolicy, delta VerificationDelta) string {
	if len(diag.Bottlenecks) == 0 {
		return fmt.Sprintf("%s: harness operating cleanly (score=%d/100, delta=%+d); maintain Generation-%d memory-coupled EV routing.", cycleID, diag.HarnessScore, delta.ScoreDelta, pol.Generation)
	}
	var names []string
	for _, b := range diag.Bottlenecks {
		names = append(names, b.Code)
	}
	return sanitizeLine(fmt.Sprintf(
		"%s (Gen-%d, score=%d/100, delta=%+d): resolve [%s] via chain_ev=%.2fx, lead_ev=%.2fx, w1_gate=%.2fx, force_w2=%v, elastic_m3=+%d turns, cooldown=%d routes.",
		cycleID, pol.Generation, diag.HarnessScore, delta.ScoreDelta, strings.Join(names, ", "),
		pol.ChainEVMultiplier, pol.LeadEVMultiplier, pol.Wave1ItemGateScale, pol.ForceWave2Promote, pol.ElasticM3Turns, len(pol.CooldownRoutes),
	), maxNoteBytes)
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

func (e *Engine) beginTxLocked(slug string) (*ProjectState, bool, func(), error) {
	if existing, err := e.loadExistingLocked(slug); err == nil && existing != nil {
		backup := cloneState(existing)
		return existing, true, func() { *existing = backup }, nil
	} else if err != nil && !errors.Is(err, ErrStateNotFound) {
		return nil, false, nil, err
	}

	hadDiskDir := false
	if e.baseDir != "" {
		projDir := filepath.Join(e.baseDir, slug)
		if info, statErr := os.Stat(projDir); statErr == nil && info.IsDir() {
			hadDiskDir = true
		} else if os.IsNotExist(statErr) {
			if entries, readErr := os.ReadDir(e.baseDir); readErr == nil {
				dirCount := 0
				for _, ent := range entries {
					if ent.IsDir() && ent.Name() != "_global" {
						dirCount++
					}
				}
				if dirCount >= maxDiskStates {
					return nil, false, nil, fmt.Errorf("maximum persisted RCI project limit (%d) reached", maxDiskStates)
				}
			}
		}
	}

	nowUTC := time.Now().UTC().Format(time.RFC3339)
	basePol := DefaultPolicy()
	basePol.UpdatedUTC = nowUTC
	st := &ProjectState{
		ProjectSlug:  slug,
		ActivePolicy: basePol,
		UpdatedUTC:   nowUTC,
	}
	if e.baseDir != "" {
		st.ProjectDir = filepath.Join(e.baseDir, slug)
	}
	e.cacheStateLocked(slug, st)
	rollback := func() {
		if !hadDiskDir && st.ProjectDir != "" {
			_ = os.Remove(st.ProjectDir)
		}
	}
	return st, false, rollback, nil
}

func (e *Engine) loadExistingLocked(slug string) (*ProjectState, error) {
	if cached, ok := e.states[slug]; ok {
		return cached, nil
	}
	if e.baseDir == "" {
		return nil, ErrStateNotFound
	}
	statePath := filepath.Join(e.baseDir, slug, "rci.json")
	raw, err := os.ReadFile(statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrStateNotFound
		}
		return nil, err
	}
	var loaded ProjectState
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, fmt.Errorf("corrupt rci.json for %s: %w", slug, err)
	}
	loaded.ProjectSlug = slug
	loaded.ProjectDir = filepath.Join(e.baseDir, slug)
	if len(loaded.Cycles) > maxCyclesPerProject {
		loaded.Cycles = loaded.Cycles[len(loaded.Cycles)-maxCyclesPerProject:]
	}
	e.cacheStateLocked(slug, &loaded)
	return &loaded, nil
}

func (e *Engine) cacheStateLocked(slug string, st *ProjectState) {
	if _, exists := e.states[slug]; !exists {
		if len(e.order) >= maxCachedStates {
			oldest := e.order[0]
			e.order = e.order[1:]
			delete(e.states, oldest)
		}
		e.order = append(e.order, slug)
	}
	e.states[slug] = st
}

func (e *Engine) evictSlugLocked(slug string) {
	delete(e.states, slug)
	for i, s := range e.order {
		if s == slug {
			e.order = append(e.order[:i], e.order[i+1:]...)
			break
		}
	}
}

func (e *Engine) persistLocked(st *ProjectState) error {
	if e.baseDir == "" || st.ProjectDir == "" {
		return nil
	}
	if err := os.MkdirAll(st.ProjectDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	targetPath := filepath.Join(st.ProjectDir, "rci.json")
	tmp, err := os.CreateTemp(st.ProjectDir, ".rci-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func clonePolicy(p HarnessPolicy) HarnessPolicy {
	out := p
	out.CooldownRoutes = slices.Clone(p.CooldownRoutes)
	if p.CasteDirectives != nil {
		out.CasteDirectives = make(map[string]string, len(p.CasteDirectives))
		for k, v := range p.CasteDirectives {
			out.CasteDirectives[k] = v
		}
	}
	return out
}

func cloneReport(r CycleReport) CycleReport {
	out := r
	out.Bottlenecks = slices.Clone(r.Bottlenecks)
	out.Policy = clonePolicy(r.Policy)
	out.RecommendedProbes = slices.Clone(r.RecommendedProbes)
	if r.RebalancedPlan != nil {
		cp := *r.RebalancedPlan
		cp.ActiveLayers = slices.Clone(r.RebalancedPlan.ActiveLayers)
		out.RebalancedPlan = &cp
	}
	if r.UpstreamRCI2 != nil {
		ub := *r.UpstreamRCI2
		ub.VerificationGates = slices.Clone(r.UpstreamRCI2.VerificationGates)
		out.UpstreamRCI2 = &ub
	}
	return out
}

func cloneState(st *ProjectState) ProjectState {
	out := *st
	out.ActivePolicy = clonePolicy(st.ActivePolicy)
	out.Cycles = make([]CycleReport, len(st.Cycles))
	for i, c := range st.Cycles {
		out.Cycles[i] = cloneReport(c)
	}
	return out
}

func sanitizeSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || len(s) > 96 {
		return ""
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return ""
	}
	return strings.Trim(s, "-_")
}

func sanitizeLine(s string, maxBytes int) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	trimmed := strings.Join(strings.Fields(clean), " ")
	if len(trimmed) <= maxBytes {
		return strings.Clone(trimmed)
	}
	for maxBytes > 0 && !utf8.RuneStart(trimmed[maxBytes]) {
		maxBytes--
	}
	return strings.Clone(strings.TrimSpace(trimmed[:maxBytes]))
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func round2(v float64) float64 {
	return math.Round(v*100.0) / 100.0
}

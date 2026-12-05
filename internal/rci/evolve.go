package rci

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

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

	if st.TotalCycles == 0 || diag.HarnessScore >= st.BestScore {
		st.BestScore = diag.HarnessScore
		st.BestPolicy = clonePolicy(st.ActivePolicy)
	}

	rolledBack := false
	var nextPolicy HarnessPolicy
	if st.TotalCycles >= 1 && delta.ScoreDelta <= -10 && delta.VerifiedFindingsDelta <= 0 && delta.VerifiedChainsDelta <= 0 {
		rolledBack = true
		nextPolicy = clonePolicy(st.BestPolicy)
		if nextPolicy.ChainEVMultiplier <= 0 {
			nextPolicy = DefaultPolicyForMode(in.Memory.EffectiveMode())
		}
		nextPolicy.Generation = st.ActivePolicy.Generation + 1
		nextPolicy.UpdatedUTC = nowUTC
	} else {
		nextPolicy = evolvePolicy(st.ActivePolicy, diag, in.Memory, in.Session, nowUTC)
	}
	cycleNum := st.TotalCycles + 1
	cycleID := fmt.Sprintf("RCI-%03d", cycleNum)
	hyp := synthesizeHypothesis(cycleID, diag, nextPolicy, delta)
	if rolledBack {
		hyp = sanitizeLine(fmt.Sprintf("%s (Gen-%d, rollback to best_score=%d after score_delta=%+d): reverted harness policy to best known configuration.", cycleID, nextPolicy.Generation, st.BestScore, delta.ScoreDelta), maxNoteBytes)
	}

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
		RolledBack:        rolledBack,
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
	st.BestPolicy = clonePolicy(base)
	st.BestScore = 0
	st.UpdatedUTC = nowUTC
	if err := e.persistLocked(st); err != nil {
		*st = backup
		return ProjectState{}, err
	}
	return cloneState(st), nil
}

func evolvePolicy(prev HarnessPolicy, diag Diagnostic, pm hive.ProjectMemory, snap *validator.SessionSnapshot, nowUTC string) HarnessPolicy {
	isImprove := pm.EffectiveMode() == hive.ModeImprove
	base := DefaultPolicyForMode(pm.EffectiveMode())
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
		next.ForceWave2Promote = pm.Stats.PendingChains >= 2 || pm.Stats.PendingLeads == 0
		if isImprove {
			next.CasteDirectives[hive.RoleAlchemist] = fmt.Sprintf("Priority #1: verify %d pending engineering upgrade chain(s) with benchmarks and -race tests before new surface scans.", pm.Stats.PendingChains)
		} else {
			next.CasteDirectives[hive.RoleAlchemist] = fmt.Sprintf("Priority #1: execute Wave-2 M3_LOGIC_CHAIN verification on %d pending chain(s) before any new surface recon.", pm.Stats.PendingChains)
		}
	} else {
		next.ForceWave2Promote = false
		next.ChainEVMultiplier = round2(math.Max(base.ChainEVMultiplier, next.ChainEVMultiplier-0.20))
	}

	if codes[BottleneckWave1Noise] {
		next.Wave1ItemGateScale = round2(math.Max(0.55, next.Wave1ItemGateScale*0.80))
		next.CooldownRoutes = collectSaturatedCleanRoutes(pm)
		if isImprove {
			next.CasteDirectives[hive.RoleScout] = "Halt repetitive cold file scans; restrict analysis to high-churn hot paths and unvisited sibling packages."
		} else {
			next.CasteDirectives[hive.RoleScout] = "Halt cold Wave-1 route brute-forcing; restrict probes to high-tier auth/kms/billing boundaries and unvisited twin paths."
		}
	} else {
		next.Wave1ItemGateScale = base.Wave1ItemGateScale
		next.CooldownRoutes = nil
	}

	if codes[BottleneckLeadStarvation] {
		next.LeadEVMultiplier = round2(math.Min(1.75, math.Max(1.35, next.LeadEVMultiplier+0.15)))
		next.BypassFloorOnOpenWork = true
		if isImprove {
			next.CasteDirectives[hive.RoleForager] = fmt.Sprintf("Drain %d pending test/module sibling lead(s) and %d unexpanded engineering finding(s) before new scans.", pm.Stats.PendingLeads, pm.Stats.UnexpandedMediums)
		} else {
			next.CasteDirectives[hive.RoleForager] = fmt.Sprintf("Drain %d pending sibling/BOLA lead(s) and %d unexpanded medium finding(s) with floor-exempt targeted probes.", pm.Stats.PendingLeads, pm.Stats.UnexpandedMediums)
		}
	} else {
		next.LeadEVMultiplier = round2(math.Max(base.LeadEVMultiplier, next.LeadEVMultiplier-0.15))
	}

	if codes[BottleneckProofFidelity] {
		next.RequireBaselineProof = true
		if isImprove {
			next.CasteDirectives[hive.RoleGuard] = "Require concrete go test -race, benchmark output, or lint evidence for every engineering finding."
		} else {
			next.CasteDirectives[hive.RoleGuard] = "Attach Baseline ControlSample (401/403 or cross-tenant 200) to every BOLA/state-mutation bundle and drop __schema-only decoys."
		}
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
		if isImprove {
			next.CasteDirectives[hive.RoleCritic] = "Challenge low-leverage proposals and converge the open brainstorm so engineering slices lock onto one concrete upgrade."
		} else {
			next.CasteDirectives[hive.RoleCritic] = "Challenge low-evidence hypotheses and converge the open colony brainstorm so role slices lock onto one critical chain."
		}
	}

	next.BanditPriorNudges = buildBanditPriorNudges(codes, pm, snap)
	next.GraphEdgeCalibration = buildGraphEdgeCalibration(codes, pm)

	return next
}

const maxBanditPriorKL = 1.5

// ApplyPolicyToBandit applies idempotent, KL-trust-region-bounded BanditPriorNudges from policy to eng in deterministic order.
// Repeated invocations with the same policy produce the exact same prior without additive stacking.
func ApplyPolicyToBandit(eng *bandit.Engine, policy HarnessPolicy) int {
	if eng == nil || len(policy.BanditPriorNudges) == 0 {
		return 0
	}
	nudges := slices.Clone(policy.BanditPriorNudges)
	sortBanditNudges(nudges)
	applied := 0
	for _, n := range nudges {
		dA := clampNudgeDelta(n.DeltaAlpha)
		dB := clampNudgeDelta(n.DeltaBeta)
		dEV := 0.0
		if !math.IsNaN(n.ChainDeltaEV) && !math.IsInf(n.ChainDeltaEV, 0) && n.ChainDeltaEV > 0 {
			dEV = math.Min(bandit.MaxChainDeltaEVUSD, n.ChainDeltaEV)
		}
		if dA == 0 && dB == 0 && dEV == 0 {
			continue
		}
		k := n.Arm.Normalize()
		baseA, baseB, _ := bandit.DefaultArmPrior(k)
		ok := eng.ApplyAnchoredPrior(k, math.Max(bandit.MinBetaParam, baseA+dA), math.Max(bandit.MinBetaParam, baseB+dB), maxBanditPriorKL)
		if ok && dEV > 0 {
			_ = eng.ApplyPriorNudge(k, 0, 0, dEV)
		}
		if ok {
			applied++
		}
	}
	return applied
}

// ApplyPolicyToGraph recalibrates matching hyperedge weights in g safely within [0.05, 0.99] and re-propagates.
// Matching prefers exact Hyperedge.ID over Hyperedge.EdgeType. It returns the number of calibrated hyperedges.
func ApplyPolicyToGraph(g *graph.Hypergraph, policy HarnessPolicy) int {
	if g == nil || len(policy.GraphEdgeCalibration) == 0 {
		return 0
	}
	snap := g.ExportSnapshot()
	applied := 0
	for _, edge := range snap.Edges {
		w, ok := policy.GraphEdgeCalibration[edge.ID]
		if !ok {
			w, ok = policy.GraphEdgeCalibration[edge.EdgeType]
		}
		if !ok || math.IsNaN(w) || math.IsInf(w, 0) || w <= 0 {
			continue
		}
		clamped := math.Min(MaxGraphEdgeWeight, math.Max(MinGraphEdgeWeight, round2(w)))
		if math.Abs(clamped-edge.Weight) < 1e-9 {
			continue
		}
		updated := edge
		updated.Weight = clamped
		if err := g.AddHyperedge(updated); err == nil {
			applied++
		}
	}
	if applied > 0 {
		g.Propagate()
	}
	return applied
}

func buildBanditPriorNudges(codes map[string]bool, pm hive.ProjectMemory, snap *validator.SessionSnapshot) []BanditPriorNudge {
	merged := make(map[bandit.ArmKey]BanditPriorNudge)
	addNudge := func(key bandit.ArmKey, dA, dB, chainEV float64, reason string) {
		norm := key.Normalize()
		cur := merged[norm]
		cur.Arm = norm
		cur.DeltaAlpha = clampNudgeDelta(cur.DeltaAlpha + dA)
		cur.DeltaBeta = clampNudgeDelta(cur.DeltaBeta + dB)
		if chainEV > cur.ChainDeltaEV {
			cur.ChainDeltaEV = chainEV
		}
		if cur.Reason == "" {
			cur.Reason = reason
		}
		merged[norm] = cur
	}

	if snap != nil && snap.BanditSnapshot != nil {
		totalPulls := max(int64(1), snap.BanditSnapshot.TotalPulls)
		for _, arm := range snap.BanditSnapshot.Arms {
			if codes[BottleneckLowYieldArmWaste] && arm.Pulls >= 4 && arm.Hits == 0 {
				addNudge(arm.Key, -0.50, 1.50, 0, "low_yield_arm_waste")
			}
			if codes[BottleneckHighYieldArmUnderfunded] && arm.Hits >= 2 && arm.Pulls > 0 {
				hitRate := float64(arm.Hits) / float64(arm.Pulls)
				pullShare := float64(arm.Pulls) / float64(totalPulls)
				if hitRate >= 0.40 && pullShare < 0.25 {
					addNudge(arm.Key, 1.50, -0.50, 0, "high_yield_arm_underfunded")
				}
			}
		}
	}

	if codes[BottleneckChainBacklog] && pm.Stats.PendingChains > 0 {
		topLayer := dominantFindingLayer(pm)
		addNudge(bandit.ArmKey{
			Layer:     topLayer,
			Method:    bandit.MethodLogicChain,
			AssetTier: bandit.TierCritical,
		}, 1.00, -0.25, 250_000.0, "unverified_chain_backlog")
	}

	if len(merged) == 0 {
		return nil
	}
	out := make([]BanditPriorNudge, 0, len(merged))
	for _, n := range merged {
		out = append(out, n)
	}
	sortBanditNudges(out)
	if len(out) > maxBanditNudges {
		out = out[:maxBanditNudges]
	}
	return out
}

func buildGraphEdgeCalibration(codes map[string]bool, pm hive.ProjectMemory) map[string]float64 {
	if !codes[BottleneckNoisyChainLeak] && !codes[BottleneckChainBacklog] {
		return nil
	}
	ruledOutByRule := make(map[string]int)
	verifiedByRule := make(map[string]int)
	for _, c := range pm.Chains {
		rule := strings.TrimSpace(c.Rule)
		if rule == "" {
			rule = strings.TrimSpace(c.ID)
		}
		if rule == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(c.Status)) {
		case "ruled_out":
			ruledOutByRule[rule]++
		case "verified":
			verifiedByRule[rule]++
		}
	}

	cal := make(map[string]float64)
	if codes[BottleneckNoisyChainLeak] {
		for _, rule := range slices.Sorted(maps.Keys(ruledOutByRule)) {
			cnt := ruledOutByRule[rule]
			if cnt <= verifiedByRule[rule] {
				continue
			}
			weight := round2(math.Max(0.35, 0.65-0.10*float64(cnt-1)))
			cal[rule] = math.Min(MaxGraphEdgeWeight, math.Max(MinGraphEdgeWeight, weight))
			if len(cal) >= maxGraphEdgeCalibrations {
				break
			}
		}
	}
	for _, rule := range slices.Sorted(maps.Keys(verifiedByRule)) {
		if len(cal) >= maxGraphEdgeCalibrations {
			break
		}
		if verifiedByRule[rule] >= 1 && ruledOutByRule[rule] == 0 {
			cal[rule] = 0.85
		}
	}
	if len(cal) == 0 {
		return nil
	}
	return cal
}

func dominantFindingLayer(pm hive.ProjectMemory) string {
	counts := make(map[string]int)
	for _, f := range pm.Findings {
		l := strings.ToUpper(strings.TrimSpace(f.Layer))
		if l != "" {
			counts[l]++
		}
	}
	bestLayer, bestCount := planner.LayerBackend, 0
	for _, l := range slices.Sorted(maps.Keys(counts)) {
		if counts[l] > bestCount {
			bestLayer, bestCount = l, counts[l]
		}
	}
	return bestLayer
}

func clampNudgeDelta(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return round2(math.Min(MaxNudgeDelta, math.Max(MinNudgeDelta, v)))
}

func sortBanditNudges(nudges []BanditPriorNudge) {
	sort.Slice(nudges, func(i, j int) bool {
		a, b := nudges[i].Arm.Normalize(), nudges[j].Arm.Normalize()
		if a.Layer != b.Layer {
			return a.Layer < b.Layer
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		return a.AssetTier < b.AssetTier
	})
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
	if err := tmp.Sync(); err != nil {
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
	if d, dErr := os.Open(st.ProjectDir); dErr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func clonePolicy(p HarnessPolicy) HarnessPolicy {
	out := p
	out.CooldownRoutes = slices.Clone(p.CooldownRoutes)
	out.CasteDirectives = maps.Clone(p.CasteDirectives)
	out.BanditPriorNudges = slices.Clone(p.BanditPriorNudges)
	out.GraphEdgeCalibration = maps.Clone(p.GraphEdgeCalibration)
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
	out.BestPolicy = clonePolicy(st.BestPolicy)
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

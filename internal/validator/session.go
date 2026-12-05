package validator

import (
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

type branchState struct {
	turns      int
	tokens     int64
	stalled    int
	tripped    bool
	ticket     *HITLTicket
	hypotheses []string
}

// Session tracks wave spending, marginal-EV stopping, and M3 circuit-breaker state for one swarm run.
type Session struct {
	mu                sync.Mutex
	ID                string
	Plan              planner.SwarmPlan
	initialWave1Cap   float64
	initialWave1Share float64
	TargetURL         string
	ProjectSlug       string
	ExplorationID     string
	DispatchedToARTEX bool
	ARTEXTaskID       string
	Wave1Spent        float64
	Wave2Spent        float64
	Branches          map[string]*branchState
	Escalations       []HITLTicket
	policyMode        bandit.PolicyMode
	banditEng         *bandit.Engine
	proofVault        *proof.Vault
}

// NewSession constructs a thread-safe runtime guard session from a computed SwarmPlan.
func NewSession(id string, plan planner.SwarmPlan) *Session {
	plan.ActiveLayers = slices.Clone(plan.ActiveLayers)
	plan.TopArms = slices.Clone(plan.TopArms)
	plan.RoleModels = maps.Clone(plan.RoleModels)
	mode := plan.PolicyMode
	if mode == "" {
		mode = bandit.PolicyStaticLegacy
	}
	eng := bandit.NewEngine(bandit.Config{
		Mode:           mode,
		TotalBudgetUSD: plan.TotalBudgetUSD,
		ActiveLayers:   plan.ActiveLayers,
	})
	return &Session{
		ID:                id,
		Plan:              plan,
		initialWave1Cap:   plan.Wave1CapUSD,
		initialWave1Share: plan.Wave1Share,
		Branches:          make(map[string]*branchState),
		policyMode:        eng.Mode(),
		banditEng:         eng,
	}
}

// AttachProofVault binds a cryptographic Proof Vault and optional project metadata to this guard session.
func (s *Session) AttachProofVault(v *proof.Vault, projectSlug, explorationID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proofVault = v
	if clean := strings.TrimSpace(projectSlug); clean != "" {
		s.ProjectSlug = clean
	}
	if clean := strings.TrimSpace(explorationID); clean != "" {
		s.ExplorationID = clean
	}
}

// SetPolicyMode switches the session's active Bandit allocation policy while preserving learned arm posteriors.
func (s *Session) SetPolicyMode(mode bandit.PolicyMode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureBanditLocked()
	snap := s.banditEng.ExportSnapshot()
	if mode == "" {
		mode = bandit.PolicyStaticLegacy
	}
	snap.Mode = mode
	if err := s.banditEng.RestoreSnapshot(snap); err == nil {
		s.policyMode = s.banditEng.Mode()
		s.Plan.PolicyMode = s.policyMode
	}
}

// BanditSnapshot returns a thread-safe deep copy of the session's Bandit EV-Engine state.
func (s *Session) BanditSnapshot() bandit.Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureBanditLocked()
	return s.banditEng.ExportSnapshot()
}

// ApplyBanditPolicy executes fn against the session's initialized bandit engine while holding the session mutex.
func (s *Session) ApplyBanditPolicy(fn func(*bandit.Engine) int) int {
	if fn == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureBanditLocked()
	return fn(s.banditEng)
}

// Evaluate verifies HTTP evidence against this session's attached ProofVault and records the outcome in the Bandit EV-Engine.
func (s *Session) Evaluate(ev EvidenceBundle) Verdict {
	return s.EvaluateWithOptions(ev, EvalOptions{})
}

// EvaluateWithOptions verifies HTTP evidence with optional overrides, seals a ProofReceipt when a vault is attached, and updates bandit posteriors.
func (s *Session) EvaluateWithOptions(ev EvidenceBundle, opts EvalOptions) Verdict {
	s.mu.Lock()
	merged := opts
	if merged.ProofVault == nil {
		merged.ProofVault = s.proofVault
	}
	if strings.TrimSpace(merged.ProjectSlug) == "" {
		merged.ProjectSlug = s.ProjectSlug
	}
	if strings.TrimSpace(merged.ExplorationID) == "" {
		merged.ExplorationID = s.ExplorationID
	}
	s.mu.Unlock()

	verdict := EvaluateWithOptions(ev, merged)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureBanditLocked()
	armKey := s.resolveArmKeyLocked(ev.Layer, ev.Method, verdict.ResolvedAssetTier)
	remTotal := roundMicro(math.Max(0, s.Plan.TotalBudgetUSD-(s.Wave1Spent+s.Wave2Spent)))
	s.banditEng.ObserveOutcome(armKey, verdict.Accepted, remTotal, 0)
	return verdict
}

func (s *Session) ensureBanditLocked() {
	if s.banditEng != nil {
		return
	}
	mode := s.policyMode
	if mode == "" {
		mode = bandit.PolicyStaticLegacy
	}
	s.banditEng = bandit.NewEngine(bandit.Config{
		Mode:           mode,
		TotalBudgetUSD: s.Plan.TotalBudgetUSD,
		ActiveLayers:   s.Plan.ActiveLayers,
	})
	s.policyMode = s.banditEng.Mode()
}

func mapToBanditMethod(raw string) string {
	m, _ := NormalizeMethod(raw)
	switch strings.ToLower(strings.TrimSpace(m)) {
	case strings.ToLower(MethodKnownSig):
		return MethodKnownSig
	case strings.ToLower(MethodConfigEnum), "authz", "authn", "cors":
		return MethodConfigEnum
	case strings.ToLower(MethodLogicChain), "injection", "ssrf", "race":
		return MethodLogicChain
	default:
		return MethodConfigEnum
	}
}

func (s *Session) resolveArmKeyLocked(layer, method, tier string) bandit.ArmKey {
	l, _ := NormalizeLayer(layer)
	if l == "" && len(s.Plan.ActiveLayers) > 0 {
		l = s.Plan.ActiveLayers[0]
	}
	return bandit.ArmKey{
		Layer:     l,
		Method:    mapToBanditMethod(method),
		AssetTier: tier,
	}.Normalize()
}

// RebalanceWaveCaps updates the session's Wave-1 cap and Wave-2 reserve in place based on pending chains.
func (s *Session) RebalanceWaveCaps(pendingChains int) planner.SwarmPlan {
	s.mu.Lock()
	defer s.mu.Unlock()

	base := s.Plan
	base.ActiveLayers = slices.Clone(s.Plan.ActiveLayers)
	base.TopArms = slices.Clone(s.Plan.TopArms)
	base.RoleModels = maps.Clone(s.Plan.RoleModels)
	if s.initialWave1Cap > 0 {
		base.Wave1CapUSD = s.initialWave1Cap
		base.Wave1Share = s.initialWave1Share
		base.Wave2ReserveUSD = roundMicro(math.Max(0, base.TotalBudgetUSD-base.Wave1CapUSD))
	}
	availForW1 := math.Max(s.Wave1Spent, base.TotalBudgetUSD-s.Wave2Spent)
	if !base.EnableChains || pendingChains <= 0 {
		if base.Wave1CapUSD > availForW1 {
			base.Wave1CapUSD = roundMicro(availForW1)
		} else {
			base.Wave1CapUSD = math.Max(s.Wave1Spent, base.Wave1CapUSD)
		}
		base.Wave2ReserveUSD = roundMicro(math.Max(0, base.TotalBudgetUSD-base.Wave1CapUSD))
		if base.TotalBudgetUSD > 0 {
			base.Wave1Share = math.Round((base.Wave1CapUSD/base.TotalBudgetUSD)*10000.0) / 10000.0
		}
		s.Plan = base
		out := s.Plan
		out.ActiveLayers = slices.Clone(s.Plan.ActiveLayers)
		out.TopArms = slices.Clone(s.Plan.TopArms)
		out.RoleModels = maps.Clone(s.Plan.RoleModels)
		return out
	}

	rebalanced := planner.RebalanceWaveBudget(base, s.Wave1Spent, pendingChains)
	if rebalanced.Wave1CapUSD > availForW1 {
		rebalanced.Wave1CapUSD = roundMicro(availForW1)
		rebalanced.Wave2ReserveUSD = roundMicro(math.Max(0, rebalanced.TotalBudgetUSD-rebalanced.Wave1CapUSD))
		if rebalanced.TotalBudgetUSD > 0 {
			rebalanced.Wave1Share = math.Round((rebalanced.Wave1CapUSD/rebalanced.TotalBudgetUSD)*10000.0) / 10000.0
		}
	}
	s.Plan = rebalanced
	out := s.Plan
	out.ActiveLayers = slices.Clone(s.Plan.ActiveLayers)
	out.TopArms = slices.Clone(s.Plan.TopArms)
	out.RoleModels = maps.Clone(s.Plan.RoleModels)
	return out
}

// BridgeStatus reports live or circuit-broken upstream ARTEX connectivity for a guard session.
type BridgeStatus struct {
	Configured   bool   `json:"configured"`
	Connected    bool   `json:"connected"`
	Degraded     bool   `json:"degraded"`
	Status       string `json:"status"`
	TaskID       string `json:"task_id,omitempty"`
	TaskState    string `json:"task_state,omitempty"`
	ErrorCode    string `json:"error_code,omitempty"`
	LastError    string `json:"last_error,omitempty"`
	CheckedAtUTC string `json:"checked_at_utc,omitempty"`
}

// SetTargetProject binds the canonical target URL and project memory slug to this guard session.
func (s *Session) SetTargetProject(targetURL, projectSlug string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.TargetURL = strings.TrimSpace(targetURL)
	s.ProjectSlug = strings.TrimSpace(projectSlug)
}

// TargetProject returns the target URL and project memory slug bound to this guard session.
func (s *Session) TargetProject() (targetURL, projectSlug string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.TargetURL, s.ProjectSlug
}

// SetExplorationID binds a persistent exploration identifier to this guard session.
func (s *Session) SetExplorationID(explorationID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ExplorationID = strings.TrimSpace(explorationID)
}

// Exploration returns the bound exploration identifier for this guard session, if any.
func (s *Session) Exploration() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ExplorationID
}

// BranchRestoreState captures portable M3 branch progress for session resumption checkpoints.
type BranchRestoreState struct {
	Turns      int
	Tokens     int64
	Stalled    int
	Tripped    bool
	Hypotheses []string
}

// SessionRestoreState captures portable guard session spend, plan, branch, and bandit state for warm restarts.
type SessionRestoreState struct {
	SessionID          string
	TargetURL          string
	ProjectSlug        string
	ExplorationID      string
	Plan               planner.SwarmPlan
	InitialWave1CapUSD float64
	InitialWave1Share  float64
	Wave1Spent         float64
	Wave2Spent         float64
	Branches           map[string]BranchRestoreState
	PolicyMode         bandit.PolicyMode `json:"policy_mode,omitempty"`
	BanditSnapshot     *bandit.Snapshot  `json:"bandit_snapshot,omitempty"`
}

// ExportRestoreState returns a thread-safe deep copy of the session state suitable for checkpoint persistence.
func (s *Session) ExportRestoreState() SessionRestoreState {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.ensureBanditLocked()
	planCopy := s.Plan
	planCopy.ActiveLayers = slices.Clone(s.Plan.ActiveLayers)
	planCopy.TopArms = slices.Clone(s.Plan.TopArms)
	planCopy.RoleModels = maps.Clone(s.Plan.RoleModels)
	branches := make(map[string]BranchRestoreState, len(s.Branches))
	for k, b := range s.Branches {
		if b == nil {
			continue
		}
		branches[k] = BranchRestoreState{
			Turns:      b.turns,
			Tokens:     b.tokens,
			Stalled:    b.stalled,
			Tripped:    b.tripped,
			Hypotheses: slices.Clone(b.hypotheses),
		}
	}
	banditSnap := s.banditEng.ExportSnapshot()
	return SessionRestoreState{
		SessionID:          s.ID,
		TargetURL:          s.TargetURL,
		ProjectSlug:        s.ProjectSlug,
		ExplorationID:      s.ExplorationID,
		Plan:               planCopy,
		InitialWave1CapUSD: s.initialWave1Cap,
		InitialWave1Share:  s.initialWave1Share,
		Wave1Spent:         s.Wave1Spent,
		Wave2Spent:         s.Wave2Spent,
		Branches:           branches,
		PolicyMode:         s.policyMode,
		BanditSnapshot:     &banditSnap,
	}
}

// NewRestoredSession constructs a runtime guard Session pre-hydrated with saved Wave-1/Wave-2 spend and M3 branch state.
func NewRestoredSession(id string, plan planner.SwarmPlan, st SessionRestoreState) *Session {
	sess := NewSession(id, plan)
	sess.applyRestoreState(st)
	return sess
}

func (s *Session) applyRestoreState(st SessionRestoreState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.TargetURL = strings.TrimSpace(st.TargetURL)
	s.ProjectSlug = strings.TrimSpace(st.ProjectSlug)
	s.ExplorationID = strings.TrimSpace(st.ExplorationID)
	if isFiniteNonNegative(st.InitialWave1CapUSD) && st.InitialWave1CapUSD > 0 {
		capUSD := roundMicro(st.InitialWave1CapUSD)
		if s.Plan.TotalBudgetUSD > 0 && capUSD > s.Plan.TotalBudgetUSD {
			capUSD = roundMicro(s.Plan.TotalBudgetUSD)
		}
		s.initialWave1Cap = capUSD
		if isFiniteNonNegative(st.InitialWave1Share) && st.InitialWave1Share > 0 && st.InitialWave1Share <= 1.0 {
			s.initialWave1Share = st.InitialWave1Share
		} else if s.Plan.TotalBudgetUSD > 0 {
			s.initialWave1Share = math.Round((capUSD/s.Plan.TotalBudgetUSD)*10000.0) / 10000.0
		}
	}
	if !math.IsNaN(st.Wave1Spent) && !math.IsInf(st.Wave1Spent, 0) && st.Wave1Spent > 0 {
		s.Wave1Spent = roundMicro(st.Wave1Spent)
	}
	if !math.IsNaN(st.Wave2Spent) && !math.IsInf(st.Wave2Spent, 0) && st.Wave2Spent > 0 {
		s.Wave2Spent = roundMicro(st.Wave2Spent)
	}
	keys := make([]string, 0, len(st.Branches))
	for k := range st.Branches {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if len(s.Branches) >= maxTrackedBranches {
			break
		}
		cleanKey := truncateUTF8(k, maxBranchKeyBytes)
		if cleanKey == "" {
			continue
		}
		b := st.Branches[k]
		hyps := slices.Clone(b.Hypotheses)
		if len(hyps) > maxBranchNotes {
			hyps = hyps[len(hyps)-maxBranchNotes:]
		}
		bs := &branchState{
			turns:      max(0, b.Turns),
			tokens:     max(int64(0), b.Tokens),
			stalled:    max(0, b.Stalled),
			tripped:    b.Tripped,
			hypotheses: hyps,
		}
		if bs.tripped {
			ticket := HITLTicket{
				SessionID:  s.ID,
				BranchKey:  cleanKey,
				Reason:     "m3_circuit_breaker_tripped",
				TurnsUsed:  bs.turns,
				TokensUsed: bs.tokens,
				Hypotheses: slices.Clone(bs.hypotheses),
			}
			storedTicket := cloneHITLTicket(ticket)
			bs.ticket = &storedTicket
			s.Escalations = append(s.Escalations, cloneHITLTicket(ticket))
		}
		s.Branches[cleanKey] = bs
	}
	s.ensureBanditLocked()
	if st.BanditSnapshot != nil {
		snap := *st.BanditSnapshot
		if snap.Mode == "" {
			if st.PolicyMode != "" {
				snap.Mode = st.PolicyMode
			} else {
				snap.Mode = s.policyMode
			}
		}
		if err := s.banditEng.RestoreSnapshot(snap); err == nil {
			s.policyMode = s.banditEng.Mode()
			s.Plan.PolicyMode = s.policyMode
		}
	} else if st.PolicyMode != "" {
		snap := s.banditEng.ExportSnapshot()
		snap.Mode = st.PolicyMode
		if err := s.banditEng.RestoreSnapshot(snap); err == nil {
			s.policyMode = s.banditEng.Mode()
			s.Plan.PolicyMode = s.policyMode
		}
	}
}

// SetARTEXTask associates an upstream ARTEX task identifier with this guard session.
func (s *Session) SetARTEXTask(taskID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.DispatchedToARTEX = true
	s.ARTEXTaskID = strings.TrimSpace(taskID)
}

// ARTEXTask returns whether this session was dispatched to ARTEX and its upstream task ID.
func (s *Session) ARTEXTask() (dispatched bool, taskID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.DispatchedToARTEX, s.ARTEXTaskID
}

// SessionSnapshot provides a read-only view of a Session's live spend and escalations.
type SessionSnapshot struct {
	ID                string            `json:"id"`
	ProjectSlug       string            `json:"project_slug,omitempty"`
	Plan              planner.SwarmPlan `json:"plan"`
	DispatchedToARTEX bool              `json:"dispatched_to_artex"`
	ARTEXTaskID       string            `json:"artex_task_id,omitempty"`
	ARTEXBridge       *BridgeStatus     `json:"artex_bridge,omitempty"`
	Wave1SpentUSD     float64           `json:"wave1_spent_usd"`
	Wave2SpentUSD     float64           `json:"wave2_spent_usd"`
	RemainingWave1    float64           `json:"remaining_wave1_usd"`
	RemainingTotal    float64           `json:"remaining_total_usd"`
	ActiveBranches    int               `json:"active_branches"`
	Escalations       []HITLTicket      `json:"escalations,omitempty"`
	PolicyMode        bandit.PolicyMode `json:"policy_mode,omitempty"`
	ShadowPrice       float64           `json:"shadow_price,omitempty"`
	BanditSnapshot    *bandit.Snapshot  `json:"bandit_snapshot,omitempty"`
}

// Snapshot returns a thread-safe copy of the session's current spend and circuit-breaker state.
func (s *Session) Snapshot() SessionSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.ensureBanditLocked()
	esc := make([]HITLTicket, len(s.Escalations))
	for i, e := range s.Escalations {
		esc[i] = cloneHITLTicket(e)
	}
	planCopy := s.Plan
	planCopy.ActiveLayers = slices.Clone(s.Plan.ActiveLayers)
	planCopy.TopArms = slices.Clone(s.Plan.TopArms)
	planCopy.RoleModels = maps.Clone(s.Plan.RoleModels)
	remTotal := roundMicro(math.Max(0, s.Plan.TotalBudgetUSD-(s.Wave1Spent+s.Wave2Spent)))
	remW1 := roundMicro(math.Min(remTotal, math.Max(0, s.Plan.Wave1CapUSD-s.Wave1Spent)))

	snap := SessionSnapshot{
		ID:                s.ID,
		ProjectSlug:       s.ProjectSlug,
		Plan:              planCopy,
		DispatchedToARTEX: s.DispatchedToARTEX,
		ARTEXTaskID:       s.ARTEXTaskID,
		Wave1SpentUSD:     s.Wave1Spent,
		Wave2SpentUSD:     s.Wave2Spent,
		RemainingWave1:    remW1,
		RemainingTotal:    remTotal,
		ActiveBranches:    len(s.Branches),
		Escalations:       esc,
	}
	if s.policyMode != bandit.PolicyStaticLegacy || s.banditEng.TotalPulls() > 0 {
		bSnap := s.banditEng.ExportSnapshot()
		snap.PolicyMode = s.policyMode
		snap.ShadowPrice = bSnap.ShadowPrice
		snap.BanditSnapshot = &bSnap
	}
	return snap
}

func cloneHITLTicket(t HITLTicket) HITLTicket {
	t.Hypotheses = slices.Clone(t.Hypotheses)
	return t
}

// Authorize checks whether a proposed worker step may execute under Wave 1/2 caps, EV floor, and M3 circuit limits.
func (s *Session) Authorize(wave int, method, assetTier, branchKey string, costUSD, estimatedEV float64, tokens int64, madeProgress bool, hypothesis string) ProbeDecision {
	return s.AuthorizeWithContext(wave, method, assetTier, branchKey, costUSD, estimatedEV, tokens, madeProgress, hypothesis, ProbeContext{})
}

// AuthorizeWithContext evaluates a proposed worker probe while incorporating optional ProjectMemory and RCI HarnessPolicy signals.
func (s *Session) AuthorizeWithContext(wave int, method, assetTier, branchKey string, costUSD, estimatedEV float64, tokens int64, madeProgress bool, hypothesis string, pctx ProbeContext) ProbeDecision {
	s.mu.Lock()
	defer s.mu.Unlock()

	normWave := 1
	if wave >= 2 {
		normWave = 2
	}

	cleanMethod := strings.TrimSpace(method)
	cleanTier := strings.TrimSpace(assetTier)
	route := "routine:" + s.Plan.RoutineModel
	if strings.EqualFold(cleanMethod, MethodLogicChain) || strings.EqualFold(cleanTier, TierCritical) || normWave == 2 {
		route = "flagship:" + s.Plan.FlagshipModel
	}

	remTotal := roundMicro(math.Max(0, s.Plan.TotalBudgetUSD-(s.Wave1Spent+s.Wave2Spent)))
	remW1 := roundMicro(math.Min(remTotal, math.Max(0, s.Plan.Wave1CapUSD-s.Wave1Spent)))
	matchedID := strings.TrimSpace(pctx.MatchedItemID)

	if !isFiniteNonNegative(costUSD) || !isFiniteNonNegative(estimatedEV) || tokens < 0 {
		return ProbeDecision{
			Allowed:         false,
			Wave:            normWave,
			Reason:          "invalid_numeric_input",
			RemainingWave1:  remW1,
			RemainingTotal:  remTotal,
			RecommendedPool: route,
		}
	}
	if costUSD > maxProbeCostUSD {
		costUSD = maxProbeCostUSD
	}
	if estimatedEV > maxProbeEVUSD {
		estimatedEV = maxProbeEVUSD
	}

	effectiveEV := estimatedEV
	if isFiniteNonNegative(pctx.EVMultiplier) && pctx.EVMultiplier > 0 {
		mult := math.Min(5.0, math.Max(0.1, pctx.EVMultiplier))
		effectiveEV = math.Min(maxProbeEVUSD, math.Round(estimatedEV*mult*100.0)/100.0)
	}

	if !s.Plan.EnableChains && (normWave >= 2 || strings.EqualFold(cleanMethod, MethodLogicChain)) {
		return ProbeDecision{
			Allowed:         false,
			Wave:            normWave,
			Reason:          "chains_disabled_by_plan",
			RemainingWave1:  remW1,
			RemainingTotal:  remTotal,
			RecommendedPool: route,
			EffectiveEVUSD:  effectiveEV,
			MatchedItemID:   matchedID,
		}
	}

	if (s.Wave1Spent+s.Wave2Spent)+costUSD > s.Plan.TotalBudgetUSD+microEpsilon {
		return ProbeDecision{
			Allowed:         false,
			Wave:            normWave,
			Reason:          "total_budget_exhausted",
			RemainingWave1:  remW1,
			RemainingTotal:  remTotal,
			RecommendedPool: route,
			EffectiveEVUSD:  effectiveEV,
			MatchedItemID:   matchedID,
		}
	}

	if pctx.CooldownBlocked {
		return ProbeDecision{
			Allowed:         false,
			Wave:            normWave,
			Reason:          "rci_route_cooldown",
			RemainingWave1:  remW1,
			RemainingTotal:  remTotal,
			RecommendedPool: route,
			EffectiveEVUSD:  effectiveEV,
			MatchedItemID:   matchedID,
		}
	}

	if normWave == 1 && pctx.ForceWave2Promote && s.Plan.EnableChains && !pctx.BypassEVFloor {
		return ProbeDecision{
			Allowed:         false,
			Wave:            1,
			Reason:          "rci_promote_to_wave2",
			RemainingWave1:  remW1,
			RemainingTotal:  remTotal,
			RecommendedPool: "flagship:" + s.Plan.FlagshipModel,
			EffectiveEVUSD:  effectiveEV,
			MatchedItemID:   matchedID,
		}
	}

	s.ensureBanditLocked()
	armKey := s.resolveArmKeyLocked(pctx.Layer, cleanMethod, cleanTier)
	var bDecPtr *bandit.Decision
	if s.policyMode != bandit.PolicyStaticLegacy {
		bDec := s.banditEng.ScoreProbe(armKey, pctx.ChainDepth, pctx.ChainDeltaEV, costUSD)
		bDecPtr = &bDec
		if s.Plan.EarlyStopEV && !pctx.BypassEVFloor && !bDec.Allowed {
			return ProbeDecision{
				Allowed:         false,
				Wave:            normWave,
				Reason:          bDec.Reason,
				RemainingWave1:  remW1,
				RemainingTotal:  remTotal,
				RecommendedPool: route,
				EffectiveEVUSD:  effectiveEV,
				MatchedItemID:   matchedID,
				BanditDecision:  bDecPtr,
			}
		}
	} else if s.Plan.EarlyStopEV && !pctx.BypassEVFloor && effectiveEV < s.Plan.MarginalEVFloorUSD {
		return ProbeDecision{
			Allowed:         false,
			Wave:            normWave,
			Reason:          "marginal_ev_below_floor",
			RemainingWave1:  remW1,
			RemainingTotal:  remTotal,
			RecommendedPool: route,
			EffectiveEVUSD:  effectiveEV,
			MatchedItemID:   matchedID,
		}
	}

	if normWave == 1 {
		itemGate := s.Plan.Wave1MaxItemCostUSD
		if isFiniteNonNegative(pctx.Wave1ItemGateScale) && pctx.Wave1ItemGateScale > 0 {
			scale := math.Min(2.0, math.Max(0.25, pctx.Wave1ItemGateScale))
			itemGate = roundMicro(itemGate * scale)
		}
		if pctx.BypassEVFloor {
			itemGate = math.Max(itemGate, math.Min(remW1, 2.50))
		}
		if costUSD > itemGate+microEpsilon {
			return ProbeDecision{
				Allowed:         false,
				Wave:            1,
				Reason:          "wave1_item_exceeds_scarcity_gate",
				RemainingWave1:  remW1,
				RemainingTotal:  remTotal,
				RecommendedPool: route,
				EffectiveEVUSD:  effectiveEV,
				MatchedItemID:   matchedID,
			}
		}
		if s.Wave1Spent+costUSD > s.Plan.Wave1CapUSD+microEpsilon {
			return ProbeDecision{
				Allowed:         false,
				Wave:            1,
				Reason:          "wave1_quota_exhausted_promote_to_wave2",
				RemainingWave1:  remW1,
				RemainingTotal:  remTotal,
				RecommendedPool: route,
				EffectiveEVUSD:  effectiveEV,
				MatchedItemID:   matchedID,
			}
		}
	}

	if strings.EqualFold(cleanMethod, MethodLogicChain) {
		cleanBranch := truncateUTF8(branchKey, maxBranchKeyBytes)
		if cleanBranch == "" {
			cleanBranch = "default"
		}
		st, ok := s.Branches[cleanBranch]
		if !ok {
			if len(s.Branches) >= maxTrackedBranches {
				return ProbeDecision{
					Allowed:         false,
					Wave:            normWave,
					Reason:          "max_tracked_branches_reached",
					RemainingWave1:  remW1,
					RemainingTotal:  remTotal,
					RecommendedPool: route,
					EffectiveEVUSD:  effectiveEV,
					MatchedItemID:   matchedID,
				}
			}
			st = &branchState{}
			s.Branches[cleanBranch] = st
		}
		if st.tripped {
			var escCopy *HITLTicket
			if st.ticket != nil {
				cp := cloneHITLTicket(*st.ticket)
				escCopy = &cp
			}
			return ProbeDecision{
				Allowed:         false,
				Wave:            normWave,
				Reason:          "m3_circuit_breaker_tripped",
				RemainingWave1:  remW1,
				RemainingTotal:  remTotal,
				RecommendedPool: route,
				EffectiveEVUSD:  effectiveEV,
				MatchedItemID:   matchedID,
				Escalation:      escCopy,
			}
		}

		cleanHyp := truncateUTF8(hypothesis, maxHypothesisBytes)
		if cleanHyp != "" && len(st.hypotheses) < maxBranchNotes {
			st.hypotheses = append(st.hypotheses, cleanHyp)
		}
		nextTurns := st.turns + 1
		var nextTokens int64
		if tokens > math.MaxInt64-st.tokens {
			nextTokens = math.MaxInt64
		} else {
			nextTokens = st.tokens + tokens
		}
		nextStalled := 0
		if st.turns > 0 && !madeProgress {
			nextStalled = st.stalled + 1
		}
		maxTurns := 4
		maxTokens := int64(16000)
		if madeProgress {
			if pctx.ExtraM3Turns > 0 {
				extraT := pctx.ExtraM3Turns
				if extraT > 4 {
					extraT = 4
				}
				maxTurns += extraT
			}
			if pctx.ExtraM3Tokens > 0 {
				extraTok := pctx.ExtraM3Tokens
				if extraTok > 32000 {
					extraTok = 32000
				}
				maxTokens += extraTok
			}
		}
		if nextTurns > maxTurns || nextTokens > maxTokens || nextStalled >= 2 {
			st.stalled = nextStalled
			ticket := HITLTicket{
				SessionID:  s.ID,
				BranchKey:  cleanBranch,
				Reason:     "m3_circuit_breaker_tripped",
				TurnsUsed:  st.turns,
				TokensUsed: st.tokens,
				Hypotheses: append([]string(nil), st.hypotheses...),
			}
			st.tripped = true
			storedTicket := cloneHITLTicket(ticket)
			st.ticket = &storedTicket
			s.Escalations = append(s.Escalations, cloneHITLTicket(ticket))
			retTicket := cloneHITLTicket(ticket)
			return ProbeDecision{
				Allowed:         false,
				Wave:            normWave,
				Reason:          ticket.Reason,
				RemainingWave1:  remW1,
				RemainingTotal:  remTotal,
				RecommendedPool: route,
				EffectiveEVUSD:  effectiveEV,
				MatchedItemID:   matchedID,
				Escalation:      &retTicket,
			}
		}
		st.turns = nextTurns
		st.tokens = nextTokens
		st.stalled = nextStalled
	}

	if normWave == 1 {
		s.Wave1Spent = roundMicro(s.Wave1Spent + costUSD)
	} else {
		s.Wave2Spent = roundMicro(s.Wave2Spent + costUSD)
	}
	remTotal = roundMicro(math.Max(0, s.Plan.TotalBudgetUSD-(s.Wave1Spent+s.Wave2Spent)))
	remW1 = roundMicro(math.Min(remTotal, math.Max(0, s.Plan.Wave1CapUSD-s.Wave1Spent)))
	s.banditEng.Observe(armKey, madeProgress, costUSD, remTotal, 0)

	var outEV float64
	if isFiniteNonNegative(pctx.EVMultiplier) && pctx.EVMultiplier > 0 && pctx.EVMultiplier != 1.0 {
		outEV = effectiveEV
	}
	return ProbeDecision{
		Allowed:         true,
		Wave:            normWave,
		Reason:          "authorized",
		RemainingWave1:  remW1,
		RemainingTotal:  remTotal,
		RecommendedPool: route,
		EffectiveEVUSD:  outEV,
		MatchedItemID:   matchedID,
		BanditDecision:  bDecPtr,
	}
}

func isFiniteNonNegative(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func roundMicro(v float64) float64 {
	return math.Round(v*1_000_000.0) / 1_000_000.0
}

func truncateUTF8(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxBytes {
		return strings.Clone(trimmed)
	}
	for maxBytes > 0 && !utf8.RuneStart(trimmed[maxBytes]) {
		maxBytes--
	}
	return strings.Clone(strings.TrimSpace(trimmed[:maxBytes]))
}

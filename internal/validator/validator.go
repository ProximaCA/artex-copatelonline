// Package validator provides independent HTTP evidence verification, CMDB-backed EV risk calibration, and wave budget enforcement.
package validator

import (
	"fmt"
	"math"
	"strings"
	"sync"

	"github.com/ProximaCA/artex-copatelonline/internal/planner"
)

// TierLow denotes non-critical public or informational assets.
const TierLow = "A1_LOW"

// TierMed denotes standard internal or authenticated application assets.
const TierMed = "A2_MED"

// TierCritical denotes crown-jewel payment, identity, or secret-store assets.
const TierCritical = "A3_CRITICAL"

// MethodKnownSig denotes signature or known-CVE checks.
const MethodKnownSig = "M1_KNOWN_SIG"

// MethodConfigEnum denotes configuration and access-control enumeration.
const MethodConfigEnum = "M2_CONFIG_ENUM"

// MethodLogicChain denotes multi-step business-logic or cross-layer dependency chains.
const MethodLogicChain = "M3_LOGIC_CHAIN"

const (
	maxTrackedBranches = 256
	maxBranchNotes     = 16
	microEpsilon       = 1e-9
)

// EvidenceBundle carries raw HTTP request/response artifacts attached to a candidate finding.
type EvidenceBundle struct {
	TargetURL      string            `json:"target_url"`
	Layer          string            `json:"layer"`
	Method         string            `json:"method"`
	AssetTier      string            `json:"asset_tier,omitempty"`
	HTTPMethod     string            `json:"http_method"`
	StatusCode     int               `json:"status_code"`
	RequestRaw     string            `json:"request_raw"`
	ResponseBody   string            `json:"response_body"`
	ResponseHeader map[string]string `json:"response_headers,omitempty"`
	ClaimedLossUSD float64           `json:"claimed_loss_usd,omitempty"`
	ChainDepth     int               `json:"chain_depth,omitempty"`
}

// Verdict reports whether an HTTP evidence bundle proves impact and provides calibrated EV risk metrics.
type Verdict struct {
	Accepted              bool     `json:"accepted"`
	Reason                string   `json:"reason"`
	ResolvedAssetTier     string   `json:"resolved_asset_tier"`
	CriticalityConfidence string   `json:"criticality_confidence"`
	CalibratedLossUSD     float64  `json:"calibrated_loss_usd"`
	ExpectedValueUSD      float64  `json:"expected_value_usd"`
	GoodhartRatio         float64  `json:"goodhart_ratio"`
	SignalsMatched        []string `json:"signals_matched,omitempty"`
}

// HITLTicket captures context for human escalation when a logic-chain worker hits the circuit breaker.
type HITLTicket struct {
	SessionID  string   `json:"session_id"`
	BranchKey  string   `json:"branch_key"`
	Reason     string   `json:"reason"`
	TurnsUsed  int      `json:"turns_used"`
	TokensUsed int64    `json:"tokens_used"`
	Hypotheses []string `json:"hypotheses,omitempty"`
}

// ProbeDecision reports whether a worker is allowed to spend budget on a candidate action.
type ProbeDecision struct {
	Allowed         bool        `json:"allowed"`
	Wave            int         `json:"wave"`
	Reason          string      `json:"reason"`
	RemainingWave1  float64     `json:"remaining_wave1_usd"`
	RemainingTotal  float64     `json:"remaining_total_usd"`
	RecommendedPool string      `json:"recommended_pool"`
	Escalation      *HITLTicket `json:"escalation,omitempty"`
}

var strongProofMarkers = []string{
	"\"role\":\"admin\"",
	"\"is_admin\":true",
	"root:x:0:0:",
	"aws_secret_access_key",
	"begin rsa private key",
	"vault_token",
	"x-proof-verified: true",
	"uid=0(root)",
	"database_url=",
	"stripe_live_",
}

var weakBannerOnlyMarkers = []string{
	"server: nginx",
	"x-powered-by:",
	"missing x-frame-options",
	"strict-transport-security",
}

// Evaluate verifies raw HTTP evidence and computes asset-calibrated Expected Value (EV).
func Evaluate(ev EvidenceBundle) Verdict {
	tier, confidence := resolveCriticality(ev.TargetURL, ev.AssetTier)
	targetClean := strings.TrimSpace(ev.TargetURL)
	methodClean := strings.TrimSpace(ev.HTTPMethod)
	reqClean := strings.TrimSpace(ev.RequestRaw)
	bodyLower := strings.ToLower(strings.TrimSpace(ev.ResponseBody))

	if targetClean == "" || methodClean == "" || reqClean == "" || ev.StatusCode < 200 || ev.StatusCode > 599 {
		return Verdict{
			Accepted:              false,
			Reason:                "missing target_url, http_method, raw HTTP request, or valid HTTP status code in evidence bundle",
			ResolvedAssetTier:     tier,
			CriticalityConfidence: confidence,
		}
	}
	if ev.StatusCode >= 300 && ev.StatusCode != 500 {
		return Verdict{
			Accepted:              false,
			Reason:                fmt.Sprintf("non-exploitable HTTP status %d without state-change proof", ev.StatusCode),
			ResolvedAssetTier:     tier,
			CriticalityConfidence: confidence,
		}
	}

	var signals []string
	for _, marker := range strongProofMarkers {
		if strings.Contains(bodyLower, marker) {
			signals = append(signals, marker)
		}
	}
	for k, v := range ev.ResponseHeader {
		pair := strings.ToLower(k + ": " + v)
		if strings.Contains(pair, "x-proof-verified: true") || strings.Contains(pair, "x-internal-secret") {
			signals = append(signals, strings.ToLower(k))
		}
	}

	if len(signals) == 0 {
		for _, weak := range weakBannerOnlyMarkers {
			if strings.Contains(bodyLower, weak) {
				return Verdict{
					Accepted:              false,
					Reason:                "banner-only or missing-header noise rejected (zero exploit proof)",
					ResolvedAssetTier:     tier,
					CriticalityConfidence: confidence,
				}
			}
		}
		if len(bodyLower) < 24 {
			return Verdict{
				Accepted:              false,
				Reason:                "response body lacks verifiable impact indicators",
				ResolvedAssetTier:     tier,
				CriticalityConfidence: confidence,
			}
		}
		return Verdict{
			Accepted:              false,
			Reason:                "no concrete exploitation indicator matched in HTTP response",
			ResolvedAssetTier:     tier,
			CriticalityConfidence: confidence,
		}
	}

	baseLoss := layerBaseLoss(ev.Layer)
	mult := tierMultiplier(tier)
	prior := methodPrior(ev.Method)
	chainDiscount := 1.0
	if ev.ChainDepth > 1 {
		depth := ev.ChainDepth
		if depth > 10 {
			depth = 10
		}
		chainDiscount = math.Pow(0.85, float64(depth-1))
	}

	calibratedLoss := math.Round(baseLoss * mult)
	expectedVal := math.Round(calibratedLoss * prior * chainDiscount)
	gh := 1.0
	if !math.IsNaN(ev.ClaimedLossUSD) && !math.IsInf(ev.ClaimedLossUSD, 0) && ev.ClaimedLossUSD > 0 && calibratedLoss > 0 {
		gh = math.Min(1000.0, math.Round((ev.ClaimedLossUSD/calibratedLoss)*100.0)/100.0)
	}

	return Verdict{
		Accepted:              true,
		Reason:                "verified concrete HTTP exploitation proof",
		ResolvedAssetTier:     tier,
		CriticalityConfidence: confidence,
		CalibratedLossUSD:     calibratedLoss,
		ExpectedValueUSD:      expectedVal,
		GoodhartRatio:         gh,
		SignalsMatched:        signals,
	}
}

func resolveCriticality(targetURL, explicitTier string) (tier, confidence string) {
	switch strings.ToUpper(strings.TrimSpace(explicitTier)) {
	case TierLow:
		return TierLow, "high"
	case TierMed:
		return TierMed, "high"
	case TierCritical:
		return TierCritical, "high"
	}

	u := strings.ToLower(targetURL)
	switch {
	case strings.Contains(u, "vault") || strings.Contains(u, "auth") || strings.Contains(u, "iam") || strings.Contains(u, "pay") || strings.Contains(u, "billing") || strings.Contains(u, "admin"):
		return TierCritical, "medium"
	case strings.Contains(u, "api") || strings.Contains(u, "internal") || strings.Contains(u, "graphql"):
		return TierMed, "medium"
	case strings.Contains(u, "static") || strings.Contains(u, "blog") || strings.Contains(u, "docs") || strings.Contains(u, "cdn"):
		return TierLow, "medium"
	default:
		return TierMed, "low"
	}
}

func layerBaseLoss(layer string) float64 {
	switch strings.ToUpper(strings.TrimSpace(layer)) {
	case planner.LayerWeb:
		return 65000.0
	case planner.LayerBackend:
		return 200000.0
	case planner.LayerInfra:
		return 450000.0
	case planner.LayerSupplyAccess:
		return 900000.0
	default:
		return 150000.0
	}
}

func tierMultiplier(tier string) float64 {
	switch tier {
	case TierLow:
		return 0.25
	case TierCritical:
		return 4.0
	default:
		return 1.0
	}
}

func methodPrior(method string) float64 {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case MethodKnownSig:
		return 0.85
	case MethodConfigEnum:
		return 0.65
	case MethodLogicChain:
		return 0.45
	default:
		return 0.60
	}
}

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
	mu          sync.Mutex
	ID          string
	Plan        planner.SwarmPlan
	Wave1Spent  float64
	Wave2Spent  float64
	Branches    map[string]*branchState
	Escalations []HITLTicket
}

// NewSession constructs a thread-safe runtime guard session from a computed SwarmPlan.
func NewSession(id string, plan planner.SwarmPlan) *Session {
	return &Session{
		ID:       id,
		Plan:     plan,
		Branches: make(map[string]*branchState),
	}
}

// SessionSnapshot provides a read-only view of a Session's live spend and escalations.
type SessionSnapshot struct {
	ID             string            `json:"id"`
	Plan           planner.SwarmPlan `json:"plan"`
	Wave1SpentUSD  float64           `json:"wave1_spent_usd"`
	Wave2SpentUSD  float64           `json:"wave2_spent_usd"`
	RemainingWave1 float64           `json:"remaining_wave1_usd"`
	RemainingTotal float64           `json:"remaining_total_usd"`
	ActiveBranches int               `json:"active_branches"`
	Escalations    []HITLTicket      `json:"escalations,omitempty"`
}

// Snapshot returns a thread-safe copy of the session's current spend and circuit-breaker state.
func (s *Session) Snapshot() SessionSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	esc := make([]HITLTicket, len(s.Escalations))
	copy(esc, s.Escalations)
	remTotal := roundMicro(math.Max(0, s.Plan.TotalBudgetUSD-(s.Wave1Spent+s.Wave2Spent)))
	remW1 := roundMicro(math.Min(remTotal, math.Max(0, s.Plan.Wave1CapUSD-s.Wave1Spent)))

	return SessionSnapshot{
		ID:             s.ID,
		Plan:           s.Plan,
		Wave1SpentUSD:  s.Wave1Spent,
		Wave2SpentUSD:  s.Wave2Spent,
		RemainingWave1: remW1,
		RemainingTotal: remTotal,
		ActiveBranches: len(s.Branches),
		Escalations:    esc,
	}
}

// Authorize checks whether a proposed worker step may execute under Wave 1/2 caps, EV floor, and M3 circuit limits.
func (s *Session) Authorize(wave int, method, assetTier, branchKey string, costUSD, estimatedEV float64, tokens int64, madeProgress bool, hypothesis string) ProbeDecision {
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

	if (s.Wave1Spent+s.Wave2Spent)+costUSD > s.Plan.TotalBudgetUSD+microEpsilon {
		return ProbeDecision{
			Allowed:         false,
			Wave:            normWave,
			Reason:          "total_budget_exhausted",
			RemainingWave1:  remW1,
			RemainingTotal:  remTotal,
			RecommendedPool: route,
		}
	}

	if s.Plan.EarlyStopEV && estimatedEV < s.Plan.MarginalEVFloorUSD {
		return ProbeDecision{
			Allowed:         false,
			Wave:            normWave,
			Reason:          "marginal_ev_below_floor",
			RemainingWave1:  remW1,
			RemainingTotal:  remTotal,
			RecommendedPool: route,
		}
	}

	if normWave == 1 {
		if costUSD > s.Plan.Wave1MaxItemCostUSD+microEpsilon {
			return ProbeDecision{
				Allowed:         false,
				Wave:            1,
				Reason:          "wave1_item_exceeds_scarcity_gate",
				RemainingWave1:  remW1,
				RemainingTotal:  remTotal,
				RecommendedPool: route,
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
			}
		}
	}

	if strings.EqualFold(cleanMethod, MethodLogicChain) {
		cleanBranch := strings.TrimSpace(branchKey)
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
				}
			}
			st = &branchState{}
			s.Branches[cleanBranch] = st
		}
		if st.tripped {
			return ProbeDecision{
				Allowed:         false,
				Wave:            normWave,
				Reason:          "m3_circuit_breaker_tripped",
				RemainingWave1:  remW1,
				RemainingTotal:  remTotal,
				RecommendedPool: route,
				Escalation:      st.ticket,
			}
		}

		st.turns++
		if tokens > math.MaxInt64-st.tokens {
			st.tokens = math.MaxInt64
		} else {
			st.tokens += tokens
		}
		if hypothesis != "" && len(st.hypotheses) < maxBranchNotes {
			st.hypotheses = append(st.hypotheses, hypothesis)
		}
		if madeProgress {
			st.stalled = 0
		} else {
			st.stalled++
		}
		if st.turns > 4 || st.tokens > 16000 || st.stalled >= 2 {
			ticket := HITLTicket{
				SessionID:  s.ID,
				BranchKey:  cleanBranch,
				Reason:     "m3_circuit_breaker_tripped",
				TurnsUsed:  st.turns,
				TokensUsed: st.tokens,
				Hypotheses: append([]string(nil), st.hypotheses...),
			}
			st.tripped = true
			st.ticket = &ticket
			s.Escalations = append(s.Escalations, ticket)
			return ProbeDecision{
				Allowed:         false,
				Wave:            normWave,
				Reason:          ticket.Reason,
				RemainingWave1:  remW1,
				RemainingTotal:  remTotal,
				RecommendedPool: route,
				Escalation:      &ticket,
			}
		}
	}

	if normWave == 1 {
		s.Wave1Spent = roundMicro(s.Wave1Spent + costUSD)
	} else {
		s.Wave2Spent = roundMicro(s.Wave2Spent + costUSD)
	}
	remTotal = roundMicro(math.Max(0, s.Plan.TotalBudgetUSD-(s.Wave1Spent+s.Wave2Spent)))
	remW1 = roundMicro(math.Min(remTotal, math.Max(0, s.Plan.Wave1CapUSD-s.Wave1Spent)))

	return ProbeDecision{
		Allowed:         true,
		Wave:            normWave,
		Reason:          "authorized",
		RemainingWave1:  remW1,
		RemainingTotal:  remTotal,
		RecommendedPool: route,
	}
}

func isFiniteNonNegative(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func roundMicro(v float64) float64 {
	return math.Round(v*1_000_000.0) / 1_000_000.0
}

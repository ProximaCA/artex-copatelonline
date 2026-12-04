// Package validator provides independent HTTP evidence verification, CMDB-backed EV risk calibration, and wave budget enforcement.
package validator

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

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
	maxBranchKeyBytes  = 128
	maxHypothesisBytes = 512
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

// UnmarshalJSON decodes EvidenceBundle while accepting common agent field aliases (target/url, verb, status, request, response/body).
func (b *EvidenceBundle) UnmarshalJSON(data []byte) error {
	type alias EvidenceBundle
	aux := struct {
		*alias
		Target   string `json:"target"`
		URL      string `json:"url"`
		Verb     string `json:"verb"`
		Status   *int   `json:"status"`
		Request  string `json:"request"`
		Response string `json:"response"`
		Body     string `json:"body"`
	}{
		alias: (*alias)(b),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if strings.TrimSpace(b.TargetURL) == "" {
		switch {
		case strings.TrimSpace(aux.Target) != "":
			b.TargetURL = aux.Target
		case strings.TrimSpace(aux.URL) != "":
			b.TargetURL = aux.URL
		}
	}
	if strings.TrimSpace(b.HTTPMethod) == "" && strings.TrimSpace(aux.Verb) != "" {
		b.HTTPMethod = aux.Verb
	}
	if b.StatusCode == 0 && aux.Status != nil {
		b.StatusCode = *aux.Status
	}
	if b.RequestRaw == "" && aux.Request != "" {
		b.RequestRaw = aux.Request
	}
	if b.ResponseBody == "" {
		switch {
		case aux.Response != "":
			b.ResponseBody = aux.Response
		case aux.Body != "":
			b.ResponseBody = aux.Body
		}
	}
	return nil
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

type proofRule struct {
	label      string
	re         *regexp.Regexp
	allowInput bool
}

var strongProofRules = []proofRule{
	{label: "\"role\":\"admin\"", re: regexp.MustCompile(`(?i)"role"\s*:\s*"admin"`), allowInput: true},
	{label: "\"is_admin\":true", re: regexp.MustCompile(`(?i)"is_admin"\s*:\s*true\b`), allowInput: true},
	{label: "root:x:0:0:", re: regexp.MustCompile(`(?i)root:x:0:0:`)},
	{label: "aws_secret_access_key", re: regexp.MustCompile(`(?i)(?:"aws_secret_access_key"\s*:\s*"[^"\s]{8,}"|aws_secret_access_key\s*=\s*[^\s"']{8,})`)},
	{label: "begin rsa private key", re: regexp.MustCompile(`(?i)begin (?:rsa |ec |openssh )?private key`)},
	{label: "vault_token", re: regexp.MustCompile(`(?i)(?:"vault_token"\s*:\s*"[^"\s]{4,}"|vault_token\s*=\s*[^\s"']{4,})`)},
	{label: "x-proof-verified: true", re: regexp.MustCompile(`(?i)x-proof-verified\s*:\s*true\b`)},
	{label: "uid=0(root)", re: regexp.MustCompile(`(?i)uid=0\(root\)`)},
	{label: "database_url=", re: regexp.MustCompile(`(?i)(?:"database_url"\s*:\s*"[a-z0-9+.-]+://[^"\s]+"|database_url\s*=\s*[a-z0-9+.-]+://[^\s"']+)`)},
	{label: "stripe_live_", re: regexp.MustCompile(`(?i)\b(?:stripe_live_|sk_live_)[a-z0-9]{6,}`)},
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
	reqLower := strings.ToLower(reqClean)
	bodyRaw := strings.TrimSpace(ev.ResponseBody)
	bodyLower := strings.ToLower(bodyRaw)

	if targetClean == "" || methodClean == "" || reqClean == "" || ev.StatusCode < 200 || ev.StatusCode > 599 {
		return Verdict{
			Accepted:              false,
			Reason:                "missing target_url, http_method, raw HTTP request, or valid HTTP status code in evidence bundle",
			ResolvedAssetTier:     tier,
			CriticalityConfidence: confidence,
		}
	}
	if ev.StatusCode >= 300 {
		return Verdict{
			Accepted:              false,
			Reason:                fmt.Sprintf("non-exploitable HTTP status %d without state-change proof", ev.StatusCode),
			ResolvedAssetTier:     tier,
			CriticalityConfidence: confidence,
		}
	}
	if isErrorOnlyJSON(bodyRaw) {
		return Verdict{
			Accepted:              false,
			Reason:                "error response body lacks state-change or disclosure proof",
			ResolvedAssetTier:     tier,
			CriticalityConfidence: confidence,
		}
	}

	var signals []string
	for _, rule := range strongProofRules {
		matched := rule.re.FindString(bodyRaw)
		if matched == "" {
			continue
		}
		if strings.Contains(reqLower, strings.ToLower(matched)) {
			if !rule.allowInput || !isValidNonErrorJSONObject(bodyRaw) {
				continue
			}
		}
		signals = append(signals, rule.label)
	}
	for k, v := range ev.ResponseHeader {
		kClean := strings.ToLower(strings.TrimSpace(k))
		vClean := strings.TrimSpace(v)
		if (kClean == "x-proof-verified" && strings.EqualFold(vClean, "true")) ||
			(kClean == "x-internal-secret" && len(vClean) >= 4 && !strings.Contains(reqLower, strings.ToLower(vClean))) {
			signals = append(signals, kClean)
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

	raw := strings.TrimSpace(targetURL)
	if raw == "" {
		return TierMed, "low"
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return TierMed, "low"
	}

	hostTokens := tokenizeAlphaNum(parsed.Hostname())
	pathTokens := tokenizeAlphaNum(parsed.Path)

	criticalTokens := []string{"vault", "auth", "oauth", "sso", "iam", "pay", "payments", "billing", "admin"}
	medTokens := []string{"api", "internal", "graphql"}
	lowTokens := []string{"static", "blog", "docs", "cdn"}

	switch {
	case hasAnyToken(hostTokens, criticalTokens):
		return TierCritical, "medium"
	case hasAnyToken(hostTokens, lowTokens):
		return TierLow, "medium"
	case hasAnyToken(pathTokens, criticalTokens):
		return TierCritical, "medium"
	case hasAnyToken(hostTokens, medTokens) || hasAnyToken(pathTokens, medTokens):
		return TierMed, "medium"
	case hasAnyToken(pathTokens, lowTokens):
		return TierLow, "medium"
	default:
		return TierMed, "low"
	}
}

func tokenizeAlphaNum(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
}

func hasAnyToken(tokens, candidates []string) bool {
	for _, tok := range tokens {
		if slices.Contains(candidates, tok) {
			return true
		}
	}
	return false
}

func isErrorOnlyJSON(body string) bool {
	if !strings.HasPrefix(body, "{") {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(body), &obj); err != nil {
		return false
	}
	if dataVal, hasData := obj["data"]; hasData && dataVal != nil {
		return false
	}
	if errVal, ok := obj["error"]; ok && errVal != nil && errVal != "" && errVal != false {
		return true
	}
	if errsVal, ok := obj["errors"]; ok && errsVal != nil {
		if list, isSlice := errsVal.([]any); !isSlice || len(list) > 0 {
			return true
		}
	}
	return false
}

func isValidNonErrorJSONObject(body string) bool {
	if !strings.HasPrefix(body, "{") || isErrorOnlyJSON(body) {
		return false
	}
	var obj map[string]any
	return json.Unmarshal([]byte(body), &obj) == nil && len(obj) > 0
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
	mu                sync.Mutex
	ID                string
	Plan              planner.SwarmPlan
	TargetURL         string
	ProjectSlug       string
	DispatchedToARTEX bool
	ARTEXTaskID       string
	Wave1Spent        float64
	Wave2Spent        float64
	Branches          map[string]*branchState
	Escalations       []HITLTicket
}

// NewSession constructs a thread-safe runtime guard session from a computed SwarmPlan.
func NewSession(id string, plan planner.SwarmPlan) *Session {
	plan.ActiveLayers = slices.Clone(plan.ActiveLayers)
	return &Session{
		ID:       id,
		Plan:     plan,
		Branches: make(map[string]*branchState),
	}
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
}

// Snapshot returns a thread-safe copy of the session's current spend and circuit-breaker state.
func (s *Session) Snapshot() SessionSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	esc := make([]HITLTicket, len(s.Escalations))
	for i, e := range s.Escalations {
		esc[i] = cloneHITLTicket(e)
	}
	planCopy := s.Plan
	planCopy.ActiveLayers = slices.Clone(s.Plan.ActiveLayers)
	remTotal := roundMicro(math.Max(0, s.Plan.TotalBudgetUSD-(s.Wave1Spent+s.Wave2Spent)))
	remW1 := roundMicro(math.Min(remTotal, math.Max(0, s.Plan.Wave1CapUSD-s.Wave1Spent)))

	return SessionSnapshot{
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
}

func cloneHITLTicket(t HITLTicket) HITLTicket {
	t.Hypotheses = slices.Clone(t.Hypotheses)
	return t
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

	if !s.Plan.EnableChains && (normWave >= 2 || strings.EqualFold(cleanMethod, MethodLogicChain)) {
		return ProbeDecision{
			Allowed:         false,
			Wave:            normWave,
			Reason:          "chains_disabled_by_plan",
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
		if nextTurns > 4 || nextTokens > 16000 || nextStalled >= 2 {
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

// Package validator provides independent HTTP evidence verification, CMDB-backed EV risk calibration, and wave budget enforcement.
package validator

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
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
	maxProbeCostUSD    = 1_000_000_000.0
	maxProbeEVUSD      = 1_000_000_000_000.0
)

// ControlSample captures an unauthenticated or cross-principal baseline HTTP response for differential proof verification.
type ControlSample struct {
	StatusCode   int    `json:"status_code"`
	ResponseBody string `json:"response_body"`
	PrincipalID  string `json:"principal_id,omitempty"`
}

// EvidenceBundle carries raw HTTP request/response artifacts attached to a candidate finding.
type EvidenceBundle struct {
	TargetURL         string            `json:"target_url"`
	Layer             string            `json:"layer"`
	Method            string            `json:"method"`
	AssetTier         string            `json:"asset_tier,omitempty"`
	HTTPMethod        string            `json:"http_method"`
	StatusCode        int               `json:"status_code"`
	RequestRaw        string            `json:"request_raw"`
	ResponseBody      string            `json:"response_body"`
	ResponseHeader    map[string]string `json:"response_headers,omitempty"`
	Baseline          *ControlSample    `json:"baseline,omitempty"`
	SecondControlBody string            `json:"second_control_body,omitempty"`
	ClaimedLossUSD    float64           `json:"claimed_loss_usd,omitempty"`
	ChainDepth        int               `json:"chain_depth,omitempty"`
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
	Accepted              bool           `json:"accepted"`
	Reason                string         `json:"reason"`
	ResolvedAssetTier     string         `json:"resolved_asset_tier"`
	CriticalityConfidence string         `json:"criticality_confidence"`
	CalibratedLossUSD     float64        `json:"calibrated_loss_usd"`
	ExpectedValueUSD      float64        `json:"expected_value_usd"`
	GoodhartRatio         float64        `json:"goodhart_ratio"`
	SignalsMatched        []string       `json:"signals_matched,omitempty"`
	Warnings              []string       `json:"warnings,omitempty"`
	Receipt               *proof.Receipt `json:"receipt,omitempty"`
	ReceiptError          string         `json:"receipt_error,omitempty"`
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

// ProbeContext carries optional ProjectMemory and RCI HarnessPolicy modulations into Session.AuthorizeWithContext.
type ProbeContext struct {
	EVMultiplier       float64 `json:"ev_multiplier,omitempty"`
	BypassEVFloor      bool    `json:"bypass_ev_floor,omitempty"`
	Wave1ItemGateScale float64 `json:"wave1_item_gate_scale,omitempty"`
	ForceWave2Promote  bool    `json:"force_wave2_promote,omitempty"`
	ExtraM3Turns       int     `json:"extra_m3_turns,omitempty"`
	ExtraM3Tokens      int64   `json:"extra_m3_tokens,omitempty"`
	CooldownBlocked    bool    `json:"cooldown_blocked,omitempty"`
	MatchedItemID      string  `json:"matched_item_id,omitempty"`
	Layer              string  `json:"layer,omitempty"`
	ChainDepth         int     `json:"chain_depth,omitempty"`
	ChainDeltaEV       float64 `json:"chain_delta_ev,omitempty"`
}

// ProbeDecision reports whether a worker is allowed to spend budget on a candidate action.
type ProbeDecision struct {
	Allowed         bool             `json:"allowed"`
	Wave            int              `json:"wave"`
	Reason          string           `json:"reason"`
	RemainingWave1  float64          `json:"remaining_wave1_usd"`
	RemainingTotal  float64          `json:"remaining_total_usd"`
	RecommendedPool string           `json:"recommended_pool"`
	EffectiveEVUSD  float64          `json:"effective_ev_usd,omitempty"`
	MatchedItemID   string           `json:"matched_item_id,omitempty"`
	Escalation      *HITLTicket      `json:"escalation,omitempty"`
	BanditDecision  *bandit.Decision `json:"bandit_decision,omitempty"`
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

var (
	awsSTSKeyRe     = regexp.MustCompile(`(?i)"AccessKeyId"\s*:\s*"((?:ASIA|AKIA)[A-Z0-9]{12,})"`)
	awsSTSSecRe     = regexp.MustCompile(`(?i)"SecretAccessKey"\s*:\s*"[^"\s]{16,}"`)
	jwtTokenRe      = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	k8sSecretKindRe = regexp.MustCompile(`(?i)"kind"\s*:\s*"secret(?:list)?"`)
)

// EvalOptions configures optional RCI policy constraints and cryptographic proof sealing during HTTP evidence evaluation.
type EvalOptions struct {
	RequireBaselineProof bool
	ProofVault           *proof.Vault
	ProjectSlug          string
	ExplorationID        string
	WireWitness          *proof.WireWitness
}

// Evaluate verifies raw HTTP evidence and computes asset-calibrated Expected Value (EV).
func Evaluate(ev EvidenceBundle) Verdict {
	return EvaluateWithOptions(ev, EvalOptions{})
}

// EvaluateWithOptions verifies raw HTTP evidence while enforcing optional RCI policy constraints and sealing a ProofReceipt when configured.
func EvaluateWithOptions(ev EvidenceBundle, opts EvalOptions) Verdict {
	v := evaluateCore(ev, opts)
	return sealVerdictIfConfigured(ev, v, opts)
}

func sealVerdictIfConfigured(ev EvidenceBundle, v Verdict, opts EvalOptions) Verdict {
	if opts.ProofVault == nil {
		return v
	}
	var base *proof.BaselineInput
	if ev.Baseline != nil {
		base = &proof.BaselineInput{
			StatusCode:   ev.Baseline.StatusCode,
			ResponseBody: ev.Baseline.ResponseBody,
			PrincipalID:  ev.Baseline.PrincipalID,
		}
	}
	var respHeaders map[string]string
	if len(ev.ResponseHeader) > 0 {
		respHeaders = maps.Clone(ev.ResponseHeader)
	}
	rec, err := opts.ProofVault.Append(proof.AppendInput{
		Evidence: proof.EvidenceInput{
			TargetURL:       ev.TargetURL,
			Layer:           ev.Layer,
			Method:          ev.Method,
			HTTPMethod:      ev.HTTPMethod,
			StatusCode:      ev.StatusCode,
			RequestRaw:      ev.RequestRaw,
			ResponseBody:    ev.ResponseBody,
			ResponseHeaders: respHeaders,
			Baseline:        base,
		},
		Verdict: proof.VerdictInput{
			Accepted:              v.Accepted,
			Reason:                v.Reason,
			ResolvedAssetTier:     v.ResolvedAssetTier,
			CriticalityConfidence: v.CriticalityConfidence,
			CalibratedLossUSD:     v.CalibratedLossUSD,
			ExpectedValueUSD:      v.ExpectedValueUSD,
			GoodhartRatio:         v.GoodhartRatio,
			SignalsMatched:        slices.Clone(v.SignalsMatched),
		},
		WireWitness: opts.WireWitness,
	})
	if err != nil {
		v.Accepted = false
		v.CalibratedLossUSD = 0
		v.ExpectedValueUSD = 0
		v.GoodhartRatio = 0
		v.Receipt = nil
		v.ReceiptError = err.Error()
		v.Reason = "proof vault sealing failed"
		return v
	}
	v.Receipt = &rec
	return v
}

func evaluateCore(ev EvidenceBundle, opts EvalOptions) Verdict {
	var warnings []string
	if normLayer, w := NormalizeLayer(ev.Layer); normLayer != "" {
		ev.Layer = normLayer
		if w != "" {
			warnings = append(warnings, w)
		}
	} else if w != "" {
		warnings = append(warnings, w)
	}
	if normMethod, w := NormalizeMethod(ev.Method); normMethod != "" {
		ev.Method = normMethod
		if w != "" {
			warnings = append(warnings, w)
		}
	} else if w != "" {
		warnings = append(warnings, w)
	}

	tier, confidence := resolveCriticality(ev.TargetURL, ev.AssetTier)
	targetClean := strings.TrimSpace(ev.TargetURL)
	methodClean := strings.TrimSpace(ev.HTTPMethod)
	reqClean := strings.TrimSpace(ev.RequestRaw)
	bodyRaw := strings.TrimSpace(ev.ResponseBody)
	bodyLower := strings.ToLower(bodyRaw)

	if targetClean == "" || methodClean == "" || reqClean == "" || ev.StatusCode < 200 || ev.StatusCode > 599 {
		return Verdict{
			Accepted:              false,
			Reason:                "missing target_url, http_method, raw HTTP request, or valid HTTP status code in evidence bundle",
			ResolvedAssetTier:     tier,
			CriticalityConfidence: confidence,
			Warnings:              warnings,
		}
	}
	if ev.StatusCode >= 300 {
		return Verdict{
			Accepted:              false,
			Reason:                fmt.Sprintf("non-exploitable HTTP status %d without state-change proof", ev.StatusCode),
			ResolvedAssetTier:     tier,
			CriticalityConfidence: confidence,
			Warnings:              warnings,
		}
	}
	if isErrorOnlyJSON(bodyRaw) {
		return Verdict{
			Accepted:              false,
			Reason:                "error response body lacks state-change or disclosure proof",
			ResolvedAssetTier:     tier,
			CriticalityConfidence: confidence,
			Warnings:              warnings,
		}
	}

	reqUnescaped := reqClean
	if unesc, err := url.QueryUnescape(reqClean); err == nil {
		reqUnescaped = unesc
	}
	reqSearchLower := strings.ToLower(reqClean + "\n" + reqUnescaped)

	var signals []string
	for _, rule := range strongProofRules {
		matched := rule.re.FindString(bodyRaw)
		if matched == "" {
			continue
		}
		reflected := strings.Contains(reqSearchLower, strings.ToLower(matched)) ||
			rule.re.MatchString(reqClean) ||
			rule.re.MatchString(reqUnescaped)
		if reflected {
			if !rule.allowInput || !hasDifferentialMassAssignmentProof(ev, bodyRaw, rule.re) {
				continue
			}
		}
		signals = append(signals, rule.label)
	}
	for k, v := range ev.ResponseHeader {
		kClean := strings.ToLower(strings.TrimSpace(k))
		vClean := strings.TrimSpace(v)
		if (kClean == "x-proof-verified" && strings.EqualFold(vClean, "true")) ||
			(kClean == "x-internal-secret" && len(vClean) >= 4 && !strings.Contains(reqSearchLower, strings.ToLower(vClean))) {
			signals = append(signals, kClean)
		}
	}
	for _, sig := range verifyStructuredProofs(ev, targetClean, methodClean, reqClean, reqSearchLower, bodyRaw) {
		if !slices.Contains(signals, sig) {
			signals = append(signals, sig)
		}
	}

	if opts.RequireBaselineProof && len(signals) > 0 && !hasSelfEvidentProofSignal(signals) && !hasMeaningfulBaseline(ev, bodyRaw) {
		return Verdict{
			Accepted:              false,
			Reason:                "rci policy require_baseline_proof demands a differential baseline ControlSample for role, header, or CORS proofs",
			ResolvedAssetTier:     tier,
			CriticalityConfidence: confidence,
			Warnings:              warnings,
		}
	}

	if len(signals) == 0 {
		if isGraphQLIntrospectionOnly(bodyRaw) {
			return Verdict{
				Accepted:              false,
				Reason:                "graphql introspection-only response lacks data exposure proof",
				ResolvedAssetTier:     tier,
				CriticalityConfidence: confidence,
				Warnings:              warnings,
			}
		}
		for _, weak := range weakBannerOnlyMarkers {
			if strings.Contains(bodyLower, weak) {
				return Verdict{
					Accepted:              false,
					Reason:                "banner-only or missing-header noise rejected (zero exploit proof)",
					ResolvedAssetTier:     tier,
					CriticalityConfidence: confidence,
					Warnings:              warnings,
				}
			}
		}
		if len(bodyLower) < 24 {
			return Verdict{
				Accepted:              false,
				Reason:                "response body lacks verifiable impact indicators",
				ResolvedAssetTier:     tier,
				CriticalityConfidence: confidence,
				Warnings:              warnings,
			}
		}
		if ev.StatusCode == 200 &&
			ev.Baseline != nil && ev.Baseline.StatusCode == 200 &&
			strings.TrimSpace(ev.Baseline.PrincipalID) == "" {
			return Verdict{
				Accepted:              false,
				Reason:                "same-status 200 differential requires baseline.principal_id to verify cross-tenant BOLA (pass second_control_capture_id or second_control_body if dynamic timestamps/nonces differ)",
				ResolvedAssetTier:     tier,
				CriticalityConfidence: confidence,
				Warnings:              warnings,
			}
		}
		return Verdict{
			Accepted:              false,
			Reason:                "no concrete exploitation indicator matched in HTTP response",
			ResolvedAssetTier:     tier,
			CriticalityConfidence: confidence,
			Warnings:              warnings,
		}
	}

	if strings.TrimSpace(ev.AssetTier) == "" && hasCrownJewelSignal(signals) {
		tier = TierCritical
		confidence = "high"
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
		Warnings:              warnings,
	}
}

// NormalizeLayer maps common LLM layer synonyms (e.g. "WEB", "API", "BACKEND", "INFRA", "SUPPLY")
// to canonical stack layers while returning a non-blocking warning instead of failing closed.
func NormalizeLayer(raw string) (canonical string, warning string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	upper := strings.ToUpper(strings.ReplaceAll(trimmed, "-", "_"))
	switch upper {
	case planner.LayerWeb, planner.LayerBackend, planner.LayerInfra, planner.LayerSupplyAccess:
		return upper, ""
	case "WEB", "FRONTEND", "CLIENT", "UI", "L1":
		return planner.LayerWeb, fmt.Sprintf("normalized layer %q -> %q", trimmed, planner.LayerWeb)
	case "API", "BACKEND", "APP", "APPLICATION", "SERVICE", "GRAPHQL", "REST", "L2":
		return planner.LayerBackend, fmt.Sprintf("normalized layer %q -> %q", trimmed, planner.LayerBackend)
	case "INFRA", "INFRASTRUCTURE", "CLOUD", "NETWORK", "K8S", "KUBERNETES", "L3":
		return planner.LayerInfra, fmt.Sprintf("normalized layer %q -> %q", trimmed, planner.LayerInfra)
	case "SUPPLY", "SUPPLY_ACCESS", "SUPPLY_CHAIN", "IAM", "SECRETS", "AUTH", "STORAGE", "L4":
		return planner.LayerSupplyAccess, fmt.Sprintf("normalized layer %q -> %q", trimmed, planner.LayerSupplyAccess)
	default:
		return trimmed, fmt.Sprintf("unrecognized layer %q; using default loss calibration", trimmed)
	}
}

// NormalizeMethod maps common LLM method/vulnerability synonyms (e.g. "IDOR"/"BOLA"->"authz",
// "SQLI"->"injection", "SSRF"->"ssrf") to canonical categories with non-blocking warnings.
func NormalizeMethod(raw string) (canonical string, warning string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	upper := strings.ToUpper(strings.ReplaceAll(trimmed, "-", "_"))
	switch upper {
	case MethodKnownSig, MethodConfigEnum, MethodLogicChain:
		return upper, ""
	case "KNOWN_SIG", "KNOWN_CVE", "CVE", "M1":
		return MethodKnownSig, fmt.Sprintf("normalized method %q -> %q", trimmed, MethodKnownSig)
	case "CONFIG_ENUM", "CONFIG", "ENUM", "M2":
		return MethodConfigEnum, fmt.Sprintf("normalized method %q -> %q", trimmed, MethodConfigEnum)
	case "LOGIC_CHAIN", "CHAIN", "LOGIC", "M3":
		return MethodLogicChain, fmt.Sprintf("normalized method %q -> %q", trimmed, MethodLogicChain)
	}
	lower := strings.ToLower(strings.ReplaceAll(trimmed, "-", "_"))
	switch lower {
	case "authz", "injection", "ssrf", "authn", "cors", "race":
		return lower, ""
	case "idor", "bola", "bfla", "auth_bypass", "broken_access", "access_control":
		return "authz", fmt.Sprintf("normalized method %q -> %q", trimmed, "authz")
	case "sqli", "sql_injection", "nosqli", "cmdi", "rce", "ssti", "xss":
		return "injection", fmt.Sprintf("normalized method %q -> %q", trimmed, "injection")
	case "oob", "callback", "metadata":
		return "ssrf", fmt.Sprintf("normalized method %q -> %q", trimmed, "ssrf")
	case "jwt", "oauth", "session", "auth":
		return "authn", fmt.Sprintf("normalized method %q -> %q", trimmed, "authn")
	case "csrf", "open_redirect":
		return "cors", fmt.Sprintf("normalized method %q -> %q", trimmed, "cors")
	case "toctou", "race_condition", "double_spend":
		return "race", fmt.Sprintf("normalized method %q -> %q", trimmed, "race")
	default:
		return trimmed, fmt.Sprintf("unrecognized method %q; using default prior", trimmed)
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
	pathTokens := append(tokenizeAlphaNum(parsed.Path), tokenizeAlphaNum(parsed.RawQuery)...)

	criticalTokens := []string{"vault", "auth", "oauth", "sso", "iam", "pay", "payments", "billing", "admin", "kms", "secrets", "secret", "sts", "multisig", "metadata", "k8s", "kube"}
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

func hasCrownJewelSignal(signals []string) bool {
	crown := []string{
		"aws_sts_credentials", "gcp_metadata_token", "k8s_secret_disclosure",
		"aws_secret_access_key", "vault_token", "begin rsa private key", "jwt_admin_claim",
	}
	return hasAnyToken(signals, crown)
}

func hasSelfEvidentProofSignal(signals []string) bool {
	selfEvident := []string{
		"aws_sts_credentials", "gcp_metadata_token", "azure_imds_metadata", "k8s_secret_disclosure",
		"aws_secret_access_key", "vault_token", "begin rsa private key", "database_url=", "stripe_live_",
		"root:x:0:0:", "uid=0(root)", "jwt_admin_claim", "x-internal-secret",
	}
	return hasAnyToken(signals, selfEvident)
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
	case MethodConfigEnum, "AUTHZ", "CORS":
		return 0.65
	case MethodLogicChain:
		return 0.45
	case "INJECTION", "AUTHN":
		return 0.70
	case "SSRF", "RACE":
		return 0.55
	default:
		return 0.60
	}
}

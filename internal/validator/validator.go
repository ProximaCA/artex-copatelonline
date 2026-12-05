// Package validator provides independent HTTP evidence verification, CMDB-backed EV risk calibration, and wave budget enforcement.
package validator

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net"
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
	TargetURL      string            `json:"target_url"`
	Layer          string            `json:"layer"`
	Method         string            `json:"method"`
	AssetTier      string            `json:"asset_tier,omitempty"`
	HTTPMethod     string            `json:"http_method"`
	StatusCode     int               `json:"status_code"`
	RequestRaw     string            `json:"request_raw"`
	ResponseBody   string            `json:"response_body"`
	ResponseHeader map[string]string `json:"response_headers,omitempty"`
	Baseline       *ControlSample    `json:"baseline,omitempty"`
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
}

// ProbeDecision reports whether a worker is allowed to spend budget on a candidate action.
type ProbeDecision struct {
	Allowed         bool        `json:"allowed"`
	Wave            int         `json:"wave"`
	Reason          string      `json:"reason"`
	RemainingWave1  float64     `json:"remaining_wave1_usd"`
	RemainingTotal  float64     `json:"remaining_total_usd"`
	RecommendedPool string      `json:"recommended_pool"`
	EffectiveEVUSD  float64     `json:"effective_ev_usd,omitempty"`
	MatchedItemID   string      `json:"matched_item_id,omitempty"`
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

var (
	awsSTSKeyRe     = regexp.MustCompile(`(?i)"AccessKeyId"\s*:\s*"((?:ASIA|AKIA)[A-Z0-9]{12,})"`)
	awsSTSSecRe     = regexp.MustCompile(`(?i)"SecretAccessKey"\s*:\s*"[^"\s]{16,}"`)
	jwtTokenRe      = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	k8sSecretKindRe = regexp.MustCompile(`(?i)"kind"\s*:\s*"secret(?:list)?"`)
)

// EvalOptions configures optional RCI policy constraints during HTTP evidence evaluation.
type EvalOptions struct {
	RequireBaselineProof bool
}

// Evaluate verifies raw HTTP evidence and computes asset-calibrated Expected Value (EV).
func Evaluate(ev EvidenceBundle) Verdict {
	return EvaluateWithOptions(ev, EvalOptions{})
}

// EvaluateWithOptions verifies raw HTTP evidence while enforcing optional RCI policy constraints.
func EvaluateWithOptions(ev EvidenceBundle, opts EvalOptions) Verdict {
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
		}
	}

	if len(signals) == 0 {
		if isGraphQLIntrospectionOnly(bodyRaw) {
			return Verdict{
				Accepted:              false,
				Reason:                "graphql introspection-only response lacks data exposure proof",
				ResolvedAssetTier:     tier,
				CriticalityConfidence: confidence,
			}
		}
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

func hasMeaningfulBaseline(ev EvidenceBundle, bodyRaw string) bool {
	if ev.Baseline == nil {
		return false
	}
	sc := ev.Baseline.StatusCode
	if sc == 401 || sc == 403 {
		return true
	}
	baseBody := strings.TrimSpace(ev.Baseline.ResponseBody)
	return sc >= 200 && sc < 300 && baseBody != "" && baseBody != bodyRaw
}

func isErrorOnlyJSON(body string) bool {
	if !strings.HasPrefix(body, "{") {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(body), &obj); err != nil {
		return false
	}
	if dataVal, hasData := obj["data"]; hasData && hasNonEmptyJSONValue(dataVal) {
		return false
	}
	return hasJSONErrorField(obj)
}

func hasJSONErrorField(obj map[string]any) bool {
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

func hasNonEmptyJSONValue(v any) bool {
	if v == nil {
		return false
	}
	switch typed := v.(type) {
	case string:
		return strings.TrimSpace(typed) != ""
	case float64:
		return typed != 0
	case bool:
		return typed
	case []any:
		for _, elem := range typed {
			if hasNonEmptyJSONValue(elem) {
				return true
			}
		}
		return false
	case map[string]any:
		for mk, mv := range typed {
			if mk == "__typename" {
				continue
			}
			if hasNonEmptyJSONValue(mv) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func isValidNonErrorJSONObject(body string) bool {
	if !strings.HasPrefix(body, "{") || isErrorOnlyJSON(body) {
		return false
	}
	var obj map[string]any
	return json.Unmarshal([]byte(body), &obj) == nil && len(obj) > 0
}

func verifyStructuredProofs(ev EvidenceBundle, targetClean, methodClean, reqClean, reqLower, bodyRaw string) []string {
	var out []string
	bodyLower := strings.ToLower(bodyRaw)

	// 1. AWS IMDSv2 / STS temporary credential disclosure.
	if m := awsSTSKeyRe.FindStringSubmatch(bodyRaw); len(m) == 2 && awsSTSSecRe.MatchString(bodyRaw) {
		if !strings.Contains(reqLower, strings.ToLower(m[1])) {
			out = append(out, "aws_sts_credentials")
		}
	}

	// 2. GCP / Azure cloud metadata service proofs.
	if strings.EqualFold(headerValueCI(ev.ResponseHeader, "metadata-flavor"), "google") {
		for _, marker := range []string{`"access_token"`, "service-accounts", "project-id", "kube-env"} {
			if strings.Contains(bodyLower, strings.ToLower(marker)) && !strings.Contains(reqLower, strings.ToLower(marker)) {
				out = append(out, "gcp_metadata_token")
				break
			}
		}
	}
	if strings.Contains(bodyLower, `"azenvironment"`) && strings.Contains(bodyLower, `"subscriptionid"`) &&
		!strings.Contains(reqLower, "azenvironment") {
		out = append(out, "azure_imds_metadata")
	}

	// 3. Kubernetes Secret / SecretList disclosure.
	if isK8sSecretPayload(bodyRaw, reqLower) {
		out = append(out, "k8s_secret_disclosure")
	}

	// 4. Credentialed untrusted CORS origin reflection.
	if isCredentialedCORSReflection(methodClean, ev.ResponseHeader, reqClean, targetClean, bodyRaw) {
		out = append(out, "cors_credentialed_reflection")
	}

	// 5. Server-minted privileged JWT claims in body or response headers.
	if hasServerMintedAdminJWT(ev.ResponseHeader, reqClean, bodyRaw) {
		out = append(out, "jwt_admin_claim")
	}

	// 6. Differential BOLA/IDOR & unauthorized state-mutation baseline verification.
	if ev.Baseline != nil {
		baseStatus := ev.Baseline.StatusCode
		upperVerb := strings.ToUpper(methodClean)
		if baseStatus == 401 || baseStatus == 403 {
			if ev.StatusCode == 204 && (upperVerb == "DELETE" || upperVerb == "PUT" || upperVerb == "PATCH" || upperVerb == "POST") {
				out = append(out, "differential_authz_bypass")
			} else if (ev.StatusCode == 200 || ev.StatusCode == 201) && isSubstantiveResourceJSON(bodyRaw) {
				out = append(out, "differential_authz_bypass")
			}
		} else if baseStatus == 200 && ev.StatusCode == 200 && strings.TrimSpace(ev.Baseline.PrincipalID) != "" {
			if hasCrossTenantDifferentialLeak(bodyRaw, strings.TrimSpace(ev.Baseline.ResponseBody), reqLower) {
				out = append(out, "differential_bola_disclosure")
			}
		}
	}

	return out
}

func headerValueCI(headers map[string]string, targetKey string) string {
	for k, v := range headers {
		if strings.EqualFold(strings.TrimSpace(k), targetKey) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func hasDifferentialMassAssignmentProof(ev EvidenceBundle, bodyRaw string, re *regexp.Regexp) bool {
	if ev.Baseline == nil || !isSubstantiveResourceJSON(bodyRaw) || !hasAdminClaimInResourceJSON(bodyRaw) {
		return false
	}
	baseStatus := ev.Baseline.StatusCode
	baseBody := strings.TrimSpace(ev.Baseline.ResponseBody)
	if baseStatus == 401 || baseStatus == 403 {
		return !re.MatchString(baseBody)
	}
	if baseStatus >= 200 && baseStatus < 300 && isValidNonErrorJSONObject(baseBody) {
		return !re.MatchString(baseBody)
	}
	return false
}

func hasAdminClaimInResourceJSON(bodyRaw string) bool {
	var obj map[string]any
	if json.Unmarshal([]byte(bodyRaw), &obj) != nil {
		return false
	}
	checkMap := func(m map[string]any) bool {
		if role, ok := m["role"].(string); ok && strings.EqualFold(strings.TrimSpace(role), "admin") {
			return true
		}
		if isAdmin, ok := m["is_admin"].(bool); ok && isAdmin {
			return true
		}
		return false
	}
	if checkMap(obj) {
		return true
	}
	for _, container := range []string{"data", "user", "account", "profile", "member", "result"} {
		if sub, ok := obj[container].(map[string]any); ok && checkMap(sub) {
			return true
		}
	}
	return false
}

func isK8sSecretPayload(bodyRaw, reqLower string) bool {
	if !strings.HasPrefix(bodyRaw, "{") || strings.Contains(reqLower, `"secretlist"`) || k8sSecretKindRe.MatchString(reqLower) {
		return false
	}
	var obj map[string]any
	if json.Unmarshal([]byte(bodyRaw), &obj) != nil {
		return false
	}
	kind, _ := obj["kind"].(string)
	apiVer, _ := obj["apiVersion"].(string)
	if apiVer == "" {
		return false
	}
	hasUnreflectedSecret := func(dm map[string]any) bool {
		for _, rawV := range dm {
			if s, ok := rawV.(string); ok {
				trimmed := strings.TrimSpace(s)
				if len(trimmed) >= 4 && !strings.Contains(reqLower, strings.ToLower(trimmed)) {
					return true
				}
			}
		}
		return false
	}
	switch kind {
	case "Secret":
		dataMap, ok := obj["data"].(map[string]any)
		return ok && hasUnreflectedSecret(dataMap)
	case "SecretList":
		items, ok := obj["items"].([]any)
		if !ok || len(items) == 0 {
			return false
		}
		for _, it := range items {
			if m, isMap := it.(map[string]any); isMap {
				if d, hasD := m["data"].(map[string]any); hasD && hasUnreflectedSecret(d) {
					return true
				}
			}
		}
	}
	return false
}

func isCredentialedCORSReflection(methodClean string, headers map[string]string, reqClean, targetClean, bodyRaw string) bool {
	upperMethod := strings.ToUpper(strings.TrimSpace(methodClean))
	if upperMethod == "OPTIONS" || upperMethod == "HEAD" || strings.TrimSpace(bodyRaw) == "" {
		return false
	}
	upperReq := strings.ToUpper(strings.TrimSpace(reqClean))
	if strings.HasPrefix(upperReq, "OPTIONS ") || strings.HasPrefix(upperReq, "HEAD ") {
		return false
	}
	if !strings.EqualFold(headerValueCI(headers, "access-control-allow-credentials"), "true") {
		return false
	}
	acao := headerValueCI(headers, "access-control-allow-origin")
	if acao == "" || acao == "*" {
		return false
	}
	reqOrigin := extractRequestHeader(reqClean, "origin")
	if reqOrigin == "" || !strings.EqualFold(reqOrigin, acao) {
		return false
	}
	if strings.EqualFold(acao, "null") {
		return true
	}
	origURL, err := url.Parse(acao)
	if err != nil || origURL.Hostname() == "" || (origURL.Scheme != "http" && origURL.Scheme != "https") {
		return false
	}
	targetRaw := targetClean
	if !strings.Contains(targetRaw, "://") {
		targetRaw = "https://" + targetRaw
	}
	targetParsed, err := url.Parse(targetRaw)
	if err != nil || targetParsed.Hostname() == "" {
		return false
	}
	return !sameRegistrableDomain(origURL.Hostname(), targetParsed.Hostname())
}

func sameRegistrableDomain(hostA, hostB string) bool {
	a := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostA)), ".")
	b := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostB)), ".")
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if net.ParseIP(a) != nil || net.ParseIP(b) != nil {
		return false
	}
	regA := registrableDomain(a)
	regB := registrableDomain(b)
	return regA != "" && regA == regB
}

func registrableDomain(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return ""
	}
	multiPartSuffixes := map[string]bool{
		"co.uk": true, "org.uk": true, "gov.uk": true, "ac.uk": true,
		"com.au": true, "net.au": true, "org.au": true,
		"co.jp": true, "ne.jp": true, "or.jp": true,
		"com.br": true, "com.cn": true, "co.in": true, "co.nz": true, "co.za": true,
		"com.mx": true, "com.sg": true, "com.hk": true, "com.tw": true, "co.kr": true,
		"github.io": true, "vercel.app": true, "netlify.app": true, "pages.dev": true,
		"workers.dev": true, "herokuapp.com": true, "onrender.com": true, "fly.dev": true,
		"appspot.com": true, "cloudfront.net": true, "azurewebsites.net": true, "run.app": true,
	}
	tail2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if multiPartSuffixes[tail2] {
		if len(parts) < 3 {
			return ""
		}
		return parts[len(parts)-3] + "." + tail2
	}
	return tail2
}

func extractRequestHeader(reqRaw, headerName string) string {
	prefix := strings.ToLower(headerName) + ":"
	for _, line := range strings.Split(reqRaw, "\n") {
		trimmed := strings.TrimSpace(line)
		if len(trimmed) >= len(prefix) && strings.EqualFold(trimmed[:len(prefix)], prefix) {
			return strings.TrimSpace(trimmed[len(prefix):])
		}
	}
	return ""
}

func hasServerMintedAdminJWT(headers map[string]string, reqClean, bodyRaw string) bool {
	reqUnescaped := reqClean
	if unesc, err := url.QueryUnescape(reqClean); err == nil {
		reqUnescaped = unesc
	}
	candidates := jwtTokenRe.FindAllString(bodyRaw, 8)
	for _, k := range []string{"set-cookie", "x-auth-token", "authorization"} {
		if hv := headerValueCI(headers, k); hv != "" {
			candidates = append(candidates, jwtTokenRe.FindAllString(hv, 4)...)
		}
	}
	for _, tok := range candidates {
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			continue
		}
		if strings.Contains(reqClean, tok) || strings.Contains(reqClean, parts[1]) ||
			strings.Contains(reqUnescaped, tok) || strings.Contains(reqUnescaped, parts[1]) {
			continue
		}
		hdrBytes, hErr := base64.RawURLEncoding.DecodeString(parts[0])
		var hdrMap map[string]any
		if hErr != nil || json.Unmarshal(hdrBytes, &hdrMap) != nil {
			continue
		}
		algStr, _ := hdrMap["alg"].(string)
		if strings.TrimSpace(algStr) == "" {
			continue
		}
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			continue
		}
		var claims map[string]any
		if json.Unmarshal(payloadBytes, &claims) != nil {
			continue
		}
		if hasElevatedJWTClaims(claims) {
			return true
		}
	}
	return false
}

func hasElevatedJWTClaims(claims map[string]any) bool {
	if b, ok := claims["is_admin"].(bool); ok && b {
		return true
	}
	if b, ok := claims["admin"].(bool); ok && b {
		return true
	}
	if role, ok := claims["role"].(string); ok && isElevatedClaimItem(role) {
		return true
	}
	for _, key := range []string{"scope", "scopes", "permissions", "groups", "roles"} {
		val, exists := claims[key]
		if !exists {
			continue
		}
		switch typed := val.(type) {
		case string:
			for _, item := range splitClaimItems(typed) {
				if isElevatedClaimItem(item) {
					return true
				}
			}
		case []any:
			for _, elem := range typed {
				if s, ok := elem.(string); ok {
					for _, item := range splitClaimItems(s) {
						if isElevatedClaimItem(item) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func splitClaimItems(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ',' || r == ';'
	})
}

func isElevatedClaimItem(raw string) bool {
	item := strings.ToLower(strings.TrimSpace(raw))
	if item == "" {
		return false
	}
	switch item {
	case "admin", "superuser", "super_admin", "super-admin", "cluster_admin", "cluster-admin", "sysadmin", "system:masters", "owner", "root":
		return true
	}
	segments := strings.FieldsFunc(item, func(r rune) bool {
		return r == ':' || r == '/'
	})
	if len(segments) <= 1 {
		return false
	}
	for _, seg := range segments {
		switch seg {
		case "no", "not", "non", "false", "none", "0", "deny":
			return false
		}
		if strings.HasPrefix(seg, "non_") || strings.HasPrefix(seg, "non-") ||
			strings.HasPrefix(seg, "not_") || strings.HasPrefix(seg, "not-") ||
			strings.HasPrefix(seg, "no_") || strings.HasPrefix(seg, "no-") {
			return false
		}
	}
	for _, seg := range segments {
		switch seg {
		case "admin", "superuser", "super_admin", "super-admin", "cluster_admin", "cluster-admin", "sysadmin", "root":
			return true
		}
	}
	return false
}

func isGraphQLIntrospectionOnly(bodyRaw string) bool {
	if !strings.HasPrefix(bodyRaw, "{") {
		return false
	}
	var obj map[string]any
	if json.Unmarshal([]byte(bodyRaw), &obj) != nil {
		return false
	}
	dataMap, ok := obj["data"].(map[string]any)
	if !ok || len(dataMap) == 0 {
		return false
	}
	sawIntrospection := false
	for k := range dataMap {
		if k == "__schema" || k == "__type" {
			sawIntrospection = true
			continue
		}
		return false
	}
	return sawIntrospection
}

func isSubstantiveResourceJSON(bodyRaw string) bool {
	if !isValidNonErrorJSONObject(bodyRaw) || isGraphQLIntrospectionOnly(bodyRaw) {
		return false
	}
	var obj map[string]any
	if json.Unmarshal([]byte(bodyRaw), &obj) != nil || len(obj) == 0 || hasJSONErrorField(obj) {
		return false
	}
	benignOnly := map[string]bool{
		"status": true, "ok": true, "healthy": true, "health": true,
		"version": true, "ping": true, "pong": true, "message": true, "timestamp": true,
		"total": true, "count": true, "page": true, "per_page": true,
		"limit": true, "offset": true, "has_more": true, "next_cursor": true, "next_page_token": true,
	}
	for k, v := range obj {
		if benignOnly[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		if hasNonEmptyJSONValue(v) {
			return true
		}
	}
	return false
}

func hasCrossTenantDifferentialLeak(bodyRaw, baseRaw, reqLower string) bool {
	if !isSubstantiveResourceJSON(bodyRaw) || !isValidNonErrorJSONObject(baseRaw) || bodyRaw == baseRaw {
		return false
	}
	var probeObj, baseObj map[string]any
	if json.Unmarshal([]byte(bodyRaw), &probeObj) != nil || json.Unmarshal([]byte(baseRaw), &baseObj) != nil {
		return false
	}
	probeFlat := flattenJSONScalars(probeObj)
	baseFlat := flattenJSONScalars(baseObj)
	diffSensitive := 0
	for k, pv := range probeFlat {
		if pv == "" || strings.Contains(reqLower, strings.ToLower(pv)) {
			continue
		}
		if bv, ok := baseFlat[k]; ok && bv == pv {
			continue
		}
		if isSensitiveJSONKey(k) {
			diffSensitive++
		}
	}
	return diffSensitive > 0
}

func isSensitiveJSONKey(flatPath string) bool {
	leaf := flatPath
	if idx := strings.LastIndexByte(leaf, '.'); idx >= 0 {
		leaf = leaf[idx+1:]
	}
	if idx := strings.IndexByte(leaf, '['); idx >= 0 {
		leaf = leaf[:idx]
	}
	norm := normalizeSnakeKey(leaf)
	if norm == "" {
		return false
	}
	benignTokenKeys := map[string]bool{
		"page_token": true, "next_page_token": true, "prev_page_token": true,
		"cursor_token": true, "continuation_token": true, "sync_token": true,
		"csrf_token": true, "xsrf_token": true,
	}
	if benignTokenKeys[norm] || strings.HasSuffix(norm, "_page_token") {
		return false
	}
	exactSensitive := map[string]bool{
		"email": true, "ssn": true, "iban": true, "balance": true,
		"secret": true, "api_key": true, "apikey": true, "private_key": true,
		"account_id": true, "account_number": true, "tenant_id": true, "owner_id": true,
		"card": true, "salary": true, "tax_id": true, "phone": true, "token": true,
	}
	if exactSensitive[norm] {
		return true
	}
	for _, suffix := range []string{
		"_email", "_ssn", "_iban", "_balance", "_secret", "_api_key",
		"_private_key", "_account_id", "_account_number", "_tenant_id", "_owner_id",
		"_tax_id", "_phone", "_salary", "_token",
	} {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

func normalizeSnakeKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	prevUnderscore := false
	for i, r := range trimmed {
		switch {
		case r >= 'A' && r <= 'Z':
			if i > 0 && !prevUnderscore {
				prev := trimmed[i-1]
				if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') {
					b.WriteByte('_')
				}
			}
			b.WriteRune(r + ('a' - 'A'))
			prevUnderscore = false
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevUnderscore = false
		case r == '_' || r == '-':
			if !prevUnderscore && b.Len() > 0 {
				b.WriteByte('_')
				prevUnderscore = true
			}
		}
	}
	return strings.Trim(b.String(), "_")
}

func flattenJSONScalars(obj map[string]any) map[string]string {
	out := make(map[string]string)
	var walk func(prefix string, v any, depth int)
	walk = func(prefix string, v any, depth int) {
		if depth > 4 || v == nil {
			return
		}
		switch typed := v.(type) {
		case string:
			out[prefix] = strings.TrimSpace(typed)
		case float64:
			out[prefix] = fmt.Sprintf("%v", typed)
		case bool:
			out[prefix] = fmt.Sprintf("%v", typed)
		case map[string]any:
			for mk, mv := range typed {
				next := mk
				if prefix != "" {
					next = prefix + "." + mk
				}
				walk(next, mv, depth+1)
			}
		case []any:
			for idx, elem := range typed {
				if idx >= 8 {
					break
				}
				walk(fmt.Sprintf("%s[%d]", prefix, idx), elem, depth+1)
			}
		}
	}
	walk("", obj, 0)
	return out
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
}

// NewSession constructs a thread-safe runtime guard session from a computed SwarmPlan.
func NewSession(id string, plan planner.SwarmPlan) *Session {
	plan.ActiveLayers = slices.Clone(plan.ActiveLayers)
	return &Session{
		ID:                id,
		Plan:              plan,
		initialWave1Cap:   plan.Wave1CapUSD,
		initialWave1Share: plan.Wave1Share,
		Branches:          make(map[string]*branchState),
	}
}

// RebalanceWaveCaps updates the session's Wave-1 cap and Wave-2 reserve in place based on pending chains.
func (s *Session) RebalanceWaveCaps(pendingChains int) planner.SwarmPlan {
	s.mu.Lock()
	defer s.mu.Unlock()

	base := s.Plan
	base.ActiveLayers = slices.Clone(s.Plan.ActiveLayers)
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

// SessionRestoreState captures portable guard session spend, plan, and branch state for warm restarts.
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
}

// ExportRestoreState returns a thread-safe deep copy of the session state suitable for checkpoint persistence.
func (s *Session) ExportRestoreState() SessionRestoreState {
	s.mu.Lock()
	defer s.mu.Unlock()

	planCopy := s.Plan
	planCopy.ActiveLayers = slices.Clone(s.Plan.ActiveLayers)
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

	if s.Plan.EarlyStopEV && !pctx.BypassEVFloor && effectiveEV < s.Plan.MarginalEVFloorUSD {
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

// Package bandit implements a zero-dependency Multi-Armed Bandit, Whittle-Index,
// and Bayesian Value-of-Information (VoI) allocation engine over the canonical
// (Layer x Method x AssetTier) security assessment matrix.
package bandit

import (
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
)

// Canonical stack layer identifiers matching internal/planner.
const (
	LayerWeb          = "L1_WEB"
	LayerBackend      = "L2_BACKEND"
	LayerInfra        = "L3_INFRA"
	LayerSupplyAccess = "L4_SUPPLY_ACCESS"
)

// Canonical discovery method identifiers matching internal/validator.
const (
	MethodKnownSig   = "M1_KNOWN_SIG"
	MethodConfigEnum = "M2_CONFIG_ENUM"
	MethodLogicChain = "M3_LOGIC_CHAIN"
)

// Canonical asset criticality tier identifiers matching internal/validator.
const (
	TierLow      = "A1_LOW"
	TierMed      = "A2_MED"
	TierCritical = "A3_CRITICAL"
)

// Engine bounds and mathematically calibrated defaults from the v3.0.0 specification.
const (
	MaxArms               = 128
	DefaultGammaForget    = 0.985
	MinGammaForget        = 0.50
	MaxGammaForget        = 1.0
	DefaultPriorStrength  = 4.0
	DefaultBaseYield      = 0.05
	MinBetaParam          = 0.05
	MaxBetaParam          = 1e7
	MinProbeCostUSD       = 0.001
	MaxProbeCostUSD       = 1000.0
	DefaultRoutineCostUSD = 0.05
	DefaultFlagshipCost   = 0.75
	DefaultBudgetUSD      = 12.0
	MaxBudgetUSD          = 1_000_000.0
	RefBudgetUSD          = 50.0
	BaseShadowPrice       = 1500.0
	ScarcityExponent      = 0.65
	MinShadowPrice        = 100.0
	MaxShadowPrice        = 50_000.0
	DefaultCostScaleUSD   = 2.0
	MaxChainDeltaEVUSD    = 100_000_000.0
	ChainHopDiscount      = 0.85
	MaxChainDiscountDepth = 10
)

var (
	canonicalLayers  = []string{LayerWeb, LayerBackend, LayerInfra, LayerSupplyAccess}
	canonicalMethods = []string{MethodKnownSig, MethodConfigEnum, MethodLogicChain}
	canonicalTiers   = []string{TierLow, TierMed, TierCritical}
)

// ArmKey uniquely identifies a cell in the (Layer x Method x AssetTier) allocation matrix.
type ArmKey struct {
	Layer     string `json:"layer"`
	Method    string `json:"method"`
	AssetTier string `json:"asset_tier"`
}

// Normalize returns a canonical uppercase trimmed copy of the ArmKey with safe defaults.
func (k ArmKey) Normalize() ArmKey {
	layer := strings.ToUpper(strings.TrimSpace(k.Layer))
	if layer == "" {
		layer = LayerBackend
	}
	method := strings.ToUpper(strings.TrimSpace(k.Method))
	if method == "" {
		method = MethodConfigEnum
	}
	tier := strings.ToUpper(strings.TrimSpace(k.AssetTier))
	if tier == "" {
		tier = TierMed
	}
	return ArmKey{Layer: layer, Method: method, AssetTier: tier}
}

func (k ArmKey) less(other ArmKey) bool {
	if k.Layer != other.Layer {
		return k.Layer < other.Layer
	}
	if k.Method != other.Method {
		return k.Method < other.Method
	}
	return k.AssetTier < other.AssetTier
}

// ArmState stores the O(1) Discounted Beta-Bernoulli posterior and online cost mean for one arm.
type ArmState struct {
	Key              ArmKey  `json:"key"`
	Alpha            float64 `json:"alpha"`
	Beta             float64 `json:"beta"`
	PriorAlpha       float64 `json:"prior_alpha"`
	PriorBeta        float64 `json:"prior_beta"`
	CalibratedReward float64 `json:"calibrated_reward_usd"`
	CostMean         float64 `json:"cost_mean_usd"`
	CostMin          float64 `json:"cost_min_usd"`
	CostMax          float64 `json:"cost_max_usd"`
	Pulls            int64   `json:"pulls"`
	Hits             int64   `json:"hits"`
	ChainDeltaEV     float64 `json:"chain_delta_ev_usd,omitempty"`
}

// PosteriorMean returns the current Beta posterior yield expectation E[theta_k].
func (a ArmState) PosteriorMean() float64 {
	denom := a.Alpha + a.Beta
	if denom <= 0 || math.IsNaN(denom) || math.IsInf(denom, 0) {
		return DefaultBaseYield
	}
	return clampFloat(a.Alpha/denom, 0, 1)
}

// CanonicalArms returns the deterministic sorted list of canonical (Layer x Method x AssetTier) arms.
func CanonicalArms(activeLayers []string) []ArmKey {
	layers := normalizeLayers(activeLayers)
	arms := make([]ArmKey, 0, len(layers)*len(canonicalMethods)*len(canonicalTiers))
	for _, l := range layers {
		for _, m := range canonicalMethods {
			for _, t := range canonicalTiers {
				arms = append(arms, ArmKey{Layer: l, Method: m, AssetTier: t})
			}
		}
	}
	sort.Slice(arms, func(i, j int) bool { return arms[i].less(arms[j]) })
	return arms
}

func newDefaultArmState(k ArmKey) *ArmState {
	a0, b0, initCost := DefaultArmPrior(k)
	return &ArmState{
		Key:              k,
		Alpha:            a0,
		Beta:             b0,
		PriorAlpha:       a0,
		PriorBeta:        b0,
		CalibratedReward: CalibratedRewardUSD(k, 1),
		CostMean:         initCost,
		CostMin:          initCost,
		CostMax:          initCost,
	}
}

func sanitizeArmState(k ArmKey, raw ArmState) *ArmState {
	a0, b0, initCost := DefaultArmPrior(k)
	pa := clampFloat(sanitizePositive(raw.PriorAlpha, a0, MaxBetaParam), MinBetaParam, MaxBetaParam)
	pb := clampFloat(sanitizePositive(raw.PriorBeta, b0, MaxBetaParam), MinBetaParam, MaxBetaParam)
	a := clampFloat(sanitizePositive(raw.Alpha, pa, MaxBetaParam), MinBetaParam, MaxBetaParam)
	b := clampFloat(sanitizePositive(raw.Beta, pb, MaxBetaParam), MinBetaParam, MaxBetaParam)
	cMean := clampFloat(sanitizePositive(raw.CostMean, initCost, MaxProbeCostUSD), MinProbeCostUSD, MaxProbeCostUSD)
	cMin := clampFloat(sanitizePositive(raw.CostMin, cMean, cMean), MinProbeCostUSD, cMean)
	cMax := clampFloat(sanitizePositive(raw.CostMax, cMean, MaxProbeCostUSD), cMean, MaxProbeCostUSD)
	pulls := max(int64(0), raw.Pulls)
	hits := max(int64(0), min(pulls, raw.Hits))
	return &ArmState{
		Key:              k,
		Alpha:            a,
		Beta:             b,
		PriorAlpha:       pa,
		PriorBeta:        pb,
		CalibratedReward: CalibratedRewardUSD(k, 1),
		CostMean:         cMean,
		CostMin:          cMin,
		CostMax:          cMax,
		Pulls:            pulls,
		Hits:             hits,
		ChainDeltaEV:     clampFloat(sanitizeFinite(raw.ChainDeltaEV, 0), 0, MaxChainDeltaEVUSD),
	}
}

func normalizeLayers(raw []string) []string {
	var out []string
	for _, s := range raw {
		norm := strings.ToUpper(strings.TrimSpace(s))
		if slices.Contains(canonicalLayers, norm) && !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return slices.Clone(canonicalLayers)
	}
	return out
}

// LayerBaseLoss returns the deterministic base exposure in USD for a stack layer.
func LayerBaseLoss(layer string) float64 {
	switch strings.ToUpper(strings.TrimSpace(layer)) {
	case LayerWeb:
		return 65_000.0
	case LayerBackend:
		return 200_000.0
	case LayerInfra:
		return 450_000.0
	case LayerSupplyAccess:
		return 900_000.0
	default:
		return 150_000.0
	}
}

// TierMultiplier returns the deterministic criticality multiplier for an asset tier.
func TierMultiplier(tier string) float64 {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case TierLow:
		return 0.25
	case TierCritical:
		return 4.0
	default:
		return 1.0
	}
}

// MethodPrior returns the baseline exploitability prior for a discovery method.
func MethodPrior(method string) float64 {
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

// CalibratedRewardUSD computes the deterministic validated expected risk R_k(d) in USD.
func CalibratedRewardUSD(key ArmKey, chainDepth int) float64 {
	baseLoss := LayerBaseLoss(key.Layer)
	mult := TierMultiplier(key.AssetTier)
	prior := MethodPrior(key.Method)
	calibratedLoss := math.Round(baseLoss * mult)
	discount := 1.0
	if chainDepth > 1 {
		d := chainDepth
		if d > MaxChainDiscountDepth {
			d = MaxChainDiscountDepth
		}
		discount = math.Pow(ChainHopDiscount, float64(d-1))
	}
	return math.Round(calibratedLoss * prior * discount)
}

// DefaultArmPrior returns the conjugate Beta prior (alpha0, beta0) and baseline probe cost for an arm.
func DefaultArmPrior(key ArmKey) (alpha0, beta0, initCost float64) {
	prior := MethodPrior(key.Method)
	alpha0 = math.Max(0.2, DefaultPriorStrength*DefaultBaseYield*prior)
	beta0 = math.Max(0.2, DefaultPriorStrength-alpha0)
	normMethod := strings.ToUpper(strings.TrimSpace(key.Method))
	normTier := strings.ToUpper(strings.TrimSpace(key.AssetTier))
	if normMethod == MethodLogicChain || normTier == TierCritical {
		initCost = DefaultFlagshipCost
	} else {
		initCost = DefaultRoutineCostUSD
	}
	return alpha0, beta0, initCost
}

// InitialShadowPrice computes the smooth C-infinity dual shadow price lambda_0 (USD risk per USD spend).
func InitialShadowPrice(totalBudgetUSD float64) float64 {
	b := sanitizePositive(totalBudgetUSD, DefaultBudgetUSD, MaxBudgetUSD)
	raw := BaseShadowPrice * math.Pow(RefBudgetUSD/b, ScarcityExponent)
	return clampFloat(raw, MinShadowPrice, MaxShadowPrice)
}

// NextShadowPrice updates the dual shadow price lambda_t via multiplicative weights in O(1) time.
func NextShadowPrice(currentLambda, probeCostUSD, remBudgetUSD float64, remSteps int, stepSize float64) float64 {
	lam := clampFloat(sanitizeFinite(currentLambda, BaseShadowPrice), MinShadowPrice, MaxShadowPrice)
	if math.IsNaN(remBudgetUSD) || math.IsInf(remBudgetUSD, 0) || remBudgetUSD <= 0 {
		return MaxShadowPrice
	}
	cost := clampFloat(sanitizeFinite(probeCostUSD, DefaultRoutineCostUSD), MinProbeCostUSD, MaxProbeCostUSD)
	steps := remSteps
	if steps < 1 {
		steps = 1
	}
	targetPace := remBudgetUSD / float64(steps)
	eta := clampFloat(sanitizeFinite(stepSize, 0.15), 0.005, 0.50)
	scale := math.Max(DefaultCostScaleUSD, math.Max(cost, targetPace))
	exponent := clampFloat(eta*(cost-targetPace)/scale, -1.0, 1.0)
	return clampFloat(lam*math.Exp(exponent), MinShadowPrice, MaxShadowPrice)
}

// UCBEVIndex computes the deterministic budgeted Bernstein-UCB-EV risk-per-dollar index I_k^UCB-EV(t).
// It bounds the upper yield via the tighter of Hoeffding and Empirical-Bernstein radii using the
// conjugate Beta posterior (alpha, beta), ensuring rapid convergence near zero-yield dead arms.
func UCBEVIndex(calibratedReward, alpha, beta, avgCost, costSpread, chainDeltaEV float64, totalPulls int64, minCost float64) float64 {
	reward := clampFloat(sanitizeFinite(calibratedReward, 0), 0, MaxChainDeltaEVUSD)
	a := clampFloat(sanitizeFinite(alpha, MinBetaParam), MinBetaParam, MaxBetaParam)
	b := clampFloat(sanitizeFinite(beta, MinBetaParam), MinBetaParam, MaxBetaParam)
	deltaEV := clampFloat(sanitizeFinite(chainDeltaEV, 0), 0, MaxChainDeltaEVUSD)
	cMin := clampFloat(sanitizeFinite(minCost, MinProbeCostUSD), MinProbeCostUSD, MaxProbeCostUSD)
	cAvg := clampFloat(sanitizeFinite(avgCost, DefaultRoutineCostUSD), cMin, MaxProbeCostUSD)
	spread := clampFloat(sanitizeFinite(costSpread, 0), 0, cAvg)

	nEff := math.Max(1.0, a+b)
	theta := clampFloat(a/nEff, 0, 1)
	t := math.Max(math.E, float64(totalPulls))
	lnT := math.Log(t)

	hoeffdingRad := math.Sqrt(lnT / (2.0 * nEff))
	variance := theta * (1.0 - theta)
	bernsteinRad := math.Sqrt((2.0*variance*lnT)/nEff) + lnT/(3.0*nEff)
	yieldRad := math.Min(hoeffdingRad, bernsteinRad)

	ucbMu := reward * math.Min(1.0, theta+yieldRad)
	costRad := math.Sqrt(lnT / (2.0 * nEff))
	lcbCost := math.Max(cMin, cAvg-spread*costRad)
	return (ucbMu + deltaEV) / lcbCost
}

// ClosedFormVoI evaluates the exact 2-outcome Value of Information (Theorem 2.2) in O(1) time.
// It returns expected gross risk improvement deltaEVRiskUSD, net risk-adjusted VoI voiRiskUSD,
// and spend-equivalent VoI voiSpendUSD = voiRiskUSD / shadowPrice.
func ClosedFormVoI(pi0, rhoPos, piPos, piNeg, critValueUSD, verifyCostUSD, probeCostUSD, shadowPrice float64) (deltaEVRiskUSD, voiRiskUSD, voiSpendUSD float64) {
	vCrit := clampFloat(sanitizeFinite(critValueUSD, 0), 0, MaxChainDeltaEVUSD)
	cVer := clampFloat(sanitizeFinite(verifyCostUSD, 0), 0, MaxProbeCostUSD)
	cProbe := clampFloat(sanitizeFinite(probeCostUSD, 0), 0, MaxProbeCostUSD)
	lam := clampFloat(sanitizeFinite(shadowPrice, BaseShadowPrice), MinShadowPrice, MaxShadowPrice)
	p0 := clampFloat(sanitizeFinite(pi0, 0), 0, 1)
	rho := clampFloat(sanitizeFinite(rhoPos, 0), 0, 1)
	p1 := clampFloat(sanitizeFinite(piPos, 0), 0, 1)
	pNeg := clampFloat(sanitizeFinite(piNeg, 0), 0, 1)

	if vCrit <= 0 {
		voiRiskUSD = -lam * cProbe
		return 0, voiRiskUSD, -cProbe
	}
	verifyRiskCost := lam * cVer
	tau := verifyRiskCost / vCrit

	switch {
	case pNeg >= tau || p1 <= tau:
		deltaEVRiskUSD = 0
	case p0 < tau:
		deltaEVRiskUSD = math.Max(0, rho*(p1*vCrit-verifyRiskCost))
	default:
		deltaEVRiskUSD = math.Max(0, (1.0-rho)*(verifyRiskCost-pNeg*vCrit))
	}
	voiRiskUSD = deltaEVRiskUSD - lam*cProbe
	voiSpendUSD = voiRiskUSD / lam
	return deltaEVRiskUSD, voiRiskUSD, voiSpendUSD
}

// SampleGamma draws a variate X ~ Gamma(alpha, 1) in O(1) expected time via Marsaglia-Tsang (2000).
// When rng is nil, it returns the deterministic mean alpha.
func SampleGamma(rng *rand.Rand, alpha float64) float64 {
	a := clampFloat(sanitizeFinite(alpha, 1.0), 1e-6, MaxBetaParam)
	if rng == nil {
		return a
	}
	if a < 1.0 {
		u := math.Max(1e-15, rng.Float64())
		return SampleGamma(rng, a+1.0) * math.Pow(u, 1.0/a)
	}
	d := a - 1.0/3.0
	c := 1.0 / math.Sqrt(9.0*d)
	for {
		x := rng.NormFloat64()
		v := 1.0 + c*x
		if v <= 0 {
			continue
		}
		v = v * v * v
		u := math.Max(1e-15, rng.Float64())
		x2 := x * x
		if u < 1.0-0.0331*x2*x2 || math.Log(u) < 0.5*x2+d*(1.0-v+math.Log(v)) {
			return d * v
		}
	}
}

// SampleBeta draws a variate theta ~ Beta(alpha, beta) in O(1) expected time using pure Go stdlib.
// When rng is nil, it returns the deterministic posterior mean alpha / (alpha + beta).
func SampleBeta(rng *rand.Rand, alpha, beta float64) float64 {
	a := clampFloat(sanitizeFinite(alpha, 1.0), 1e-6, MaxBetaParam)
	b := clampFloat(sanitizeFinite(beta, 1.0), 1e-6, MaxBetaParam)
	if rng == nil {
		return a / (a + b)
	}
	x := SampleGamma(rng, a)
	y := SampleGamma(rng, b)
	sum := x + y
	if sum <= 0 || math.IsNaN(sum) || math.IsInf(sum, 0) {
		return a / (a + b)
	}
	return clampFloat(x/sum, 0.0, 1.0)
}

func sanitizeFinite(v, fallback float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fallback
	}
	return v
}

func sanitizePositive(v, fallback, ceiling float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return fallback
	}
	if v > ceiling {
		return ceiling
	}
	return v
}

func clampFloat(v, lo, hi float64) float64 {
	if math.IsNaN(v) || v < lo {
		return lo
	}
	if math.IsInf(v, 1) || v > hi {
		return hi
	}
	return v
}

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
	DefaultCUSUMThreshold = 4.6
	MinCUSUMArmPulls      = 6
	DefaultMaxPriorKL     = 0.50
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

// BetaStats holds discounted empirical Beta accumulator counts for hierarchical Empirical-Bayes pooling.
type BetaStats struct {
	Alpha float64 `json:"alpha"`
	Beta  float64 `json:"beta"`
}

// HierarchicalPool persists discounted marginal (Global, Layer, Method, Tier) Empirical-Bayes statistics.
type HierarchicalPool struct {
	Global   BetaStats            `json:"global"`
	Layer    map[string]BetaStats `json:"layer,omitempty"`
	Method   map[string]BetaStats `json:"method,omitempty"`
	Tier     map[string]BetaStats `json:"tier,omitempty"`
	TotalObs float64              `json:"total_obs,omitempty"`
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
	CUSUMDown        float64 `json:"cusum_down,omitempty"`
	CUSUMUp          float64 `json:"cusum_up,omitempty"`
	RegimeShifts     int64   `json:"regime_shifts,omitempty"`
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
		CUSUMDown:        clampFloat(sanitizeFinite(raw.CUSUMDown, 0), 0, 50.0),
		CUSUMUp:          clampFloat(sanitizeFinite(raw.CUSUMUp, 0), 0, 50.0),
		RegimeShifts:     max(int64(0), raw.RegimeShifts),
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

// Digamma evaluates the digamma function psi(x) = d/dx ln Gamma(x) for x > 0 to <1e-12 accuracy.
func Digamma(x float64) float64 {
	v := clampFloat(sanitizeFinite(x, 1.0), 1e-6, MaxBetaParam)
	res := 0.0
	for v < 8.0 {
		res -= 1.0 / v
		v += 1.0
	}
	inv := 1.0 / v
	inv2 := inv * inv
	res += math.Log(v) - 0.5*inv - inv2*(1.0/12.0-inv2*(1.0/120.0-inv2/252.0))
	return res
}

// BetaKL computes the exact KL divergence D_KL(Beta(a1, b1) || Beta(a0, b0)) >= 0 in nats.
func BetaKL(a1, b1, a0, b0 float64) float64 {
	p1 := clampFloat(sanitizeFinite(a1, MinBetaParam), MinBetaParam, MaxBetaParam)
	q1 := clampFloat(sanitizeFinite(b1, MinBetaParam), MinBetaParam, MaxBetaParam)
	p0 := clampFloat(sanitizeFinite(a0, MinBetaParam), MinBetaParam, MaxBetaParam)
	q0 := clampFloat(sanitizeFinite(b0, MinBetaParam), MinBetaParam, MaxBetaParam)

	lgA0, _ := math.Lgamma(p0)
	lgB0, _ := math.Lgamma(q0)
	lgAB0, _ := math.Lgamma(p0 + q0)
	lgA1, _ := math.Lgamma(p1)
	lgB1, _ := math.Lgamma(q1)
	lgAB1, _ := math.Lgamma(p1 + q1)

	logBetaRatio := (lgA0 + lgB0 - lgAB0) - (lgA1 + lgB1 - lgAB1)
	kl := logBetaRatio + (p1-p0)*Digamma(p1) + (q1-q0)*Digamma(q1) + (p0-p1+q0-q1)*Digamma(p1+q1)
	if math.IsNaN(kl) || kl < 0 {
		return 0
	}
	if math.IsInf(kl, 1) {
		return 1e6
	}
	return kl
}

// ProjectBetaKL projects (targetA, targetB) onto the KL trust-region ball of radius maxKL around (baseA, baseB).
func ProjectBetaKL(targetA, targetB, baseA, baseB, maxKL float64) (projA, projB float64) {
	bA := clampFloat(sanitizeFinite(baseA, MinBetaParam), MinBetaParam, MaxBetaParam)
	bB := clampFloat(sanitizeFinite(baseB, MinBetaParam), MinBetaParam, MaxBetaParam)
	tA := clampFloat(sanitizeFinite(targetA, bA), MinBetaParam, MaxBetaParam)
	tB := clampFloat(sanitizeFinite(targetB, bB), MinBetaParam, MaxBetaParam)
	limit := sanitizePositive(maxKL, DefaultMaxPriorKL, 25.0)

	if BetaKL(tA, tB, bA, bB) <= limit {
		return tA, tB
	}
	lo, hi := 0.0, 1.0
	for range 24 {
		mid := 0.5 * (lo + hi)
		mA := bA + mid*(tA-bA)
		mB := bB + mid*(tB-bB)
		if BetaKL(mA, mB, bA, bB) <= limit {
			lo = mid
		} else {
			hi = mid
		}
	}
	return clampFloat(bA+lo*(tA-bA), MinBetaParam, MaxBetaParam),
		clampFloat(bB+lo*(tB-bB), MinBetaParam, MaxBetaParam)
}

func logitProb(p float64) float64 {
	c := clampFloat(sanitizeFinite(p, DefaultBaseYield), 1e-4, 1.0-1e-4)
	return math.Log(c / (1.0 - c))
}

func sigmoidLogit(x float64) float64 {
	c := clampFloat(sanitizeFinite(x, 0), -12.0, 12.0)
	return 1.0 / (1.0 + math.Exp(-c))
}

func newDefaultBetaStats() BetaStats {
	a0 := DefaultPriorStrength * DefaultBaseYield
	return BetaStats{Alpha: a0, Beta: DefaultPriorStrength - a0}
}

func newHierarchicalPool() HierarchicalPool {
	return HierarchicalPool{
		Global: newDefaultBetaStats(),
		Layer:  make(map[string]BetaStats, 4),
		Method: make(map[string]BetaStats, 3),
		Tier:   make(map[string]BetaStats, 3),
	}
}

func (p HierarchicalPool) clone() *HierarchicalPool {
	if p.TotalObs <= 0 {
		return nil
	}
	cp := HierarchicalPool{
		Global:   p.Global,
		Layer:    make(map[string]BetaStats, len(p.Layer)),
		Method:   make(map[string]BetaStats, len(p.Method)),
		Tier:     make(map[string]BetaStats, len(p.Tier)),
		TotalObs: p.TotalObs,
	}
	for k, v := range p.Layer {
		cp.Layer[k] = v
	}
	for k, v := range p.Method {
		cp.Method[k] = v
	}
	for k, v := range p.Tier {
		cp.Tier[k] = v
	}
	return &cp
}

func sanitizeBetaStats(raw BetaStats) BetaStats {
	def := newDefaultBetaStats()
	return BetaStats{
		Alpha: clampFloat(sanitizePositive(raw.Alpha, def.Alpha, MaxBetaParam), MinBetaParam, MaxBetaParam),
		Beta:  clampFloat(sanitizePositive(raw.Beta, def.Beta, MaxBetaParam), MinBetaParam, MaxBetaParam),
	}
}

func sanitizeHierarchicalPool(raw *HierarchicalPool) HierarchicalPool {
	out := newHierarchicalPool()
	if raw == nil || raw.TotalObs <= 0 || math.IsNaN(raw.TotalObs) || math.IsInf(raw.TotalObs, 0) {
		return out
	}
	out.Global = sanitizeBetaStats(raw.Global)
	out.TotalObs = clampFloat(raw.TotalObs, 0, MaxBetaParam)
	for k, v := range raw.Layer {
		if nk := strings.ToUpper(strings.TrimSpace(k)); nk != "" && len(out.Layer) < 16 {
			out.Layer[nk] = sanitizeBetaStats(v)
		}
	}
	for k, v := range raw.Method {
		if nk := strings.ToUpper(strings.TrimSpace(k)); nk != "" && len(out.Method) < 16 {
			out.Method[nk] = sanitizeBetaStats(v)
		}
	}
	for k, v := range raw.Tier {
		if nk := strings.ToUpper(strings.TrimSpace(k)); nk != "" && len(out.Tier) < 16 {
			out.Tier[nk] = sanitizeBetaStats(v)
		}
	}
	return out
}

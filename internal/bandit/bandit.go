package bandit

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	randv2 "math/rand/v2"
	"sort"
	"strings"
	"sync"
)

// PolicyMode selects how the Bandit EV-Engine scores and authorizes probes.
type PolicyMode string

// Supported allocation policy modes.
const (
	PolicyThompsonWhittle PolicyMode = "thompson_whittle"
	PolicyUCBEV           PolicyMode = "ucb_ev"
	PolicyStaticLegacy    PolicyMode = "static_legacy"
)

// ErrInvalidPolicyMode indicates an unrecognized PolicyMode during snapshot restoration.
var ErrInvalidPolicyMode = errors.New("invalid bandit policy mode")

// Config parameterizes a new Bandit EV-Engine.
type Config struct {
	Mode            PolicyMode `json:"mode"`
	Seed            uint64     `json:"seed"`
	SeedStream      uint64     `json:"seed_stream,omitempty"`
	TotalBudgetUSD  float64    `json:"total_budget_usd"`
	GammaForget     float64    `json:"gamma_forget"`
	InitShadowPrice float64    `json:"init_shadow_price,omitempty"`
	ActiveLayers    []string   `json:"active_layers,omitempty"`
}

// Decision reports authorization, Whittle/UCB-EV indices, shadow price, VoI, and stopping state.
type Decision struct {
	Allowed        bool    `json:"allowed"`
	Arm            ArmKey  `json:"arm"`
	WhittleIndex   float64 `json:"whittle_index"`
	UCBIndex       float64 `json:"ucb_index"`
	ShadowPrice    float64 `json:"shadow_price"`
	VoIUSD         float64 `json:"voi_usd"`
	PosteriorHit   float64 `json:"posterior_hit"`
	CalibratedRUSD float64 `json:"calibrated_r_usd"`
	RecommendedArm ArmKey  `json:"recommended_arm"`
	ShouldStop     bool    `json:"should_stop"`
	Reason         string  `json:"reason"`
}

// Snapshot captures portable Bandit EV-Engine state for deterministic session resumption.
type Snapshot struct {
	Mode               PolicyMode `json:"mode"`
	TotalBudgetUSD     float64    `json:"total_budget_usd"`
	RemainingBudgetUSD float64    `json:"remaining_budget_usd"`
	RemainingSteps     int        `json:"remaining_steps"`
	TotalPulls         int64      `json:"total_pulls"`
	GammaForget        float64    `json:"gamma_forget"`
	ShadowPrice        float64    `json:"shadow_price_lambda"`
	Seed               uint64     `json:"seed"`
	SeedStream         uint64     `json:"seed_stream"`
	Arms               []ArmState `json:"arms"`
}

// Engine executes thread-safe, O(1)-per-probe bandit allocation and dual shadow-price updates.
type Engine struct {
	mu           sync.Mutex
	mode         PolicyMode
	rng          *randv2.Rand
	seed         uint64
	seedStream   uint64
	totalBudget  float64
	remBudget    float64
	initSteps    int
	remSteps     int
	totalPulls   int64
	gammaForget  float64
	shadowPrice  float64
	arms         map[ArmKey]*ArmState
	orderedCache []ArmKey
}

// NewEngine constructs a Bandit EV-Engine initialized with canonical priors and smooth shadow price.
func NewEngine(cfg Config) *Engine {
	mode := normalizePolicyMode(cfg.Mode)
	budget := sanitizePositive(cfg.TotalBudgetUSD, DefaultBudgetUSD, MaxBudgetUSD)
	gamma := clampFloat(sanitizePositive(cfg.GammaForget, DefaultGammaForget, MaxGammaForget), MinGammaForget, MaxGammaForget)

	seed1, seed2 := cfg.Seed, cfg.SeedStream
	if seed1 == 0 && seed2 == 0 {
		seed1, seed2 = cryptoSeedPair()
	} else if seed2 == 0 {
		seed2 = seed1 ^ 0x9e3779b97f4a7c15
	}

	lambda := InitialShadowPrice(budget)
	if cfg.InitShadowPrice > 0 && !math.IsNaN(cfg.InitShadowPrice) && !math.IsInf(cfg.InitShadowPrice, 0) {
		lambda = clampFloat(cfg.InitShadowPrice, MinShadowPrice, MaxShadowPrice)
	}

	initSteps := max(1, int(math.Round(budget/DefaultRoutineCostUSD)))
	eng := &Engine{
		mode:        mode,
		rng:         randv2.New(randv2.NewPCG(seed1, seed2)),
		seed:        seed1,
		seedStream:  seed2,
		totalBudget: budget,
		remBudget:   budget,
		initSteps:   initSteps,
		remSteps:    initSteps,
		gammaForget: gamma,
		shadowPrice: lambda,
		arms:        make(map[ArmKey]*ArmState, 36),
	}

	for _, key := range CanonicalArms(cfg.ActiveLayers) {
		eng.ensureArmLocked(key)
	}
	return eng
}

// Mode returns the configured PolicyMode of the engine.
func (e *Engine) Mode() PolicyMode {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.mode
}

// ShadowPrice returns the current smooth dual shadow price lambda_t (USD risk per USD spend).
func (e *Engine) ShadowPrice() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.shadowPrice
}

// TotalPulls returns the total number of observed probes processed by the engine.
func (e *Engine) TotalPulls() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.totalPulls
}

// ArmCount returns the number of tracked arms (strictly bounded by MaxArms).
func (e *Engine) ArmCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.arms)
}

// ScoreProbe evaluates a candidate probe against the active bandit policy and shadow price.
func (e *Engine) ScoreProbe(key ArmKey, chainDepth int, chainDeltaEV, costUSD float64) Decision {
	e.mu.Lock()
	defer e.mu.Unlock()

	normKey := key.Normalize()
	arm, tracked := e.arms[normKey]
	if !tracked {
		if len(e.arms) < MaxArms {
			arm = e.ensureArmLocked(normKey)
		} else {
			arm = newDefaultArmState(normKey)
		}
	}

	depth := chainDepth
	if depth < 1 {
		depth = 1
	}
	deltaEV := clampFloat(sanitizeFinite(chainDeltaEV, 0), 0, MaxChainDeltaEVUSD)
	if arm.ChainDeltaEV > deltaEV {
		deltaEV = arm.ChainDeltaEV
	}
	effCost := arm.CostMean
	if !math.IsNaN(costUSD) && !math.IsInf(costUSD, 0) && costUSD > 0 {
		effCost = clampFloat(costUSD, MinProbeCostUSD, MaxProbeCostUSD)
	}

	reward := CalibratedRewardUSD(normKey, depth)
	whittleIdx, ucbIdx, postHit := e.computeArmIndicesLocked(arm, reward, deltaEV, effCost)
	activeIdx := e.activePolicyIndex(whittleIdx, ucbIdx, postHit, reward, deltaEV, effCost)

	recKey, bestIdx := e.bestArmLocked(normKey, activeIdx)

	voiUSD := effCost * (activeIdx/e.shadowPrice - 1.0)
	dec := Decision{
		Arm:            normKey,
		WhittleIndex:   whittleIdx,
		UCBIndex:       ucbIdx,
		ShadowPrice:    e.shadowPrice,
		VoIUSD:         voiUSD,
		PosteriorHit:   postHit,
		CalibratedRUSD: reward,
		RecommendedArm: recKey,
	}

	if e.remBudget < MinProbeCostUSD || effCost > e.remBudget+1e-9 {
		dec.Allowed = false
		dec.ShouldStop = true
		dec.Reason = "budget_exhausted"
		return dec
	}
	if e.mode == PolicyStaticLegacy {
		dec.Allowed = true
		dec.ShouldStop = false
		dec.Reason = "static_legacy_passthrough"
		return dec
	}
	if bestIdx < e.shadowPrice {
		dec.Allowed = false
		dec.ShouldStop = true
		dec.Reason = "voi_below_shadow_price_stop"
		return dec
	}
	if activeIdx < e.shadowPrice {
		dec.Allowed = false
		dec.ShouldStop = false
		dec.Reason = "arm_below_shadow_price_switch"
		return dec
	}
	dec.Allowed = true
	dec.ShouldStop = false
	dec.Reason = "authorized"
	return dec
}

// SelectArm scores all affordable tracked arms under the active policy and returns the top arm's Decision.
func (e *Engine) SelectArm() Decision {
	e.mu.Lock()
	defer e.mu.Unlock()

	if len(e.orderedCache) == 0 {
		return Decision{
			Allowed:     false,
			ShadowPrice: e.shadowPrice,
			ShouldStop:  true,
			Reason:      "no_arms_configured",
		}
	}

	var (
		bestKey    ArmKey
		bestWhitt  float64
		bestUCB    float64
		bestPost   float64
		bestRew    float64
		bestCost   float64
		bestScore  = -1.0
		affordable bool
	)
	if e.remBudget >= MinProbeCostUSD {
		for _, k := range e.orderedCache {
			arm := e.arms[k]
			if arm.CostMean > e.remBudget+1e-9 {
				continue
			}
			rew := arm.CalibratedReward
			wIdx, uIdx, post := e.computeArmIndicesLocked(arm, rew, arm.ChainDeltaEV, arm.CostMean)
			score := e.activePolicyIndex(wIdx, uIdx, post, rew, arm.ChainDeltaEV, arm.CostMean)
			if !affordable || score > bestScore {
				affordable = true
				bestScore = score
				bestKey = k
				bestWhitt = wIdx
				bestUCB = uIdx
				bestPost = post
				bestRew = rew
				bestCost = arm.CostMean
			}
		}
	}

	if !affordable {
		return Decision{
			Allowed:     false,
			ShadowPrice: e.shadowPrice,
			ShouldStop:  true,
			Reason:      "budget_exhausted",
		}
	}

	voiUSD := bestCost * (bestScore/e.shadowPrice - 1.0)
	dec := Decision{
		Arm:            bestKey,
		WhittleIndex:   bestWhitt,
		UCBIndex:       bestUCB,
		ShadowPrice:    e.shadowPrice,
		VoIUSD:         voiUSD,
		PosteriorHit:   bestPost,
		CalibratedRUSD: bestRew,
		RecommendedArm: bestKey,
	}

	if e.mode == PolicyStaticLegacy {
		dec.Allowed = true
		dec.ShouldStop = false
		dec.Reason = "static_legacy_passthrough"
		return dec
	}
	if bestScore < e.shadowPrice {
		dec.Allowed = false
		dec.ShouldStop = true
		dec.Reason = "voi_below_shadow_price_stop"
		return dec
	}
	dec.Allowed = true
	dec.ShouldStop = false
	dec.Reason = "authorized"
	return dec
}

// Observe records a binary verified-finding outcome for an arm and updates budget dual state in O(1) time.
func (e *Engine) Observe(key ArmKey, found bool, costUSD, remBudget float64, remSteps int) {
	yield := 0.0
	if found {
		yield = 1.0
	}
	e.ObserveYield(key, yield, costUSD, remBudget, remSteps)
}

// ObserveOutcome records a verified-finding outcome without modifying the arm's cost statistics.
func (e *Engine) ObserveOutcome(k ArmKey, found bool, remBudgetUSD float64, remSteps int) {
	yield := 0.0
	if found {
		yield = 1.0
	}
	e.observe(k, yield, 0, false, remBudgetUSD, remSteps)
}

// ObserveYield records a normalized reward yield in [0, 1] and updates posteriors and shadow price in O(1) time.
func (e *Engine) ObserveYield(key ArmKey, normalizedYield, costUSD, remBudget float64, remSteps int) {
	e.observe(key, normalizedYield, costUSD, true, remBudget, remSteps)
}

func (e *Engine) observe(key ArmKey, normalizedYield, costUSD float64, updateCost bool, remBudget float64, remSteps int) {
	e.mu.Lock()
	defer e.mu.Unlock()

	normKey := key.Normalize()
	arm, ok := e.arms[normKey]
	if !ok {
		if len(e.arms) >= MaxArms {
			return
		}
		arm = e.ensureArmLocked(normKey)
	}

	y := clampFloat(sanitizeFinite(normalizedYield, 0), 0, 1)
	arm.Alpha = clampFloat(arm.PriorAlpha+e.gammaForget*(arm.Alpha-arm.PriorAlpha)+y, MinBetaParam, MaxBetaParam)
	arm.Beta = clampFloat(arm.PriorBeta+e.gammaForget*(arm.Beta-arm.PriorBeta)+(1.0-y), MinBetaParam, MaxBetaParam)
	arm.Pulls++
	if y >= 0.5 {
		arm.Hits++
	}

	cost := arm.CostMean
	if updateCost {
		cost = clampFloat(sanitizeFinite(costUSD, arm.CostMean), MinProbeCostUSD, MaxProbeCostUSD)
		if arm.Pulls == 1 {
			arm.CostMean = cost
			arm.CostMin = cost
			arm.CostMax = cost
		} else {
			arm.CostMean = clampFloat(arm.CostMean+(cost-arm.CostMean)/float64(arm.Pulls), MinProbeCostUSD, MaxProbeCostUSD)
			if cost < arm.CostMin {
				arm.CostMin = cost
			}
			if cost > arm.CostMax {
				arm.CostMax = cost
			}
		}
	}

	e.totalPulls++
	if !math.IsNaN(remBudget) && !math.IsInf(remBudget, 0) && remBudget >= 0 {
		e.remBudget = clampFloat(remBudget, 0, MaxBudgetUSD)
	} else if updateCost {
		e.remBudget = math.Max(0, e.remBudget-cost)
	}
	if remSteps > 0 {
		e.remSteps = remSteps
	} else if e.remSteps > 1 {
		e.remSteps--
	}

	stepSize := math.Sqrt(math.Log(float64(max(2, len(e.arms)))) / float64(max(1, e.initSteps)))
	e.shadowPrice = NextShadowPrice(e.shadowPrice, cost, e.remBudget, e.remSteps, stepSize)
}

// ApplyPriorNudge shifts an arm's Beta prior and exogenous chain-unlock deltaEV (for RCI and Causal Hypergraph).
func (e *Engine) ApplyPriorNudge(key ArmKey, alphaDelta, betaDelta, chainDeltaEV float64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	normKey := key.Normalize()
	arm, ok := e.arms[normKey]
	if !ok {
		if len(e.arms) >= MaxArms {
			return false
		}
		arm = e.ensureArmLocked(normKey)
	}

	dA := sanitizeFinite(alphaDelta, 0)
	dB := sanitizeFinite(betaDelta, 0)
	arm.PriorAlpha = clampFloat(arm.PriorAlpha+dA, MinBetaParam, MaxBetaParam)
	arm.PriorBeta = clampFloat(arm.PriorBeta+dB, MinBetaParam, MaxBetaParam)
	arm.Alpha = clampFloat(arm.Alpha+dA, MinBetaParam, MaxBetaParam)
	arm.Beta = clampFloat(arm.Beta+dB, MinBetaParam, MaxBetaParam)
	if !math.IsNaN(chainDeltaEV) && !math.IsInf(chainDeltaEV, 0) && chainDeltaEV >= 0 {
		arm.ChainDeltaEV = clampFloat(chainDeltaEV, 0, MaxChainDeltaEVUSD)
	}
	return true
}

// TopArms returns up to limit tracked arms ranked descending by deterministic UCB-EV index without advancing RNG state.
func (e *Engine) TopArms(limit int) []Decision {
	e.mu.Lock()
	defer e.mu.Unlock()

	if limit <= 0 || len(e.orderedCache) == 0 {
		return nil
	}
	out := make([]Decision, 0, len(e.orderedCache))
	for _, k := range e.orderedCache {
		arm := e.arms[k]
		rew := arm.CalibratedReward
		wIdx, uIdx, post := e.computeDeterministicArmIndicesLocked(arm, rew, arm.ChainDeltaEV, arm.CostMean)
		active := e.activePolicyIndex(wIdx, uIdx, post, rew, arm.ChainDeltaEV, arm.CostMean)
		voiUSD := arm.CostMean * (active/e.shadowPrice - 1.0)
		out = append(out, Decision{
			Allowed:        active >= e.shadowPrice && e.remBudget >= arm.CostMean,
			Arm:            k,
			WhittleIndex:   wIdx,
			UCBIndex:       uIdx,
			ShadowPrice:    e.shadowPrice,
			VoIUSD:         voiUSD,
			PosteriorHit:   post,
			CalibratedRUSD: rew,
			ShouldStop:     active < e.shadowPrice,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UCBIndex != out[j].UCBIndex {
			return out[i].UCBIndex > out[j].UCBIndex
		}
		return out[i].Arm.less(out[j].Arm)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	topKey := out[0].Arm
	for i := range out {
		out[i].RecommendedArm = topKey
	}
	return out
}

// ExportSnapshot returns a deterministic deep copy of all arm posteriors and dual budget state.
func (e *Engine) ExportSnapshot() Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()

	arms := make([]ArmState, 0, len(e.orderedCache))
	for _, k := range e.orderedCache {
		arms = append(arms, *e.arms[k])
	}
	return Snapshot{
		Mode:               e.mode,
		TotalBudgetUSD:     e.totalBudget,
		RemainingBudgetUSD: e.remBudget,
		RemainingSteps:     e.remSteps,
		TotalPulls:         e.totalPulls,
		GammaForget:        e.gammaForget,
		ShadowPrice:        e.shadowPrice,
		Seed:               e.seed,
		SeedStream:         e.seedStream,
		Arms:               arms,
	}
}

// RestoreSnapshot hydrates an Engine from a persisted Snapshot while sanitizing all numeric bounds.
func (e *Engine) RestoreSnapshot(snap Snapshot) error {
	mode, ok := parsePolicyModeStrict(snap.Mode)
	if !ok {
		return ErrInvalidPolicyMode
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.mode = mode
	e.totalBudget = sanitizePositive(snap.TotalBudgetUSD, DefaultBudgetUSD, MaxBudgetUSD)
	e.remBudget = clampFloat(sanitizeFinite(snap.RemainingBudgetUSD, e.totalBudget), 0, MaxBudgetUSD)
	e.initSteps = max(1, int(math.Round(e.totalBudget/DefaultRoutineCostUSD)))
	if snap.RemainingSteps > 0 {
		e.remSteps = snap.RemainingSteps
	} else {
		e.remSteps = max(1, int(math.Round(e.remBudget/DefaultRoutineCostUSD)))
	}
	e.totalPulls = max(int64(0), snap.TotalPulls)
	e.gammaForget = clampFloat(sanitizePositive(snap.GammaForget, DefaultGammaForget, MaxGammaForget), MinGammaForget, MaxGammaForget)
	e.shadowPrice = clampFloat(sanitizePositive(snap.ShadowPrice, InitialShadowPrice(e.totalBudget), MaxShadowPrice), MinShadowPrice, MaxShadowPrice)

	seed1, seed2 := snap.Seed, snap.SeedStream
	if seed1 == 0 && seed2 == 0 {
		seed1, seed2 = cryptoSeedPair()
	} else if seed2 == 0 {
		seed2 = seed1 ^ 0x9e3779b97f4a7c15
	}
	e.seed = seed1
	e.seedStream = seed2
	e.rng = randv2.New(randv2.NewPCG(seed1, seed2))

	e.arms = make(map[ArmKey]*ArmState, min(MaxArms, max(36, len(snap.Arms))))
	e.orderedCache = nil
	for _, raw := range snap.Arms {
		if len(e.arms) >= MaxArms {
			break
		}
		k := raw.Key.Normalize()
		st := sanitizeArmState(k, raw)
		if _, exists := e.arms[k]; !exists {
			e.orderedCache = append(e.orderedCache, k)
		}
		e.arms[k] = st
	}
	if len(e.arms) == 0 {
		for _, k := range CanonicalArms(nil) {
			e.ensureArmLocked(k)
		}
	} else {
		sort.Slice(e.orderedCache, func(i, j int) bool { return e.orderedCache[i].less(e.orderedCache[j]) })
	}
	return nil
}

func (e *Engine) computeArmIndicesLocked(arm *ArmState, reward, deltaEV, effCost float64) (whittleIdx, ucbIdx, postHit float64) {
	postHit = arm.PosteriorMean()
	costSpread := math.Max(0, arm.CostMax-arm.CostMin)
	ucbIdx = UCBEVIndex(reward, arm.Alpha, arm.Beta, effCost, costSpread, deltaEV, max(int64(1), e.totalPulls), MinProbeCostUSD)
	switch e.mode {
	case PolicyThompsonWhittle:
		sampledTheta := SampleBeta(e.rng, arm.Alpha, arm.Beta)
		whittleIdx = (reward*sampledTheta + deltaEV) / math.Max(MinProbeCostUSD, effCost)
	case PolicyUCBEV:
		whittleIdx = ucbIdx
	default:
		whittleIdx = (reward*postHit + deltaEV) / math.Max(MinProbeCostUSD, effCost)
	}
	return whittleIdx, ucbIdx, postHit
}

func (e *Engine) computeDeterministicArmIndicesLocked(arm *ArmState, reward, deltaEV, effCost float64) (whittleIdx, ucbIdx, postHit float64) {
	postHit = arm.PosteriorMean()
	costSpread := math.Max(0, arm.CostMax-arm.CostMin)
	ucbIdx = UCBEVIndex(reward, arm.Alpha, arm.Beta, effCost, costSpread, deltaEV, max(int64(1), e.totalPulls), MinProbeCostUSD)
	if e.mode == PolicyUCBEV {
		whittleIdx = ucbIdx
	} else {
		whittleIdx = (reward*postHit + deltaEV) / math.Max(MinProbeCostUSD, effCost)
	}
	return whittleIdx, ucbIdx, postHit
}

func (e *Engine) activePolicyIndex(whittleIdx, ucbIdx, postHit, reward, deltaEV, effCost float64) float64 {
	switch e.mode {
	case PolicyThompsonWhittle:
		return whittleIdx
	case PolicyUCBEV:
		return ucbIdx
	default:
		return (reward*postHit + deltaEV) / math.Max(MinProbeCostUSD, effCost)
	}
}

func (e *Engine) bestArmLocked(scoredKey ArmKey, scoredIdx float64) (ArmKey, float64) {
	bestKey := scoredKey
	bestScore := scoredIdx
	for _, k := range e.orderedCache {
		if k == scoredKey {
			continue
		}
		arm := e.arms[k]
		rew := arm.CalibratedReward
		wIdx, uIdx, post := e.computeArmIndicesLocked(arm, rew, arm.ChainDeltaEV, arm.CostMean)
		score := e.activePolicyIndex(wIdx, uIdx, post, rew, arm.ChainDeltaEV, arm.CostMean)
		if score > bestScore {
			bestScore = score
			bestKey = k
		}
	}
	return bestKey, bestScore
}

func (e *Engine) ensureArmLocked(k ArmKey) *ArmState {
	if existing, ok := e.arms[k]; ok {
		return existing
	}
	st := newDefaultArmState(k)
	e.arms[k] = st
	e.orderedCache = append(e.orderedCache, k)
	sort.Slice(e.orderedCache, func(i, j int) bool { return e.orderedCache[i].less(e.orderedCache[j]) })
	return st
}

func normalizePolicyMode(mode PolicyMode) PolicyMode {
	if parsed, ok := parsePolicyModeStrict(mode); ok {
		return parsed
	}
	return PolicyThompsonWhittle
}

func parsePolicyModeStrict(mode PolicyMode) (PolicyMode, bool) {
	switch PolicyMode(strings.ToLower(strings.TrimSpace(string(mode)))) {
	case "", PolicyThompsonWhittle:
		return PolicyThompsonWhittle, true
	case PolicyUCBEV:
		return PolicyUCBEV, true
	case PolicyStaticLegacy:
		return PolicyStaticLegacy, true
	default:
		return "", false
	}
}

func cryptoSeedPair() (uint64, uint64) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0x243f6a8885a308d3, 0x13198a2e03707344
	}
	s1 := binary.LittleEndian.Uint64(buf[:8])
	s2 := binary.LittleEndian.Uint64(buf[8:])
	if s1 == 0 && s2 == 0 {
		return 1, 2
	}
	return s1, s2
}

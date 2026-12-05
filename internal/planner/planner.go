// Package planner computes adaptive multi-agent swarm budgets, worker caps, and bidirectional token-to-USD conversions.
package planner

import (
	"encoding/json"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
)

// RegimeScarcity represents tight budgets ($15 or below) where Wave 1 only scans cheap root surfaces.
const RegimeScarcity = "scarcity"

// RegimeBalanced represents medium budgets (above $15 up to $100) with a 33%/67% wave split.
const RegimeBalanced = "balanced"

// RegimeAbundance represents high budgets (above $100) with full worker fan-out and marginal-EV early stopping.
const RegimeAbundance = "abundance"

// LayerWeb identifies client-facing web surface tasks.
const LayerWeb = "L1_WEB"

// LayerBackend identifies API, business logic, and request fuzzing tasks.
const LayerBackend = "L2_BACKEND"

// LayerInfra identifies network ports, services, SSRF, and known CVE checks.
const LayerInfra = "L3_INFRA"

// LayerSupplyAccess identifies secrets, IAM bindings, storage, and supply-chain paths.
const LayerSupplyAccess = "L4_SUPPLY_ACCESS"

const (
	maxBudgetUSD   = 1_000_000.0
	maxTokenBudget = int64(1_000_000_000_000)
	maxRatePerM    = 10_000.0
)

// ModelProfile describes an LLM endpoint and its per-million token rates in USD.
type ModelProfile struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	Model           string  `json:"model"`
	InputPerMillion float64 `json:"input_per_million"`
	OutPerMillion   float64 `json:"output_per_million"`
	FromCatalog     bool    `json:"from_catalog"`
}

// PlanRequest defines user inputs for computing a swarm execution plan.
type PlanRequest struct {
	Name              string            `json:"name,omitempty"`
	Project           string            `json:"project,omitempty"`
	TaskMode          string            `json:"task_mode,omitempty"`
	ExplorationID     string            `json:"exploration_id,omitempty"`
	RestoreToken      string            `json:"restore_token,omitempty"`
	TargetURL         string            `json:"target_url"`
	Description       string            `json:"description,omitempty"`
	Layers            []string          `json:"layers"`
	EnableChains      bool              `json:"enable_chains"`
	EarlyStopEV       bool              `json:"early_stop_ev"`
	EnableChainsSet   bool              `json:"-"`
	EarlyStopEVSet    bool              `json:"-"`
	FallbackLocal     bool              `json:"fallback_local,omitempty"`
	BudgetMode        string            `json:"budget_mode"`
	BudgetUSD         float64           `json:"budget_usd"`
	TokenBudget       int64             `json:"token_budget"`
	MaxWorkers        int               `json:"max_workers"`
	RoutineProfileID  string            `json:"routine_profile_id,omitempty"`
	FlagshipProfileID string            `json:"flagship_profile_id,omitempty"`
	RoleModels        map[string]string `json:"role_models,omitempty"`
	PolicyMode        bandit.PolicyMode `json:"policy_mode,omitempty"`
	BanditSnapshot    *bandit.Snapshot  `json:"bandit_snapshot,omitempty"`
}

// UnmarshalJSON decodes PlanRequest while accepting natural agent aliases (target/url, objective/goal, budget, tokens, workers) and defaulting omitted enable_chains and early_stop_ev fields to true.
func (r *PlanRequest) UnmarshalJSON(data []byte) error {
	type alias PlanRequest
	aux := struct {
		*alias
		Target         string            `json:"target"`
		URL            string            `json:"url"`
		ProjectID      string            `json:"project_id"`
		Mode           string            `json:"mode"`
		AllocationMode bandit.PolicyMode `json:"allocation_mode"`
		Exploration    string            `json:"exploration"`
		ResumeToken    string            `json:"resume_token"`
		Objective      string            `json:"objective"`
		Goal           string            `json:"goal"`
		Budget         *float64          `json:"budget"`
		Tokens         *int64            `json:"tokens"`
		Workers        *int              `json:"workers"`
		EnableChains   *bool             `json:"enable_chains"`
		EarlyStopEV    *bool             `json:"early_stop_ev"`
	}{
		alias: (*alias)(r),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if strings.TrimSpace(r.TargetURL) == "" {
		switch {
		case strings.TrimSpace(aux.Target) != "":
			r.TargetURL = aux.Target
		case strings.TrimSpace(aux.URL) != "":
			r.TargetURL = aux.URL
		}
	}
	if strings.TrimSpace(r.Project) == "" && strings.TrimSpace(aux.ProjectID) != "" {
		r.Project = aux.ProjectID
	}
	if strings.TrimSpace(r.TaskMode) == "" && strings.TrimSpace(aux.Mode) != "" {
		r.TaskMode = aux.Mode
	}
	if strings.TrimSpace(string(r.PolicyMode)) == "" && strings.TrimSpace(string(aux.AllocationMode)) != "" {
		r.PolicyMode = aux.AllocationMode
	}
	if strings.TrimSpace(r.ExplorationID) == "" && strings.TrimSpace(aux.Exploration) != "" {
		r.ExplorationID = aux.Exploration
	}
	if strings.TrimSpace(r.RestoreToken) == "" && strings.TrimSpace(aux.ResumeToken) != "" {
		r.RestoreToken = aux.ResumeToken
	}
	if strings.TrimSpace(r.Description) == "" {
		switch {
		case strings.TrimSpace(aux.Objective) != "":
			r.Description = aux.Objective
		case strings.TrimSpace(aux.Goal) != "":
			r.Description = aux.Goal
		}
	}
	if r.BudgetUSD == 0 && aux.Budget != nil {
		r.BudgetUSD = *aux.Budget
	}
	if r.TokenBudget == 0 && aux.Tokens != nil {
		r.TokenBudget = *aux.Tokens
	}
	if r.MaxWorkers == 0 && aux.Workers != nil {
		r.MaxWorkers = *aux.Workers
	}
	r.EnableChainsSet = aux.EnableChains != nil
	r.EarlyStopEVSet = aux.EarlyStopEV != nil
	r.EnableChains = aux.EnableChains == nil || *aux.EnableChains
	r.EarlyStopEV = aux.EarlyStopEV == nil || *aux.EarlyStopEV
	return nil
}

// SwarmPlan holds the orchestrator's resolved concurrency, wave quotas, and routing parameters.
type SwarmPlan struct {
	Regime               string            `json:"regime"`
	TotalBudgetUSD       float64           `json:"total_budget_usd"`
	TokenBudget          int64             `json:"token_budget"`
	RecommendedWorkers   int               `json:"recommended_workers"`
	MaxWorkersCap        int               `json:"max_workers_cap"`
	Wave1Share           float64           `json:"wave1_share"`
	Wave1CapUSD          float64           `json:"wave1_cap_usd"`
	Wave2ReserveUSD      float64           `json:"wave2_reserve_usd"`
	Wave1MaxItemCostUSD  float64           `json:"wave1_max_item_cost_usd"`
	ParallelWave2Workers int               `json:"parallel_wave2_workers"`
	MarginalEVFloorUSD   float64           `json:"marginal_ev_floor_usd"`
	ActiveLayers         []string          `json:"active_layers"`
	EnableChains         bool              `json:"enable_chains"`
	EarlyStopEV          bool              `json:"early_stop_ev"`
	RoutineModel         string            `json:"routine_model"`
	FlagshipModel        string            `json:"flagship_model"`
	RoleModels           map[string]string `json:"role_models,omitempty"`
	RoutineBlendedPerM   float64           `json:"routine_blended_per_m"`
	FlagshipBlendedPerM  float64           `json:"flagship_blended_per_m"`
	BlendedSwarmPerM     float64           `json:"blended_swarm_per_m"`
	PolicyMode           bandit.PolicyMode `json:"policy_mode,omitempty"`
	ShadowPrice          float64           `json:"shadow_price,omitempty"`
	TopArms              []bandit.Decision `json:"top_arms,omitempty"`
}

// DefaultCatalog returns built-in reference model profiles for standalone operation.
func DefaultCatalog() []ModelProfile {
	return []ModelProfile{
		{ID: "flash_lite", Name: "Gemini Flash-Lite (Routine)", Model: "gemini-2.5-flash-lite", InputPerMillion: 0.10, OutPerMillion: 0.40, FromCatalog: true},
		{ID: "flash", Name: "Gemini Flash (Balanced)", Model: "gemini-2.5-flash", InputPerMillion: 0.30, OutPerMillion: 2.50, FromCatalog: true},
		{ID: "pro", Name: "Gemini Pro (Flagship M3)", Model: "gemini-2.5-pro", InputPerMillion: 1.25, OutPerMillion: 10.00, FromCatalog: true},
		{ID: "sonnet", Name: "Claude Sonnet (Flagship M3)", Model: "claude-sonnet-4", InputPerMillion: 3.00, OutPerMillion: 15.00, FromCatalog: true},
		{ID: "haiku", Name: "Claude Haiku (Routine)", Model: "claude-haiku-3.5", InputPerMillion: 0.80, OutPerMillion: 4.00, FromCatalog: true},
		{ID: "opus", Name: "Claude Opus (Deep Chain)", Model: "claude-opus-4", InputPerMillion: 15.00, OutPerMillion: 75.00, FromCatalog: true},
	}
}

// CatalogFallbackRates estimates input and output rates per 1M tokens from a model identifier.
func CatalogFallbackRates(model string) (inPerM, outPerM float64) {
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(m, "opus"):
		return 15.0, 75.0
	case strings.Contains(m, "sonnet"):
		return 3.0, 15.0
	case strings.Contains(m, "haiku"):
		return 0.80, 4.00
	case strings.Contains(m, "flash-lite") || strings.Contains(m, "flash_lite") || strings.Contains(m, "nano"):
		return 0.10, 0.40
	case strings.Contains(m, "flash") || strings.Contains(m, "mini"):
		return 0.30, 2.50
	case hasModelToken(m, "pro") || strings.Contains(m, "gpt-4") || strings.Contains(m, "gpt-5") || hasModelToken(m, "o3"):
		return 1.25, 10.00
	default:
		return 0.50, 2.00
	}
}

// BlendedRatePerMillion computes a finite 75%-input / 25%-output blended token cost per 1M tokens.
func BlendedRatePerMillion(p ModelProfile) float64 {
	inRate := sanitizePositive(p.InputPerMillion, maxRatePerM)
	outRate := sanitizePositive(p.OutPerMillion, maxRatePerM)
	if inRate <= 0 && outRate <= 0 {
		inRate, outRate = CatalogFallbackRates(p.Model + " " + p.Name)
	} else if inRate <= 0 {
		inRate = outRate * 0.25
	} else if outRate <= 0 {
		outRate = inRate * 4.0
	}
	return round4(math.Min(maxRatePerM, math.Max(0.01, 0.75*inRate+0.25*outRate)))
}

// AutoPickProfiles selects the cheapest fast routine profile and strongest flagship profile from a pool.
func AutoPickProfiles(pool []ModelProfile) (routine, flagship ModelProfile) {
	catalog := pool
	if len(catalog) == 0 {
		catalog = DefaultCatalog()
	}
	routine = catalog[0]
	flagship = catalog[0]
	bestRoutineCost := math.MaxFloat64
	bestFlagshipScore := -1.0

	for _, p := range catalog {
		blend := BlendedRatePerMillion(p)
		if blend < bestRoutineCost {
			bestRoutineCost = blend
			routine = p
		}
		score := blend
		lower := strings.ToLower(p.Model + " " + p.Name)
		isCompact := hasModelToken(lower, "mini") || hasModelToken(lower, "nano") || hasModelToken(lower, "lite")
		if !isCompact && (hasModelToken(lower, "pro") || strings.Contains(lower, "sonnet") || strings.Contains(lower, "opus") || hasModelToken(lower, "o3") || strings.Contains(lower, "gpt-4") || strings.Contains(lower, "gpt-5")) {
			score += 100.0
		}
		if score > bestFlagshipScore {
			bestFlagshipScore = score
			flagship = p
		}
	}
	return routine, flagship
}

// NormalizeLayers filters and deduplicates stack layers, falling back to all four layers when empty.
func NormalizeLayers(layers []string) []string {
	valid := []string{LayerWeb, LayerBackend, LayerInfra, LayerSupplyAccess}
	var out []string
	for _, raw := range layers {
		norm := strings.ToUpper(strings.TrimSpace(raw))
		if slices.Contains(valid, norm) && !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return valid
	}
	return out
}

// Compute builds a complete SwarmPlan and synchronizes USD and token budgets across model profiles.
func Compute(req PlanRequest, pool []ModelProfile) SwarmPlan {
	if len(pool) == 0 {
		pool = DefaultCatalog()
	}
	autoR, autoF := AutoPickProfiles(pool)
	rProf := findProfile(pool, req.RoutineProfileID, autoR)
	fProf := findProfile(pool, req.FlagshipProfileID, autoF)
	roleModels := applyRoleModels(req.RoleModels, pool, &rProf, &fProf)

	rBlend := BlendedRatePerMillion(rProf)
	fBlend := BlendedRatePerMillion(fProf)
	swarmPerM := math.Max(0.01, round4(0.70*rBlend+0.30*fBlend))

	usd := sanitizePositive(req.BudgetUSD, maxBudgetUSD)
	tokens := req.TokenBudget
	if tokens < 0 {
		tokens = 0
	}
	if tokens > maxTokenBudget {
		tokens = maxTokenBudget
	}

	mode := strings.ToLower(strings.TrimSpace(req.BudgetMode))
	switch {
	case mode == "tokens":
		if tokens > 0 {
			rawUSD := (float64(tokens) / 1_000_000.0) * swarmPerM
			if rawUSD >= maxBudgetUSD {
				usd = maxBudgetUSD
				tokens = safeTokensFromUSD(usd, swarmPerM)
			} else {
				usd = math.Max(0.000001, roundMicro(rawUSD))
			}
		} else {
			usd = 0
		}
	case usd > 0:
		tokens = safeTokensFromUSD(usd, swarmPerM)
	case tokens > 0:
		rawUSD := (float64(tokens) / 1_000_000.0) * swarmPerM
		if rawUSD >= maxBudgetUSD {
			usd = maxBudgetUSD
			tokens = safeTokensFromUSD(usd, swarmPerM)
		} else {
			usd = math.Max(0.000001, roundMicro(rawUSD))
		}
	default:
		usd = 12.0
		tokens = safeTokensFromUSD(usd, swarmPerM)
	}

	maxW := req.MaxWorkers
	if maxW <= 0 {
		if usd > 100.0 {
			maxW = 12
		} else {
			maxW = 8
		}
	}
	if maxW > 64 {
		maxW = 64
	}
	layers := NormalizeLayers(req.Layers)

	var (
		regime     string
		recWorkers int
		w1Share    float64
		w1MaxItem  float64
		w2Parallel int
		evFloor    float64
	)

	switch {
	case usd <= 15.0:
		regime = RegimeScarcity
		recWorkers = minInt(maxW, maxInt(2, len(layers)))
		w1Share = 0.20
		w1MaxItem = 0.75
		w2Parallel = 1
		evFloor = 5000.0
	case usd <= 100.0:
		regime = RegimeBalanced
		recWorkers = minInt(maxW, maxInt(4, len(layers)+1))
		w1Share = 0.33
		w1MaxItem = 3.50
		w2Parallel = minInt(recWorkers, 2)
		evFloor = 1000.0
	default:
		regime = RegimeAbundance
		recWorkers = minInt(maxW, maxInt(8, len(layers)*3))
		w1Share = 0.45
		w1MaxItem = round2(usd * 0.15)
		w2Parallel = minInt(recWorkers, maxInt(2, recWorkers/2))
		evFloor = 250.0
	}

	if !req.EnableChains {
		w1Share = 0.85
		w2Parallel = 1
	}

	roundFn := round2
	if usd > 0 && usd < 1.0 {
		roundFn = roundMicro
	}
	totalUSD := roundFn(usd)
	w1Cap := roundFn(totalUSD * w1Share)
	w2Reserve := roundFn(math.Max(0, totalUSD-w1Cap))

	plan := SwarmPlan{
		Regime:               regime,
		TotalBudgetUSD:       totalUSD,
		TokenBudget:          tokens,
		RecommendedWorkers:   recWorkers,
		MaxWorkersCap:        maxW,
		Wave1Share:           w1Share,
		Wave1CapUSD:          w1Cap,
		Wave2ReserveUSD:      w2Reserve,
		Wave1MaxItemCostUSD:  w1MaxItem,
		ParallelWave2Workers: w2Parallel,
		MarginalEVFloorUSD:   evFloor,
		ActiveLayers:         layers,
		EnableChains:         req.EnableChains,
		EarlyStopEV:          req.EarlyStopEV,
		RoutineModel:         rProf.Model,
		FlagshipModel:        fProf.Model,
		RoleModels:           roleModels,
		RoutineBlendedPerM:   rBlend,
		FlagshipBlendedPerM:  fBlend,
		BlendedSwarmPerM:     swarmPerM,
	}
	if strings.TrimSpace(string(req.PolicyMode)) != "" || req.BanditSnapshot != nil {
		applyBanditAdaptation(&plan, req, roundFn)
	}
	return plan
}

func applyBanditAdaptation(plan *SwarmPlan, req PlanRequest, roundFn func(float64) float64) {
	mode := bandit.PolicyMode(strings.ToLower(strings.TrimSpace(string(req.PolicyMode))))
	if mode == "" && req.BanditSnapshot != nil {
		mode = req.BanditSnapshot.Mode
	}
	if mode == "" {
		mode = bandit.PolicyThompsonWhittle
	}

	eng := bandit.NewEngine(bandit.Config{
		Mode:           mode,
		Seed:           1,
		TotalBudgetUSD: plan.TotalBudgetUSD,
		ActiveLayers:   plan.ActiveLayers,
	})
	hasHistory := false
	if req.BanditSnapshot != nil {
		snap := *req.BanditSnapshot
		if snap.Mode == "" {
			snap.Mode = mode
		}
		if err := eng.RestoreSnapshot(snap); err == nil {
			hasHistory = snap.TotalPulls > 0
		}
	}

	plan.PolicyMode = eng.Mode()
	plan.ShadowPrice = round2(eng.ShadowPrice())
	if eng.Mode() == bandit.PolicyStaticLegacy {
		return
	}

	allRanked := eng.TopArms(bandit.MaxArms)
	if len(allRanked) == 0 {
		return
	}
	topLimit := minInt(6, len(allRanked))
	plan.TopArms = slices.Clone(allRanked[:topLimit])

	// Reorder ActiveLayers by descending best per-layer UCB-EV score (stable on original order).
	bestByLayer := make(map[string]float64, len(plan.ActiveLayers))
	for _, d := range allRanked {
		if cur, ok := bestByLayer[d.Arm.Layer]; !ok || d.UCBIndex > cur {
			bestByLayer[d.Arm.Layer] = d.UCBIndex
		}
	}
	origOrder := make(map[string]int, len(plan.ActiveLayers))
	for i, layer := range plan.ActiveLayers {
		origOrder[layer] = i
	}
	reordered := slices.Clone(plan.ActiveLayers)
	sort.SliceStable(reordered, func(i, j int) bool {
		si := bestByLayer[reordered[i]]
		sj := bestByLayer[reordered[j]]
		if si != sj {
			return si > sj
		}
		return origOrder[reordered[i]] < origOrder[reordered[j]]
	})
	plan.ActiveLayers = reordered

	// M7: continuous C-infinity budget laws derived from shadow price (eliminating $15/$100 step cliffs).
	if plan.TotalBudgetUSD > 0 {
		plan.MarginalEVFloorUSD = round2(math.Min(5000.0, math.Max(250.0, eng.ShadowPrice()*bandit.DefaultFlagshipCost)))
		rawItemCap := 0.15 * plan.TotalBudgetUSD * (1.0 - math.Exp(-plan.TotalBudgetUSD/25.0))
		plan.Wave1MaxItemCostUSD = round2(math.Min(math.Max(0.50, 0.15*plan.TotalBudgetUSD), math.Max(0.50, rawItemCap)))
	}

	// M7: unbiased mean-surplus wave split (fixing 24-arm Wave-1 vs 12-arm Wave-2 cardinality bias).
	if plan.EnableChains && plan.TotalBudgetUSD > 0 {
		smoothW1 := 0.20 + 0.25*(1.0-math.Exp(-plan.TotalBudgetUSD/60.0))
		blended := smoothW1
		if hasHistory {
			if empiricalW1, ok := computeUnbiasedWave1Share(allRanked, eng.ShadowPrice()); ok {
				blended = 0.5*smoothW1 + 0.5*empiricalW1
			}
		}
		blended = math.Min(0.70, math.Max(0.15, blended))
		plan.Wave1Share = round4(blended)
		plan.Wave1CapUSD = roundFn(plan.TotalBudgetUSD * plan.Wave1Share)
		plan.Wave2ReserveUSD = roundFn(math.Max(0, plan.TotalBudgetUSD-plan.Wave1CapUSD))
	}
}

func computeUnbiasedWave1Share(ranked []bandit.Decision, shadowPrice float64) (float64, bool) {
	var w1Surplus, w2Surplus, w1Raw, w2Raw float64
	var w1Count, w2Count int
	for _, d := range ranked {
		raw := math.Max(0, d.UCBIndex)
		surplus := math.Max(0, d.UCBIndex-shadowPrice)
		if d.Arm.Method == bandit.MethodLogicChain {
			w2Surplus += surplus
			w2Raw += raw
			w2Count++
		} else {
			w1Surplus += surplus
			w1Raw += raw
			w1Count++
		}
	}
	if w1Count == 0 || w2Count == 0 {
		return 0, false
	}
	meanW1 := w1Surplus / float64(w1Count)
	meanW2 := w2Surplus / float64(w2Count)
	if meanW1+meanW2 > 0 {
		return meanW1 / (meanW1 + meanW2), true
	}
	meanRawW1 := w1Raw / float64(w1Count)
	meanRawW2 := w2Raw / float64(w2Count)
	if meanRawW1+meanRawW2 > 0 {
		return meanRawW1 / (meanRawW1 + meanRawW2), true
	}
	return 0, false
}

func applyRoleModels(raw map[string]string, pool []ModelProfile, rProf, fProf *ModelProfile) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	clean := make(map[string]string, len(raw))
	for k, v := range raw {
		nk := strings.ToLower(strings.TrimSpace(k))
		nv := strings.TrimSpace(v)
		if nk != "" && nv != "" {
			clean[nk] = nv
		}
	}
	if len(clean) == 0 {
		return nil
	}
	resolve := func(keys ...string) string {
		for _, k := range keys {
			if m := clean[k]; m != "" {
				return m
			}
		}
		return ""
	}
	overrideProfile := func(target *ModelProfile, modelName string) {
		if modelName == "" {
			return
		}
		for _, p := range pool {
			if p.ID == modelName || strings.EqualFold(p.Model, modelName) || strings.EqualFold(p.Name, modelName) {
				*target = p
				return
			}
		}
		inR, outR := CatalogFallbackRates(modelName)
		*target = ModelProfile{
			ID:              modelName,
			Name:            modelName,
			Model:           modelName,
			InputPerMillion: inR,
			OutPerMillion:   outR,
		}
	}
	overrideProfile(rProf, resolve("wave1", "scout", "forager", "default"))
	overrideProfile(fProf, resolve("wave2", "alchemist", "critic", "default"))
	return clean
}

// RebalanceWaveBudget sweeps unspent Wave-1 surface budget into Wave-2 chain reserve when open chains await verification.
func RebalanceWaveBudget(plan SwarmPlan, wave1SpentUSD float64, pendingChains int) SwarmPlan {
	out := plan
	out.ActiveLayers = slices.Clone(plan.ActiveLayers)
	out.TopArms = slices.Clone(plan.TopArms)
	out.RoleModels = maps.Clone(plan.RoleModels)
	if !out.EnableChains || pendingChains <= 0 {
		return out
	}
	spent := sanitizePositive(wave1SpentUSD, out.TotalBudgetUSD)
	if spent >= out.Wave1CapUSD {
		return out
	}
	roundFn := round2
	if out.TotalBudgetUSD > 0 && out.TotalBudgetUSD < 1.0 {
		roundFn = roundMicro
	}
	// Keep a 15% residual buffer of unused Wave-1 headroom for follow-up sibling leads and sweep 85% to Wave-2.
	unspentW1 := out.Wave1CapUSD - spent
	sweep := roundFn(unspentW1 * 0.85)
	if sweep <= 0 {
		return out
	}
	out.Wave1CapUSD = roundFn(math.Max(spent, out.Wave1CapUSD-sweep))
	out.Wave2ReserveUSD = roundFn(math.Max(0, out.TotalBudgetUSD-out.Wave1CapUSD))
	if out.TotalBudgetUSD > 0 {
		out.Wave1Share = round4(out.Wave1CapUSD / out.TotalBudgetUSD)
	}
	return out
}

func sanitizePositive(v, ceiling float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	if v > ceiling {
		return ceiling
	}
	return v
}

func safeTokensFromUSD(usd, swarmPerM float64) int64 {
	raw := (usd / math.Max(0.01, swarmPerM)) * 1_000_000.0
	if math.IsNaN(raw) || math.IsInf(raw, 0) || raw <= 0 {
		return 0
	}
	if raw >= float64(maxTokenBudget) {
		return maxTokenBudget
	}
	return int64(math.Round(raw))
}

func findProfile(pool []ModelProfile, id string, fallback ModelProfile) ModelProfile {
	clean := strings.TrimSpace(id)
	if clean == "" || clean == "0" || strings.EqualFold(clean, "auto") {
		return fallback
	}
	for _, p := range pool {
		if p.ID == clean || strings.EqualFold(p.Model, clean) || strings.EqualFold(p.Name, clean) {
			return p
		}
	}
	return fallback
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

func round4(v float64) float64 {
	return math.Round(v*10000.0) / 10000.0
}

func roundMicro(v float64) float64 {
	return math.Round(v*1_000_000.0) / 1_000_000.0
}

func hasModelToken(s, token string) bool {
	return slices.Contains(strings.FieldsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	}), token)
}

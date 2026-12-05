package planner

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
)

func TestComputeThreeRegimesAndBidirectionalTokens(t *testing.T) {
	scarcity := Compute(PlanRequest{
		TargetURL:    "https://app.example.com",
		Layers:       []string{LayerWeb, LayerBackend, LayerSupplyAccess},
		EnableChains: true,
		EarlyStopEV:  true,
		BudgetMode:   "usd",
		BudgetUSD:    12.0,
		MaxWorkers:   10,
	}, nil)

	if scarcity.Regime != RegimeScarcity {
		t.Fatalf("expected scarcity regime, got %q", scarcity.Regime)
	}
	if scarcity.Wave1CapUSD != 2.40 || scarcity.Wave2ReserveUSD != 9.60 {
		t.Fatalf("unexpected scarcity wave split: %+v", scarcity)
	}
	if scarcity.Wave1MaxItemCostUSD != 0.75 {
		t.Fatalf("expected root cost cap 0.75, got %v", scarcity.Wave1MaxItemCostUSD)
	}
	if scarcity.RecommendedWorkers > scarcity.MaxWorkersCap || scarcity.RecommendedWorkers != 3 {
		t.Fatalf("expected 3 recommended workers for 3 layers, got %d", scarcity.RecommendedWorkers)
	}

	abundance := Compute(PlanRequest{
		TargetURL:    "https://corp.example.com",
		Layers:       []string{LayerWeb, LayerBackend, LayerInfra, LayerSupplyAccess},
		EnableChains: true,
		EarlyStopEV:  true,
		BudgetMode:   "usd",
		BudgetUSD:    1000.0,
		MaxWorkers:   12,
	}, nil)

	if abundance.Regime != RegimeAbundance {
		t.Fatalf("expected abundance regime, got %q", abundance.Regime)
	}
	if abundance.RecommendedWorkers != 12 || abundance.ParallelWave2Workers != 6 {
		t.Fatalf("expected 12 workers and 6 parallel wave-2 workers, got %+v", abundance)
	}
	if abundance.TokenBudget <= 0 {
		t.Fatalf("expected positive token budget, got %d", abundance.TokenBudget)
	}

	// Round-trip Token -> USD using the exact token count from abundance.
	roundTrip := Compute(PlanRequest{
		TargetURL:    "https://corp.example.com",
		EnableChains: true,
		EarlyStopEV:  true,
		BudgetMode:   "tokens",
		TokenBudget:  abundance.TokenBudget,
		MaxWorkers:   12,
	}, nil)
	if math.Abs(roundTrip.TotalBudgetUSD-1000.0) > 0.05 {
		t.Fatalf("expected round-trip USD ~1000.0, got %.4f", roundTrip.TotalBudgetUSD)
	}

	// Extreme float (1e308 / NaN / +Inf) must clamp safely without producing +Inf or negative int64 overflow.
	extreme := Compute(PlanRequest{
		BudgetMode: "usd",
		BudgetUSD:  1e308,
		MaxWorkers: 100,
	}, []ModelProfile{{ID: "x", Model: "pro", InputPerMillion: math.NaN(), OutPerMillion: math.Inf(1)}})
	if math.IsInf(extreme.TotalBudgetUSD, 0) || math.IsNaN(extreme.TotalBudgetUSD) || extreme.TokenBudget <= 0 {
		t.Fatalf("expected clamped finite plan on extreme float, got %+v", extreme)
	}

	var decoded PlanRequest
	if err := json.Unmarshal([]byte(`{"name":"Custom-Audit","target_url":"https://x.test"}`), &decoded); err != nil {
		t.Fatalf("unmarshal PlanRequest failed: %v", err)
	}
	if decoded.Name != "Custom-Audit" || !decoded.EnableChains || !decoded.EarlyStopEV {
		t.Fatalf("expected Name preserved and booleans defaulted to true, got %+v", decoded)
	}

	// Sub-cent token budget must preserve micro-dollar precision (> $0), and 0 tokens in tokens mode must not fall back to stale BudgetUSD.
	subCent := Compute(PlanRequest{
		BudgetMode:  "tokens",
		BudgetUSD:   1000.0,
		TokenBudget: 2000,
	}, nil)
	if subCent.TotalBudgetUSD <= 0 || subCent.Wave1CapUSD <= 0 || subCent.Wave2ReserveUSD <= 0 {
		t.Fatalf("expected positive micro-dollar caps for 2000-token plan, got %+v", subCent)
	}

	zeroTok := Compute(PlanRequest{
		BudgetMode:  "tokens",
		BudgetUSD:   1000.0,
		TokenBudget: 0,
	}, nil)
	if zeroTok.TotalBudgetUSD != 0 || zeroTok.TokenBudget != 0 {
		t.Fatalf("expected budget_mode=tokens with 0 tokens to yield 0 USD rather than stale BudgetUSD, got %+v", zeroTok)
	}

	// Token budget exceeding maxBudgetUSD ($1M) clamps both USD and TokenBudget consistently.
	clampedTok := Compute(PlanRequest{
		BudgetMode:  "tokens",
		TokenBudget: maxTokenBudget,
	}, []ModelProfile{{ID: "exp", Model: "opus", InputPerMillion: 100, OutPerMillion: 400}})
	if clampedTok.TotalBudgetUSD != maxBudgetUSD || clampedTok.TokenBudget >= maxTokenBudget {
		t.Fatalf("expected TokenBudget resynchronized to maxBudgetUSD ceiling, got %+v", clampedTok)
	}

	// AutoPickProfiles must not treat "Prod" / "Proxy" as flagship "pro" and must recognize gpt-5 flagship.
	rout, flag := AutoPickProfiles([]ModelProfile{
		{ID: "1", Name: "Prod Proxy Fast", Model: "custom-small", InputPerMillion: 0.2, OutPerMillion: 0.8},
		{ID: "2", Name: "Reasoning", Model: "gpt-5", InputPerMillion: 1.25, OutPerMillion: 10.0},
	})
	if rout.ID != "1" || flag.ID != "2" {
		t.Fatalf("expected routine=1 and flagship=2 (gpt-5), got routine=%+v flagship=%+v", rout, flag)
	}

	// Default MaxWorkers in Abundance (> $100) unclamps 4 layers * 3 = 12 workers, and RebalanceWaveBudget sweeps unused W1 to W2.
	abDefault := Compute(PlanRequest{
		TargetURL:    "https://corp.example.com",
		EnableChains: true,
		BudgetMode:   "usd",
		BudgetUSD:    200.0,
	}, nil)
	if abDefault.RecommendedWorkers != 12 {
		t.Fatalf("expected 12 recommended workers in default Abundance plan, got %d", abDefault.RecommendedWorkers)
	}
	rebalanced := RebalanceWaveBudget(abDefault, 10.0, 2)
	if rebalanced.Wave2ReserveUSD <= abDefault.Wave2ReserveUSD || math.Abs((rebalanced.Wave1CapUSD+rebalanced.Wave2ReserveUSD)-abDefault.TotalBudgetUSD) > 0.01 {
		t.Fatalf("expected RebalanceWaveBudget to sweep unused W1 into W2 while preserving TotalBudgetUSD, got %+v", rebalanced)
	}
}

func TestComputeBanditPolicyAndSnapshotAdaptation(t *testing.T) {
	// Default request without PolicyMode or BanditSnapshot keeps exact v1.0 output.
	legacy := Compute(PlanRequest{
		TargetURL:    "https://api.example.com",
		Layers:       []string{LayerWeb, LayerBackend, LayerInfra},
		EnableChains: true,
		EarlyStopEV:  true,
		BudgetMode:   "usd",
		BudgetUSD:    12.0,
	}, nil)
	if legacy.PolicyMode != "" || legacy.ShadowPrice != 0 || len(legacy.TopArms) != 0 {
		t.Fatalf("expected v1.0 legacy plan to leave bandit fields omitted, got %+v", legacy)
	}

	// UnmarshalJSON accepts allocation_mode alias cleanly.
	var decoded PlanRequest
	if err := json.Unmarshal([]byte(`{"target":"https://api.example.com","budget":25,"allocation_mode":"ucb_ev"}`), &decoded); err != nil {
		t.Fatalf("UnmarshalJSON allocation_mode failed: %v", err)
	}
	if decoded.PolicyMode != bandit.PolicyUCBEV {
		t.Fatalf("expected PolicyMode=ucb_ev from allocation_mode alias, got %q", decoded.PolicyMode)
	}

	// Train a bandit snapshot where L2_BACKEND dominates L1_WEB and verify ActiveLayers reordering & Wave shift.
	eng := bandit.NewEngine(bandit.Config{
		Mode:           bandit.PolicyUCBEV,
		Seed:           42,
		TotalBudgetUSD: 50.0,
		ActiveLayers:   []string{LayerWeb, LayerBackend},
	})
	l2Arm := bandit.ArmKey{Layer: LayerBackend, Method: bandit.MethodLogicChain, AssetTier: bandit.TierCritical}
	l1Arm := bandit.ArmKey{Layer: LayerWeb, Method: bandit.MethodKnownSig, AssetTier: bandit.TierLow}
	for range 25 {
		eng.Observe(l2Arm, true, 0.35, 40.0, 40)
		eng.Observe(l1Arm, false, 0.25, 39.0, 39)
	}
	snap := eng.ExportSnapshot()

	adapted := Compute(PlanRequest{
		TargetURL:      "https://api.example.com",
		Layers:         []string{LayerWeb, LayerBackend},
		EnableChains:   true,
		EarlyStopEV:    true,
		BudgetMode:     "usd",
		BudgetUSD:      50.0,
		PolicyMode:     bandit.PolicyUCBEV,
		BanditSnapshot: &snap,
	}, nil)
	if adapted.PolicyMode != bandit.PolicyUCBEV || adapted.ShadowPrice <= 0 || len(adapted.TopArms) == 0 {
		t.Fatalf("expected populated bandit plan telemetry, got %+v", adapted)
	}
	if len(adapted.ActiveLayers) != 2 || adapted.ActiveLayers[0] != LayerBackend {
		t.Fatalf("expected L2_BACKEND ranked first under skewed snapshot, got %v", adapted.ActiveLayers)
	}
	if math.Abs((adapted.Wave1CapUSD+adapted.Wave2ReserveUSD)-adapted.TotalBudgetUSD) > 0.01 {
		t.Fatalf("expected adapted Wave1+Wave2 caps to sum to TotalBudgetUSD, got %+v", adapted)
	}
}

func TestAdaptiveSmoothBudgetScalingAndUnbiasedWaveSplitM7(t *testing.T) {
	// Adaptive PolicyMode eliminates the discontinuous $15.00 -> $15.01 regime cliff.
	p15 := Compute(PlanRequest{
		TargetURL:    "https://api.example.com",
		EnableChains: true,
		EarlyStopEV:  true,
		BudgetMode:   "usd",
		BudgetUSD:    15.00,
		PolicyMode:   bandit.PolicyUCBEV,
	}, nil)
	p1501 := Compute(PlanRequest{
		TargetURL:    "https://api.example.com",
		EnableChains: true,
		EarlyStopEV:  true,
		BudgetMode:   "usd",
		BudgetUSD:    15.01,
		PolicyMode:   bandit.PolicyUCBEV,
	}, nil)
	if math.Abs(p1501.Wave1Share-p15.Wave1Share) > 0.005 {
		t.Fatalf("discontinuity in adaptive Wave1Share across $15: %.4f -> %.4f", p15.Wave1Share, p1501.Wave1Share)
	}
	if math.Abs(p1501.Wave1MaxItemCostUSD-p15.Wave1MaxItemCostUSD) > 0.05 {
		t.Fatalf("discontinuity in adaptive Wave1MaxItemCostUSD across $15: %.2f -> %.2f", p15.Wave1MaxItemCostUSD, p1501.Wave1MaxItemCostUSD)
	}
	if math.Abs(p1501.MarginalEVFloorUSD-p15.MarginalEVFloorUSD) > 5.0 {
		t.Fatalf("discontinuity in adaptive MarginalEVFloorUSD across $15: %.2f -> %.2f", p15.MarginalEVFloorUSD, p1501.MarginalEVFloorUSD)
	}

	// Verify 24 Wave-1 arms vs 12 Wave-2 arms with identical UCBIndex produce exact 0.5000 (not 0.6667!).
	var equal []bandit.Decision
	for _, k := range bandit.CanonicalArms(nil) {
		equal = append(equal, bandit.Decision{Arm: k, UCBIndex: 5000.0})
	}
	share, ok := computeUnbiasedWave1Share(equal, 1500.0)
	if !ok || math.Abs(share-0.5) > 1e-12 {
		t.Fatalf("expected unbiased Wave-1 share 0.5000 on equal UCB across 24 W1 / 12 W2 arms, got %.6f (ok=%v)", share, ok)
	}
}

func TestPlanRoleModelsOverride(t *testing.T) {
	// Explicit wave1/wave2 overrides RoutineModel & FlagshipModel and preserves RoleModels map.
	p1 := Compute(PlanRequest{
		TargetURL:  "https://api.example.com",
		BudgetMode: "usd",
		BudgetUSD:  50.0,
		RoleModels: map[string]string{
			"wave1":     "gemini-2.5-flash",
			"wave2":     "claude-opus-4",
			"scout":     "claude-haiku-3.5",
			"alchemist": "gpt-5",
		},
	}, nil)
	if p1.RoutineModel != "gemini-2.5-flash" || p1.FlagshipModel != "claude-opus-4" {
		t.Fatalf("expected wave1/wave2 RoleModels override, got routine=%q flagship=%q", p1.RoutineModel, p1.FlagshipModel)
	}
	if p1.RoleModels["scout"] != "claude-haiku-3.5" || p1.RoleModels["alchemist"] != "gpt-5" {
		t.Fatalf("expected RoleModels preserved on SwarmPlan, got %+v", p1.RoleModels)
	}

	// Fallback to scout/alchemist when wave1/wave2 omitted, and default when only default is set.
	p2 := Compute(PlanRequest{
		TargetURL:  "https://api.example.com",
		BudgetMode: "usd",
		BudgetUSD:  50.0,
		RoleModels: map[string]string{
			"scout":     "claude-haiku-3.5",
			"alchemist": "gpt-5-custom",
		},
	}, nil)
	if p2.RoutineModel != "claude-haiku-3.5" || p2.FlagshipModel != "gpt-5-custom" {
		t.Fatalf("expected scout/alchemist fallback, got routine=%q flagship=%q", p2.RoutineModel, p2.FlagshipModel)
	}

	p3 := Compute(PlanRequest{
		TargetURL:  "https://api.example.com",
		BudgetMode: "usd",
		BudgetUSD:  50.0,
		RoleModels: map[string]string{"default": "claude-sonnet-4"},
	}, nil)
	if p3.RoutineModel != "claude-sonnet-4" || p3.FlagshipModel != "claude-sonnet-4" {
		t.Fatalf("expected default role model fallback, got routine=%q flagship=%q", p3.RoutineModel, p3.FlagshipModel)
	}
}

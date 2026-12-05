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

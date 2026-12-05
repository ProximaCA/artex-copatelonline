package bandit

import (
	"encoding/json"
	"math"
	randv2 "math/rand/v2"
	"sync"
	"testing"
)

func TestCanonicalArmsAndCalibration(t *testing.T) {
	arms := CanonicalArms(nil)
	if len(arms) != 36 {
		t.Fatalf("expected 36 canonical arms (4x3x3), got %d", len(arms))
	}
	// Verify deterministic L4 x M1 x A3_CRITICAL and L2 x M2 x A2_MED calibration matches validator.go.
	gotL4 := CalibratedRewardUSD(ArmKey{Layer: LayerSupplyAccess, Method: MethodKnownSig, AssetTier: TierCritical}, 1)
	if gotL4 != 3_060_000 {
		t.Fatalf("expected L4xM1xA3 calibrated reward 3060000, got %.0f", gotL4)
	}
	gotL2 := CalibratedRewardUSD(ArmKey{Layer: LayerBackend, Method: MethodConfigEnum, AssetTier: TierMed}, 1)
	if gotL2 != 130_000 {
		t.Fatalf("expected L2xM2xA2 calibrated reward 130000, got %.0f", gotL2)
	}
	gotL2Chain3 := CalibratedRewardUSD(ArmKey{Layer: LayerBackend, Method: MethodLogicChain, AssetTier: TierCritical}, 3)
	// round(200000*4 * 0.45 * 0.85^2) = round(800000 * 0.45 * 0.7225) = 260100.
	if gotL2Chain3 != 260_100 {
		t.Fatalf("expected L2xM3xA3 depth=3 calibrated reward 260100, got %.0f", gotL2Chain3)
	}
}

func TestShadowPriceSmoothContinuity(t *testing.T) {
	// Verify zero step discontinuities across legacy $15 and $100 regime boundaries.
	l15Lo := InitialShadowPrice(14.99)
	l15Hi := InitialShadowPrice(15.01)
	if math.Abs(l15Lo-l15Hi)/l15Lo > 0.002 {
		t.Fatalf("discontinuity detected at $15 boundary: %.4f vs %.4f", l15Lo, l15Hi)
	}
	l100Lo := InitialShadowPrice(99.99)
	l100Hi := InitialShadowPrice(100.01)
	if math.Abs(l100Lo-l100Hi)/l100Lo > 0.002 {
		t.Fatalf("discontinuity detected at $100 boundary: %.4f vs %.4f", l100Lo, l100Hi)
	}
	// Verify monotonic decrease with higher budget and exact spec anchors.
	l12 := InitialShadowPrice(12.0)
	l50 := InitialShadowPrice(50.0)
	l1000 := InitialShadowPrice(1000.0)
	if !(l12 > l50 && l50 > l1000) {
		t.Fatalf("expected strictly decreasing shadow price: l12=%.2f l50=%.2f l1000=%.2f", l12, l50, l1000)
	}
	if math.Abs(l50-1500.0) > 1e-6 {
		t.Fatalf("expected lambda(50)=1500, got %.6f", l50)
	}
	if math.Abs(l12-3792.75) > 0.5 || math.Abs(l1000-214.00) > 0.5 {
		t.Fatalf("shadow price mismatch vs spec: l12=%.2f (want ~3792.75), l1000=%.2f (want ~214.00)", l12, l1000)
	}
	// Overspending pace tightens lambda; underspending pace relaxes lambda.
	tighter := NextShadowPrice(1500.0, 2.00, 10.0, 20, 0.2)
	looser := NextShadowPrice(1500.0, 0.05, 10.0, 20, 0.2)
	if !(tighter > 1500.0 && looser < 1500.0) {
		t.Fatalf("expected tighter>1500>looser, got tighter=%.2f looser=%.2f", tighter, looser)
	}
}

func TestMarsagliaTsangBetaMoments(t *testing.T) {
	rng := randv2.New(randv2.NewPCG(1337, 4242))
	cases := []struct {
		alpha, beta float64
	}{
		{0.2, 3.8},  // alpha < 1 boost path
		{0.5, 0.5},  // symmetric U-shaped < 1
		{2.5, 7.5},  // alpha >= 1 standard path
		{15.0, 5.0}, // concentrated high yield
	}
	const samples = 20_000
	for _, tc := range cases {
		sum := 0.0
		sumSq := 0.0
		for range samples {
			x := SampleBeta(rng, tc.alpha, tc.beta)
			if x < 0 || x > 1 || math.IsNaN(x) {
				t.Fatalf("SampleBeta(%.2f, %.2f) out of [0,1]: %v", tc.alpha, tc.beta, x)
			}
			sum += x
			sumSq += x * x
		}
		empMean := sum / samples
		empVar := sumSq/samples - empMean*empMean
		wantMean := tc.alpha / (tc.alpha + tc.beta)
		wantVar := (tc.alpha * tc.beta) / ((tc.alpha + tc.beta) * (tc.alpha + tc.beta) * (tc.alpha + tc.beta + 1.0))
		if math.Abs(empMean-wantMean) > 0.015 {
			t.Fatalf("Beta(%.2f,%.2f) mean=%.4f, want %.4f", tc.alpha, tc.beta, empMean, wantMean)
		}
		if math.Abs(empVar-wantVar) > 0.01 {
			t.Fatalf("Beta(%.2f,%.2f) var=%.4f, want %.4f", tc.alpha, tc.beta, empVar, wantVar)
		}
	}
	// Nil RNG must safely return deterministic posterior mean.
	if got := SampleBeta(nil, 3.0, 7.0); math.Abs(got-0.3) > 1e-12 {
		t.Fatalf("nil rng SampleBeta returned %.6f, want 0.3", got)
	}
}

func TestClosedFormVoIExact(t *testing.T) {
	// Spec Theorem 2.2 worked example (Case 2: Chain-Unlocking Probe).
	// V_crit = 578,000, lambda = 10,000, c_ver = 1.50, c_probe = 0.15.
	p0 := 0.04
	sens, fpr := 0.90, 0.05
	rho := p0*sens + (1-p0)*fpr
	pi0 := 0.50 * 0.90 * 0.85 * p0
	pi1 := 0.50 * 0.90 * 0.85 * (p0 * sens / rho)
	piNeg := 0.50 * 0.90 * 0.85 * (p0 * (1 - sens) / (1 - rho))
	deltaEV, voiRisk, voiSpend := ClosedFormVoI(pi0, rho, pi1, piNeg, 578_000, 1.50, 0.15, 10_000)
	if math.Abs(deltaEV-6699.06) > 0.5 || math.Abs(voiRisk-5199.06) > 0.5 || math.Abs(voiSpend-0.519906) > 1e-4 {
		t.Fatalf("Case 2 VoI mismatch: deltaEV=%.2f voiRisk=%.2f voiSpend=%.6f", deltaEV, voiRisk, voiSpend)
	}

	// Case 3: Falsification / Spend-Saving Probe (pi0 >= tau).
	p0B := 0.08
	rhoB := p0B*sens + (1-p0B)*fpr
	pi0B := 0.50 * 0.90 * 0.85 * p0B
	pi1B := 0.50 * 0.90 * 0.85 * (p0B * sens / rhoB)
	piNegB := 0.50 * 0.90 * 0.85 * (p0B * (1 - sens) / (1 - rhoB))
	deltaEVB, voiRiskB, _ := ClosedFormVoI(pi0B, rhoB, pi1B, piNegB, 578_000, 1.50, 0.10, 10_000)
	if math.Abs(deltaEVB-11461.32) > 0.5 || math.Abs(voiRiskB-10461.32) > 0.5 {
		t.Fatalf("Case 3 VoI mismatch: deltaEV=%.2f voiRisk=%.2f", deltaEVB, voiRiskB)
	}

	// Case 1: Decision-irrelevant probe (piNeg >= tau) => zero info gain, strictly negative VoI.
	deltaIrrel, voiIrrel, _ := ClosedFormVoI(0.50, 0.50, 0.80, 0.20, 578_000, 1.50, 0.10, 10_000)
	if deltaIrrel != 0 || voiIrrel >= 0 {
		t.Fatalf("Case 1 expected deltaEV=0 and voi<0, got deltaEV=%.2f voi=%.2f", deltaIrrel, voiIrrel)
	}
}

func TestRegretConvergenceVsOracleAfter200Probes(t *testing.T) {
	// Evaluate both PolicyThompsonWhittle and PolicyUCBEV on the 9-arm L2_BACKEND matrix
	// where one optimal arm has 50% hit yield vs 2% background yield on other arms.
	optimal := ArmKey{Layer: LayerBackend, Method: MethodConfigEnum, AssetTier: TierMed}
	trueYield := func(k ArmKey) float64 {
		if k == optimal {
			return 0.50
		}
		return 0.02
	}
	probeCost := func(k ArmKey) float64 {
		if k.Method == MethodLogicChain || k.AssetTier == TierCritical {
			return 0.75
		}
		return 0.05
	}
	oracleROI := CalibratedRewardUSD(optimal, 1) * trueYield(optimal) / probeCost(optimal)

	for _, mode := range []PolicyMode{PolicyThompsonWhittle, PolicyUCBEV} {
		t.Run(string(mode), func(t *testing.T) {
			const seeds = 10
			var post200EV, post200Cost float64
			for s := uint64(1); s <= seeds; s++ {
				eng := NewEngine(Config{
					Mode:           mode,
					Seed:           100 + s,
					TotalBudgetUSD: 500.0,
					GammaForget:    DefaultGammaForget,
					ActiveLayers:   []string{LayerBackend},
				})
				envRNG := randv2.New(randv2.NewPCG(9000+s, 777+s))
				remBudget := 500.0
				const totalProbes = 400
				for step := 1; step <= totalProbes; step++ {
					dec := eng.SelectArm()
					if !dec.Allowed {
						t.Fatalf("seed %d step %d unexpectedly stopped: %s", s, step, dec.Reason)
					}
					c := probeCost(dec.Arm)
					pHit := trueYield(dec.Arm)
					hit := envRNG.Float64() < pHit
					if step > 200 {
						post200EV += CalibratedRewardUSD(dec.Arm, 1) * pHit
						post200Cost += c
					}
					remBudget -= c
					eng.Observe(dec.Arm, hit, c, remBudget, totalProbes-step)
				}
			}
			achievedROI := post200EV / post200Cost
			regretRatio := 1.0 - achievedROI/oracleROI
			if regretRatio >= 0.05 {
				t.Fatalf("%s regret after 200 probes = %.2f%% (>= 5%% target): achievedROI=%.0f oracleROI=%.0f",
					mode, regretRatio*100, achievedROI, oracleROI)
			}
			t.Logf("%s post-200 regret = %.2f%% (achievedROI=%.0f vs oracleROI=%.0f)",
				mode, regretRatio*100, achievedROI, oracleROI)
		})
	}
}

func TestSkewedL2OnlyBeatsStatic2080Split(t *testing.T) {
	// Target has vulnerabilities ONLY on L2_BACKEND (routine M2/A2_MED and flagship M3/A3_CRITICAL);
	// L1_WEB, L3_INFRA, and L4_SUPPLY_ACCESS are hardened (0% hit rate).
	// Compare adaptive Bandit against static 20/80 Wave split under a $12 Scarcity budget.
	const budget = 12.0
	const runs = 30

	hitProb := func(k ArmKey) float64 {
		switch {
		case k.Layer == LayerBackend && k.Method == MethodConfigEnum && k.AssetTier == TierMed:
			return 0.45
		case k.Layer == LayerBackend && k.Method == MethodLogicChain && k.AssetTier == TierCritical:
			return 0.30
		default:
			return 0.0
		}
	}
	armCost := func(k ArmKey) float64 {
		if k.Method == MethodLogicChain || k.AssetTier == TierCritical {
			return 0.75
		}
		return 0.05
	}

	// Static 20/80 baseline: spends 20% ($2.40) uniformly on Wave-1 (M1/M2 across all 4 layers)
	// and 80% ($9.60) uniformly on Wave-2 (M3 across all 4 layers).
	allArms := CanonicalArms(nil)
	var w1Arms, w2Arms []ArmKey
	for _, k := range allArms {
		if k.Method == MethodLogicChain {
			w2Arms = append(w2Arms, k)
		} else {
			w1Arms = append(w1Arms, k)
		}
	}

	var staticTotalEV, staticTotalSpend float64
	var banditTotalEV, banditTotalSpend float64

	for run := uint64(1); run <= runs; run++ {
		// 1. Static 20/80 run.
		w1Budget := budget * 0.20
		w2Budget := budget * 0.80
		idx := 0
		for w1Budget >= 0.05 {
			k := w1Arms[idx%len(w1Arms)]
			idx++
			c := armCost(k)
			if c > w1Budget {
				continue
			}
			w1Budget -= c
			staticTotalSpend += c
			staticTotalEV += CalibratedRewardUSD(k, 1) * hitProb(k)
		}
		idx = 0
		for w2Budget >= 0.75 {
			k := w2Arms[idx%len(w2Arms)]
			idx++
			c := armCost(k)
			if c > w2Budget {
				break
			}
			w2Budget -= c
			staticTotalSpend += c
			staticTotalEV += CalibratedRewardUSD(k, 1) * hitProb(k)
		}

		// 2. Adaptive Thompson-Whittle Bandit run on the exact same $12 budget.
		eng := NewEngine(Config{
			Mode:           PolicyThompsonWhittle,
			Seed:           500 + run,
			TotalBudgetUSD: budget,
			GammaForget:    DefaultGammaForget,
		})
		envRNG := randv2.New(randv2.NewPCG(7000+run, 31337+run))
		rem := budget
		for step := 0; step < 300 && rem >= 0.05; step++ {
			dec := eng.SelectArm()
			if !dec.Allowed || dec.ShouldStop {
				break
			}
			c := armCost(dec.Arm)
			if c > rem {
				// Switch to cheapest affordable positive-EV arm if remaining budget < flagship cost.
				dec = eng.ScoreProbe(ArmKey{Layer: LayerBackend, Method: MethodConfigEnum, AssetTier: TierMed}, 1, 0, 0.05)
				if !dec.Allowed {
					break
				}
				c = 0.05
			}
			p := hitProb(dec.Arm)
			hit := envRNG.Float64() < p
			rem -= c
			banditTotalSpend += c
			banditTotalEV += CalibratedRewardUSD(dec.Arm, 1) * p
			eng.Observe(dec.Arm, hit, c, rem, max(1, int(rem/0.05)))
		}
	}

	staticROI := staticTotalEV / staticTotalSpend
	banditROI := banditTotalEV / banditTotalSpend
	if banditROI <= staticROI*1.5 {
		t.Fatalf("expected Bandit ROI to beat static 20/80 by >1.5x on skewed L2-only target: banditROI=%.0f staticROI=%.0f",
			banditROI, staticROI)
	}
	t.Logf("Skewed L2-only ($12 cap): Bandit ROI=%.0f vs Static 20/80 ROI=%.0f (%.2fx uplift)",
		banditROI, staticROI, banditROI/staticROI)
}

func TestDeterminismSnapshotAndPriorNudge(t *testing.T) {
	cfg := Config{
		Mode:           PolicyThompsonWhittle,
		Seed:           20260405,
		TotalBudgetUSD: 40.0,
		GammaForget:    0.985,
	}
	e1 := NewEngine(cfg)
	e2 := NewEngine(cfg)

	for step := 1; step <= 25; step++ {
		d1 := e1.SelectArm()
		d2 := e2.SelectArm()
		if d1 != d2 {
			t.Fatalf("step %d non-deterministic decision:\n  e1=%+v\n  e2=%+v", step, d1, d2)
		}
		hit := step%5 == 0
		rem := 40.0 - float64(step)*0.10
		e1.Observe(d1.Arm, hit, 0.10, rem, 100-step)
		e2.Observe(d2.Arm, hit, 0.10, rem, 100-step)
	}

	// Snapshot round-trip through JSON must preserve exact state and subsequent decisions.
	snap := e1.ExportSnapshot()
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var decoded Snapshot
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	restored := NewEngine(Config{Mode: PolicyUCBEV, Seed: 1, TotalBudgetUSD: 1.0})
	if err := restored.RestoreSnapshot(decoded); err != nil {
		t.Fatalf("restore snapshot: %v", err)
	}
	if restored.ShadowPrice() != e1.ShadowPrice() || restored.TotalPulls() != e1.TotalPulls() {
		t.Fatalf("snapshot mismatch: shadow %.6f vs %.6f, pulls %d vs %d",
			restored.ShadowPrice(), e1.ShadowPrice(), restored.TotalPulls(), e1.TotalPulls())
	}
	// Restore must reject invalid policy mode fail-closed.
	decoded.Mode = PolicyMode("bogus_mode")
	if err := restored.RestoreSnapshot(decoded); err == nil {
		t.Fatalf("expected error for invalid policy mode on restore")
	}

	// Prior nudge (RCI / Causal Hypergraph wave-2 boost) must lift target arm cleanly to #1.
	chainArm := ArmKey{Layer: LayerBackend, Method: MethodLogicChain, AssetTier: TierCritical}
	before := e1.ScoreProbe(chainArm, 1, 0, 0.75)
	if !e1.ApplyPriorNudge(chainArm, 4.0, 0.0, 10_000_000.0) {
		t.Fatalf("ApplyPriorNudge returned false for canonical arm")
	}
	after := e1.ScoreProbe(chainArm, 1, 0, 0.75)
	if after.UCBIndex <= before.UCBIndex || after.PosteriorHit <= before.PosteriorHit {
		t.Fatalf("expected ApplyPriorNudge to elevate UCBIndex & PosteriorHit: before=%+v after=%+v", before, after)
	}
	top := e1.TopArms(3)
	if len(top) != 3 || top[0].Arm != chainArm {
		t.Fatalf("expected nudged chain arm at rank #1, got %+v", top)
	}
}

func TestEarlyStopOnExhaustedZeroEVArms(t *testing.T) {
	// On an exhausted all-zero L1_WEB target under a $100 budget, UCB-EV must trigger
	// voi_below_shadow_price_stop early and bank substantial unspent budget.
	const totalBudget = 100.0
	eng := NewEngine(Config{
		Mode:            PolicyUCBEV,
		Seed:            99,
		TotalBudgetUSD:  totalBudget,
		GammaForget:     1.0,
		InitShadowPrice: 45_000.0,
		ActiveLayers:    []string{LayerWeb},
	})
	rem := totalBudget
	stopped := false
	for step := 1; step <= 2000; step++ {
		dec := eng.SelectArm()
		if dec.ShouldStop && !dec.Allowed {
			stopped = true
			if dec.Reason != "voi_below_shadow_price_stop" {
				t.Fatalf("unexpected stop reason: %s (rem=%.2f)", dec.Reason, rem)
			}
			break
		}
		c := 0.05
		if dec.Arm.Method == MethodLogicChain || dec.Arm.AssetTier == TierCritical {
			c = 0.75
		}
		rem -= c
		eng.Observe(dec.Arm, false, c, rem, max(1, 2000-step))
	}
	if !stopped {
		t.Fatalf("expected UCB-EV engine to trigger VoI early stop on all-zero L1_WEB target")
	}
	if rem <= totalBudget*0.50 {
		t.Fatalf("expected >50%% budget banked by VoI early stop, remaining=%.2f/%.2f", rem, totalBudget)
	}
	t.Logf("VoI early stop banked $%.2f / $%.2f (%.1f%% saved) on exhausted L1_WEB", rem, totalBudget, (rem/totalBudget)*100)
}

func TestNaNInfNegativeClampingAndMaxArmsCap(t *testing.T) {
	nan := math.NaN()
	posInf := math.Inf(1)
	negInf := math.Inf(-1)

	eng := NewEngine(Config{
		Mode:            PolicyMode("unknown_fallback"),
		Seed:            7,
		TotalBudgetUSD:  nan,
		GammaForget:     posInf,
		InitShadowPrice: negInf,
	})
	if eng.Mode() != PolicyThompsonWhittle {
		t.Fatalf("expected fallback mode thompson_whittle, got %s", eng.Mode())
	}
	if math.IsNaN(eng.ShadowPrice()) || math.IsInf(eng.ShadowPrice(), 0) {
		t.Fatalf("non-finite shadow price after NaN/Inf config: %v", eng.ShadowPrice())
	}

	key := ArmKey{Layer: LayerInfra, Method: MethodKnownSig, AssetTier: TierMed}
	eng.ObserveYield(key, nan, negInf, posInf, -10)
	eng.ObserveYield(key, posInf, nan, -5.0, 0)
	eng.ApplyPriorNudge(key, nan, posInf, negInf)

	dec := eng.ScoreProbe(key, -4, posInf, nan)
	for _, val := range []float64{dec.WhittleIndex, dec.UCBIndex, dec.ShadowPrice, dec.VoIUSD, dec.PosteriorHit, dec.CalibratedRUSD} {
		if math.IsNaN(val) || math.IsInf(val, 0) {
			t.Fatalf("non-finite field in Decision after adversarial inputs: %+v", dec)
		}
	}

	// Enforce MaxArms cap against unbounded custom arm keys.
	for i := range MaxArms + 50 {
		custom := ArmKey{
			Layer:     "CUSTOM_L_" + string(rune('A'+i%26)) + string(rune('0'+i/26)),
			Method:    MethodConfigEnum,
			AssetTier: TierMed,
		}
		eng.Observe(custom, false, 0.05, 10.0, 50)
	}
	if got := eng.ArmCount(); got > MaxArms {
		t.Fatalf("ArmCount exceeded MaxArms: %d > %d", got, MaxArms)
	}
	// Scoring an untracked arm at cap must not panic or grow the map.
	extra := eng.ScoreProbe(ArmKey{Layer: "OVERFLOW_LAYER", Method: MethodKnownSig, AssetTier: TierLow}, 1, 0, 0.05)
	if math.IsNaN(extra.WhittleIndex) || eng.ArmCount() > MaxArms {
		t.Fatalf("overflow arm scoring violated cap or finiteness: count=%d dec=%+v", eng.ArmCount(), extra)
	}
}

func TestConcurrentRaceSafety(t *testing.T) {
	eng := NewEngine(Config{
		Mode:           PolicyThompsonWhittle,
		Seed:           42,
		TotalBudgetUSD: 250.0,
		GammaForget:    DefaultGammaForget,
	})

	const workers = 16
	const iters = 80
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := range workers {
		go func(id int) {
			defer wg.Done()
			arm := CanonicalArms(nil)[id%36]
			for i := range iters {
				dec := eng.SelectArm()
				_ = eng.ScoreProbe(arm, 1+(i%3), float64(i*100), 0.05)
				eng.Observe(dec.Arm, i%4 == 0, 0.05, -1, 0)
				if i%10 == 0 {
					eng.ApplyPriorNudge(arm, 0.05, 0.0, float64(i*50))
					_ = eng.TopArms(4)
					_ = eng.ExportSnapshot()
					_ = eng.ShadowPrice()
				}
			}
		}(w)
	}
	wg.Wait()

	if eng.TotalPulls() != workers*iters {
		t.Fatalf("expected %d total pulls, got %d", workers*iters, eng.TotalPulls())
	}
}

func TestRestoreSnapshotZeroAndOmittedDefaults(t *testing.T) {
	// Sparse JSON omitting gamma_forget, shadow_price_lambda, and arm prior fields must fall back
	// to calibrated defaults rather than clamping 0 down to MinGammaForget / MinShadowPrice.
	const sparseJSON = `{"mode":"ucb_ev","total_budget_usd":50,"remaining_budget_usd":40,"arms":[{"key":{"layer":"L2_BACKEND","method":"M2_CONFIG_ENUM","asset_tier":"A2_MED"}}]}`
	var snap Snapshot
	if err := json.Unmarshal([]byte(sparseJSON), &snap); err != nil {
		t.Fatalf("unmarshal sparse snapshot: %v", err)
	}

	eng := NewEngine(Config{Mode: PolicyThompsonWhittle, Seed: 7, TotalBudgetUSD: 12.0})
	if err := eng.RestoreSnapshot(snap); err != nil {
		t.Fatalf("restore sparse snapshot: %v", err)
	}
	got := eng.ExportSnapshot()
	if got.GammaForget != DefaultGammaForget {
		t.Fatalf("omitted GammaForget = %.4f, want DefaultGammaForget %.4f", got.GammaForget, DefaultGammaForget)
	}
	wantLambda := InitialShadowPrice(50.0)
	if math.Abs(got.ShadowPrice-wantLambda) > 1e-9 {
		t.Fatalf("omitted ShadowPrice = %.4f, want InitialShadowPrice(50)=%.4f", got.ShadowPrice, wantLambda)
	}
	if len(got.Arms) != 1 {
		t.Fatalf("expected 1 restored arm, got %d", len(got.Arms))
	}
	a0, b0, initCost := DefaultArmPrior(got.Arms[0].Key)
	if got.Arms[0].Alpha != a0 || got.Arms[0].Beta != b0 || got.Arms[0].CostMean != initCost {
		t.Fatalf("omitted arm fields not restored to defaults: got %+v want (a=%.3f b=%.3f c=%.3f)",
			got.Arms[0], a0, b0, initCost)
	}

	// Negative GammaForget and ShadowPrice must also fall back to defaults (both in RestoreSnapshot and NewEngine).
	snap.GammaForget = -0.5
	snap.ShadowPrice = -100.0
	if err := eng.RestoreSnapshot(snap); err != nil {
		t.Fatalf("restore negative defaults: %v", err)
	}
	gotNeg := eng.ExportSnapshot()
	if gotNeg.GammaForget != DefaultGammaForget || math.Abs(gotNeg.ShadowPrice-wantLambda) > 1e-9 {
		t.Fatalf("negative fields clamped instead of defaulting: gamma=%.4f lambda=%.4f", gotNeg.GammaForget, gotNeg.ShadowPrice)
	}
	engNeg := NewEngine(Config{Mode: PolicyUCBEV, Seed: 3, TotalBudgetUSD: 50.0, GammaForget: -1.0, InitShadowPrice: -50.0})
	snapNeg := engNeg.ExportSnapshot()
	if snapNeg.GammaForget != DefaultGammaForget || math.Abs(snapNeg.ShadowPrice-wantLambda) > 1e-9 {
		t.Fatalf("NewEngine negative fields clamped instead of defaulting: gamma=%.4f lambda=%.4f", snapNeg.GammaForget, snapNeg.ShadowPrice)
	}
}

func TestSelectArmSkipsUnaffordableArms(t *testing.T) {
	// Remaining budget $0.20 cannot afford flagship $0.75 arms, but CAN afford routine $0.05 arms.
	// SelectArm must choose the best affordable arm instead of stopping early on an unaffordable top arm.
	eng := NewEngine(Config{
		Mode:            PolicyUCBEV,
		TotalBudgetUSD:  12.0,
		InitShadowPrice: 100.0,
		Seed:            42,
		ActiveLayers:    []string{LayerBackend},
	})
	flagship := ArmKey{Layer: LayerBackend, Method: MethodLogicChain, AssetTier: TierCritical}
	routine := ArmKey{Layer: LayerBackend, Method: MethodConfigEnum, AssetTier: TierMed}

	// Boost flagship so it would unconditionally beat routine if affordability were ignored.
	eng.ApplyPriorNudge(flagship, 20.0, 0.0, 500000.0)
	eng.Observe(routine, true, 0.05, 0.20, 4)

	dec := eng.SelectArm()
	if !dec.Allowed || dec.ShouldStop {
		t.Fatalf("expected affordable $0.05 arm to be authorized with $0.20 budget, got %+v", dec)
	}
	if dec.Arm == flagship {
		t.Fatalf("SelectArm picked unaffordable flagship arm ($0.75 > $0.20): %+v", dec)
	}
	if dec.Arm.AssetTier == TierCritical || dec.Arm.Method == MethodLogicChain {
		t.Fatalf("SelectArm picked $0.75-class arm under $0.20 budget: %+v", dec)
	}

	// Once remaining budget drops below every tracked arm's CostMean ($0.02 < $0.05), SelectArm stops.
	eng.ObserveOutcome(routine, false, 0.02, 1)
	stopDec := eng.SelectArm()
	if stopDec.Allowed || !stopDec.ShouldStop || stopDec.Reason != "budget_exhausted" {
		t.Fatalf("expected budget_exhausted when no arm is affordable, got %+v", stopDec)
	}
}

func TestTopArmsDoesNotAdvanceRNG(t *testing.T) {
	// Read-only TopArms calls on a seeded Thompson-Whittle engine must never advance PRNG state.
	eRef := NewEngine(Config{Mode: PolicyThompsonWhittle, TotalBudgetUSD: 15.0, Seed: 777})
	eQueried := NewEngine(Config{Mode: PolicyThompsonWhittle, TotalBudgetUSD: 15.0, Seed: 777})

	for step := range 25 {
		topA := eQueried.TopArms(5)
		topB := eQueried.TopArms(5)
		if len(topA) != 5 || len(topB) != 5 {
			t.Fatalf("step %d: expected 5 top arms, got %d / %d", step, len(topA), len(topB))
		}
		for i := range topA {
			if topA[i] != topB[i] {
				t.Fatalf("step %d idx %d: TopArms not deterministic across repeated calls: %+v vs %+v", step, i, topA[i], topB[i])
			}
		}

		dRef := eRef.SelectArm()
		dQueried := eQueried.SelectArm()
		if dRef != dQueried {
			t.Fatalf("step %d: TopArms mutated RNG state: ref=%+v queried=%+v", step, dRef, dQueried)
		}
		rem := math.Max(0.5, 15.0-float64(step+1)*0.05)
		eRef.Observe(dRef.Arm, step%3 == 0, 0.05, rem, 30-step)
		eQueried.Observe(dQueried.Arm, step%3 == 0, 0.05, rem, 30-step)
	}
}

func TestObserveOutcomePreservesCostFloor(t *testing.T) {
	eng := NewEngine(Config{Mode: PolicyUCBEV, TotalBudgetUSD: 12.0, Seed: 99, ActiveLayers: []string{LayerBackend}})
	key := ArmKey{Layer: LayerBackend, Method: MethodLogicChain, AssetTier: TierCritical}

	// Establish observed $0.75 cost via normal Observe, then record outcomes via ObserveOutcome.
	eng.Observe(key, false, 0.75, 11.25, 15)
	beforeSnap := eng.ExportSnapshot()
	var before ArmState
	for _, a := range beforeSnap.Arms {
		if a.Key == key {
			before = a
			break
		}
	}
	if before.CostMean != 0.75 || before.CostMin != 0.75 || before.CostMax != 0.75 {
		t.Fatalf("unexpected initial observed cost: %+v", before)
	}

	eng.ObserveOutcome(key, true, 10.50, 14)
	eng.ObserveOutcome(key, false, 9.75, 13)

	afterSnap := eng.ExportSnapshot()
	var after ArmState
	for _, a := range afterSnap.Arms {
		if a.Key == key {
			after = a
			break
		}
	}
	if after.CostMean != 0.75 || after.CostMin != 0.75 || after.CostMax != 0.75 {
		t.Fatalf("ObserveOutcome mutated cost bounds: got mean=%.4f min=%.4f max=%.4f, want 0.75", after.CostMean, after.CostMin, after.CostMax)
	}
	if after.Pulls != 3 || after.Hits != 1 {
		t.Fatalf("ObserveOutcome did not update pulls/hits: pulls=%d hits=%d", after.Pulls, after.Hits)
	}
	if after.Alpha <= before.Alpha || after.Beta <= before.Beta {
		t.Fatalf("ObserveOutcome did not update Beta posterior: before=(%.4f,%.4f) after=(%.4f,%.4f)", before.Alpha, before.Beta, after.Alpha, after.Beta)
	}
	if math.Abs(afterSnap.RemainingBudgetUSD-9.75) > 1e-9 {
		t.Fatalf("ObserveOutcome did not update remaining budget: got %.4f want 9.75", afterSnap.RemainingBudgetUSD)
	}
}

func TestEmpiricalBayesHierarchicalPoolingM1(t *testing.T) {
	// Observing repeated hits on one L2_BACKEND arm must boost a cold (0-pull) sibling L2_BACKEND arm
	// relative to a cold L1_WEB arm, with zero NaN/Inf and clean snapshot roundtrip.
	eng := NewEngine(Config{Mode: PolicyUCBEV, TotalBudgetUSD: 50.0, Seed: 11})
	hotL2 := ArmKey{Layer: LayerBackend, Method: MethodConfigEnum, AssetTier: TierMed}
	coldL2 := ArmKey{Layer: LayerBackend, Method: MethodKnownSig, AssetTier: TierMed}
	coldL1 := ArmKey{Layer: LayerWeb, Method: MethodKnownSig, AssetTier: TierMed}

	beforeL2 := eng.ScoreProbe(coldL2, 1, 0, 0.05)
	for i := range 20 {
		eng.Observe(hotL2, true, 0.05, 49.0-float64(i)*0.05, 0)
		eng.Observe(ArmKey{Layer: LayerWeb, Method: MethodConfigEnum, AssetTier: TierLow}, false, 0.05, 48.0-float64(i)*0.05, 0)
	}
	afterL2 := eng.ScoreProbe(coldL2, 1, 0, 0.05)
	afterL1 := eng.ScoreProbe(coldL1, 1, 0, 0.05)

	if math.IsNaN(afterL2.PosteriorHit) || math.IsInf(afterL2.PosteriorHit, 0) || math.IsNaN(afterL2.UCBIndex) {
		t.Fatalf("M1 hierarchical pooling produced NaN/Inf: %+v", afterL2)
	}
	if afterL2.PosteriorHit <= beforeL2.PosteriorHit {
		t.Fatalf("expected cold L2 sibling posterior to rise via M1 pooling: before=%.4f after=%.4f", beforeL2.PosteriorHit, afterL2.PosteriorHit)
	}
	if afterL2.PosteriorHit <= afterL1.PosteriorHit*1.5 {
		t.Fatalf("expected cold L2 sibling (%.4f) to substantially exceed cold L1 arm (%.4f)", afterL2.PosteriorHit, afterL1.PosteriorHit)
	}

	// Verify HierarchicalPool survives ExportSnapshot -> RestoreSnapshot bit-for-bit.
	snap := eng.ExportSnapshot()
	if snap.HierarchicalPool == nil || snap.HierarchicalPool.TotalObs <= 0 {
		t.Fatalf("expected non-empty HierarchicalPool in Snapshot, got %+v", snap.HierarchicalPool)
	}
	restored := NewEngine(Config{Mode: PolicyUCBEV, TotalBudgetUSD: 50.0, Seed: 11})
	if err := restored.RestoreSnapshot(snap); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	rL2 := restored.ScoreProbe(coldL2, 1, 0, 0.05)
	if math.Abs(rL2.PosteriorHit-afterL2.PosteriorHit) > 1e-12 || math.Abs(rL2.UCBIndex-afterL2.UCBIndex) > 1e-12 {
		t.Fatalf("restored M1 pooling diverged: got %+v want %+v", rL2, afterL2)
	}
}

func TestCUSUMChangepointSoftResetM4(t *testing.T) {
	// Simulate hot arm (p~0.50 for 30 pulls) then abrupt WAF lockdown (p=0.0):
	// CUSUM-LLR must trigger RegimeShifts >= 1 and drop posterior below 0.10 in <= 25 probes.
	eng := NewEngine(Config{Mode: PolicyUCBEV, TotalBudgetUSD: 50.0, Seed: 21, ActiveLayers: []string{LayerBackend}})
	key := ArmKey{Layer: LayerBackend, Method: MethodConfigEnum, AssetTier: TierMed}
	for i := range 30 {
		eng.Observe(key, i%2 == 0, 0.05, 48.0, 0)
	}
	dropProbes := 0
	var shifts int64
	for i := 1; i <= 35; i++ {
		eng.Observe(key, false, 0.05, 45.0, 0)
		snap := eng.ExportSnapshot()
		for _, a := range snap.Arms {
			if a.Key == key {
				shifts = a.RegimeShifts
				if dropProbes == 0 && a.PosteriorMean() < 0.10 {
					dropProbes = i
				}
			}
		}
	}
	if shifts < 1 {
		t.Fatalf("expected CUSUM-LLR downward changepoint trigger on abrupt WAF drop, got RegimeShifts=%d", shifts)
	}
	if dropProbes == 0 || dropProbes > 25 {
		t.Fatalf("expected rapid post-WAF decay (<0.10 within 25 probes), took %d probes", dropProbes)
	}
}

func TestApplyAnchoredPriorIdempotentAndKLBoundedM5(t *testing.T) {
	eng := NewEngine(Config{Mode: PolicyUCBEV, TotalBudgetUSD: 50.0, Seed: 31, ActiveLayers: []string{LayerBackend}})
	key := ArmKey{Layer: LayerBackend, Method: MethodLogicChain, AssetTier: TierCritical}
	eng.Observe(key, true, 0.75, 49.25, 0)
	baseA, baseB, _ := DefaultArmPrior(key)

	const maxKL = 0.50
	if !eng.ApplyAnchoredPrior(key, 50.0, 0.5, maxKL) {
		t.Fatalf("ApplyAnchoredPrior returned false")
	}
	findArm := func() ArmState {
		for _, a := range eng.ExportSnapshot().Arms {
			if a.Key == key {
				return a
			}
		}
		t.Fatalf("arm not found")
		return ArmState{}
	}
	first := findArm()
	kl := BetaKL(first.PriorAlpha, first.PriorBeta, baseA, baseB)
	if kl > maxKL+1e-6 {
		t.Fatalf("KL trust region violated: BetaKL=%.6f > maxKL=%.6f", kl, maxKL)
	}
	// Repeating 100 times must be strictly idempotent (zero additive stacking).
	for range 100 {
		eng.ApplyAnchoredPrior(key, 50.0, 0.5, maxKL)
	}
	hundredth := findArm()
	if math.Abs(hundredth.PriorAlpha-first.PriorAlpha) > 1e-12 ||
		math.Abs(hundredth.PriorBeta-first.PriorBeta) > 1e-12 ||
		math.Abs(hundredth.Alpha-first.Alpha) > 1e-12 ||
		math.Abs(hundredth.Beta-first.Beta) > 1e-12 {
		t.Fatalf("ApplyAnchoredPrior not idempotent: first=%+v hundredth=%+v", first, hundredth)
	}
}

func TestCostProportionalOMDDualStabilityM7(t *testing.T) {
	// On a $12 budget, spending $0.75 Wave-2 probes on pace with remSteps=0 must NOT violently oscillate lambda.
	eng := NewEngine(Config{Mode: PolicyUCBEV, TotalBudgetUSD: 12.0, Seed: 41, ActiveLayers: []string{LayerBackend}})
	initLam := eng.ShadowPrice()
	w2 := ArmKey{Layer: LayerBackend, Method: MethodLogicChain, AssetTier: TierCritical}
	rem := 12.0
	for range 6 {
		rem -= 0.75
		eng.Observe(w2, false, 0.75, rem, 0)
	}
	gotLam := eng.ShadowPrice()
	ratio := gotLam / initLam
	if ratio > 1.20 || ratio < 0.80 {
		t.Fatalf("cost-proportional OMD dual drifted unexpectedly on on-pace $0.75 probes: init=%.2f got=%.2f (ratio=%.3f)", initLam, gotLam, ratio)
	}
}

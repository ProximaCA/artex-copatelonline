package rci

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func TestDiagnoseCycleFeedbackAndReadOnlyGuarantees(t *testing.T) {
	projDir := t.TempDir()
	eng := NewEngine(projDir)

	// Read-only Status on nonexistent project must return ErrStateNotFound without creating directories.
	if _, sErr := eng.Status("missing-slug"); !errors.Is(sErr, ErrStateNotFound) {
		t.Fatalf("expected ErrStateNotFound, got %v", sErr)
	}
	entries, _ := os.ReadDir(projDir)
	if len(entries) != 0 {
		t.Fatalf("expected zero disk side effects on Status miss, got %d entries", len(entries))
	}

	// Construct realistic mid-campaign ProjectMemory + SessionSnapshot exhibiting all 6 bottlenecks.
	store, err := hive.NewStore(projDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	target := "https://bank.example.com"
	_, _ = store.Record(hive.RecordInput{TargetURL: target, Endpoint: "/static/app.js"})
	_, _ = store.Record(hive.RecordInput{TargetURL: target, Endpoint: "/healthz"})
	_, _ = store.Record(hive.RecordInput{TargetURL: target, Endpoint: "/api/v1/accounts/1042", Severity: "low", Category: "route_disclosure", Summary: "v1 account metadata"})
	_, _ = store.Record(hive.RecordInput{TargetURL: target, Endpoint: "/api/v1/accounts/transfer", Severity: "medium", Category: "auth_weakness", Summary: "missing scope check"})
	_, _ = store.Record(hive.RecordInput{TargetURL: target, Endpoint: "/api/v1/accounts/payout", Severity: "medium", Category: "state_mutation", Summary: "unverified payout trigger"})
	store.RecordProbeOutcome(target, "", "/static/app.js", 1, true)
	store.RecordProbeOutcome(target, "", "/static/app.js", 1, true)
	_ = store.RecordProofVerdict(target, false, "no concrete exploitation indicator matched in HTTP response")
	_ = store.RecordProofVerdict(target, false, "graphql introspection-only response lacks data exposure proof")

	pm, err := store.LoadExisting(target, "")
	if err != nil {
		t.Fatalf("LoadExisting: %v", err)
	}

	plan := planner.Compute(planner.PlanRequest{
		TargetURL:    target,
		BudgetUSD:    12.0,
		EnableChains: true,
		EarlyStopEV:  true,
	}, nil)
	sess := validator.NewSession("sess-rci-1", plan)
	// Spend 80% of Wave-1 cap ($1.95 / $2.40) and trigger an M3 escalation.
	_ = sess.Authorize(1, validator.MethodKnownSig, validator.TierMed, "", 0.65, 10000, 300, true, "")
	_ = sess.Authorize(1, validator.MethodKnownSig, validator.TierMed, "", 0.65, 10000, 300, true, "")
	_ = sess.Authorize(1, validator.MethodKnownSig, validator.TierMed, "", 0.65, 10000, 300, true, "")
	_ = sess.Authorize(2, validator.MethodLogicChain, validator.TierCritical, "chain-stall", 0.0, 20000, 20000, true, "oversized-turn")
	snap := sess.Snapshot()
	// Simulate Wave2SpentUSD == 0 while escalation exists.
	snap.Wave2SpentUSD = 0

	diag := Diagnose(pm, &snap)
	if diag.HarnessScore >= 60 || len(diag.Bottlenecks) < 5 {
		t.Fatalf("expected degraded HarnessScore (<60) and >=5 bottlenecks, got score=%d bottlenecks=%+v", diag.HarnessScore, diag.Bottlenecks)
	}
	if diag.RebalancedPlan == nil || diag.RebalancedPlan.Wave2ReserveUSD <= plan.Wave2ReserveUSD {
		t.Fatalf("expected RebalancedPlan to sweep unused Wave-1 budget into Wave-2, got %+v", diag.RebalancedPlan)
	}

	// Cycle 1: evolves policy and persists rci.json without leaking ProjectDir.
	rep1, err := eng.Cycle(CycleInput{Memory: pm, Session: &snap})
	if err != nil {
		t.Fatalf("Cycle 1 failed: %v", err)
	}
	if rep1.CycleID != "RCI-001" || rep1.Policy.Generation != 1 || !rep1.Policy.ForceWave2Promote || rep1.Policy.ElasticM3Turns < 3 {
		t.Fatalf("unexpected Cycle 1 policy: %+v", rep1)
	}
	rawJSON, _ := json.Marshal(rep1)
	if strings.Contains(string(rawJSON), projDir) {
		t.Fatalf("expected zero filesystem path leak in CycleReport JSON, got %s", string(rawJSON))
	}

	// Verify closed-loop BuildProbeContext -> AuthorizeWithContext behavior:
	// 1) Saturated clean route (/static/app.js) is blocked on cooldown.
	pctxCool := BuildProbeContext(&pm, &rep1.Policy, 1, validator.MethodKnownSig, "", "/static/app.js")
	decCool := sess.AuthorizeWithContext(1, validator.MethodKnownSig, validator.TierLow, "", 0.10, 10000, 100, true, "", pctxCool)
	if decCool.Allowed || decCool.Reason != "rci_route_cooldown" {
		t.Fatalf("expected cooldown block on saturated clean route, got %+v (cooldown=%+v leads=%+v)", decCool, rep1.Policy.CooldownRoutes, pm.OpenLeads)
	}

	// 2) Cold Wave-1 probe on unrelated path gets promoted to Wave 2 while chains await.
	pctxCold := BuildProbeContext(&pm, &rep1.Policy, 1, validator.MethodKnownSig, "", "/api/v1/other")
	decCold := sess.AuthorizeWithContext(1, validator.MethodKnownSig, validator.TierMed, "", 0.10, 10000, 100, true, "", pctxCold)
	if decCold.Allowed || decCold.Reason != "rci_promote_to_wave2" {
		t.Fatalf("expected rci_promote_to_wave2 on cold Wave-1 probe, got %+v", decCold)
	}

	// 3) Open sibling lead (e.g. /api/v2/accounts/1042) bypasses Scarcity $5,000 EV floor and Wave-2 promotion block!
	pctxLead := BuildProbeContext(&pm, &rep1.Policy, 1, validator.MethodConfigEnum, "", "/api/v2/accounts/1042")
	decLead := sess.AuthorizeWithContext(1, validator.MethodConfigEnum, validator.TierMed, "", 0.20, 800, 200, true, "check v2 sibling", pctxLead)
	if !decLead.Allowed || decLead.MatchedItemID == "" {
		t.Fatalf("expected open sibling lead to bypass EV floor and authorize, got %+v", decLead)
	}

	// 4) Open 3-hop chain gets >1.6x EV boost + elastic M3 turns (>4 turns allowed when madeProgress=true).
	topChainID := pm.Chains[0].ID
	pctxChain := BuildProbeContext(&pm, &rep1.Policy, 2, validator.MethodLogicChain, topChainID, "")
	for hop := 1; hop <= 6; hop++ {
		decHop := sess.AuthorizeWithContext(2, validator.MethodLogicChain, validator.TierCritical, topChainID, 0.25, 2500, 2500, true, fmt.Sprintf("hop-%d", hop), pctxChain)
		if !decHop.Allowed {
			t.Fatalf("hop %d: expected elastic M3 chain turn authorized on progress, got %+v", hop, decHop)
		}
	}

	// Simulate resolving chains & verifying proof -> Cycle 2 records positive ScoreDelta and VerifiedChainsDelta!
	_ = store.MarkEndpointVerified("https://bank.example.com/api/v1/accounts/payout")
	for _, c := range pm.Chains {
		_, _ = store.Record(hive.RecordInput{TargetURL: target, ResolveID: c.ID, Resolution: "verified"})
	}
	for _, l := range pm.OpenLeads {
		_, _ = store.Record(hive.RecordInput{TargetURL: target, ResolveID: l.ID, Resolution: "verified"})
	}
	pmImproved, _ := store.LoadExisting(target, "")
	snapAfter := sess.Snapshot()
	rep2, err := eng.Cycle(CycleInput{Memory: pmImproved, Session: &snapAfter})
	if err != nil {
		t.Fatalf("Cycle 2 failed: %v", err)
	}
	if rep2.Delta.ScoreDelta <= 0 || rep2.Delta.VerifiedChainsDelta <= 0 || rep2.HarnessScore < 85 {
		t.Fatalf("expected positive RCI score & chain verification delta in Cycle 2, got %+v", rep2)
	}

	// Verify bounded 64-cycle ring buffer, full policy recovery once bottlenecks clear, and disk reload.
	_ = store.MarkEndpointVerified("https://bank.example.com/api/v1/accounts/1042")
	_ = store.MarkEndpointVerified("https://bank.example.com/api/v1/accounts/transfer")
	_ = store.MarkEndpointVerified("https://bank.example.com/api/v1/accounts/payout")
	pmClean, _ := store.LoadExisting(target, "")
	for range 70 {
		if _, cErr := eng.Cycle(CycleInput{Memory: pmClean}); cErr != nil {
			t.Fatalf("ring buffer cycle failed: %v", cErr)
		}
	}
	reloadedEng := NewEngine(projDir)
	st, err := reloadedEng.Status(pmClean.ProjectSlug)
	if err != nil {
		t.Fatalf("Status after reload failed: %v", err)
	}
	if len(st.Cycles) != maxCyclesPerProject || st.TotalCycles != 72 {
		t.Fatalf("expected bounded %d cycles with TotalCycles=72, got len=%d total=%d", maxCyclesPerProject, len(st.Cycles), st.TotalCycles)
	}
	defPol := DefaultPolicy()
	if st.ActivePolicy.RequireBaselineProof || st.ActivePolicy.ElasticM3Turns != defPol.ElasticM3Turns ||
		st.ActivePolicy.ElasticM3Tokens != defPol.ElasticM3Tokens ||
		st.ActivePolicy.ChainEVMultiplier != defPol.ChainEVMultiplier ||
		st.ActivePolicy.LeadEVMultiplier != defPol.LeadEVMultiplier ||
		st.ActivePolicy.CasteDirectives[hive.RoleAlchemist] != defPol.CasteDirectives[hive.RoleAlchemist] ||
		st.ActivePolicy.CasteDirectives[hive.RoleScout] != defPol.CasteDirectives[hive.RoleScout] {
		t.Fatalf("expected resolved bottlenecks to clear sticky policy mutations and directives, got %+v", st.ActivePolicy)
	}
	stJSON, _ := json.Marshal(st)
	if strings.Contains(string(stJSON), filepath.Clean(projDir)) {
		t.Fatalf("expected zero ProjectDir leak in ProjectState JSON")
	}

	resetSt, err := reloadedEng.Reset(pmImproved.ProjectSlug)
	if err != nil || resetSt.ActivePolicy.Generation != 0 {
		t.Fatalf("expected Reset to restore Generation 0, got %+v (err=%v)", resetSt, err)
	}
}

func TestBuildProbeContextRouteNormalizationBoundedIDsAndWave1ChainGuard(t *testing.T) {
	pm := hive.ProjectMemory{
		ProjectSlug: "norm-test",
		KnownRoutes: []string{"/static/app.js"},
		Chains: []hive.ChainCandidate{
			{ID: "CHAIN-100", Status: "pending", HopCount: 2},
		},
		OpenLeads: []hive.OpenLead{
			{ID: "LEAD-100", Status: "pending", SuggestedPath: "/api/v2/items"},
		},
		Stats: hive.ProjectStats{TotalRoutes: 1, PendingChains: 1, PendingLeads: 1},
	}
	pol := DefaultPolicy()
	pol.Generation = 1
	pol.CooldownRoutes = []string{"/static/app.js"}

	for _, variant := range []string{"/static/app.js/", "/./static/app.js", "./static/app.js"} {
		pctx := BuildProbeContext(&pm, &pol, 1, validator.MethodKnownSig, "", variant)
		if !pctx.CooldownBlocked {
			t.Fatalf("expected route variant %q to hit CooldownRoutes, got %+v", variant, pctx)
		}
	}

	// Prefix-colliding IDs (CHAIN-1000 vs CHAIN-100, LEAD-1000 vs LEAD-100) must not match.
	if pctx := BuildProbeContext(&pm, &pol, 2, validator.MethodLogicChain, "CHAIN-1000", ""); pctx.MatchedItemID != "" {
		t.Fatalf("expected CHAIN-1000 not to collide with CHAIN-100, got %+v", pctx)
	}
	if pctx := BuildProbeContext(&pm, &pol, 1, validator.MethodConfigEnum, "LEAD-1000", "/cold"); pctx.MatchedItemID != "" {
		t.Fatalf("expected LEAD-1000 not to collide with LEAD-100, got %+v", pctx)
	}

	// Wave-1 non-M3 probe referencing pending CHAIN-100 must force Wave-2 promotion without BypassEVFloor.
	w1Chain := BuildProbeContext(&pm, &pol, 1, validator.MethodKnownSig, "CHAIN-100", "")
	if !w1Chain.ForceWave2Promote || w1Chain.BypassEVFloor || w1Chain.MatchedItemID != "CHAIN-100" {
		t.Fatalf("expected Wave-1 CHAIN-100 probe to set ForceWave2Promote=true BypassEVFloor=false, got %+v", w1Chain)
	}
	plan := planner.Compute(planner.PlanRequest{BudgetUSD: 12.0, EnableChains: true, EarlyStopEV: true}, nil)
	sess := validator.NewSession("sess-w1-chain", plan)
	dec := sess.AuthorizeWithContext(1, validator.MethodKnownSig, validator.TierMed, "CHAIN-100", 2.00, 100, 200, true, "", w1Chain)
	if dec.Allowed || dec.Reason != "rci_promote_to_wave2" {
		t.Fatalf("expected Wave-1 CHAIN-100 probe rejected with rci_promote_to_wave2, got %+v", dec)
	}
}

func TestCloneReportUpstreamRCI2IsolationAndAtomicPersistCleanup(t *testing.T) {
	baseDir := t.TempDir()
	eng := NewEngine(baseDir)
	pm := hive.ProjectMemory{
		ProjectSlug: "rci2-clone-test",
		TaskMode:    hive.ModeImprove,
		Findings: []hive.FindingSignal{
			{ID: "F-001", Severity: "medium", Category: "perf_bottleneck", Endpoint: "/internal/rci/rci.go", Summary: "allocs", Verified: true},
		},
		Stats: hive.ProjectStats{MediumCount: 1},
	}
	rep, err := eng.Cycle(CycleInput{Memory: pm, ExportRCI2: true})
	if err != nil || rep.UpstreamRCI2 == nil || len(rep.UpstreamRCI2.VerificationGates) == 0 {
		t.Fatalf("expected Cycle with ExportRCI2=true to populate VerificationGates, got %+v (err=%v)", rep.UpstreamRCI2, err)
	}
	origGate := rep.UpstreamRCI2.VerificationGates[0]
	rep.UpstreamRCI2.VerificationGates[0] = "MUTATED_BY_CALLER"

	st, err := eng.Status("rci2-clone-test")
	if err != nil || st.Cycles[0].UpstreamRCI2.VerificationGates[0] != origGate {
		t.Fatalf("expected UpstreamRCI2.VerificationGates deep-cloned against caller mutation, got %+v", st.Cycles[0].UpstreamRCI2)
	}

	// Failed rename on rci.json must remove temporary .rci-tmp-* file and roll back state.
	failSlug := "rci-rename-fail"
	blockerDir := filepath.Join(baseDir, failSlug, "rci.json", "blocker")
	if err := os.MkdirAll(blockerDir, 0o700); err != nil {
		t.Fatalf("mkdir blocker: %v", err)
	}
	if _, err := eng.Cycle(CycleInput{Memory: hive.ProjectMemory{ProjectSlug: failSlug}}); err == nil {
		t.Fatalf("expected Cycle to fail when rci.json is blocked by directory")
	}
	entries, _ := os.ReadDir(filepath.Join(baseDir, failSlug))
	for _, ent := range entries {
		if strings.Contains(ent.Name(), "tmp") {
			t.Fatalf("expected temporary file cleaned up on failed rename, found %s", ent.Name())
		}
	}
}

func BenchmarkRCICycleParallel(b *testing.B) {
	eng := NewEngine("")
	pm := hive.ProjectMemory{
		ProjectSlug: "bench-target-a1b2c3",
		TargetURL:   "https://bench.example.com",
		KnownRoutes: []string{"/api/v1/orders", "/static/main.js"},
		Findings: []hive.FindingSignal{
			{ID: "F-001", Severity: "low", Category: "route_disclosure", Endpoint: "/api/v1/orders"},
			{ID: "F-002", Severity: "medium", Category: "idor_read", Endpoint: "/api/v1/orders/42"},
		},
		Chains: []hive.ChainCandidate{
			{ID: "CHAIN-001", Title: "BOLA Chain", PriorityScore: 0.95, Status: "pending", SourceFindings: []string{"F-001", "F-002"}},
		},
		Stats: hive.ProjectStats{TotalRoutes: 2, LowCount: 1, MediumCount: 1, UnexpandedMediums: 1, PendingChains: 1},
	}
	var seq atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			n := seq.Add(1)
			cp := pm
			cp.ProjectSlug = fmt.Sprintf("bench-proj-%d", n%16)
			if _, cErr := eng.Cycle(CycleInput{Memory: cp}); cErr != nil {
				b.Fatal(cErr)
			}
		}
	})
}

func TestV29HarnessPolicyJSONBackwardCompatibility(t *testing.T) {
	// Legacy v2.9 rci.json without v3 bandit_prior_nudges or graph_edge_calibration fields must load cleanly.
	const legacyJSON = `{
		"project_slug": "legacy-v29",
		"total_cycles": 2,
		"active_policy": {
			"generation": 2,
			"chain_ev_multiplier": 1.55,
			"lead_ev_multiplier": 1.25,
			"bypass_floor_on_open_work": true,
			"wave1_item_gate_scale": 0.8,
			"force_wave2_promote": true,
			"elastic_m3_turns": 3,
			"elastic_m3_tokens": 32000,
			"require_baseline_proof": true,
			"cooldown_routes": ["/healthz"],
			"caste_directives": {"scout": "focus"},
			"updated_utc": "2026-01-01T00:00:00Z"
		}
	}`
	baseDir := t.TempDir()
	projPath := filepath.Join(baseDir, "legacy-v29")
	if err := os.MkdirAll(projPath, 0o700); err != nil {
		t.Fatalf("mkdir legacy: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projPath, "rci.json"), []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy rci.json: %v", err)
	}

	eng := NewEngine(baseDir)
	pol, active := eng.ActivePolicy("legacy-v29")
	if !active || pol.Generation != 2 || pol.ChainEVMultiplier != 1.55 || !pol.ForceWave2Promote {
		t.Fatalf("failed to load legacy v2.9 policy: active=%v pol=%+v", active, pol)
	}
	if len(pol.BanditPriorNudges) != 0 || len(pol.GraphEdgeCalibration) != 0 {
		t.Fatalf("expected empty v3 fields on legacy policy, got nudges=%+v cal=%+v", pol.BanditPriorNudges, pol.GraphEdgeCalibration)
	}
	// Clean baseline policy must omit empty v3 fields via omitempty.
	rawDef, err := json.Marshal(DefaultPolicy())
	if err != nil {
		t.Fatalf("marshal default policy: %v", err)
	}
	if strings.Contains(string(rawDef), "bandit_prior_nudges") || strings.Contains(string(rawDef), "graph_edge_calibration") {
		t.Fatalf("expected omitempty on empty v3 policy fields, got %s", string(rawDef))
	}
}

func TestDiagnoseAndApplyBanditPriorNudgesAntiCollapse(t *testing.T) {
	wasteArm := bandit.ArmKey{Layer: bandit.LayerWeb, Method: bandit.MethodKnownSig, AssetTier: bandit.TierLow}
	hotArm := bandit.ArmKey{Layer: bandit.LayerBackend, Method: bandit.MethodConfigEnum, AssetTier: bandit.TierMed}

	bEng := bandit.NewEngine(bandit.Config{
		Mode:           bandit.PolicyThompsonWhittle,
		Seed:           42,
		TotalBudgetUSD: 25.0,
		GammaForget:    bandit.DefaultGammaForget,
	})
	// Simulate 6 zero-hit pulls on L1_WEB and 3/4 hits on L2_BACKEND out of 20 total pulls.
	for range 6 {
		bEng.Observe(wasteArm, false, 0.05, -1, 0)
	}
	bEng.Observe(hotArm, true, 0.05, -1, 0)
	bEng.Observe(hotArm, true, 0.05, -1, 0)
	bEng.Observe(hotArm, true, 0.05, -1, 0)
	bEng.Observe(hotArm, false, 0.05, -1, 0)
	otherArm := bandit.ArmKey{Layer: bandit.LayerInfra, Method: bandit.MethodConfigEnum, AssetTier: bandit.TierMed}
	for range 10 {
		bEng.Observe(otherArm, false, 0.05, -1, 0)
	}

	bSnap := bEng.ExportSnapshot()
	plan := planner.Compute(planner.PlanRequest{TargetURL: "https://api.example.com", BudgetUSD: 25.0}, nil)
	sessSnap := validator.SessionSnapshot{
		ID:             "sess-bandit-rci",
		Plan:           plan,
		Wave1SpentUSD:  1.0,
		RemainingTotal: 24.0,
		BanditSnapshot: &bSnap,
	}
	pm := hive.ProjectMemory{
		ProjectSlug: "bandit-rci-proj",
		TargetURL:   "https://api.example.com",
	}

	diag := Diagnose(pm, &sessSnap)
	hasWaste, hasUnderfunded := false, false
	for _, b := range diag.Bottlenecks {
		if b.Code == BottleneckLowYieldArmWaste {
			hasWaste = true
		}
		if b.Code == BottleneckHighYieldArmUnderfunded {
			hasUnderfunded = true
		}
	}
	if !hasWaste || !hasUnderfunded {
		t.Fatalf("expected LOW_YIELD_ARM_WASTE & HIGH_YIELD_ARM_UNDERFUNDED, got %+v", diag.Bottlenecks)
	}

	rciEng := NewEngine("")
	rep, err := rciEng.Cycle(CycleInput{Memory: pm, Session: &sessSnap})
	if err != nil {
		t.Fatalf("RCI Cycle failed: %v", err)
	}
	if len(rep.Policy.BanditPriorNudges) < 2 {
		t.Fatalf("expected >= 2 bounded BanditPriorNudges, got %+v", rep.Policy.BanditPriorNudges)
	}
	for _, n := range rep.Policy.BanditPriorNudges {
		if n.DeltaAlpha < MinNudgeDelta || n.DeltaAlpha > MaxNudgeDelta || n.DeltaBeta < MinNudgeDelta || n.DeltaBeta > MaxNudgeDelta {
			t.Fatalf("nudge out of anti-collapse bounds [%v,%v]: %+v", MinNudgeDelta, MaxNudgeDelta, n)
		}
	}

	// Apply policy nudges to a fresh bandit engine and verify posterior shifts in the intended direction.
	targetBandit := bandit.NewEngine(bandit.Config{Mode: bandit.PolicyUCBEV, Seed: 7, TotalBudgetUSD: 25.0})
	beforeWaste := targetBandit.ScoreProbe(wasteArm, 1, 0, 0.05).PosteriorHit
	beforeHot := targetBandit.ScoreProbe(hotArm, 1, 0, 0.05).PosteriorHit

	applied := ApplyPolicyToBandit(targetBandit, rep.Policy)
	if applied != len(rep.Policy.BanditPriorNudges) {
		t.Fatalf("expected %d applied nudges, got %d", len(rep.Policy.BanditPriorNudges), applied)
	}
	afterWaste := targetBandit.ScoreProbe(wasteArm, 1, 0, 0.05).PosteriorHit
	afterHot := targetBandit.ScoreProbe(hotArm, 1, 0, 0.05).PosteriorHit
	if !(afterWaste < beforeWaste && afterHot > beforeHot) {
		t.Fatalf("nudges did not steer posteriors: waste %.4f->%.4f hot %.4f->%.4f", beforeWaste, afterWaste, beforeHot, afterHot)
	}
	// M5 idempotency: applying the same policy 100x must produce the exact same priors (zero additive stacking).
	snapOnce := targetBandit.ExportSnapshot()
	for range 100 {
		_ = ApplyPolicyToBandit(targetBandit, rep.Policy)
	}
	snap100 := targetBandit.ExportSnapshot()
	for i := range snapOnce.Arms {
		a1, a2 := snapOnce.Arms[i], snap100.Arms[i]
		if math.Abs(a1.PriorAlpha-a2.PriorAlpha) > 1e-12 || math.Abs(a1.PriorBeta-a2.PriorBeta) > 1e-12 ||
			math.Abs(a1.Alpha-a2.Alpha) > 1e-12 || math.Abs(a1.Beta-a2.Beta) > 1e-12 || math.Abs(a1.ChainDeltaEV-a2.ChainDeltaEV) > 1e-12 {
			t.Fatalf("M5 ApplyPolicyToBandit not idempotent after 100x: once=%+v x100=%+v", a1, a2)
		}
	}

	// Anti-collapse guard: repeated extreme/NaN/Inf nudges must never collapse Alpha to 0 or produce NaN.
	extremePol := HarnessPolicy{
		BanditPriorNudges: []BanditPriorNudge{
			{Arm: wasteArm, DeltaAlpha: -999.0, DeltaBeta: 999.0, ChainDeltaEV: math.NaN()},
			{Arm: hotArm, DeltaAlpha: math.Inf(1), DeltaBeta: math.Inf(-1), ChainDeltaEV: math.Inf(1)},
		},
	}
	for range 25 {
		_ = ApplyPolicyToBandit(targetBandit, extremePol)
	}
	finalSnap := targetBandit.ExportSnapshot()
	for _, arm := range finalSnap.Arms {
		if math.IsNaN(arm.Alpha) || math.IsInf(arm.Alpha, 0) || arm.Alpha < bandit.MinBetaParam ||
			math.IsNaN(arm.Beta) || math.IsInf(arm.Beta, 0) || arm.Beta < bandit.MinBetaParam {
			t.Fatalf("anti-collapse invariant violated on arm %+v", arm)
		}
	}
}

func TestDiagnoseNoisyChainLeakAndGraphEdgeCalibrationRoundTrip(t *testing.T) {
	pm := hive.ProjectMemory{
		ProjectSlug: "noisy-chain-proj",
		Chains: []hive.ChainCandidate{
			{ID: "CHAIN-001", Rule: "disclosure_plus_access_pivot", Status: "ruled_out"},
			{ID: "CHAIN-002", Rule: "disclosure_plus_access_pivot", Status: "ruled_out"},
			{ID: "CHAIN-003", Rule: "three_hop_kill_chain", Status: "verified"},
		},
	}

	rciEng := NewEngine(t.TempDir())
	rep, err := rciEng.Cycle(CycleInput{Memory: pm})
	if err != nil {
		t.Fatalf("Cycle failed: %v", err)
	}
	hasNoisy := false
	for _, b := range rep.Bottlenecks {
		if b.Code == BottleneckNoisyChainLeak {
			hasNoisy = true
		}
	}
	if !hasNoisy {
		t.Fatalf("expected NOISY_CHAIN_LEAK bottleneck, got %+v", rep.Bottlenecks)
	}
	calW, ok := rep.Policy.GraphEdgeCalibration["disclosure_plus_access_pivot"]
	if !ok || calW < MinGraphEdgeWeight || calW > MaxGraphEdgeWeight {
		t.Fatalf("expected bounded GraphEdgeCalibration for noisy rule, got %+v", rep.Policy.GraphEdgeCalibration)
	}

	// Build hypergraph with matching edge type and verify ApplyPolicyToGraph recalibrates weight & posterior.
	g := graph.New()
	_ = g.AddNode(graph.Node{ID: "d1", Kind: graph.KindDisclosure, LogOdds: 2.0})
	_ = g.AddNode(graph.Node{ID: "a1", Kind: graph.KindAccess, LogOdds: 2.0})
	_ = g.AddNode(graph.Node{ID: "crit", Kind: graph.KindImpact, LogOdds: -4.0, ImpactUSD: 500_000})
	_ = g.AddHyperedge(graph.Hyperedge{
		ID: "he_noisy", TailIDs: []string{"d1", "a1"}, HeadID: "crit",
		EdgeType: "disclosure_plus_access_pivot", Weight: 0.90, Confidence: 1.0,
	})
	beforePost := g.Propagate().Posteriors["crit"]

	calibrated := ApplyPolicyToGraph(g, rep.Policy)
	if calibrated != 1 {
		t.Fatalf("expected 1 calibrated hyperedge, got %d", calibrated)
	}
	afterSnap := g.ExportSnapshot()
	if math.Abs(afterSnap.Edges[0].Weight-calW) > 1e-9 {
		t.Fatalf("edge weight = %.4f, want %.4f", afterSnap.Edges[0].Weight, calW)
	}
	afterPost := g.Propagate().Posteriors["crit"]
	if !(afterPost < beforePost) {
		t.Fatalf("expected attenuated edge weight to lower posterior: before=%.4f after=%.4f", beforePost, afterPost)
	}

	// Extreme / NaN / negative calibration entries must clamp safely to [0.05, 0.99] or skip cleanly.
	extremeCal := HarnessPolicy{
		GraphEdgeCalibration: map[string]float64{
			"he_noisy": 99.0,
		},
	}
	if n := ApplyPolicyToGraph(g, extremeCal); n != 1 {
		t.Fatalf("expected 1 exact-ID clamped calibration, got %d", n)
	}
	if w := g.ExportSnapshot().Edges[0].Weight; w != MaxGraphEdgeWeight {
		t.Fatalf("expected upper clamp %.2f, got %.4f", MaxGraphEdgeWeight, w)
	}
	// Caller mutation on returned policy map must not mutate persisted engine state.
	rep.Policy.GraphEdgeCalibration["disclosure_plus_access_pivot"] = 0.01
	activePol, ok := rciEng.ActivePolicy("noisy-chain-proj")
	if !ok || activePol.GraphEdgeCalibration["disclosure_plus_access_pivot"] != calW {
		t.Fatalf("expected deep-copied GraphEdgeCalibration in ActivePolicy, got %+v", activePol.GraphEdgeCalibration)
	}
}

func TestRCIV3ConcurrentRace(t *testing.T) {
	rciEng := NewEngine("")
	bEng := bandit.NewEngine(bandit.Config{Mode: bandit.PolicyThompsonWhittle, Seed: 11, TotalBudgetUSD: 50.0})
	g := graph.New()
	_ = g.AddNode(graph.Node{ID: "u1", Kind: graph.KindDisclosure, LogOdds: 1.5})
	_ = g.AddNode(graph.Node{ID: "c1", Kind: graph.KindImpact, LogOdds: -3.0, ImpactUSD: 250_000})
	_ = g.AddHyperedge(graph.Hyperedge{ID: "e1", TailIDs: []string{"u1"}, HeadID: "c1", EdgeType: "disclosure_plus_access_pivot", Weight: 0.80})

	pm := hive.ProjectMemory{
		ProjectSlug: "race-v3",
		Chains: []hive.ChainCandidate{
			{ID: "CHAIN-1", Rule: "disclosure_plus_access_pivot", Status: "ruled_out"},
			{ID: "CHAIN-2", Rule: "disclosure_plus_access_pivot", Status: "ruled_out"},
		},
	}
	var wg sync.WaitGroup
	const workers = 8
	wg.Add(workers)
	for w := range workers {
		go func(id int) {
			defer wg.Done()
			for i := range 20 {
				bSnap := bEng.ExportSnapshot()
				sess := validator.SessionSnapshot{ID: fmt.Sprintf("s-%d-%d", id, i), BanditSnapshot: &bSnap}
				rep, err := rciEng.Cycle(CycleInput{Memory: pm, Session: &sess})
				if err != nil {
					t.Errorf("Cycle failed: %v", err)
					return
				}
				_ = ApplyPolicyToBandit(bEng, rep.Policy)
				_ = ApplyPolicyToGraph(g, rep.Policy)
				_, _ = rciEng.ActivePolicy("race-v3")
			}
		}(w)
	}
	wg.Wait()
}

func TestV4RCIImproveModeAutoRollbackDeadEndsAndDurability(t *testing.T) {
	// 1. ModeImprove Diagnose + evolvePolicy emit engineering-native remediations without pentest BOLA jargon.
	impPM := hive.ProjectMemory{
		ProjectSlug: "copatel-improve",
		TaskMode:    hive.ModeImprove,
		Findings: []hive.FindingSignal{
			{ID: "F-001", Severity: "medium", Category: "perf_bottleneck", Endpoint: "/internal/hive/wal.go", Verified: false},
			{ID: "F-002", Severity: "medium", Category: "domain_coupling", Endpoint: "/internal/hive/store.go", Verified: false},
		},
		OpenLeads: []hive.OpenLead{
			{ID: "LEAD-001", SuggestedPath: "/internal/hive/wal_test.go", Status: "pending"},
			{ID: "LEAD-002", SuggestedPath: "/internal/hive/store_test.go", Status: "pending"},
			{ID: "LEAD-003", SuggestedPath: "/internal/rci/evolve_test.go", Status: "pending"},
		},
		Chains: []hive.ChainCandidate{
			{ID: "CHAIN-001", Rule: "perf_architecture_upgrade", Status: "pending", SourceFindings: []string{"F-001", "F-002"}},
			{ID: "CHAIN-002", Rule: "cross_module_dx_upgrade", Status: "pending", SourceFindings: []string{"F-002"}},
		},
		Telemetry: &hive.HarnessTelemetry{DuplicateProbes: 3, ProofRejected: 3},
		Stats:     hive.ProjectStats{PendingLeads: 3, UnexpandedMediums: 2, PendingChains: 2},
	}
	dir := t.TempDir()
	eng := NewEngine(dir)
	repImp, err := eng.Cycle(CycleInput{Memory: impPM})
	if err != nil {
		t.Fatalf("ModeImprove Cycle: %v", err)
	}
	for _, b := range repImp.Bottlenecks {
		if strings.Contains(strings.ToUpper(b.Remediation), "BOLA") {
			t.Fatalf("expected ModeImprove remediation without pentest BOLA jargon, got %q", b.Remediation)
		}
	}
	for role, directive := range repImp.Policy.CasteDirectives {
		if strings.Contains(strings.ToUpper(directive), "BOLA") {
			t.Fatalf("expected ModeImprove caste directive %q without BOLA jargon, got %q", role, directive)
		}
	}

	// 2. Auto-rollback triggers on ScoreDelta <= -10 with zero new verified findings/chains & persists BestPolicy across reload.
	rbDir := t.TempDir()
	rbEng := NewEngine(rbDir)
	healthyPM := hive.ProjectMemory{
		ProjectSlug: "rollback-proj",
		Findings:    []hive.FindingSignal{{ID: "F-001", Severity: "high", Endpoint: "/api/a", Verified: true}},
		Stats:       hive.ProjectStats{HighCriticalCount: 1},
	}
	c1, err := rbEng.Cycle(CycleInput{Memory: healthyPM})
	if err != nil || c1.RolledBack || c1.HarnessScore < 95 {
		t.Fatalf("healthy cycle 1 mismatch: err=%v rep=%+v", err, c1)
	}
	regressedPM := hive.ProjectMemory{
		ProjectSlug: "rollback-proj",
		Findings:    []hive.FindingSignal{{ID: "F-001", Severity: "high", Endpoint: "/api/a", Verified: true}},
		OpenLeads:   []hive.OpenLead{{ID: "L1", Status: "pending"}, {ID: "L2", Status: "pending"}, {ID: "L3", Status: "pending"}},
		Chains:      []hive.ChainCandidate{{ID: "C1", Status: "pending"}, {ID: "C2", Status: "pending"}},
		Telemetry:   &hive.HarnessTelemetry{DuplicateProbes: 5, ProofRejected: 4},
		Stats:       hive.ProjectStats{HighCriticalCount: 1, PendingLeads: 3, UnexpandedMediums: 2, PendingChains: 2},
	}
	c2, err := rbEng.Cycle(CycleInput{Memory: regressedPM})
	if err != nil || !c2.RolledBack || c2.Delta.ScoreDelta > -10 || !strings.Contains(strings.ToLower(c2.Hypothesis), "rollback") {
		t.Fatalf("expected auto-rollback on regression: err=%v rolledBack=%v delta=%+v hyp=%q", err, c2.RolledBack, c2.Delta, c2.Hypothesis)
	}
	reloaded := NewEngine(rbDir)
	st, err := reloaded.Status("rollback-proj")
	if err != nil || st.BestScore != c1.HarnessScore || st.TotalCycles != 2 {
		t.Fatalf("persisted rollback state mismatch after cold reload: err=%v st=%+v", err, st)
	}

	// 3. DeadEnds in ProjectMemory block Wave-1 probes via CooldownBlocked while allowing active Wave-2 CHAIN-* probes.
	deadPM := hive.ProjectMemory{
		ProjectSlug: "deadend-proj",
		Findings:    []hive.FindingSignal{{ID: "F-10", Endpoint: "/api/v1/legacy", Severity: "medium"}},
		Chains:      []hive.ChainCandidate{{ID: "CHAIN-010", Status: "pending", SourceFindings: []string{"F-10"}}},
		DeadEnds:    []hive.DeadEndProbe{{Endpoint: "/api/v1/legacy", Reason: "404_not_found", StatusCode: 404}},
	}
	w1Ctx := BuildProbeContext(&deadPM, nil, 1, validator.MethodConfigEnum, "branch-1", "/api/v1/legacy")
	if !w1Ctx.CooldownBlocked {
		t.Fatalf("expected Wave-1 probe on confirmed DeadEnd endpoint to set CooldownBlocked=true")
	}
	w2Ctx := BuildProbeContext(&deadPM, nil, 2, validator.MethodLogicChain, "branch-CHAIN-010", "/api/v1/legacy")
	if w2Ctx.CooldownBlocked || w2Ctx.MatchedItemID != "CHAIN-010" {
		t.Fatalf("expected active Wave-2 CHAIN-010 to bypass dead-end cooldown, got %+v", w2Ctx)
	}
}

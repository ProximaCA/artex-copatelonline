package rci

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func TestDiagnoseCycleFeedbackAndReadOnlyGuarantees(t *testing.T) {
	projDir := t.TempDir()
	eng, err := NewEngine(projDir)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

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
	reloadedEng, _ := NewEngine(projDir)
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
	eng, err := NewEngine(baseDir)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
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
	eng, err := NewEngine("")
	if err != nil {
		b.Fatalf("NewEngine: %v", err)
	}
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

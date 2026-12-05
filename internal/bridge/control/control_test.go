package control

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func TestResolveRoleModelsReadOnlyAndOverridePrecedence(t *testing.T) {
	root := t.TempDir()
	store, err := hive.NewStore(root)
	if err != nil {
		t.Fatalf("hive.NewStore: %v", err)
	}

	// Read-only guarantee: calling ResolveRoleModels before any config exists must not create _global/.
	if got := ResolveRoleModels(store, map[string]string{"SCOUT": "gemini-2.5-flash"}); got["scout"] != "gemini-2.5-flash" {
		t.Fatalf("expected normalized request override, got %+v", got)
	}
	if _, err := os.Stat(filepath.Join(root, "_global")); !os.IsNotExist(err) {
		t.Fatalf("expected ResolveRoleModels to be strictly read-only without creating _global/, stat err=%v", err)
	}

	// Persisted config merges underneath explicit request overrides.
	if _, err := store.UpdateRuntimeConfig(hive.RuntimeConfig{
		RoleModels: map[string]string{
			"scout":     "model-persisted-scout",
			"forager":   "model-persisted-forager",
			"alchemist": "model-persisted-alchemist",
		},
	}); err != nil {
		t.Fatalf("SetRuntimeConfig: %v", err)
	}

	plane := NewPlane(store, nil)
	merged := plane.ResolveRoleModels(map[string]string{
		"FORAGER": "model-override-forager",
		"guard":   "model-override-guard",
	})
	if merged["scout"] != "model-persisted-scout" ||
		merged["forager"] != "model-override-forager" ||
		merged["alchemist"] != "model-persisted-alchemist" ||
		merged["guard"] != "model-override-guard" {
		t.Fatalf("unexpected merged role models: %+v", merged)
	}
}

func TestEnforceProviderBudgetFailClosed(t *testing.T) {
	now := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	root := t.TempDir()
	store, err := hive.NewStore(root)
	if err != nil {
		t.Fatalf("hive.NewStore: %v", err)
	}
	plane := NewPlane(store, func() time.Time { return now })

	// 1. Configure rolling hourly cap for openai = $1.00.
	if _, err := store.UpdateRuntimeConfig(hive.RuntimeConfig{
		ProviderHourlyCaps: map[string]float64{"openai": 1.00},
	}); err != nil {
		t.Fatalf("SetRuntimeConfig: %v", err)
	}
	if chk, err := plane.EnforceProviderBudget("openai", 0.40); err != nil || !chk.Allowed {
		t.Fatalf("expected initial openai spend allowed, got chk=%+v err=%v", chk, err)
	}

	// Record $0.90 within window -> next $0.20 must be blocked with ErrProviderHourlyBudgetExceeded.
	if err := store.RecordProviderSpend("openai", 0.90, now.Add(-10*time.Minute)); err != nil {
		t.Fatalf("RecordProviderSpend: %v", err)
	}
	if chk, err := plane.EnforceProviderBudget("openai", 0.20); !errors.Is(err, hive.ErrProviderHourlyBudgetExceeded) || chk.Allowed {
		t.Fatalf("expected ErrProviderHourlyBudgetExceeded, got chk=%+v err=%v", chk, err)
	}

	// 2. Global EmergencyStop overrides everything fail-closed.
	if _, err := store.UpdateRuntimeConfig(hive.RuntimeConfig{
		EmergencyStop:      true,
		ProviderHourlyCaps: map[string]float64{"openai": 100.0},
	}); err != nil {
		t.Fatalf("SetRuntimeConfig emergency stop: %v", err)
	}
	if _, err := plane.EnforceProviderBudget("openai", 0.01); !errors.Is(err, hive.ErrEmergencyStopActive) {
		t.Fatalf("expected ErrEmergencyStopActive, got %v", err)
	}

	// 3. Corrupted runtime config fails closed with ErrRuntimeConfigStorage on a fresh store read.
	cfgPath := filepath.Join(root, "_global", "swarm_config.json")
	if err := os.WriteFile(cfgPath, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatalf("corrupt config: %v", err)
	}
	reloaded, err := hive.NewStore(root)
	if err != nil {
		t.Fatalf("hive.NewStore reloaded: %v", err)
	}
	if _, err := NewPlane(reloaded, func() time.Time { return now }).EnforceProviderBudget("openai", 0.01); !errors.Is(err, hive.ErrRuntimeConfigStorage) {
		t.Fatalf("expected ErrRuntimeConfigStorage on corrupt config, got %v", err)
	}
}

func TestBuildProjectTimelineReadOnlyAndChronological(t *testing.T) {
	root := t.TempDir()
	store, err := hive.NewStore(root)
	if err != nil {
		t.Fatalf("hive.NewStore: %v", err)
	}
	plane := NewPlane(store, nil)

	// 1. Missing project slug must fail with ErrProjectNotFound and create ZERO directories!
	if _, err := plane.BuildProjectTimeline("nonexistent-project-slug"); !errors.Is(err, hive.ErrProjectNotFound) {
		t.Fatalf("expected ErrProjectNotFound for missing slug, got %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("ReadDir root: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("BuildProjectTimeline created orphan entries on missing slug: %+v", entries)
	}

	// 2. Seed a real project with proof receipts (1 wire-attested, 1 plain), Kanban task lifecycle, relay message, and hypergraph.
	slug := "timeline-demo"
	targetURL := "https://timeline.example.com"
	pm, err := store.LoadOrInit(targetURL, slug)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	canonSlug := pm.ProjectSlug
	added, err := store.SwarmBoardOp(hive.BoardInput{
		TargetURL: targetURL,
		Project:   slug,
		Action:    "add",
		Title:     "Exploit BOLA on /api/v1/users/2",
		Role:      hive.RoleAlchemist,
		Priority:  "high",
	})
	if err != nil || added.Task == nil {
		t.Fatalf("SwarmBoardOp add: %v (%+v)", err, added)
	}
	claimed, err := store.SwarmBoardOp(hive.BoardInput{
		TargetURL: targetURL,
		Project:   slug,
		Action:    "claim",
		AgentID:   "sniper-1",
		Role:      hive.RoleAlchemist,
		TaskID:    added.Task.ID,
	})
	if err != nil || claimed.Task == nil {
		t.Fatalf("SwarmBoardOp claim: %v (%+v)", err, claimed)
	}
	if _, err := store.SwarmBoardOp(hive.BoardInput{
		TargetURL: targetURL,
		Project:   slug,
		Action:    "post",
		AgentID:   "sniper-1",
		ToAgent:   "auditor-1",
		Role:      hive.RoleAlchemist,
		Kind:      "handoff",
		Message:   "Captured cross-tenant PII leak",
	}); err != nil {
		t.Fatalf("SwarmBoardOp post: %v", err)
	}
	if _, err := store.SwarmBoardOp(hive.BoardInput{
		TargetURL:  targetURL,
		Project:    slug,
		Action:     "complete",
		TaskID:     added.Task.ID,
		AgentID:    "sniper-1",
		FenceEpoch: claimed.Task.FenceEpoch,
		Resolution: "verified",
		CostUSD:    0.125,
	}); err != nil {
		t.Fatalf("SwarmBoardOp complete: %v", err)
	}

	vault, err := store.OpenProofVault(slug)
	if err != nil {
		t.Fatalf("OpenProofVault: %v", err)
	}
	ev := validator.EvidenceBundle{
		TargetURL:    "https://timeline.example.com/api/v1/users/2",
		Layer:        planner.LayerSupplyAccess,
		Method:       validator.MethodLogicChain,
		HTTPMethod:   "GET",
		StatusCode:   200,
		RequestRaw:   "GET /api/v1/users/2 HTTP/1.1\r\nHost: timeline.example.com\r\n\r\n",
		ResponseBody: `{"vault_token":"s.prod123","database_url":"postgres://prod"}`,
	}
	validator.EvaluateWithOptions(ev, validator.EvalOptions{
		ProofVault:  vault,
		ProjectSlug: slug,
	})
	validator.EvaluateWithOptions(ev, validator.EvalOptions{
		ProofVault:  vault,
		ProjectSlug: slug,
		WireWitness: &proof.WireWitness{
			CaptureSource:     proof.CaptureSourceProxyWire,
			CaptureID:         "cap-feedface00112233",
			TLSSNI:            "timeline.example.com",
			TLSPeerCertSHA256: strings.Repeat("d", 64),
			PeerIP:            "203.0.113.55",
			WireReqSHA256:     strings.Repeat("e", 64),
			WireRespSHA256:    strings.Repeat("f", 64),
		},
	})

	if _, err := store.ApplyProjectGraphPolicy(slug, func(g *graph.Hypergraph) int {
		_ = g.AddNode(graph.Node{ID: "n-entry", Kind: graph.KindRoute, Label: "/api/v1/users/2", LogOdds: 0.85})
		_ = g.AddNode(graph.Node{ID: "n-admin", Kind: graph.KindImpact, Label: "Admin Takeover", ImpactUSD: 50000})
		_ = g.AddHyperedge(graph.Hyperedge{ID: "e-chain", EdgeType: "token_theft", TailIDs: []string{"n-entry"}, HeadID: "n-admin", Weight: 0.6})
		g.Propagate()
		return 1
	}); err != nil {
		t.Fatalf("seed project graph: %v", err)
	}

	tl, err := plane.BuildProjectTimeline(slug)
	if err != nil {
		t.Fatalf("BuildProjectTimeline: %v", err)
	}
	if tl.ProjectSlug != canonSlug || tl.ProofCount != 2 || tl.TaskCount != 1 || tl.GraphNodes != 2 || tl.GraphEdges != 1 {
		t.Fatalf("unexpected timeline counts: %+v", tl)
	}
	if tl.ChainMerkleRoot == "" || tl.TotalCostUSD != 0.125 || tl.TotalEVUSD <= 0 {
		t.Fatalf("expected populated ChainMerkleRoot, TotalCostUSD=0.125, positive TotalEVUSD, got %+v", tl)
	}
	// Verify deterministic chronological ordering & monotonic cumulative cost/EV + wire_attested flag.
	wireCount := 0
	for i := range tl.Events {
		if tl.Events[i].WireAttested {
			wireCount++
		}
		if i > 0 {
			if tl.Events[i].TimestampUnixNS < tl.Events[i-1].TimestampUnixNS {
				t.Fatalf("timeline events not sorted chronologically at index %d: %+v vs %+v", i, tl.Events[i-1], tl.Events[i])
			}
			if tl.Events[i].CumulativeCostUSD < tl.Events[i-1].CumulativeCostUSD {
				t.Fatalf("cumulative cost decreased at index %d", i)
			}
			if tl.Events[i].CumulativeEVUSD < tl.Events[i-1].CumulativeEVUSD {
				t.Fatalf("cumulative EV decreased at index %d", i)
			}
		}
	}
	if wireCount != 1 {
		t.Fatalf("expected exactly 1 wire-attested proof event, got %d", wireCount)
	}
}

func TestApplyRCIPolicyIdempotent(t *testing.T) {
	root := t.TempDir()
	store, err := hive.NewStore(root)
	if err != nil {
		t.Fatalf("hive.NewStore: %v", err)
	}
	slug := "rci-idem-demo"
	if _, err := store.LoadOrInit("https://idem.example.com", slug); err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	if _, err := store.ApplyProjectGraphPolicy(slug, func(g *graph.Hypergraph) int {
		_ = g.AddNode(graph.Node{ID: "n1", Kind: graph.KindRoute, Label: "/login", LogOdds: 0.5})
		_ = g.AddNode(graph.Node{ID: "n2", Kind: graph.KindImpact, Label: "PII Dump", ImpactUSD: 20000})
		_ = g.AddHyperedge(graph.Hyperedge{ID: "e1", EdgeType: "token_theft", TailIDs: []string{"n1"}, HeadID: "n2", Weight: 0.4})
		g.Propagate()
		return 1
	}); err != nil {
		t.Fatalf("seed graph: %v", err)
	}

	sess := validator.NewSession("sess-idem", planner.Compute(planner.PlanRequest{
		TargetURL: "https://idem.example.com",
		BudgetUSD: 50,
	}, nil))
	armKey := bandit.ArmKey{Layer: planner.LayerBackend, Method: validator.MethodLogicChain, AssetTier: bandit.TierCritical}.Normalize()
	// Record empirical bandit observations so we also verify observations are preserved across idempotent re-application.
	sess.ApplyBanditPolicy(func(b *bandit.Engine) int {
		b.Observe(armKey, true, 5000, 0.25, 500)
		b.Observe(armKey, false, 0, 0.25, 500)
		return 1
	})

	pol := rci.HarnessPolicy{
		BanditPriorNudges: []rci.BanditPriorNudge{
			{
				Arm:          armKey,
				DeltaAlpha:   1.5,
				DeltaBeta:    -0.5,
				ChainDeltaEV: 2500,
			},
		},
		GraphEdgeCalibration: map[string]float64{
			"token_theft": 0.78,
		},
	}

	plane := NewPlane(store, nil)
	bApplied1, gApplied1 := plane.ApplyRCIPolicyIdempotent(sess, slug, pol)
	if bApplied1 != 1 || gApplied1 != 1 {
		t.Fatalf("expected first application to update 1 bandit arm and 1 graph edge, got bandit=%d graph=%d", bApplied1, gApplied1)
	}
	snap1 := sess.BanditSnapshot()
	gSnap1, _, err := store.ProjectGraph(slug)
	if err != nil {
		t.Fatalf("ProjectGraph after first apply: %v", err)
	}

	// Re-apply identical policy 9 more times (10 total) — priors and graph edge weights must remain bit-identical!
	for iter := 2; iter <= 10; iter++ {
		_, gN := plane.ApplyRCIPolicyIdempotent(sess, slug, pol)
		if gN != 0 {
			t.Fatalf("iter %d: expected 0 graph mutations on idempotent re-apply, got %d", iter, gN)
		}
	}

	snap10 := sess.BanditSnapshot()
	gSnap10, _, err := store.ProjectGraph(slug)
	if err != nil {
		t.Fatalf("ProjectGraph after 10 applies: %v", err)
	}

	var arm1, arm10 bandit.ArmState
	for _, a := range snap1.Arms {
		if a.Key.Normalize() == armKey {
			arm1 = a
		}
	}
	for _, a := range snap10.Arms {
		if a.Key.Normalize() == armKey {
			arm10 = a
		}
	}
	if arm1.Alpha == 0 || math.Abs(arm1.Alpha-arm10.Alpha) > 1e-12 ||
		math.Abs(arm1.Beta-arm10.Beta) > 1e-12 ||
		math.Abs(arm1.PriorAlpha-arm10.PriorAlpha) > 1e-12 ||
		math.Abs(arm1.PriorBeta-arm10.PriorBeta) > 1e-12 ||
		math.Abs(arm1.ChainDeltaEV-arm10.ChainDeltaEV) > 1e-12 {
		t.Fatalf("bandit prior drifted across 10 idempotent applications:\niter1 = %+v\niter10= %+v", arm1, arm10)
	}
	if len(gSnap1.Edges) != 1 || len(gSnap10.Edges) != 1 || math.Abs(gSnap1.Edges[0].Weight-0.78) > 1e-9 || math.Abs(gSnap1.Edges[0].Weight-gSnap10.Edges[0].Weight) > 1e-12 {
		t.Fatalf("graph edge weight drifted across 10 applications: %+v vs %+v", gSnap1.Edges, gSnap10.Edges)
	}
}

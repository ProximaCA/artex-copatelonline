package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mcp"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

type conformanceSuite struct {
	SpecVersion string `json:"spec_version"`
	PlanVectors []struct {
		Name    string              `json:"name"`
		Request planner.PlanRequest `json:"request"`
		Expect  struct {
			Regime             string  `json:"regime"`
			Wave1CapUSD        float64 `json:"wave1_cap_usd"`
			Wave2ReserveUSD    float64 `json:"wave2_reserve_usd"`
			RecommendedWorkers int     `json:"recommended_workers"`
			MarginalEVFloorUSD float64 `json:"marginal_ev_floor_usd"`
		} `json:"expect"`
	} `json:"plan_vectors"`
	ValidateVectors []struct {
		Name           string                   `json:"name"`
		Bundle         validator.EvidenceBundle `json:"bundle"`
		ExpectAccepted bool                     `json:"expect_accepted"`
		ExpectTier     string                   `json:"expect_tier"`
	} `json:"validate_vectors"`
}

func TestOpenProtocolConformanceVectors(t *testing.T) {
	// 1. Protocol manifest parses cleanly and lists all 16 canonical MCP tools.
	protoRaw, err := os.ReadFile("spec/copatel-protocol.v1.json")
	if err != nil {
		t.Fatalf("read spec/copatel-protocol.v1.json: %v", err)
	}
	var manifest struct {
		SpecVersion string `json:"spec_version"`
		MCPTools    []struct {
			Name    string   `json:"name"`
			Aliases []string `json:"aliases"`
		} `json:"mcp_tools"`
	}
	if err := json.Unmarshal(protoRaw, &manifest); err != nil {
		t.Fatalf("parse protocol manifest: %v", err)
	}
	if manifest.SpecVersion != "copatel-protocol/1.0" || len(manifest.MCPTools) != 16 {
		t.Fatalf("expected copatel-protocol/1.0 with 16 MCP tools, got %+v", manifest)
	}
	seenAliases := make(map[string]string)
	for _, tool := range manifest.MCPTools {
		if got := mcp.CanonicalToolName(tool.Name); got != tool.Name {
			t.Fatalf("manifest tool %q did not canonicalize to itself (got %q)", tool.Name, got)
		}
		for _, alias := range tool.Aliases {
			if prev, dup := seenAliases[alias]; dup {
				t.Fatalf("duplicate alias %q listed for both %q and %q", alias, prev, tool.Name)
			}
			seenAliases[alias] = tool.Name
			if got := mcp.CanonicalToolName(alias); got != tool.Name {
				t.Fatalf("manifest alias %q expected %q from CanonicalToolName, got %q", alias, tool.Name, got)
			}
		}
	}
	for _, requiredAlias := range []string{
		"copatel_list_profiles", "copatel_authorize", "copatel_authorize_probe",
		"copatel_start_session", "copatel_session_create", "copatel_status",
		"copatel_get_session", "copatel_validate_evidence",
		"kanban", "taskbar", "claim_task", "gamification", "leaderboard",
		"session_restore", "resume_session", "restore",
	} {
		if _, ok := seenAliases[requiredAlias]; !ok {
			t.Fatalf("expected implemented alias %q documented in spec/copatel-protocol.v1.json", requiredAlias)
		}
	}

	// 2. Execute canonical plan & validate conformance vectors.
	vecRaw, err := os.ReadFile("spec/vectors.json")
	if err != nil {
		t.Fatalf("read spec/vectors.json: %v", err)
	}
	var suite conformanceSuite
	if err := json.Unmarshal(vecRaw, &suite); err != nil {
		t.Fatalf("parse spec/vectors.json: %v", err)
	}

	for _, pv := range suite.PlanVectors {
		t.Run("plan/"+pv.Name, func(t *testing.T) {
			got := planner.Compute(pv.Request, nil)
			if got.Regime != pv.Expect.Regime ||
				math.Abs(got.Wave1CapUSD-pv.Expect.Wave1CapUSD) > 0.01 ||
				math.Abs(got.Wave2ReserveUSD-pv.Expect.Wave2ReserveUSD) > 0.01 ||
				got.RecommendedWorkers != pv.Expect.RecommendedWorkers ||
				got.MarginalEVFloorUSD != pv.Expect.MarginalEVFloorUSD {
				t.Fatalf("plan conformance mismatch: got=%+v want=%+v", got, pv.Expect)
			}
		})
	}

	for _, vv := range suite.ValidateVectors {
		t.Run("validate/"+vv.Name, func(t *testing.T) {
			got := validator.Evaluate(vv.Bundle)
			if got.Accepted != vv.ExpectAccepted {
				t.Fatalf("validate conformance mismatch: accepted=%v (reason=%q) want=%v", got.Accepted, got.Reason, vv.ExpectAccepted)
			}
			if vv.ExpectTier != "" && got.ResolvedAssetTier != vv.ExpectTier {
				t.Fatalf("validate tier mismatch: got=%s want=%s", got.ResolvedAssetTier, vv.ExpectTier)
			}
		})
	}

	// 3. Verify Hive + RCI + Global Cheat-Sheet end-to-end invariant.
	store, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	saved, err := store.RecordLesson(hive.LessonInput{
		Scope:        "tool_call",
		Tool:         "copatel_rci_propose",
		ErrorCode:    "PROJECT_NOT_FOUND",
		Mistake:      "Called copatel_rci_propose on https://secret.internal.corp with Bearer sk_live_abc123456 before recording signals",
		CorrectUsage: "Call copatel_memory_record(task_mode=\"improve\") first (never send https://fix.internal.corp or COPATEL_ADMIN_TOKEN=topsecret999 or sk_live_fix999).",
	})
	if err != nil {
		t.Fatalf("RecordLesson: %v", err)
	}
	listed, err := store.ListLessons()
	if err != nil || len(listed) != 1 {
		t.Fatalf("expected 1 persisted lesson, got %+v (err=%v)", listed, err)
	}
	brief := store.BriefForSession("https://fresh-target.example.com", "", 6, "", "")
	if len(brief.GlobalCheatsheet) != 1 {
		t.Fatalf("expected 1 sanitized global cheatsheet line, got %+v", brief.GlobalCheatsheet)
	}
	for _, surface := range []string{saved.Mistake, saved.CorrectUsage, listed[0].Mistake, listed[0].CorrectUsage, brief.GlobalCheatsheet[0]} {
		for _, leak := range []string{"secret.internal.corp", "sk_live_abc123456", "fix.internal.corp", "topsecret999", "sk_live_fix999"} {
			if strings.Contains(surface, leak) {
				t.Fatalf("expected %q redacted from %q", leak, surface)
			}
		}
		if !strings.Contains(surface, "[redacted-url]") || !strings.Contains(surface, "[redacted-secret]") {
			t.Fatalf("expected active redaction markers in %q", surface)
		}
	}

	rciEng := rci.NewEngine(store.BaseDir())
	if _, err := rciEng.Status("fresh-target"); err == nil {
		t.Fatalf("expected read-only RCI status miss on uninitialized project")
	}
}

type conformanceV2Suite struct {
	SpecVersion              string `json:"spec_version"`
	BanditShadowPriceVectors []struct {
		BudgetUSD    float64 `json:"budget_usd"`
		ExpectLambda float64 `json:"expect_lambda"`
		Tolerance    float64 `json:"tolerance"`
	} `json:"bandit_shadow_price_vectors"`
	BanditVoIVectors []struct {
		Name                 string  `json:"name"`
		Pi0                  float64 `json:"pi0"`
		RhoPos               float64 `json:"rho_pos"`
		PiPos                float64 `json:"pi_pos"`
		PiNeg                float64 `json:"pi_neg"`
		CritValueUSD         float64 `json:"crit_value_usd"`
		VerifyCostUSD        float64 `json:"verify_cost_usd"`
		ProbeCostUSD         float64 `json:"probe_cost_usd"`
		ShadowPrice          float64 `json:"shadow_price"`
		ExpectDeltaEVRiskUSD float64 `json:"expect_delta_ev_risk_usd"`
		ExpectVoIRiskUSD     float64 `json:"expect_voi_risk_usd"`
		ExpectShouldProbe    bool    `json:"expect_should_probe"`
	} `json:"bandit_voi_vectors"`
	GraphCutsetVectors []struct {
		Name                   string  `json:"name"`
		RootProbA              float64 `json:"root_prob_a"`
		WAB                    float64 `json:"w_ab"`
		WAC                    float64 `json:"w_ac"`
		WBD                    float64 `json:"w_bd"`
		WCD                    float64 `json:"w_cd"`
		ExpectPosteriorD       float64 `json:"expect_posterior_d"`
		ExpectMaxCutset        int     `json:"expect_max_cutset"`
		ExpectApproxLowerBound bool    `json:"expect_approx_lower_bound"`
	} `json:"graph_cutset_vectors"`
	ProofVectors struct {
		CanonicalJSONInput   string `json:"canonical_json_input"`
		CanonicalJSONExpect  string `json:"canonical_json_expect"`
		GenesisProjectSlug   string `json:"genesis_project_slug"`
		GenesisExplorationID string `json:"genesis_exploration_id"`
		ExpectGenesisHash    string `json:"expect_genesis_hash"`
		MerkleLeaf0Input     string `json:"merkle_leaf0_input"`
		MerkleLeaf1Input     string `json:"merkle_leaf1_input"`
		ExpectLeaf0Hex       string `json:"expect_leaf0_hex"`
		ExpectLeaf1Hex       string `json:"expect_leaf1_hex"`
		ExpectRoot01Hex      string `json:"expect_root01_hex"`
		ExpectExitCodes      struct {
			Valid        int `json:"valid"`
			Tamper       int `json:"tamper"`
			BrokenChain  int `json:"broken_chain"`
			BadSignature int `json:"bad_signature"`
		} `json:"expect_exit_codes"`
	} `json:"proof_vectors"`
	MeshAuthVectors struct {
		KeyHex            string `json:"key_hex"`
		NodeID            string `json:"node_id"`
		IssuedUnix        int64  `json:"issued_unix"`
		TTLSeconds        int64  `json:"ttl_seconds"`
		ExpectToken       string `json:"expect_token"`
		VerifyValidUnix   int64  `json:"verify_valid_unix"`
		VerifyExpiredUnix int64  `json:"verify_expired_unix"`
	} `json:"mesh_auth_vectors"`
}

func TestConformanceV2(t *testing.T) {
	// 1. Validate copatel-protocol/2.0 manifest & strict 16-tool ceiling (+0 new MCP tools).
	protoRaw, err := os.ReadFile("spec/copatel-protocol.v2.json")
	if err != nil {
		t.Fatalf("read spec/copatel-protocol.v2.json: %v", err)
	}
	var manifest struct {
		SpecVersion string `json:"spec_version"`
		MCPTools    []struct {
			Name    string   `json:"name"`
			Aliases []string `json:"aliases"`
		} `json:"mcp_tools"`
		RCIBottlenecks []string `json:"rci_bottlenecks"`
	}
	if err := json.Unmarshal(protoRaw, &manifest); err != nil {
		t.Fatalf("parse spec/copatel-protocol.v2.json: %v", err)
	}
	if manifest.SpecVersion != "copatel-protocol/2.0" || len(manifest.MCPTools) != 16 {
		t.Fatalf("expected copatel-protocol/2.0 with strictly 16 MCP tools, got %s (%d tools)", manifest.SpecVersion, len(manifest.MCPTools))
	}
	for _, tool := range manifest.MCPTools {
		if got := mcp.CanonicalToolName(tool.Name); got != tool.Name {
			t.Fatalf("v2 tool %q did not canonicalize to itself (got %q)", tool.Name, got)
		}
		for _, alias := range tool.Aliases {
			if got := mcp.CanonicalToolName(alias); got != tool.Name {
				t.Fatalf("v2 alias %q canonicalized to %q, want %q", alias, got, tool.Name)
			}
		}
	}
	if len(manifest.RCIBottlenecks) != 9 {
		t.Fatalf("expected 9 RCI v3 bottlenecks in manifest, got %d", len(manifest.RCIBottlenecks))
	}

	vecRaw, err := os.ReadFile("spec/vectors.v2.json")
	if err != nil {
		t.Fatalf("read spec/vectors.v2.json: %v", err)
	}
	var suite conformanceV2Suite
	if err := json.Unmarshal(vecRaw, &suite); err != nil {
		t.Fatalf("parse spec/vectors.v2.json: %v", err)
	}

	// 2. Bandit Theorem 1-2 golden vectors (smooth shadow price, closed-form VoI, deterministic policies).
	for _, sv := range suite.BanditShadowPriceVectors {
		got := bandit.InitialShadowPrice(sv.BudgetUSD)
		if math.Abs(got-sv.ExpectLambda) > sv.Tolerance {
			t.Fatalf("InitialShadowPrice(%.2f)=%.4f want %.4f±%.4f", sv.BudgetUSD, got, sv.ExpectLambda, sv.Tolerance)
		}
	}
	for _, vv := range suite.BanditVoIVectors {
		t.Run("bandit_voi/"+vv.Name, func(t *testing.T) {
			deltaEV, voiRisk, voiSpend := bandit.ClosedFormVoI(
				vv.Pi0, vv.RhoPos, vv.PiPos, vv.PiNeg,
				vv.CritValueUSD, vv.VerifyCostUSD, vv.ProbeCostUSD, vv.ShadowPrice,
			)
			if math.Abs(deltaEV-vv.ExpectDeltaEVRiskUSD) > 0.5 || math.Abs(voiRisk-vv.ExpectVoIRiskUSD) > 0.5 {
				t.Fatalf("ClosedFormVoI mismatch: deltaEV=%.2f voiRisk=%.2f want (%.2f, %.2f)",
					deltaEV, voiRisk, vv.ExpectDeltaEVRiskUSD, vv.ExpectVoIRiskUSD)
			}
			if (voiRisk > 0) != vv.ExpectShouldProbe {
				t.Fatalf("should_probe=%v want %v", voiRisk > 0, vv.ExpectShouldProbe)
			}
			if math.Abs(voiSpend-voiRisk/vv.ShadowPrice) > 1e-12 {
				t.Fatalf("dimensional mismatch: voiSpend=%.8f vs voiRisk/lambda=%.8f", voiSpend, voiRisk/vv.ShadowPrice)
			}
		})
	}
	tsA := bandit.NewEngine(bandit.Config{Mode: bandit.PolicyThompsonWhittle, Seed: 42, TotalBudgetUSD: 12.0})
	tsB := bandit.NewEngine(bandit.Config{Mode: bandit.PolicyThompsonWhittle, Seed: 42, TotalBudgetUSD: 12.0})
	if dA, dB := tsA.SelectArm(), tsB.SelectArm(); dA != dB || !dA.Allowed {
		t.Fatalf("Thompson-Whittle non-deterministic or blocked: %+v vs %+v", dA, dB)
	}
	ucb := bandit.NewEngine(bandit.Config{Mode: bandit.PolicyUCBEV, Seed: 42, TotalBudgetUSD: 12.0})
	if d := ucb.SelectArm(); !d.Allowed || d.UCBIndex <= 0 {
		t.Fatalf("UCB-EV invalid initial decision: %+v", d)
	}

	// 3. Causal Hypergraph exact cutset conditioning & strict cycle guard.
	for _, gv := range suite.GraphCutsetVectors {
		t.Run("graph/"+gv.Name, func(t *testing.T) {
			g := graph.New()
			loA := math.Log(gv.RootProbA / (1.0 - gv.RootProbA))
			_ = g.AddNode(graph.Node{ID: "A", Kind: graph.KindDisclosure, LogOdds: loA})
			_ = g.AddNode(graph.Node{ID: "B", Kind: graph.KindAccess, LogOdds: -2.0})
			_ = g.AddNode(graph.Node{ID: "C", Kind: graph.KindCallback, LogOdds: -2.0})
			_ = g.AddNode(graph.Node{ID: "D", Kind: graph.KindImpact, LogOdds: -4.0, ImpactUSD: 578_000})
			_ = g.AddHyperedge(graph.Hyperedge{ID: "e1", TailIDs: []string{"A"}, HeadID: "B", Weight: gv.WAB, Confidence: 1.0})
			_ = g.AddHyperedge(graph.Hyperedge{ID: "e2", TailIDs: []string{"A"}, HeadID: "C", Weight: gv.WAC, Confidence: 1.0})
			_ = g.AddHyperedge(graph.Hyperedge{ID: "e3", TailIDs: []string{"B"}, HeadID: "D", Weight: gv.WBD, Confidence: 1.0})
			_ = g.AddHyperedge(graph.Hyperedge{ID: "e4", TailIDs: []string{"C"}, HeadID: "D", Weight: gv.WCD, Confidence: 1.0})

			res := g.Propagate()
			if math.Abs(res.Posteriors["D"]-gv.ExpectPosteriorD) > 1e-10 ||
				res.MaxCutsetUsed != gv.ExpectMaxCutset ||
				res.ApproxLowerBound != gv.ExpectApproxLowerBound {
				t.Fatalf("graph cutset mismatch: P(D)=%.10f cutset=%d approx=%v want (%.5f, %d, %v)",
					res.Posteriors["D"], res.MaxCutsetUsed, res.ApproxLowerBound,
					gv.ExpectPosteriorD, gv.ExpectMaxCutset, gv.ExpectApproxLowerBound)
			}
			// Cycle & self-loop rejection invariant.
			if err := g.AddHyperedge(graph.Hyperedge{ID: "cyc", TailIDs: []string{"D"}, HeadID: "A", Weight: 0.5}); !errors.Is(err, graph.ErrCycleDetected) {
				t.Fatalf("expected ErrCycleDetected on D->A, got %v", err)
			}
			if err := g.AddHyperedge(graph.Hyperedge{ID: "self", TailIDs: []string{"A"}, HeadID: "A", Weight: 0.5}); !errors.Is(err, graph.ErrCycleDetected) {
				t.Fatalf("expected ErrCycleDetected on A->A, got %v", err)
			}
		})
	}

	// 4. Proof Vault (cpr1): RFC 8785 canonical JSON, RFC 6962 Merkle hashes, Ed25519 verification & exit codes 0/2/3/4.
	pv := suite.ProofVectors
	canon, err := proof.CanonicalizeJSONBytes([]byte(pv.CanonicalJSONInput))
	if err != nil || string(canon) != pv.CanonicalJSONExpect {
		t.Fatalf("CanonicalizeJSONBytes=%q (err=%v) want %q", string(canon), err, pv.CanonicalJSONExpect)
	}
	if gh := proof.GenesisHash(pv.GenesisProjectSlug, pv.GenesisExplorationID); gh != pv.ExpectGenesisHash {
		t.Fatalf("GenesisHash=%s want %s", gh, pv.ExpectGenesisHash)
	}
	l0 := proof.MerkleLeafHash([]byte(pv.MerkleLeaf0Input))
	l1 := proof.MerkleLeafHash([]byte(pv.MerkleLeaf1Input))
	root01 := proof.ComputeMerkleRoot([][32]byte{l0, l1})
	if hex.EncodeToString(l0[:]) != pv.ExpectLeaf0Hex || hex.EncodeToString(l1[:]) != pv.ExpectLeaf1Hex || hex.EncodeToString(root01[:]) != pv.ExpectRoot01Hex {
		t.Fatalf("RFC 6962 Merkle mismatch: l0=%x l1=%x root=%x", l0, l1, root01)
	}
	vlt, err := proof.OpenVault(t.TempDir(), pv.GenesisProjectSlug, pv.GenesisExplorationID)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	for i := range 2 {
		if _, err := vlt.Append(proof.AppendInput{
			Evidence: proof.EvidenceInput{
				TargetURL:    "https://bank.example.com/api/v2/invoices/42",
				Layer:        bandit.LayerBackend,
				Method:       bandit.MethodConfigEnum,
				HTTPMethod:   "GET",
				StatusCode:   200,
				RequestRaw:   "GET /api/v2/invoices/42 HTTP/1.1\r\nHost: bank.example.com\r\n",
				ResponseBody: `{"invoice_id":"42","email":"victim@acme.test","iban":"DE89370400440532013000"}`,
				Baseline:     &proof.BaselineInput{StatusCode: 403, ResponseBody: `{"error":"forbidden"}`, PrincipalID: "peer"},
			},
			Verdict: proof.VerdictInput{
				Accepted:          true,
				ResolvedAssetTier: bandit.TierCritical,
				CalibratedLossUSD: 800_000,
				ExpectedValueUSD:  520_000,
				GoodhartRatio:     1.0,
				SignalsMatched:    []string{"differential_authz_bypass"},
			},
			Timestamp: time.Unix(1800000000+int64(i), 0).UTC(),
		}); err != nil {
			t.Fatalf("Vault.Append(%d): %v", i, err)
		}
	}
	bundle, err := vlt.ExportBundle(true)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	if rep := proof.VerifyBundle(bundle, vlt.PublicKeyHex()); !rep.Verified || rep.ExitCode != pv.ExpectExitCodes.Valid {
		t.Fatalf("expected ExitValid(0), got %+v", rep)
	}
	tampered := bundle
	tampered.Receipts = append([]proof.Receipt(nil), bundle.Receipts...)
	tampered.Receipts[0].Verdict.ExpectedValueUSD += 1
	if rep := proof.VerifyBundle(tampered, vlt.PublicKeyHex()); rep.Verified || rep.ExitCode != pv.ExpectExitCodes.Tamper {
		t.Fatalf("expected ExitTamper(%d), got %+v", pv.ExpectExitCodes.Tamper, rep)
	}
	broken := bundle
	broken.Receipts = []proof.Receipt{bundle.Receipts[1]}
	if rep := proof.VerifyBundle(broken, vlt.PublicKeyHex()); rep.Verified || rep.ExitCode != pv.ExpectExitCodes.BrokenChain {
		t.Fatalf("expected ExitBrokenChain(%d), got %+v", pv.ExpectExitCodes.BrokenChain, rep)
	}
	if rep := proof.VerifyBundle(bundle, strings.Repeat("aa", 32)); rep.Verified || rep.ExitCode != pv.ExpectExitCodes.BadSignature {
		t.Fatalf("expected ExitBadSignature(%d), got %+v", pv.ExpectExitCodes.BadSignature, rep)
	}

	// 5. Mesh cmn1.* fail-closed HMAC auth & Hive FenceEpoch conflict invariant.
	mv := suite.MeshAuthVectors
	meshKey, err := hex.DecodeString(mv.KeyHex)
	if err != nil {
		t.Fatalf("decode mesh key: %v", err)
	}
	auth, err := mesh.NewNodeAuth(meshKey)
	if err != nil {
		t.Fatalf("NewNodeAuth: %v", err)
	}
	tok, _, err := auth.MintTokenAt(mv.NodeID, time.Duration(mv.TTLSeconds)*time.Second, time.Unix(mv.IssuedUnix, 0).UTC())
	if err != nil || tok != mv.ExpectToken {
		t.Fatalf("MintTokenAt=%q (err=%v) want %q", tok, err, mv.ExpectToken)
	}
	if gotNode, err := auth.VerifyToken(tok, time.Unix(mv.VerifyValidUnix, 0).UTC()); err != nil || gotNode != mv.NodeID {
		t.Fatalf("VerifyToken valid failed: node=%q err=%v", gotNode, err)
	}
	if _, err := auth.VerifyToken(tok, time.Unix(mv.VerifyExpiredUnix, 0).UTC()); !errors.Is(err, mesh.ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
	if _, err := auth.VerifyToken(tok[:len(tok)-1]+"f", time.Unix(mv.VerifyValidUnix, 0).UTC()); !errors.Is(err, mesh.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken on tampered MAC, got %v", err)
	}
	qReq := &http.Request{URL: &url.URL{Path: "/api/v1/mesh/events", RawQuery: "token=" + tok}, Header: http.Header{}}
	if _, err := mesh.ExtractRequestToken(qReq); !errors.Is(err, mesh.ErrQueryTokenForbidden) {
		t.Fatalf("expected ErrQueryTokenForbidden on query token, got %v", err)
	}

	// Stale FenceEpoch must fail closed with hive.ErrStaleFenceEpoch.
	boardStore, err := hive.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	added, err := boardStore.SwarmBoardOp(hive.BoardInput{Project: "epoch-v2", Action: "add", Title: "Verify SSRF", Priority: "P0", Role: hive.RoleAlchemist})
	if err != nil || added.Task == nil {
		t.Fatalf("board add failed: %v", err)
	}
	claimed, err := boardStore.SwarmBoardOp(hive.BoardInput{Project: "epoch-v2", Action: "claim", TaskID: added.Task.ID, AgentID: "agent-a", Role: hive.RoleAlchemist})
	if err != nil || claimed.Task == nil || claimed.Task.FenceEpoch == 0 {
		t.Fatalf("board claim failed: %+v err=%v", claimed, err)
	}
	if _, err := boardStore.SwarmBoardOp(hive.BoardInput{Project: "epoch-v2", Action: "complete", TaskID: added.Task.ID, AgentID: "agent-a", FenceEpoch: claimed.Task.FenceEpoch + 99}); !errors.Is(err, hive.ErrStaleFenceEpoch) {
		t.Fatalf("expected ErrStaleFenceEpoch on mismatched fence_epoch, got %v", err)
	}
}

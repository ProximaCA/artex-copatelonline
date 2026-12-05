package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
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
	appver "github.com/ProximaCA/artex-copatelonline/internal/version"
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

type conformanceV3Suite struct {
	SpecVersion    string `json:"spec_version"`
	ReleaseVersion string `json:"release_version"`
	PluginVersion  string `json:"plugin_version"`
	MCPSchemaDiet  struct {
		ExpectToolCount   int    `json:"expect_tool_count"`
		MaxToolsListBytes int    `json:"max_tools_list_bytes"`
		ForbidSubstring   string `json:"forbid_substring"`
		RequiredAliases   []struct {
			Alias     string `json:"alias"`
			Canonical string `json:"canonical"`
		} `json:"required_aliases"`
	} `json:"mcp_schema_diet"`
	ProofV2Vectors struct {
		ProjectSlug          string            `json:"project_slug"`
		ExplorationID        string            `json:"exploration_id"`
		ExpectReceiptVersion string            `json:"expect_receipt_version"`
		ExpectSARIFVersion   string            `json:"expect_sarif_version"`
		FindingProofSeq      uint64            `json:"finding_proof_seq"`
		WireWitness          proof.WireWitness `json:"wire_witness"`
		ExpectExitCodes      struct {
			Valid        int `json:"valid"`
			Tamper       int `json:"tamper"`
			BrokenChain  int `json:"broken_chain"`
			BadSignature int `json:"bad_signature"`
		} `json:"expect_exit_codes"`
	} `json:"proof_v2_vectors"`
	TaskResumeAndRuntimeConfig struct {
		ProjectSlug         string              `json:"project_slug"`
		TaskTitle           string              `json:"task_title"`
		ResumeBody          hive.TaskResumeBody `json:"resume_body"`
		RoleModels          map[string]string   `json:"role_models"`
		ProviderHourlyCaps  map[string]float64  `json:"provider_hourly_caps"`
		InitialSpendUSD     float64             `json:"initial_spend_usd"`
		BreachProbeUSD      float64             `json:"breach_probe_usd"`
		ExpectExceededCode  string              `json:"expect_exceeded_code"`
		ExpectEmergencyCode string              `json:"expect_emergency_code"`
	} `json:"task_resume_and_runtime_config"`
	MathV4Vectors struct {
		M1HierarchicalPooling struct {
			HotLayer          string  `json:"hot_layer"`
			ColdLayer         string  `json:"cold_layer"`
			Hits              int     `json:"hits"`
			MinPosteriorRatio float64 `json:"min_posterior_ratio"`
		} `json:"m1_hierarchical_pooling"`
		M2LookaheadVoI struct {
			ProbP1            float64 `json:"prob_p1"`
			ProbP2            float64 `json:"prob_p2"`
			ImpactUSD         float64 `json:"impact_usd"`
			EdgeWeight        float64 `json:"edge_weight"`
			ProbeCostUSD      float64 `json:"probe_cost_usd"`
			VerifyCostUSD     float64 `json:"verify_cost_usd"`
			ShadowPrice       float64 `json:"shadow_price"`
			ExpectShouldProbe bool    `json:"expect_should_probe"`
			ExpectSteps       int     `json:"expect_steps"`
		} `json:"m2_lookahead_voi"`
		M5IdempotentPrior struct {
			Layer       string  `json:"layer"`
			Method      string  `json:"method"`
			Tier        string  `json:"tier"`
			TargetAlpha float64 `json:"target_alpha"`
			TargetBeta  float64 `json:"target_beta"`
			MaxKL       float64 `json:"max_kl"`
			RepeatCount int     `json:"repeat_count"`
		} `json:"m5_idempotent_prior"`
	} `json:"math_v4_vectors"`
	MeshV2Vectors struct {
		SanitizeNodeIDCases []struct {
			Input  string `json:"input"`
			Expect string `json:"expect"`
		} `json:"sanitize_node_id_cases"`
		Revocation struct {
			NodeID           string `json:"node_id"`
			Reason           string `json:"reason"`
			ExpectHTTPStatus int    `json:"expect_http_status"`
			ExpectErrorCode  string `json:"expect_error_code"`
		} `json:"revocation"`
		CRDTMerge struct {
			Project   string `json:"project"`
			TaskID    string `json:"task_id"`
			LowEpoch  uint64 `json:"low_epoch"`
			HighEpoch uint64 `json:"high_epoch"`
		} `json:"crdt_merge"`
	} `json:"mesh_v2_vectors"`
}

func TestConformanceV3(t *testing.T) {
	// 1. Verify v4.0.0 release metadata & copatel-protocol/3.0 manifest.
	protoRaw, err := os.ReadFile("spec/copatel-protocol.v3.json")
	if err != nil {
		t.Fatalf("read spec/copatel-protocol.v3.json: %v", err)
	}
	var manifest struct {
		SpecVersion      string `json:"spec_version"`
		ReferenceRelease string `json:"reference_release"`
		MCPSchemaDiet    struct {
			CanonicalTools    int `json:"canonical_tools"`
			MaxToolsListBytes int `json:"max_tools_list_bytes"`
		} `json:"mcp_schema_diet"`
		MCPTools []struct {
			Name    string   `json:"name"`
			Aliases []string `json:"aliases"`
		} `json:"mcp_tools"`
	}
	if err := json.Unmarshal(protoRaw, &manifest); err != nil {
		t.Fatalf("parse spec/copatel-protocol.v3.json: %v", err)
	}
	vecRaw, err := os.ReadFile("spec/vectors.v3.json")
	if err != nil {
		t.Fatalf("read spec/vectors.v3.json: %v", err)
	}
	var suite conformanceV3Suite
	if err := json.Unmarshal(vecRaw, &suite); err != nil {
		t.Fatalf("parse spec/vectors.v3.json: %v", err)
	}

	if appver.Default != suite.ReleaseVersion {
		t.Fatalf("version.Default=%q want %q", appver.Default, suite.ReleaseVersion)
	}
	pluginRaw, err := os.ReadFile(".claude-plugin/plugin.json")
	if err != nil {
		t.Fatalf("read .claude-plugin/plugin.json: %v", err)
	}
	var pluginMeta struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(pluginRaw, &pluginMeta); err != nil || pluginMeta.Version != suite.PluginVersion {
		t.Fatalf("plugin.json version=%q (err=%v) want %q", pluginMeta.Version, err, suite.PluginVersion)
	}
	if manifest.SpecVersion != "copatel-protocol/3.0" || manifest.ReferenceRelease != suite.ReleaseVersion {
		t.Fatalf("unexpected v3 manifest header: %+v", manifest)
	}
	if len(manifest.MCPTools) != suite.MCPSchemaDiet.ExpectToolCount || manifest.MCPSchemaDiet.CanonicalTools != 16 {
		t.Fatalf("expected strictly 16 canonical MCP tools in v3 manifest, got %d", len(manifest.MCPTools))
	}
	for _, tool := range manifest.MCPTools {
		if got := mcp.CanonicalToolName(tool.Name); got != tool.Name {
			t.Fatalf("v3 tool %q canonicalized to %q", tool.Name, got)
		}
		for _, alias := range tool.Aliases {
			if got := mcp.CanonicalToolName(alias); got != tool.Name {
				t.Fatalf("v3 alias %q canonicalized to %q, want %q", alias, got, tool.Name)
			}
		}
	}
	for _, ra := range suite.MCPSchemaDiet.RequiredAliases {
		if got := mcp.CanonicalToolName(ra.Alias); got != ra.Canonical {
			t.Fatalf("required alias %q canonicalized to %q, want %q", ra.Alias, got, ra.Canonical)
		}
	}

	// 2. Live MCP tools/list Schema Diet invariant: strictly 16 tools and <= 15,500 B payload.
	t.Run("mcp_schema_diet", func(t *testing.T) {
		srv := mcp.New(mcp.Config{Version: appver.Default})
		var out bytes.Buffer
		if err := srv.ServeStdio(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n"), &out); err != nil {
			t.Fatalf("ServeStdio tools/list: %v", err)
		}
		var rpcOut struct {
			Result json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &rpcOut); err != nil {
			t.Fatalf("decode tools/list response: %v", err)
		}
		if len(rpcOut.Result) > suite.MCPSchemaDiet.MaxToolsListBytes {
			t.Fatalf("tools/list payload %d B exceeds ceiling %d B", len(rpcOut.Result), suite.MCPSchemaDiet.MaxToolsListBytes)
		}
		if strings.Contains(string(rpcOut.Result), suite.MCPSchemaDiet.ForbidSubstring) {
			t.Fatalf("tools/list leaked forbidden alias substring %q", suite.MCPSchemaDiet.ForbidSubstring)
		}
		var listed struct {
			Tools []struct {
				Name        string         `json:"name"`
				Annotations map[string]any `json:"annotations"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(rpcOut.Result, &listed); err != nil || len(listed.Tools) != suite.MCPSchemaDiet.ExpectToolCount {
			t.Fatalf("expected %d live MCP tools, got %d (err=%v)", suite.MCPSchemaDiet.ExpectToolCount, len(listed.Tools), err)
		}
	})

	// 3. Proof Vault v2: cpr2 WireWitness, FindingProof RFC 6962 excerpt, SARIF 2.1.0, RequireWireAttested.
	t.Run("proof_v2_wire_witness_and_sarif", func(t *testing.T) {
		pv := suite.ProofV2Vectors
		vlt, err := proof.OpenVault(t.TempDir(), pv.ProjectSlug, pv.ExplorationID)
		if err != nil {
			t.Fatalf("OpenVault: %v", err)
		}
		ww := pv.WireWitness
		rec, err := vlt.Append(proof.AppendInput{
			Evidence: proof.EvidenceInput{
				TargetURL:    "https://bank.example.com/api/v2/invoices/42",
				Layer:        bandit.LayerBackend,
				Method:       bandit.MethodLogicChain,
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
			WireWitness: &ww,
			Timestamp:   time.Unix(1800000100, 0).UTC(),
		})
		if err != nil {
			t.Fatalf("Vault.Append cpr2: %v", err)
		}
		if rec.Version != pv.ExpectReceiptVersion || rec.WireWitness == nil || rec.WireWitness.CaptureID != ww.CaptureID {
			t.Fatalf("unexpected wire-attested receipt: version=%q witness=%+v", rec.Version, rec.WireWitness)
		}
		bundle, err := vlt.ExportBundle(true)
		if err != nil {
			t.Fatalf("ExportBundle: %v", err)
		}
		if rep := proof.VerifyBundleWithOptions(bundle, proof.VerifyOptions{
			ExpectedPubKeyHex:   vlt.PublicKeyHex(),
			RequireWireAttested: true,
		}); !rep.Verified || rep.ExitCode != pv.ExpectExitCodes.Valid {
			t.Fatalf("VerifyBundleWithOptions(RequireWireAttested=true) failed: %+v", rep)
		}
		// Tampering WireWitness must fail with ExitTamper (proving cryptographic binding into ReceiptHash).
		tamperedWire := bundle
		tamperedWire.Receipts = append([]proof.Receipt(nil), bundle.Receipts...)
		twCopy := *tamperedWire.Receipts[0].WireWitness
		twCopy.PeerIP = "203.0.113.99"
		tamperedWire.Receipts[0].WireWitness = &twCopy
		if rep := proof.VerifyBundleWithOptions(tamperedWire, proof.VerifyOptions{
			ExpectedPubKeyHex:   vlt.PublicKeyHex(),
			RequireWireAttested: true,
		}); rep.Verified || rep.ExitCode != pv.ExpectExitCodes.Tamper {
			t.Fatalf("expected ExitTamper(%d) on tampered WireWitness, got %+v", pv.ExpectExitCodes.Tamper, rep)
		}
		// Plain cpr1 bundle without WireWitness must be rejected when RequireWireAttested is true.
		plainVlt, err := proof.OpenVault(t.TempDir(), pv.ProjectSlug+"-plain", pv.ExplorationID)
		if err != nil {
			t.Fatalf("OpenVault plain: %v", err)
		}
		if _, err := plainVlt.Append(proof.AppendInput{
			Evidence: proof.EvidenceInput{
				TargetURL:    "https://bank.example.com/api/v2/invoices/42",
				Layer:        bandit.LayerBackend,
				Method:       bandit.MethodLogicChain,
				HTTPMethod:   "GET",
				StatusCode:   200,
				RequestRaw:   "GET /api/v2/invoices/42 HTTP/1.1\r\nHost: bank.example.com\r\n",
				ResponseBody: `{"role":"admin"}`,
			},
			Verdict:   proof.VerdictInput{Accepted: true, ResolvedAssetTier: bandit.TierMed},
			Timestamp: time.Unix(1800000101, 0).UTC(),
		}); err != nil {
			t.Fatalf("Append plain: %v", err)
		}
		plainBundle, _ := plainVlt.ExportBundle(true)
		if rep := proof.VerifyBundleWithOptions(plainBundle, proof.VerifyOptions{
			ExpectedPubKeyHex:   plainVlt.PublicKeyHex(),
			RequireWireAttested: true,
		}); rep.Verified {
			t.Fatalf("expected plain cpr1 bundle rejected under RequireWireAttested=true")
		}

		// FindingProof RFC 6962 inclusion excerpt.
		fp, err := vlt.ExportFindingProof(pv.FindingProofSeq, true)
		if err != nil {
			t.Fatalf("ExportFindingProof: %v", err)
		}
		if rep := proof.VerifyFindingProof(fp, vlt.PublicKeyHex()); !rep.Verified || rep.ExitCode != pv.ExpectExitCodes.Valid {
			t.Fatalf("VerifyFindingProof failed: %+v", rep)
		}

		// SARIF 2.1.0 export.
		sarifRaw, err := proof.ExportSARIF(bundle)
		if err != nil {
			t.Fatalf("ExportSARIF: %v", err)
		}
		var sarifDoc struct {
			Version string `json:"version"`
			Runs    []struct {
				Results []map[string]any `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(sarifRaw, &sarifDoc); err != nil || sarifDoc.Version != pv.ExpectSARIFVersion || len(sarifDoc.Runs) == 0 || len(sarifDoc.Runs[0].Results) == 0 {
			t.Fatalf("invalid SARIF 2.1.0 export: err=%v doc=%+v", err, sarifDoc)
		}
	})

	// 4. TaskResumeBody (checkpoint/reclaim/resume) + RuntimeConfig (RoleModels, $/hr Stop-Cock, EmergencyStop).
	t.Run("task_resume_and_runtime_config", func(t *testing.T) {
		tv := suite.TaskResumeAndRuntimeConfig
		store, err := hive.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		defer func() { _ = store.Close() }()

		added, err := store.SwarmBoardOp(hive.BoardInput{Project: tv.ProjectSlug, Action: "add", Title: tv.TaskTitle, Priority: "P0", Role: hive.RoleAlchemist})
		if err != nil || added.Task == nil {
			t.Fatalf("board add: %v", err)
		}
		claimed, err := store.SwarmBoardOp(hive.BoardInput{Project: tv.ProjectSlug, Action: "claim", TaskID: added.Task.ID, AgentID: "worker-1", Role: hive.RoleAlchemist})
		if err != nil || claimed.Task == nil {
			t.Fatalf("board claim: %v", err)
		}
		bodyCopy := tv.ResumeBody
		if _, err := store.SwarmBoardOp(hive.BoardInput{Project: tv.ProjectSlug, Action: "checkpoint", TaskID: added.Task.ID, AgentID: "worker-1", ResumeBody: &bodyCopy}); err != nil {
			t.Fatalf("board checkpoint: %v", err)
		}
		if _, err := store.SwarmBoardOp(hive.BoardInput{Project: tv.ProjectSlug, Action: "release", TaskID: added.Task.ID, AgentID: "worker-1"}); err != nil {
			t.Fatalf("board release: %v", err)
		}
		reclaimed, err := store.SwarmBoardOp(hive.BoardInput{Project: tv.ProjectSlug, Action: "reclaim", TaskID: added.Task.ID, AgentID: "worker-2", Role: hive.RoleAlchemist})
		if err != nil || reclaimed.Task == nil || reclaimed.Task.ResumeBody == nil || reclaimed.Task.FenceEpoch <= claimed.Task.FenceEpoch {
			t.Fatalf("board reclaim failed: %+v err=%v", reclaimed, err)
		}
		restoredTask, err := store.RestoreTaskContext(tv.ProjectSlug, added.Task.ID)
		if err != nil || restoredTask.ResumeBody == nil || restoredTask.ResumeBody.LastEndpoint != tv.ResumeBody.LastEndpoint || len(restoredTask.ResumeBody.Facts) != len(tv.ResumeBody.Facts) {
			t.Fatalf("RestoreTaskContext mismatch: %+v err=%v", restoredTask, err)
		}

		if _, err := store.UpdateRuntimeConfig(hive.RuntimeConfig{
			RoleModels:         tv.RoleModels,
			ProviderHourlyCaps: tv.ProviderHourlyCaps,
		}); err != nil {
			t.Fatalf("UpdateRuntimeConfig: %v", err)
		}
		cfg, err := store.GetRuntimeConfig()
		if err != nil || cfg.RoleModels["scout"] != tv.RoleModels["scout"] || cfg.RoleModels["alchemist"] != tv.RoleModels["alchemist"] {
			t.Fatalf("GetRuntimeConfig mismatch: %+v err=%v", cfg, err)
		}
		now := time.Unix(1800001000, 0).UTC()
		if err := store.RecordProviderSpend("anthropic", tv.InitialSpendUSD, now); err != nil {
			t.Fatalf("RecordProviderSpend: %v", err)
		}
		chk, bErr := store.CheckProviderBudgetErr("anthropic", tv.BreachProbeUSD, now)
		if !errors.Is(bErr, hive.ErrProviderHourlyBudgetExceeded) || chk.Code != tv.ExpectExceededCode || chk.RetryAfterSec <= 0 {
			t.Fatalf("expected %s with retry_after_sec>0, got chk=%+v err=%v", tv.ExpectExceededCode, chk, bErr)
		}
		if _, err := store.UpdateRuntimeConfig(hive.RuntimeConfig{EmergencyStop: true}); err != nil {
			t.Fatalf("enable emergency stop: %v", err)
		}
		eChk, eErr := store.CheckProviderBudgetErr("global", 0.01, now)
		if !errors.Is(eErr, hive.ErrEmergencyStopActive) || eChk.Code != tv.ExpectEmergencyCode {
			t.Fatalf("expected %s, got chk=%+v err=%v", tv.ExpectEmergencyCode, eChk, eErr)
		}
	})

	// 5. Math Engine v4: M1 EB hierarchical pooling, M2 Smith-Kadane LookaheadVoI, M5 idempotent ApplyAnchoredPrior.
	t.Run("math_v4_m1_m2_m5", func(t *testing.T) {
		mv := suite.MathV4Vectors
		// M1: Empirical-Bayes hierarchical pooling lifts cold sibling in hot layer above cold arm in noisy layer.
		eng := bandit.NewEngine(bandit.Config{Mode: bandit.PolicyUCBEV, TotalBudgetUSD: 50.0, Seed: 11})
		hotArm := bandit.ArmKey{Layer: mv.M1HierarchicalPooling.HotLayer, Method: bandit.MethodConfigEnum, AssetTier: bandit.TierMed}
		coldSibling := bandit.ArmKey{Layer: mv.M1HierarchicalPooling.HotLayer, Method: bandit.MethodKnownSig, AssetTier: bandit.TierMed}
		coldOther := bandit.ArmKey{Layer: mv.M1HierarchicalPooling.ColdLayer, Method: bandit.MethodKnownSig, AssetTier: bandit.TierMed}
		noisyOther := bandit.ArmKey{Layer: mv.M1HierarchicalPooling.ColdLayer, Method: bandit.MethodConfigEnum, AssetTier: bandit.TierLow}
		for i := range mv.M1HierarchicalPooling.Hits {
			eng.Observe(hotArm, true, 0.05, 49.0-float64(i)*0.05, 0)
			eng.Observe(noisyOther, false, 0.05, 48.0-float64(i)*0.05, 0)
		}
		sibDec := eng.ScoreProbe(coldSibling, 1, 0, 0.05)
		otherDec := eng.ScoreProbe(coldOther, 1, 0, 0.05)
		if sibDec.PosteriorHit <= otherDec.PosteriorHit*mv.M1HierarchicalPooling.MinPosteriorRatio {
			t.Fatalf("M1 hierarchical pooling ratio too low: sibling=%.4f other=%.4f", sibDec.PosteriorHit, otherDec.PosteriorHit)
		}

		// M2: Smith-Kadane LookaheadVoI recovers multi-step conjunctive chain.
		m2 := mv.M2LookaheadVoI
		g := graph.New()
		lo1 := math.Log(m2.ProbP1 / (1.0 - m2.ProbP1))
		lo2 := math.Log(m2.ProbP2 / (1.0 - m2.ProbP2))
		_ = g.AddNode(graph.Node{ID: "p1", Kind: graph.KindDisclosure, LogOdds: lo1})
		_ = g.AddNode(graph.Node{ID: "p2", Kind: graph.KindAccess, LogOdds: lo2})
		_ = g.AddNode(graph.Node{ID: "imp", Kind: graph.KindImpact, LogOdds: -5.0, ImpactUSD: m2.ImpactUSD})
		_ = g.AddHyperedge(graph.Hyperedge{ID: "e_conj", TailIDs: []string{"p1", "p2"}, HeadID: "imp", Weight: m2.EdgeWeight, Confidence: 1.0, LeakProb: 0.001})
		plans := g.LookaheadVoIWithCosts(m2.ShadowPrice, m2.ProbeCostUSD, m2.VerifyCostUSD)
		if len(plans) == 0 || plans[0].ShouldProbe != m2.ExpectShouldProbe || len(plans[0].Steps) != m2.ExpectSteps {
			t.Fatalf("M2 LookaheadVoI mismatch: got %+v", plans)
		}

		// M5: ApplyAnchoredPrior 1x == 100x bit-identical (zero additive stacking).
		m5 := mv.M5IdempotentPrior
		engM5 := bandit.NewEngine(bandit.Config{Mode: bandit.PolicyUCBEV, TotalBudgetUSD: 50.0, Seed: 31, ActiveLayers: []string{m5.Layer}})
		keyM5 := bandit.ArmKey{Layer: m5.Layer, Method: m5.Method, AssetTier: m5.Tier}
		findArm := func(e *bandit.Engine) bandit.ArmState {
			for _, a := range e.ExportSnapshot().Arms {
				if a.Key == keyM5 {
					return a
				}
			}
			t.Fatalf("arm %+v not found", keyM5)
			return bandit.ArmState{}
		}
		if !engM5.ApplyAnchoredPrior(keyM5, m5.TargetAlpha, m5.TargetBeta, m5.MaxKL) {
			t.Fatalf("ApplyAnchoredPrior(1x) returned false")
		}
		after1 := findArm(engM5)
		for range m5.RepeatCount - 1 {
			engM5.ApplyAnchoredPrior(keyM5, m5.TargetAlpha, m5.TargetBeta, m5.MaxKL)
		}
		afterN := findArm(engM5)
		if math.Abs(after1.Alpha-afterN.Alpha) > 1e-12 || math.Abs(after1.Beta-afterN.Beta) > 1e-12 {
			t.Fatalf("M5 ApplyAnchoredPrior drifted across %dx calls: 1x=(%.8f,%.8f) %dx=(%.8f,%.8f)",
				m5.RepeatCount, after1.Alpha, after1.Beta, m5.RepeatCount, afterN.Alpha, afterN.Beta)
		}
	})

	// 6. Mesh v2: SanitizeNodeID, CRDT commutativity/idempotence, and 401 MESH_NODE_REVOKED.
	t.Run("mesh_v2_crdt_revocation_and_sanitize", func(t *testing.T) {
		mv := suite.MeshV2Vectors
		for _, tc := range mv.SanitizeNodeIDCases {
			if got := mesh.SanitizeNodeID(tc.Input); got != tc.Expect {
				t.Fatalf("SanitizeNodeID(%q)=%q want %q", tc.Input, got, tc.Expect)
			}
		}

		stA := mesh.CRDTState{
			Project: mv.CRDTMerge.Project,
			Tasks: map[string]mesh.CRDTTask{
				mv.CRDTMerge.TaskID: {ID: mv.CRDTMerge.TaskID, Status: "in_progress", OwnerAgentID: "w1", FenceEpoch: mv.CRDTMerge.LowEpoch, UpdatedUnixNS: 100, NodeID: "w1"},
			},
			Findings: map[string]mesh.CRDTItem{
				"F-001": {ID: "F-001", Kind: "high", Summary: "idor", HitCount: 1},
			},
		}
		stB := mesh.CRDTState{
			Project: mv.CRDTMerge.Project,
			Tasks: map[string]mesh.CRDTTask{
				mv.CRDTMerge.TaskID: {ID: mv.CRDTMerge.TaskID, Status: "done", OwnerAgentID: "w2", FenceEpoch: mv.CRDTMerge.HighEpoch, UpdatedUnixNS: 200, NodeID: "w2"},
			},
			Findings: map[string]mesh.CRDTItem{
				"F-002": {ID: "F-002", Kind: "critical", Summary: "ssrf", HitCount: 2},
			},
		}
		ab, _ := mesh.MergeCRDT(stA, stB)
		ba, _ := mesh.MergeCRDT(stB, stA)
		if !reflect.DeepEqual(ab, ba) {
			t.Fatalf("MergeCRDT violated commutativity:\nab=%+v\nba=%+v", ab, ba)
		}
		if ab.Tasks[mv.CRDTMerge.TaskID].FenceEpoch != mv.CRDTMerge.HighEpoch || len(ab.Findings) != 2 {
			t.Fatalf("MergeCRDT LWW/union unexpected: %+v", ab)
		}
		idem, changed := mesh.MergeCRDT(ab, ab)
		if changed || !reflect.DeepEqual(idem, ab) {
			t.Fatalf("MergeCRDT violated idempotence: changed=%v", changed)
		}

		// Revocation returns HTTP 401 with code MESH_NODE_REVOKED.
		key := make([]byte, 32)
		for i := range key {
			key[i] = byte(i + 7)
		}
		auth, err := mesh.NewNodeAuthWithSecret(key, "v3-conformance-secret")
		if err != nil {
			t.Fatalf("NewNodeAuthWithSecret: %v", err)
		}
		coord := mesh.NewCoordinator(mesh.CoordinatorConfig{
			Auth:       auth,
			JoinSecret: "v3-conformance-secret",
			Broker:     mesh.NewBroker(mesh.BrokerConfig{}),
		})
		tok, err := auth.MintToken(mv.Revocation.NodeID, time.Hour)
		if err != nil {
			t.Fatalf("MintToken: %v", err)
		}
		if _, err := coord.RevokeNode(mv.Revocation.NodeID, mv.Revocation.Reason); err != nil {
			t.Fatalf("RevokeNode: %v", err)
		}
		mux := http.NewServeMux()
		coord.RegisterRoutes(mux)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/mesh/status", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != mv.Revocation.ExpectHTTPStatus || !strings.Contains(rec.Body.String(), mv.Revocation.ExpectErrorCode) {
			t.Fatalf("expected %d %s on revoked node, got %d %s", mv.Revocation.ExpectHTTPStatus, mv.Revocation.ExpectErrorCode, rec.Code, rec.Body.String())
		}
	})
}

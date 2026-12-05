package main

import (
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mcp"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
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

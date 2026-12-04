package hive

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersistentProjectMemoryChainSynthesisFinishGateAndBarBrainstorm(t *testing.T) {
	baseDir := t.TempDir()

	// 1. Path-traversal strings in explicit project name must sanitize into a flat safe slug.
	safeSlug := SlugifyTarget("", "../../etc/passwd")
	if strings.Contains(safeSlug, ".") || strings.Contains(safeSlug, "/") || strings.Contains(safeSlug, "\\") {
		t.Fatalf("expected traversal-free slug, got %q", safeSlug)
	}

	store, err := NewStore(baseDir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	target := "https://api.billing.example.com"

	// 2. Agent finds 2 lows + 1 medium: verify sibling leads and critical chain candidates are auto-synthesized.
	r1, err := store.Record(RecordInput{
		TargetURL: target,
		Endpoint:  "/api/v1/billing/debug-config",
		Severity:  "low",
		Category:  "config_exposure",
		Summary:   "Exposes internal tenant header names and feature flags",
		AgentID:   "agent-1",
	})
	if err != nil {
		t.Fatalf("Record F-001 failed: %v", err)
	}
	if len(r1.NewLeads) < 2 {
		t.Fatalf("expected version sibling (/v2) and resource sibling leads, got %+v", r1.NewLeads)
	}

	_, err = store.Record(RecordInput{
		TargetURL: target,
		Endpoint:  "/api/v1/webhooks/test",
		Severity:  "low",
		Category:  "webhook_callback",
		Summary:   "Outbound webhook preview accepts arbitrary callback URL",
		AgentID:   "agent-2",
	})
	if err != nil {
		t.Fatalf("Record F-002 failed: %v", err)
	}

	r3, err := store.Record(RecordInput{
		TargetURL: target,
		Endpoint:  "/api/v1/billing/invoices",
		Severity:  "medium",
		Category:  "idor_read",
		Summary:   "Invoice metadata readable across organization IDs when header is supplied",
		AgentID:   "agent-3",
	})
	if err != nil {
		t.Fatalf("Record F-003 failed: %v", err)
	}
	if r3.Stats.PendingChains < 2 {
		t.Fatalf("expected >=2 critical chains synthesized from 2 low + 1 medium, got stats=%+v chains=%+v", r3.Stats, r3.NewChains)
	}

	// 3. Anti-premature-stop gate MUST block early exit when budget remains ($9.50 of $12.00) and chains/mediums/leads are open.
	gateBlocked, err := store.EvaluateFinishGate(target, "", SessionBudgetState{
		Attached:       true,
		TotalBudgetUSD: 12.0,
		RemainingUSD:   9.50,
		Wave2SpentUSD:  0,
		EnableChains:   true,
	})
	if err != nil {
		t.Fatalf("EvaluateFinishGate failed: %v", err)
	}
	if gateBlocked.CanStop || len(gateBlocked.BlockingReasons) < 3 || len(gateBlocked.NextDirectives) == 0 {
		t.Fatalf("expected premature stop to be blocked with directives, got %+v", gateBlocked)
	}

	// 4. 10-agent Bar Brainstorm: turn-based proposals without interrupting + critic challenge + pheromone consensus.
	barOpen, err := store.Brainstorm(BrainstormInput{
		TargetURL:    target,
		Action:       "open",
		Topic:        "Combine F-001 + F-003 into verified cross-tenant administrative takeover",
		SharedTask:   true,
		Participants: 10,
	})
	if err != nil {
		t.Fatalf("Brainstorm open failed: %v", err)
	}
	if len(barOpen.Seats) != 10 {
		t.Fatalf("expected 10 colony seats assigned, got %d", len(barOpen.Seats))
	}

	// Agent-1 proposes noisy hypothesis.
	_, err = store.Brainstorm(BrainstormInput{
		TargetURL:      target,
		Action:         "propose",
		BarID:          barOpen.ID,
		AgentID:        "agent-1",
		Role:           RoleScout,
		Hypothesis:     "Re-scan static CSS headers on /login",
		Confidence:     0.60,
		EstimatedEVUSD: 500,
	})
	if err != nil {
		t.Fatalf("agent-1 propose failed: %v", err)
	}

	// Agent-1 tries to interrupt and speak again in Round 1 -> rejected!
	_, err = store.Brainstorm(BrainstormInput{
		TargetURL:  target,
		Action:     "propose",
		BarID:      barOpen.ID,
		AgentID:    "agent-1",
		Hypothesis: "Interrupting others in same round",
	})
	if !errors.Is(err, ErrAlreadySpokeInRound) {
		t.Fatalf("expected ErrAlreadySpokeInRound when agent speaks twice in one round, got %v", err)
	}

	// Agent-7 (Alchemist) proposes evidence-backed chain linking F-001 + F-003.
	barAfterP2, err := store.Brainstorm(BrainstormInput{
		TargetURL:      target,
		Action:         "propose",
		BarID:          barOpen.ID,
		AgentID:        "agent-7",
		Role:           RoleAlchemist,
		Hypothesis:     "Use tenant header leaked in F-001 against /api/v1/billing/invoices (F-003) and sibling /v2 route",
		FindingIDs:     []string{"F-001", "F-003"},
		Confidence:     0.85,
		EstimatedEVUSD: 450000,
	})
	if err != nil {
		t.Fatalf("agent-7 propose failed: %v", err)
	}
	var p1ID, p2ID string
	for _, p := range barAfterP2.Proposals {
		if p.AgentID == "agent-1" {
			p1ID = p.ID
		}
		if p.AgentID == "agent-7" {
			p2ID = p.ID
		}
	}

	// Critic challenges P-01; Foragers support P-02.
	_, _ = store.Brainstorm(BrainstormInput{
		TargetURL:  target,
		Action:     "challenge",
		BarID:      barOpen.ID,
		AgentID:    "agent-9",
		Role:       RoleCritic,
		ProposalID: p1ID,
		Note:       "Static CSS headers have zero exploit impact",
	})
	_, _ = store.Brainstorm(BrainstormInput{
		TargetURL:  target,
		Action:     "vote",
		BarID:      barOpen.ID,
		AgentID:    "agent-4",
		Role:       RoleForager,
		ProposalID: p2ID,
		Verdict:    "support",
		Note:       "Confirmed v2 billing prefix responds",
	})

	converged, err := store.Brainstorm(BrainstormInput{
		TargetURL: target,
		Action:    "converge",
		BarID:     barOpen.ID,
	})
	if err != nil {
		t.Fatalf("Brainstorm converge failed: %v", err)
	}
	if converged.Consensus == nil || converged.Consensus.WinningAgentID != "agent-7" || len(converged.Consensus.RoleSlices) != 5 {
		t.Fatalf("expected agent-7 chain proposal to win colony consensus with 5 role slices, got %+v", converged.Consensus)
	}

	// 5. Verify on-disk persistence (<baseDir>/<slug>/memory.json, CONTEXT.md, brainstorm.jsonl) and cold reload by a newly spawned agent!
	storeReloaded, err := NewStore(baseDir)
	if err != nil {
		t.Fatalf("NewStore reload failed: %v", err)
	}
	pm, err := storeReloaded.LoadOrInit(target, "")
	if err != nil {
		t.Fatalf("LoadOrInit on reloaded store failed: %v", err)
	}
	for _, fname := range []string{"memory.json", "CONTEXT.md", "brainstorm.jsonl"} {
		if _, statErr := os.Stat(filepath.Join(pm.ProjectDir, fname)); statErr != nil {
			t.Fatalf("expected %s to exist in project folder %s: %v", fname, pm.ProjectDir, statErr)
		}
	}
	brief := storeReloaded.BriefForLaunch(target, "", 10)
	if brief.Stats.MediumCount != 1 || brief.LatestConsensus == "" || len(brief.TopPendingChains) == 0 {
		t.Fatalf("expected newly spawned agent brief to inherit prior findings, chains, and consensus, got %+v", brief)
	}

	// 6. Resolve all open chains and leads -> FinishGate flips to CanStop == true!
	for _, c := range pm.Chains {
		_, _ = storeReloaded.Record(RecordInput{TargetURL: target, ResolveID: c.ID, Resolution: "verified"})
	}
	for _, l := range pm.OpenLeads {
		_, _ = storeReloaded.Record(RecordInput{TargetURL: target, ResolveID: l.ID, Resolution: "ruled_out"})
	}
	gateClean, err := storeReloaded.EvaluateFinishGate(target, "", SessionBudgetState{
		Attached:       true,
		TotalBudgetUSD: 12.0,
		RemainingUSD:   4.0,
		Wave2SpentUSD:  3.5,
		EnableChains:   true,
	})
	if err != nil || !gateClean.CanStop {
		t.Fatalf("expected CanStop=true after resolving all chains and leads, got %+v (err=%v)", gateClean, err)
	}
}

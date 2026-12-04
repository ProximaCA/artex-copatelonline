package hive

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestGamificationProfilesAchievementsAndReadOnlyOverview(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Read-only overview on empty dir must create zero files/directories.
	ov0, err := store.SwarmOverview("")
	if err != nil {
		t.Fatalf("SwarmOverview empty: %v", err)
	}
	if ov0.Operator.Level != 1 || len(ov0.Operator.Achievements) != 8 {
		t.Fatalf("unexpected initial operator: level=%d achievements=%d", ov0.Operator.Level, len(ov0.Operator.Achievements))
	}
	if _, statErr := os.Stat(filepath.Join(dir, "_global")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("read-only SwarmOverview must not create _global directory")
	}

	// Procedural pixel avatar must be deterministic.
	av1 := BuildProceduralAvatar("scout-alpha", RoleScout, 3)
	av2 := BuildProceduralAvatar("scout-alpha", RoleScout, 3)
	if av1 != av2 || av1.Seed == "" || av1.Archetype != "cyber_fox" {
		t.Fatalf("procedural avatar mismatch: %+v vs %+v", av1, av2)
	}

	// Record rich multi-agent activity to unlock multiple achievement branches.
	agents := []struct {
		id   string
		role string
	}{
		{"scout-1", RoleScout},
		{"forager-1", RoleForager},
		{"alchemist-1", RoleAlchemist},
		{"critic-1", RoleCritic},
		{"guard-1", RoleGuard},
	}
	for i, a := range agents {
		if err := store.RecordAgentActivity(AgentActivityInput{
			AgentID:          a.id,
			Role:             a.role,
			OperatorName:     "Commander Nova",
			ProjectSlug:      "demo-target-123456",
			Status:           "working",
			SessionsLaunched: 1,
			TasksClaimed:     2,
			TasksCompleted:   2,
			TokensUsed:       2500,
			CostUSD:          0.50,
			DurationSec:      35.0,
			VerifiedProofs:   boolToInt(i < 3),
			ChainsVerified:   boolToInt(i == 2),
			RCICycles:        boolToInt(i < 2),
			EVUSD:            1500.0,
		}); err != nil {
			t.Fatalf("RecordAgentActivity %s: %v", a.id, err)
		}
	}

	// Also save 3 global lessons to unlock wisdom_keeper.
	for i := range 3 {
		if _, err := store.RecordLesson(LessonInput{
			Scope:        "tool_call",
			Tool:         "copatel_swarm_board",
			Mistake:      "mistake " + string(rune('a'+i)),
			CorrectUsage: "Always claim atomically without colliding",
			AgentID:      "scout-1",
		}); err != nil {
			t.Fatalf("RecordLesson %d: %v", i, err)
		}
	}

	ov, err := store.SwarmOverview("")
	if err != nil {
		t.Fatalf("SwarmOverview populated: %v", err)
	}
	if ov.Operator.OperatorName != "Commander Nova" {
		t.Fatalf("expected OperatorName Commander Nova, got %q", ov.Operator.OperatorName)
	}
	if ov.Operator.TotalAgentsSpawned != 5 || ov.Operator.TotalTasksCompleted != 10 {
		t.Fatalf("unexpected fleet totals: agents=%d done=%d", ov.Operator.TotalAgentsSpawned, ov.Operator.TotalTasksCompleted)
	}
	if ov.Operator.TotalTokens != 12500 || ov.Operator.TotalCostUSD != 2.5 || ov.Operator.ROIEVPerUSD != 3000 {
		t.Fatalf("unexpected business KPIs: tokens=%d cost=%v roi=%v", ov.Operator.TotalTokens, ov.Operator.TotalCostUSD, ov.Operator.ROIEVPerUSD)
	}

	unlockedCount := 0
	for _, ach := range ov.Operator.Achievements {
		if ach.Unlocked {
			unlockedCount++
		}
	}
	if unlockedCount != 8 {
		t.Fatalf("expected all 8 achievements unlocked, got %d", unlockedCount)
	}
	if ov.Operator.Level < 5 {
		t.Fatalf("expected high operator level after unlocking all achievements, got L%d (XP=%d)", ov.Operator.Level, ov.Operator.XP)
	}

	// Verify persistence across cold restart.
	reloaded, err := NewStore(dir)
	if err != nil {
		t.Fatalf("reloaded NewStore: %v", err)
	}
	pq, err := reloaded.AgentProfileQuery("alchemist-1")
	if err != nil {
		t.Fatalf("AgentProfileQuery: %v", err)
	}
	if pq.Agent == nil || pq.Agent.ChainsVerified != 1 || len(pq.Leaderboard) != 5 {
		t.Fatalf("unexpected reloaded profile query: %+v", pq)
	}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

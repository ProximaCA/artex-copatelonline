package hive

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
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

func TestGamificationClampingSanitizationEvictionAndCorruptBoardError(t *testing.T) {
	// CR-03: saturate huge TotalEVUSD in evaluateAchievements and guard computeLevel against int overflow.
	achs := evaluateAchievements(OperatorProfile{TotalEVUSD: 1e20}, nil)
	var evAch *Achievement
	for i := range achs {
		if achs[i].ID == "positive_ev_sovereign" {
			evAch = &achs[i]
			break
		}
	}
	if evAch == nil || !evAch.Unlocked || evAch.Progress != 5000 {
		t.Fatalf("expected positive_ev_sovereign unlocked at 5000 for 1e20 EV, got %+v", evAch)
	}
	lvl, nextXP := computeLevel(math.MaxInt)
	if lvl <= 0 || nextXP <= 0 {
		t.Fatalf("computeLevel(MaxInt) overflowed: lvl=%d nextXP=%d", lvl, nextXP)
	}

	// WR-04: negative counter mixed with positive counter must not drag XP fallback negative or to 0.
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.RecordAgentActivity(AgentActivityInput{
		AgentID:        "neg-guard",
		VerifiedProofs: 1,
		TasksClaimed:   -100,
		TokensUsed:     -500,
	}); err != nil {
		t.Fatalf("RecordAgentActivity negative mix: %v", err)
	}
	pq, err := store.AgentProfileQuery("neg-guard")
	if err != nil || pq.Agent == nil {
		t.Fatalf("AgentProfileQuery: %v", err)
	}
	if pq.Agent.XP != xpProofVerified || pq.Agent.VerifiedProofs != 1 || pq.Agent.TasksClaimed != 0 || pq.Agent.TokensUsed != 0 {
		t.Fatalf("unexpected clamped metrics: %+v", pq.Agent)
	}

	// WR-04: cold restart + RecordAgentActivity loads lessons so wisdom_keeper records UnlockedUTC.
	dirLessons := t.TempDir()
	seedStore, _ := NewStore(dirLessons)
	for i := range 3 {
		if _, err := seedStore.RecordLesson(LessonInput{
			Scope:        "tool_call",
			Tool:         "copatel_plan",
			Mistake:      fmt.Sprintf("cold mistake %d", i),
			CorrectUsage: fmt.Sprintf("cold fix %d", i),
		}); err != nil {
			t.Fatalf("RecordLesson %d: %v", i, err)
		}
	}
	// Remove agents.json so wisdom_keeper has not been stamped yet, then open cold store and record agent activity.
	_ = os.Remove(filepath.Join(dirLessons, "_global", "agents.json"))
	coldStore, _ := NewStore(dirLessons)
	if err := coldStore.RecordAgentActivity(AgentActivityInput{AgentID: "cold-bee", SessionsLaunched: 1}); err != nil {
		t.Fatalf("cold RecordAgentActivity: %v", err)
	}
	coldOv, err := coldStore.SwarmOverview("")
	if err != nil {
		t.Fatalf("cold SwarmOverview: %v", err)
	}
	var wk *Achievement
	for i := range coldOv.Operator.Achievements {
		if coldOv.Operator.Achievements[i].ID == "wisdom_keeper" {
			wk = &coldOv.Operator.Achievements[i]
			break
		}
	}
	if wk == nil || !wk.Unlocked || wk.UnlockedUTC == "" {
		t.Fatalf("expected wisdom_keeper unlocked with timestamp on cold restart, got %+v", wk)
	}

	// WR-05: sanitizeLoadedFleet clamps negative ints, huge XP, and rejects non-RFC3339 timestamps.
	dirSan := t.TempDir()
	globalDir := filepath.Join(dirSan, "_global")
	if err := os.MkdirAll(globalDir, 0o700); err != nil {
		t.Fatalf("mkdir _global: %v", err)
	}
	dirtyFleet := fmt.Sprintf(`{
		"operator_name": "Ops",
		"updated_utc": "sk_live_fake_ts",
		"achievement_unlocked": {
			"first_claim": "sk_live_not_rfc3339",
			"swarm_commander": "2026-01-01T00:00:00Z"
		},
		"agents": {
			"bad-neg": {
				"agent_id": "bad-neg",
				"xp": -250,
				"tokens_used": -900,
				"tasks_completed": -4,
				"cost_usd": -1.5,
				"first_seen_utc": "sk_live_secret_seen",
				"last_seen_utc": "not-a-date"
			},
			"huge-xp": {
				"agent_id": "huge-xp",
				"xp": %d,
				"last_seen_utc": "2026-01-02T00:00:00Z"
			}
		}
	}`, math.MaxInt)
	if err := os.WriteFile(filepath.Join(globalDir, "agents.json"), []byte(dirtyFleet), 0o600); err != nil {
		t.Fatalf("write agents.json: %v", err)
	}
	sanStore, _ := NewStore(dirSan)
	sanPQ, err := sanStore.AgentProfileQuery("bad-neg")
	if err != nil || sanPQ.Agent == nil {
		t.Fatalf("AgentProfileQuery bad-neg: %v", err)
	}
	if sanPQ.Agent.XP != 0 || sanPQ.Agent.TokensUsed != 0 || sanPQ.Agent.TasksCompleted != 0 || sanPQ.Agent.FirstSeenUTC != "" || sanPQ.Agent.LastSeenUTC != "" {
		t.Fatalf("unsanitized agent on load: %+v", sanPQ.Agent)
	}
	hugePQ, _ := sanStore.AgentProfileQuery("huge-xp")
	if hugePQ.Agent == nil || hugePQ.Agent.Level <= 0 || hugePQ.Agent.NextLevelXP <= 0 {
		t.Fatalf("huge-xp overflowed on load: %+v", hugePQ.Agent)
	}
	for _, ach := range sanPQ.Operator.Achievements {
		if ach.ID == "first_claim" && ach.Unlocked {
			t.Fatalf("invalid timestamp for first_claim should not unlock achievement: %+v", ach)
		}
		if ach.ID == "swarm_commander" && !ach.Unlocked {
			t.Fatalf("valid persisted unlock timestamp for swarm_commander must keep achievement unlocked: %+v", ach)
		}
	}

	// WR-10: deterministic eviction priority (idle < blocked < working, then oldest LastSeenUTC, then key).
	for range 20 {
		m := map[string]AgentProfile{
			"work-new":  {AgentID: "work-new", Status: "working", LastSeenUTC: "2026-06-01T12:00:00Z"},
			"work-old":  {AgentID: "work-old", Status: "working", LastSeenUTC: "2026-01-01T00:00:00Z"},
			"blocked-b": {AgentID: "blocked-b", Status: "blocked", LastSeenUTC: "2026-02-01T00:00:00Z"},
			"blocked-a": {AgentID: "blocked-a", Status: "blocked", LastSeenUTC: "2026-02-01T00:00:00Z"},
		}
		evicted, ok := evictOldestIdleAgent(m)
		if !ok || evicted.AgentID != "blocked-a" {
			t.Fatalf("expected deterministic eviction of blocked-a before working/blocked-b, got %+v", evicted)
		}
	}

	// WR-10: exceeding maxTrackedAgents preserves operator totals, XP, and unlocked achievements monotonically.
	evictStore, _ := NewStore("")
	for i := range maxTrackedAgents + 5 {
		if err := evictStore.RecordAgentActivity(AgentActivityInput{
			AgentID:        fmt.Sprintf("bee-%03d", i),
			Status:         "idle",
			TasksCompleted: 1,
			EVUSD:          100,
			XPDelta:        50,
		}); err != nil {
			t.Fatalf("record bee-%03d: %v", i, err)
		}
	}
	evictOv, err := evictStore.SwarmOverview("")
	if err != nil {
		t.Fatalf("SwarmOverview after eviction: %v", err)
	}
	if len(evictOv.Agents) != maxTrackedAgents {
		t.Fatalf("expected %d tracked agents, got %d", maxTrackedAgents, len(evictOv.Agents))
	}
	wantTotal := maxTrackedAgents + 5
	if evictOv.Operator.TotalAgentsSpawned != wantTotal || evictOv.Operator.TotalTasksCompleted != wantTotal {
		t.Fatalf("operator totals regressed after eviction: spawned=%d done=%d want=%d", evictOv.Operator.TotalAgentsSpawned, evictOv.Operator.TotalTasksCompleted, wantTotal)
	}
	if evictOv.Operator.TotalEVUSD != float64(wantTotal*100) {
		t.Fatalf("operator TotalEVUSD regressed: got=%v want=%v", evictOv.Operator.TotalEVUSD, float64(wantTotal*100))
	}

	// WR-10: sanitizeLoadedFleet deterministically keeps highest-XP agents and archives overflow.
	rawAgents := make(map[string]AgentProfile, maxTrackedAgents+4)
	baseTime := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	for i := range maxTrackedAgents + 4 {
		id := fmt.Sprintf("disk-bee-%03d", i)
		rawAgents[id] = AgentProfile{
			AgentID:        id,
			XP:             (i + 1) * 10,
			TasksCompleted: 1,
			LastSeenUTC:    baseTime.Add(time.Duration(i) * time.Minute).Format(time.RFC3339),
		}
	}
	loaded := sanitizeLoadedFleet(fleetRecord{Agents: rawAgents})
	if len(loaded.Agents) != maxTrackedAgents {
		t.Fatalf("expected %d agents kept, got %d", maxTrackedAgents, len(loaded.Agents))
	}
	if _, keptLow := loaded.Agents["disk-bee-000"]; keptLow {
		t.Fatalf("expected lowest-XP agent disk-bee-000 evicted deterministically")
	}
	if _, keptHigh := loaded.Agents[fmt.Sprintf("disk-bee-%03d", maxTrackedAgents+3)]; !keptHigh {
		t.Fatalf("expected highest-XP agent kept deterministically")
	}
	if loaded.Archived.AgentsSpawned != 4 || loaded.Archived.TasksCompleted != 4 {
		t.Fatalf("expected 4 evicted agents archived on load, got %+v", loaded.Archived)
	}
	if _, mErr := json.Marshal(loaded); mErr != nil {
		t.Fatalf("marshal sanitized fleet: %v", mErr)
	}

	// WR-11: SwarmOverview surfaces ErrBoardStorage when active project's board.json is corrupt.
	dirCorrupt := t.TempDir()
	corruptSlug := SlugifyTarget("", "broken-board")
	if err := os.MkdirAll(filepath.Join(dirCorrupt, corruptSlug), 0o700); err != nil {
		t.Fatalf("mkdir broken-board: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dirCorrupt, corruptSlug, "board.json"), []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatalf("write corrupt board.json: %v", err)
	}
	corruptStore, _ := NewStore(dirCorrupt)
	if _, ovErr := corruptStore.SwarmOverview("broken-board"); !errors.Is(ovErr, ErrBoardStorage) {
		t.Fatalf("expected ErrBoardStorage from SwarmOverview on corrupt board.json, got %v", ovErr)
	}

	// Pass-2 WR-03: SwarmOverview.Projects[].TargetURL must strip embedded credentials and query strings.
	credStore, _ := NewStore(t.TempDir())
	if _, err := credStore.Record(RecordInput{
		TargetURL: "https://admin:topsecret@portal.example/api/v1?token=leak123#frag",
		Endpoint:  "/api/v1/status",
		Severity:  "low",
		Summary:   "test cred scrub",
	}); err != nil {
		t.Fatalf("Record cred target: %v", err)
	}
	ovCred, err := credStore.SwarmOverview("")
	if err != nil {
		t.Fatalf("SwarmOverview cred: %v", err)
	}
	if len(ovCred.Projects) != 1 || ovCred.Projects[0].TargetURL != "https://portal.example/api/v1" {
		t.Fatalf("expected scrubbed Projects[0].TargetURL, got %+v", ovCred.Projects)
	}
}

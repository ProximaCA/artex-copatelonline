package rpg

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestFleetProfilesAchievementsAvatarAndColdRestart(t *testing.T) {
	dir := t.TempDir()
	mgr := NewFleetManager(dir)

	// Read-only query on empty dir must create zero files/directories.
	pq0, err := mgr.Query("", 0, time.Now().UTC())
	if err != nil {
		t.Fatalf("Query empty: %v", err)
	}
	if pq0.Operator.Level != 1 || len(pq0.Operator.Achievements) != 8 {
		t.Fatalf("unexpected initial operator: level=%d achievements=%d", pq0.Operator.Level, len(pq0.Operator.Achievements))
	}
	if _, statErr := os.Stat(filepath.Join(dir, "_global")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("read-only Query must not create _global directory")
	}

	// Procedural pixel avatar must be deterministic.
	av1 := BuildProceduralAvatar("scout-alpha", "scout", 3)
	av2 := BuildProceduralAvatar("scout-alpha", "scout", 3)
	if av1 != av2 || av1.Seed == "" || av1.Archetype != "cyber_fox" {
		t.Fatalf("procedural avatar mismatch: %+v vs %+v", av1, av2)
	}

	// Record rich multi-agent activity to unlock all 8 achievement branches.
	agents := []struct {
		id   string
		role string
	}{
		{"scout-1", "scout"},
		{"forager-1", "forager"},
		{"alchemist-1", "alchemist"},
		{"critic-1", "critic"},
		{"guard-1", "guard"},
	}
	for i, a := range agents {
		if err := mgr.RecordActivity(ActivityInput{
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
		}, 3); err != nil {
			t.Fatalf("RecordActivity %s: %v", a.id, err)
		}
	}

	op, board, err := mgr.SnapshotOverview(3, time.Now().UTC())
	if err != nil {
		t.Fatalf("SnapshotOverview: %v", err)
	}
	if op.OperatorName != "Commander Nova" || op.TotalAgentsSpawned != 5 || op.TotalTasksCompleted != 10 {
		t.Fatalf("unexpected fleet totals: %+v", op)
	}
	if op.TotalTokens != 12500 || op.TotalCostUSD != 2.5 || op.ROIEVPerUSD != 3000 {
		t.Fatalf("unexpected KPIs: tokens=%d cost=%v roi=%v", op.TotalTokens, op.TotalCostUSD, op.ROIEVPerUSD)
	}
	unlocked := 0
	for _, ach := range op.Achievements {
		if ach.Unlocked {
			unlocked++
		}
	}
	if unlocked != 8 || op.Level < 5 || len(board) != 5 {
		t.Fatalf("expected 8 unlocked achievements, level>=5, 5 agents; got unlocked=%d level=%d agents=%d", unlocked, op.Level, len(board))
	}

	// Verify cold restart persistence.
	reloaded := NewFleetManager(dir)
	pq, err := reloaded.Query("alchemist-1", 3, time.Now().UTC())
	if err != nil || pq.Agent == nil || pq.Agent.ChainsVerified != 1 || len(pq.Leaderboard) != 5 {
		t.Fatalf("unexpected reloaded profile query: err=%v pq=%+v", err, pq)
	}
}

func TestFleetClampingSanitizationEvictionAndCoalescedBatch(t *testing.T) {
	// Saturate huge TotalEVUSD and guard computeLevel against int overflow.
	achs := evaluateAchievements(OperatorProfile{TotalEVUSD: 1e20}, nil)
	var evAch *Achievement
	for i := range achs {
		if achs[i].ID == "positive_ev_sovereign" {
			evAch = &achs[i]
			break
		}
	}
	if evAch == nil || !evAch.Unlocked || evAch.Progress != 5000 {
		t.Fatalf("expected positive_ev_sovereign unlocked at 5000, got %+v", evAch)
	}
	if lvl, nextXP := computeLevel(math.MaxInt); lvl <= 0 || nextXP <= 0 {
		t.Fatalf("computeLevel(MaxInt) overflowed: lvl=%d nextXP=%d", lvl, nextXP)
	}

	// Negative counters mixed with positive counters must clamp safely.
	mgr := NewFleetManager(t.TempDir())
	if err := mgr.RecordActivity(ActivityInput{
		AgentID:        "neg-guard",
		VerifiedProofs: 1,
		TasksClaimed:   -100,
		TokensUsed:     -500,
	}, 0); err != nil {
		t.Fatalf("RecordActivity negative mix: %v", err)
	}
	pq, err := mgr.Query("neg-guard", 0, time.Now().UTC())
	if err != nil || pq.Agent == nil || pq.Agent.XP != xpProofVerified || pq.Agent.VerifiedProofs != 1 || pq.Agent.TasksClaimed != 0 || pq.Agent.TokensUsed != 0 {
		t.Fatalf("unexpected clamped metrics: err=%v agent=%+v", err, pq.Agent)
	}

	// Dirty agents.json on disk gets sanitized on load.
	dirSan := t.TempDir()
	globalDir := filepath.Join(dirSan, "_global")
	_ = os.MkdirAll(globalDir, 0o700)
	dirtyFleet := fmt.Sprintf(`{
		"operator_name": "Ops",
		"updated_utc": "sk_live_fake_ts",
		"achievement_unlocked": {
			"first_claim": "sk_live_not_rfc3339",
			"swarm_commander": "2026-01-01T00:00:00Z"
		},
		"agents": {
			"bad-neg": {"agent_id":"bad-neg","xp":-250,"tokens_used":-900,"tasks_completed":-4,"cost_usd":-1.5,"first_seen_utc":"sk_live_secret","last_seen_utc":"not-a-date"},
			"huge-xp": {"agent_id":"huge-xp","xp":%d,"last_seen_utc":"2026-01-02T00:00:00Z"}
		}
	}`, math.MaxInt)
	_ = os.WriteFile(filepath.Join(globalDir, "agents.json"), []byte(dirtyFleet), 0o600)
	sanMgr := NewFleetManager(dirSan)
	sanPQ, err := sanMgr.Query("bad-neg", 0, time.Now().UTC())
	if err != nil || sanPQ.Agent == nil || sanPQ.Agent.XP != 0 || sanPQ.Agent.TokensUsed != 0 || sanPQ.Agent.FirstSeenUTC != "" {
		t.Fatalf("unsanitized agent on load: err=%v agent=%+v", err, sanPQ.Agent)
	}
	hugePQ, _ := sanMgr.Query("huge-xp", 0, time.Now().UTC())
	if hugePQ.Agent == nil || hugePQ.Agent.Level <= 0 || hugePQ.Agent.NextLevelXP <= 0 {
		t.Fatalf("huge-xp overflowed: %+v", hugePQ.Agent)
	}
	for _, ach := range sanPQ.Operator.Achievements {
		if ach.ID == "first_claim" && ach.Unlocked {
			t.Fatalf("invalid timestamp for first_claim should not unlock: %+v", ach)
		}
		if ach.ID == "swarm_commander" && !ach.Unlocked {
			t.Fatalf("valid timestamp for swarm_commander must keep unlocked: %+v", ach)
		}
	}

	// Deterministic eviction priority & monotonic archived totals.
	for range 20 {
		m := map[string]AgentProfile{
			"work-new":  {AgentID: "work-new", Status: "working", LastSeenUTC: "2026-06-01T12:00:00Z"},
			"work-old":  {AgentID: "work-old", Status: "working", LastSeenUTC: "2026-01-01T00:00:00Z"},
			"blocked-b": {AgentID: "blocked-b", Status: "blocked", LastSeenUTC: "2026-02-01T00:00:00Z"},
			"blocked-a": {AgentID: "blocked-a", Status: "blocked", LastSeenUTC: "2026-02-01T00:00:00Z"},
		}
		if evicted, ok := evictOldestIdleAgent(m); !ok || evicted.AgentID != "blocked-a" {
			t.Fatalf("expected deterministic eviction of blocked-a, got %+v", evicted)
		}
	}
	evictMgr := NewFleetManager("")
	for i := range maxTrackedAgents + 5 {
		if err := evictMgr.RecordActivity(ActivityInput{
			AgentID: fmt.Sprintf("bee-%03d", i), Status: "idle", TasksCompleted: 1, EVUSD: 100, XPDelta: 50,
		}, 0); err != nil {
			t.Fatalf("record bee-%03d: %v", i, err)
		}
	}
	evOp, evAgents, err := evictMgr.SnapshotOverview(0, time.Now().UTC())
	wantTotal := maxTrackedAgents + 5
	if err != nil || len(evAgents) != maxTrackedAgents || evOp.TotalAgentsSpawned != wantTotal || evOp.TotalEVUSD != float64(wantTotal*100) {
		t.Fatalf("eviction totals regressed: err=%v len=%d op=%+v", err, len(evAgents), evOp)
	}

	// sanitizeLoadedFleet keeps highest-XP agents and archives overflow.
	rawAgents := make(map[string]AgentProfile, maxTrackedAgents+4)
	baseTime := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	for i := range maxTrackedAgents + 4 {
		id := fmt.Sprintf("disk-bee-%03d", i)
		rawAgents[id] = AgentProfile{AgentID: id, XP: (i + 1) * 10, TasksCompleted: 1, LastSeenUTC: baseTime.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)}
	}
	loaded := sanitizeLoadedFleet(fleetRecord{Agents: rawAgents})
	if len(loaded.Agents) != maxTrackedAgents || loaded.Archived.AgentsSpawned != 4 {
		t.Fatalf("sanitizeLoadedFleet cap mismatch: len=%d archived=%+v", len(loaded.Agents), loaded.Archived)
	}
	if _, keptLow := loaded.Agents["disk-bee-000"]; keptLow {
		t.Fatalf("expected lowest-XP agent evicted")
	}
	if _, mErr := json.Marshal(loaded); mErr != nil {
		t.Fatalf("marshal sanitized fleet: %v", mErr)
	}

	// Coalesced concurrent RecordBoardUpdates under -race (64 concurrent ops, zero lost updates).
	batchDir := t.TempDir()
	batchMgr := NewFleetManager(batchDir)
	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for i := range 64 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errCh <- batchMgr.RecordBoardUpdates([]ActivityInput{{
				AgentID:       fmt.Sprintf("swarm-%02d", idx%8),
				Role:          "forager",
				TasksClaimed:  1,
				CurrentTaskID: fmt.Sprintf("TASK-%03d", idx),
				Status:        "working",
				XPDelta:       ClaimXP(),
			}}, "", "", 0)
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		if e != nil {
			t.Fatalf("RecordBoardUpdates error: %v", e)
		}
	}
	batchMgr.Flush()
	reBatch := NewFleetManager(batchDir)
	bOp, _, err := reBatch.SnapshotOverview(0, time.Now().UTC())
	if err != nil || bOp.TotalTasksClaimed != 64 {
		t.Fatalf("expected 64 coalesced tasks claimed after reload, err=%v claimed=%d", err, bOp.TotalTasksClaimed)
	}
}

func TestFleetManagerMonotonicLastWrittenSeqCR09(t *testing.T) {
	dir := t.TempDir()
	mgr := NewFleetManager(dir)
	mgr.SetBatchWindow(0)

	newer := defaultFleetRecord()
	newer.OperatorName = "NewerOperator"
	newer.Agents["bee-1"] = AgentProfile{AgentID: "bee-1", Role: "alchemist", XP: 500, Level: 4, TasksCompleted: 7}

	stale := defaultFleetRecord()
	stale.OperatorName = "StaleOperator"
	stale.Agents["bee-1"] = AgentProfile{AgentID: "bee-1", Role: "alchemist", XP: 50, Level: 1, TasksCompleted: 1}

	// Commit seq=2 first, then delayed lower-seq seq=1 in a subsequent batch -> disk MUST keep seq=2!
	if err := mgr.commitSnapshot(2, newer, true); err != nil {
		t.Fatalf("commit seq=2: %v", err)
	}
	if err := mgr.commitSnapshot(1, stale, true); err != nil {
		t.Fatalf("commit stale seq=1: %v", err)
	}

	reloaded := NewFleetManager(dir)
	res, err := reloaded.Query("bee-1", 0, time.Now().UTC())
	if err != nil {
		t.Fatalf("Query reloaded: %v", err)
	}
	if res.Operator.OperatorName != "NewerOperator" || res.Agent == nil || res.Agent.XP != 500 || res.Agent.TasksCompleted != 7 {
		t.Fatalf("stale seq=1 overwrote newer seq=2 on disk! got operator=%+v agent=%+v", res.Operator, res.Agent)
	}
}

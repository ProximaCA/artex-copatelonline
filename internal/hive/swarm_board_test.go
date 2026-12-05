package hive

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSwarmBoardAutoSyncAndAtomicClaims(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	target := "https://kanban-target.example"

	// Record two signals that synthesize leads + a chain.
	if _, err := store.Record(RecordInput{
		TargetURL: target,
		Endpoint:  "/api/v1/webhooks/test",
		Severity:  "medium",
		Category:  "ssrf_primitive",
		Summary:   "Server-side fetch allows internal loopback URLs",
		AgentID:   "scout-1",
	}); err != nil {
		t.Fatalf("Record 1: %v", err)
	}
	if _, err := store.Record(RecordInput{
		TargetURL: target,
		Endpoint:  "/api/v1/debug/config",
		Severity:  "medium",
		Category:  "config_leak",
		Summary:   "Metadata service configuration exposed",
		AgentID:   "scout-2",
	}); err != nil {
		t.Fatalf("Record 2: %v", err)
	}

	// Read-only status before any board write must not create board.json.
	pre, err := store.SwarmBoardStatus(target, "")
	if err != nil {
		t.Fatalf("SwarmBoardStatus: %v", err)
	}
	if len(pre.Tasks) != 0 {
		t.Fatalf("expected 0 tasks before sync, got %d", len(pre.Tasks))
	}
	boardPath := filepath.Join(dir, SlugifyTarget(target, ""), "board.json")
	if _, statErr := os.Stat(boardPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("read-only status must not create board.json")
	}

	// Sync pulls CHAIN-* (P0) and LEAD-* (P1) onto the 3-column taskbar.
	synced, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "sync",
	})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if synced.SyncedTasks < 2 {
		t.Fatalf("expected >= 2 synced tasks from chain+leads, got %d", synced.SyncedTasks)
	}
	if synced.Board.Stats.TodoCount != synced.SyncedTasks {
		t.Fatalf("expected todo=%d, got %d", synced.SyncedTasks, synced.Board.Stats.TodoCount)
	}

	// 12 concurrent agents race to claim tasks without task_id -> zero collisions!
	const workers = 12
	var wg sync.WaitGroup
	claimedCh := make(chan string, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, claimErr := store.SwarmBoardOp(BoardInput{
				TargetURL: target,
				Action:    "claim",
				AgentID:   "bee-" + string(rune('a'+idx)),
				Role:      RoleForager,
			})
			if claimErr == nil && res.Task != nil {
				claimedCh <- res.Task.ID
			}
		}(i)
	}
	wg.Wait()
	close(claimedCh)

	seen := make(map[string]int)
	for id := range claimedCh {
		seen[id]++
		if seen[id] > 1 {
			t.Fatalf("atomic claim violation: task %s claimed %d times concurrently", id, seen[id])
		}
	}
	if len(seen) != synced.SyncedTasks {
		t.Fatalf("expected all %d tasks claimed uniquely, got %d", synced.SyncedTasks, len(seen))
	}

	// Explicit claim by a second agent on an already-claimed task must return ErrTaskAlreadyClaimed.
	firstTaskID := synced.Board.Tasks[0].ID
	_, conflictErr := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "claim",
		TaskID:    firstTaskID,
		AgentID:   "late-intruder",
	})
	if !errors.Is(conflictErr, ErrTaskAlreadyClaimed) {
		t.Fatalf("expected ErrTaskAlreadyClaimed, got %v", conflictErr)
	}
	var ce *TaskClaimConflictError
	if !errors.As(conflictErr, &ce) || ce.OwnerAgentID == "" {
		t.Fatalf("expected TaskClaimConflictError with OwnerAgentID, got %T", conflictErr)
	}
}

func TestSwarmBoardHandoffCompleteAndScrubbing(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	target := "https://handoff.example"

	added, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "add",
		Title:     "Validate IDOR chain on /api/v2/invoices",
		Priority:  "P0",
		Role:      RoleAlchemist,
		AgentID:   "alch-1",
	})
	if err != nil || added.Task == nil {
		t.Fatalf("add failed: %v", err)
	}
	taskID := added.Task.ID

	// Handoff transfers ownership and scrubs secrets from relay message.
	handed, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "handoff",
		TaskID:    taskID,
		AgentID:   "alch-1",
		ToAgent:   "guard-1",
		Role:      RoleAlchemist,
		Message:   "Found Bearer sk-secret1234567890abcdef on /api/v2/invoices — verify diff proof",
	})
	if err != nil {
		t.Fatalf("handoff: %v", err)
	}
	if handed.Task == nil || handed.Task.OwnerAgentID != "guard-1" || handed.Task.Column != "in_progress" {
		t.Fatalf("handoff did not transfer ownership cleanly: %+v", handed.Task)
	}
	if handed.Message == nil || strings.Contains(handed.Message.Body, "sk-secret1234567890abcdef") {
		t.Fatalf("handoff message failed secret scrubbing: %+v", handed.Message)
	}

	// Complete records tokens/cost/duration and awards P0 XP.
	done, err := store.SwarmBoardOp(BoardInput{
		TargetURL:   target,
		Action:      "complete",
		TaskID:      taskID,
		AgentID:     "guard-1",
		Role:        RoleGuard,
		Resolution:  "verified",
		TokensUsed:  1840,
		CostUSD:     0.12,
		DurationSec: 42.5,
		EVUSD:       4500,
		Message:     "Deterministic 403->200 differential proof verified!",
	})
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if done.Task.Column != "done" || done.XPAwarded < xpTaskCompletedP0 {
		t.Fatalf("unexpected complete result: task=%+v xp=%d", done.Task, done.XPAwarded)
	}
	if done.Board.Stats.DoneCount != 1 || done.Board.Stats.TotalTokens != 1840 {
		t.Fatalf("unexpected board stats: %+v", done.Board.Stats)
	}

	// Verify reload from disk preserves board state.
	reloaded, err := NewStore(dir)
	if err != nil {
		t.Fatalf("reload NewStore: %v", err)
	}
	status, err := reloaded.SwarmBoardStatus(target, "")
	if err != nil {
		t.Fatalf("reloaded status: %v", err)
	}
	if len(status.Tasks) != 1 || status.Tasks[0].Column != "done" || len(status.Messages) != 2 {
		t.Fatalf("reloaded board mismatch: tasks=%d msgs=%d", len(status.Tasks), len(status.Messages))
	}
}

func TestSwarmBoardExpiredLeaseReclaim(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	target := "https://lease.example"
	addRes, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "add",
		Title:     "Test expired lease takeover",
		Priority:  "P1",
	})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if _, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "claim",
		TaskID:    addRes.Task.ID,
		AgentID:   "crashed-bee",
	}); err != nil {
		t.Fatalf("claim: %v", err)
	}

	// Simulate lease expiration cleanly without time.Sleep.
	slug := SlugifyTarget(target, "")
	store.mu.Lock()
	store.boards[slug].Tasks[0].LeaseUntilUTC = time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339)
	store.mu.Unlock()

	reclaimed, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "claim",
		TaskID:    addRes.Task.ID,
		AgentID:   "rescue-bee",
	})
	if err != nil {
		t.Fatalf("expected expired lease to be reclaimable, got %v", err)
	}
	if reclaimed.Task == nil || reclaimed.Task.OwnerAgentID != "rescue-bee" {
		t.Fatalf("expected rescue-bee to own reclaimed task, got %+v", reclaimed.Task)
	}
}

func TestSwarmBoardOwnershipDoneGuardsAndBlockProfileSafety(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	target := "https://lock-guard.example"

	add1, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "add",
		Title:     "Verify IDOR on /api/v1/users",
		Priority:  "P0",
		Role:      RoleAlchemist,
	})
	if err != nil || add1.Task == nil {
		t.Fatalf("add1: %v", err)
	}
	add2, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "add",
		Title:     "Verify IDOR on /api/v2/orders",
		Priority:  "P1",
		Role:      RoleForager,
	})
	if err != nil || add2.Task == nil {
		t.Fatalf("add2: %v", err)
	}
	// IN-01: distinct relative API routes must not collide on dedup and must remain readable.
	if add1.Task.ID == add2.Task.ID || !strings.Contains(add1.Task.Title, "/api/v1/users") || !strings.Contains(add2.Task.Title, "/api/v2/orders") {
		t.Fatalf("expected two distinct tasks preserving relative routes, got %+v and %+v", add1.Task, add2.Task)
	}
	// IN-01: secrets, URLs, and host paths must still be scrubbed on board text.
	scrubAdd, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "add",
		Title:     "Check /etc/passwd and Bearer sk_live_abcdef1234567890 on https://secret.internal/x",
		Priority:  "P2",
	})
	if err != nil || scrubAdd.Task == nil {
		t.Fatalf("scrubAdd: %v", err)
	}
	for _, leak := range []string{"/etc/passwd", "sk_live_abcdef1234567890", "secret.internal"} {
		if strings.Contains(scrubAdd.Task.Title, leak) {
			t.Fatalf("expected %q scrubbed from board title, got %q", leak, scrubAdd.Task.Title)
		}
	}

	// Owner claims task 1 with >180 lease_minutes (IN-02: clamped to 180m, not 15m).
	claimed, err := store.SwarmBoardOp(BoardInput{
		TargetURL:    target,
		Action:       "claim",
		TaskID:       add1.Task.ID,
		AgentID:      "owner-1",
		Role:         RoleAlchemist,
		LeaseMinutes: 240,
	})
	if err != nil || claimed.Task == nil {
		t.Fatalf("claim: %v", err)
	}
	claimedAt, _ := time.Parse(time.RFC3339, claimed.Task.ClaimedUTC)
	leaseAt, _ := time.Parse(time.RFC3339, claimed.Task.LeaseUntilUTC)
	if leaseAt.Sub(claimedAt) < 175*time.Minute || leaseAt.Sub(claimedAt) > 181*time.Minute {
		t.Fatalf("expected lease_minutes=240 clamped to ~180m, got %v", leaseAt.Sub(claimedAt))
	}
	// Negative lease_minutes rejected.
	if _, err := store.SwarmBoardOp(BoardInput{
		TargetURL:    target,
		Action:       "claim",
		TaskID:       add2.Task.ID,
		AgentID:      "owner-2",
		LeaseMinutes: -5,
	}); err == nil {
		t.Fatalf("expected error on negative lease_minutes")
	}

	// Global profile CurrentTaskTitle must still redact per-target relative routes.
	pqOwner, err := store.AgentProfileQuery("owner-1")
	if err != nil || pqOwner.Agent == nil {
		t.Fatalf("AgentProfileQuery owner-1: %v", err)
	}
	if strings.Contains(pqOwner.Agent.CurrentTaskTitle, "/api/v1/users") {
		t.Fatalf("expected _global profile CurrentTaskTitle to redact relative route, got %q", pqOwner.Agent.CurrentTaskTitle)
	}

	// CR-01 / CR-02 / WR-01: non-owner and empty agent_id must be rejected on handoff, complete, release, block.
	for _, intruder := range []string{"intruder-9", "", "Bearer sk_live_redacted_to_empty"} {
		for _, tc := range []BoardInput{
			{TargetURL: target, Action: "handoff", TaskID: add1.Task.ID, AgentID: intruder, ToAgent: "hijacker", Message: "stealing lease"},
			{TargetURL: target, Action: "complete", TaskID: add1.Task.ID, AgentID: intruder},
			{TargetURL: target, Action: "release", TaskID: add1.Task.ID, AgentID: intruder},
			{TargetURL: target, Action: "block", TaskID: add1.Task.ID, AgentID: intruder, BlockedReason: "hijack block"},
		} {
			if _, opErr := store.SwarmBoardOp(tc); !errors.Is(opErr, ErrTaskAlreadyClaimed) {
				t.Fatalf("action=%s agent=%q: expected ErrTaskAlreadyClaimed, got %v", tc.Action, intruder, opErr)
			}
		}
	}

	// WR-01: non-owner blocking an unclaimed todo task must not corrupt its own CurrentTaskID or Status.
	if _, err := store.SwarmBoardOp(BoardInput{
		TargetURL:     target,
		Action:        "block",
		TaskID:        add2.Task.ID,
		AgentID:       "owner-1",
		BlockedReason: "needs credentials",
	}); err != nil {
		t.Fatalf("block unclaimed todo: %v", err)
	}
	pqAfterBlock, err := store.AgentProfileQuery("owner-1")
	if err != nil || pqAfterBlock.Agent == nil {
		t.Fatalf("AgentProfileQuery after block: %v", err)
	}
	if pqAfterBlock.Agent.CurrentTaskID != add1.Task.ID || pqAfterBlock.Agent.Status != "working" {
		t.Fatalf("blocking unowned todo corrupted owner-1 profile: task=%q status=%q", pqAfterBlock.Agent.CurrentTaskID, pqAfterBlock.Agent.Status)
	}

	// WR-06: owner handoff clears from-agent CurrentTaskID/idle and assigns to-agent CurrentTaskID/working.
	if _, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "handoff",
		TaskID:    add1.Task.ID,
		AgentID:   "owner-1",
		ToAgent:   "guard-2",
		Message:   "ready for differential proof",
	}); err != nil {
		t.Fatalf("owner handoff: %v", err)
	}
	pqFrom, _ := store.AgentProfileQuery("owner-1")
	pqTo, _ := store.AgentProfileQuery("guard-2")
	if pqFrom.Agent == nil || pqFrom.Agent.CurrentTaskID != "" || pqFrom.Agent.Status != "idle" {
		t.Fatalf("expected owner-1 idle with cleared task after handoff, got %+v", pqFrom.Agent)
	}
	if pqTo.Agent == nil || pqTo.Agent.CurrentTaskID != add1.Task.ID || pqTo.Agent.Status != "working" {
		t.Fatalf("expected guard-2 working on %s after handoff, got %+v", add1.Task.ID, pqTo.Agent)
	}

	// guard-2 completes task 1 -> subsequent handoff/complete/release/block must fail (no reopening or duplicate XP).
	if _, err := store.SwarmBoardOp(BoardInput{
		TargetURL: target,
		Action:    "complete",
		TaskID:    add1.Task.ID,
		AgentID:   "guard-2",
	}); err != nil {
		t.Fatalf("complete by guard-2: %v", err)
	}
	for _, tc := range []BoardInput{
		{TargetURL: target, Action: "handoff", TaskID: add1.Task.ID, AgentID: "guard-2", ToAgent: "owner-1", Message: "reopen"},
		{TargetURL: target, Action: "complete", TaskID: add1.Task.ID, AgentID: "guard-2", TokensUsed: 500},
		{TargetURL: target, Action: "release", TaskID: add1.Task.ID, AgentID: "guard-2"},
		{TargetURL: target, Action: "block", TaskID: add1.Task.ID, AgentID: "guard-2", BlockedReason: "reblock"},
	} {
		if _, opErr := store.SwarmBoardOp(tc); opErr == nil || !strings.Contains(opErr.Error(), "already completed") {
			t.Fatalf("done task action=%s: expected already completed error, got %v", tc.Action, opErr)
		}
	}
}

func TestSwarmBoardFloatOverflowSyncStorageErrorAndRollbacks(t *testing.T) {
	// CR-03: huge finite floats (>= 1e306) must clamp cleanly without +Inf JSON bricking in-memory or disk stores.
	for _, mode := range []string{"memory", "disk"} {
		baseDir := ""
		if mode == "disk" {
			baseDir = t.TempDir()
		}
		store, err := NewStore(baseDir)
		if err != nil {
			t.Fatalf("NewStore(%s): %v", mode, err)
		}
		addRes, err := store.SwarmBoardOp(BoardInput{
			TargetURL: "https://float-test.example",
			Action:    "add",
			Title:     "Float clamp check",
		})
		if err != nil {
			t.Fatalf("add(%s): %v", mode, err)
		}
		doneRes, err := store.SwarmBoardOp(BoardInput{
			TargetURL:   "https://float-test.example",
			Action:      "complete",
			TaskID:      addRes.Task.ID,
			AgentID:     "bee-1",
			CostUSD:     1e306,
			DurationSec: 1e306,
			EVUSD:       1e306,
		})
		if err != nil {
			t.Fatalf("complete(%s) with 1e306 failed: %v", mode, err)
		}
		if math.IsInf(doneRes.Task.CostUSD, 0) || math.IsInf(doneRes.Board.Stats.TotalCostUSD, 0) {
			t.Fatalf("mode=%s produced Inf metrics: %+v", mode, doneRes.Board.Stats)
		}
		ov, err := store.SwarmOverview("")
		if err != nil {
			t.Fatalf("SwarmOverview(%s): %v", mode, err)
		}
		if _, mErr := json.Marshal(ov); mErr != nil {
			t.Fatalf("json.Marshal SwarmOverview(%s) failed after 1e306 input: %v", mode, mErr)
		}
	}

	// CR-04: corrupt memory.json during sync wraps ErrBoardStorage and never leaks host path.
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	slug := SlugifyTarget("", "corrupt-mem")
	projDir := filepath.Join(dir, slug)
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "memory.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt memory.json: %v", err)
	}
	_, syncErr := store.SwarmBoardOp(BoardInput{Project: "corrupt-mem", Action: "sync"})
	if !errors.Is(syncErr, ErrBoardStorage) {
		t.Fatalf("expected ErrBoardStorage on corrupt memory.json sync, got %v", syncErr)
	}
	if strings.Contains(syncErr.Error(), dir) {
		t.Fatalf("sync error leaked host path %q: %v", dir, syncErr)
	}

	// WR-02: failed claim after auto-sync rolls back cleanly (zero RAM or disk mutation).
	dir2 := t.TempDir()
	store2, err := NewStore(dir2)
	if err != nil {
		t.Fatalf("NewStore dir2: %v", err)
	}
	if _, err := store2.Record(RecordInput{
		TargetURL: "https://rollback-claim.example",
		Endpoint:  "/api/v1/items",
		Severity:  "medium",
		Category:  "idor_read",
		Summary:   "Candidate IDOR on items",
	}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	_, claimErr := store2.SwarmBoardOp(BoardInput{
		TargetURL: "https://rollback-claim.example",
		Action:    "claim",
		TaskID:    "TASK-999",
		AgentID:   "bee-1",
	})
	if !errors.Is(claimErr, ErrTaskNotFound) {
		t.Fatalf("expected ErrTaskNotFound, got %v", claimErr)
	}
	rollSlug := SlugifyTarget("https://rollback-claim.example", "")
	if _, statErr := os.Stat(filepath.Join(dir2, rollSlug, "board.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed claim must not persist board.json")
	}
	st2, err := store2.SwarmBoardStatus("https://rollback-claim.example", "")
	if err != nil || len(st2.Tasks) != 0 {
		t.Fatalf("failed claim must roll back RAM tasks, got %d (err=%v)", len(st2.Tasks), err)
	}

	// WR-03: persistBoardLocked removes newly created empty directory on marshal failure.
	dir3 := t.TempDir()
	store3, err := NewStore(dir3)
	if err != nil {
		t.Fatalf("NewStore dir3: %v", err)
	}
	badBoard := emptySwarmBoard("orphan-check", "")
	badBoard.Tasks = []SwarmTask{{ID: "TASK-001", CostUSD: math.NaN()}}
	store3.mu.Lock()
	pErr := store3.persistBoardLocked(&badBoard)
	store3.mu.Unlock()
	if !errors.Is(pErr, ErrBoardStorage) {
		t.Fatalf("expected ErrBoardStorage on NaN marshal, got %v", pErr)
	}
	if _, statErr := os.Stat(filepath.Join(dir3, "orphan-check")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("persistBoardLocked must remove newly created orphan dir on error")
	}

	// WR-04: SwarmBoardOp must report XPAwarded=0 when _global/agents.json fails to persist.
	dir4 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir4, "_global"), []byte("not-a-dir"), 0o600); err != nil {
		t.Fatalf("write _global file: %v", err)
	}
	store4, err := NewStore(dir4)
	if err != nil {
		t.Fatalf("NewStore dir4: %v", err)
	}
	a4, err := store4.SwarmBoardOp(BoardInput{Project: "xp-fail", Action: "add", Title: "Check XP error handling"})
	if err != nil {
		t.Fatalf("add4: %v", err)
	}
	c4, err := store4.SwarmBoardOp(BoardInput{Project: "xp-fail", Action: "claim", TaskID: a4.Task.ID, AgentID: "bee-1"})
	if err != nil {
		t.Fatalf("claim4: %v", err)
	}
	if c4.XPAwarded != 0 {
		t.Fatalf("expected XPAwarded=0 when RecordAgentActivity fails, got %d", c4.XPAwarded)
	}
}

func TestSwarmBoardDiskSanitizationAndReclaimClearsPrevOwner(t *testing.T) {
	// WR-05: disk-load sanitization strips URL creds/query, invalid timestamps, and negative metrics.
	dir := t.TempDir()
	slug := SlugifyTarget("", "san-board")
	projDir := filepath.Join(dir, slug)
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dirtyJSON := `{
		"project_slug": "san-board",
		"target_url": "https://user:secretpass@api.example/v1?api_key=leak#frag",
		"updated_utc": "sk_live_not_a_timestamp",
		"tasks": [{
			"id": "TASK-001",
			"title": "Done task",
			"column": "done",
			"priority": "P1",
			"role": "guard",
			"blocked": true,
			"blocked_reason": "stale",
			"tokens_used": -500,
			"cost_usd": -12.5,
			"duration_sec": -3.2,
			"created_utc": "sk_live_secret_ts",
			"lease_until_utc": "2026-01-01T00:00:00Z"
		}]
	}`
	if err := os.WriteFile(filepath.Join(projDir, "board.json"), []byte(dirtyJSON), 0o600); err != nil {
		t.Fatalf("write board.json: %v", err)
	}
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	board, err := store.SwarmBoardStatus("", "san-board")
	if err != nil {
		t.Fatalf("SwarmBoardStatus: %v", err)
	}
	if board.TargetURL != "https://api.example/v1" {
		t.Fatalf("expected stripped TargetURL https://api.example/v1, got %q", board.TargetURL)
	}
	if board.UpdatedUTC != "" || len(board.Tasks) != 1 {
		t.Fatalf("unexpected board after sanitize: updated=%q tasks=%d", board.UpdatedUTC, len(board.Tasks))
	}
	tk := board.Tasks[0]
	if tk.TokensUsed != 0 || tk.CostUSD != 0 || tk.DurationSec != 0 || tk.CreatedUTC != "" || tk.Blocked || tk.LeaseUntilUTC != "" {
		t.Fatalf("unsanitized loaded task: %+v", tk)
	}

	// WR-06: expired lease reclaim clears crashed owner's CurrentTaskID without bumping its LastSeenUTC.
	memStore, _ := NewStore("")
	addRes, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "add", Title: "Recover stalled chain"})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if _, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "claim", TaskID: addRes.Task.ID, AgentID: "crashed-bee"}); err != nil {
		t.Fatalf("claim: %v", err)
	}
	oldSeen := time.Now().UTC().Add(-45 * time.Minute).Format(time.RFC3339)
	reclaimSlug := SlugifyTarget("", "reclaim-proj")
	memStore.mu.Lock()
	memStore.boards[reclaimSlug].Tasks[0].LeaseUntilUTC = time.Now().UTC().Add(-5 * time.Minute).Format(time.RFC3339)
	cb := memStore.fleet.Agents["crashed-bee"]
	cb.LastSeenUTC = oldSeen
	memStore.fleet.Agents["crashed-bee"] = cb
	memStore.mu.Unlock()

	ovBefore, err := memStore.SwarmOverview("reclaim-proj")
	if err != nil {
		t.Fatalf("SwarmOverview before reclaim: %v", err)
	}
	if ovBefore.Operator.ActiveAgents != 0 {
		t.Fatalf("expected crashed-bee (>15m stale) to be inactive, got ActiveAgents=%d", ovBefore.Operator.ActiveAgents)
	}
	if len(ovBefore.Agents) != 1 || ovBefore.Agents[0].Status != "idle" {
		t.Fatalf("expected stale crashed-bee displayed as idle, got %+v", ovBefore.Agents)
	}

	if _, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "claim", TaskID: addRes.Task.ID, AgentID: "rescue-bee"}); err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	pqCrashed, _ := memStore.AgentProfileQuery("crashed-bee")
	if pqCrashed.Agent == nil || pqCrashed.Agent.CurrentTaskID != "" || pqCrashed.Agent.LastSeenUTC != oldSeen {
		t.Fatalf("expected crashed-bee task cleared and LastSeenUTC preserved (%s), got %+v", oldSeen, pqCrashed.Agent)
	}
	ovAfter, _ := memStore.SwarmOverview("reclaim-proj")
	if ovAfter.Operator.ActiveAgents != 1 {
		t.Fatalf("expected only rescue-bee active after reclaim, got ActiveAgents=%d", ovAfter.Operator.ActiveAgents)
	}

	// Pass-2 WR-01: handoff or release of an unowned todo task must NOT clobber caller's own active task.
	ownTask, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "add", Title: "Caller own active task"})
	if err != nil {
		t.Fatalf("add ownTask: %v", err)
	}
	unownedTask, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "add", Title: "Unowned todo task"})
	if err != nil {
		t.Fatalf("add unownedTask: %v", err)
	}
	if _, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "claim", TaskID: ownTask.Task.ID, AgentID: "lead-bee"}); err != nil {
		t.Fatalf("claim ownTask: %v", err)
	}
	if _, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "handoff", TaskID: unownedTask.Task.ID, AgentID: "lead-bee", ToAgent: "helper-bee", Message: "Please pick up unowned task"}); err != nil {
		t.Fatalf("handoff unownedTask: %v", err)
	}
	pqLead, _ := memStore.AgentProfileQuery("lead-bee")
	if pqLead.Agent == nil || pqLead.Agent.CurrentTaskID != ownTask.Task.ID || pqLead.Agent.Status != "working" {
		t.Fatalf("handoff of unowned task clobbered caller active task: %+v", pqLead.Agent)
	}
	unowned2, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "add", Title: "Another unowned todo"})
	if err != nil {
		t.Fatalf("add unowned2: %v", err)
	}
	if _, err := memStore.SwarmBoardOp(BoardInput{Project: "reclaim-proj", Action: "release", TaskID: unowned2.Task.ID, AgentID: "lead-bee"}); err != nil {
		t.Fatalf("release unowned2: %v", err)
	}
	pqLead2, _ := memStore.AgentProfileQuery("lead-bee")
	if pqLead2.Agent == nil || pqLead2.Agent.CurrentTaskID != ownTask.Task.ID || pqLead2.Agent.Status != "working" {
		t.Fatalf("release of unowned task clobbered caller active task: %+v", pqLead2.Agent)
	}
}

package hive

import (
	"errors"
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

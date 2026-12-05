package hive

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	maxBoardTasks       = 128
	maxBoardMessages    = 128
	maxCachedBoards     = 512
	defaultTaskLeaseTTL = 15 * time.Minute
	maxTaskLeaseMinutes = 180
	maxBoardBodyBytes   = 384
	maxMetricFloat      = 1e12
	maxCounterInt       = math.MaxInt / 4
)

// ErrTaskAlreadyClaimed indicates that a Kanban task is actively leased by a different agent.
var ErrTaskAlreadyClaimed = errors.New("swarm task already claimed by another agent")

// ErrTaskNotFound indicates that the requested Kanban task ID does not exist on the project board.
var ErrTaskNotFound = errors.New("swarm task not found")

// ErrBoardStorage indicates a server-side swarm board storage read, parse, or persistence failure.
var ErrBoardStorage = errors.New("swarm board storage error")

// TaskClaimConflictError wraps ErrTaskAlreadyClaimed with the current owner and a suggested next unclaimed task ID.
type TaskClaimConflictError struct {
	TaskID       string
	OwnerAgentID string
	NextTaskID   string
}

// Error formats the claim conflict with actionable guidance for the caller.
func (e *TaskClaimConflictError) Error() string {
	if e == nil {
		return ErrTaskAlreadyClaimed.Error()
	}
	if e.NextTaskID != "" {
		return fmt.Sprintf("task %s is already claimed by %s; claim %s instead or omit task_id to auto-assign", e.TaskID, e.OwnerAgentID, e.NextTaskID)
	}
	return fmt.Sprintf("task %s is already claimed by %s", e.TaskID, e.OwnerAgentID)
}

// Unwrap allows errors.Is(err, ErrTaskAlreadyClaimed) to match TaskClaimConflictError.
func (e *TaskClaimConflictError) Unwrap() error {
	return ErrTaskAlreadyClaimed
}

// SwarmTask represents a single claimable work item on a project's 3-column Kanban taskbar.
type SwarmTask struct {
	ID            string  `json:"id"`
	Title         string  `json:"title"`
	Description   string  `json:"description,omitempty"`
	Column        string  `json:"column"`   // todo | in_progress | done
	Priority      string  `json:"priority"` // P0 | P1 | P2 | P3
	Role          string  `json:"role"`     // scout | forager | alchemist | critic | guard
	OwnerAgentID  string  `json:"owner_agent_id,omitempty"`
	LinkedItemID  string  `json:"linked_item_id,omitempty"` // CHAIN-xxx | LEAD-xxx | BAR-xxx:role
	Blocked       bool    `json:"blocked,omitempty"`
	BlockedReason string  `json:"blocked_reason,omitempty"`
	Resolution    string  `json:"resolution,omitempty"` // verified | ruled_out | completed
	TokensUsed    int     `json:"tokens_used,omitempty"`
	CostUSD       float64 `json:"cost_usd,omitempty"`
	DurationSec   float64 `json:"duration_sec,omitempty"`
	CreatedUTC    string  `json:"created_utc"`
	ClaimedUTC    string  `json:"claimed_utc,omitempty"`
	LeaseUntilUTC string  `json:"lease_until_utc,omitempty"`
	CompletedUTC  string  `json:"completed_utc,omitempty"`
}

// SwarmMessage stores a scrubbed inter-agent relay message, handoff note, or alert on the project board.
type SwarmMessage struct {
	ID         string `json:"id"`
	FromAgent  string `json:"from_agent"`
	ToAgent    string `json:"to_agent,omitempty"` // "" or "all" for swarm-wide broadcast
	Role       string `json:"role,omitempty"`
	TaskID     string `json:"task_id,omitempty"`
	Kind       string `json:"kind"` // note | handoff | blocker | alert | celebrate
	Body       string `json:"body"`
	CreatedUTC string `json:"created_utc"`
}

// BoardStats summarizes column counts, blockers, and cumulative task telemetry on a project board.
type BoardStats struct {
	TodoCount       int     `json:"todo_count"`
	InProgressCount int     `json:"in_progress_count"`
	DoneCount       int     `json:"done_count"`
	BlockedCount    int     `json:"blocked_count"`
	MessageCount    int     `json:"message_count"`
	TotalTokens     int     `json:"total_tokens"`
	TotalCostUSD    float64 `json:"total_cost_usd"`
	TotalDuration   float64 `json:"total_duration_sec"`
}

// SwarmBoard holds the shared 3-column Kanban tasks and inter-agent relay feed for one project.
type SwarmBoard struct {
	ProjectSlug string         `json:"project_slug"`
	TargetURL   string         `json:"target_url,omitempty"`
	Tasks       []SwarmTask    `json:"tasks"`
	Messages    []SwarmMessage `json:"messages"`
	Stats       BoardStats     `json:"stats"`
	UpdatedUTC  string         `json:"updated_utc"`
}

// BoardInput parameterizes operations on a project's shared 3-column Kanban taskbar and relay feed.
type BoardInput struct {
	Project       string  `json:"project"`
	TargetURL     string  `json:"target_url"`
	SessionID     string  `json:"session_id,omitempty"`
	Action        string  `json:"action"` // status | sync | add | claim | complete | release | block | post | handoff
	TaskID        string  `json:"task_id,omitempty"`
	Title         string  `json:"title,omitempty"`
	Description   string  `json:"description,omitempty"`
	Priority      string  `json:"priority,omitempty"`
	Role          string  `json:"role,omitempty"`
	AgentID       string  `json:"agent_id,omitempty"`
	ToAgent       string  `json:"to_agent,omitempty"`
	LinkedItemID  string  `json:"linked_item_id,omitempty"`
	Message       string  `json:"message,omitempty"`
	Kind          string  `json:"kind,omitempty"`
	BlockedReason string  `json:"blocked_reason,omitempty"`
	Resolution    string  `json:"resolution,omitempty"`
	TokensUsed    int     `json:"tokens_used,omitempty"`
	CostUSD       float64 `json:"cost_usd,omitempty"`
	DurationSec   float64 `json:"duration_sec,omitempty"`
	EVUSD         float64 `json:"ev_usd,omitempty"`
	LeaseMinutes  int     `json:"lease_minutes,omitempty"`
}

// UnmarshalJSON decodes BoardInput while accepting common agent field aliases (project_id, target/url, id, task, agent, body/note, tokens, cost, duration).
func (b *BoardInput) UnmarshalJSON(data []byte) error {
	type alias BoardInput
	aux := struct {
		*alias
		ProjectID string   `json:"project_id"`
		Target    string   `json:"target"`
		URL       string   `json:"url"`
		ID        string   `json:"id"`
		Task      string   `json:"task"`
		Agent     string   `json:"agent"`
		FromAgent string   `json:"from_agent"`
		Body      string   `json:"body"`
		Note      string   `json:"note"`
		Reason    string   `json:"reason"`
		SourceID  string   `json:"source_id"`
		Tokens    int      `json:"tokens"`
		Cost      *float64 `json:"cost"`
		Duration  *float64 `json:"duration"`
		EV        *float64 `json:"ev"`
	}{
		alias: (*alias)(b),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if strings.TrimSpace(b.Project) == "" && strings.TrimSpace(aux.ProjectID) != "" {
		b.Project = aux.ProjectID
	}
	if strings.TrimSpace(b.TargetURL) == "" {
		if strings.TrimSpace(aux.Target) != "" {
			b.TargetURL = aux.Target
		} else if strings.TrimSpace(aux.URL) != "" {
			b.TargetURL = aux.URL
		}
	}
	if strings.TrimSpace(b.SessionID) == "" && strings.TrimSpace(aux.ID) != "" {
		b.SessionID = aux.ID
	}
	if strings.TrimSpace(b.TaskID) == "" && strings.TrimSpace(aux.Task) != "" {
		b.TaskID = aux.Task
	}
	if strings.TrimSpace(b.AgentID) == "" {
		if strings.TrimSpace(aux.Agent) != "" {
			b.AgentID = aux.Agent
		} else if strings.TrimSpace(aux.FromAgent) != "" {
			b.AgentID = aux.FromAgent
		}
	}
	if strings.TrimSpace(b.Message) == "" {
		if strings.TrimSpace(aux.Body) != "" {
			b.Message = aux.Body
		} else if strings.TrimSpace(aux.Note) != "" {
			b.Message = aux.Note
		}
	}
	if strings.TrimSpace(b.BlockedReason) == "" && strings.TrimSpace(aux.Reason) != "" {
		b.BlockedReason = aux.Reason
	}
	if strings.TrimSpace(b.LinkedItemID) == "" && strings.TrimSpace(aux.SourceID) != "" {
		b.LinkedItemID = aux.SourceID
	}
	if b.TokensUsed == 0 && aux.Tokens > 0 {
		b.TokensUsed = aux.Tokens
	}
	if b.CostUSD == 0 && aux.Cost != nil {
		b.CostUSD = *aux.Cost
	}
	if b.DurationSec == 0 && aux.Duration != nil {
		b.DurationSec = *aux.Duration
	}
	if b.EVUSD == 0 && aux.EV != nil {
		b.EVUSD = *aux.EV
	}
	return nil
}

// BoardResult returns the outcome of a SwarmBoardOp along with the updated 3-column board snapshot.
type BoardResult struct {
	Action              string        `json:"action"`
	ProjectSlug         string        `json:"project_slug"`
	Task                *SwarmTask    `json:"task,omitempty"`
	Message             *SwarmMessage `json:"message,omitempty"`
	SyncedTasks         int           `json:"synced_tasks,omitempty"`
	NextRecommendedTask *SwarmTask    `json:"next_recommended_task,omitempty"`
	XPAwarded           int           `json:"xp_awarded,omitempty"`
	SessionResume       *RestoreHook  `json:"session_resume,omitempty"`
	Board               SwarmBoard    `json:"board"`
}

// SwarmBoardStatus returns a strictly read-only snapshot of a project's 3-column Kanban board without creating directories or modifying disk.
func (s *Store) SwarmBoardStatus(targetURL, explicitProject string) (SwarmBoard, error) {
	if s == nil {
		return SwarmBoard{}, errors.New("hive store is not configured")
	}
	slug := SlugifyTarget(targetURL, explicitProject)
	s.mu.Lock()
	defer s.mu.Unlock()

	board, err := s.loadBoardReadOnlyLocked(slug)
	if err != nil {
		return SwarmBoard{}, err
	}
	if board == nil {
		return emptySwarmBoard(slug, sanitizeBoardTargetURL(targetURL)), nil
	}
	cp := cloneSwarmBoard(board)
	recomputeBoardStats(&cp)
	return cp, nil
}

// BoardBriefSnapshot returns compact read-only Kanban stats and up to limit unclaimed task labels for ProjectBrief onboarding.
func (s *Store) BoardBriefSnapshot(targetURL, explicitProject string, limit int) (*BoardStats, []string) {
	if s == nil || limit <= 0 {
		return nil, nil
	}
	board, err := s.SwarmBoardStatus(targetURL, explicitProject)
	if err != nil || (len(board.Tasks) == 0 && len(board.Messages) == 0) {
		return nil, nil
	}
	now := time.Now().UTC()
	stats := board.Stats
	candidates := claimableTasksSorted(board.Tasks, "", now)
	out := make([]string, 0, min(limit, len(candidates)))
	for _, t := range candidates {
		if len(out) >= limit {
			break
		}
		out = append(out, fmt.Sprintf("%s [%s/%s]: %s", t.ID, t.Priority, t.Role, t.Title))
	}
	return &stats, out
}

// SwarmBoardOp executes an atomic Kanban taskbar or inter-agent relay operation on a target project.
func (s *Store) SwarmBoardOp(in BoardInput) (BoardResult, error) {
	if s == nil {
		return BoardResult{}, errors.New("hive store is not configured")
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		action = "status"
	}
	slug := SlugifyTarget(in.TargetURL, in.Project)
	if action == "status" {
		board, err := s.SwarmBoardStatus(in.TargetURL, in.Project)
		if err != nil {
			return BoardResult{}, err
		}
		var nextTask *SwarmTask
		if cands := claimableTasksSorted(board.Tasks, normalizeRole(in.Role), time.Now().UTC()); len(cands) > 0 {
			cp := cands[0]
			nextTask = &cp
		}
		return BoardResult{
			Action:              "status",
			ProjectSlug:         board.ProjectSlug,
			NextRecommendedTask: nextTask,
			Board:               board,
		}, nil
	}

	s.mu.Lock()
	board, existedBefore, rollback, err := s.beginBoardTxLocked(slug, in.TargetURL)
	if err != nil {
		s.mu.Unlock()
		return BoardResult{}, err
	}

	now := time.Now().UTC()
	nowUTC := now.Format(time.RFC3339)
	agentID := sanitizeLessonIdentifier(in.AgentID, 64)
	role := normalizeRole(in.Role)

	var (
		res              BoardResult
		activity         *AgentActivityInput
		handoffRecipient *AgentActivityInput
		clearPrevOwnerID string
		clearPrevTaskID  string
		linkedToResolve  string
		linkedResStatus  string
		dirty            bool
	)
	res.Action = action
	res.ProjectSlug = board.ProjectSlug

	switch action {
	case "sync":
		pm, pmErr := s.loadExistingLocked(in.TargetURL, in.Project)
		if pmErr != nil && !errors.Is(pmErr, ErrProjectNotFound) {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, safeStorageErr(ErrBoardStorage, "read", slug+"/memory.json", pmErr)
		}
		if pm != nil {
			added, changed := syncBoardFromProjectLocked(board, pm, nowUTC)
			res.SyncedTasks = added
			dirty = changed || !existedBefore
		}
	case "add":
		title := sanitizeBoardText(in.Title, 180)
		if title == "" {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, errors.New("title is required to add a swarm task")
		}
		desc := sanitizeBoardText(in.Description, maxBoardBodyBytes)
		prio := normalizePriority(in.Priority)
		if role == "" {
			role = RoleForager
		}
		linked := sanitizeLessonIdentifier(in.LinkedItemID, 64)
		task, created := upsertBoardTask(board, SwarmTask{
			Title:        title,
			Description:  desc,
			Column:       "todo",
			Priority:     prio,
			Role:         role,
			LinkedItemID: linked,
			CreatedUTC:   nowUTC,
		})
		res.Task = &task
		dirty = created || !existedBefore
		if agentID != "" && created {
			activity = &AgentActivityInput{
				AgentID:        agentID,
				Role:           role,
				ProjectSlug:    board.ProjectSlug,
				Status:         "working",
				CurrentProject: board.ProjectSlug,
			}
		}
	case "claim":
		if agentID == "" {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, errors.New("agent_id is required to claim a swarm task")
		}
		leaseTTL, leaseErr := resolveLeaseTTL(in.LeaseMinutes)
		if leaseErr != nil {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, leaseErr
		}
		// Auto-sync pending CHAIN-*/LEAD-*/Brainstorm slices when claiming so swarms never stall on an empty board.
		if pm, pmErr := s.loadExistingLocked(in.TargetURL, in.Project); pmErr == nil && pm != nil {
			added, changed := syncBoardFromProjectLocked(board, pm, nowUTC)
			res.SyncedTasks = added
			if changed {
				dirty = true
			}
		}
		leaseUntil := now.Add(leaseTTL).Format(time.RFC3339)

		idx, claimErr := selectTaskForClaim(board.Tasks, strings.TrimSpace(in.TaskID), agentID, role, now)
		if claimErr != nil {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, claimErr
		}
		if idx < 0 {
			// Nothing left to claim.
			if dirty {
				board.UpdatedUTC = nowUTC
				recomputeBoardStats(board)
				if pErr := s.persistBoardLocked(board); pErr != nil {
					rollback()
					s.mu.Unlock()
					return BoardResult{}, pErr
				}
			} else if !existedBefore {
				rollback()
			}
			snap := cloneSwarmBoard(board)
			recomputeBoardStats(&snap)
			res.Board = snap
			s.mu.Unlock()
			return res, nil
		}
		prevOwner := board.Tasks[idx].OwnerAgentID
		alreadyOwned := board.Tasks[idx].Column == "in_progress" && strings.EqualFold(prevOwner, agentID)
		board.Tasks[idx].Column = "in_progress"
		board.Tasks[idx].OwnerAgentID = agentID
		board.Tasks[idx].Blocked = false
		board.Tasks[idx].BlockedReason = ""
		if board.Tasks[idx].ClaimedUTC == "" {
			board.Tasks[idx].ClaimedUTC = nowUTC
		}
		board.Tasks[idx].LeaseUntilUTC = leaseUntil
		claimedCopy := board.Tasks[idx]
		res.Task = &claimedCopy
		dirty = true
		if prevOwner != "" && !strings.EqualFold(prevOwner, agentID) {
			clearPrevOwnerID = prevOwner
			clearPrevTaskID = claimedCopy.ID
		}
		if !alreadyOwned {
			res.XPAwarded = xpTaskClaimed
			activity = &AgentActivityInput{
				AgentID:          agentID,
				Role:             firstNonEmptyRole(role, claimedCopy.Role),
				ProjectSlug:      board.ProjectSlug,
				Status:           "working",
				CurrentProject:   board.ProjectSlug,
				CurrentTaskID:    claimedCopy.ID,
				CurrentTaskTitle: claimedCopy.Title,
				TasksClaimed:     1,
				XPDelta:          xpTaskClaimed,
			}
		}
	case "complete":
		idx := findTaskIndex(board.Tasks, in.TaskID)
		if idx < 0 {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, ErrTaskNotFound
		}
		t := &board.Tasks[idx]
		if ownErr := checkActiveLeaseOwnership(board.Tasks, *t, agentID, role, now); ownErr != nil {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, ownErr
		}
		prevOwner := t.OwnerAgentID
		t.Column = "done"
		t.Blocked = false
		t.BlockedReason = ""
		t.LeaseUntilUTC = ""
		if agentID != "" {
			t.OwnerAgentID = agentID
		}
		resStatus := normalizeTaskResolution(in.Resolution)
		t.Resolution = resStatus
		if in.TokensUsed > 0 {
			t.TokensUsed = addClampedInt(t.TokensUsed, in.TokensUsed)
		}
		if cost := clampPositive(in.CostUSD); cost > 0 {
			t.CostUSD = roundMetric(t.CostUSD + cost)
		}
		if dur := clampPositive(in.DurationSec); dur > 0 {
			t.DurationSec = roundMetric(t.DurationSec + dur)
		} else if t.ClaimedUTC != "" && t.DurationSec == 0 {
			if claimedAt, parseErr := time.Parse(time.RFC3339, t.ClaimedUTC); parseErr == nil {
				elapsed := now.Sub(claimedAt).Seconds()
				if elapsed > 0 && elapsed < 86400 {
					t.DurationSec = roundMetric(elapsed)
				}
			}
		}
		t.CompletedUTC = nowUTC
		doneCopy := *t
		res.Task = &doneCopy
		dirty = true

		if note := sanitizeBoardText(in.Message, maxBoardBodyBytes); note != "" {
			msg := appendBoardMessage(board, SwarmMessage{
				FromAgent:  fallbackAgentName(agentID, doneCopy.OwnerAgentID),
				ToAgent:    "all",
				Role:       firstNonEmptyRole(role, doneCopy.Role),
				TaskID:     doneCopy.ID,
				Kind:       "celebrate",
				Body:       note,
				CreatedUTC: nowUTC,
			})
			res.Message = &msg
		}
		if doneCopy.LinkedItemID != "" && (strings.HasPrefix(strings.ToUpper(doneCopy.LinkedItemID), "CHAIN-") || strings.HasPrefix(strings.ToUpper(doneCopy.LinkedItemID), "LEAD-")) {
			linkedToResolve = doneCopy.LinkedItemID
			if resStatus == "ruled_out" {
				linkedResStatus = "ruled_out"
			} else {
				linkedResStatus = "verified"
			}
		}
		award := xpForCompletedTask(doneCopy.Priority)
		chainsDelta := 0
		if strings.HasPrefix(strings.ToUpper(doneCopy.LinkedItemID), "CHAIN-") && linkedResStatus == "verified" {
			chainsDelta = 1
			award += xpChainVerified
		}
		res.XPAwarded = award
		evDelta := clampPositive(in.EVUSD)
		actor := fallbackAgentName(agentID, doneCopy.OwnerAgentID)
		activity = &AgentActivityInput{
			AgentID:        actor,
			Role:           firstNonEmptyRole(role, doneCopy.Role),
			ProjectSlug:    board.ProjectSlug,
			Status:         "idle",
			CurrentProject: board.ProjectSlug,
			ClearTask:      true,
			TasksCompleted: 1,
			TokensUsed:     clampNonNegInt(in.TokensUsed),
			CostUSD:        clampPositive(in.CostUSD),
			DurationSec:    clampPositive(doneCopy.DurationSec),
			ChainsVerified: chainsDelta,
			EVUSD:          evDelta,
			XPDelta:        award,
		}
		if prevOwner != "" && !strings.EqualFold(prevOwner, actor) {
			clearPrevOwnerID = prevOwner
			clearPrevTaskID = doneCopy.ID
		}
	case "release":
		idx := findTaskIndex(board.Tasks, in.TaskID)
		if idx < 0 {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, ErrTaskNotFound
		}
		t := &board.Tasks[idx]
		if ownErr := checkActiveLeaseOwnership(board.Tasks, *t, agentID, role, now); ownErr != nil {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, ownErr
		}
		prevOwner := t.OwnerAgentID
		t.Column = "todo"
		t.OwnerAgentID = ""
		t.ClaimedUTC = ""
		t.LeaseUntilUTC = ""
		t.Blocked = false
		t.BlockedReason = ""
		cp := *t
		res.Task = &cp
		dirty = true
		if agentID != "" && strings.EqualFold(prevOwner, agentID) {
			activity = &AgentActivityInput{
				AgentID:        agentID,
				Role:           firstNonEmptyRole(role, cp.Role),
				ProjectSlug:    board.ProjectSlug,
				Status:         "idle",
				CurrentProject: board.ProjectSlug,
				ClearTask:      true,
			}
		}
		if prevOwner != "" && !strings.EqualFold(prevOwner, agentID) {
			clearPrevOwnerID = prevOwner
			clearPrevTaskID = cp.ID
		}
	case "block":
		idx := findTaskIndex(board.Tasks, in.TaskID)
		if idx < 0 {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, ErrTaskNotFound
		}
		t := &board.Tasks[idx]
		if ownErr := checkActiveLeaseOwnership(board.Tasks, *t, agentID, role, now); ownErr != nil {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, ownErr
		}
		reason := sanitizeBoardText(in.BlockedReason, maxBoardBodyBytes)
		if reason == "" {
			reason = sanitizeBoardText(in.Message, maxBoardBodyBytes)
		}
		if reason == "" {
			reason = "blocked pending peer assistance"
		}
		t.Blocked = true
		t.BlockedReason = reason
		cp := *t
		res.Task = &cp
		ownsTask := cp.OwnerAgentID != "" && agentID != "" && strings.EqualFold(cp.OwnerAgentID, agentID)
		from := fallbackAgentName(agentID, "swarm-agent")
		msg := appendBoardMessage(board, SwarmMessage{
			FromAgent:  from,
			ToAgent:    "all",
			Role:       firstNonEmptyRole(role, cp.Role),
			TaskID:     cp.ID,
			Kind:       "blocker",
			Body:       reason,
			CreatedUTC: nowUTC,
		})
		res.Message = &msg
		dirty = true
		if agentID != "" {
			act := AgentActivityInput{
				AgentID:        agentID,
				Role:           firstNonEmptyRole(role, cp.Role),
				ProjectSlug:    board.ProjectSlug,
				CurrentProject: board.ProjectSlug,
				MessagesSent:   1,
			}
			if ownsTask {
				act.Status = "blocked"
				act.CurrentTaskID = cp.ID
				act.CurrentTaskTitle = cp.Title
			}
			activity = &act
		}
	case "post", "handoff":
		body := sanitizeBoardText(in.Message, maxBoardBodyBytes)
		if body == "" {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, errors.New("message is required for post or handoff action")
		}
		from := fallbackAgentName(agentID, "swarm-agent")
		to := sanitizeLessonIdentifier(in.ToAgent, 64)
		if to == "" {
			to = "all"
		}
		kind := normalizeMessageKind(in.Kind, action)
		taskID := sanitizeLessonIdentifier(in.TaskID, 32)
		handedTask := false
		handedPrevOwner := ""
		if action == "handoff" && taskID != "" && to != "all" {
			leaseTTL, leaseErr := resolveLeaseTTL(in.LeaseMinutes)
			if leaseErr != nil {
				rollback()
				s.mu.Unlock()
				return BoardResult{}, leaseErr
			}
			idx := findTaskIndex(board.Tasks, taskID)
			if idx < 0 {
				rollback()
				s.mu.Unlock()
				return BoardResult{}, ErrTaskNotFound
			}
			t := &board.Tasks[idx]
			if ownErr := checkActiveLeaseOwnership(board.Tasks, *t, agentID, role, now); ownErr != nil {
				rollback()
				s.mu.Unlock()
				return BoardResult{}, ownErr
			}
			prevOwner := t.OwnerAgentID
			handedPrevOwner = prevOwner
			t.Column = "in_progress"
			t.OwnerAgentID = to
			t.Blocked = false
			t.BlockedReason = ""
			t.ClaimedUTC = nowUTC
			t.LeaseUntilUTC = now.Add(leaseTTL).Format(time.RFC3339)
			cp := *t
			res.Task = &cp
			handedTask = true
			if prevOwner != "" && !strings.EqualFold(prevOwner, from) && !strings.EqualFold(prevOwner, to) {
				clearPrevOwnerID = prevOwner
				clearPrevTaskID = cp.ID
			}
		}
		msg := appendBoardMessage(board, SwarmMessage{
			FromAgent:  from,
			ToAgent:    to,
			Role:       role,
			TaskID:     taskID,
			Kind:       kind,
			Body:       body,
			CreatedUTC: nowUTC,
		})
		res.Message = &msg
		res.XPAwarded = xpSwarmHandoff
		dirty = true
		fromAct := AgentActivityInput{
			AgentID:        from,
			Role:           role,
			ProjectSlug:    board.ProjectSlug,
			Status:         "working",
			CurrentProject: board.ProjectSlug,
			MessagesSent:   1,
			XPDelta:        xpSwarmHandoff,
		}
		if handedTask && res.Task != nil {
			if !strings.EqualFold(from, to) {
				if strings.EqualFold(handedPrevOwner, from) {
					fromAct.Status = "idle"
					fromAct.ClearTask = true
				}
				handoffRecipient = &AgentActivityInput{
					AgentID:          to,
					Role:             res.Task.Role,
					ProjectSlug:      board.ProjectSlug,
					Status:           "working",
					CurrentProject:   board.ProjectSlug,
					CurrentTaskID:    res.Task.ID,
					CurrentTaskTitle: res.Task.Title,
				}
			} else {
				fromAct.CurrentTaskID = res.Task.ID
				fromAct.CurrentTaskTitle = res.Task.Title
			}
		}
		activity = &fromAct
	default:
		rollback()
		s.mu.Unlock()
		return BoardResult{}, fmt.Errorf("unsupported swarm board action %q (use status, sync, add, claim, complete, release, block, post, or handoff)", action)
	}

	if dirty {
		board.UpdatedUTC = nowUTC
		recomputeBoardStats(board)
		if err := s.persistBoardLocked(board); err != nil {
			rollback()
			s.mu.Unlock()
			return BoardResult{}, err
		}
	} else if !existedBefore {
		rollback()
	}

	// Best-effort resolve linked CHAIN-*/LEAD-* in ProjectMemory under the already-held lock.
	if linkedToResolve != "" {
		if pm, pmErr := s.loadExistingLocked(in.TargetURL, in.Project); pmErr == nil && pm != nil {
			backupPM := cloneProjectMemory(pm)
			if resolveItem(pm, linkedToResolve, linkedResStatus) {
				pm.UpdatedUTC = nowUTC
				recomputeStats(pm)
				if err := s.persistLocked(pm); err != nil {
					*pm = backupPM
					s.lastPersistErr = err
				}
			}
		}
	}

	if cands := claimableTasksSorted(board.Tasks, role, now); len(cands) > 0 {
		cp := cands[0]
		res.NextRecommendedTask = &cp
	}
	res.Board = cloneSwarmBoard(board)
	s.mu.Unlock()

	if activity != nil {
		if err := s.RecordAgentActivity(*activity); err != nil {
			res.XPAwarded = 0
		}
	}
	if clearPrevOwnerID != "" {
		s.clearAgentCurrentTask(clearPrevOwnerID, clearPrevTaskID)
	}
	if handoffRecipient != nil {
		_ = s.RecordAgentActivity(*handoffRecipient)
	}
	return res, nil
}

func (s *Store) loadBoardReadOnlyLocked(slug string) (*SwarmBoard, error) {
	if s.boards == nil {
		s.boards = make(map[string]*SwarmBoard)
	}
	if b, ok := s.boards[slug]; ok && b != nil {
		return b, nil
	}
	if s.baseDir == "" {
		return nil, nil
	}
	path := filepath.Join(s.baseDir, slug, "board.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, safeStorageErr(ErrBoardStorage, "read", slug+"/board.json", err)
	}
	var loaded SwarmBoard
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, safeStorageErr(ErrBoardStorage, "corrupt", slug+"/board.json", err)
	}
	loaded = sanitizeLoadedBoard(loaded, slug)
	recomputeBoardStats(&loaded)
	s.cacheBoardLocked(slug, &loaded)
	return &loaded, nil
}

func (s *Store) beginBoardTxLocked(slug, targetURL string) (*SwarmBoard, bool, func(), error) {
	existing, err := s.loadBoardReadOnlyLocked(slug)
	if err != nil {
		return nil, false, nil, err
	}
	if existing != nil {
		snap := cloneSwarmBoard(existing)
		return existing, true, func() { *existing = snap }, nil
	}
	fresh := emptySwarmBoard(slug, sanitizeBoardTargetURL(targetURL))
	ptr := &fresh
	prevOrder := slices.Clone(s.boardOrder)
	var evictedSlug string
	var evictedBoard *SwarmBoard
	if len(s.boardOrder) >= maxCachedBoards {
		evictedSlug = s.boardOrder[0]
		evictedBoard = s.boards[evictedSlug]
	}
	s.cacheBoardLocked(slug, ptr)
	rollback := func() {
		delete(s.boards, slug)
		s.boardOrder = prevOrder
		if evictedSlug != "" && evictedBoard != nil {
			s.boards[evictedSlug] = evictedBoard
		}
	}
	return ptr, false, rollback, nil
}

func (s *Store) cacheBoardLocked(slug string, board *SwarmBoard) {
	if s.boards == nil {
		s.boards = make(map[string]*SwarmBoard)
	}
	if _, exists := s.boards[slug]; !exists {
		for len(s.boardOrder) >= maxCachedBoards {
			oldest := s.boardOrder[0]
			s.boardOrder = s.boardOrder[1:]
			delete(s.boards, oldest)
		}
		s.boardOrder = append(s.boardOrder, slug)
	}
	s.boards[slug] = board
}

func (s *Store) persistBoardLocked(board *SwarmBoard) error {
	if s.baseDir == "" {
		return nil
	}
	projDir := filepath.Join(s.baseDir, board.ProjectSlug)
	dirExisted := false
	if info, statErr := os.Stat(projDir); statErr == nil && info.IsDir() {
		dirExisted = true
	}
	if err := s.ensureProjectDirLocked(projDir); err != nil {
		s.lastPersistErr = err
		return safeStorageErr(ErrBoardStorage, "mkdir", board.ProjectSlug, err)
	}
	raw, err := json.MarshalIndent(board, "", "  ")
	if err != nil {
		if !dirExisted {
			_ = os.Remove(projDir)
		}
		s.lastPersistErr = err
		return safeStorageErr(ErrBoardStorage, "marshal", board.ProjectSlug+"/board.json", err)
	}
	path := filepath.Join(projDir, "board.json")
	if err := writeFileAtomic(path, append(raw, '\n')); err != nil {
		if !dirExisted {
			_ = os.Remove(projDir)
		}
		s.lastPersistErr = err
		return safeStorageErr(ErrBoardStorage, "write", board.ProjectSlug+"/board.json", err)
	}
	return nil
}

func syncBoardFromProjectLocked(board *SwarmBoard, pm *ProjectMemory, nowUTC string) (int, bool) {
	added := 0
	changed := false
	if board.TargetURL == "" && pm.TargetURL != "" {
		board.TargetURL = sanitizeBoardTargetURL(pm.TargetURL)
		changed = true
	}

	// Mark tasks whose linked chain/lead was already resolved via copatel_memory_record as done.
	resolvedMap := make(map[string]string)
	for _, c := range pm.Chains {
		if c.Status != "pending" {
			resolvedMap[strings.ToUpper(c.ID)] = c.Status
		}
	}
	for _, l := range pm.OpenLeads {
		if l.Status != "pending" {
			resolvedMap[strings.ToUpper(l.ID)] = l.Status
		}
	}
	for i := range board.Tasks {
		key := strings.ToUpper(board.Tasks[i].LinkedItemID)
		if st, ok := resolvedMap[key]; ok && board.Tasks[i].Column != "done" {
			board.Tasks[i].Column = "done"
			board.Tasks[i].Resolution = st
			board.Tasks[i].Blocked = false
			board.Tasks[i].BlockedReason = ""
			board.Tasks[i].LeaseUntilUTC = ""
			board.Tasks[i].CompletedUTC = nowUTC
			changed = true
		}
	}

	// Import pending chains as P0 alchemist tasks.
	for _, c := range sortedPendingChains(pm.Chains) {
		_, created := upsertBoardTask(board, SwarmTask{
			Title:        sanitizeBoardText(fmt.Sprintf("Verify %s: %s", c.ID, c.Title), 180),
			Description:  sanitizeBoardText(c.Hypothesis, maxBoardBodyBytes),
			Column:       "todo",
			Priority:     "P0",
			Role:         RoleAlchemist,
			LinkedItemID: sanitizeLessonIdentifier(c.ID, 64),
			CreatedUTC:   nowUTC,
		})
		if created {
			added++
			changed = true
		}
	}
	// Import pending leads as P1 forager tasks.
	for _, l := range sortedPendingLeads(pm.OpenLeads) {
		_, created := upsertBoardTask(board, SwarmTask{
			Title:        sanitizeBoardText(fmt.Sprintf("Explore %s: %s", l.ID, l.SuggestedPath), 180),
			Description:  sanitizeBoardText(l.Rationale, maxBoardBodyBytes),
			Column:       "todo",
			Priority:     "P1",
			Role:         RoleForager,
			LinkedItemID: sanitizeLessonIdentifier(l.ID, 64),
			CreatedUTC:   nowUTC,
		})
		if created {
			added++
			changed = true
		}
	}
	// Import latest converged brainstorm role slices as P1 tasks per caste.
	for i := len(pm.Brainstorms) - 1; i >= 0; i-- {
		if pm.Brainstorms[i].Consensus == nil {
			continue
		}
		barID := pm.Brainstorms[i].ID
		for _, slice := range pm.Brainstorms[i].Consensus.RoleSlices {
			r := normalizeRole(slice.Role)
			if r == "" {
				r = RoleForager
			}
			_, created := upsertBoardTask(board, SwarmTask{
				Title:        sanitizeBoardText(fmt.Sprintf("Consensus [%s]: %s", r, slice.Directive), 180),
				Description:  sanitizeBoardText(pm.Brainstorms[i].Consensus.SharedHypothesis, maxBoardBodyBytes),
				Column:       "todo",
				Priority:     "P1",
				Role:         r,
				LinkedItemID: sanitizeLessonIdentifier(barID+"_"+r, 64),
				CreatedUTC:   nowUTC,
			})
			if created {
				added++
				changed = true
			}
		}
		break
	}
	return added, changed
}

func upsertBoardTask(board *SwarmBoard, candidate SwarmTask) (SwarmTask, bool) {
	for _, existing := range board.Tasks {
		if candidate.LinkedItemID != "" && strings.EqualFold(existing.LinkedItemID, candidate.LinkedItemID) {
			return existing, false
		}
		if existing.Column != "done" && strings.EqualFold(existing.Title, candidate.Title) {
			return existing, false
		}
	}
	if len(board.Tasks) >= maxBoardTasks {
		evictOldestBoardTask(&board.Tasks)
	}
	candidate.ID = nextBoardTaskID(board.Tasks)
	board.Tasks = append(board.Tasks, candidate)
	return candidate, true
}

func appendBoardMessage(board *SwarmBoard, msg SwarmMessage) SwarmMessage {
	if len(board.Messages) >= maxBoardMessages {
		board.Messages = board.Messages[1:]
	}
	msg.ID = nextBoardMessageID(board.Messages)
	board.Messages = append(board.Messages, msg)
	return msg
}

func selectTaskForClaim(tasks []SwarmTask, requestedID, agentID, preferredRole string, now time.Time) (int, error) {
	if requestedID != "" {
		idx := findTaskIndex(tasks, requestedID)
		if idx < 0 {
			return -1, ErrTaskNotFound
		}
		t := tasks[idx]
		if t.Column == "done" {
			return -1, fmt.Errorf("task %s is already completed", t.ID)
		}
		if t.Column == "in_progress" && t.OwnerAgentID != "" && !strings.EqualFold(t.OwnerAgentID, agentID) && !leaseExpired(t.LeaseUntilUTC, now) {
			return -1, &TaskClaimConflictError{
				TaskID:       t.ID,
				OwnerAgentID: t.OwnerAgentID,
				NextTaskID:   nextClaimableTaskID(tasks, t.ID, preferredRole, now),
			}
		}
		return idx, nil
	}

	bestIdx := -1
	bestRank := math.MaxInt
	for i, t := range tasks {
		if !isTaskClaimable(t, now) {
			continue
		}
		rank := priorityRank(t.Priority) * 10
		if preferredRole != "" && !strings.EqualFold(t.Role, preferredRole) {
			rank += 5
		}
		if t.Column == "in_progress" {
			// Reclaiming an expired lease gets slight preference so stalled work finishes.
			rank--
		}
		if bestIdx < 0 || rank < bestRank {
			bestIdx = i
			bestRank = rank
		}
	}
	return bestIdx, nil
}

func isTaskClaimable(t SwarmTask, now time.Time) bool {
	if t.Blocked || t.Column == "done" {
		return false
	}
	if t.Column == "todo" {
		return true
	}
	return t.Column == "in_progress" && (t.OwnerAgentID == "" || leaseExpired(t.LeaseUntilUTC, now))
}

func claimableTasksSorted(tasks []SwarmTask, preferredRole string, now time.Time) []SwarmTask {
	var out []SwarmTask
	for _, t := range tasks {
		if isTaskClaimable(t, now) {
			out = append(out, t)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri := priorityRank(out[i].Priority) * 10
		rj := priorityRank(out[j].Priority) * 10
		if preferredRole != "" {
			if !strings.EqualFold(out[i].Role, preferredRole) {
				ri += 5
			}
			if !strings.EqualFold(out[j].Role, preferredRole) {
				rj += 5
			}
		}
		if ri != rj {
			return ri < rj
		}
		return out[i].CreatedUTC < out[j].CreatedUTC
	})
	return out
}

func nextClaimableTaskID(tasks []SwarmTask, excludeID, preferredRole string, now time.Time) string {
	for _, t := range claimableTasksSorted(tasks, preferredRole, now) {
		if !strings.EqualFold(t.ID, excludeID) {
			return t.ID
		}
	}
	return ""
}

func leaseExpired(leaseUntilUTC string, now time.Time) bool {
	if strings.TrimSpace(leaseUntilUTC) == "" {
		return false
	}
	ts, err := time.Parse(time.RFC3339, leaseUntilUTC)
	if err != nil {
		return false
	}
	return !now.Before(ts)
}

func findTaskIndex(tasks []SwarmTask, taskID string) int {
	clean := strings.TrimSpace(taskID)
	if clean == "" {
		return -1
	}
	for i := range tasks {
		if strings.EqualFold(tasks[i].ID, clean) {
			return i
		}
	}
	return -1
}

func evictOldestBoardTask(tasks *[]SwarmTask) {
	if len(*tasks) == 0 {
		return
	}
	evictIdx := 0
	for i := range *tasks {
		if (*tasks)[i].Column == "done" {
			evictIdx = i
			break
		}
	}
	*tasks = append((*tasks)[:evictIdx], (*tasks)[evictIdx+1:]...)
}

func nextBoardTaskID(tasks []SwarmTask) string {
	maxNum := 0
	for _, t := range tasks {
		maxNum = max(maxNum, parseIDNumber(t.ID, "TASK-"))
	}
	return fmt.Sprintf("TASK-%03d", maxNum+1)
}

func nextBoardMessageID(msgs []SwarmMessage) string {
	maxNum := 0
	for _, m := range msgs {
		maxNum = max(maxNum, parseIDNumber(m.ID, "MSG-"))
	}
	return fmt.Sprintf("MSG-%03d", maxNum+1)
}

func recomputeBoardStats(board *SwarmBoard) {
	var st BoardStats
	for _, t := range board.Tasks {
		switch t.Column {
		case "in_progress":
			st.InProgressCount++
		case "done":
			st.DoneCount++
		default:
			st.TodoCount++
		}
		if t.Blocked {
			st.BlockedCount++
		}
		st.TotalTokens = addClampedInt(st.TotalTokens, t.TokensUsed)
		st.TotalCostUSD += clampPositive(t.CostUSD)
		st.TotalDuration += clampPositive(t.DurationSec)
	}
	st.MessageCount = len(board.Messages)
	st.TotalCostUSD = roundMetric(st.TotalCostUSD)
	st.TotalDuration = roundMetric(st.TotalDuration)
	board.Stats = st
}

func emptySwarmBoard(slug, targetURL string) SwarmBoard {
	return SwarmBoard{
		ProjectSlug: slug,
		TargetURL:   targetURL,
		Tasks:       []SwarmTask{},
		Messages:    []SwarmMessage{},
		UpdatedUTC:  time.Now().UTC().Format(time.RFC3339),
	}
}

func cloneSwarmBoard(src *SwarmBoard) SwarmBoard {
	cp := *src
	cp.Tasks = make([]SwarmTask, len(src.Tasks))
	copy(cp.Tasks, src.Tasks)
	cp.Messages = make([]SwarmMessage, len(src.Messages))
	copy(cp.Messages, src.Messages)
	return cp
}

func sanitizeLoadedBoard(b SwarmBoard, slug string) SwarmBoard {
	b.ProjectSlug = slug
	b.TargetURL = sanitizeBoardTargetURL(b.TargetURL)
	b.UpdatedUTC = sanitizeRFC3339(b.UpdatedUTC)
	tasks := make([]SwarmTask, 0, len(b.Tasks))
	for _, t := range b.Tasks {
		t.ID = sanitizeLessonIdentifier(t.ID, 32)
		if t.ID == "" {
			continue
		}
		t.Title = sanitizeBoardText(t.Title, 180)
		t.Description = sanitizeBoardText(t.Description, maxBoardBodyBytes)
		t.Column = normalizeBoardColumn(t.Column)
		t.Priority = normalizePriority(t.Priority)
		t.Role = firstNonEmptyRole(normalizeRole(t.Role), RoleForager)
		t.OwnerAgentID = sanitizeLessonIdentifier(t.OwnerAgentID, 64)
		t.LinkedItemID = sanitizeLessonIdentifier(t.LinkedItemID, 64)
		t.BlockedReason = sanitizeBoardText(t.BlockedReason, maxBoardBodyBytes)
		t.Resolution = sanitizeLessonIdentifier(t.Resolution, 32)
		t.TokensUsed = clampNonNegInt(t.TokensUsed)
		t.CostUSD = roundMetric(clampPositive(t.CostUSD))
		t.DurationSec = roundMetric(clampPositive(t.DurationSec))
		t.CreatedUTC = sanitizeRFC3339(t.CreatedUTC)
		t.ClaimedUTC = sanitizeRFC3339(t.ClaimedUTC)
		t.LeaseUntilUTC = sanitizeRFC3339(t.LeaseUntilUTC)
		t.CompletedUTC = sanitizeRFC3339(t.CompletedUTC)
		if t.Column == "done" {
			t.Blocked = false
			t.BlockedReason = ""
			t.LeaseUntilUTC = ""
		}
		tasks = append(tasks, t)
	}
	if len(tasks) > maxBoardTasks {
		tasks = tasks[len(tasks)-maxBoardTasks:]
	}
	msgs := make([]SwarmMessage, 0, len(b.Messages))
	for _, m := range b.Messages {
		m.ID = sanitizeLessonIdentifier(m.ID, 32)
		if m.ID == "" {
			continue
		}
		m.FromAgent = sanitizeLessonIdentifier(m.FromAgent, 64)
		m.ToAgent = sanitizeLessonIdentifier(m.ToAgent, 64)
		m.Role = normalizeRole(m.Role)
		m.TaskID = sanitizeLessonIdentifier(m.TaskID, 32)
		m.Kind = normalizeMessageKind(m.Kind, "post")
		m.Body = sanitizeBoardText(m.Body, maxBoardBodyBytes)
		m.CreatedUTC = sanitizeRFC3339(m.CreatedUTC)
		msgs = append(msgs, m)
	}
	if len(msgs) > maxBoardMessages {
		msgs = msgs[len(msgs)-maxBoardMessages:]
	}
	b.Tasks = tasks
	b.Messages = msgs
	return b
}

func checkActiveLeaseOwnership(tasks []SwarmTask, t SwarmTask, agentID, role string, now time.Time) error {
	if t.Column == "done" {
		return fmt.Errorf("task %s is already completed", t.ID)
	}
	if t.Column == "in_progress" && t.OwnerAgentID != "" && !leaseExpired(t.LeaseUntilUTC, now) && (agentID == "" || !strings.EqualFold(t.OwnerAgentID, agentID)) {
		return &TaskClaimConflictError{
			TaskID:       t.ID,
			OwnerAgentID: t.OwnerAgentID,
			NextTaskID:   nextClaimableTaskID(tasks, t.ID, role, now),
		}
	}
	return nil
}

func resolveLeaseTTL(leaseMinutes int) (time.Duration, error) {
	if leaseMinutes < 0 {
		return 0, errors.New("lease_minutes must be non-negative")
	}
	if leaseMinutes == 0 {
		return defaultTaskLeaseTTL, nil
	}
	if leaseMinutes > maxTaskLeaseMinutes {
		leaseMinutes = maxTaskLeaseMinutes
	}
	return time.Duration(leaseMinutes) * time.Minute, nil
}

func sanitizeRFC3339(raw string) string {
	clean := strings.TrimSpace(raw)
	if clean == "" || len(clean) > 48 {
		return ""
	}
	ts, err := time.Parse(time.RFC3339, clean)
	if err != nil {
		return ""
	}
	return ts.UTC().Format(time.RFC3339)
}

func sanitizeBoardTargetURL(raw string) string {
	clean := sanitizeSingleLine(raw, 512)
	if clean == "" {
		return ""
	}
	candidate := clean
	hasScheme := strings.Contains(candidate, "://")
	if !hasScheme && !strings.ContainsAny(candidate, " \t") {
		candidate = "https://" + candidate
	}
	if u, err := url.Parse(candidate); err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
		u.User = nil
		u.RawQuery = ""
		u.Fragment = ""
		if !hasScheme {
			return sanitizeSingleLine(strings.TrimPrefix(u.String(), "https://"), 512)
		}
		return sanitizeSingleLine(u.String(), 512)
	}
	return sanitizeLessonText(clean, 512)
}

func normalizeBoardColumn(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "in_progress", "in-progress", "doing", "active":
		return "in_progress"
	case "done", "completed", "closed":
		return "done"
	default:
		return "todo"
	}
}

func normalizePriority(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "P0", "CRITICAL", "CRIT", "URGENT":
		return "P0"
	case "P1", "HIGH":
		return "P1"
	case "P3", "LOW":
		return "P3"
	default:
		return "P2"
	}
}

func priorityRank(p string) int {
	switch p {
	case "P0":
		return 0
	case "P1":
		return 1
	case "P2":
		return 2
	default:
		return 3
	}
}

func firstNonEmptyRole(vals ...string) string {
	for _, v := range vals {
		if r := normalizeRole(v); r != "" {
			return r
		}
	}
	return RoleForager
}

func normalizeTaskResolution(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "verified", "confirmed", "accepted":
		return "verified"
	case "ruled_out", "false_positive", "dismissed":
		return "ruled_out"
	default:
		return "completed"
	}
}

func normalizeMessageKind(explicit, action string) string {
	switch strings.ToLower(strings.TrimSpace(explicit)) {
	case "note", "handoff", "blocker", "alert", "celebrate":
		return strings.ToLower(strings.TrimSpace(explicit))
	}
	if action == "handoff" {
		return "handoff"
	}
	return "note"
}

func fallbackAgentName(vals ...string) string {
	for _, v := range vals {
		if clean := sanitizeLessonIdentifier(v, 64); clean != "" {
			return clean
		}
	}
	return "swarm-agent"
}

func clampPositive(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	if v > maxMetricFloat {
		return maxMetricFloat
	}
	return v
}

func roundMetric(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v > maxMetricFloat {
		v = maxMetricFloat
	} else if v < -maxMetricFloat {
		v = -maxMetricFloat
	}
	scaled := math.Round(v * 1000)
	if math.IsInf(scaled, 0) || math.IsNaN(scaled) {
		return 0
	}
	return scaled / 1000
}

func clampNonNegInt(v int) int {
	if v <= 0 {
		return 0
	}
	if v > maxCounterInt {
		return maxCounterInt
	}
	return v
}

func addClampedInt(cur, delta int) int {
	c := clampNonNegInt(cur)
	d := clampNonNegInt(delta)
	if d > maxCounterInt-c {
		return maxCounterInt
	}
	return c + d
}

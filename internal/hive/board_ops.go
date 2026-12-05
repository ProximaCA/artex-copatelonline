package hive

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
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

// ErrStaleFenceEpoch indicates a task mutation carried an outdated fencing token after a lease claim, reclaim, or handoff.
var ErrStaleFenceEpoch = errors.New("stale swarm task fence epoch")

// BoardInput parameterizes operations on a project's shared 3-column Kanban taskbar and relay feed.
type BoardInput struct {
	Project       string          `json:"project"`
	TargetURL     string          `json:"target_url"`
	SessionID     string          `json:"session_id,omitempty"`
	Action        string          `json:"action"` // status | sync | add | claim | reclaim | resume | checkpoint | heartbeat | update | complete | release | block | post | handoff
	TaskID        string          `json:"task_id,omitempty"`
	Title         string          `json:"title,omitempty"`
	Description   string          `json:"description,omitempty"`
	Priority      string          `json:"priority,omitempty"`
	Role          string          `json:"role,omitempty"`
	AgentID       string          `json:"agent_id,omitempty"`
	ToAgent       string          `json:"to_agent,omitempty"`
	LinkedItemID  string          `json:"linked_item_id,omitempty"`
	Message       string          `json:"message,omitempty"`
	Kind          string          `json:"kind,omitempty"`
	BlockedReason string          `json:"blocked_reason,omitempty"`
	Resolution    string          `json:"resolution,omitempty"`
	TokensUsed    int             `json:"tokens_used,omitempty"`
	CostUSD       float64         `json:"cost_usd,omitempty"`
	DurationSec   float64         `json:"duration_sec,omitempty"`
	EVUSD         float64         `json:"ev_usd,omitempty"`
	LeaseMinutes  int             `json:"lease_minutes,omitempty"`
	StrictRole    bool            `json:"strict_role,omitempty"`
	FenceEpoch    uint64          `json:"fence_epoch,omitempty"`
	RestoreToken  string          `json:"restore_token,omitempty"`
	ExplorationID string          `json:"exploration_id,omitempty"`
	ResumeBody    *TaskResumeBody `json:"resume_body,omitempty"`
}

// UnmarshalJSON decodes BoardInput while accepting common agent field aliases (project_id, target/url, id, task, agent, body/note, tokens, cost, duration).
func (b *BoardInput) UnmarshalJSON(data []byte) error {
	type alias BoardInput
	aux := struct {
		*alias
		ProjectID    string          `json:"project_id"`
		Target       string          `json:"target"`
		URL          string          `json:"url"`
		ID           string          `json:"id"`
		Task         string          `json:"task"`
		Agent        string          `json:"agent"`
		FromAgent    string          `json:"from_agent"`
		Body         string          `json:"body"`
		Note         string          `json:"note"`
		Reason       string          `json:"reason"`
		SourceID     string          `json:"source_id"`
		Tokens       int             `json:"tokens"`
		Cost         *float64        `json:"cost"`
		Duration     *float64        `json:"duration"`
		EV           *float64        `json:"ev"`
		Epoch        uint64          `json:"epoch"`
		FencingToken uint64          `json:"fencing_token"`
		Checkpoint   *TaskResumeBody `json:"checkpoint"`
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
	if b.FenceEpoch == 0 {
		if aux.Epoch > 0 {
			b.FenceEpoch = aux.Epoch
		} else if aux.FencingToken > 0 {
			b.FenceEpoch = aux.FencingToken
		}
	}
	if b.ResumeBody == nil && aux.Checkpoint != nil {
		b.ResumeBody = aux.Checkpoint
	}
	return nil
}

// BoardResult returns the outcome of a SwarmBoardOp along with the updated 3-column board snapshot.
type BoardResult struct {
	Action              string        `json:"action"`
	ProjectSlug         string        `json:"project_slug"`
	Task                *SwarmTask    `json:"task,omitempty"`
	ClaimStatus         string        `json:"claim_status,omitempty"`
	Message             *SwarmMessage `json:"message,omitempty"`
	SyncedTasks         int           `json:"synced_tasks,omitempty"`
	NextRecommendedTask *SwarmTask    `json:"next_recommended_task,omitempty"`
	XPAwarded           int           `json:"xp_awarded,omitempty"`
	SessionResume       *RestoreHook  `json:"session_resume,omitempty"`
	Board               SwarmBoard    `json:"board"`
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
		if best, ok := bestClaimableTask(board.Tasks, normalizeRole(in.Role), in.StrictRole, time.Now().UTC()); ok {
			nextTask = &best
		}
		return BoardResult{
			Action:              "status",
			ProjectSlug:         board.ProjectSlug,
			NextRecommendedTask: nextTask,
			Board:               board,
		}, nil
	}

	var (
		syncPM    *ProjectMemory
		syncPMErr error
	)
	if action == "sync" || action == "claim" || action == "reclaim" || action == "resume" {
		s.mu.Lock()
		if pm, err := s.loadExistingLocked(in.TargetURL, in.Project); err == nil && pm != nil {
			cp := cloneProjectMemory(pm)
			syncPM = &cp
		} else if err != nil && !errors.Is(err, ErrProjectNotFound) {
			syncPMErr = err
		}
		s.mu.Unlock()
	}

	allowTakeover := false
	if (action == "reclaim" || action == "resume") && strings.TrimSpace(in.RestoreToken) != "" {
		allowTakeover = s.VerifyRestoreToken(slug, in.ExplorationID, in.RestoreToken)
	}

	s.boardMu.Lock()
	board, existedBefore, rollback, err := s.beginBoardTxLocked(slug, in.TargetURL, syncPM != nil)
	if err != nil {
		s.boardMu.Unlock()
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
		walDelta         *walBoardDelta
		walHandle        *walCommitHandle
	)
	res.Action = action
	res.ProjectSlug = board.ProjectSlug

	switch action {
	case "sync":
		if syncPMErr != nil {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, safeStorageErr(ErrBoardStorage, "read", slug+"/memory.json", syncPMErr)
		}
		if syncPM != nil {
			added, changed := syncBoardFromProjectLocked(board, syncPM, nowUTC)
			res.SyncedTasks = added
			dirty = changed || !existedBefore
		}
	case "add":
		title := sanitizeBoardText(in.Title, 180)
		if title == "" {
			rollback()
			s.boardMu.Unlock()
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
			ResumeBody:   sanitizeTaskResumeBody(in.ResumeBody),
		})
		taskCopy := cloneSwarmTask(task)
		res.Task = &taskCopy
		dirty = created || !existedBefore
		if dirty && existedBefore {
			tDelta := cloneSwarmTask(task)
			walDelta = &walBoardDelta{TargetURL: board.TargetURL, UpdatedUTC: nowUTC, UpsertTask: &tDelta}
		}
		if agentID != "" && created {
			activity = &AgentActivityInput{
				AgentID:        agentID,
				Role:           role,
				ProjectSlug:    board.ProjectSlug,
				Status:         "working",
				CurrentProject: board.ProjectSlug,
			}
		}
	case "claim", "reclaim", "resume":
		if agentID == "" {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, errors.New("agent_id is required to claim a swarm task")
		}
		if in.StrictRole && role == "" && strings.TrimSpace(in.TaskID) == "" {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, errors.New("valid role is required when strict_role is true")
		}
		leaseTTL, leaseErr := resolveLeaseTTL(in.LeaseMinutes)
		if leaseErr != nil {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, leaseErr
		}
		if syncPM != nil {
			added, changed := syncBoardFromProjectLocked(board, syncPM, nowUTC)
			res.SyncedTasks = added
			if changed {
				dirty = true
			}
		}
		leaseUntil := now.Add(leaseTTL).Format(time.RFC3339)

		idx, claimErr := selectTaskForClaim(board.Tasks, strings.TrimSpace(in.TaskID), agentID, role, in.StrictRole, now, allowTakeover)
		if claimErr != nil {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, claimErr
		}
		if idx < 0 {
			res.ClaimStatus = "no_claimable_tasks"
			if dirty {
				board.UpdatedUTC = nowUTC
				recomputeBoardStats(board)
				walHandle = s.enqueueBoardCommitLocked(slug, action, board, nil)
			} else if !existedBefore {
				rollback()
			}
			snap := cloneSwarmBoard(board)
			recomputeBoardStats(&snap)
			res.Board = snap
			s.boardMu.Unlock()
			if walHandle != nil {
				if pErr := s.waitBoardWAL(slug, walHandle); pErr != nil {
					return BoardResult{}, pErr
				}
			}
			return res, nil
		}
		res.ClaimStatus = "claimed"
		t := &board.Tasks[idx]
		prevOwner := t.OwnerAgentID
		wasExpiredReclaim := t.Column == "in_progress" && prevOwner != "" && !strings.EqualFold(prevOwner, agentID) && leaseExpired(t.LeaseUntilUTC, now)
		alreadyOwned := t.Column == "in_progress" && strings.EqualFold(prevOwner, agentID)
		t.Column = "in_progress"
		t.OwnerAgentID = agentID
		t.Blocked = false
		t.BlockedReason = ""
		if t.ClaimedUTC == "" {
			t.ClaimedUTC = nowUTC
		}
		t.LeaseUntilUTC = leaseUntil
		t.FenceEpoch++
		if wasExpiredReclaim || ((action == "reclaim" || action == "resume") && prevOwner != "" && !strings.EqualFold(prevOwner, agentID)) {
			if t.ResumeBody == nil {
				t.ResumeBody = &TaskResumeBody{}
			}
			if wasExpiredReclaim {
				t.ResumeBody.TimeoutCount++
			}
			t.ResumeBody.ResumedFromAgent = prevOwner
			t.ResumeBody.UpdatedAt = nowUTC
		}
		if in.ResumeBody != nil {
			t.ResumeBody = mergeTaskResumeBody(t.ResumeBody, in.ResumeBody, nowUTC)
		}
		claimedCopy := cloneSwarmTask(*t)
		res.Task = &claimedCopy
		if !dirty && res.SyncedTasks == 0 && existedBefore {
			tDelta := cloneSwarmTask(*t)
			walDelta = &walBoardDelta{TargetURL: board.TargetURL, UpdatedUTC: nowUTC, UpsertTask: &tDelta}
		}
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
	case "checkpoint", "heartbeat", "update":
		idx := findTaskIndex(board.Tasks, in.TaskID)
		if idx < 0 {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, ErrTaskNotFound
		}
		t := &board.Tasks[idx]
		if fErr := checkFenceEpoch(*t, in.FenceEpoch); fErr != nil {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, fErr
		}
		if action == "heartbeat" && t.Column != "in_progress" {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, fmt.Errorf("%w: task %s is not actively claimed", ErrStaleFenceEpoch, t.ID)
		}
		if ownErr := checkActiveLeaseOwnership(board.Tasks, *t, agentID, role, now); ownErr != nil {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, ownErr
		}
		leaseTTL, leaseErr := resolveLeaseTTL(in.LeaseMinutes)
		if leaseErr != nil {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, leaseErr
		}
		t.LeaseUntilUTC = now.Add(leaseTTL).Format(time.RFC3339)
		if desc := sanitizeBoardText(in.Description, maxBoardBodyBytes); desc != "" {
			t.Description = desc
		}
		if in.ResumeBody != nil {
			t.ResumeBody = mergeTaskResumeBody(t.ResumeBody, in.ResumeBody, nowUTC)
		}
		if in.TokensUsed > 0 {
			t.TokensUsed = addClampedInt(t.TokensUsed, in.TokensUsed)
		}
		if cost := clampPositive(in.CostUSD); cost > 0 {
			t.CostUSD = roundMetric(t.CostUSD + cost)
		}
		if dur := clampPositive(in.DurationSec); dur > 0 {
			t.DurationSec = roundMetric(t.DurationSec + dur)
		}
		cp := cloneSwarmTask(*t)
		res.Task = &cp
		if existedBefore {
			tDelta := cloneSwarmTask(*t)
			walDelta = &walBoardDelta{TargetURL: board.TargetURL, UpdatedUTC: nowUTC, UpsertTask: &tDelta}
		}
		dirty = true
	case "complete":
		idx := findTaskIndex(board.Tasks, in.TaskID)
		if idx < 0 {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, ErrTaskNotFound
		}
		t := &board.Tasks[idx]
		if fErr := checkFenceEpoch(*t, in.FenceEpoch); fErr != nil {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, fErr
		}
		if ownErr := checkActiveLeaseOwnership(board.Tasks, *t, agentID, role, now); ownErr != nil {
			rollback()
			s.boardMu.Unlock()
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
		if in.ResumeBody != nil {
			t.ResumeBody = mergeTaskResumeBody(t.ResumeBody, in.ResumeBody, nowUTC)
		}
		t.CompletedUTC = nowUTC
		doneCopy := cloneSwarmTask(*t)
		res.Task = &doneCopy
		dirty = true

		var msgCopy *SwarmMessage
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
			m := msg
			msgCopy = &m
		}
		if existedBefore {
			tDelta := cloneSwarmTask(*t)
			walDelta = &walBoardDelta{TargetURL: board.TargetURL, UpdatedUTC: nowUTC, UpsertTask: &tDelta, AppendMsg: msgCopy}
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
			s.boardMu.Unlock()
			return BoardResult{}, ErrTaskNotFound
		}
		t := &board.Tasks[idx]
		if fErr := checkFenceEpoch(*t, in.FenceEpoch); fErr != nil {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, fErr
		}
		if ownErr := checkActiveLeaseOwnership(board.Tasks, *t, agentID, role, now); ownErr != nil {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, ownErr
		}
		prevOwner := t.OwnerAgentID
		t.Column = "todo"
		t.OwnerAgentID = ""
		t.ClaimedUTC = ""
		t.LeaseUntilUTC = ""
		t.Blocked = false
		t.BlockedReason = ""
		if in.ResumeBody != nil {
			t.ResumeBody = mergeTaskResumeBody(t.ResumeBody, in.ResumeBody, nowUTC)
		}
		t.FenceEpoch++
		cp := cloneSwarmTask(*t)
		res.Task = &cp
		if existedBefore {
			tDelta := cloneSwarmTask(*t)
			walDelta = &walBoardDelta{TargetURL: board.TargetURL, UpdatedUTC: nowUTC, UpsertTask: &tDelta}
		}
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
			s.boardMu.Unlock()
			return BoardResult{}, ErrTaskNotFound
		}
		t := &board.Tasks[idx]
		if fErr := checkFenceEpoch(*t, in.FenceEpoch); fErr != nil {
			rollback()
			s.boardMu.Unlock()
			return BoardResult{}, fErr
		}
		if ownErr := checkActiveLeaseOwnership(board.Tasks, *t, agentID, role, now); ownErr != nil {
			rollback()
			s.boardMu.Unlock()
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
		if in.ResumeBody != nil {
			t.ResumeBody = mergeTaskResumeBody(t.ResumeBody, in.ResumeBody, nowUTC)
		}
		cp := cloneSwarmTask(*t)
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
		if existedBefore {
			tDelta, mDelta := cloneSwarmTask(*t), msg
			walDelta = &walBoardDelta{TargetURL: board.TargetURL, UpdatedUTC: nowUTC, UpsertTask: &tDelta, AppendMsg: &mDelta}
		}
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
			s.boardMu.Unlock()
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
				s.boardMu.Unlock()
				return BoardResult{}, leaseErr
			}
			idx := findTaskIndex(board.Tasks, taskID)
			if idx < 0 {
				rollback()
				s.boardMu.Unlock()
				return BoardResult{}, ErrTaskNotFound
			}
			t := &board.Tasks[idx]
			if fErr := checkFenceEpoch(*t, in.FenceEpoch); fErr != nil {
				rollback()
				s.boardMu.Unlock()
				return BoardResult{}, fErr
			}
			if ownErr := checkActiveLeaseOwnership(board.Tasks, *t, agentID, role, now); ownErr != nil {
				rollback()
				s.boardMu.Unlock()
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
			t.FenceEpoch++
			if in.ResumeBody != nil {
				t.ResumeBody = mergeTaskResumeBody(t.ResumeBody, in.ResumeBody, nowUTC)
			}
			if t.ResumeBody != nil && prevOwner != "" && !strings.EqualFold(prevOwner, to) {
				t.ResumeBody.ResumedFromAgent = prevOwner
				t.ResumeBody.UpdatedAt = nowUTC
			}
			cp := cloneSwarmTask(*t)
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
		if existedBefore {
			mDelta := msg
			walDelta = &walBoardDelta{TargetURL: board.TargetURL, UpdatedUTC: nowUTC, AppendMsg: &mDelta}
			if handedTask && res.Task != nil {
				tDelta := cloneSwarmTask(*res.Task)
				walDelta.UpsertTask = &tDelta
			}
		}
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
		s.boardMu.Unlock()
		return BoardResult{}, fmt.Errorf("unsupported swarm board action %q (use status, sync, add, claim, reclaim, resume, checkpoint, heartbeat, update, complete, release, block, post, or handoff)", action)
	}

	if dirty {
		board.UpdatedUTC = nowUTC
		recomputeBoardStats(board)
		walHandle = s.enqueueBoardCommitLocked(slug, action, board, walDelta)
	} else if !existedBefore {
		rollback()
	}

	if best, ok := bestClaimableTask(board.Tasks, role, in.StrictRole, now); ok {
		res.NextRecommendedTask = &best
	}
	res.Board = cloneSwarmBoard(board)
	s.boardMu.Unlock()

	if walHandle != nil {
		if err := s.waitBoardWAL(slug, walHandle); err != nil {
			return BoardResult{}, err
		}
	}

	// Best-effort resolve linked CHAIN-*/LEAD-* in ProjectMemory under s.mu (strictly outside s.boardMu).
	if linkedToResolve != "" {
		s.mu.Lock()
		if pm, pmErr := s.loadExistingLocked(in.TargetURL, in.Project); pmErr == nil && pm != nil {
			backupPM := cloneProjectMemory(pm)
			if resolveItem(pm, linkedToResolve, linkedResStatus) {
				pm.UpdatedUTC = nowUTC
				s.syncProjectHypergraphLocked(pm, nowUTC)
				recomputeStats(pm)
				if err := s.persistLocked(pm); err != nil {
					*pm = backupPM
					s.lastPersistErr = err
				}
			}
		}
		s.mu.Unlock()
	}

	var fleetActs []AgentActivityInput
	if activity != nil {
		fleetActs = append(fleetActs, *activity)
	}
	if handoffRecipient != nil {
		fleetActs = append(fleetActs, *handoffRecipient)
	}
	if (len(fleetActs) > 0 || clearPrevOwnerID != "") && s.fleetMgr != nil {
		if err := s.fleetMgr.RecordBoardUpdates(fleetActs, clearPrevOwnerID, clearPrevTaskID, s.lessonsMgr.Count()); err != nil {
			res.XPAwarded = 0
		}
	}
	return res, nil
}

package hive

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

// SwarmBoardStatus returns a strictly read-only snapshot of a project's 3-column Kanban board without creating directories or modifying disk.
func (s *Store) SwarmBoardStatus(targetURL, explicitProject string) (SwarmBoard, error) {
	if s == nil {
		return SwarmBoard{}, errors.New("hive store is not configured")
	}
	slug := SlugifyTarget(targetURL, explicitProject)
	s.boardMu.Lock()
	defer s.boardMu.Unlock()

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
	base, err := loadBoardFileReadOnly(s.baseDir, slug)
	if err != nil {
		return nil, err
	}
	recovered, maxSeq, _, walErr := replayBoardWALReadOnly(s.baseDir, slug, base)
	if walErr != nil {
		return nil, walErr
	}
	if recovered == nil {
		return nil, nil
	}
	sanitized := sanitizeLoadedBoard(*recovered, slug)
	recomputeBoardStats(&sanitized)
	s.cacheBoardLocked(slug, &sanitized)
	if maxSeq > 0 {
		if s.boardSeqs == nil {
			s.boardSeqs = make(map[string]uint64)
		}
		if maxSeq > s.boardSeqs[slug] {
			s.boardSeqs[slug] = maxSeq
		}
	}
	return &sanitized, nil
}

func (s *Store) loadBoardSnapshotReadOnly(slug string) (*SwarmBoard, error) {
	s.boardMu.Lock()
	defer s.boardMu.Unlock()
	b, err := s.loadBoardReadOnlyLocked(slug)
	if err != nil || b == nil {
		return nil, err
	}
	cp := cloneSwarmBoard(b)
	recomputeBoardStats(&cp)
	return &cp, nil
}

func (s *Store) boardSlugsReadOnly() []string {
	s.boardMu.Lock()
	defer s.boardMu.Unlock()
	out := make([]string, 0, len(s.boards))
	for slug := range s.boards {
		out = append(out, slug)
	}
	return out
}

func (s *Store) enqueueBoardCommitLocked(slug, op string, board *SwarmBoard, delta *walBoardDelta) *walCommitHandle {
	if s.boardSeqs == nil {
		s.boardSeqs = make(map[string]uint64)
	}
	s.boardSeqs[slug]++
	seq := s.boardSeqs[slug]
	board.LastWALSeq = seq
	if s.baseDir == "" || s.boardWAL == nil {
		return nil
	}
	var snap *SwarmBoard
	if delta == nil || !s.boardWAL.hasSnapshotHint(slug) {
		cp := cloneSwarmBoard(board)
		snap = &cp
	}
	return s.boardWAL.enqueue(slug, seq, op, delta, snap)
}

func (s *Store) invalidateBoardCacheLocked(slug string) {
	delete(s.boards, slug)
	for i, existing := range s.boardOrder {
		if existing == slug {
			s.boardOrder = append(s.boardOrder[:i], s.boardOrder[i+1:]...)
			break
		}
	}
}

func (s *Store) waitBoardWAL(slug string, h *walCommitHandle) error {
	if h == nil {
		return nil
	}
	if err := s.boardWAL.wait(h); err != nil {
		s.boardMu.Lock()
		s.invalidateBoardCacheLocked(slug)
		s.boardMu.Unlock()
		s.mu.Lock()
		s.lastPersistErr = err
		s.mu.Unlock()
		return err
	}
	return nil
}

func (s *Store) beginBoardTxLocked(slug, targetURL string, needBackup bool) (*SwarmBoard, bool, func(), error) {
	existing, err := s.loadBoardReadOnlyLocked(slug)
	if err != nil {
		return nil, false, nil, err
	}
	if existing != nil {
		if !needBackup {
			return existing, true, func() {}, nil
		}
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

func selectTaskForClaim(tasks []SwarmTask, requestedID, agentID, preferredRole string, strictRole bool, now time.Time, allowTakeover bool) (int, error) {
	if requestedID != "" {
		idx := findTaskIndex(tasks, requestedID)
		if idx < 0 {
			return -1, ErrTaskNotFound
		}
		t := tasks[idx]
		if t.Column == "done" {
			return -1, fmt.Errorf("task %s is already completed", t.ID)
		}
		if t.Column == "in_progress" && t.OwnerAgentID != "" && !strings.EqualFold(t.OwnerAgentID, agentID) && !leaseExpired(t.LeaseUntilUTC, now) && !allowTakeover {
			return -1, &TaskClaimConflictError{
				TaskID:       t.ID,
				OwnerAgentID: t.OwnerAgentID,
				NextTaskID:   nextClaimableTaskID(tasks, t.ID, preferredRole, strictRole, now),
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
		if strictRole && preferredRole != "" && !strings.EqualFold(t.Role, preferredRole) {
			continue
		}
		rank := priorityRank(t.Priority) * 10
		if preferredRole != "" && !strings.EqualFold(t.Role, preferredRole) {
			rank += 50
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

func bestClaimableTask(tasks []SwarmTask, preferredRole string, strictRole bool, now time.Time) (SwarmTask, bool) {
	idx, err := selectTaskForClaim(tasks, "", "", preferredRole, strictRole, now, false)
	if err != nil || idx < 0 {
		return SwarmTask{}, false
	}
	return cloneSwarmTask(tasks[idx]), true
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
				ri += 50
			}
			if !strings.EqualFold(out[j].Role, preferredRole) {
				rj += 50
			}
		}
		if ri != rj {
			return ri < rj
		}
		return out[i].CreatedUTC < out[j].CreatedUTC
	})
	return out
}

func nextClaimableTaskID(tasks []SwarmTask, excludeID, preferredRole string, strictRole bool, now time.Time) string {
	for _, t := range claimableTasksSorted(tasks, preferredRole, now) {
		if strings.EqualFold(t.ID, excludeID) {
			continue
		}
		if strictRole && preferredRole != "" && !strings.EqualFold(t.Role, preferredRole) {
			continue
		}
		return t.ID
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

func cloneTaskResumeBody(src *TaskResumeBody) *TaskResumeBody {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Facts = slices.Clone(src.Facts)
	cp.Leads = slices.Clone(src.Leads)
	cp.DeadEnds = slices.Clone(src.DeadEnds)
	cp.Scratchpad = slices.Clone(src.Scratchpad)
	cp.BanditSnapshot = cloneBanditSnapshot(src.BanditSnapshot)
	return &cp
}

func cloneSwarmTask(src SwarmTask) SwarmTask {
	src.ResumeBody = cloneTaskResumeBody(src.ResumeBody)
	return src
}

func sanitizeDeadEndProbes(in []DeadEndProbe, capMax int) []DeadEndProbe {
	if len(in) == 0 || capMax <= 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]DeadEndProbe, 0, min(len(in), capMax))
	for _, d := range in {
		ep := normalizeEndpoint(d.Endpoint, "")
		if ep == "" {
			ep = sanitizeBoardText(d.Endpoint, 256)
		}
		if ep == "" {
			continue
		}
		method := strings.ToUpper(sanitizeLessonIdentifier(d.Method, 16))
		reason := sanitizeBoardText(d.Reason, 240)
		if reason == "" {
			reason = "dead_end"
		}
		key := method + " " + ep
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		code := d.StatusCode
		if code < 0 || code > 999 {
			code = 0
		}
		out = append(out, DeadEndProbe{
			Endpoint:   ep,
			Method:     method,
			Reason:     reason,
			StatusCode: code,
			ProbedAt:   sanitizeRFC3339(d.ProbedAt),
		})
		if len(out) >= capMax {
			break
		}
	}
	return out
}

func sanitizeTaskResumeBody(src *TaskResumeBody) *TaskResumeBody {
	if src == nil {
		return nil
	}
	appendUnique := func(in []string, maxItems, maxBytes int) []string {
		if len(in) == 0 {
			return nil
		}
		out := make([]string, 0, min(len(in), maxItems))
		for _, item := range in {
			clean := sanitizeBoardText(item, maxBytes)
			if clean == "" || slices.Contains(out, clean) {
				continue
			}
			out = append(out, clean)
			if len(out) >= maxItems {
				break
			}
		}
		return out
	}
	out := &TaskResumeBody{
		Facts:            appendUnique(src.Facts, 32, 240),
		Leads:            appendUnique(src.Leads, 32, 240),
		DeadEnds:         sanitizeDeadEndProbes(src.DeadEnds, 32),
		Scratchpad:       appendUnique(src.Scratchpad, 24, 320),
		LastStep:         sanitizeBoardText(src.LastStep, 200),
		LastEndpoint:     normalizeEndpoint(src.LastEndpoint, ""),
		BanditSnapshot:   sanitizeBanditSnapshot(src.BanditSnapshot),
		TimeoutCount:     clampNonNegInt(src.TimeoutCount),
		ResumedFromAgent: sanitizeLessonIdentifier(src.ResumedFromAgent, 64),
		UpdatedAt:        sanitizeRFC3339(src.UpdatedAt),
	}
	if len(out.Facts) == 0 && len(out.Leads) == 0 && len(out.DeadEnds) == 0 && len(out.Scratchpad) == 0 &&
		out.LastStep == "" && out.LastEndpoint == "" && out.BanditSnapshot == nil && out.TimeoutCount == 0 && out.ResumedFromAgent == "" {
		return nil
	}
	return out
}

func mergeTaskResumeBody(dst, patch *TaskResumeBody, nowUTC string) *TaskResumeBody {
	cleanPatch := sanitizeTaskResumeBody(patch)
	if cleanPatch == nil {
		return dst
	}
	var merged TaskResumeBody
	if dst != nil {
		merged = *cloneTaskResumeBody(dst)
	}
	merged.Facts = append(merged.Facts, cleanPatch.Facts...)
	merged.Leads = append(merged.Leads, cleanPatch.Leads...)
	merged.DeadEnds = append(merged.DeadEnds, cleanPatch.DeadEnds...)
	merged.Scratchpad = append(merged.Scratchpad, cleanPatch.Scratchpad...)
	if cleanPatch.LastStep != "" {
		merged.LastStep = cleanPatch.LastStep
	}
	if cleanPatch.LastEndpoint != "" {
		merged.LastEndpoint = cleanPatch.LastEndpoint
	}
	if cleanPatch.BanditSnapshot != nil {
		merged.BanditSnapshot = cleanPatch.BanditSnapshot
	}
	if cleanPatch.TimeoutCount > merged.TimeoutCount {
		merged.TimeoutCount = cleanPatch.TimeoutCount
	}
	if cleanPatch.ResumedFromAgent != "" {
		merged.ResumedFromAgent = cleanPatch.ResumedFromAgent
	}
	merged.UpdatedAt = nowUTC
	return sanitizeTaskResumeBody(&merged)
}

func cloneSwarmBoard(src *SwarmBoard) SwarmBoard {
	cp := *src
	cp.Tasks = make([]SwarmTask, len(src.Tasks))
	for i := range src.Tasks {
		cp.Tasks[i] = cloneSwarmTask(src.Tasks[i])
	}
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
		t.ResumeBody = sanitizeTaskResumeBody(t.ResumeBody)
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

func checkFenceEpoch(t SwarmTask, provided uint64) error {
	if provided == 0 {
		return nil
	}
	if t.FenceEpoch == 0 || provided != t.FenceEpoch {
		return fmt.Errorf("%w: task %s expects epoch %d, got %d", ErrStaleFenceEpoch, t.ID, t.FenceEpoch, provided)
	}
	return nil
}

func checkActiveLeaseOwnership(tasks []SwarmTask, t SwarmTask, agentID, role string, now time.Time) error {
	if t.Column == "done" {
		return fmt.Errorf("task %s is already completed", t.ID)
	}
	if t.Column == "in_progress" && t.OwnerAgentID != "" && !leaseExpired(t.LeaseUntilUTC, now) && (agentID == "" || !strings.EqualFold(t.OwnerAgentID, agentID)) {
		return &TaskClaimConflictError{
			TaskID:       t.ID,
			OwnerAgentID: t.OwnerAgentID,
			NextTaskID:   nextClaimableTaskID(tasks, t.ID, role, false, now),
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

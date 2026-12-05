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
	path := filepath.Join(s.baseDir, slug, "board.json")
	var base *SwarmBoard
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, safeStorageErr(ErrBoardStorage, "read", slug+"/board.json", err)
	}
	if err == nil {
		var loaded SwarmBoard
		if uErr := json.Unmarshal(raw, &loaded); uErr != nil {
			return nil, safeStorageErr(ErrBoardStorage, "corrupt", slug+"/board.json", uErr)
		}
		base = &loaded
	}
	recovered, maxSeq, replayed, walErr := replayBoardWALReadOnly(s.baseDir, slug, base)
	if walErr != nil {
		return nil, walErr
	}
	if recovered == nil {
		return nil, nil
	}
	sanitized := sanitizeLoadedBoard(*recovered, slug)
	recomputeBoardStats(&sanitized)
	s.cacheBoardLocked(slug, &sanitized)
	if replayed && maxSeq > 0 {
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

func (s *Store) prepareBoardCommitLocked(slug string, board *SwarmBoard) (uint64, SwarmBoard) {
	if s.boardSeqs == nil {
		s.boardSeqs = make(map[string]uint64)
	}
	s.boardSeqs[slug]++
	return s.boardSeqs[slug], cloneSwarmBoard(board)
}

func (s *Store) commitBoardWAL(slug string, seq uint64, op string, snap SwarmBoard, rollback func()) error {
	if s.boardWAL == nil {
		s.boardMu.Lock()
		err := s.persistBoardLocked(&snap)
		if err != nil && s.boardSeqs[slug] == seq && rollback != nil {
			rollback()
		}
		s.boardMu.Unlock()
		return err
	}
	if err := s.boardWAL.commit(slug, seq, op, snap); err != nil {
		s.boardMu.Lock()
		if s.boardSeqs[slug] == seq && rollback != nil {
			rollback()
		}
		s.boardMu.Unlock()
		s.mu.Lock()
		s.lastPersistErr = err
		s.mu.Unlock()
		return err
	}
	return nil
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

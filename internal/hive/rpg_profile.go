package hive

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	maxTrackedAgents   = 256
	maxLevelXP         = 1_000_000_000
	activeAgentWindow  = 15 * time.Minute
	xpSessionLaunched  = 15
	xpTaskClaimed      = 10
	xpTaskCompletedP2  = 60
	xpTaskCompletedP1  = 80
	xpTaskCompletedP0  = 120
	xpFindingLow       = 25
	xpFindingMedium    = 40
	xpFindingHigh      = 100
	xpProofVerified    = 120
	xpChainVerified    = 200
	xpLessonRecorded   = 50
	xpSwarmHandoff     = 20
	xpRCICycleExecuted = 75
)

// ChainVerifiedXP is the XP bonus awarded when a multi-hop vulnerability chain is verified.
const ChainVerifiedXP = xpChainVerified

// ErrProfileStorage indicates a server-side gamification and fleet telemetry storage failure.
var ErrProfileStorage = errors.New("agent profile storage error")

// AgentProfile tracks RPG progression, live status, and business telemetry for a single swarm agent.
type AgentProfile struct {
	AgentID            string     `json:"agent_id"`
	Role               string     `json:"role"`
	Avatar             AvatarSpec `json:"avatar"`
	Level              int        `json:"level"`
	XP                 int        `json:"xp"`
	NextLevelXP        int        `json:"next_level_xp"`
	Title              string     `json:"title"`
	Status             string     `json:"status"` // working | idle | blocked
	CurrentProject     string     `json:"current_project,omitempty"`
	CurrentTaskID      string     `json:"current_task_id,omitempty"`
	CurrentTaskTitle   string     `json:"current_task_title,omitempty"`
	SessionsLaunched   int        `json:"sessions_launched"`
	TasksClaimed       int        `json:"tasks_claimed"`
	TasksCompleted     int        `json:"tasks_completed"`
	MessagesSent       int        `json:"messages_sent"`
	DurationSec        float64    `json:"duration_sec"`
	TokensUsed         int        `json:"tokens_used"`
	CostUSD            float64    `json:"cost_usd"`
	VerifiedProofs     int        `json:"verified_proofs"`
	ChainsVerified     int        `json:"chains_verified"`
	LessonsContributed int        `json:"lessons_contributed"`
	RCICycles          int        `json:"rci_cycles"`
	EVCapturedUSD      float64    `json:"ev_captured_usd"`
	FirstSeenUTC       string     `json:"first_seen_utc"`
	LastSeenUTC        string     `json:"last_seen_utc"`
}

// OperatorProfile aggregates the fleet-wide RPG character ("home operator"), achievement branch, and business KPIs.
type OperatorProfile struct {
	OperatorName        string        `json:"operator_name"`
	Avatar              AvatarSpec    `json:"avatar"`
	Level               int           `json:"level"`
	XP                  int           `json:"xp"`
	NextLevelXP         int           `json:"next_level_xp"`
	Title               string        `json:"title"`
	Achievements        []Achievement `json:"achievements"`
	TotalAgentsSpawned  int           `json:"total_agents_spawned"`
	ActiveAgents        int           `json:"active_agents"`
	TotalSessions       int           `json:"total_sessions"`
	TotalTasksClaimed   int           `json:"total_tasks_claimed"`
	TotalTasksCompleted int           `json:"total_tasks_completed"`
	TotalMessages       int           `json:"total_messages"`
	TotalDurationSec    float64       `json:"total_duration_sec"`
	TotalTokens         int           `json:"total_tokens"`
	TotalCostUSD        float64       `json:"total_cost_usd"`
	TotalVerifiedProofs int           `json:"total_verified_proofs"`
	TotalChainsVerified int           `json:"total_chains_verified"`
	TotalLessonsSaved   int           `json:"total_lessons_saved"`
	TotalRCICycles      int           `json:"total_rci_cycles"`
	TotalEVUSD          float64       `json:"total_ev_usd"`
	ROIEVPerUSD         float64       `json:"roi_ev_per_usd"`
	AvgTokensPerTask    int           `json:"avg_tokens_per_task"`
	UpdatedUTC          string        `json:"updated_utc"`
}

// ProjectOverviewSummary provides lightweight project metadata for the Swarm HQ command center selector.
type ProjectOverviewSummary struct {
	ProjectSlug string       `json:"project_slug"`
	TargetURL   string       `json:"target_url,omitempty"`
	TaskMode    string       `json:"task_mode,omitempty"`
	Project     ProjectStats `json:"project_stats"`
	Board       BoardStats   `json:"board_stats"`
	UpdatedUTC  string       `json:"updated_utc,omitempty"`
}

// SwarmOverview combines Operator RPG state, agent leaderboard, active project 3-column Kanban board, and global cheat-sheets.
type SwarmOverview struct {
	Operator         OperatorProfile          `json:"operator"`
	Agents           []AgentProfile           `json:"agents"`
	Projects         []ProjectOverviewSummary `json:"projects"`
	ActiveProject    string                   `json:"active_project,omitempty"`
	ActiveBoard      SwarmBoard               `json:"active_board"`
	GlobalCheatsheet []string                 `json:"global_cheatsheet"`
	GeneratedUTC     string                   `json:"generated_utc"`
}

// AgentActivityInput reports an incremental execution event for an agent to update RPG XP and business analytics.
type AgentActivityInput struct {
	AgentID            string  `json:"agent_id"`
	Role               string  `json:"role,omitempty"`
	OperatorName       string  `json:"operator_name,omitempty"`
	ProjectSlug        string  `json:"project_slug,omitempty"`
	Status             string  `json:"status,omitempty"` // working | idle | blocked
	CurrentProject     string  `json:"current_project,omitempty"`
	CurrentTaskID      string  `json:"current_task_id,omitempty"`
	CurrentTaskTitle   string  `json:"current_task_title,omitempty"`
	ClearTask          bool    `json:"clear_task,omitempty"`
	SessionsLaunched   int     `json:"sessions_launched,omitempty"`
	TasksClaimed       int     `json:"tasks_claimed,omitempty"`
	TasksCompleted     int     `json:"tasks_completed,omitempty"`
	MessagesSent       int     `json:"messages_sent,omitempty"`
	DurationSec        float64 `json:"duration_sec,omitempty"`
	TokensUsed         int     `json:"tokens_used,omitempty"`
	CostUSD            float64 `json:"cost_usd,omitempty"`
	VerifiedProofs     int     `json:"verified_proofs,omitempty"`
	ChainsVerified     int     `json:"chains_verified,omitempty"`
	LessonsContributed int     `json:"lessons_contributed,omitempty"`
	RCICycles          int     `json:"rci_cycles,omitempty"`
	EVUSD              float64 `json:"ev_usd,omitempty"`
	XPDelta            int     `json:"xp_delta,omitempty"`
}

// ProfileQueryResult is returned by copatel_agent_profile when inspecting an agent or the full fleet leaderboard.
type ProfileQueryResult struct {
	Action      string          `json:"action"`
	Operator    OperatorProfile `json:"operator"`
	Agent       *AgentProfile   `json:"agent,omitempty"`
	Leaderboard []AgentProfile  `json:"leaderboard"`
}

type fleetArchivedTotals struct {
	AgentsSpawned  int     `json:"agents_spawned,omitempty"`
	Sessions       int     `json:"sessions,omitempty"`
	TasksClaimed   int     `json:"tasks_claimed,omitempty"`
	TasksCompleted int     `json:"tasks_completed,omitempty"`
	Messages       int     `json:"messages,omitempty"`
	DurationSec    float64 `json:"duration_sec,omitempty"`
	Tokens         int     `json:"tokens,omitempty"`
	CostUSD        float64 `json:"cost_usd,omitempty"`
	VerifiedProofs int     `json:"verified_proofs,omitempty"`
	ChainsVerified int     `json:"chains_verified,omitempty"`
	RCICycles      int     `json:"rci_cycles,omitempty"`
	EVUSD          float64 `json:"ev_usd,omitempty"`
	XP             int     `json:"xp,omitempty"`
}

type fleetRecord struct {
	OperatorName        string                  `json:"operator_name"`
	OperatorSeed        string                  `json:"operator_seed,omitempty"`
	AchievementUnlocked map[string]string       `json:"achievement_unlocked,omitempty"`
	Archived            fleetArchivedTotals     `json:"archived,omitempty"`
	Agents              map[string]AgentProfile `json:"agents"`
	UpdatedUTC          string                  `json:"updated_utc"`
}

// SanitizeAgentID validates and scrubs an agent identifier for telemetry and Kanban ownership.
func SanitizeAgentID(raw string) string {
	return sanitizeLessonIdentifier(raw, 64)
}

// RecordAgentActivity updates an agent's RPG XP, status, and business telemetry atomically in RAM and _global/agents.json.
func (s *Store) RecordAgentActivity(in AgentActivityInput) error {
	if s == nil {
		return errors.New("hive store is not configured")
	}
	agentID := sanitizeLessonIdentifier(in.AgentID, 64)
	opName := sanitizeLessonText(in.OperatorName, 64)
	if agentID == "" && opName == "" {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.loadFleetReadOnlyLocked(); err != nil {
		return err
	}
	_ = s.loadLessonsReadOnlyLocked()
	backup := cloneFleetRecord(s.fleet)
	nowUTC := time.Now().UTC().Format(time.RFC3339)

	if opName != "" {
		s.fleet.OperatorName = opName
	}
	if agentID != "" {
		prof, exists := s.fleet.Agents[agentID]
		if !exists {
			if len(s.fleet.Agents) >= maxTrackedAgents {
				if evicted, ok := evictOldestIdleAgent(s.fleet.Agents); ok {
					archiveEvictedAgent(&s.fleet.Archived, evicted)
				}
			}
			role := firstNonEmptyRole(in.Role, RoleForager)
			prof = AgentProfile{
				AgentID:      agentID,
				Role:         role,
				Status:       "working",
				FirstSeenUTC: nowUTC,
			}
		} else if r := normalizeRole(in.Role); r != "" {
			prof.Role = r
		}
		if st := normalizeAgentStatus(in.Status); st != "" {
			prof.Status = st
		}
		if proj := sanitizeLessonIdentifier(in.CurrentProject, 80); proj != "" {
			prof.CurrentProject = proj
		} else if proj := sanitizeLessonIdentifier(in.ProjectSlug, 80); proj != "" {
			prof.CurrentProject = proj
		}
		if in.ClearTask {
			prof.CurrentTaskID = ""
			prof.CurrentTaskTitle = ""
		} else {
			if tid := sanitizeLessonIdentifier(in.CurrentTaskID, 32); tid != "" {
				prof.CurrentTaskID = tid
			}
			if title := sanitizeLessonText(in.CurrentTaskTitle, 140); title != "" {
				prof.CurrentTaskTitle = title
			}
		}

		sessionsDelta := clampNonNegInt(in.SessionsLaunched)
		claimedDelta := clampNonNegInt(in.TasksClaimed)
		completedDelta := clampNonNegInt(in.TasksCompleted)
		messagesDelta := clampNonNegInt(in.MessagesSent)
		tokensDelta := clampNonNegInt(in.TokensUsed)
		proofsDelta := clampNonNegInt(in.VerifiedProofs)
		chainsDelta := clampNonNegInt(in.ChainsVerified)
		lessonsDelta := clampNonNegInt(in.LessonsContributed)
		rciDelta := clampNonNegInt(in.RCICycles)

		prof.SessionsLaunched = addClampedInt(prof.SessionsLaunched, sessionsDelta)
		prof.TasksClaimed = addClampedInt(prof.TasksClaimed, claimedDelta)
		prof.TasksCompleted = addClampedInt(prof.TasksCompleted, completedDelta)
		prof.MessagesSent = addClampedInt(prof.MessagesSent, messagesDelta)
		prof.TokensUsed = addClampedInt(prof.TokensUsed, tokensDelta)
		prof.CostUSD = roundMetric(prof.CostUSD + clampPositive(in.CostUSD))
		prof.DurationSec = roundMetric(prof.DurationSec + clampPositive(in.DurationSec))
		prof.VerifiedProofs = addClampedInt(prof.VerifiedProofs, proofsDelta)
		prof.ChainsVerified = addClampedInt(prof.ChainsVerified, chainsDelta)
		prof.LessonsContributed = addClampedInt(prof.LessonsContributed, lessonsDelta)
		prof.RCICycles = addClampedInt(prof.RCICycles, rciDelta)
		prof.EVCapturedUSD = roundMetric(prof.EVCapturedUSD + clampPositive(in.EVUSD))

		xpGain := clampNonNegInt(in.XPDelta)
		if xpGain <= 0 {
			xpGain = addMulClampedInt(xpGain, sessionsDelta, xpSessionLaunched)
			xpGain = addMulClampedInt(xpGain, claimedDelta, xpTaskClaimed)
			xpGain = addMulClampedInt(xpGain, completedDelta, xpTaskCompletedP2)
			xpGain = addMulClampedInt(xpGain, proofsDelta, xpProofVerified)
			xpGain = addMulClampedInt(xpGain, chainsDelta, xpChainVerified)
			xpGain = addMulClampedInt(xpGain, lessonsDelta, xpLessonRecorded)
			xpGain = addMulClampedInt(xpGain, rciDelta, xpRCICycleExecuted)
		}
		if xpGain > 0 {
			prof.XP = addClampedInt(prof.XP, xpGain)
		}
		prof.LastSeenUTC = nowUTC
		enrichAgentDerivedFields(&prof)
		s.fleet.Agents[agentID] = prof
	}

	// Update achievement unlock timestamps deterministically before persisting.
	s.fleet.UpdatedUTC = nowUTC
	op := buildOperatorProfile(s.fleet, len(s.lessons), time.Now().UTC())
	if s.fleet.AchievementUnlocked == nil {
		s.fleet.AchievementUnlocked = make(map[string]string)
	}
	for _, ach := range op.Achievements {
		if ach.Unlocked && s.fleet.AchievementUnlocked[ach.ID] == "" {
			s.fleet.AchievementUnlocked[ach.ID] = nowUTC
		}
	}

	if err := s.persistFleetLocked(); err != nil {
		s.fleet = backup
		s.lastPersistErr = err
		return err
	}
	return nil
}

func (s *Store) clearAgentCurrentTask(agentID, taskID string) {
	if s == nil {
		return
	}
	cleanID := sanitizeLessonIdentifier(agentID, 64)
	if cleanID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.loadFleetReadOnlyLocked(); err != nil || s.fleet == nil {
		return
	}
	prof, exists := s.fleet.Agents[cleanID]
	if !exists {
		return
	}
	if taskID != "" && prof.CurrentTaskID != "" && !strings.EqualFold(prof.CurrentTaskID, taskID) {
		return
	}
	if prof.CurrentTaskID == "" && prof.CurrentTaskTitle == "" && prof.Status == "idle" {
		return
	}
	backup := cloneFleetRecord(s.fleet)
	prof.CurrentTaskID = ""
	prof.CurrentTaskTitle = ""
	if prof.Status == "working" || prof.Status == "blocked" {
		prof.Status = "idle"
	}
	s.fleet.Agents[cleanID] = prof
	s.fleet.UpdatedUTC = time.Now().UTC().Format(time.RFC3339)
	if err := s.persistFleetLocked(); err != nil {
		s.fleet = backup
		s.lastPersistErr = err
	}
}

// FindingXP returns the XP reward for recording a finding of a given severity.
func FindingXP(severity string) int {
	switch normalizeSeverity(severity) {
	case "high", "critical":
		return xpFindingHigh
	case "medium":
		return xpFindingMedium
	default:
		return xpFindingLow
	}
}

// AgentProfileQuery returns the operator RPG profile, optional individual agent sheet, and sorted leaderboard (read-only).
func (s *Store) AgentProfileQuery(agentID string) (ProfileQueryResult, error) {
	if s == nil {
		return ProfileQueryResult{}, errors.New("hive store is not configured")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.loadFleetReadOnlyLocked(); err != nil {
		return ProfileQueryResult{}, err
	}
	_ = s.loadLessonsReadOnlyLocked()
	now := time.Now().UTC()
	op := buildOperatorProfile(s.fleet, len(s.lessons), now)
	board := sortedAgentProfiles(s.fleet, now)

	res := ProfileQueryResult{
		Action:      "profile",
		Operator:    op,
		Leaderboard: board,
	}
	cleanID := sanitizeLessonIdentifier(agentID, 64)
	if cleanID != "" {
		for i := range board {
			if strings.EqualFold(board[i].AgentID, cleanID) {
				cp := board[i]
				res.Agent = &cp
				break
			}
		}
	}
	return res, nil
}

// SwarmOverview builds a strictly read-only snapshot of operator RPG state, agent leaderboard, project list, active Kanban board, and cheat-sheet.
func (s *Store) SwarmOverview(requestedProject string) (SwarmOverview, error) {
	if s == nil {
		return SwarmOverview{}, errors.New("hive store is not configured")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.loadFleetReadOnlyLocked(); err != nil {
		return SwarmOverview{}, err
	}
	_ = s.loadLessonsReadOnlyLocked()

	now := time.Now().UTC()
	op := buildOperatorProfile(s.fleet, len(s.lessons), now)
	agents := sortedAgentProfiles(s.fleet, now)
	projects := s.discoverProjectsReadOnlyLocked()

	activeSlug := ""
	if cleanReq := strings.TrimSpace(requestedProject); cleanReq != "" {
		activeSlug = SlugifyTarget("", cleanReq)
		for _, p := range projects {
			if strings.EqualFold(p.ProjectSlug, cleanReq) {
				activeSlug = p.ProjectSlug
				break
			}
		}
	} else if len(projects) > 0 {
		activeSlug = projects[0].ProjectSlug
	}

	var activeBoard SwarmBoard
	if activeSlug != "" {
		b, err := s.loadBoardReadOnlyLocked(activeSlug)
		if err != nil {
			return SwarmOverview{}, err
		}
		if b != nil {
			activeBoard = cloneSwarmBoard(b)
			recomputeBoardStats(&activeBoard)
		} else {
			activeBoard = emptySwarmBoard(activeSlug, "")
		}
	} else {
		activeBoard = emptySwarmBoard("swarm-hq", "")
	}

	cheatsheet := make([]string, 0, min(6, len(s.lessons)))
	sortedLessons := slices.Clone(s.lessons)
	sortLessonsByPriority(sortedLessons)
	for i, l := range sortedLessons {
		if i >= 6 {
			break
		}
		cheatsheet = append(cheatsheet, fmt.Sprintf("[%s · %dx] %s", firstNonEmptyString(l.ErrorCode, l.Scope), l.Hits, sanitizeLessonText(l.CorrectUsage, maxLessonTextBytes)))
	}

	return SwarmOverview{
		Operator:         op,
		Agents:           agents,
		Projects:         projects,
		ActiveProject:    activeSlug,
		ActiveBoard:      activeBoard,
		GlobalCheatsheet: cheatsheet,
		GeneratedUTC:     now.Format(time.RFC3339),
	}, nil
}

func (s *Store) discoverProjectsReadOnlyLocked() []ProjectOverviewSummary {
	slugSet := make(map[string]struct{})
	for slug := range s.projects {
		slugSet[slug] = struct{}{}
	}
	for slug := range s.boards {
		slugSet[slug] = struct{}{}
	}
	if s.baseDir != "" {
		if entries, err := os.ReadDir(s.baseDir); err == nil {
			for _, entry := range entries {
				if !entry.IsDir() || entry.Name() == globalLessonsDirName {
					continue
				}
				slugSet[entry.Name()] = struct{}{}
			}
		}
	}

	out := make([]ProjectOverviewSummary, 0, len(slugSet))
	for slug := range slugSet {
		summary := ProjectOverviewSummary{ProjectSlug: slug}
		if pm, err := s.loadExistingLocked("", slug); err == nil && pm != nil {
			summary.TargetURL = sanitizeBoardTargetURL(pm.TargetURL)
			summary.TaskMode = pm.TaskMode
			summary.Project = pm.Stats
			summary.UpdatedUTC = pm.UpdatedUTC
		}
		if b, err := s.loadBoardReadOnlyLocked(slug); err == nil && b != nil {
			recomputeBoardStats(b)
			summary.Board = b.Stats
			if summary.TargetURL == "" {
				summary.TargetURL = b.TargetURL
			}
			if b.UpdatedUTC > summary.UpdatedUTC {
				summary.UpdatedUTC = b.UpdatedUTC
			}
		}
		out = append(out, summary)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].UpdatedUTC != out[j].UpdatedUTC {
			return out[i].UpdatedUTC > out[j].UpdatedUTC
		}
		return out[i].ProjectSlug < out[j].ProjectSlug
	})
	return out
}

func (s *Store) loadFleetReadOnlyLocked() error {
	if s.fleetLoaded && s.fleet != nil {
		return nil
	}
	def := defaultFleetRecord()
	if s.baseDir == "" {
		s.fleet = def
		s.fleetLoaded = true
		return nil
	}
	path := filepath.Join(s.baseDir, globalLessonsDirName, "agents.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		s.fleet = def
		s.fleetLoaded = true
		return nil
	}
	if err != nil {
		return safeStorageErr(ErrProfileStorage, "read", "_global/agents.json", err)
	}
	var loaded fleetRecord
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return safeStorageErr(ErrProfileStorage, "corrupt", "_global/agents.json", err)
	}
	cleaned := sanitizeLoadedFleet(loaded)
	s.fleet = cleaned
	s.fleetLoaded = true
	return nil
}

func (s *Store) persistFleetLocked() error {
	if s.baseDir == "" {
		return nil
	}
	dir := filepath.Join(s.baseDir, globalLessonsDirName)
	dirExisted := false
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		dirExisted = true
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return safeStorageErr(ErrProfileStorage, "mkdir", "_global", err)
	}
	raw, err := json.MarshalIndent(s.fleet, "", "  ")
	if err != nil {
		if !dirExisted {
			_ = os.Remove(dir)
		}
		return safeStorageErr(ErrProfileStorage, "marshal", "_global/agents.json", err)
	}
	path := filepath.Join(dir, "agents.json")
	if err := writeFileAtomic(path, append(raw, '\n')); err != nil {
		if !dirExisted {
			_ = os.Remove(dir)
		}
		return safeStorageErr(ErrProfileStorage, "write", "_global/agents.json", err)
	}
	return nil
}

func defaultFleetRecord() *fleetRecord {
	return &fleetRecord{
		OperatorName:        "Hive Operator",
		OperatorSeed:        "copatel-home-operator",
		AchievementUnlocked: make(map[string]string),
		Agents:              make(map[string]AgentProfile),
		UpdatedUTC:          time.Now().UTC().Format(time.RFC3339),
	}
}

func cloneFleetRecord(src *fleetRecord) *fleetRecord {
	if src == nil {
		return defaultFleetRecord()
	}
	cp := &fleetRecord{
		OperatorName:        src.OperatorName,
		OperatorSeed:        src.OperatorSeed,
		AchievementUnlocked: make(map[string]string, len(src.AchievementUnlocked)),
		Archived:            src.Archived,
		Agents:              make(map[string]AgentProfile, len(src.Agents)),
		UpdatedUTC:          src.UpdatedUTC,
	}
	for k, v := range src.AchievementUnlocked {
		cp.AchievementUnlocked[k] = v
	}
	for k, v := range src.Agents {
		cp.Agents[k] = v
	}
	return cp
}

func sanitizeLoadedFleet(in fleetRecord) *fleetRecord {
	out := defaultFleetRecord()
	if name := sanitizeLessonText(in.OperatorName, 64); name != "" {
		out.OperatorName = name
	}
	if seed := sanitizeLessonIdentifier(in.OperatorSeed, 64); seed != "" {
		out.OperatorSeed = seed
	}
	if ts := sanitizeRFC3339(in.UpdatedUTC); ts != "" {
		out.UpdatedUTC = ts
	}
	for k, v := range in.AchievementUnlocked {
		ck := sanitizeLessonIdentifier(k, 48)
		ct := sanitizeRFC3339(v)
		if ck != "" && ct != "" {
			out.AchievementUnlocked[ck] = ct
		}
	}
	out.Archived = sanitizeArchivedTotals(in.Archived)

	rawKeys := make([]string, 0, len(in.Agents))
	for k := range in.Agents {
		rawKeys = append(rawKeys, k)
	}
	sort.Strings(rawKeys)

	dedup := make(map[string]AgentProfile, len(rawKeys))
	for _, rawKey := range rawKeys {
		p := in.Agents[rawKey]
		id := sanitizeLessonIdentifier(p.AgentID, 64)
		if id == "" {
			id = sanitizeLessonIdentifier(rawKey, 64)
		}
		if id == "" {
			continue
		}
		p.AgentID = id
		p.Role = firstNonEmptyRole(p.Role, RoleForager)
		p.Status = firstNonEmptyString(normalizeAgentStatus(p.Status), "idle")
		p.CurrentProject = sanitizeLessonIdentifier(p.CurrentProject, 80)
		p.CurrentTaskID = sanitizeLessonIdentifier(p.CurrentTaskID, 32)
		p.CurrentTaskTitle = sanitizeLessonText(p.CurrentTaskTitle, 140)
		p.FirstSeenUTC = sanitizeRFC3339(p.FirstSeenUTC)
		p.LastSeenUTC = sanitizeRFC3339(p.LastSeenUTC)
		p.XP = clampNonNegInt(p.XP)
		p.SessionsLaunched = clampNonNegInt(p.SessionsLaunched)
		p.TasksClaimed = clampNonNegInt(p.TasksClaimed)
		p.TasksCompleted = clampNonNegInt(p.TasksCompleted)
		p.MessagesSent = clampNonNegInt(p.MessagesSent)
		p.TokensUsed = clampNonNegInt(p.TokensUsed)
		p.VerifiedProofs = clampNonNegInt(p.VerifiedProofs)
		p.ChainsVerified = clampNonNegInt(p.ChainsVerified)
		p.LessonsContributed = clampNonNegInt(p.LessonsContributed)
		p.RCICycles = clampNonNegInt(p.RCICycles)
		p.CostUSD = roundMetric(clampPositive(p.CostUSD))
		p.DurationSec = roundMetric(clampPositive(p.DurationSec))
		p.EVCapturedUSD = roundMetric(clampPositive(p.EVCapturedUSD))
		enrichAgentDerivedFields(&p)
		if prev, exists := dedup[id]; !exists || p.XP > prev.XP || (p.XP == prev.XP && p.LastSeenUTC > prev.LastSeenUTC) {
			dedup[id] = p
		}
	}

	candidates := make([]AgentProfile, 0, len(dedup))
	for _, p := range dedup {
		candidates = append(candidates, p)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].XP != candidates[j].XP {
			return candidates[i].XP > candidates[j].XP
		}
		if candidates[i].LastSeenUTC != candidates[j].LastSeenUTC {
			return candidates[i].LastSeenUTC > candidates[j].LastSeenUTC
		}
		return candidates[i].AgentID < candidates[j].AgentID
	})
	for i, p := range candidates {
		if i < maxTrackedAgents {
			out.Agents[p.AgentID] = p
		} else {
			archiveEvictedAgent(&out.Archived, p)
		}
	}
	return out
}

func sanitizeArchivedTotals(in fleetArchivedTotals) fleetArchivedTotals {
	return fleetArchivedTotals{
		AgentsSpawned:  clampNonNegInt(in.AgentsSpawned),
		Sessions:       clampNonNegInt(in.Sessions),
		TasksClaimed:   clampNonNegInt(in.TasksClaimed),
		TasksCompleted: clampNonNegInt(in.TasksCompleted),
		Messages:       clampNonNegInt(in.Messages),
		DurationSec:    roundMetric(clampPositive(in.DurationSec)),
		Tokens:         clampNonNegInt(in.Tokens),
		CostUSD:        roundMetric(clampPositive(in.CostUSD)),
		VerifiedProofs: clampNonNegInt(in.VerifiedProofs),
		ChainsVerified: clampNonNegInt(in.ChainsVerified),
		RCICycles:      clampNonNegInt(in.RCICycles),
		EVUSD:          roundMetric(clampPositive(in.EVUSD)),
		XP:             clampNonNegInt(in.XP),
	}
}

func archiveEvictedAgent(dst *fleetArchivedTotals, evicted AgentProfile) {
	if dst == nil {
		return
	}
	dst.AgentsSpawned = addClampedInt(dst.AgentsSpawned, 1)
	dst.Sessions = addClampedInt(dst.Sessions, evicted.SessionsLaunched)
	dst.TasksClaimed = addClampedInt(dst.TasksClaimed, evicted.TasksClaimed)
	dst.TasksCompleted = addClampedInt(dst.TasksCompleted, evicted.TasksCompleted)
	dst.Messages = addClampedInt(dst.Messages, evicted.MessagesSent)
	dst.DurationSec = roundMetric(dst.DurationSec + clampPositive(evicted.DurationSec))
	dst.Tokens = addClampedInt(dst.Tokens, evicted.TokensUsed)
	dst.CostUSD = roundMetric(dst.CostUSD + clampPositive(evicted.CostUSD))
	dst.VerifiedProofs = addClampedInt(dst.VerifiedProofs, evicted.VerifiedProofs)
	dst.ChainsVerified = addClampedInt(dst.ChainsVerified, evicted.ChainsVerified)
	dst.RCICycles = addClampedInt(dst.RCICycles, evicted.RCICycles)
	dst.EVUSD = roundMetric(dst.EVUSD + clampPositive(evicted.EVCapturedUSD))
	dst.XP = addClampedInt(dst.XP, evicted.XP)
}

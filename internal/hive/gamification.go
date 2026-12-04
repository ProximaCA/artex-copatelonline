package hive

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	maxTrackedAgents   = 256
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

// ErrProfileStorage indicates a server-side gamification and fleet telemetry storage failure.
var ErrProfileStorage = errors.New("agent profile storage error")

// AvatarSpec holds deterministic procedural pixel-art avatar attributes for an agent or operator.
type AvatarSpec struct {
	Seed       string `json:"seed"`
	Palette    string `json:"palette"`
	Archetype  string `json:"archetype"`
	Accessory  string `json:"accessory"`
	ClassTitle string `json:"class_title"`
}

// Achievement represents one milestone node in the operator's RPG achievement skill-tree branch.
type Achievement struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Branch      string `json:"branch"` // swarm | exploit | self_heal | business
	Description string `json:"description"`
	XPReward    int    `json:"xp_reward"`
	Unlocked    bool   `json:"unlocked"`
	Progress    int    `json:"progress"`
	Target      int    `json:"target"`
	UnlockedUTC string `json:"unlocked_utc,omitempty"`
}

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

type fleetRecord struct {
	OperatorName        string                  `json:"operator_name"`
	OperatorSeed        string                  `json:"operator_seed,omitempty"`
	AchievementUnlocked map[string]string       `json:"achievement_unlocked,omitempty"`
	Agents              map[string]AgentProfile `json:"agents"`
	UpdatedUTC          string                  `json:"updated_utc"`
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
	backup := cloneFleetRecord(s.fleet)
	nowUTC := time.Now().UTC().Format(time.RFC3339)

	if opName != "" {
		s.fleet.OperatorName = opName
	}
	if agentID != "" {
		prof, exists := s.fleet.Agents[agentID]
		if !exists {
			if len(s.fleet.Agents) >= maxTrackedAgents {
				evictOldestIdleAgent(s.fleet.Agents)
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

		prof.SessionsLaunched += max(0, in.SessionsLaunched)
		prof.TasksClaimed += max(0, in.TasksClaimed)
		prof.TasksCompleted += max(0, in.TasksCompleted)
		prof.MessagesSent += max(0, in.MessagesSent)
		prof.TokensUsed += max(0, in.TokensUsed)
		prof.CostUSD = roundMetric(prof.CostUSD + clampPositive(in.CostUSD))
		prof.DurationSec = roundMetric(prof.DurationSec + clampPositive(in.DurationSec))
		prof.VerifiedProofs += max(0, in.VerifiedProofs)
		prof.ChainsVerified += max(0, in.ChainsVerified)
		prof.LessonsContributed += max(0, in.LessonsContributed)
		prof.RCICycles += max(0, in.RCICycles)
		prof.EVCapturedUSD = roundMetric(prof.EVCapturedUSD + clampPositive(in.EVUSD))

		xpGain := in.XPDelta
		if xpGain <= 0 {
			xpGain = in.SessionsLaunched*xpSessionLaunched +
				in.TasksClaimed*xpTaskClaimed +
				in.TasksCompleted*xpTaskCompletedP2 +
				in.VerifiedProofs*xpProofVerified +
				in.ChainsVerified*xpChainVerified +
				in.LessonsContributed*xpLessonRecorded +
				in.RCICycles*xpRCICycleExecuted
		}
		if xpGain > 0 {
			prof.XP += xpGain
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
		if err == nil && b != nil {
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
			summary.TargetURL = pm.TargetURL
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
		return safeProfileStorageErr("read", "_global/agents.json", err)
	}
	var loaded fleetRecord
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return safeProfileStorageErr("corrupt", "_global/agents.json", err)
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
		return safeProfileStorageErr("mkdir", "_global", err)
	}
	raw, err := json.MarshalIndent(s.fleet, "", "  ")
	if err != nil {
		return safeProfileStorageErr("marshal", "_global/agents.json", err)
	}
	path := filepath.Join(dir, "agents.json")
	if err := writeFileAtomic(path, append(raw, '\n')); err != nil {
		if !dirExisted {
			_ = os.Remove(dir)
		}
		return safeProfileStorageErr("write", "_global/agents.json", err)
	}
	return nil
}

func safeProfileStorageErr(op, logicalPath string, err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Err != nil {
		return fmt.Errorf("%w: %s %s: %s", ErrProfileStorage, op, logicalPath, pathErr.Err.Error())
	}
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) && linkErr.Err != nil {
		return fmt.Errorf("%w: %s %s: %s", ErrProfileStorage, op, logicalPath, linkErr.Err.Error())
	}
	return fmt.Errorf("%w: %s %s: %s", ErrProfileStorage, op, logicalPath, redactSensitiveText(err.Error(), 240))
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
	if ts := sanitizeSingleLine(in.UpdatedUTC, 48); ts != "" {
		out.UpdatedUTC = ts
	}
	for k, v := range in.AchievementUnlocked {
		ck := sanitizeLessonIdentifier(k, 48)
		if ck != "" {
			out.AchievementUnlocked[ck] = sanitizeSingleLine(v, 48)
		}
	}
	for _, p := range in.Agents {
		id := sanitizeLessonIdentifier(p.AgentID, 64)
		if id == "" {
			continue
		}
		p.AgentID = id
		p.Role = firstNonEmptyRole(p.Role, RoleForager)
		p.Status = firstNonEmptyString(normalizeAgentStatus(p.Status), "idle")
		p.CurrentProject = sanitizeLessonIdentifier(p.CurrentProject, 80)
		p.CurrentTaskID = sanitizeLessonIdentifier(p.CurrentTaskID, 32)
		p.CurrentTaskTitle = sanitizeLessonText(p.CurrentTaskTitle, 140)
		p.FirstSeenUTC = sanitizeSingleLine(p.FirstSeenUTC, 48)
		p.LastSeenUTC = sanitizeSingleLine(p.LastSeenUTC, 48)
		p.CostUSD = clampPositive(p.CostUSD)
		p.DurationSec = clampPositive(p.DurationSec)
		p.EVCapturedUSD = clampPositive(p.EVCapturedUSD)
		enrichAgentDerivedFields(&p)
		out.Agents[id] = p
		if len(out.Agents) >= maxTrackedAgents {
			break
		}
	}
	return out
}

func buildOperatorProfile(rec *fleetRecord, lessonsSaved int, now time.Time) OperatorProfile {
	if rec == nil {
		rec = defaultFleetRecord()
	}
	op := OperatorProfile{
		OperatorName:      firstNonEmptyString(rec.OperatorName, "Hive Operator"),
		TotalLessonsSaved: lessonsSaved,
		UpdatedUTC:        rec.UpdatedUTC,
	}
	activityXP := 0
	for _, a := range rec.Agents {
		op.TotalAgentsSpawned++
		if isAgentRecentlyActive(a, now) {
			op.ActiveAgents++
		}
		op.TotalSessions += a.SessionsLaunched
		op.TotalTasksClaimed += a.TasksClaimed
		op.TotalTasksCompleted += a.TasksCompleted
		op.TotalMessages += a.MessagesSent
		op.TotalDurationSec += a.DurationSec
		op.TotalTokens += a.TokensUsed
		op.TotalCostUSD += a.CostUSD
		op.TotalVerifiedProofs += a.VerifiedProofs
		op.TotalChainsVerified += a.ChainsVerified
		op.TotalRCICycles += a.RCICycles
		op.TotalEVUSD += a.EVCapturedUSD
		activityXP += a.XP
	}
	op.TotalDurationSec = roundMetric(op.TotalDurationSec)
	op.TotalCostUSD = roundMetric(op.TotalCostUSD)
	op.TotalEVUSD = roundMetric(op.TotalEVUSD)
	if op.TotalCostUSD > 0 {
		op.ROIEVPerUSD = roundMetric(op.TotalEVUSD / op.TotalCostUSD)
	}
	if op.TotalTasksCompleted > 0 {
		op.AvgTokensPerTask = op.TotalTokens / op.TotalTasksCompleted
	}

	op.Achievements = evaluateAchievements(op, rec.AchievementUnlocked)
	bonusXP := 0
	for _, ach := range op.Achievements {
		if ach.Unlocked {
			bonusXP += ach.XPReward
		}
	}
	op.XP = activityXP + bonusXP
	op.Level, op.NextLevelXP = computeLevel(op.XP)
	op.Title = operatorRankTitle(op.Level)
	op.Avatar = BuildProceduralAvatar(firstNonEmptyString(rec.OperatorSeed, op.OperatorName), "commander", op.Level)
	return op
}

func evaluateAchievements(op OperatorProfile, unlockTimes map[string]string) []Achievement {
	defs := []struct {
		id       string
		name     string
		branch   string
		desc     string
		xp       int
		progress int
		target   int
	}{
		{"first_claim", "First Claim", "swarm", "Complete your first atomic 3-column Kanban swarm task.", 50, op.TotalTasksCompleted, 1},
		{"swarm_commander", "Swarm Commander", "swarm", "Coordinate 5+ specialized colony agents in parallel.", 150, op.TotalAgentsSpawned, 5},
		{"zero_collision_hive", "Zero-Collision Hive", "swarm", "Execute 10+ atomic swarm tasks with clean handoffs.", 250, op.TotalTasksCompleted, 10},
		{"chain_alchemist", "Chain Alchemist", "exploit", "Escalate low/medium signals into a verified multi-hop chain.", 200, op.TotalChainsVerified, 1},
		{"zero_fp_guardian", "Zero-FP Guardian", "exploit", "Validate 3+ deterministic HTTP proofs with 0% false positives.", 300, op.TotalVerifiedProofs, 3},
		{"wisdom_keeper", "Wisdom Keeper", "self_heal", "Contribute 3+ global cheat-sheet lessons to _global/LESSONS.md.", 150, op.TotalLessonsSaved, 3},
		{"rci_architect", "RCI² Architect", "self_heal", "Run 2+ closed-loop recursive harness improvement cycles.", 250, op.TotalRCICycles, 2},
		{"positive_ev_sovereign", "Positive-EV Sovereign", "business", "Capture $5,000+ in verified expected value across campaigns.", 500, int(op.TotalEVUSD), 5000},
	}
	out := make([]Achievement, 0, len(defs))
	for _, d := range defs {
		prog := min(max(0, d.progress), d.target)
		unlocked := d.progress >= d.target
		unlockedUTC := ""
		if unlocked && unlockTimes != nil {
			unlockedUTC = unlockTimes[d.id]
		}
		out = append(out, Achievement{
			ID:          d.id,
			Name:        d.name,
			Branch:      d.branch,
			Description: d.desc,
			XPReward:    d.xp,
			Unlocked:    unlocked,
			Progress:    prog,
			Target:      d.target,
			UnlockedUTC: unlockedUTC,
		})
	}
	return out
}

func sortedAgentProfiles(rec *fleetRecord, now time.Time) []AgentProfile {
	if rec == nil || len(rec.Agents) == 0 {
		return []AgentProfile{}
	}
	out := make([]AgentProfile, 0, len(rec.Agents))
	for _, p := range rec.Agents {
		cp := p
		if !isAgentRecentlyActive(cp, now) && cp.Status == "working" {
			cp.Status = "idle"
		}
		enrichAgentDerivedFields(&cp)
		out = append(out, cp)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].XP != out[j].XP {
			return out[i].XP > out[j].XP
		}
		if out[i].TasksCompleted != out[j].TasksCompleted {
			return out[i].TasksCompleted > out[j].TasksCompleted
		}
		return out[i].AgentID < out[j].AgentID
	})
	return out
}

func enrichAgentDerivedFields(p *AgentProfile) {
	p.Level, p.NextLevelXP = computeLevel(p.XP)
	p.Title = agentRankTitle(p.Role, p.Level)
	p.Avatar = BuildProceduralAvatar(p.AgentID, p.Role, p.Level)
}

// BuildProceduralAvatar generates a deterministic procedural pixel-art character specification from identity, role, and level.
func BuildProceduralAvatar(identity, role string, level int) AvatarSpec {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(identity)) + "|" + strings.ToLower(strings.TrimSpace(role))))
	seedHex := hex.EncodeToString(sum[:4])
	palettes := []string{"emerald", "cyan", "amber", "violet", "rose", "cobalt", "gold"}
	archetypes := map[string]string{
		RoleScout:     "cyber_fox",
		RoleForager:   "hive_bee",
		RoleAlchemist: "alchemist_mage",
		RoleCritic:    "neon_owl",
		RoleGuard:     "guardian_knight",
		"commander":   "sovereign_commander",
	}
	accessories := []string{"visor", "antennae", "monocle", "cloak", "antenna_pack", "halo", "crown"}

	arch := archetypes[strings.ToLower(strings.TrimSpace(role))]
	if arch == "" {
		arch = "matrix_bot"
	}
	pal := palettes[int(sum[4])%len(palettes)]
	accIdx := int(sum[5]) % 5
	if level >= 6 {
		accIdx = 6 // crown unlocked at Matrix Architect+
	} else if level >= 4 {
		accIdx = 5 // halo unlocked at Chain Alchemist+
	}
	return AvatarSpec{
		Seed:       seedHex,
		Palette:    pal,
		Archetype:  arch,
		Accessory:  accessories[accIdx],
		ClassTitle: agentRankTitle(role, level),
	}
}

func computeLevel(xp int) (int, int) {
	if xp < 0 {
		xp = 0
	}
	lvl := 1 + int(math.Floor(math.Sqrt(float64(xp)/100.0)))
	nextXP := lvl * lvl * 100
	return lvl, nextXP
}

func operatorRankTitle(level int) string {
	switch {
	case level >= 10:
		return "Hive Sovereign"
	case level >= 8:
		return "Colony Overlord"
	case level >= 6:
		return "Matrix Architect"
	case level >= 4:
		return "Swarm Tactician"
	case level >= 2:
		return "Colony Captain"
	default:
		return "Home Operator"
	}
}

func agentRankTitle(role string, level int) string {
	if strings.EqualFold(role, "commander") {
		return operatorRankTitle(level)
	}
	prefix := "Novice"
	switch {
	case level >= 8:
		prefix = "Grandmaster"
	case level >= 6:
		prefix = "Architect"
	case level >= 4:
		prefix = "Master"
	case level >= 2:
		prefix = "Veteran"
	}
	base := "Forager"
	switch normalizeRole(role) {
	case RoleScout:
		base = "Scout"
	case RoleAlchemist:
		base = "Alchemist"
	case RoleCritic:
		base = "Critic"
	case RoleGuard:
		base = "Guard"
	}
	return prefix + " " + base
}

func xpForCompletedTask(priority string) int {
	switch normalizePriority(priority) {
	case "P0":
		return xpTaskCompletedP0
	case "P1":
		return xpTaskCompletedP1
	default:
		return xpTaskCompletedP2
	}
}

func isAgentRecentlyActive(p AgentProfile, now time.Time) bool {
	if p.Status == "working" && p.CurrentTaskID != "" {
		return true
	}
	if p.LastSeenUTC == "" {
		return false
	}
	ts, err := time.Parse(time.RFC3339, p.LastSeenUTC)
	if err != nil {
		return false
	}
	return now.Sub(ts) <= activeAgentWindow
}

func normalizeAgentStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "working", "active", "busy":
		return "working"
	case "blocked", "stuck":
		return "blocked"
	case "idle", "done", "resting":
		return "idle"
	default:
		return ""
	}
}

func evictOldestIdleAgent(agents map[string]AgentProfile) {
	var evictKey string
	var oldestTS string
	for k, v := range agents {
		if evictKey == "" || (v.Status == "idle" && agents[evictKey].Status != "idle") ||
			(v.Status == agents[evictKey].Status && v.LastSeenUTC < oldestTS) {
			evictKey = k
			oldestTS = v.LastSeenUTC
		}
	}
	if evictKey != "" {
		delete(agents, evictKey)
	}
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

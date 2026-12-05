// Package rpg manages procedural pixel-art swarm avatars, XP/level curves, achievements, and coalesced fleet telemetry persistence.
package rpg

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"sort"
	"strings"
	"time"
)

const (
	// ChainVerifiedXP is the XP bonus awarded when a multi-hop vulnerability chain is verified.
	ChainVerifiedXP = 200

	maxTrackedAgents   = 256
	maxLevelXP         = 1_000_000_000
	maxCounterInt      = 1_000_000_000
	maxMetricFloat     = 1e12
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

// ActivityInput reports an incremental execution event for an agent to update RPG XP and business analytics.
type ActivityInput struct {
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

// BuildProceduralAvatar generates a deterministic procedural pixel-art character specification from identity, role, and level.
func BuildProceduralAvatar(identity, role string, level int) AvatarSpec {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(identity)) + "|" + strings.ToLower(strings.TrimSpace(role))))
	seedHex := hex.EncodeToString(sum[:4])
	palettes := []string{"emerald", "cyan", "amber", "violet", "rose", "cobalt", "gold"}
	archetypes := map[string]string{
		"scout":     "cyber_fox",
		"forager":   "hive_bee",
		"alchemist": "alchemist_mage",
		"critic":    "neon_owl",
		"guard":     "guardian_knight",
		"commander": "sovereign_commander",
	}
	accessories := []string{"visor", "antennae", "monocle", "cloak", "antenna_pack", "halo", "crown"}

	arch := archetypes[strings.ToLower(strings.TrimSpace(role))]
	if arch == "" {
		arch = "matrix_bot"
	}
	pal := palettes[int(sum[4])%len(palettes)]
	accIdx := int(sum[5]) % 5
	if level >= 6 {
		accIdx = 6
	} else if level >= 4 {
		accIdx = 5
	}
	return AvatarSpec{
		Seed:       seedHex,
		Palette:    pal,
		Archetype:  arch,
		Accessory:  accessories[accIdx],
		ClassTitle: agentRankTitle(role, level),
	}
}

// FindingXP returns the XP reward for recording a finding of a given severity.
func FindingXP(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "high", "crit", "critical":
		return xpFindingHigh
	case "med", "medium", "moderate":
		return xpFindingMedium
	default:
		return xpFindingLow
	}
}

// XPForCompletedTask returns the XP reward for completing a Kanban task by priority.
func XPForCompletedTask(priority string) int {
	switch strings.ToUpper(strings.TrimSpace(priority)) {
	case "P0", "CRITICAL", "CRIT", "URGENT":
		return xpTaskCompletedP0
	case "P1", "HIGH":
		return xpTaskCompletedP1
	default:
		return xpTaskCompletedP2
	}
}

// HandoffXP returns the XP reward for cleanly handing off a Kanban task.
func HandoffXP() int { return xpSwarmHandoff }

// ClaimXP returns the XP reward for claiming a Kanban task.
func ClaimXP() int { return xpTaskClaimed }

// FirstNonEmpty returns the first trimmed non-empty string among vals.
func FirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func buildOperatorProfile(rec *fleetRecord, lessonsSaved int, now time.Time) OperatorProfile {
	if rec == nil {
		rec = defaultFleetRecord()
	}
	op := OperatorProfile{
		OperatorName:        FirstNonEmpty(rec.OperatorName, "Hive Operator"),
		TotalAgentsSpawned:  clampNonNegInt(rec.Archived.AgentsSpawned),
		TotalSessions:       clampNonNegInt(rec.Archived.Sessions),
		TotalTasksClaimed:   clampNonNegInt(rec.Archived.TasksClaimed),
		TotalTasksCompleted: clampNonNegInt(rec.Archived.TasksCompleted),
		TotalMessages:       clampNonNegInt(rec.Archived.Messages),
		TotalDurationSec:    clampPositive(rec.Archived.DurationSec),
		TotalTokens:         clampNonNegInt(rec.Archived.Tokens),
		TotalCostUSD:        clampPositive(rec.Archived.CostUSD),
		TotalVerifiedProofs: clampNonNegInt(rec.Archived.VerifiedProofs),
		TotalChainsVerified: clampNonNegInt(rec.Archived.ChainsVerified),
		TotalLessonsSaved:   clampNonNegInt(lessonsSaved),
		TotalRCICycles:      clampNonNegInt(rec.Archived.RCICycles),
		TotalEVUSD:          clampPositive(rec.Archived.EVUSD),
		UpdatedUTC:          rec.UpdatedUTC,
	}
	activityXP := clampNonNegInt(rec.Archived.XP)
	for _, a := range rec.Agents {
		op.TotalAgentsSpawned = addClampedInt(op.TotalAgentsSpawned, 1)
		if isAgentRecentlyActive(a, now) {
			op.ActiveAgents++
		}
		op.TotalSessions = addClampedInt(op.TotalSessions, a.SessionsLaunched)
		op.TotalTasksClaimed = addClampedInt(op.TotalTasksClaimed, a.TasksClaimed)
		op.TotalTasksCompleted = addClampedInt(op.TotalTasksCompleted, a.TasksCompleted)
		op.TotalMessages = addClampedInt(op.TotalMessages, a.MessagesSent)
		op.TotalDurationSec += clampPositive(a.DurationSec)
		op.TotalTokens = addClampedInt(op.TotalTokens, a.TokensUsed)
		op.TotalCostUSD += clampPositive(a.CostUSD)
		op.TotalVerifiedProofs = addClampedInt(op.TotalVerifiedProofs, a.VerifiedProofs)
		op.TotalChainsVerified = addClampedInt(op.TotalChainsVerified, a.ChainsVerified)
		op.TotalRCICycles = addClampedInt(op.TotalRCICycles, a.RCICycles)
		op.TotalEVUSD += clampPositive(a.EVCapturedUSD)
		activityXP = addClampedInt(activityXP, a.XP)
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
			bonusXP = addClampedInt(bonusXP, ach.XPReward)
		}
	}
	op.XP = addClampedInt(activityXP, bonusXP)
	op.Level, op.NextLevelXP = computeLevel(op.XP)
	op.Title = operatorRankTitle(op.Level)
	op.Avatar = BuildProceduralAvatar(FirstNonEmpty(rec.OperatorSeed, op.OperatorName), "commander", op.Level)
	return op
}

func evaluateAchievements(op OperatorProfile, unlockTimes map[string]string) []Achievement {
	evProgress := 0
	if op.TotalEVUSD >= 5000 {
		evProgress = 5000
	} else if op.TotalEVUSD > 0 {
		evProgress = int(op.TotalEVUSD)
	}
	defs := []struct {
		id, name, branch, desc string
		xp, progress, target   int
	}{
		{"first_claim", "First Claim", "swarm", "Complete your first atomic 3-column Kanban swarm task.", 50, op.TotalTasksCompleted, 1},
		{"swarm_commander", "Swarm Commander", "swarm", "Coordinate 5+ specialized colony agents in parallel.", 150, op.TotalAgentsSpawned, 5},
		{"zero_collision_hive", "Zero-Collision Hive", "swarm", "Execute 10+ atomic swarm tasks with clean handoffs.", 250, op.TotalTasksCompleted, 10},
		{"chain_alchemist", "Chain Alchemist", "exploit", "Escalate low/medium signals into a verified multi-hop chain.", 200, op.TotalChainsVerified, 1},
		{"zero_fp_guardian", "Zero-FP Guardian", "exploit", "Validate 3+ deterministic HTTP proofs with 0% false positives.", 300, op.TotalVerifiedProofs, 3},
		{"wisdom_keeper", "Wisdom Keeper", "self_heal", "Contribute 3+ global cheat-sheet lessons to _global/LESSONS.md.", 150, op.TotalLessonsSaved, 3},
		{"rci_architect", "RCI² Architect", "self_heal", "Run 2+ closed-loop recursive harness improvement cycles.", 250, op.TotalRCICycles, 2},
		{"positive_ev_sovereign", "Positive-EV Sovereign", "business", "Capture $5,000+ in verified expected value across campaigns.", 500, evProgress, 5000},
	}
	out := make([]Achievement, 0, len(defs))
	for _, d := range defs {
		unlockedUTC := ""
		if unlockTimes != nil {
			unlockedUTC = unlockTimes[d.id]
		}
		unlocked := d.progress >= d.target || unlockedUTC != ""
		prog := min(max(0, d.progress), d.target)
		if unlocked {
			prog = d.target
		}
		out = append(out, Achievement{
			ID: d.id, Name: d.name, Branch: d.branch, Description: d.desc,
			XPReward: d.xp, Unlocked: unlocked, Progress: prog, Target: d.target, UnlockedUTC: unlockedUTC,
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

func computeLevel(xp int) (int, int) {
	xp = min(max(0, xp), maxLevelXP)
	lvl := 1 + int(math.Floor(math.Sqrt(float64(xp)/100.0)))
	return lvl, lvl * lvl * 100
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
	case "scout":
		base = "Scout"
	case "alchemist":
		base = "Alchemist"
	case "critic":
		base = "Critic"
	case "guard":
		base = "Guard"
	}
	return prefix + " " + base
}

func normalizeRole(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "scout":
		return "scout"
	case "forager":
		return "forager"
	case "alchemist":
		return "alchemist"
	case "critic":
		return "critic"
	case "guard":
		return "guard"
	default:
		return ""
	}
}

func firstNonEmptyRole(vals ...string) string {
	for _, v := range vals {
		if r := normalizeRole(v); r != "" {
			return r
		}
	}
	return "forager"
}

func isAgentRecentlyActive(p AgentProfile, now time.Time) bool {
	if p.LastSeenUTC == "" {
		return false
	}
	ts, err := time.Parse(time.RFC3339, p.LastSeenUTC)
	return err == nil && now.Sub(ts) <= activeAgentWindow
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

func evictOldestIdleAgent(agents map[string]AgentProfile) (AgentProfile, bool) {
	var evictKey string
	var evictProf AgentProfile
	evictRank := 3
	for k, v := range agents {
		r := 2
		switch v.Status {
		case "idle":
			r = 0
		case "blocked":
			r = 1
		}
		if evictKey == "" || r < evictRank || (r == evictRank && v.LastSeenUTC < evictProf.LastSeenUTC) || (r == evictRank && v.LastSeenUTC == evictProf.LastSeenUTC && k < evictKey) {
			evictKey, evictProf, evictRank = k, v, r
		}
	}
	if evictKey == "" {
		return AgentProfile{}, false
	}
	delete(agents, evictKey)
	return evictProf, true
}

func clampPositive(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	return min(v, maxMetricFloat)
}

func roundMetric(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	v = min(max(v, -maxMetricFloat), maxMetricFloat)
	scaled := math.Round(v * 1000)
	if math.IsInf(scaled, 0) || math.IsNaN(scaled) {
		return 0
	}
	return scaled / 1000
}

func clampNonNegInt(v int) int {
	return min(max(0, v), maxCounterInt)
}

func addClampedInt(cur, delta int) int {
	c, d := clampNonNegInt(cur), clampNonNegInt(delta)
	if d > maxCounterInt-c {
		return maxCounterInt
	}
	return c + d
}

func addMulClampedInt(cur, count, weight int) int {
	if count <= 0 || weight <= 0 {
		return clampNonNegInt(cur)
	}
	if count > maxLevelXP/weight {
		return maxLevelXP
	}
	return min(maxLevelXP, addClampedInt(cur, count*weight))
}

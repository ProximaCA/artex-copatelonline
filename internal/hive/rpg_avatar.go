package hive

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"sort"
	"strings"
	"time"
)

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

func buildOperatorProfile(rec *fleetRecord, lessonsSaved int, now time.Time) OperatorProfile {
	if rec == nil {
		rec = defaultFleetRecord()
	}
	op := OperatorProfile{
		OperatorName:        firstNonEmptyString(rec.OperatorName, "Hive Operator"),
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
	op.Avatar = BuildProceduralAvatar(firstNonEmptyString(rec.OperatorSeed, op.OperatorName), "commander", op.Level)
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
	if xp > maxLevelXP {
		xp = maxLevelXP
	}
	lvl := 1 + int(math.Floor(math.Sqrt(float64(xp)/100.0)))
	nextXP := lvl * lvl * 100
	return lvl, nextXP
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

func agentEvictStatusRank(status string) int {
	switch status {
	case "idle":
		return 0
	case "blocked":
		return 1
	default:
		return 2
	}
}

func evictOldestIdleAgent(agents map[string]AgentProfile) (AgentProfile, bool) {
	var evictKey string
	var evictProf AgentProfile
	evictRank := 3
	for k, v := range agents {
		r := agentEvictStatusRank(v.Status)
		if evictKey == "" ||
			r < evictRank ||
			(r == evictRank && v.LastSeenUTC < evictProf.LastSeenUTC) ||
			(r == evictRank && v.LastSeenUTC == evictProf.LastSeenUTC && k < evictKey) {
			evictKey = k
			evictProf = v
			evictRank = r
		}
	}
	if evictKey == "" {
		return AgentProfile{}, false
	}
	delete(agents, evictKey)
	return evictProf, true
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

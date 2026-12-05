package rpg

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/hive/lessons"
)

const (
	fleetBatchWindow = 500 * time.Microsecond
	fleetBatchMaxOps = 64
)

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

type fleetCommitReq struct {
	seq      uint64
	snap     *fleetRecord
	syncFile bool
	done     chan error
}

// FleetManager manages agent RPG state and coalesced leader-follower persistence to _global/agents.json.
type FleetManager struct {
	baseDir string

	mu             sync.Mutex
	fleet          *fleetRecord
	loaded         bool
	seq            uint64
	lastPersistErr error

	// Leader-follower batching decouples _global/agents.json fsyncs from concurrent board & tool writes.
	flushMu        sync.Mutex
	batchWindow    time.Duration
	pending        []*fleetCommitReq
	flushing       bool
	flushNow       chan struct{}
	flushWaiters   []chan struct{}
	ioMu           sync.Mutex
	lastWrittenSeq uint64
	needsSync      bool
}

// NewFleetManager creates a decoupled, thread-safe FleetManager optionally backed by baseDir.
func NewFleetManager(baseDir string) *FleetManager {
	return &FleetManager{
		baseDir:     strings.TrimSpace(baseDir),
		batchWindow: fleetBatchWindow,
		flushNow:    make(chan struct{}, 1),
	}
}

// SetBatchWindow configures the coalescing window duration (0 flushes synchronously).
func (f *FleetManager) SetBatchWindow(d time.Duration) {
	if f == nil {
		return
	}
	f.flushMu.Lock()
	if d < 0 {
		d = 0
	}
	f.batchWindow = d
	f.flushMu.Unlock()
}

// LastPersistError returns the most recent disk write error encountered by FleetManager.
func (f *FleetManager) LastPersistError() error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastPersistErr
}

// RecordActivity records a single agent/operator activity update, coalescing disk flushes under high concurrency.
func (f *FleetManager) RecordActivity(in ActivityInput, lessonsCount int) error {
	return f.RecordBatch([]ActivityInput{in}, "", "", lessonsCount, true)
}

// RecordBoardUpdates applies an atomic batch of activity updates and optional previous-owner task clearance in one lock/flush.
func (f *FleetManager) RecordBoardUpdates(activities []ActivityInput, clearAgentID, clearTaskID string, lessonsCount int) error {
	return f.RecordBatch(activities, clearAgentID, clearTaskID, lessonsCount, false)
}

// RecordBatch applies activities and optional clearAgentID/clearTaskID under one lock, committing via coalesced leader-follower flush.
func (f *FleetManager) RecordBatch(activities []ActivityInput, clearAgentID, clearTaskID string, lessonsCount int, immediate bool) error {
	if f == nil {
		return errors.New("fleet manager is not configured")
	}
	cleanClear := lessons.SanitizeIdentifier(clearAgentID, 64)
	hasWork := cleanClear != ""
	for _, in := range activities {
		if lessons.SanitizeIdentifier(in.AgentID, 64) != "" || lessons.SanitizeText(in.OperatorName, 64) != "" {
			hasWork = true
			break
		}
	}
	if !hasWork {
		return nil
	}

	f.mu.Lock()
	if err := f.loadReadOnlyLocked(); err != nil {
		f.mu.Unlock()
		return err
	}
	nowUTC := time.Now().UTC().Format(time.RFC3339)
	changed := false
	for _, in := range activities {
		if applyActivityLocked(f.fleet, in, nowUTC) {
			changed = true
		}
	}
	if cleanClear != "" && applyClearTaskLocked(f.fleet, cleanClear, clearTaskID) {
		changed = true
	}
	if !changed {
		f.mu.Unlock()
		return nil
	}
	f.fleet.UpdatedUTC = nowUTC
	op := buildOperatorProfile(f.fleet, lessonsCount, time.Now().UTC())
	if f.fleet.AchievementUnlocked == nil {
		f.fleet.AchievementUnlocked = make(map[string]string)
	}
	for _, ach := range op.Achievements {
		if ach.Unlocked && f.fleet.AchievementUnlocked[ach.ID] == "" {
			f.fleet.AchievementUnlocked[ach.ID] = nowUTC
		}
	}
	f.seq++
	seq := f.seq
	snap := cloneFleetRecord(f.fleet)
	f.mu.Unlock()

	if f.baseDir == "" {
		return nil
	}
	if err := f.commitSnapshot(seq, snap, immediate); err != nil {
		f.mu.Lock()
		f.loaded = false
		f.fleet = nil
		f.lastPersistErr = err
		f.mu.Unlock()
		return err
	}
	return nil
}

// MarkAchievementUnlocked ensures achID has a persisted unlock timestamp in _global/agents.json.
func (f *FleetManager) MarkAchievementUnlocked(achID, nowUTC string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	if err := f.loadReadOnlyLocked(); err != nil || f.fleet == nil {
		f.mu.Unlock()
		return
	}
	if f.fleet.AchievementUnlocked == nil {
		f.fleet.AchievementUnlocked = make(map[string]string)
	}
	if f.fleet.AchievementUnlocked[achID] != "" {
		f.mu.Unlock()
		return
	}
	f.fleet.AchievementUnlocked[achID] = nowUTC
	f.fleet.UpdatedUTC = nowUTC
	f.seq++
	seq := f.seq
	snap := cloneFleetRecord(f.fleet)
	f.mu.Unlock()

	if f.baseDir != "" {
		if err := f.commitSnapshot(seq, snap, false); err != nil {
			f.mu.Lock()
			f.loaded = false
			f.fleet = nil
			f.lastPersistErr = err
			f.mu.Unlock()
		}
	}
}

// Flush drains any pending coalesced _global/agents.json writes and fsyncs before reads or shutdown.
func (f *FleetManager) Flush() {
	if f == nil || f.baseDir == "" {
		return
	}
	f.flushMu.Lock()
	hasPending := f.flushing || len(f.pending) > 0
	var done chan struct{}
	shouldLead := false
	if hasPending {
		done = make(chan struct{})
		f.flushWaiters = append(f.flushWaiters, done)
		select {
		case f.flushNow <- struct{}{}:
		default:
		}
		shouldLead = !f.flushing
		if shouldLead {
			f.flushing = true
		}
	}
	f.flushMu.Unlock()

	if shouldLead {
		f.runLeaderLoop()
	}
	if done != nil {
		<-done
	}
	f.ioMu.Lock()
	if f.needsSync {
		path := filepath.Join(f.baseDir, lessons.GlobalDirName, "agents.json")
		if fd, err := os.Open(path); err == nil {
			_ = fd.Sync()
			_ = fd.Close()
		}
		f.needsSync = false
	}
	f.ioMu.Unlock()
}

// Query returns the operator RPG profile, optional agent sheet, and sorted leaderboard strictly read-only.
func (f *FleetManager) Query(agentID string, lessonsCount int, now time.Time) (ProfileQueryResult, error) {
	if f == nil {
		return ProfileQueryResult{}, errors.New("fleet manager is not configured")
	}
	f.Flush()
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadReadOnlyLocked(); err != nil {
		return ProfileQueryResult{}, err
	}
	op := buildOperatorProfile(f.fleet, lessonsCount, now)
	board := sortedAgentProfiles(f.fleet, now)
	res := ProfileQueryResult{Action: "profile", Operator: op, Leaderboard: board}
	cleanID := lessons.SanitizeIdentifier(agentID, 64)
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

// SnapshotOverview returns the operator profile and sorted agents strictly read-only.
func (f *FleetManager) SnapshotOverview(lessonsCount int, now time.Time) (OperatorProfile, []AgentProfile, error) {
	if f == nil {
		return OperatorProfile{}, nil, errors.New("fleet manager is not configured")
	}
	f.Flush()
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadReadOnlyLocked(); err != nil {
		return OperatorProfile{}, nil, err
	}
	return buildOperatorProfile(f.fleet, lessonsCount, now), sortedAgentProfiles(f.fleet, now), nil
}

func (f *FleetManager) commitSnapshot(seq uint64, snap *fleetRecord, immediate bool) error {
	req := &fleetCommitReq{seq: seq, snap: snap, syncFile: immediate, done: make(chan error, 1)}
	f.flushMu.Lock()
	f.pending = append(f.pending, req)
	shouldLead := !f.flushing
	if shouldLead {
		f.flushing = true
	}
	if immediate || len(f.pending) >= fleetBatchMaxOps {
		select {
		case f.flushNow <- struct{}{}:
		default:
		}
	}
	f.flushMu.Unlock()

	if shouldLead {
		f.runLeaderLoop()
	}
	return <-req.done
}

func (f *FleetManager) runLeaderLoop() {
	firstPass := true
	for {
		f.flushMu.Lock()
		window := f.batchWindow
		readyNow := !firstPass || len(f.pending) >= fleetBatchMaxOps || window <= 0 || len(f.flushWaiters) > 0
		f.flushMu.Unlock()
		firstPass = false

		if !readyNow {
			timer := time.NewTimer(window)
			select {
			case <-f.flushNow:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-timer.C:
			}
		}

		f.flushMu.Lock()
		batch := f.pending
		f.pending = nil
		waiters := f.flushWaiters
		f.flushWaiters = nil
		f.flushMu.Unlock()

		if len(batch) > 0 {
			latest := batch[0]
			wantSync := latest.syncFile
			for _, req := range batch[1:] {
				if req.seq >= latest.seq {
					latest = req
				}
				if req.syncFile {
					wantSync = true
				}
			}
			f.ioMu.Lock()
			var err error
			if latest.seq > f.lastWrittenSeq {
				err = persistFleetRecord(f.baseDir, latest.snap, wantSync)
				if err == nil {
					f.lastWrittenSeq = latest.seq
					f.needsSync = !wantSync
				}
			} else if wantSync && f.needsSync {
				path := filepath.Join(f.baseDir, lessons.GlobalDirName, "agents.json")
				if fd, oErr := os.Open(path); oErr == nil {
					_ = fd.Sync()
					_ = fd.Close()
					f.needsSync = false
				}
			}
			f.ioMu.Unlock()
			for _, req := range batch {
				req.done <- err
			}
		}
		for _, ch := range waiters {
			close(ch)
		}

		f.flushMu.Lock()
		if len(f.pending) == 0 && len(f.flushWaiters) == 0 {
			f.flushing = false
			f.flushMu.Unlock()
			return
		}
		f.flushMu.Unlock()
	}
}

func (f *FleetManager) loadReadOnlyLocked() error {
	if f.loaded && f.fleet != nil {
		return nil
	}
	def := defaultFleetRecord()
	if f.baseDir == "" {
		f.fleet = def
		f.loaded = true
		return nil
	}
	path := filepath.Join(f.baseDir, lessons.GlobalDirName, "agents.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		f.fleet = def
		f.loaded = true
		return nil
	}
	if err != nil {
		return lessons.SafeStorageErr(ErrProfileStorage, "read", "_global/agents.json", err)
	}
	var loaded fleetRecord
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return lessons.SafeStorageErr(ErrProfileStorage, "corrupt", "_global/agents.json", err)
	}
	f.fleet = sanitizeLoadedFleet(loaded)
	f.loaded = true
	return nil
}

func persistFleetRecord(baseDir string, rec *fleetRecord, syncFile bool) error {
	if baseDir == "" || rec == nil {
		return nil
	}
	dir := filepath.Join(baseDir, lessons.GlobalDirName)
	dirExisted := false
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		dirExisted = true
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return lessons.SafeStorageErr(ErrProfileStorage, "mkdir", "_global", err)
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		if !dirExisted {
			_ = os.Remove(dir)
		}
		return lessons.SafeStorageErr(ErrProfileStorage, "marshal", "_global/agents.json", err)
	}
	path := filepath.Join(dir, "agents.json")
	if syncFile {
		err = lessons.WriteFileAtomic(path, append(raw, '\n'))
	} else {
		err = writeFileAtomicRename(path, append(raw, '\n'))
	}
	if err != nil {
		if !dirExisted {
			_ = os.Remove(dir)
		}
		return lessons.SafeStorageErr(ErrProfileStorage, "write", "_global/agents.json", err)
	}
	return nil
}

func writeFileAtomicRename(targetPath string, content []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(targetPath), ".copatel-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func applyActivityLocked(rec *fleetRecord, in ActivityInput, nowUTC string) bool {
	agentID := lessons.SanitizeIdentifier(in.AgentID, 64)
	opName := lessons.SanitizeText(in.OperatorName, 64)
	if agentID == "" && opName == "" {
		return false
	}
	if opName != "" {
		rec.OperatorName = opName
	}
	if agentID == "" {
		return true
	}
	prof, exists := rec.Agents[agentID]
	if !exists {
		if len(rec.Agents) >= maxTrackedAgents {
			if evicted, ok := evictOldestIdleAgent(rec.Agents); ok {
				archiveEvictedAgent(&rec.Archived, evicted)
			}
		}
		prof = AgentProfile{
			AgentID:      agentID,
			Role:         firstNonEmptyRole(in.Role, "forager"),
			Status:       "working",
			FirstSeenUTC: nowUTC,
		}
	} else if r := normalizeRole(in.Role); r != "" {
		prof.Role = r
	}
	if st := normalizeAgentStatus(in.Status); st != "" {
		prof.Status = st
	}
	if proj := lessons.SanitizeIdentifier(in.CurrentProject, 80); proj != "" {
		prof.CurrentProject = proj
	} else if proj := lessons.SanitizeIdentifier(in.ProjectSlug, 80); proj != "" {
		prof.CurrentProject = proj
	}
	if in.ClearTask {
		prof.CurrentTaskID = ""
		prof.CurrentTaskTitle = ""
	} else {
		if tid := lessons.SanitizeIdentifier(in.CurrentTaskID, 32); tid != "" {
			prof.CurrentTaskID = tid
		}
		if title := lessons.SanitizeText(in.CurrentTaskTitle, 140); title != "" {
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
		xpGain = addMulClampedInt(xpGain, chainsDelta, ChainVerifiedXP)
		xpGain = addMulClampedInt(xpGain, lessonsDelta, xpLessonRecorded)
		xpGain = addMulClampedInt(xpGain, rciDelta, xpRCICycleExecuted)
	}
	if xpGain > 0 {
		prof.XP = addClampedInt(prof.XP, xpGain)
	}
	prof.LastSeenUTC = nowUTC
	enrichAgentDerivedFields(&prof)
	rec.Agents[agentID] = prof
	return true
}

func applyClearTaskLocked(rec *fleetRecord, cleanID, taskID string) bool {
	prof, exists := rec.Agents[cleanID]
	if !exists {
		return false
	}
	if taskID != "" && prof.CurrentTaskID != "" && !strings.EqualFold(prof.CurrentTaskID, taskID) {
		return false
	}
	if prof.CurrentTaskID == "" && prof.CurrentTaskTitle == "" && prof.Status == "idle" {
		return false
	}
	prof.CurrentTaskID = ""
	prof.CurrentTaskTitle = ""
	if prof.Status == "working" || prof.Status == "blocked" {
		prof.Status = "idle"
	}
	rec.Agents[cleanID] = prof
	return true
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
	if name := lessons.SanitizeText(in.OperatorName, 64); name != "" {
		out.OperatorName = name
	}
	if seed := lessons.SanitizeIdentifier(in.OperatorSeed, 64); seed != "" {
		out.OperatorSeed = seed
	}
	if ts := lessons.SanitizeRFC3339(in.UpdatedUTC); ts != "" {
		out.UpdatedUTC = ts
	}
	for k, v := range in.AchievementUnlocked {
		ck := lessons.SanitizeIdentifier(k, 48)
		ct := lessons.SanitizeRFC3339(v)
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
		id := lessons.SanitizeIdentifier(p.AgentID, 64)
		if id == "" {
			id = lessons.SanitizeIdentifier(rawKey, 64)
		}
		if id == "" {
			continue
		}
		p.AgentID = id
		p.Role = firstNonEmptyRole(p.Role, "forager")
		p.Status = FirstNonEmpty(normalizeAgentStatus(p.Status), "idle")
		p.CurrentProject = lessons.SanitizeIdentifier(p.CurrentProject, 80)
		p.CurrentTaskID = lessons.SanitizeIdentifier(p.CurrentTaskID, 32)
		p.CurrentTaskTitle = lessons.SanitizeText(p.CurrentTaskTitle, 140)
		p.FirstSeenUTC = lessons.SanitizeRFC3339(p.FirstSeenUTC)
		p.LastSeenUTC = lessons.SanitizeRFC3339(p.LastSeenUTC)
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

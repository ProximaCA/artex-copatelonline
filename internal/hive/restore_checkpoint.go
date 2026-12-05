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

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
)

// SavedBranchState captures M3 branch progress and circuit-breaker counters across worker restarts.
type SavedBranchState struct {
	Turns      int      `json:"turns"`
	Tokens     int64    `json:"tokens"`
	Stalled    int      `json:"stalled"`
	Tripped    bool     `json:"tripped,omitempty"`
	Hypotheses []string `json:"hypotheses,omitempty"`
}

// SavedSessionState persists Wave-1/Wave-2 spend, SwarmPlan, and M3 branch telemetry for warm session restoration.
type SavedSessionState struct {
	SessionID          string                      `json:"session_id,omitempty"`
	Plan               planner.SwarmPlan           `json:"plan"`
	InitialWave1CapUSD float64                     `json:"initial_wave1_cap_usd,omitempty"`
	InitialWave1Share  float64                     `json:"initial_wave1_share,omitempty"`
	Wave1SpentUSD      float64                     `json:"wave1_spent_usd,omitempty"`
	Wave2SpentUSD      float64                     `json:"wave2_spent_usd,omitempty"`
	Branches           map[string]SavedBranchState `json:"branches,omitempty"`
	BanditSnapshot     *bandit.Snapshot            `json:"bandit_snapshot,omitempty"`
	DispatchedToARTEX  bool                        `json:"dispatched_to_artex,omitempty"`
	ARTEXTaskID        string                      `json:"artex_task_id,omitempty"`
}

// ExplorationCheckpoint stores persisted lineage and resumption metadata for one exploration_id.
type ExplorationCheckpoint struct {
	ExplorationID   string             `json:"exploration_id"`
	ProjectSlug     string             `json:"project_slug"`
	TargetURL       string             `json:"target_url,omitempty"`
	TaskMode        string             `json:"task_mode,omitempty"`
	LastSessionID   string             `json:"last_session_id,omitempty"`
	Iteration       int                `json:"iteration"`
	IssuedUTC       string             `json:"issued_utc"`
	ExpiresUnix     int64              `json:"expires_unix"`
	ExpiresUTC      string             `json:"expires_utc"`
	LastActivityUTC string             `json:"last_activity_utc"`
	ActivitySummary string             `json:"activity_summary,omitempty"`
	SessionState    *SavedSessionState `json:"session_state,omitempty"`
	BanditSnapshot  *bandit.Snapshot   `json:"bandit_snapshot,omitempty"`
}

// MarshalJSON encodes ExplorationCheckpoint while omitting the redundant top-level bandit_snapshot when session_state already carries it.
func (cp ExplorationCheckpoint) MarshalJSON() ([]byte, error) {
	type alias ExplorationCheckpoint
	wire := alias(cp)
	if wire.SessionState != nil && wire.SessionState.BanditSnapshot != nil {
		wire.BanditSnapshot = nil
	}
	return json.Marshal(wire)
}

// UnmarshalJSON decodes ExplorationCheckpoint and mirrors session_state.bandit_snapshot onto BanditSnapshot for backward-compatible callers.
func (cp *ExplorationCheckpoint) UnmarshalJSON(data []byte) error {
	type alias ExplorationCheckpoint
	if err := json.Unmarshal(data, (*alias)(cp)); err != nil {
		return err
	}
	if cp.BanditSnapshot == nil && cp.SessionState != nil && cp.SessionState.BanditSnapshot != nil {
		cp.BanditSnapshot = cloneBanditSnapshot(cp.SessionState.BanditSnapshot)
	}
	return nil
}

// WarmContext delivers all accumulated facts, routes, open leads, chain hypotheses, Kanban tasks, dead-ends, environment traits, and cheat-sheets on restore.
type WarmContext struct {
	ProjectSlug        string           `json:"project_slug"`
	TargetURL          string           `json:"target_url,omitempty"`
	TaskMode           string           `json:"task_mode,omitempty"`
	Stats              ProjectStats     `json:"stats"`
	KnownRoutes        []string         `json:"known_routes"`
	Findings           []FindingSignal  `json:"findings"`
	OpenLeads          []OpenLead       `json:"open_leads"`
	ChainCandidates    []ChainCandidate `json:"chain_candidates"`
	KanbanTasks        []SwarmTask      `json:"kanban_tasks"`
	RecentMessages     []SwarmMessage   `json:"recent_messages"`
	LatestConsensus    string           `json:"latest_consensus,omitempty"`
	NextDirectives     []string         `json:"next_directives"`
	GlobalCheatsheet   []string         `json:"global_cheatsheet"`
	GraphSummary       *graph.Summary   `json:"graph_summary,omitempty"`
	DeadEnds           []DeadEndProbe   `json:"dead_ends,omitempty"`
	EnvProfile         *EnvProfile      `json:"env_profile,omitempty"`
	SealedEndpoints    []string         `json:"sealed_endpoints,omitempty"`
	ProofRejectReasons map[string]int   `json:"proof_reject_reasons,omitempty"`
	Scratchpad         []string         `json:"scratchpad,omitempty"`
}

// ContextSavingsEstimate quantifies cold context re-engineering skipped by resuming a warm checkpoint.
type ContextSavingsEstimate struct {
	RestoredRoutes           int     `json:"restored_routes"`
	RestoredFindings         int     `json:"restored_findings"`
	RestoredPendingLeads     int     `json:"restored_pending_leads"`
	RestoredPendingChains    int     `json:"restored_pending_chains"`
	RestoredKanbanTasks      int     `json:"restored_kanban_tasks"`
	RestoredBranches         int     `json:"restored_branches"`
	EstimatedSavedRewarmToks int     `json:"estimated_saved_rewarm_tokens"`
	EstimatedSavedBudgetPct  float64 `json:"estimated_saved_budget_pct"`
}

// CheckpointInput updates or initializes a persisted exploration checkpoint during useful agent activity.
type CheckpointInput struct {
	ExplorationID   string             `json:"exploration_id"`
	TargetURL       string             `json:"target_url"`
	Project         string             `json:"project"`
	TaskMode        string             `json:"task_mode"`
	SessionID       string             `json:"session_id"`
	ActivitySummary string             `json:"activity_summary"`
	TTL             time.Duration      `json:"ttl"`
	SessionState    *SavedSessionState `json:"session_state,omitempty"`
	BanditSnapshot  *bandit.Snapshot   `json:"bandit_snapshot,omitempty"`
	Now             time.Time          `json:"-"`
}

// UpsertCheckpoint creates or refreshes a persisted exploration checkpoint and returns its deterministic short-lived restore_token.
func (s *Store) UpsertCheckpoint(in CheckpointInput) (RestoreHook, error) {
	if s == nil {
		return RestoreHook{}, errors.New("hive store is not configured")
	}
	slug := SlugifyTarget(in.TargetURL, in.Project)
	if slug == "" || slug == "default-project" {
		if strings.TrimSpace(in.TargetURL) == "" && strings.TrimSpace(in.Project) == "" {
			return RestoreHook{}, errors.New("target_url or project is required to create a checkpoint")
		}
	}
	expID := sanitizeExplorationID(in.ExplorationID)
	if expID == "" {
		expID = DefaultExplorationID(slug)
	}
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := now.Format(time.RFC3339)
	ttl := clampRestoreTTL(in.TTL)

	s.mu.Lock()
	defer s.mu.Unlock()

	key, err := s.loadRestoreKeyReadOnlyLocked(slug)
	if err != nil {
		return RestoreHook{}, err
	}

	existing, err := s.loadCheckpointReadOnlyLocked(slug, expID)
	if err != nil {
		return RestoreHook{}, err
	}

	var cp ExplorationCheckpoint
	if existing != nil {
		cp = cloneCheckpoint(*existing)
	} else {
		cp = ExplorationCheckpoint{
			ExplorationID: expID,
			ProjectSlug:   slug,
			Iteration:     1,
			IssuedUTC:     nowUTC,
		}
	}
	if cleanTarget := sanitizeBoardTargetURL(in.TargetURL); cleanTarget != "" {
		cp.TargetURL = cleanTarget
	}
	if strings.TrimSpace(in.TaskMode) != "" {
		cp.TaskMode = InferTaskMode(in.TaskMode, "")
	}
	if sid := sanitizeLessonIdentifier(in.SessionID, 64); sid != "" {
		cp.LastSessionID = sid
	}
	if sum := sanitizeBoardText(in.ActivitySummary, 200); sum != "" {
		cp.ActivitySummary = sum
	}
	if in.SessionState != nil {
		cleaned := sanitizeSavedSessionState(*in.SessionState)
		if in.BanditSnapshot == nil {
			if cleaned.BanditSnapshot != nil {
				cp.BanditSnapshot = cloneBanditSnapshot(cleaned.BanditSnapshot)
			} else if cp.BanditSnapshot != nil {
				cleaned.BanditSnapshot = cloneBanditSnapshot(cp.BanditSnapshot)
			}
		}
		cp.SessionState = &cleaned
	}
	if in.BanditSnapshot != nil {
		cleanedBandit := sanitizeBanditSnapshot(in.BanditSnapshot)
		cp.BanditSnapshot = cleanedBandit
		if cp.SessionState != nil {
			cp.SessionState.BanditSnapshot = cloneBanditSnapshot(cleanedBandit)
		}
	}

	// Keep the exact same ExpiresUnix (and therefore exact same deterministic HMAC restore_token)
	// while the existing window still has > restoreReuseMargin remaining and does not exceed maxRestoreTTL.
	maxAllowedExp := now.Add(maxRestoreTTL).Unix()
	if cp.ExpiresUnix <= 0 || cp.ExpiresUnix <= now.Add(restoreReuseMargin).Unix() || cp.ExpiresUnix > maxAllowedExp {
		expTime := now.Add(ttl)
		cp.IssuedUTC = nowUTC
		cp.ExpiresUnix = expTime.Unix()
		cp.ExpiresUTC = expTime.Format(time.RFC3339)
	}
	cp.LastActivityUTC = nowUTC

	var prov restoreKeyProvision
	if len(key) < 16 {
		key, prov, err = s.provisionRestoreKeyLocked(slug)
		if err != nil {
			return RestoreHook{}, err
		}
	}

	cacheKey := checkpointCacheKey(slug, expID)
	var prevCopy *ExplorationCheckpoint
	if existing != nil {
		c := cloneCheckpoint(*existing)
		prevCopy = &c
	}
	prevOrder := slices.Clone(s.checkpointOrder)
	var evictedKey string
	var evictedVal *ExplorationCheckpoint
	if _, ok := s.checkpoints[cacheKey]; !ok && len(s.checkpointOrder) >= maxCachedCheckpoints {
		evictedKey = s.checkpointOrder[0]
		evictedVal = s.checkpoints[evictedKey]
	}

	stored := cloneCheckpoint(cp)
	s.cacheCheckpointLocked(cacheKey, &stored)
	if err := s.persistCheckpointLocked(&stored); err != nil {
		if prevCopy != nil {
			s.checkpoints[cacheKey] = prevCopy
		} else {
			delete(s.checkpoints, cacheKey)
		}
		s.checkpointOrder = prevOrder
		if evictedKey != "" && evictedVal != nil {
			s.checkpoints[evictedKey] = evictedVal
		}
		s.rollbackRestoreKeyLocked(slug, prov)
		s.lastPersistErr = err
		return RestoreHook{}, err
	}

	token := signRestoreToken(key, expID, slug, stored.ExpiresUnix)
	remTTL := int(max(int64(0), stored.ExpiresUnix-now.Unix()))
	return RestoreHook{
		ExplorationID: expID,
		RestoreToken:  token,
		ExpiresUTC:    stored.ExpiresUTC,
		TTLSeconds:    remTTL,
		Iteration:     stored.Iteration,
	}, nil
}

// PersistRestoredSessionState atomically updates the saved SessionState of a restored checkpoint
// only if LastSessionID still matches expectedSessionID, preventing concurrent restores from overwriting newer iterations.
func (s *Store) PersistRestoredSessionState(projectSlug, explorationID, expectedSessionID string, state SavedSessionState) error {
	if s == nil {
		return errors.New("hive store is not configured")
	}
	slug := SlugifyTarget("", projectSlug)
	expID := sanitizeExplorationID(explorationID)
	if slug == "" || expID == "" {
		return nil
	}
	expected := sanitizeLessonIdentifier(expectedSessionID, 64)

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, err := s.loadCheckpointReadOnlyLocked(slug, expID)
	if err != nil {
		return err
	}
	if existing == nil {
		return nil
	}
	if expected != "" && existing.LastSessionID != expected {
		// Another concurrent restore already advanced this checkpoint; do not clobber newer state.
		return nil
	}

	prevCopy := cloneCheckpoint(*existing)
	updated := cloneCheckpoint(*existing)
	cleaned := sanitizeSavedSessionState(state)
	if existing.LastSessionID != "" {
		cleaned.SessionID = existing.LastSessionID
	}
	if cleaned.BanditSnapshot != nil {
		updated.BanditSnapshot = cloneBanditSnapshot(cleaned.BanditSnapshot)
	} else if updated.BanditSnapshot != nil {
		cleaned.BanditSnapshot = cloneBanditSnapshot(updated.BanditSnapshot)
	}
	updated.SessionState = &cleaned

	cacheKey := checkpointCacheKey(updated.ProjectSlug, updated.ExplorationID)
	s.cacheCheckpointLocked(cacheKey, &updated)
	if err := s.persistCheckpointLocked(&updated); err != nil {
		s.checkpoints[cacheKey] = &prevCopy
		s.lastPersistErr = err
		return err
	}
	return nil
}

func (s *Store) buildWarmContextReadOnlyLocked(cp *ExplorationCheckpoint, workers int, now time.Time) (WarmContext, ProjectBrief, ContextSavingsEstimate) {
	if workers <= 0 {
		workers = 8
	}
	pm, pmErr := s.loadExistingLocked(cp.TargetURL, cp.ProjectSlug)
	board, _ := s.loadBoardSnapshotReadOnly(cp.ProjectSlug)
	cheatsheet := s.TopCheatsheetLines(8)

	resolvedMode := cp.TaskMode
	if pmErr == nil && pm != nil && resolvedMode == "" {
		resolvedMode = effectiveMode(pm)
	}
	if resolvedMode == "" {
		resolvedMode = ModeSecurity
	}

	warm := WarmContext{
		ProjectSlug:      cp.ProjectSlug,
		TargetURL:        cp.TargetURL,
		TaskMode:         resolvedMode,
		KnownRoutes:      []string{},
		Findings:         []FindingSignal{},
		OpenLeads:        []OpenLead{},
		ChainCandidates:  []ChainCandidate{},
		KanbanTasks:      []SwarmTask{},
		RecentMessages:   []SwarmMessage{},
		NextDirectives:   []string{},
		GlobalCheatsheet: cheatsheet,
	}

	brief := ProjectBrief{
		ProjectSlug:  cp.ProjectSlug,
		TaskMode:     resolvedMode,
		ColonyRoster: SummarizeRoles(AssignColonyRolesForMode(workers, resolvedMode)),
	}

	var deadEnds []DeadEndProbe
	var sealed []string
	addSealed := func(ep string) {
		if norm := normalizeEndpoint(ep, ""); norm != "" && !slices.Contains(sealed, norm) {
			sealed = append(sealed, norm)
		}
	}
	if pmErr == nil && pm != nil {
		if warm.TargetURL == "" {
			warm.TargetURL = sanitizeBoardTargetURL(pm.TargetURL)
		}
		warm.Stats = pm.Stats
		if len(pm.KnownRoutes) > 0 {
			warm.KnownRoutes = slices.Clone(pm.KnownRoutes)
		}
		if len(pm.Findings) > 0 {
			warm.Findings = slices.Clone(pm.Findings)
			for _, f := range pm.Findings {
				if f.Verified {
					addSealed(f.Endpoint)
				}
			}
		}
		if len(pm.OpenLeads) > 0 {
			warm.OpenLeads = slices.Clone(pm.OpenLeads)
		}
		if len(pm.Chains) > 0 {
			warm.ChainCandidates = make([]ChainCandidate, len(pm.Chains))
			for i, c := range pm.Chains {
				c.SourceFindings = slices.Clone(c.SourceFindings)
				warm.ChainCandidates[i] = c
			}
		}
		if pm.EnvProfile != nil {
			ep := *pm.EnvProfile
			ep.Principals = slices.Clone(pm.EnvProfile.Principals)
			ep.StackHints = slices.Clone(pm.EnvProfile.StackHints)
			warm.EnvProfile = &ep
		}
		if len(pm.DeadEnds) > 0 {
			deadEnds = append(deadEnds, pm.DeadEnds...)
		}
		if pm.Telemetry != nil && len(pm.Telemetry.ProofRejectReasons) > 0 {
			warm.ProofRejectReasons = make(map[string]int, len(pm.Telemetry.ProofRejectReasons))
			for k, v := range pm.Telemetry.ProofRejectReasons {
				warm.ProofRejectReasons[k] = v
			}
		}
		for i := len(pm.Brainstorms) - 1; i >= 0; i-- {
			if pm.Brainstorms[i].Consensus != nil {
				warm.LatestConsensus = pm.Brainstorms[i].Consensus.SharedHypothesis
				break
			}
		}
		pmCopy := cloneProjectMemory(pm)
		if pmCopy.TaskMode == "" {
			pmCopy.TaskMode = resolvedMode
		}
		warm.NextDirectives = computeDirectives(&pmCopy)
		if warm.NextDirectives == nil {
			warm.NextDirectives = []string{}
		}

		brief.Stats = pm.Stats
		for _, c := range sortedPendingChains(pm.Chains) {
			if len(brief.TopPendingChains) < 3 {
				brief.TopPendingChains = append(brief.TopPendingChains, fmt.Sprintf("%s: %s (%s)", c.ID, c.Title, strings.Join(c.SourceFindings, "+")))
			}
		}
		for _, l := range sortedPendingLeads(pm.OpenLeads) {
			if len(brief.TopPendingLeads) < 3 {
				brief.TopPendingLeads = append(brief.TopPendingLeads, fmt.Sprintf("%s: %s", l.ID, l.SuggestedPath))
			}
		}
		brief.LatestConsensus = warm.LatestConsensus
	}
	if g := s.graphs[cp.ProjectSlug]; g != nil {
		sum := g.Summary()
		warm.GraphSummary = &sum
	} else if s.baseDir != "" {
		if loadedG, ok, _ := loadGraphFileReadOnly(filepath.Join(s.baseDir, cp.ProjectSlug, "graph.json"), cp.ProjectSlug); ok && loadedG != nil {
			sum := loadedG.Summary()
			warm.GraphSummary = &sum
		}
	}

	if board != nil {
		bCopy := cloneSwarmBoard(board)
		recomputeBoardStats(&bCopy)
		warm.KanbanTasks = bCopy.Tasks
		for _, t := range bCopy.Tasks {
			if t.ResumeBody == nil {
				continue
			}
			deadEnds = append(deadEnds, t.ResumeBody.DeadEnds...)
			for _, note := range t.ResumeBody.Scratchpad {
				if len(warm.Scratchpad) < 24 && !slices.Contains(warm.Scratchpad, note) {
					warm.Scratchpad = append(warm.Scratchpad, note)
				}
			}
		}
		if len(bCopy.Messages) > 16 {
			warm.RecentMessages = slices.Clone(bCopy.Messages[len(bCopy.Messages)-16:])
		} else {
			warm.RecentMessages = bCopy.Messages
		}
		bs := bCopy.Stats
		brief.BoardSummary = &bs
		for _, t := range claimableTasksSorted(bCopy.Tasks, "", now) {
			if len(brief.TopUnclaimedTasks) >= 4 {
				break
			}
			brief.TopUnclaimedTasks = append(brief.TopUnclaimedTasks, fmt.Sprintf("%s [%s/%s]: %s", t.ID, t.Priority, t.Role, t.Title))
		}
	}
	warm.DeadEnds = sanitizeDeadEndProbes(deadEnds, 128)
	warm.SealedEndpoints = sealed

	branches := 0
	budgetTokens := int64(0)
	if cp.SessionState != nil {
		branches = len(cp.SessionState.Branches)
		budgetTokens = cp.SessionState.Plan.TokenBudget
	}
	savedTokens := len(warm.KnownRoutes)*140 +
		len(warm.Findings)*380 +
		warm.Stats.PendingLeads*260 +
		warm.Stats.PendingChains*520 +
		len(warm.KanbanTasks)*180 +
		branches*300
	savedPct := 0.0
	if savedTokens > 0 {
		denom := 64000.0
		if budgetTokens > 0 {
			perWorker := float64(budgetTokens) / float64(max(1, workers))
			if perWorker > 0 && perWorker < denom {
				denom = math.Max(16000.0, perWorker)
			}
		}
		savedPct = roundMetric(math.Min(35.0, (float64(savedTokens)/denom)*100.0))
	}
	savings := ContextSavingsEstimate{
		RestoredRoutes:           len(warm.KnownRoutes),
		RestoredFindings:         len(warm.Findings),
		RestoredPendingLeads:     warm.Stats.PendingLeads,
		RestoredPendingChains:    warm.Stats.PendingChains,
		RestoredKanbanTasks:      len(warm.KanbanTasks),
		RestoredBranches:         branches,
		EstimatedSavedRewarmToks: savedTokens,
		EstimatedSavedBudgetPct:  savedPct,
	}
	return warm, brief, savings
}

func (s *Store) findCheckpointCandidatesReadOnlyLocked(expID, targetURL, explicitProject string) ([]*ExplorationCheckpoint, error) {
	if strings.TrimSpace(targetURL) != "" || strings.TrimSpace(explicitProject) != "" {
		slug := SlugifyTarget(targetURL, explicitProject)
		cp, err := s.loadCheckpointReadOnlyLocked(slug, expID)
		if err != nil {
			return nil, err
		}
		if cp == nil {
			return nil, nil // strict scoping: never fall through to unrelated projects
		}
		return []*ExplorationCheckpoint{cp}, nil
	}

	bySlug := make(map[string]*ExplorationCheckpoint)
	for _, cp := range s.checkpoints {
		if cp != nil && strings.EqualFold(cp.ExplorationID, expID) {
			bySlug[cp.ProjectSlug] = cp
		}
	}

	var firstErr error
	if s.baseDir != "" {
		entries, err := os.ReadDir(s.baseDir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			firstErr = safeStorageErr(ErrCheckpointStorage, "readdir", ".", err)
		} else if err == nil {
			fileName := checkpointFileName(expID)
			for _, entry := range entries {
				if !entry.IsDir() || entry.Name() == globalLessonsDirName {
					continue
				}
				slug := entry.Name()
				if _, seen := bySlug[slug]; seen {
					continue
				}
				candidatePath := filepath.Join(s.baseDir, slug, checkpointsDirName, fileName)
				if _, statErr := os.Stat(candidatePath); statErr != nil {
					continue
				}
				cp, loadErr := s.loadCheckpointReadOnlyLocked(slug, expID)
				if loadErr != nil {
					if firstErr == nil {
						firstErr = loadErr
					}
					continue
				}
				if cp != nil {
					bySlug[slug] = cp
				}
			}
		}
	}

	matches := make([]*ExplorationCheckpoint, 0, len(bySlug))
	for _, cp := range bySlug {
		matches = append(matches, cp)
	}
	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].LastActivityUTC != matches[j].LastActivityUTC {
			return matches[i].LastActivityUTC > matches[j].LastActivityUTC
		}
		return matches[i].ProjectSlug < matches[j].ProjectSlug
	})
	return matches, firstErr
}

func (s *Store) loadCheckpointReadOnlyLocked(slug, expID string) (*ExplorationCheckpoint, error) {
	if s.checkpoints == nil {
		s.checkpoints = make(map[string]*ExplorationCheckpoint)
	}
	cacheKey := checkpointCacheKey(slug, expID)
	if cp, ok := s.checkpoints[cacheKey]; ok && cp != nil {
		return cp, nil
	}
	if s.baseDir == "" {
		return nil, nil
	}
	fileName := checkpointFileName(expID)
	path := filepath.Join(s.baseDir, slug, checkpointsDirName, fileName)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, safeStorageErr(ErrCheckpointStorage, "read", slug+"/"+checkpointsDirName+"/"+fileName, err)
	}
	var loaded ExplorationCheckpoint
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, safeStorageErr(ErrCheckpointStorage, "corrupt", slug+"/"+checkpointsDirName+"/"+fileName, err)
	}
	loaded = sanitizeLoadedCheckpoint(loaded, slug, expID)
	s.cacheCheckpointLocked(cacheKey, &loaded)
	return &loaded, nil
}

func (s *Store) persistCheckpointLocked(cp *ExplorationCheckpoint) error {
	if s.baseDir == "" {
		return nil
	}
	projDir := filepath.Join(s.baseDir, cp.ProjectSlug)
	projExisted := isExistingDir(projDir)
	if err := s.ensureProjectDirLocked(projDir); err != nil {
		return safeStorageErr(ErrCheckpointStorage, "mkdir", cp.ProjectSlug, err)
	}
	cpDir := filepath.Join(projDir, checkpointsDirName)
	cpDirExisted := isExistingDir(cpDir)
	cleanup := func() {
		if !cpDirExisted {
			_ = os.Remove(cpDir)
		}
		if !projExisted {
			_ = os.Remove(projDir)
		}
	}
	if err := os.MkdirAll(cpDir, 0o700); err != nil {
		cleanup()
		return safeStorageErr(ErrCheckpointStorage, "mkdir", cp.ProjectSlug+"/"+checkpointsDirName, err)
	}
	fileName := checkpointFileName(cp.ExplorationID)
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		cleanup()
		return safeStorageErr(ErrCheckpointStorage, "marshal", cp.ProjectSlug+"/"+checkpointsDirName+"/"+fileName, err)
	}
	if err := writeFileAtomic(filepath.Join(cpDir, fileName), append(raw, '\n')); err != nil {
		cleanup()
		return safeStorageErr(ErrCheckpointStorage, "write", cp.ProjectSlug+"/"+checkpointsDirName+"/"+fileName, err)
	}
	s.pruneProjectCheckpointsLocked(cp.ProjectSlug, cpDir, fileName)
	return nil
}

func (s *Store) pruneProjectCheckpointsLocked(slug, cpDir, keepFile string) {
	entries, err := os.ReadDir(cpDir)
	if err != nil || len(entries) <= maxCheckpointsPerProject {
		return
	}
	type diskItem struct {
		name    string
		modTime time.Time
	}
	items := make([]diskItem, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || e.Name() == keepFile {
			continue
		}
		info, iErr := e.Info()
		if iErr != nil {
			continue
		}
		items = append(items, diskItem{name: e.Name(), modTime: info.ModTime()})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if !items[i].modTime.Equal(items[j].modTime) {
			return items[i].modTime.Before(items[j].modTime)
		}
		return items[i].name < items[j].name
	})
	excess := (len(items) + 1) - maxCheckpointsPerProject
	if excess <= 0 {
		return
	}
	removed := make(map[string]struct{}, excess)
	for i := 0; i < excess && i < len(items); i++ {
		if rmErr := os.Remove(filepath.Join(cpDir, items[i].name)); rmErr == nil || errors.Is(rmErr, os.ErrNotExist) {
			removed[items[i].name] = struct{}{}
		}
	}
	if len(removed) == 0 || len(s.checkpoints) == 0 {
		return
	}
	keptOrder := make([]string, 0, len(s.checkpointOrder))
	for _, k := range s.checkpointOrder {
		cp := s.checkpoints[k]
		if cp != nil && strings.EqualFold(cp.ProjectSlug, slug) {
			if _, gone := removed[checkpointFileName(cp.ExplorationID)]; gone {
				delete(s.checkpoints, k)
				continue
			}
		}
		keptOrder = append(keptOrder, k)
	}
	s.checkpointOrder = keptOrder
}

func (s *Store) cacheCheckpointLocked(cacheKey string, cp *ExplorationCheckpoint) {
	if s.checkpoints == nil {
		s.checkpoints = make(map[string]*ExplorationCheckpoint)
	}
	if _, exists := s.checkpoints[cacheKey]; !exists {
		for len(s.checkpointOrder) >= maxCachedCheckpoints {
			oldest := s.checkpointOrder[0]
			s.checkpointOrder = s.checkpointOrder[1:]
			delete(s.checkpoints, oldest)
		}
		s.checkpointOrder = append(s.checkpointOrder, cacheKey)
	}
	s.checkpoints[cacheKey] = cp
}

func checkpointCacheKey(slug, expID string) string {
	return strings.ToLower(slug) + "/" + strings.ToLower(expID)
}

func checkpointFileName(expID string) string {
	clean := sanitizeExplorationID(expID)
	if clean == "" {
		clean = "exp"
	}
	if len(clean) > 36 {
		clean = clean[:36]
	}
	sum := sha256.Sum256([]byte(strings.ToLower(expID)))
	return clean + "-" + hex.EncodeToString(sum[:4]) + ".json"
}

func cloneCheckpoint(src ExplorationCheckpoint) ExplorationCheckpoint {
	cp := src
	if src.SessionState != nil {
		st := cloneSavedSessionState(*src.SessionState)
		cp.SessionState = &st
	}
	cp.BanditSnapshot = cloneBanditSnapshot(src.BanditSnapshot)
	return cp
}

func cloneSavedSessionState(src SavedSessionState) SavedSessionState {
	cp := src
	cp.Plan.ActiveLayers = slices.Clone(src.Plan.ActiveLayers)
	if len(src.Branches) > 0 {
		cp.Branches = make(map[string]SavedBranchState, min(len(src.Branches), maxCheckpointBranches))
		keys := make([]string, 0, len(src.Branches))
		for k := range src.Branches {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if len(cp.Branches) >= maxCheckpointBranches {
				break
			}
			b := src.Branches[k]
			b.Hypotheses = slices.Clone(b.Hypotheses)
			cp.Branches[k] = b
		}
	}
	cp.BanditSnapshot = cloneBanditSnapshot(src.BanditSnapshot)
	return cp
}

func sanitizeLoadedCheckpoint(cp ExplorationCheckpoint, slug, expID string) ExplorationCheckpoint {
	cp.ExplorationID = expID
	cp.ProjectSlug = slug
	cp.TargetURL = sanitizeBoardTargetURL(cp.TargetURL)
	if cp.TaskMode != "" {
		cp.TaskMode = InferTaskMode(cp.TaskMode, "")
	}
	cp.LastSessionID = sanitizeLessonIdentifier(cp.LastSessionID, 64)
	if cp.Iteration < 1 {
		cp.Iteration = 1
	}
	if cp.ExpiresUnix < 0 {
		cp.ExpiresUnix = 0
	}
	cp.IssuedUTC = sanitizeRFC3339(cp.IssuedUTC)
	cp.ExpiresUTC = sanitizeRFC3339(cp.ExpiresUTC)
	cp.LastActivityUTC = sanitizeRFC3339(cp.LastActivityUTC)
	cp.ActivitySummary = sanitizeBoardText(cp.ActivitySummary, 200)
	if cp.SessionState != nil {
		cleaned := sanitizeSavedSessionState(*cp.SessionState)
		cp.SessionState = &cleaned
	}
	if cp.BanditSnapshot != nil {
		cp.BanditSnapshot = sanitizeBanditSnapshot(cp.BanditSnapshot)
	}
	if cp.BanditSnapshot == nil && cp.SessionState != nil && cp.SessionState.BanditSnapshot != nil {
		cp.BanditSnapshot = cloneBanditSnapshot(cp.SessionState.BanditSnapshot)
	}
	if cp.SessionState != nil && cp.SessionState.BanditSnapshot == nil && cp.BanditSnapshot != nil {
		cp.SessionState.BanditSnapshot = cloneBanditSnapshot(cp.BanditSnapshot)
	}
	return cp
}

func sanitizeSavedSessionState(src SavedSessionState) SavedSessionState {
	st := cloneSavedSessionState(src)
	st.SessionID = sanitizeLessonIdentifier(st.SessionID, 64)
	st.ARTEXTaskID = sanitizeLessonIdentifier(st.ARTEXTaskID, 64)
	st.Wave1SpentUSD = roundMicroUSD(clampFiniteRange(st.Wave1SpentUSD, 0, maxSavedBudgetUSD))
	st.Wave2SpentUSD = roundMicroUSD(clampFiniteRange(st.Wave2SpentUSD, 0, maxSavedBudgetUSD))
	st.Plan = sanitizeSavedPlan(st.Plan)
	st.InitialWave1CapUSD = roundMicroUSD(clampFiniteRange(st.InitialWave1CapUSD, 0, maxSavedBudgetUSD))
	if st.Plan.TotalBudgetUSD > 0 && st.InitialWave1CapUSD > st.Plan.TotalBudgetUSD {
		st.InitialWave1CapUSD = roundMicroUSD(st.Plan.TotalBudgetUSD)
	}
	st.InitialWave1Share = clampFiniteRange(st.InitialWave1Share, 0, 1.0)
	if len(st.Branches) > 0 {
		cleanBranches := make(map[string]SavedBranchState, min(len(st.Branches), maxCheckpointBranches))
		keys := make([]string, 0, len(st.Branches))
		for k := range st.Branches {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if len(cleanBranches) >= maxCheckpointBranches {
				break
			}
			cleanKey := sanitizeBoardText(k, 96)
			if cleanKey == "" {
				continue
			}
			b := st.Branches[k]
			b.Turns, b.Tokens, b.Stalled = clampNonNegInt(b.Turns), clampInt64Range(b.Tokens, 0, maxSavedTokenBudget), clampNonNegInt(b.Stalled)
			if len(b.Hypotheses) > maxSavedBranchHyps {
				b.Hypotheses = b.Hypotheses[len(b.Hypotheses)-maxSavedBranchHyps:]
			}
			var cleanHyps []string
			for _, h := range b.Hypotheses {
				if ch := sanitizeBoardText(h, 200); ch != "" {
					cleanHyps = append(cleanHyps, ch)
				}
			}
			b.Hypotheses = cleanHyps
			cleanBranches[cleanKey] = b
		}
		if len(cleanBranches) == 0 {
			st.Branches = nil
		} else {
			st.Branches = cleanBranches
		}
	} else {
		st.Branches = nil
	}
	if st.BanditSnapshot != nil {
		st.BanditSnapshot = sanitizeBanditSnapshot(st.BanditSnapshot)
	}
	return st
}

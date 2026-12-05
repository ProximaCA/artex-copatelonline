package hive

import (
	"crypto/hmac"
	"crypto/rand"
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
	"strconv"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/planner"
)

const (
	// DefaultRestoreTTL is the default 24-hour validity window for deterministic session resumption tokens.
	DefaultRestoreTTL        = 24 * time.Hour
	minRestoreTTL            = 5 * time.Minute
	maxRestoreTTL            = 72 * time.Hour
	restoreReuseMargin       = 1 * time.Hour
	restoreSlideMargin       = 12 * time.Hour
	maxCachedCheckpoints     = 512
	maxCheckpointsPerProject = 32
	maxCheckpointBranches    = 64
	maxSavedBranchHyps       = 16
	maxSavedBudgetUSD        = 1_000_000.0
	maxSavedTokenBudget      = int64(1_000_000_000_000)
	maxSavedWorkers          = 64
	restoreTokenPrefix       = "crt1"
	restoreKeyFileName       = "restore.key"
	checkpointsDirName       = "checkpoints"
)

// ErrInvalidRestoreToken indicates a malformed or HMAC-invalid session resumption token.
var ErrInvalidRestoreToken = errors.New("invalid restore token")

// ErrRestoreTokenExpired indicates a cryptographically valid session resumption token whose TTL has elapsed.
var ErrRestoreTokenExpired = errors.New("restore token expired")

// ErrExplorationNotFound indicates no persisted checkpoint matches the requested exploration_id.
var ErrExplorationNotFound = errors.New("exploration checkpoint not found")

// ErrCheckpointStorage indicates a server-side exploration checkpoint or signing-key storage error.
var ErrCheckpointStorage = errors.New("checkpoint storage error")

// RestoreHook carries the deterministic short-lived resumption token bound to an exploration_id.
type RestoreHook struct {
	ExplorationID string `json:"exploration_id"`
	RestoreToken  string `json:"restore_token"`
	ExpiresUTC    string `json:"expires_utc"`
	TTLSeconds    int    `json:"ttl_seconds"`
	Iteration     int    `json:"iteration"`
}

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
}

// WarmContext delivers all accumulated facts, routes, open leads, chain hypotheses, Kanban tasks, and cheat-sheets on restore.
type WarmContext struct {
	ProjectSlug      string           `json:"project_slug"`
	TargetURL        string           `json:"target_url,omitempty"`
	TaskMode         string           `json:"task_mode,omitempty"`
	Stats            ProjectStats     `json:"stats"`
	KnownRoutes      []string         `json:"known_routes"`
	Findings         []FindingSignal  `json:"findings"`
	OpenLeads        []OpenLead       `json:"open_leads"`
	ChainCandidates  []ChainCandidate `json:"chain_candidates"`
	KanbanTasks      []SwarmTask      `json:"kanban_tasks"`
	RecentMessages   []SwarmMessage   `json:"recent_messages"`
	LatestConsensus  string           `json:"latest_consensus,omitempty"`
	NextDirectives   []string         `json:"next_directives"`
	GlobalCheatsheet []string         `json:"global_cheatsheet"`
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
	ExplorationID   string
	TargetURL       string
	Project         string
	TaskMode        string
	SessionID       string
	ActivitySummary string
	TTL             time.Duration
	SessionState    *SavedSessionState
	Now             time.Time
}

// RestoreInput carries credentials for restoring a warm exploration context after worker restart or timeout.
type RestoreInput struct {
	ExplorationID string        `json:"exploration_id"`
	RestoreToken  string        `json:"restore_token"`
	TargetURL     string        `json:"target_url,omitempty"`
	Project       string        `json:"project,omitempty"`
	NewSessionID  string        `json:"-"`
	Workers       int           `json:"-"`
	TTL           time.Duration `json:"-"`
	Now           time.Time     `json:"-"`
}

// UnmarshalJSON decodes RestoreInput while accepting friendly aliases (exploration/id, token/resume_token, target/url, project_id).
func (r *RestoreInput) UnmarshalJSON(data []byte) error {
	type alias RestoreInput
	aux := struct {
		*alias
		Exploration string `json:"exploration"`
		Token       string `json:"token"`
		ResumeToken string `json:"resume_token"`
		Target      string `json:"target"`
		URL         string `json:"url"`
		ProjectID   string `json:"project_id"`
	}{
		alias: (*alias)(r),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if strings.TrimSpace(r.ExplorationID) == "" && strings.TrimSpace(aux.Exploration) != "" {
		r.ExplorationID = aux.Exploration
	}
	if strings.TrimSpace(r.RestoreToken) == "" {
		if strings.TrimSpace(aux.ResumeToken) != "" {
			r.RestoreToken = aux.ResumeToken
		} else if strings.TrimSpace(aux.Token) != "" {
			r.RestoreToken = aux.Token
		}
	}
	if strings.TrimSpace(r.TargetURL) == "" {
		if strings.TrimSpace(aux.Target) != "" {
			r.TargetURL = aux.Target
		} else if strings.TrimSpace(aux.URL) != "" {
			r.TargetURL = aux.URL
		}
	}
	if strings.TrimSpace(r.Project) == "" && strings.TrimSpace(aux.ProjectID) != "" {
		r.Project = aux.ProjectID
	}
	return nil
}

// RestoreResult packages the validated checkpoint, refreshed RestoreHook, hydrated WarmContext, and estimated token savings.
type RestoreResult struct {
	Restored             bool                   `json:"restored"`
	ExplorationID        string                 `json:"exploration_id"`
	ProjectSlug          string                 `json:"project_slug"`
	TargetURL            string                 `json:"target_url,omitempty"`
	TaskMode             string                 `json:"task_mode,omitempty"`
	Iteration            int                    `json:"iteration"`
	ResumedFromSessionID string                 `json:"resumed_from_session_id,omitempty"`
	Hook                 RestoreHook            `json:"session_resume"`
	Checkpoint           ExplorationCheckpoint  `json:"checkpoint"`
	WarmContext          WarmContext            `json:"warm_context"`
	Brief                ProjectBrief           `json:"project_brief"`
	Savings              ContextSavingsEstimate `json:"context_savings"`
}

// DefaultExplorationID derives a deterministic exploration identifier for a project slug.
func DefaultExplorationID(projectSlug string) string {
	clean := sanitizeExplorationID(projectSlug)
	if clean == "" {
		return "exp-default"
	}
	if strings.HasPrefix(clean, "exp-") {
		return clean
	}
	return truncateUTF8("exp-"+clean, 64)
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
		cp.SessionState = &cleaned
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

// VerifyAndRestoreCheckpoint validates a short-lived restore_token in constant time, advances exploration lineage, and hydrates full warm context.
func (s *Store) VerifyAndRestoreCheckpoint(in RestoreInput) (RestoreResult, error) {
	if s == nil {
		return RestoreResult{}, errors.New("hive store is not configured")
	}
	expID := sanitizeExplorationID(in.ExplorationID)
	if expID == "" {
		return RestoreResult{}, errors.New("exploration_id is required")
	}
	tokenExpUnix, tokenMAC, ok := parseRestoreToken(in.RestoreToken)
	if !ok {
		return RestoreResult{}, ErrInvalidRestoreToken
	}
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := now.Format(time.RFC3339)
	ttl := clampRestoreTTL(in.TTL)

	s.mu.Lock()
	defer s.mu.Unlock()

	candidates, scanErr := s.findCheckpointCandidatesReadOnlyLocked(expID, in.TargetURL, in.Project)
	if len(candidates) == 0 {
		if scanErr != nil {
			return RestoreResult{}, scanErr
		}
		return RestoreResult{}, ErrExplorationNotFound
	}

	var (
		cp              *ExplorationCheckpoint
		key             []byte
		firstStorageErr = scanErr
	)
	for _, cand := range candidates {
		candKey, keyErr := s.loadRestoreKeyReadOnlyLocked(cand.ProjectSlug)
		if keyErr != nil {
			if firstStorageErr == nil {
				firstStorageErr = keyErr
			}
			continue
		}
		if len(candKey) == 0 {
			continue
		}
		// Verify HMAC BEFORE checking expiration so forged expired tokens always fail as ErrInvalidRestoreToken.
		expectedMAC := computeRestoreMAC(candKey, expID, cand.ProjectSlug, tokenExpUnix)
		if hmac.Equal(tokenMAC, expectedMAC) {
			cp = cand
			key = candKey
			break
		}
	}
	if cp == nil {
		if firstStorageErr != nil {
			return RestoreResult{}, firstStorageErr
		}
		return RestoreResult{}, ErrInvalidRestoreToken
	}
	if now.Unix() >= tokenExpUnix {
		return RestoreResult{}, ErrRestoreTokenExpired
	}

	resumedFrom := cp.LastSessionID
	prevCopy := cloneCheckpoint(*cp)

	updated := cloneCheckpoint(*cp)
	updated.Iteration++
	updated.LastActivityUTC = nowUTC
	if sid := sanitizeLessonIdentifier(in.NewSessionID, 64); sid != "" {
		updated.LastSessionID = sid
		if updated.SessionState != nil {
			updated.SessionState.SessionID = sid
		}
	}
	if cleanTarget := sanitizeBoardTargetURL(in.TargetURL); cleanTarget != "" && updated.TargetURL == "" {
		updated.TargetURL = cleanTarget
	}
	// Slide expiration window if remaining lifetime is under restoreSlideMargin,
	// and clamp any corrupted/inflated ExpiresUnix strictly to maxRestoreTTL.
	maxAllowedExp := now.Add(maxRestoreTTL).Unix()
	if updated.ExpiresUnix <= now.Add(restoreSlideMargin).Unix() || updated.ExpiresUnix > maxAllowedExp {
		newExp := now.Add(ttl)
		updated.IssuedUTC = nowUTC
		updated.ExpiresUnix = newExp.Unix()
		updated.ExpiresUTC = newExp.Format(time.RFC3339)
	}

	cacheKey := checkpointCacheKey(updated.ProjectSlug, updated.ExplorationID)
	s.cacheCheckpointLocked(cacheKey, &updated)
	if err := s.persistCheckpointLocked(&updated); err != nil {
		s.checkpoints[cacheKey] = &prevCopy
		s.lastPersistErr = err
		return RestoreResult{}, err
	}

	warm, brief, savings := s.buildWarmContextReadOnlyLocked(&updated, in.Workers, now)
	freshToken := signRestoreToken(key, updated.ExplorationID, updated.ProjectSlug, updated.ExpiresUnix)
	hook := RestoreHook{
		ExplorationID: updated.ExplorationID,
		RestoreToken:  freshToken,
		ExpiresUTC:    updated.ExpiresUTC,
		TTLSeconds:    int(max(int64(0), updated.ExpiresUnix-now.Unix())),
		Iteration:     updated.Iteration,
	}
	return RestoreResult{
		Restored:             true,
		ExplorationID:        updated.ExplorationID,
		ProjectSlug:          updated.ProjectSlug,
		TargetURL:            updated.TargetURL,
		TaskMode:             updated.TaskMode,
		Iteration:            updated.Iteration,
		ResumedFromSessionID: resumedFrom,
		Hook:                 hook,
		Checkpoint:           cloneCheckpoint(updated),
		WarmContext:          warm,
		Brief:                brief,
		Savings:              savings,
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
	board, _ := s.loadBoardReadOnlyLocked(cp.ProjectSlug)
	_ = s.loadLessonsReadOnlyLocked()

	cheatsheet := make([]string, 0, min(8, len(s.lessons)))
	sortedLessons := slices.Clone(s.lessons)
	sortLessonsByPriority(sortedLessons)
	for i, l := range sortedLessons {
		if i >= 8 {
			break
		}
		cheatsheet = append(cheatsheet, fmt.Sprintf("[%s · %dx] %s", firstNonEmptyString(l.ErrorCode, l.Scope), l.Hits, sanitizeLessonText(l.CorrectUsage, maxLessonTextBytes)))
	}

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
		ProjectSlug:      cp.ProjectSlug,
		TaskMode:         resolvedMode,
		GlobalCheatsheet: cheatsheet,
		ColonyRoster:     SummarizeRoles(AssignColonyRolesForMode(workers, resolvedMode)),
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
		routes := pm.KnownRoutes
		if len(routes) > 64 {
			routes = routes[len(routes)-64:]
		}
		brief.KnownRoutes = slices.Clone(routes)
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
		brief.RecommendedActions = slices.Clone(warm.NextDirectives)
	}

	if board != nil {
		bCopy := cloneSwarmBoard(board)
		recomputeBoardStats(&bCopy)
		warm.KanbanTasks = bCopy.Tasks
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
	projExisted := false
	if info, err := os.Stat(projDir); err == nil && info.IsDir() {
		projExisted = true
	}
	if err := s.ensureProjectDirLocked(projDir); err != nil {
		return safeStorageErr(ErrCheckpointStorage, "mkdir", cp.ProjectSlug, err)
	}
	cpDir := filepath.Join(projDir, checkpointsDirName)
	cpDirExisted := false
	if info, err := os.Stat(cpDir); err == nil && info.IsDir() {
		cpDirExisted = true
	}
	if err := os.MkdirAll(cpDir, 0o700); err != nil {
		if !projExisted {
			_ = os.Remove(projDir)
		}
		return safeStorageErr(ErrCheckpointStorage, "mkdir", cp.ProjectSlug+"/"+checkpointsDirName, err)
	}

	fileName := checkpointFileName(cp.ExplorationID)
	path := filepath.Join(cpDir, fileName)
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		if !cpDirExisted {
			_ = os.Remove(cpDir)
		}
		if !projExisted {
			_ = os.Remove(projDir)
		}
		return safeStorageErr(ErrCheckpointStorage, "marshal", cp.ProjectSlug+"/"+checkpointsDirName+"/"+fileName, err)
	}
	if err := writeFileAtomic(path, append(raw, '\n')); err != nil {
		if !cpDirExisted {
			_ = os.Remove(cpDir)
		}
		if !projExisted {
			_ = os.Remove(projDir)
		}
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

type restoreKeyProvision struct {
	createdInMem bool
	createdKey   bool
	createdCPDir bool
	createdProj  bool
	keyPath      string
	cpDir        string
	projDir      string
	prevKeyOrder []string
	evictedSlug  string
	evictedKey   []byte
}

func (s *Store) loadRestoreKeyReadOnlyLocked(slug string) ([]byte, error) {
	if s.restoreKeys == nil {
		s.restoreKeys = make(map[string][]byte)
	}
	if existing, ok := s.restoreKeys[slug]; ok && len(existing) >= 16 {
		return existing, nil
	}
	if s.baseDir == "" {
		return nil, nil
	}
	path := filepath.Join(s.baseDir, slug, checkpointsDirName, restoreKeyFileName)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, safeStorageErr(ErrCheckpointStorage, "read", slug+"/"+checkpointsDirName+"/"+restoreKeyFileName, err)
	}
	decoded, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
	if decErr != nil || len(decoded) < 16 {
		return nil, safeStorageErr(ErrCheckpointStorage, "corrupt", slug+"/"+checkpointsDirName+"/"+restoreKeyFileName, errors.New("invalid key encoding"))
	}
	s.cacheRestoreKeyLocked(slug, decoded)
	return decoded, nil
}

func (s *Store) provisionRestoreKeyLocked(slug string) ([]byte, restoreKeyProvision, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, restoreKeyProvision{}, safeStorageErr(ErrCheckpointStorage, "rand", slug+"/"+checkpointsDirName+"/"+restoreKeyFileName, err)
	}
	var prov restoreKeyProvision
	if s.baseDir != "" {
		projDir := filepath.Join(s.baseDir, slug)
		projExisted := false
		if info, statErr := os.Stat(projDir); statErr == nil && info.IsDir() {
			projExisted = true
		}
		if err := s.ensureProjectDirLocked(projDir); err != nil {
			return nil, restoreKeyProvision{}, safeStorageErr(ErrCheckpointStorage, "mkdir", slug, err)
		}
		cpDir := filepath.Join(projDir, checkpointsDirName)
		cpDirExisted := false
		if info, statErr := os.Stat(cpDir); statErr == nil && info.IsDir() {
			cpDirExisted = true
		}
		if err := os.MkdirAll(cpDir, 0o700); err != nil {
			if !projExisted {
				_ = os.Remove(projDir)
			}
			return nil, restoreKeyProvision{}, safeStorageErr(ErrCheckpointStorage, "mkdir", slug+"/"+checkpointsDirName, err)
		}
		path := filepath.Join(cpDir, restoreKeyFileName)
		if err := writeFileAtomic(path, []byte(hex.EncodeToString(buf)+"\n")); err != nil {
			if !cpDirExisted {
				_ = os.Remove(cpDir)
			}
			if !projExisted {
				_ = os.Remove(projDir)
			}
			return nil, restoreKeyProvision{}, safeStorageErr(ErrCheckpointStorage, "write", slug+"/"+checkpointsDirName+"/"+restoreKeyFileName, err)
		}
		prov.createdKey = true
		prov.keyPath = path
		prov.createdCPDir = !cpDirExisted
		prov.cpDir = cpDir
		prov.createdProj = !projExisted
		prov.projDir = projDir
	}
	prov.createdInMem = true
	prov.prevKeyOrder = slices.Clone(s.restoreKeyOrder)
	if _, ok := s.restoreKeys[slug]; !ok && len(s.restoreKeyOrder) >= maxCachedProjects {
		prov.evictedSlug = s.restoreKeyOrder[0]
		prov.evictedKey = s.restoreKeys[prov.evictedSlug]
	}
	s.cacheRestoreKeyLocked(slug, buf)
	return buf, prov, nil
}

func (s *Store) rollbackRestoreKeyLocked(slug string, prov restoreKeyProvision) {
	if prov.createdKey && prov.keyPath != "" {
		_ = os.Remove(prov.keyPath)
	}
	if prov.createdCPDir && prov.cpDir != "" {
		_ = os.Remove(prov.cpDir)
	}
	if prov.createdProj && prov.projDir != "" {
		_ = os.Remove(prov.projDir)
	}
	if prov.createdInMem {
		delete(s.restoreKeys, slug)
		s.restoreKeyOrder = prov.prevKeyOrder
		if prov.evictedSlug != "" && len(prov.evictedKey) > 0 {
			s.restoreKeys[prov.evictedSlug] = prov.evictedKey
		}
	}
}

func (s *Store) cacheRestoreKeyLocked(slug string, key []byte) {
	if s.restoreKeys == nil {
		s.restoreKeys = make(map[string][]byte)
	}
	if _, exists := s.restoreKeys[slug]; !exists {
		for len(s.restoreKeyOrder) >= maxCachedProjects {
			oldest := s.restoreKeyOrder[0]
			s.restoreKeyOrder = s.restoreKeyOrder[1:]
			delete(s.restoreKeys, oldest)
		}
		s.restoreKeyOrder = append(s.restoreKeyOrder, slug)
	}
	s.restoreKeys[slug] = key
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

func signRestoreToken(key []byte, explorationID, projectSlug string, expUnix int64) string {
	mac := computeRestoreMAC(key, explorationID, projectSlug, expUnix)
	return fmt.Sprintf("%s.%d.%s", restoreTokenPrefix, expUnix, hex.EncodeToString(mac))
}

func computeRestoreMAC(key []byte, explorationID, projectSlug string, expUnix int64) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(restoreTokenPrefix + "|" + strings.ToLower(explorationID) + "|" + strings.ToLower(projectSlug) + "|" + strconv.FormatInt(expUnix, 10)))
	full := h.Sum(nil)
	return full[:16]
}

func parseRestoreToken(raw string) (int64, []byte, bool) {
	parts := strings.Split(strings.TrimSpace(raw), ".")
	if len(parts) != 3 || parts[0] != restoreTokenPrefix {
		return 0, nil, false
	}
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || expUnix <= 0 {
		return 0, nil, false
	}
	if len(parts[2]) != 32 {
		return 0, nil, false
	}
	macBytes, err := hex.DecodeString(parts[2])
	if err != nil || len(macBytes) != 16 {
		return 0, nil, false
	}
	return expUnix, macBytes, true
}

func sanitizeExplorationID(raw string) string {
	clean := sanitizeLessonIdentifier(raw, 64)
	if clean == "" || strings.EqualFold(clean, globalLessonsDirName) || strings.Contains(clean, "..") {
		return ""
	}
	return strings.ToLower(clean)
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

func clampRestoreTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return DefaultRestoreTTL
	}
	if ttl < minRestoreTTL {
		return minRestoreTTL
	}
	if ttl > maxRestoreTTL {
		return maxRestoreTTL
	}
	return ttl
}

func cloneCheckpoint(src ExplorationCheckpoint) ExplorationCheckpoint {
	cp := src
	if src.SessionState != nil {
		st := cloneSavedSessionState(*src.SessionState)
		cp.SessionState = &st
	}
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
	return cp
}

func sanitizeSavedSessionState(src SavedSessionState) SavedSessionState {
	st := cloneSavedSessionState(src)
	st.SessionID = sanitizeLessonIdentifier(st.SessionID, 64)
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
			b.Turns = clampNonNegInt(b.Turns)
			b.Tokens = clampInt64Range(b.Tokens, 0, maxSavedTokenBudget)
			b.Stalled = clampNonNegInt(b.Stalled)
			if len(b.Hypotheses) > maxSavedBranchHyps {
				b.Hypotheses = b.Hypotheses[len(b.Hypotheses)-maxSavedBranchHyps:]
			}
			cleanHyps := make([]string, 0, len(b.Hypotheses))
			for _, h := range b.Hypotheses {
				if ch := sanitizeBoardText(h, 200); ch != "" {
					cleanHyps = append(cleanHyps, ch)
				}
			}
			if len(cleanHyps) == 0 {
				b.Hypotheses = nil
			} else {
				b.Hypotheses = cleanHyps
			}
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
	return st
}

func sanitizeSavedPlan(src planner.SwarmPlan) planner.SwarmPlan {
	p := src
	p.TotalBudgetUSD = clampFiniteRange(p.TotalBudgetUSD, 0, maxSavedBudgetUSD)
	p.Wave1CapUSD = clampFiniteRange(p.Wave1CapUSD, 0, p.TotalBudgetUSD)
	p.Wave2ReserveUSD = clampFiniteRange(p.Wave2ReserveUSD, 0, p.TotalBudgetUSD)
	p.Wave1Share = clampFiniteRange(p.Wave1Share, 0, 1.0)
	p.Wave1MaxItemCostUSD = clampFiniteRange(p.Wave1MaxItemCostUSD, 0, maxSavedBudgetUSD)
	p.MarginalEVFloorUSD = clampFiniteRange(p.MarginalEVFloorUSD, 0, maxSavedBudgetUSD)
	p.RoutineBlendedPerM = clampFiniteRange(p.RoutineBlendedPerM, 0, maxSavedBudgetUSD)
	p.FlagshipBlendedPerM = clampFiniteRange(p.FlagshipBlendedPerM, 0, maxSavedBudgetUSD)
	p.BlendedSwarmPerM = clampFiniteRange(p.BlendedSwarmPerM, 0, maxSavedBudgetUSD)
	p.TokenBudget = clampInt64Range(p.TokenBudget, 0, maxSavedTokenBudget)
	p.RecommendedWorkers = clampIntRange(p.RecommendedWorkers, 0, maxSavedWorkers)
	p.MaxWorkersCap = clampIntRange(p.MaxWorkersCap, 0, maxSavedWorkers)
	p.ParallelWave2Workers = clampIntRange(p.ParallelWave2Workers, 0, maxSavedWorkers)
	switch p.Regime {
	case planner.RegimeScarcity, planner.RegimeBalanced, planner.RegimeAbundance:
	default:
		switch {
		case p.TotalBudgetUSD <= 0:
			p.Regime = ""
		case p.TotalBudgetUSD <= 15.0:
			p.Regime = planner.RegimeScarcity
		case p.TotalBudgetUSD <= 100.0:
			p.Regime = planner.RegimeBalanced
		default:
			p.Regime = planner.RegimeAbundance
		}
	}
	if len(p.ActiveLayers) > 0 || p.TotalBudgetUSD > 0 {
		p.ActiveLayers = planner.NormalizeLayers(p.ActiveLayers)
	} else {
		p.ActiveLayers = nil
	}
	p.RoutineModel = sanitizeBoardText(p.RoutineModel, 120)
	p.FlagshipModel = sanitizeBoardText(p.FlagshipModel, 120)
	return p
}

func clampFiniteRange(v, low, high float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < low {
		return low
	}
	if v > high {
		return high
	}
	return v
}

func roundMicroUSD(v float64) float64 {
	return math.Round(v*1_000_000.0) / 1_000_000.0
}

func clampIntRange(v, low, high int) int {
	if v < low {
		return low
	}
	if v > high {
		return high
	}
	return v
}

func clampInt64Range(v, low, high int64) int64 {
	if v < low {
		return low
	}
	if v > high {
		return high
	}
	return v
}

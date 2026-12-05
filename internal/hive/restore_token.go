package hive

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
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

// TaskResumeResult delivers a single Kanban task's persisted ResumeBody alongside project WarmContext (read-only).
type TaskResumeResult struct {
	ProjectSlug string          `json:"project_slug"`
	Task        SwarmTask       `json:"task"`
	ResumeBody  *TaskResumeBody `json:"resume_body,omitempty"`
	WarmContext WarmContext     `json:"warm_context"`
}

// RestoreTaskContext loads a Kanban task's structured ResumeBody and project WarmContext strictly read-only.
func (s *Store) RestoreTaskContext(projectSlug, taskID string) (TaskResumeResult, error) {
	if s == nil {
		return TaskResumeResult{}, errors.New("hive store is not configured")
	}
	slug := SlugifyTarget("", projectSlug)
	cleanTaskID := sanitizeLessonIdentifier(taskID, 32)
	if cleanTaskID == "" {
		return TaskResumeResult{}, ErrTaskNotFound
	}
	board, err := s.loadBoardSnapshotReadOnly(slug)
	if err != nil {
		return TaskResumeResult{}, err
	}
	if board == nil {
		return TaskResumeResult{}, ErrTaskNotFound
	}
	idx := findTaskIndex(board.Tasks, cleanTaskID)
	if idx < 0 {
		return TaskResumeResult{}, ErrTaskNotFound
	}
	task := cloneSwarmTask(board.Tasks[idx])
	s.mu.Lock()
	warm, _, _ := s.buildWarmContextReadOnlyLocked(&ExplorationCheckpoint{
		ExplorationID: DefaultExplorationID(slug),
		ProjectSlug:   slug,
		TargetURL:     board.TargetURL,
	}, 8, time.Now().UTC())
	s.mu.Unlock()
	return TaskResumeResult{
		ProjectSlug: slug,
		Task:        task,
		ResumeBody:  cloneTaskResumeBody(task.ResumeBody),
		WarmContext: warm,
	}, nil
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

// VerifyRestoreToken reports whether rawToken is a valid, non-expired restore_token for the project's exploration checkpoint.
func (s *Store) VerifyRestoreToken(projectSlug, explorationID, rawToken string) bool {
	if s == nil {
		return false
	}
	slug := SlugifyTarget("", projectSlug)
	if slug == "" {
		return false
	}
	tokenExpUnix, tokenMAC, ok := parseRestoreToken(rawToken)
	if !ok {
		return false
	}
	nowUnix := time.Now().UTC().Unix()

	s.mu.Lock()
	defer s.mu.Unlock()

	key, err := s.loadRestoreKeyReadOnlyLocked(slug)
	if err != nil || len(key) == 0 {
		return false
	}
	var expCandidates []string
	if cleanExp := sanitizeExplorationID(explorationID); cleanExp != "" {
		expCandidates = append(expCandidates, cleanExp)
	} else {
		expCandidates = append(expCandidates, DefaultExplorationID(slug))
		for _, cp := range s.checkpoints {
			if cp != nil && cp.ProjectSlug == slug && cp.ExplorationID != "" && !slices.Contains(expCandidates, cp.ExplorationID) {
				expCandidates = append(expCandidates, cp.ExplorationID)
			}
		}
		if s.baseDir != "" {
			cpDir := filepath.Join(s.baseDir, slug, checkpointsDirName)
			if entries, rErr := os.ReadDir(cpDir); rErr == nil {
				for _, ent := range entries {
					if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
						continue
					}
					raw, readErr := os.ReadFile(filepath.Join(cpDir, ent.Name()))
					if readErr != nil {
						continue
					}
					var hdr struct {
						ExplorationID string `json:"exploration_id"`
					}
					if json.Unmarshal(raw, &hdr) == nil {
						if id := sanitizeExplorationID(hdr.ExplorationID); id != "" && !slices.Contains(expCandidates, id) {
							expCandidates = append(expCandidates, id)
						}
					}
				}
			}
		}
	}
	for _, expID := range expCandidates {
		if hmac.Equal(tokenMAC, computeRestoreMAC(key, expID, slug, tokenExpUnix)) {
			return nowUnix < tokenExpUnix
		}
	}
	return false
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

func cloneBanditSnapshot(src *bandit.Snapshot) *bandit.Snapshot {
	if src == nil {
		return nil
	}
	cp := *src
	if len(src.Arms) > 0 {
		cp.Arms = slices.Clone(src.Arms)
	} else {
		cp.Arms = nil
	}
	return &cp
}

func sanitizeBanditSnapshot(src *bandit.Snapshot) *bandit.Snapshot {
	if src == nil {
		return nil
	}
	in := *cloneBanditSnapshot(src)
	eng := bandit.NewEngine(bandit.Config{
		Mode:           in.Mode,
		TotalBudgetUSD: in.TotalBudgetUSD,
		GammaForget:    in.GammaForget,
		Seed:           in.Seed,
		SeedStream:     in.SeedStream,
	})
	if err := eng.RestoreSnapshot(in); err != nil {
		in.Mode = bandit.PolicyThompsonWhittle
		_ = eng.RestoreSnapshot(in)
	}
	out := eng.ExportSnapshot()
	return &out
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

// OpenProofVault opens or retrieves the per-project cryptographic proof Vault rooted strictly at <projects_dir>/<slug>/proofs/.
// Opening a vault never creates directories or writes files on disk until a receipt is appended.
func (s *Store) OpenProofVault(projectSlug string) (*proof.Vault, error) {
	if s == nil {
		return nil, errors.New("hive store is not configured")
	}
	slug, err := resolveProofProjectSlug(projectSlug)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if v, ok := s.proofVaults[slug]; ok && v != nil {
		return v, nil
	}

	projDir, err := s.proofProjectDirLocked(slug)
	if err != nil {
		return nil, err
	}
	if projDir != "" {
		if err := s.checkNewDiskProjectCapacityLocked(projDir); err != nil {
			return nil, err
		}
	}
	expID := peekProofExplorationID(projDir, slug)
	v, err := proof.OpenVault(projDir, slug, expID)
	if err != nil {
		return nil, err
	}
	s.cacheProofVaultLocked(slug, v)
	return v, nil
}

// ExportProofBundle returns a strictly read-only proof Bundle for projectSlug without creating directories or modifying disk.
// When redact is true, sensitive request headers and response body diffs are stripped while preserving Merkle proof integrity.
func (s *Store) ExportProofBundle(projectSlug string, redact bool) (proof.Bundle, error) {
	if s == nil {
		return proof.Bundle{}, errors.New("hive store is not configured")
	}
	slug, err := resolveProofProjectSlug(projectSlug)
	if err != nil {
		return proof.Bundle{}, err
	}

	s.mu.Lock()
	cached := s.proofVaults[slug]
	projDir, dirErr := s.proofProjectDirLocked(slug)
	s.mu.Unlock()

	if cached != nil {
		return cached.ExportBundle(redact)
	}
	if dirErr != nil {
		return proof.Bundle{}, dirErr
	}
	if projDir == "" {
		emptyVault, openErr := proof.OpenVault("", slug, DefaultExplorationID(slug))
		if openErr != nil {
			return proof.Bundle{}, openErr
		}
		return emptyVault.ExportBundle(redact)
	}

	proofsDir := filepath.Join(projDir, "proofs")
	if _, statErr := os.Lstat(proofsDir); errors.Is(statErr, os.ErrNotExist) {
		emptyVault, openErr := proof.OpenVault("", slug, DefaultExplorationID(slug))
		if openErr != nil {
			return proof.Bundle{}, openErr
		}
		return emptyVault.ExportBundle(redact)
	}

	expID := peekProofExplorationID(projDir, slug)
	v, err := proof.OpenVault(projDir, slug, expID)
	if err != nil {
		return proof.Bundle{}, err
	}
	return v.ExportBundle(redact)
}

// ListProofReceipts returns a strictly read-only copy of all verified receipts stored for projectSlug without disk side effects.
func (s *Store) ListProofReceipts(projectSlug string) ([]proof.Receipt, error) {
	bundle, err := s.ExportProofBundle(projectSlug, false)
	if err != nil {
		return nil, err
	}
	return bundle.Receipts, nil
}

func resolveProofProjectSlug(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 96 {
		return "", ErrInvalidProjectSlug
	}
	if strings.EqualFold(trimmed, globalLessonsDirName) ||
		strings.HasPrefix(trimmed, ".") ||
		strings.Contains(trimmed, "..") ||
		strings.ContainsAny(trimmed, "/\\\x00") {
		return "", ErrInvalidProjectSlug
	}
	for _, r := range trimmed {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return "", ErrInvalidProjectSlug
	}
	slug := SlugifyTarget("", trimmed)
	if slug == "" || strings.EqualFold(slug, globalLessonsDirName) || strings.Contains(slug, "..") || strings.ContainsAny(slug, "/\\\x00") {
		return "", ErrInvalidProjectSlug
	}
	return slug, nil
}

func (s *Store) proofProjectDirLocked(slug string) (string, error) {
	if s.baseDir == "" {
		return "", nil
	}
	projDir := filepath.Join(s.baseDir, slug)
	if filepath.Dir(projDir) != s.baseDir || filepath.Base(projDir) != slug {
		return "", ErrInvalidProjectSlug
	}
	return projDir, nil
}

func (s *Store) cacheProofVaultLocked(slug string, v *proof.Vault) {
	if s.proofVaults == nil {
		s.proofVaults = make(map[string]*proof.Vault)
	}
	if _, exists := s.proofVaults[slug]; !exists {
		if len(s.proofVaultOrder) >= maxCachedProjects {
			oldest := s.proofVaultOrder[0]
			s.proofVaultOrder = s.proofVaultOrder[1:]
			delete(s.proofVaults, oldest)
		}
		s.proofVaultOrder = append(s.proofVaultOrder, slug)
	}
	s.proofVaults[slug] = v
}

func peekProofExplorationID(projDir, slug string) string {
	fallback := DefaultExplorationID(slug)
	if projDir == "" {
		return fallback
	}
	proofsDir := filepath.Join(projDir, "proofs")
	dirInfo, err := os.Lstat(proofsDir)
	if err != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return fallback
	}
	recPath := filepath.Join(proofsDir, "receipts.jsonl")
	recInfo, err := os.Lstat(recPath)
	if err != nil || recInfo.Mode()&os.ModeSymlink != 0 || !recInfo.Mode().IsRegular() {
		return fallback
	}
	f, err := os.Open(recPath)
	if err != nil {
		return fallback
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(io.LimitReader(f, 4<<20))
	scanner.Buffer(make([]byte, 16*1024), 4<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var first struct {
			ExplorationID string `json:"exploration_id"`
		}
		if json.Unmarshal(line, &first) == nil {
			return strings.TrimSpace(first.ExplorationID)
		}
		break
	}
	return fallback
}

func (s *Store) recordGraphEdgeCalibrationsLocked(slug string, deltas map[string]float64) {
	if len(deltas) == 0 {
		return
	}
	pm, err := s.loadExistingLocked("", slug)
	if err != nil || pm == nil {
		return
	}
	if pm.GraphEdgeCalibrations == nil {
		pm.GraphEdgeCalibrations = make(map[string]float64, len(deltas))
	}
	for k, v := range deltas {
		if len(pm.GraphEdgeCalibrations) >= graph.MaxEdges*2 {
			if _, exists := pm.GraphEdgeCalibrations[k]; !exists {
				continue
			}
		}
		pm.GraphEdgeCalibrations[k] = v
	}
	if s.baseDir != "" && pm.ProjectDir != "" {
		if memBytes, mErr := json.MarshalIndent(pm, "", "  "); mErr == nil {
			_ = writeFileAtomic(filepath.Join(pm.ProjectDir, "memory.json"), append(memBytes, '\n'))
		}
	}
}

func preservePrevGraphWeights(g, prev *graph.Hypergraph, cal map[string]float64) {
	if g == nil || prev == nil {
		return
	}
	prevByID := make(map[string]float64)
	for _, e := range prev.ExportSnapshot().Edges {
		prevByID[e.ID] = e.Weight
	}
	for _, edge := range g.ExportSnapshot().Edges {
		if _, hasID := cal[edge.ID]; hasID {
			continue
		}
		if _, hasType := cal[edge.EdgeType]; hasType {
			continue
		}
		if prevW, ok := prevByID[edge.ID]; ok && !math.IsNaN(prevW) && !math.IsInf(prevW, 0) && prevW > 0 && math.Abs(prevW-edge.Weight) > 1e-9 {
			updated := edge
			updated.Weight = prevW
			_ = g.AddHyperedge(updated)
		}
	}
}

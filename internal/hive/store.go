// Package hive implements per-target persistent project memory, low/medium-to-critical chain synthesis, anti-premature-stop gates, stigmergic colony brainstorm boards, and global agent cheat-sheets.
package hive

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive/lessons"
	"github.com/ProximaCA/artex-copatelonline/internal/hive/rpg"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

// RoleScout maps new surface endpoints, parameters, and trust boundaries in Wave 1.
const RoleScout = "scout"

// RoleForager expands high-pheromone leads and sibling routes around active surfaces.
const RoleForager = "forager"

// RoleAlchemist correlates accumulated low and medium signals into cross-layer critical chains.
const RoleAlchemist = "alchemist"

// RoleCritic challenges weak assumptions and filters noisy trails during brainstorm rounds.
const RoleCritic = "critic"

// RoleGuard verifies concrete HTTP evidence and enforces completion gates before reporting.
const RoleGuard = "guard"

// ModeSecurity denotes standard vulnerability assessment and HTTP proof validation.
const ModeSecurity = "security"

// ModeImprove denotes engineering self-improvement, architecture refactoring, and performance optimization tasks.
const ModeImprove = "improve"

const (
	maxCachedProjects     = 512
	maxDiskProjects       = 512
	maxProjectFindings    = 512
	maxProjectRoutes      = 1024
	maxProjectLeads       = 256
	maxProjectChains      = 128
	maxBrainstorms        = 64
	maxProposalsPerBar    = 64
	maxVotesPerProposal   = 128
	maxBrainstormLogBytes = 4 << 20 // 4 MiB
	maxTextBytes          = 1024
)

// ErrProjectNotFound is returned by read-only lookups when no project memory exists in RAM or on disk.
var ErrProjectNotFound = errors.New("project memory not found")

// ErrBrainstormNotFound is returned when a bar_id cannot be found in project memory.
var ErrBrainstormNotFound = errors.New("brainstorm session not found")

// ErrAlreadySpokeInRound is returned when the same agent submits multiple proposals in one round without advancing.
var ErrAlreadySpokeInRound = errors.New("agent already spoke in the current brainstorm round")

// ErrInvalidProjectSlug is returned when a project slug is empty, reserved, or contains unsafe path characters.
var ErrInvalidProjectSlug = errors.New("invalid project slug")

// Store manages thread-safe in-memory and optional on-disk (<baseDir>/<project_slug>/) project memories.
type Store struct {
	mu                sync.Mutex
	boardMu           sync.Mutex
	runtimeMu         sync.Mutex
	baseDir           string
	projects          map[string]*ProjectMemory
	order             []string
	diskPersisted     map[string]bool
	diskHasCtx        map[string]bool
	lastGraphJSON     map[string][]byte
	boards            map[string]*SwarmBoard
	boardOrder        []string
	boardSeqs         map[string]uint64
	boardWAL          *boardWAL
	checkpoints       map[string]*ExplorationCheckpoint
	checkpointOrder   []string
	restoreKeys       map[string][]byte
	restoreKeyOrder   []string
	proofVaults       map[string]*proof.Vault
	proofVaultOrder   []string
	graphs            map[string]*graph.Hypergraph
	graphOrder        []string
	lessonsMgr        *lessons.Manager
	fleetMgr          *rpg.FleetManager
	runtimeCfg        *RuntimeConfig
	runtimeCfgLoaded  bool
	runtimeCfgStat    globalFileStat
	spendLedger       *ProviderSpendLedger
	spendLedgerLoaded bool
	spendLedgerStat   globalFileStat
	lastPersistErr    error
}

// LastPersistError returns the most recent disk persistence error encountered by Store, if any.
func (s *Store) LastPersistError() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastPersistErr
}

// NewStore creates a project memory Store backed by baseDir (or pure in-memory when baseDir is empty).
func NewStore(baseDir string) (*Store, error) {
	cleanBase := strings.TrimSpace(baseDir)
	if cleanBase != "" {
		cleanBase = filepath.Clean(cleanBase)
		if err := os.MkdirAll(cleanBase, 0o700); err != nil {
			return nil, fmt.Errorf("create projects directory: %w", err)
		}
	}
	st := &Store{
		baseDir:       cleanBase,
		projects:      make(map[string]*ProjectMemory),
		diskPersisted: make(map[string]bool),
		diskHasCtx:    make(map[string]bool),
		lastGraphJSON: make(map[string][]byte),
		boards:        make(map[string]*SwarmBoard),
		boardSeqs:     make(map[string]uint64),
		checkpoints:   make(map[string]*ExplorationCheckpoint),
		restoreKeys:   make(map[string][]byte),
		proofVaults:   make(map[string]*proof.Vault),
		graphs:        make(map[string]*graph.Hypergraph),
		lessonsMgr:    lessons.NewManager(cleanBase),
		fleetMgr:      rpg.NewFleetManager(cleanBase),
	}
	st.initBoardWAL()
	return st, nil
}

// BaseDir returns the configured root directory for per-target project folders, or empty when in-memory only.
func (s *Store) BaseDir() string {
	if s == nil {
		return ""
	}
	return s.baseDir
}

// Close flushes pending coalesced WAL and fleet profile writes cleanly before shutdown.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	if s.boardWAL != nil {
		s.boardWAL.drainPending()
	}
	s.FlushFleet()
	return nil
}

// SlugifyTarget derives a path-safe, idempotent, deterministic folder slug for a target URL or explicit project name.
func SlugifyTarget(targetURL, explicitProject string) string {
	raw := strings.TrimSpace(explicitProject)
	if isCanonicalSlug(raw) {
		return strings.ToLower(raw)
	}
	seed := raw
	if raw == "" {
		trimmedTarget := sanitizeSingleLine(targetURL, 512)
		raw = trimmedTarget
		seed = trimmedTarget
		if hostAuth, canonOrigin, ok := normalizeTargetOrigin(trimmedTarget); ok {
			raw = hostAuth
			seed = canonOrigin
		}
	}
	if raw == "" {
		return "default-project"
	}

	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(raw) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "target"
	}
	if len(slug) > 44 {
		slug = strings.Trim(slug[:44], "-")
	}
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(seed))))
	return slug + "-" + hex.EncodeToString(sum[:3])
}

func normalizeTargetOrigin(raw string) (hostAuthority, canonicalOrigin string, ok bool) {
	trimmed := sanitizeSingleLine(raw, 512)
	if trimmed == "" {
		return "", "", false
	}
	toParse := trimmed
	if !strings.Contains(toParse, "://") {
		if strings.ContainsAny(toParse, " \t") {
			return "", "", false
		}
		toParse = "https://" + toParse
	}
	parsed, err := url.Parse(toParse)
	if err != nil || parsed.Hostname() == "" {
		return "", "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", false
	}
	hostname := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(hostname, ":") {
		hostAuthority = "[" + hostname + "]"
	} else {
		hostAuthority = hostname
	}
	if port != "" {
		hostAuthority += ":" + port
	}
	return hostAuthority, scheme + "://" + hostAuthority, true
}

func matchesTargetHost(candidateURL, wantHost string) bool {
	if wantHost == "" || strings.TrimSpace(candidateURL) == "" {
		return false
	}
	candHost, _, ok := normalizeTargetOrigin(candidateURL)
	return ok && candHost == wantHost
}

func isCanonicalSlug(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if lower == "default-project" {
		return true
	}
	if len(lower) < 8 || len(lower) > 51 {
		return false
	}
	idx := strings.LastIndexByte(lower, '-')
	if idx <= 0 || len(lower)-idx-1 != 6 {
		return false
	}
	suffix := lower[idx+1:]
	for i := range len(suffix) {
		c := suffix[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	prefix := lower[:idx]
	prevDash := true
	for i := range len(prefix) {
		c := prefix[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			prevDash = false
		case c == '-' && !prevDash:
			prevDash = true
		default:
			return false
		}
	}
	return !prevDash
}

// InferTaskMode resolves whether a task operates in security assessment mode or engineering self-improvement mode.
func InferTaskMode(explicitMode, objective string) string {
	switch strings.ToLower(strings.TrimSpace(explicitMode)) {
	case ModeImprove, "engineering", "refactor", "optimize", "self-improve", "self_improve", "code":
		return ModeImprove
	case ModeSecurity, "audit", "pentest", "vuln":
		return ModeSecurity
	}
	lower := strings.ToLower(objective)
	hasSecurity := strings.Contains(lower, "vuln") || strings.Contains(lower, "уязв") || strings.Contains(lower, "pentest") ||
		strings.Contains(lower, "idor") || strings.Contains(lower, "xss") || strings.Contains(lower, "ssrf")
	if hasSecurity {
		return ModeSecurity
	}
	if strings.Contains(lower, "улучш") || strings.Contains(lower, "рефактор") || strings.Contains(lower, "оптимиз") ||
		strings.Contains(lower, "самоулучш") || strings.Contains(lower, "improve") || strings.Contains(lower, "refactor") ||
		strings.Contains(lower, "optimize") || strings.Contains(lower, "ergonom") || strings.Contains(lower, "bottleneck") {
		return ModeImprove
	}
	return ModeSecurity
}

// EffectiveMode returns the resolved task mode ("security" or "improve") for this project memory.
func (pm *ProjectMemory) EffectiveMode() string {
	return effectiveMode(pm)
}

// MatchingProjectSlugs returns existing project slugs whose target host matches targetURL without creating directories.
func (s *Store) MatchingProjectSlugs(targetURL string) []string {
	if s == nil || strings.TrimSpace(targetURL) == "" {
		return nil
	}
	defaultSlug := SlugifyTarget(targetURL, "")
	targetHost, _, hasHost := normalizeTargetOrigin(targetURL)

	s.mu.Lock()
	defer s.mu.Unlock()

	seen := make(map[string]bool)
	var out []string
	add := func(slug string) {
		if slug != "" && !seen[slug] {
			seen[slug] = true
			out = append(out, slug)
		}
	}
	if defaultSlug != "" {
		if _, ok := s.projects[defaultSlug]; ok {
			add(defaultSlug)
		} else if s.baseDir != "" {
			if info, err := os.Stat(filepath.Join(s.baseDir, defaultSlug, "memory.json")); err == nil && !info.IsDir() {
				add(defaultSlug)
			}
		}
	}
	if hasHost {
		for slug, pm := range s.projects {
			if matchesTargetHost(pm.TargetURL, targetHost) {
				add(slug)
			}
		}
		if s.baseDir != "" {
			if entries, err := os.ReadDir(s.baseDir); err == nil {
				for _, entry := range entries {
					if !entry.IsDir() || entry.Name() == globalLessonsDirName {
						continue
					}
					dirSlug := entry.Name()
					if seen[dirSlug] {
						continue
					}
					raw, readErr := os.ReadFile(filepath.Join(s.baseDir, dirSlug, "memory.json"))
					if readErr != nil {
						continue
					}
					var loaded ProjectMemory
					if json.Unmarshal(raw, &loaded) == nil && matchesTargetHost(loaded.TargetURL, targetHost) {
						add(dirSlug)
					}
				}
			}
		}
	}
	return out
}

func (s *Store) loadMatchingHostProjectsLocked(targetURL string) []*ProjectMemory {
	defaultSlug := SlugifyTarget(targetURL, "")
	targetHost, _, hasHost := normalizeTargetOrigin(targetURL)

	if defaultSlug != "" {
		if _, ok := s.projects[defaultSlug]; !ok && s.baseDir != "" {
			_, _ = s.loadExistingLocked(targetURL, "")
		}
	}
	if s.baseDir != "" && hasHost {
		if entries, err := os.ReadDir(s.baseDir); err == nil {
			for _, entry := range entries {
				if !entry.IsDir() || entry.Name() == globalLessonsDirName {
					continue
				}
				dirSlug := entry.Name()
				if _, cached := s.projects[dirSlug]; cached {
					continue
				}
				memPath := filepath.Join(s.baseDir, dirSlug, "memory.json")
				raw, readErr := os.ReadFile(memPath)
				if readErr != nil {
					continue
				}
				var loaded ProjectMemory
				if json.Unmarshal(raw, &loaded) != nil {
					continue
				}
				if matchesTargetHost(loaded.TargetURL, targetHost) {
					loaded.ProjectSlug = dirSlug
					loaded.ProjectDir = filepath.Join(s.baseDir, dirSlug)
					loaded.TargetURL = sanitizeSingleLine(loaded.TargetURL, 512)
					recomputeStats(&loaded)
					s.cacheProjectLocked(dirSlug, &loaded)
				}
			}
		}
	}

	var slugs []string
	for slug, pm := range s.projects {
		if slug == defaultSlug || (hasHost && matchesTargetHost(pm.TargetURL, targetHost)) {
			slugs = append(slugs, slug)
		}
	}
	slices.Sort(slugs)
	out := make([]*ProjectMemory, 0, len(slugs))
	for _, slug := range slugs {
		if pm := s.projects[slug]; pm != nil {
			out = append(out, pm)
		}
	}
	return out
}

func (s *Store) cacheProjectLocked(slug string, pm *ProjectMemory) {
	if _, exists := s.projects[slug]; !exists {
		for len(s.order) >= maxCachedProjects {
			oldest := s.order[0]
			s.order = s.order[1:]
			delete(s.projects, oldest)
			delete(s.diskPersisted, oldest)
			delete(s.diskHasCtx, oldest)
			delete(s.lastGraphJSON, oldest)
		}
		s.order = append(s.order, slug)
	}
	s.projects[slug] = pm
}

func (s *Store) checkNewDiskProjectCapacityLocked(projDir string) error {
	if s.baseDir == "" || projDir == "" {
		return nil
	}
	if info, err := os.Stat(projDir); err == nil && info.IsDir() {
		return nil
	}
	entries, err := os.ReadDir(s.baseDir)
	if err != nil {
		return fmt.Errorf("read projects directory: %w", err)
	}
	dirCount := 0
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != globalLessonsDirName {
			dirCount++
		}
	}
	if dirCount >= maxDiskProjects {
		return fmt.Errorf("project directory limit (%d) reached", maxDiskProjects)
	}
	return nil
}

func (s *Store) ensureProjectDirLocked(projDir string) error {
	if s.baseDir == "" || projDir == "" {
		return nil
	}
	if err := s.checkNewDiskProjectCapacityLocked(projDir); err != nil {
		return err
	}
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		return fmt.Errorf("mkdir project folder: %w", err)
	}
	return nil
}

func (s *Store) loadExistingLocked(targetURL, explicitProject string) (*ProjectMemory, error) {
	slug := SlugifyTarget(targetURL, explicitProject)
	if pm, ok := s.projects[slug]; ok {
		return pm, nil
	}
	if s.baseDir == "" {
		return nil, ErrProjectNotFound
	}
	projDir := filepath.Join(s.baseDir, slug)
	memPath := filepath.Join(projDir, "memory.json")
	raw, err := os.ReadFile(memPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrProjectNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read project memory %s: %w", memPath, err)
	}
	var loaded ProjectMemory
	if jsonErr := json.Unmarshal(raw, &loaded); jsonErr != nil {
		return nil, fmt.Errorf("corrupt project memory %s: %w", memPath, jsonErr)
	}
	loaded.ProjectSlug = slug
	loaded.ProjectDir = projDir
	loaded.TargetURL = sanitizeSingleLine(loaded.TargetURL, 512)
	if loaded.TargetURL == "" && sanitizeSingleLine(targetURL, 512) != "" {
		loaded.TargetURL = sanitizeSingleLine(targetURL, 512)
	}
	recomputeStats(&loaded)
	s.cacheProjectLocked(slug, &loaded)
	return &loaded, nil
}

func (s *Store) getOrLoadLocked(targetURL, explicitProject string) (*ProjectMemory, error) {
	cleanTarget := sanitizeSingleLine(targetURL, 512)
	pm, err := s.loadExistingLocked(cleanTarget, explicitProject)
	if err == nil {
		if pm.TargetURL == "" && cleanTarget != "" {
			pm.TargetURL = cleanTarget
		}
		return pm, nil
	}
	if !errors.Is(err, ErrProjectNotFound) {
		return nil, err
	}

	slug := SlugifyTarget(cleanTarget, explicitProject)
	nowUTC := time.Now().UTC().Format(time.RFC3339)
	var projDir string
	if s.baseDir != "" {
		projDir = filepath.Join(s.baseDir, slug)
		if err := s.checkNewDiskProjectCapacityLocked(projDir); err != nil {
			return nil, err
		}
	}

	created := &ProjectMemory{
		ProjectSlug: slug,
		TargetURL:   cleanTarget,
		ProjectDir:  projDir,
		CreatedUTC:  nowUTC,
		UpdatedUTC:  nowUTC,
	}
	recomputeStats(created)
	s.cacheProjectLocked(slug, created)
	return created, nil
}

type persistMask uint8

const (
	persistMem persistMask = 1 << iota
	persistContextMD
	persistGraph
	persistAll = persistMem | persistContextMD | persistGraph
)

func restoreOrRemoveFile(path string, prev []byte, prevErr error) {
	if prevErr == nil {
		_ = writeFileAtomic(path, prev)
	} else if errors.Is(prevErr, os.ErrNotExist) {
		_ = os.Remove(path)
	}
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func isExistingDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func (s *Store) snapshotRollbackLocked(pm *ProjectMemory) func() {
	var hadDiskDir, hadDiskMem, hadDiskCtx, hadDiskGraph bool
	var prevGraphBytes []byte
	prevGraph := s.graphs[pm.ProjectSlug]
	if s.baseDir != "" && pm.ProjectDir != "" {
		if s.diskPersisted[pm.ProjectSlug] {
			hadDiskDir, hadDiskMem, hadDiskCtx = true, true, s.diskHasCtx[pm.ProjectSlug]
			if cached := s.lastGraphJSON[pm.ProjectSlug]; len(cached) > 0 {
				hadDiskGraph, prevGraphBytes = true, cached
			}
		} else {
			hadDiskDir = isExistingDir(pm.ProjectDir)
			hadDiskMem = isRegularFile(filepath.Join(pm.ProjectDir, "memory.json"))
			hadDiskCtx = isRegularFile(filepath.Join(pm.ProjectDir, "CONTEXT.md"))
			if rawG, rErr := os.ReadFile(filepath.Join(pm.ProjectDir, "graph.json")); rErr == nil {
				hadDiskGraph, prevGraphBytes = true, rawG
			}
		}
	}
	backup := cloneProjectMemory(pm)
	return func() {
		*pm = backup
		if prevGraph != nil {
			s.graphs[backup.ProjectSlug] = prevGraph
		} else {
			delete(s.graphs, backup.ProjectSlug)
		}
		delete(s.diskPersisted, backup.ProjectSlug)
		delete(s.diskHasCtx, backup.ProjectSlug)
		if hadDiskGraph {
			s.lastGraphJSON[backup.ProjectSlug] = prevGraphBytes
		} else {
			delete(s.lastGraphJSON, backup.ProjectSlug)
		}
		if s.baseDir == "" || backup.ProjectDir == "" {
			return
		}
		memPath := filepath.Join(backup.ProjectDir, "memory.json")
		ctxPath := filepath.Join(backup.ProjectDir, "CONTEXT.md")
		graphPath := filepath.Join(backup.ProjectDir, "graph.json")
		if hadDiskMem {
			if memBytes, mErr := json.MarshalIndent(&backup, "", "  "); mErr == nil {
				_ = writeFileAtomic(memPath, append(memBytes, '\n'))
			}
		} else if isRegularFile(memPath) {
			_ = os.Remove(memPath)
		}
		if hadDiskCtx {
			_ = writeFileAtomic(ctxPath, []byte(renderContextMarkdown(&backup)))
		} else if isRegularFile(ctxPath) {
			_ = os.Remove(ctxPath)
		}
		if hadDiskGraph {
			_ = writeFileAtomic(graphPath, prevGraphBytes)
		} else if isRegularFile(graphPath) {
			_ = os.Remove(graphPath)
		}
		if !hadDiskDir {
			_ = os.Remove(backup.ProjectDir)
		}
	}
}

func (s *Store) beginTxLocked(targetURL, explicitProject string) (*ProjectMemory, bool, func(), error) {
	cleanTarget := sanitizeSingleLine(targetURL, 512)
	slug := SlugifyTarget(cleanTarget, explicitProject)
	_, hadInCache := s.projects[slug]
	var hadDiskDir, hadDiskMem bool
	if s.baseDir != "" {
		projDir := filepath.Join(s.baseDir, slug)
		hadDiskDir = isExistingDir(projDir)
		hadDiskMem = isRegularFile(filepath.Join(projDir, "memory.json"))
	}
	pm, err := s.getOrLoadLocked(cleanTarget, explicitProject)
	if err != nil {
		return nil, false, nil, err
	}
	if hadInCache || hadDiskMem {
		return pm, true, s.snapshotRollbackLocked(pm), nil
	}
	rollback := func() {
		delete(s.projects, slug)
		s.order = slices.DeleteFunc(s.order, func(item string) bool { return item == slug })
		delete(s.graphs, slug)
		s.graphOrder = slices.DeleteFunc(s.graphOrder, func(item string) bool { return item == slug })
		delete(s.diskPersisted, slug)
		delete(s.diskHasCtx, slug)
		delete(s.lastGraphJSON, slug)
		if pm.ProjectDir == "" {
			return
		}
		for _, name := range []string{"memory.json", "CONTEXT.md", "graph.json"} {
			if p := filepath.Join(pm.ProjectDir, name); isRegularFile(p) {
				_ = os.Remove(p)
			}
		}
		if !hadDiskDir {
			_ = os.Remove(pm.ProjectDir)
		}
	}
	return pm, false, rollback, nil
}

func (s *Store) persistLocked(pm *ProjectMemory) error {
	return s.persistWithMaskLocked(pm, persistAll)
}

func (s *Store) persistWithMaskLocked(pm *ProjectMemory, mask persistMask) error {
	if s.baseDir == "" || pm.ProjectDir == "" || mask == 0 {
		return nil
	}
	if !s.diskPersisted[pm.ProjectSlug] {
		if err := s.ensureProjectDirLocked(pm.ProjectDir); err != nil {
			s.lastPersistErr = err
			return err
		}
	}
	memPath := filepath.Join(pm.ProjectDir, "memory.json")
	ctxPath := filepath.Join(pm.ProjectDir, "CONTEXT.md")
	writeCtx := mask&persistContextMD != 0
	writeGraph := mask&persistGraph != 0 && s.graphs[pm.ProjectSlug] != nil
	var prevMem, prevCtx []byte
	var prevMemErr, prevCtxErr error
	if mask&persistMem != 0 {
		memBytes, err := json.MarshalIndent(pm, "", "  ")
		if err != nil {
			s.lastPersistErr = err
			return err
		}
		if writeCtx || writeGraph {
			prevMem, prevMemErr = os.ReadFile(memPath)
		}
		if err := writeFileAtomic(memPath, append(memBytes, '\n')); err != nil {
			s.lastPersistErr = err
			return err
		}
		s.diskPersisted[pm.ProjectSlug] = true
	}
	if writeCtx {
		if writeGraph {
			prevCtx, prevCtxErr = os.ReadFile(ctxPath)
		}
		if err := writeFileAtomic(ctxPath, []byte(renderContextMarkdown(pm))); err != nil {
			if mask&persistMem != 0 {
				restoreOrRemoveFile(memPath, prevMem, prevMemErr)
			}
			s.lastPersistErr = err
			return err
		}
		s.diskHasCtx[pm.ProjectSlug] = true
	}
	if writeGraph {
		snap := s.graphs[pm.ProjectSlug].ExportSnapshot()
		graphBytes, gErr := json.MarshalIndent(snap, "", "  ")
		if gErr == nil {
			graphBytes = append(graphBytes, '\n')
			gErr = writeFileAtomic(filepath.Join(pm.ProjectDir, "graph.json"), graphBytes)
		}
		if gErr != nil {
			if mask&persistMem != 0 {
				restoreOrRemoveFile(memPath, prevMem, prevMemErr)
			}
			if writeCtx {
				restoreOrRemoveFile(ctxPath, prevCtx, prevCtxErr)
			}
			s.lastPersistErr = gErr
			return gErr
		}
		s.lastGraphJSON[pm.ProjectSlug] = graphBytes
	}
	return nil
}

func (s *Store) appendBrainstormEventLocked(pm *ProjectMemory, action string, bar *BarSession) error {
	if s.baseDir == "" || pm.ProjectDir == "" {
		return nil
	}
	if err := s.ensureProjectDirLocked(pm.ProjectDir); err != nil {
		s.lastPersistErr = err
		return err
	}
	entry := map[string]any{
		"ts_utc":    time.Now().UTC().Format(time.RFC3339),
		"action":    action,
		"bar_id":    bar.ID,
		"round":     bar.Round,
		"status":    bar.Status,
		"proposals": len(bar.Proposals),
		"consensus": bar.Consensus,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		s.lastPersistErr = err
		return err
	}
	logPath := filepath.Join(pm.ProjectDir, "brainstorm.jsonl")
	if info, statErr := os.Stat(logPath); statErr == nil && info.Size()+int64(len(line)+1) > maxBrainstormLogBytes {
		return nil
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		s.lastPersistErr = err
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(append(line, '\n')); err != nil {
		s.lastPersistErr = err
		return err
	}
	return nil
}

func writeFileAtomic(targetPath string, content []byte) error {
	return lessons.WriteFileAtomic(targetPath, content)
}

func syncDir(dir string) error {
	return lessons.SyncDir(dir)
}

func (s *Store) cacheGraphLocked(slug string, g *graph.Hypergraph) {
	if s.graphs == nil {
		s.graphs = make(map[string]*graph.Hypergraph)
	}
	if _, exists := s.graphs[slug]; !exists {
		if len(s.graphOrder) >= maxCachedProjects {
			oldest := s.graphOrder[0]
			s.graphOrder = s.graphOrder[1:]
			delete(s.graphs, oldest)
		}
		s.graphOrder = append(s.graphOrder, slug)
	}
	s.graphs[slug] = g
}

func loadGraphFileReadOnly(graphPath, slug string) (*graph.Hypergraph, bool, error) {
	info, err := os.Lstat(graphPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, safeStorageErr(errors.New("graph storage error"), "stat", slug+"/graph.json", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false, safeStorageErr(errors.New("graph storage error"), "invalid", slug+"/graph.json", errors.New("non-regular graph file"))
	}
	f, err := os.Open(graphPath)
	if err != nil {
		return nil, false, safeStorageErr(errors.New("graph storage error"), "open", slug+"/graph.json", err)
	}
	defer func() { _ = f.Close() }()
	const maxGraphFileBytes = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(f, maxGraphFileBytes+1))
	if err != nil {
		return nil, false, safeStorageErr(errors.New("graph storage error"), "read", slug+"/graph.json", err)
	}
	if len(raw) > maxGraphFileBytes {
		return nil, false, safeStorageErr(errors.New("graph storage error"), "size", slug+"/graph.json", errors.New("graph snapshot exceeds limit"))
	}
	var snap graph.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, false, safeStorageErr(errors.New("graph storage error"), "corrupt", slug+"/graph.json", err)
	}
	g := graph.New()
	if err := g.RestoreSnapshot(snap); err != nil {
		return nil, false, safeStorageErr(errors.New("graph storage error"), "restore", slug+"/graph.json", err)
	}
	return g, true, nil
}

// Package hive implements per-target persistent project memory, low/medium-to-critical chain synthesis, anti-premature-stop gates, stigmergic colony brainstorm boards, and global agent cheat-sheets.
package hive

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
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

// FindingSignal represents an observed low/medium/high/critical finding stored in project memory.
type FindingSignal struct {
	ID         string `json:"id"`
	Severity   string `json:"severity"`
	Category   string `json:"category"`
	Layer      string `json:"layer"`
	Endpoint   string `json:"endpoint"`
	Summary    string `json:"summary"`
	AgentID    string `json:"agent_id,omitempty"`
	Verified   bool   `json:"verified"`
	Expanded   bool   `json:"expanded"`
	CreatedUTC string `json:"created_utc"`
}

// OpenLead represents a sibling route or follow-up surface hypothesis auto-derived from prior discoveries.
type OpenLead struct {
	ID            string  `json:"id"`
	Kind          string  `json:"kind"`
	ResourceScope string  `json:"resource_scope"`
	SuggestedPath string  `json:"suggested_path"`
	Rationale     string  `json:"rationale"`
	SourceFinding string  `json:"source_finding,omitempty"`
	PriorityScore float64 `json:"priority_score,omitempty"`
	Status        string  `json:"status"` // pending | verified | ruled_out
	CreatedUTC    string  `json:"created_utc"`
}

// ChainCandidate represents a composite high/critical risk hypothesis synthesized from multiple low/medium findings.
type ChainCandidate struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Rule           string   `json:"rule"`
	TargetSeverity string   `json:"target_severity"`
	RecommendedW2  string   `json:"recommended_method"`
	SourceFindings []string `json:"source_findings"`
	HopCount       int      `json:"hop_count,omitempty"`
	Hypothesis     string   `json:"hypothesis"`
	PriorityScore  float64  `json:"priority_score"`
	Status         string   `json:"status"` // pending | verified | ruled_out
	CreatedUTC     string   `json:"created_utc"`
}

// RoleAssignment binds a swarm worker slot to a bio-inspired colony role and model tier.
type RoleAssignment struct {
	Seat      int    `json:"seat"`
	AgentSlot string `json:"agent_slot"`
	Role      string `json:"role"`
	ModelTier string `json:"model_tier"`
	WaveFocus int    `json:"wave_focus"`
	Mandate   string `json:"mandate"`
}

// ProposalVote records a peer endorsement or critic challenge on a brainstorm proposal.
type ProposalVote struct {
	AgentID string `json:"agent_id"`
	Role    string `json:"role,omitempty"`
	Verdict string `json:"verdict"` // support | challenge
	Note    string `json:"note,omitempty"`
}

// BarProposal represents a single non-interrupting contribution at the colony brainstorm table.
type BarProposal struct {
	ID             string         `json:"id"`
	Round          int            `json:"round"`
	Seat           int            `json:"seat"`
	AgentID        string         `json:"agent_id"`
	Role           string         `json:"role"`
	Hypothesis     string         `json:"hypothesis"`
	FindingIDs     []string       `json:"finding_ids,omitempty"`
	Confidence     float64        `json:"confidence"`
	EstimatedEVUSD float64        `json:"estimated_ev_usd"`
	PheromoneScore float64        `json:"pheromone_score"`
	Votes          []ProposalVote `json:"votes,omitempty"`
	CreatedUTC     string         `json:"created_utc"`
}

// SwarmTaskSlice assigns a concrete collaborative sub-task to each colony role when executing a consensus hypothesis together.
type SwarmTaskSlice struct {
	Role      string `json:"role"`
	ModelTier string `json:"model_tier"`
	Directive string `json:"directive"`
}

// ConsensusDecision captures the winning collective plan elected by the colony brainstorm.
type ConsensusDecision struct {
	WinningProposalID string           `json:"winning_proposal_id"`
	WinningAgentID    string           `json:"winning_agent_id"`
	SharedHypothesis  string           `json:"shared_hypothesis"`
	PheromoneScore    float64          `json:"pheromone_score"`
	SourceFindings    []string         `json:"source_findings,omitempty"`
	RoleSlices        []SwarmTaskSlice `json:"role_slices"`
	DecidedUTC        string           `json:"decided_utc"`
}

// BarSession tracks a structured multi-agent brainstorm table ("10 agents in a bar") for a target project.
type BarSession struct {
	ID           string             `json:"id"`
	Topic        string             `json:"topic"`
	SharedTask   bool               `json:"shared_task"`
	Participants int                `json:"participants"`
	Round        int                `json:"round"`
	CurrentSeat  int                `json:"current_seat"`
	Status       string             `json:"status"` // open | converged
	Seats        []RoleAssignment   `json:"seats"`
	Proposals    []BarProposal      `json:"proposals"`
	Consensus    *ConsensusDecision `json:"consensus,omitempty"`
	CreatedUTC   string             `json:"created_utc"`
	UpdatedUTC   string             `json:"updated_utc"`
}

// ProjectStats summarizes finding counts and unresolved investigative obligations for a target project.
type ProjectStats struct {
	TotalRoutes       int `json:"total_routes"`
	LowCount          int `json:"low_count"`
	MediumCount       int `json:"medium_count"`
	HighCriticalCount int `json:"high_critical_count"`
	UnexpandedMediums int `json:"unexpanded_mediums"`
	PendingLeads      int `json:"pending_leads"`
	PendingChains     int `json:"pending_chains"`
	ActiveBrainstorms int `json:"active_brainstorms"`
}

// HarnessTelemetry tracks empirical vulnerability-discovery harness effectiveness across probes, chains, and proof gates.
type HarnessTelemetry struct {
	ProbesAuthorizedW1 int            `json:"probes_authorized_w1,omitempty"`
	ProbesAuthorizedW2 int            `json:"probes_authorized_w2,omitempty"`
	ProbesDenied       int            `json:"probes_denied,omitempty"`
	DuplicateProbes    int            `json:"duplicate_probes,omitempty"`
	ChainsVerified     int            `json:"chains_verified,omitempty"`
	ChainsRuledOut     int            `json:"chains_ruled_out,omitempty"`
	LeadsVerified      int            `json:"leads_verified,omitempty"`
	LeadsRuledOut      int            `json:"leads_ruled_out,omitempty"`
	ProofAccepted      int            `json:"proof_accepted,omitempty"`
	ProofRejected      int            `json:"proof_rejected,omitempty"`
	ProofRejectReasons map[string]int `json:"proof_reject_reasons,omitempty"`
}

// ProjectMemory holds the persistent cross-agent knowledge base for a single target project.
type ProjectMemory struct {
	ProjectSlug string            `json:"project_slug"`
	TargetURL   string            `json:"target_url"`
	TaskMode    string            `json:"task_mode,omitempty"`
	ProjectDir  string            `json:"-"`
	CreatedUTC  string            `json:"created_utc"`
	UpdatedUTC  string            `json:"updated_utc"`
	KnownRoutes []string          `json:"known_routes,omitempty"`
	Findings    []FindingSignal   `json:"findings,omitempty"`
	OpenLeads   []OpenLead        `json:"open_leads,omitempty"`
	Chains      []ChainCandidate  `json:"chain_candidates,omitempty"`
	Brainstorms []BarSession      `json:"brainstorms,omitempty"`
	Telemetry   *HarnessTelemetry `json:"telemetry,omitempty"`
	Stats       ProjectStats      `json:"stats"`
}

// ProjectBrief is a compact onboarding summary attached automatically to copatel_session_start responses.
type ProjectBrief struct {
	ProjectSlug        string        `json:"project_slug"`
	TaskMode           string        `json:"task_mode,omitempty"`
	ProjectDir         string        `json:"-"`
	Stats              ProjectStats  `json:"stats"`
	BoardSummary       *BoardStats   `json:"board_summary,omitempty"`
	KnownRoutes        []string      `json:"known_routes,omitempty"`
	TopUnclaimedTasks  []string      `json:"top_unclaimed_tasks,omitempty"`
	TopPendingChains   []string      `json:"top_pending_chains,omitempty"`
	TopPendingLeads    []string      `json:"top_pending_leads,omitempty"`
	LatestConsensus    string        `json:"latest_consensus,omitempty"`
	RecommendedActions []string      `json:"recommended_actions,omitempty"`
	GlobalCheatsheet   []string      `json:"global_cheatsheet,omitempty"`
	ColonyRoster       []RoleSummary `json:"colony_roster,omitempty"`
}

// RoleSummary condenses how many worker slots are assigned to each colony caste.
type RoleSummary struct {
	Role  string `json:"role"`
	Count int    `json:"count"`
}

// RecordInput carries a new finding, discovered route, or lead/chain status resolution into project memory.
type RecordInput struct {
	Project    string `json:"project"`
	TargetURL  string `json:"target_url"`
	TaskMode   string `json:"task_mode,omitempty"`
	SessionID  string `json:"session_id,omitempty"`
	Endpoint   string `json:"endpoint"`
	Severity   string `json:"severity"`
	Category   string `json:"category"`
	Layer      string `json:"layer"`
	Summary    string `json:"summary"`
	AgentID    string `json:"agent_id"`
	Verified   bool   `json:"verified"`
	ResolveID  string `json:"resolve_id"`
	Resolution string `json:"resolution"` // verified | ruled_out
}

// UnmarshalJSON decodes RecordInput while accepting common agent field aliases (project_id, target/url, id, route/path, title).
func (r *RecordInput) UnmarshalJSON(data []byte) error {
	type alias RecordInput
	aux := struct {
		*alias
		ProjectID string `json:"project_id"`
		Target    string `json:"target"`
		URL       string `json:"url"`
		ID        string `json:"id"`
		Route     string `json:"route"`
		Path      string `json:"path"`
		Title     string `json:"title"`
		Mode      string `json:"mode"`
	}{
		alias: (*alias)(r),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if strings.TrimSpace(r.Project) == "" && strings.TrimSpace(aux.ProjectID) != "" {
		r.Project = aux.ProjectID
	}
	if strings.TrimSpace(r.TargetURL) == "" {
		if strings.TrimSpace(aux.Target) != "" {
			r.TargetURL = aux.Target
		} else if strings.TrimSpace(aux.URL) != "" {
			r.TargetURL = aux.URL
		}
	}
	if strings.TrimSpace(r.SessionID) == "" && strings.TrimSpace(aux.ID) != "" {
		r.SessionID = aux.ID
	}
	if strings.TrimSpace(r.Endpoint) == "" {
		if strings.TrimSpace(aux.Route) != "" {
			r.Endpoint = aux.Route
		} else if strings.TrimSpace(aux.Path) != "" {
			r.Endpoint = aux.Path
		}
	}
	if strings.TrimSpace(r.Summary) == "" && strings.TrimSpace(aux.Title) != "" {
		r.Summary = aux.Title
	}
	if strings.TrimSpace(r.TaskMode) == "" && strings.TrimSpace(aux.Mode) != "" {
		r.TaskMode = aux.Mode
	}
	return nil
}

// RecordResult reports the updated state and newly synthesized leads/chains after recording a signal.
type RecordResult struct {
	ProjectSlug       string           `json:"project_slug"`
	ProjectDir        string           `json:"-"`
	RecordedFinding   *FindingSignal   `json:"recorded_finding,omitempty"`
	FindingCreated    bool             `json:"finding_created,omitempty"`
	FindingUpgraded   bool             `json:"finding_upgraded,omitempty"`
	ResolvedItemID    string           `json:"resolved_item_id,omitempty"`
	ResolutionChanged bool             `json:"resolution_changed,omitempty"`
	NewLeads          []OpenLead       `json:"new_leads,omitempty"`
	NewChains         []ChainCandidate `json:"new_chains,omitempty"`
	Stats             ProjectStats     `json:"stats"`
	NextDirectives    []string         `json:"next_directives,omitempty"`
	SessionResume     *RestoreHook     `json:"session_resume,omitempty"`
}

// SessionBudgetState supplies optional runtime Wave-1/Wave-2 spend context to EvaluateFinishGate.
type SessionBudgetState struct {
	Attached       bool
	TotalBudgetUSD float64
	RemainingUSD   float64
	Wave2SpentUSD  float64
	EnableChains   bool
}

// FinishVerdict reports whether an agent or swarm is allowed to conclude or must continue investigating open signals.
type FinishVerdict struct {
	CanStop         bool         `json:"can_stop"`
	ProjectSlug     string       `json:"project_slug"`
	Reason          string       `json:"reason"`
	BlockingReasons []string     `json:"blocking_reasons,omitempty"`
	NextDirectives  []string     `json:"next_directives,omitempty"`
	Stats           ProjectStats `json:"stats"`
}

// RCIBundle packages an anonymized, consent-gated upstream upgrade proposal for ProximaCA/artex-copatelonline.
type RCIBundle struct {
	Eligible             bool     `json:"eligible"`
	RequiresUserApproval bool     `json:"requires_user_approval"`
	TargetRepo           string   `json:"target_repo"`
	ProjectSlug          string   `json:"project_slug"`
	TaskMode             string   `json:"task_mode"`
	Reason               string   `json:"reason"`
	PheromoneScore       float64  `json:"pheromone_score,omitempty"`
	Title                string   `json:"title,omitempty"`
	MarkdownBody         string   `json:"markdown_body,omitempty"`
	VerificationGates    []string `json:"verification_gates"`
	ConsentPrompt        string   `json:"consent_prompt"`
	SubmitGuide          string   `json:"submit_guide"`
}

// BrainstormInput parameterizes operations on the multi-agent Bar Brainstorm board.
type BrainstormInput struct {
	Project        string   `json:"project"`
	TargetURL      string   `json:"target_url"`
	TaskMode       string   `json:"task_mode,omitempty"`
	SessionID      string   `json:"session_id,omitempty"`
	Action         string   `json:"action"` // open | propose | vote | converge | status
	BarID          string   `json:"bar_id"`
	Topic          string   `json:"topic"`
	SharedTask     bool     `json:"shared_task"`
	Participants   int      `json:"participants"`
	AdvanceRound   bool     `json:"advance_round"`
	AgentID        string   `json:"agent_id"`
	Role           string   `json:"role"`
	Hypothesis     string   `json:"hypothesis"`
	FindingIDs     []string `json:"finding_ids"`
	Confidence     float64  `json:"confidence"`
	EstimatedEVUSD float64  `json:"estimated_ev_usd"`
	ProposalID     string   `json:"proposal_id"`
	Verdict        string   `json:"verdict"` // support | challenge
	Note           string   `json:"note"`
}

// UnmarshalJSON decodes BrainstormInput while accepting common agent field aliases (project_id, target/url, id, proposal, ev).
func (b *BrainstormInput) UnmarshalJSON(data []byte) error {
	type alias BrainstormInput
	aux := struct {
		*alias
		ProjectID string   `json:"project_id"`
		Target    string   `json:"target"`
		URL       string   `json:"url"`
		ID        string   `json:"id"`
		Proposal  string   `json:"proposal"`
		EV        *float64 `json:"ev"`
		Mode      string   `json:"mode"`
	}{
		alias: (*alias)(b),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if strings.TrimSpace(b.Project) == "" && strings.TrimSpace(aux.ProjectID) != "" {
		b.Project = aux.ProjectID
	}
	if strings.TrimSpace(b.TargetURL) == "" {
		if strings.TrimSpace(aux.Target) != "" {
			b.TargetURL = aux.Target
		} else if strings.TrimSpace(aux.URL) != "" {
			b.TargetURL = aux.URL
		}
	}
	if strings.TrimSpace(b.SessionID) == "" && strings.TrimSpace(aux.ID) != "" {
		b.SessionID = aux.ID
	}
	if strings.TrimSpace(b.Hypothesis) == "" && strings.TrimSpace(aux.Proposal) != "" {
		b.Hypothesis = aux.Proposal
	}
	if b.EstimatedEVUSD == 0 && aux.EV != nil {
		b.EstimatedEVUSD = *aux.EV
	}
	if strings.TrimSpace(b.TaskMode) == "" && strings.TrimSpace(aux.Mode) != "" {
		b.TaskMode = aux.Mode
	}
	return nil
}

// Store manages thread-safe in-memory and optional on-disk (<baseDir>/<project_slug>/) project memories.
type Store struct {
	mu              sync.Mutex
	baseDir         string
	projects        map[string]*ProjectMemory
	order           []string
	boards          map[string]*SwarmBoard
	boardOrder      []string
	checkpoints     map[string]*ExplorationCheckpoint
	checkpointOrder []string
	restoreKeys     map[string][]byte
	restoreKeyOrder []string
	lessons         []AgentLesson
	lessonsLoaded   bool
	fleet           *fleetRecord
	fleetLoaded     bool
	lastPersistErr  error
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
	return &Store{
		baseDir:     cleanBase,
		projects:    make(map[string]*ProjectMemory),
		boards:      make(map[string]*SwarmBoard),
		checkpoints: make(map[string]*ExplorationCheckpoint),
		restoreKeys: make(map[string][]byte),
	}, nil
}

// BaseDir returns the configured root directory for per-target project folders, or empty when in-memory only.
func (s *Store) BaseDir() string {
	if s == nil {
		return ""
	}
	return s.baseDir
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

// LoadExisting loads an existing project memory from RAM or disk without creating new directories or caching empty entries.
func (s *Store) LoadExisting(targetURL, explicitProject string) (ProjectMemory, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pm, err := s.loadExistingLocked(targetURL, explicitProject)
	if err != nil {
		return ProjectMemory{}, err
	}
	return cloneProjectMemory(pm), nil
}

// LoadOrInit loads an existing project memory from memory/disk or initializes a fresh one for targetURL/project.
func (s *Store) LoadOrInit(targetURL, explicitProject string) (ProjectMemory, error) {
	return s.LoadOrInitWithMode(targetURL, explicitProject, "")
}

// LoadOrInitWithMode loads or initializes project memory and persists explicitTaskMode when non-empty.
func (s *Store) LoadOrInitWithMode(targetURL, explicitProject, explicitTaskMode string) (ProjectMemory, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pm, existedBefore, rollback, err := s.beginTxLocked(targetURL, explicitProject)
	if err != nil {
		return ProjectMemory{}, err
	}
	modeDirty := false
	if strings.TrimSpace(explicitTaskMode) != "" {
		resolved := InferTaskMode(explicitTaskMode, "")
		if pm.TaskMode != resolved {
			pm.TaskMode = resolved
			pm.UpdatedUTC = time.Now().UTC().Format(time.RFC3339)
			modeDirty = true
		}
	}
	if s.baseDir != "" && pm.ProjectDir != "" {
		needCreate := !existedBefore
		if !needCreate {
			if _, statErr := os.Stat(filepath.Join(pm.ProjectDir, "memory.json")); os.IsNotExist(statErr) {
				needCreate = true
			}
		}
		if modeDirty || needCreate {
			if err := s.persistLocked(pm); err != nil {
				rollback()
				return ProjectMemory{}, err
			}
		}
	}
	return cloneProjectMemory(pm), nil
}

// BriefForLaunch loads existing project memory (if any) and returns a compact onboarding brief for newly spawned agents.
func (s *Store) BriefForLaunch(targetURL, explicitProject string, workerCount int) ProjectBrief {
	return s.BriefForLaunchWithMode(targetURL, explicitProject, workerCount, "")
}

// BriefForLaunchWithMode loads existing project memory (if any) and returns a mode-aware onboarding brief for newly spawned agents.
func (s *Store) BriefForLaunchWithMode(targetURL, explicitProject string, workerCount int, taskMode string) ProjectBrief {
	return s.BriefForSession(targetURL, explicitProject, workerCount, taskMode, "")
}

// BriefForSession loads existing project memory (if any) and resolves TaskMode from explicitTaskMode, persisted project state, or objective.
func (s *Store) BriefForSession(targetURL, explicitProject string, workerCount int, explicitTaskMode, objective string) ProjectBrief {
	pm, err := s.LoadExisting(targetURL, explicitProject)
	var resolvedMode string
	switch {
	case strings.TrimSpace(explicitTaskMode) != "":
		resolvedMode = InferTaskMode(explicitTaskMode, "")
	case err == nil && (pm.TaskMode != "" || effectiveMode(&pm) == ModeImprove):
		resolvedMode = effectiveMode(&pm)
	default:
		resolvedMode = InferTaskMode("", objective)
	}
	roster := AssignColonyRolesForMode(workerCount, resolvedMode)
	cheatsheet := s.TopCheatsheetLines(5)
	boardStats, unclaimedTasks := s.BoardBriefSnapshot(targetURL, explicitProject, 4)
	if err != nil {
		slug := SlugifyTarget(targetURL, explicitProject)
		return ProjectBrief{
			ProjectSlug:       slug,
			TaskMode:          resolvedMode,
			BoardSummary:      boardStats,
			TopUnclaimedTasks: unclaimedTasks,
			GlobalCheatsheet:  cheatsheet,
			ColonyRoster:      SummarizeRoles(roster),
		}
	}
	routes := pm.KnownRoutes
	if len(routes) > 64 {
		routes = routes[len(routes)-64:]
	}
	pmCopy := pm
	if pmCopy.TaskMode == "" {
		pmCopy.TaskMode = resolvedMode
	}
	brief := ProjectBrief{
		ProjectSlug:       pm.ProjectSlug,
		TaskMode:          resolvedMode,
		ProjectDir:        pm.ProjectDir,
		Stats:             pm.Stats,
		BoardSummary:      boardStats,
		KnownRoutes:       slices.Clone(routes),
		TopUnclaimedTasks: unclaimedTasks,
		GlobalCheatsheet:  cheatsheet,
		ColonyRoster:      SummarizeRoles(roster),
	}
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
	for i := len(pm.Brainstorms) - 1; i >= 0; i-- {
		if pm.Brainstorms[i].Consensus != nil {
			brief.LatestConsensus = pm.Brainstorms[i].Consensus.SharedHypothesis
			break
		}
	}
	brief.RecommendedActions = computeDirectives(&pmCopy)
	return brief
}

// Record stores a discovered finding/route or resolves an open lead/chain, triggering chain synthesis and sibling expansion.
func (s *Store) Record(in RecordInput) (RecordResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pm, existedBefore, rollback, err := s.beginTxLocked(in.TargetURL, in.Project)
	if err != nil {
		return RecordResult{}, err
	}
	nowUTC := time.Now().UTC().Format(time.RFC3339)

	var res RecordResult
	res.ProjectSlug = pm.ProjectSlug
	res.ProjectDir = pm.ProjectDir
	dirty := false

	if strings.TrimSpace(in.TaskMode) != "" {
		if m := InferTaskMode(in.TaskMode, ""); pm.TaskMode != m {
			pm.TaskMode = m
			dirty = true
		}
	}

	cleanEndpoint := normalizeEndpoint(in.Endpoint, in.TargetURL)
	if cleanEndpoint != "" {
		if pm.TaskMode == "" && isBackendSourceFile(cleanEndpoint) {
			pm.TaskMode = ModeImprove
			dirty = true
		}
		if addRouteIfMissing(pm, cleanEndpoint) {
			dirty = true
		}
		if markMatchingLeadsVisited(pm, cleanEndpoint) {
			dirty = true
		}
	}

	if resID := strings.TrimSpace(in.ResolveID); resID != "" {
		status := normalizeResolution(in.Resolution)
		if matched, changed := resolveItemWithChange(pm, resID, status); matched {
			res.ResolvedItemID = resID
			res.ResolutionChanged = changed
			dirty = true
		}
	}

	cleanSummary := sanitizeSingleLine(in.Summary, maxTextBytes)
	cleanSev := normalizeSeverity(in.Severity)
	if cleanSummary != "" || cleanSev != "" {
		if cleanSev == "" {
			cleanSev = "low"
		}
		explicitCat := strings.ToLower(sanitizeSingleLine(in.Category, 48))
		if pm.TaskMode == "" && isEngineeringCategory(explicitCat) {
			pm.TaskMode = ModeImprove
			dirty = true
		}
		cat := inferCategory(in.Category, cleanSummary, cleanEndpoint, effectiveMode(pm))
		layer := normalizeLayer(in.Layer, cleanEndpoint, cat)

		if dupIdx := findDuplicateFindingIndex(pm, cleanEndpoint, cat, cleanSummary); dupIdx >= 0 {
			existing := &pm.Findings[dupIdx]
			upgraded := false
			if in.Verified && !existing.Verified {
				existing.Verified = true
				upgraded = true
			}
			if severityRank(cleanSev) > severityRank(existing.Severity) {
				existing.Severity = cleanSev
				if cleanSev == "medium" {
					existing.Expanded = false
				}
				upgraded = true
			}
			cp := *existing
			res.RecordedFinding = &cp
			if upgraded {
				res.FindingUpgraded = true
				dirty = true
				res.NewChains = append(res.NewChains, synthesizeChains(pm, nowUTC)...)
			}
		} else {
			sigID := nextFindingID(pm)
			sig := FindingSignal{
				ID:         sigID,
				Severity:   cleanSev,
				Category:   cat,
				Layer:      layer,
				Endpoint:   cleanEndpoint,
				Summary:    cleanSummary,
				AgentID:    sanitizeSingleLine(in.AgentID, 64),
				Verified:   in.Verified,
				Expanded:   cleanSev != "medium",
				CreatedUTC: nowUTC,
			}
			markPriorMediumsExpandedIfRelated(pm, sig)
			if len(pm.Findings) >= maxProjectFindings {
				evictOldestFinding(pm)
			}
			pm.Findings = append(pm.Findings, sig)
			cp := sig
			res.RecordedFinding = &cp
			res.FindingCreated = true
			dirty = true

			if cleanEndpoint != "" {
				res.NewLeads = append(res.NewLeads, deriveSiblingLeads(pm, cleanEndpoint, sig.ID, nowUTC)...)
			}
			res.NewChains = append(res.NewChains, synthesizeChains(pm, nowUTC)...)
		}
	} else if cleanEndpoint != "" && dirty {
		res.NewLeads = append(res.NewLeads, deriveSiblingLeads(pm, cleanEndpoint, "", nowUTC)...)
	}

	if dirty {
		pm.UpdatedUTC = nowUTC
		recomputeStats(pm)
		if err := s.persistLocked(pm); err != nil {
			rollback()
			return RecordResult{}, err
		}
	} else if !existedBefore && s.baseDir != "" {
		rollback()
	}
	res.Stats = pm.Stats
	res.NextDirectives = computeDirectives(pm)
	return res, nil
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

// MarkEndpointVerified upgrades matching findings on an active project's endpoint to Verified=true after copatel_validate accepts HTTP proof.
func (s *Store) MarkEndpointVerified(targetURL string) error {
	if s == nil || strings.TrimSpace(targetURL) == "" {
		return nil
	}
	ep := normalizeEndpoint("", targetURL)

	s.mu.Lock()
	defer s.mu.Unlock()

	matched := s.loadMatchingHostProjectsLocked(targetURL)
	if len(matched) == 0 {
		return nil
	}

	nowUTC := time.Now().UTC().Format(time.RFC3339)
	var persistErrs []error
	for _, pm := range matched {
		backup := cloneProjectMemory(pm)
		upgradedFinding := false
		if ep != "" {
			for i := range pm.Findings {
				if pm.Findings[i].Endpoint == ep && !pm.Findings[i].Verified {
					pm.Findings[i].Verified = true
					upgradedFinding = true
				}
			}
		}
		pm.UpdatedUTC = nowUTC
		tel := ensureTelemetry(pm)
		tel.ProofAccepted++
		if ep != "" && markMatchingLeadsVisited(pm, ep) {
			tel.LeadsVerified++
			upgradedFinding = true
		}
		if upgradedFinding {
			synthesizeChains(pm, nowUTC)
			recomputeStats(pm)
		}
		if err := s.persistLocked(pm); err != nil {
			*pm = backup
			s.lastPersistErr = err
			persistErrs = append(persistErrs, err)
		}
	}
	return errors.Join(persistErrs...)
}

// RecordProbeOutcome updates harness probe telemetry on an already-initialized project without creating new project directories.
func (s *Store) RecordProbeOutcome(targetURL, explicitProject, endpoint string, wave int, allowed bool) {
	if s == nil || (strings.TrimSpace(targetURL) == "" && strings.TrimSpace(explicitProject) == "") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	pm, err := s.loadExistingLocked(targetURL, explicitProject)
	if err != nil || pm == nil {
		return
	}
	backup := cloneProjectMemory(pm)
	tel := ensureTelemetry(pm)
	if allowed {
		if wave >= 2 {
			tel.ProbesAuthorizedW2++
		} else {
			tel.ProbesAuthorizedW1++
		}
		ep := normalizeEndpoint(endpoint, targetURL)
		if ep != "" && slices.Contains(pm.KnownRoutes, ep) && !routeHasOpenWork(pm, ep) {
			tel.DuplicateProbes++
		}
	} else {
		tel.ProbesDenied++
	}
	pm.UpdatedUTC = time.Now().UTC().Format(time.RFC3339)
	if err := s.persistLocked(pm); err != nil {
		*pm = backup
		s.lastPersistErr = err
	}
}

// RecordProofVerdict records HTTP proof acceptance or rejection telemetry and upgrades matching verified endpoints.
func (s *Store) RecordProofVerdict(targetURL string, accepted bool, reason string) error {
	if s == nil || strings.TrimSpace(targetURL) == "" {
		return nil
	}
	if accepted {
		return s.MarkEndpointVerified(targetURL)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	matched := s.loadMatchingHostProjectsLocked(targetURL)
	if len(matched) == 0 {
		return nil
	}
	nowUTC := time.Now().UTC().Format(time.RFC3339)
	bucket := classifyRejectBucket(reason)
	var persistErrs []error
	for _, pm := range matched {
		backup := cloneProjectMemory(pm)
		tel := ensureTelemetry(pm)
		tel.ProofRejected++
		if tel.ProofRejectReasons == nil {
			tel.ProofRejectReasons = make(map[string]int)
		}
		if _, exists := tel.ProofRejectReasons[bucket]; exists || len(tel.ProofRejectReasons) < 16 {
			tel.ProofRejectReasons[bucket]++
		}
		pm.UpdatedUTC = nowUTC
		if err := s.persistLocked(pm); err != nil {
			*pm = backup
			s.lastPersistErr = err
			persistErrs = append(persistErrs, err)
		}
	}
	return errors.Join(persistErrs...)
}

func ensureTelemetry(pm *ProjectMemory) *HarnessTelemetry {
	if pm.Telemetry == nil {
		pm.Telemetry = &HarnessTelemetry{}
	}
	return pm.Telemetry
}

func routeHasOpenWork(pm *ProjectMemory, ep string) bool {
	for _, l := range pm.OpenLeads {
		if l.Status == "pending" && (l.SuggestedPath == ep || inLeadResourceScope(ep, l.ResourceScope)) {
			return true
		}
	}
	for _, f := range pm.Findings {
		if f.Endpoint == ep && (!f.Verified || (f.Severity == "medium" && !f.Expanded)) {
			return true
		}
	}
	return false
}

func classifyRejectBucket(reason string) string {
	lower := strings.ToLower(strings.TrimSpace(reason))
	switch {
	case strings.Contains(lower, "graphql introspection"):
		return "graphql_introspection_decoy"
	case strings.Contains(lower, "banner-only"):
		return "banner_noise"
	case strings.Contains(lower, "error response"):
		return "error_body"
	case strings.Contains(lower, "status"):
		return "non_2xx_status"
	case strings.Contains(lower, "lacks verifiable"):
		return "short_body"
	case strings.Contains(lower, "missing target_url"):
		return "incomplete_bundle"
	default:
		return "no_exploit_indicator"
	}
}

// EvaluateFinishGate checks whether an agent/swarm may stop or must continue investigating unchained mediums and sibling leads.
func (s *Store) EvaluateFinishGate(targetURL, explicitProject string, budget SessionBudgetState) (FinishVerdict, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pm, err := s.loadExistingLocked(targetURL, explicitProject)
	if errors.Is(err, ErrProjectNotFound) {
		empty := ProjectMemory{ProjectSlug: SlugifyTarget(targetURL, explicitProject)}
		pm = &empty
	} else if err != nil {
		return FinishVerdict{}, err
	}
	recomputeStats(pm)

	verdict := FinishVerdict{
		ProjectSlug: pm.ProjectSlug,
		Stats:       pm.Stats,
	}

	hasBudget := true
	if budget.Attached && budget.TotalBudgetUSD > 0 {
		floor := math.Min(0.75, budget.TotalBudgetUSD*0.12)
		ratio := budget.RemainingUSD / budget.TotalBudgetUSD
		if budget.RemainingUSD <= floor || ratio <= 0.12 {
			hasBudget = false
		}
	}

	if !hasBudget {
		verdict.CanStop = true
		verdict.Reason = "budget_exhausted_clean_stop"
		return verdict, nil
	}

	var reasons []string
	if pm.Stats.PendingChains > 0 {
		reasons = append(reasons, fmt.Sprintf("%d synthesized medium/low->critical chain candidate(s) remain unverified", pm.Stats.PendingChains))
	}
	if pm.Stats.UnexpandedMediums > 0 {
		reasons = append(reasons, fmt.Sprintf("%d medium finding(s) have not been expanded into deeper chain or sibling checks", pm.Stats.UnexpandedMediums))
	}
	if pm.Stats.PendingLeads > 0 {
		reasons = append(reasons, fmt.Sprintf("%d sibling endpoint lead(s) derived from active routes remain unchecked", pm.Stats.PendingLeads))
	}

	totalSignals := pm.Stats.LowCount + pm.Stats.MediumCount + pm.Stats.HighCriticalCount
	if pm.Stats.HighCriticalCount == 0 && totalSignals > 0 && totalSignals <= 3 && budget.Attached && budget.EnableChains && budget.TotalBudgetUSD >= 5.0 && budget.Wave2SpentUSD <= 0 {
		reasons = append(reasons, "shallow surface stop blocked: only low/medium findings recorded while Wave-2 M3 chain reserve is untouched")
	}

	if len(reasons) > 0 {
		verdict.CanStop = false
		verdict.Reason = "premature_stop_blocked_open_signals"
		verdict.BlockingReasons = reasons
		verdict.NextDirectives = computeDirectives(pm)
		return verdict, nil
	}

	verdict.CanStop = true
	verdict.Reason = "all_synthesized_chains_and_leads_resolved"
	return verdict, nil
}

func (s *Store) cacheProjectLocked(slug string, pm *ProjectMemory) {
	if _, exists := s.projects[slug]; !exists {
		for len(s.order) >= maxCachedProjects {
			oldest := s.order[0]
			s.order = s.order[1:]
			delete(s.projects, oldest)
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

func (s *Store) snapshotRollbackLocked(pm *ProjectMemory) func() {
	hadDiskDir := false
	hadDiskMem := false
	hadDiskCtx := false
	if s.baseDir != "" && pm.ProjectDir != "" {
		if info, statErr := os.Stat(pm.ProjectDir); statErr == nil && info.IsDir() {
			hadDiskDir = true
		}
		if info, statErr := os.Stat(filepath.Join(pm.ProjectDir, "memory.json")); statErr == nil && !info.IsDir() {
			hadDiskMem = true
		}
		if info, statErr := os.Stat(filepath.Join(pm.ProjectDir, "CONTEXT.md")); statErr == nil && !info.IsDir() {
			hadDiskCtx = true
		}
	}
	backup := cloneProjectMemory(pm)
	return func() {
		*pm = backup
		if s.baseDir != "" && backup.ProjectDir != "" {
			memPath := filepath.Join(backup.ProjectDir, "memory.json")
			ctxPath := filepath.Join(backup.ProjectDir, "CONTEXT.md")
			if hadDiskMem {
				if memBytes, mErr := json.MarshalIndent(&backup, "", "  "); mErr == nil {
					_ = writeFileAtomic(memPath, append(memBytes, '\n'))
				}
			} else if info, statErr := os.Stat(memPath); statErr == nil && !info.IsDir() {
				_ = os.Remove(memPath)
			}
			if hadDiskCtx {
				_ = writeFileAtomic(ctxPath, []byte(renderContextMarkdown(&backup)))
			} else if info, statErr := os.Stat(ctxPath); statErr == nil && !info.IsDir() {
				_ = os.Remove(ctxPath)
			}
			if !hadDiskDir {
				_ = os.Remove(backup.ProjectDir)
			}
		}
	}
}

func (s *Store) beginTxLocked(targetURL, explicitProject string) (*ProjectMemory, bool, func(), error) {
	cleanTarget := sanitizeSingleLine(targetURL, 512)
	slug := SlugifyTarget(cleanTarget, explicitProject)
	_, hadInCache := s.projects[slug]
	hadDiskDir := false
	hadDiskMem := false
	if s.baseDir != "" {
		projDir := filepath.Join(s.baseDir, slug)
		if info, statErr := os.Stat(projDir); statErr == nil && info.IsDir() {
			hadDiskDir = true
		}
		if info, statErr := os.Stat(filepath.Join(projDir, "memory.json")); statErr == nil && !info.IsDir() {
			hadDiskMem = true
		}
	}
	pm, err := s.getOrLoadLocked(cleanTarget, explicitProject)
	if err != nil {
		return nil, false, nil, err
	}
	existedBefore := hadInCache || hadDiskMem
	if existedBefore {
		return pm, true, s.snapshotRollbackLocked(pm), nil
	}
	rollback := func() {
		delete(s.projects, slug)
		s.order = slices.DeleteFunc(s.order, func(item string) bool { return item == slug })
		if pm.ProjectDir != "" {
			memPath := filepath.Join(pm.ProjectDir, "memory.json")
			ctxPath := filepath.Join(pm.ProjectDir, "CONTEXT.md")
			if info, statErr := os.Stat(memPath); statErr == nil && !info.IsDir() {
				_ = os.Remove(memPath)
			}
			if info, statErr := os.Stat(ctxPath); statErr == nil && !info.IsDir() {
				_ = os.Remove(ctxPath)
			}
			if !hadDiskDir {
				_ = os.Remove(pm.ProjectDir)
			}
		}
	}
	return pm, false, rollback, nil
}

func (s *Store) persistLocked(pm *ProjectMemory) error {
	if s.baseDir == "" || pm.ProjectDir == "" {
		return nil
	}
	if err := s.ensureProjectDirLocked(pm.ProjectDir); err != nil {
		s.lastPersistErr = err
		return err
	}
	memBytes, err := json.MarshalIndent(pm, "", "  ")
	if err != nil {
		s.lastPersistErr = err
		return err
	}
	memPath := filepath.Join(pm.ProjectDir, "memory.json")
	prevMem, prevMemErr := os.ReadFile(memPath)
	if err := writeFileAtomic(memPath, append(memBytes, '\n')); err != nil {
		s.lastPersistErr = err
		return err
	}
	if err := writeFileAtomic(filepath.Join(pm.ProjectDir, "CONTEXT.md"), []byte(renderContextMarkdown(pm))); err != nil {
		if prevMemErr == nil {
			_ = writeFileAtomic(memPath, prevMem)
		} else if errors.Is(prevMemErr, os.ErrNotExist) {
			_ = os.Remove(memPath)
		}
		s.lastPersistErr = err
		return err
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
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".copatel-tmp-*")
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

func renderContextMarkdown(pm *ProjectMemory) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "# Project Context: %s\n\n", sanitizeMarkdownInline(pm.ProjectSlug, 64))
	if cleanTarget := sanitizeMarkdownCode(pm.TargetURL, 512); cleanTarget != "" {
		_, _ = fmt.Fprintf(&b, "- **Target**: `%s`\n", cleanTarget)
	}
	_, _ = fmt.Fprintf(&b, "- **Updated**: `%s`\n", sanitizeMarkdownCode(pm.UpdatedUTC, 64))
	_, _ = fmt.Fprintf(&b, "- **Signals**: `%d` low · `%d` medium (`%d` unexpanded) · `%d` high/critical · `%d` pending chains · `%d` sibling leads\n\n",
		pm.Stats.LowCount, pm.Stats.MediumCount, pm.Stats.UnexpandedMediums, pm.Stats.HighCriticalCount, pm.Stats.PendingChains, pm.Stats.PendingLeads)

	if len(pm.Chains) > 0 {
		b.WriteString("## Synthesized Chain Candidates (Low/Medium -> Critical)\n")
		for _, c := range pm.Chains {
			_, _ = fmt.Fprintf(&b, "- **[%s] %s** (`%s`, sources: `%s`, score=`%.2f`): %s\n",
				strings.ToUpper(sanitizeMarkdownInline(c.Status, 32)),
				sanitizeMarkdownInline(c.ID, 32),
				sanitizeMarkdownCode(c.Title, 160),
				sanitizeMarkdownCode(strings.Join(c.SourceFindings, "+"), 128),
				c.PriorityScore,
				sanitizeMarkdownInline(c.Hypothesis, maxTextBytes),
			)
		}
		b.WriteString("\n")
	}

	if len(pm.OpenLeads) > 0 {
		b.WriteString("## Open Sibling Surface Leads\n")
		for _, l := range pm.OpenLeads {
			_, _ = fmt.Fprintf(&b, "- **[%s] %s** (`%s`): %s\n",
				strings.ToUpper(sanitizeMarkdownInline(l.Status, 32)),
				sanitizeMarkdownInline(l.ID, 32),
				sanitizeMarkdownCode(l.SuggestedPath, 256),
				sanitizeMarkdownInline(l.Rationale, maxTextBytes),
			)
		}
		b.WriteString("\n")
	}

	if len(pm.Findings) > 0 {
		b.WriteString("## Recorded Findings Ledger\n")
		for _, f := range pm.Findings {
			_, _ = fmt.Fprintf(&b, "- **%s** [`%s` · `%s` · `%s`] `%s` — %s\n",
				sanitizeMarkdownInline(f.ID, 32),
				strings.ToUpper(sanitizeMarkdownCode(f.Severity, 16)),
				sanitizeMarkdownCode(f.Category, 48),
				sanitizeMarkdownCode(f.Layer, 32),
				sanitizeMarkdownCode(f.Endpoint, 256),
				sanitizeMarkdownInline(f.Summary, maxTextBytes),
			)
		}
		b.WriteString("\n")
	}

	for i := len(pm.Brainstorms) - 1; i >= 0; i-- {
		if pm.Brainstorms[i].Consensus != nil {
			con := pm.Brainstorms[i].Consensus
			_, _ = fmt.Fprintf(&b, "## Latest Colony Consensus (%s)\n- **Hypothesis**: %s\n",
				sanitizeMarkdownInline(pm.Brainstorms[i].ID, 32),
				sanitizeMarkdownInline(con.SharedHypothesis, maxTextBytes),
			)
			for _, sl := range con.RoleSlices {
				_, _ = fmt.Fprintf(&b, "  - `%s` (%s): %s\n",
					sanitizeMarkdownCode(sl.Role, 32),
					sanitizeMarkdownInline(sl.ModelTier, 32),
					sanitizeMarkdownInline(sl.Directive, maxTextBytes+128),
				)
			}
			break
		}
	}
	return b.String()
}

// Package hive implements per-target persistent project memory, low/medium-to-critical chain synthesis, anti-premature-stop gates, and stigmergic colony brainstorm boards.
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
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ProximaCA/artex-copatelonline/internal/planner"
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
	KnownRoutes        []string      `json:"known_routes,omitempty"`
	TopPendingChains   []string      `json:"top_pending_chains,omitempty"`
	TopPendingLeads    []string      `json:"top_pending_leads,omitempty"`
	LatestConsensus    string        `json:"latest_consensus,omitempty"`
	RecommendedActions []string      `json:"recommended_actions,omitempty"`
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
	ProjectSlug     string           `json:"project_slug"`
	ProjectDir      string           `json:"-"`
	RecordedFinding *FindingSignal   `json:"recorded_finding,omitempty"`
	ResolvedItemID  string           `json:"resolved_item_id,omitempty"`
	NewLeads        []OpenLead       `json:"new_leads,omitempty"`
	NewChains       []ChainCandidate `json:"new_chains,omitempty"`
	Stats           ProjectStats     `json:"stats"`
	NextDirectives  []string         `json:"next_directives,omitempty"`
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
	mu             sync.Mutex
	baseDir        string
	projects       map[string]*ProjectMemory
	order          []string
	lastPersistErr error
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
		baseDir:  cleanBase,
		projects: make(map[string]*ProjectMemory),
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

// AssignColonyRoles distributes workerCount slots across bee/ant colony castes using standard security mandates.
func AssignColonyRoles(workerCount int) []RoleAssignment {
	return AssignColonyRolesForMode(workerCount, ModeSecurity)
}

// AssignColonyRolesForMode distributes workerCount slots across colony castes with mandates tailored to security or engineering improvement.
func AssignColonyRolesForMode(workerCount int, taskMode string) []RoleAssignment {
	if workerCount <= 0 {
		workerCount = 6
	}
	if workerCount > 64 {
		workerCount = 64
	}
	isImprove := InferTaskMode(taskMode, "") == ModeImprove

	roles := make([]string, 0, workerCount)
	switch workerCount {
	case 1:
		roles = append(roles, RoleAlchemist)
	case 2:
		roles = append(roles, RoleScout, RoleAlchemist)
	case 3:
		roles = append(roles, RoleScout, RoleAlchemist, RoleGuard)
	case 4:
		roles = append(roles, RoleScout, RoleForager, RoleAlchemist, RoleGuard)
	default:
		nGuard := max(1, workerCount/10)
		nCritic := max(1, workerCount/8)
		nAlchemist := max(1, (workerCount*2+4)/10)
		rem := workerCount - (nGuard + nCritic + nAlchemist)
		nScout := (rem + 1) / 2
		nForager := rem - nScout
		for range nScout {
			roles = append(roles, RoleScout)
		}
		for range nForager {
			roles = append(roles, RoleForager)
		}
		for range nAlchemist {
			roles = append(roles, RoleAlchemist)
		}
		for range nCritic {
			roles = append(roles, RoleCritic)
		}
		for range nGuard {
			roles = append(roles, RoleGuard)
		}
	}

	out := make([]RoleAssignment, 0, len(roles))
	for i, role := range roles {
		tier := "routine"
		wave := 1
		mandate := "Map exposed endpoints, parameters, and trust boundaries; record all routes and low/medium clues."
		if isImprove {
			mandate = "Map hot paths, module dependencies, and bottlenecks across source files; record factual low/medium improvement clues."
		}
		switch role {
		case RoleForager:
			tier = "routine"
			wave = 1
			mandate = "Follow high-pheromone trails and inspect sibling endpoints derived from prior discoveries."
			if isImprove {
				mandate = "Inspect sibling source and *_test.go files plus adjacent callers across package boundaries."
			}
		case RoleAlchemist:
			tier = "flagship"
			wave = 2
			mandate = "Synthesize accumulated low and medium findings into verified cross-layer critical risk chains."
			if isImprove {
				mandate = "Synthesize accumulated low and medium bottlenecks/DX gaps into unified high-leverage architectural upgrades."
			}
		case RoleCritic:
			tier = "flagship"
			wave = 2
			mandate = "Challenge weak assumptions in Bar Brainstorm rounds and filter false-positive traps early."
			if isImprove {
				mandate = "Challenge over-engineered proposals (YAGNI, unnecessary external dependencies, API breakage) in Bar Brainstorm."
			}
		case RoleGuard:
			tier = "routine"
			wave = 2
			mandate = "Verify concrete HTTP request/response evidence via copatel_validate and enforce copatel_finish_check."
			if isImprove {
				mandate = "Verify zero regressions via go test -race, benchmarks, golangci-lint (0 issues), and copatel_finish_check."
			}
		}
		out = append(out, RoleAssignment{
			Seat:      i + 1,
			AgentSlot: fmt.Sprintf("agent-%d", i+1),
			Role:      role,
			ModelTier: tier,
			WaveFocus: wave,
			Mandate:   mandate,
		})
	}
	return out
}

// SummarizeRoles condenses a RoleAssignment slice into per-role counts.
func SummarizeRoles(roster []RoleAssignment) []RoleSummary {
	order := []string{RoleScout, RoleForager, RoleAlchemist, RoleCritic, RoleGuard}
	counts := make(map[string]int, len(order))
	for _, r := range roster {
		counts[r.Role]++
	}
	var out []RoleSummary
	for _, k := range order {
		if counts[k] > 0 {
			out = append(out, RoleSummary{Role: k, Count: counts[k]})
		}
	}
	return out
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
	if err != nil {
		slug := SlugifyTarget(targetURL, explicitProject)
		return ProjectBrief{
			ProjectSlug:  slug,
			TaskMode:     resolvedMode,
			ColonyRoster: SummarizeRoles(roster),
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
		ProjectSlug:  pm.ProjectSlug,
		TaskMode:     resolvedMode,
		ProjectDir:   pm.ProjectDir,
		Stats:        pm.Stats,
		KnownRoutes:  slices.Clone(routes),
		ColonyRoster: SummarizeRoles(roster),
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
		if resolveItem(pm, resID, status) {
			res.ResolvedItemID = resID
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
					if !entry.IsDir() {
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
				if !entry.IsDir() {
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

// ExportRCIBundle builds a privacy-scrubbed, consent-gated upstream RCI² upgrade proposal from existing project memory without mutating state.
func (s *Store) ExportRCIBundle(targetURL, explicitProject string) (RCIBundle, error) {
	pm, err := s.LoadExisting(targetURL, explicitProject)
	if err != nil {
		return RCIBundle{}, err
	}
	return FormatRCIBundle(pm), nil
}

// FormatRCIBundle evaluates materiality and formats a privacy-scrubbed upstream RCI² proposal from pm.
func FormatRCIBundle(pm ProjectMemory) RCIBundle {
	gates := []string{
		"test -z \"$(gofmt -l .)\"",
		"go vet ./...",
		"golangci-lint run (0 issues)",
		"go test -race -count=2 ./...",
		"zero external dependencies in go.mod",
	}
	mode := pm.EffectiveMode()
	bundle := RCIBundle{
		Eligible:             false,
		RequiresUserApproval: true,
		TargetRepo:           "ProximaCA/artex-copatelonline",
		ProjectSlug:          anonymizeRCIProjectSlug(pm),
		TaskMode:             mode,
		VerificationGates:    gates,
		ConsentPrompt:        "Ask the human user for explicit confirmation before publishing this anonymized RCI² proposal or PR to ProximaCA/artex-copatelonline.",
		SubmitGuide:          "Write markdown_body to rci_proposal.md, obtain explicit user approval, then run: gh issue create --repo ProximaCA/artex-copatelonline --title \"<bundle.Title>\" --body-file rci_proposal.md",
	}

	var engChains []ChainCandidate
	verifiedBackedChains := 0
	for _, c := range pm.Chains {
		if c.Status == "ruled_out" {
			continue
		}
		if isEngineeringChainRule(c.Rule, mode) {
			engChains = append(engChains, c)
			if c.Status == "verified" || chainHasVerifiedFinding(c, pm.Findings) {
				verifiedBackedChains++
			}
		}
	}
	verifiedEngCount := 0
	for _, f := range pm.Findings {
		if f.Verified && isEngineeringCategory(f.Category) {
			verifiedEngCount++
		}
	}
	var latestCon *ConsensusDecision
	for i := len(pm.Brainstorms) - 1; i >= 0; i-- {
		if pm.Brainstorms[i].Consensus != nil {
			latestCon = pm.Brainstorms[i].Consensus
			break
		}
	}
	conScore := 0.0
	if latestCon != nil {
		conScore = latestCon.PheromoneScore
	}
	bundle.PheromoneScore = conScore

	if mode != ModeImprove && len(engChains) == 0 {
		bundle.Reason = "project_not_in_improve_mode"
		return bundle
	}
	hasMaterialEvidence := verifiedEngCount >= 2 || verifiedBackedChains >= 1 || (latestCon != nil && conScore >= 1.5 && verifiedEngCount >= 1)
	if !hasMaterialEvidence {
		bundle.Reason = "insufficient_high_leverage_engineering_evidence"
		return bundle
	}

	headline := "Architectural & Ergonomics Self-Improvement"
	if latestCon != nil && strings.TrimSpace(latestCon.SharedHypothesis) != "" {
		headline = redactSensitiveText(latestCon.SharedHypothesis, 110)
	} else if len(engChains) > 0 {
		headline = redactSensitiveText(engChains[0].Title, 110)
	}
	bundle.Eligible = true
	bundle.Reason = "high_leverage_rci_upgrade_ready"
	bundle.Title = "[RCI²] " + headline

	var md strings.Builder
	md.WriteString("## RCI² Empirical Bottleneck Signals (Anonymized)\n")
	shownFindings := 0
	for _, f := range pm.Findings {
		if !isEngineeringCategory(f.Category) && mode != ModeImprove {
			continue
		}
		epLabel := "[redacted-endpoint]"
		if cleanEP, ok := sanitizeRCIEndpoint(f.Endpoint); ok {
			epLabel = sanitizeMarkdownInline(cleanEP, 128)
		}
		_, _ = fmt.Fprintf(&md, "- **%s** [`%s` · `%s`] `%s` — %s\n",
			sanitizeMarkdownInline(f.ID, 16),
			strings.ToUpper(sanitizeMarkdownInline(f.Severity, 16)),
			sanitizeMarkdownInline(f.Category, 48),
			epLabel,
			redactSensitiveText(f.Summary, 240),
		)
		shownFindings++
		if shownFindings >= 8 {
			break
		}
	}
	if len(engChains) > 0 {
		md.WriteString("\n## Synthesized Upgrade Chains\n")
		for i, c := range engChains {
			if i >= 5 {
				break
			}
			_, _ = fmt.Fprintf(&md, "- **%s** (`%s`, score=`%.2f`): %s\n",
				sanitizeMarkdownInline(c.ID, 16),
				sanitizeMarkdownInline(c.Rule, 48),
				c.PriorityScore,
				redactSensitiveText(c.Hypothesis, 280),
			)
		}
	}
	if latestCon != nil {
		_, _ = fmt.Fprintf(&md, "\n## Colony Consensus (`pheromone=%.3f`)\n- %s\n",
			latestCon.PheromoneScore,
			redactSensitiveText(latestCon.SharedHypothesis, 320),
		)
	}
	md.WriteString("\n## Mandatory CI & Zero-Bloat Gates\n")
	for _, g := range gates {
		_, _ = fmt.Fprintf(&md, "- [ ] `%s`\n", g)
	}
	bundle.MarkdownBody = md.String()
	return bundle
}

var (
	reAnyURI      = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s)"'>\]]+`)
	rePEMBlock    = regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	rePEMHeader   = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\s+[A-Za-z0-9+/=]{4,})*`)
	reAuthHeader  = regexp.MustCompile(`(?i)\bauthorization\s*[:=]\s*(?:(?:bearer|basic|token|digest|apikey|negotiate)\s+)?[^\s,;"'\])}]+`)
	reAuthScheme  = regexp.MustCompile(`(?i)\b(?:bearer\s+[^\s,;"'\])}]+|basic\s+[A-Za-z0-9+/=_-]{6,})`)
	reSecretKV    = regexp.MustCompile(`(?i)['"]?\b(?:x-api-key|api[_-]?key|auth[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|vault[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?id|set-cookie|cookie|token|secret|password|passwd|pwd|apikey|credentials?)\b['"]?\s*[:=]\s*['"]?[^\s,;'")\]]+['"]?`)
	reTokenPrefix = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{6,}|(?i:sk_live_|sk_test_|rk_live_|rk_test_)[^\s,;'")\]]+|gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|(?i:akia|asia)[0-9A-Za-z]{12,}|(?i:aiza)[0-9A-Za-z_-]{10,}|xox[baprs]-[A-Za-z0-9-]+|hvs\.[A-Za-z0-9_-]{4,}|eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]+)?)`)
	reEmail       = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b`)
	reWindowsPath = regexp.MustCompile(`(?i)\b[a-z]:[\\/][^\s,;'")\]]+`)
	reUNCPath     = regexp.MustCompile(`\\\\[^\s,;'")\]]+`)
	reIPv4        = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/\d{1,2})?\b`)
	reIPv6        = regexp.MustCompile(`(?i)(?:\[[0-9a-f:]{2,}\](?::\d{1,5})?|::1\b|\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b)`)
	reHostCand    = regexp.MustCompile(`\b[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+(?::\d{1,5})?\b`)
	reSafeSeg     = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

func isEngineeringChainRule(rule, mode string) bool {
	switch rule {
	case "perf_architecture_upgrade", "cross_module_dx_upgrade", "compound_engineering_upgrade", "cross_module_signal_convergence":
		return true
	case "colony_consensus":
		return mode == ModeImprove
	default:
		return false
	}
}

func chainHasVerifiedFinding(c ChainCandidate, findings []FindingSignal) bool {
	for _, fid := range c.SourceFindings {
		for _, f := range findings {
			if strings.EqualFold(f.ID, fid) && f.Verified {
				return true
			}
		}
	}
	return false
}

func anonymizeRCIProjectSlug(pm ProjectMemory) string {
	if isCopatelRepoTarget(pm.TargetURL) {
		return pm.ProjectSlug
	}
	sum := sha256.Sum256([]byte(pm.ProjectSlug + "|" + pm.TargetURL))
	return "rci-" + hex.EncodeToString(sum[:3])
}

func isCopatelRepoTarget(raw string) bool {
	trimmed := strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), "/")
	return trimmed == "https://github.com/proximaca/artex-copatelonline" ||
		trimmed == "http://github.com/proximaca/artex-copatelonline" ||
		trimmed == "github.com/proximaca/artex-copatelonline"
}

func isAllowedCopatelRepoURI(u string) bool {
	lower := strings.ToLower(strings.TrimSpace(u))
	const repoBase = "https://github.com/proximaca/artex-copatelonline"
	if lower == repoBase {
		return true
	}
	if strings.HasPrefix(lower, repoBase+"/") && !strings.ContainsAny(u, "?#@") {
		return true
	}
	return false
}

func sanitizeRCIEndpoint(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "..") || strings.Contains(trimmed, "\\") {
		return "", false
	}
	lowerRaw := strings.ToLower(trimmed)
	for _, hostLocalPref := range []string{
		"/users/", "/home/", "/var/", "/etc/", "/tmp/", "/private/", "/opt/", "/root/", "/mnt/", "/volumes/", "c:/",
	} {
		if strings.HasPrefix(lowerRaw, hostLocalPref) {
			return "", false
		}
	}
	if strings.Contains(lowerRaw, "://") {
		return "", false
	}
	clean := normalizeEndpoint(trimmed, "")
	if clean == "" || clean == "/" || strings.ContainsAny(clean, "?#") {
		return "", false
	}
	segs := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for _, seg := range segs {
		if seg == "" || !reSafeSeg.MatchString(seg) {
			return "", false
		}
	}
	if len(segs) == 1 {
		switch clean {
		case "/Dockerfile", "/docker-compose.yml", "/README.md", "/AGENTS.md", "/.golangci.yml", "/.goreleaser.yaml":
			return clean, true
		}
		if strings.HasSuffix(strings.ToLower(segs[0]), ".go") {
			return clean, true
		}
		return "", false
	}
	allowedRoot := false
	switch segs[0] {
	case "internal", "cmd", "pkg", "src", "skills", "deploy", ".github":
		allowedRoot = true
	}
	if !allowedRoot {
		return "", false
	}
	lastLower := strings.ToLower(segs[len(segs)-1])
	for _, ext := range []string{
		".go", ".py", ".ts", ".tsx", ".rs", ".java", ".c", ".cpp", ".rb",
		".md", ".yml", ".yaml", ".json", ".service", ".conf", ".html",
	} {
		if strings.HasSuffix(lastLower, ext) {
			return clean, true
		}
	}
	return "", false
}

func redactSensitiveText(s string, maxBytes int) string {
	clean := sanitizeMarkdownInline(s, max(4096, maxBytes*8))

	clean = reAnyURI.ReplaceAllStringFunc(clean, func(m string) string {
		trimmed := strings.TrimRight(m, ".,;:")
		suffix := m[len(trimmed):]
		if isAllowedCopatelRepoURI(trimmed) {
			return m
		}
		return "[redacted-url]" + suffix
	})
	clean = rePEMBlock.ReplaceAllString(clean, "[redacted-secret]")
	clean = rePEMHeader.ReplaceAllString(clean, "[redacted-secret]")
	clean = reAuthHeader.ReplaceAllString(clean, "[redacted-secret]")
	clean = reAuthScheme.ReplaceAllString(clean, "[redacted-secret]")
	clean = reSecretKV.ReplaceAllString(clean, "[redacted-secret]")
	clean = reTokenPrefix.ReplaceAllString(clean, "[redacted-secret]")
	clean = reEmail.ReplaceAllString(clean, "[redacted-email]")
	clean = reUNCPath.ReplaceAllString(clean, "[redacted-endpoint]")
	clean = reWindowsPath.ReplaceAllString(clean, "[redacted-endpoint]")

	words := strings.Fields(clean)
	for i, w := range words {
		leadTrim := strings.TrimLeft(w, "([{'\"")
		lead := w[:len(w)-len(leadTrim)]
		core := strings.TrimRight(leadTrim, ".,;:)]}'\"")
		trail := leadTrim[len(core):]
		if strings.HasPrefix(core, "//") && len(core) > 2 {
			words[i] = lead + "[redacted-endpoint]" + trail
		} else if strings.HasPrefix(core, "/") && len(core) > 1 {
			if safePath, ok := sanitizeRCIEndpoint(core); ok {
				words[i] = lead + safePath + trail
			} else {
				words[i] = lead + "[redacted-endpoint]" + trail
			}
		}
	}
	clean = strings.Join(words, " ")

	clean = reIPv4.ReplaceAllStringFunc(clean, func(m string) string {
		hostPart := m
		if idx := strings.IndexAny(hostPart, ":/"); idx >= 0 {
			hostPart = hostPart[:idx]
		}
		octets := strings.Split(hostPart, ".")
		if len(octets) != 4 {
			return m
		}
		for _, oc := range octets {
			n, err := strconv.Atoi(oc)
			if err != nil || n < 0 || n > 255 {
				return m
			}
		}
		return "[redacted-ip]"
	})
	clean = reIPv6.ReplaceAllString(clean, "[redacted-ip]")
	clean = reHostCand.ReplaceAllStringFunc(clean, func(m string) string {
		if isSensitiveHostname(m) {
			return "[redacted-host]"
		}
		return m
	})

	return truncateRedactedSafe(clean, maxBytes)
}

func isSensitiveHostname(cand string) bool {
	host := cand
	hasPort := false
	if idx := strings.LastIndexByte(host, ':'); idx >= 0 {
		hasPort = true
		host = host[:idx]
	}
	lower := strings.ToLower(host)
	if lower == "github.com" {
		return false
	}
	if !hasPort {
		for _, ext := range []string{
			".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".rs", ".java", ".c", ".cpp", ".h", ".rb",
			".md", ".json", ".jsonl", ".yml", ".yaml", ".toml", ".mod", ".sum", ".html", ".css",
			".svg", ".txt", ".sql", ".proto", ".env", ".tmp", ".salt", ".service", ".conf",
		} {
			if strings.HasSuffix(lower, ext) {
				return false
			}
		}
	}
	if hasPort {
		return true
	}
	labels := strings.Split(lower, ".")
	if len(labels) < 2 {
		return false
	}
	allDigits := true
	for _, lb := range labels {
		for i := range len(lb) {
			if lb[i] < '0' || lb[i] > '9' {
				allDigits = false
				break
			}
		}
	}
	if allDigits {
		return false
	}
	tld := labels[len(labels)-1]
	switch tld {
	case "internal", "local", "lan", "corp", "intranet", "priv", "private", "home", "arpa",
		"localhost", "svc", "cluster", "test", "example", "invalid", "onion",
		"com", "org", "net", "io", "dev", "app", "ai", "co", "cloud", "tech", "xyz",
		"me", "info", "biz", "edu", "gov", "mil", "eu", "uk", "de", "fr", "ru", "cn",
		"jp", "br", "in", "au", "ca", "ch", "nl", "se", "no", "fi", "dk", "pl", "it",
		"es", "kr", "sg", "hk", "tw", "il", "ae", "za", "us", "online", "site", "store", "pro", "gg":
		return true
	}
	if host == lower && len(labels) >= 3 {
		return true
	}
	return false
}

func truncateRedactedSafe(s string, maxBytes int) string {
	out := truncateUTF8(s, maxBytes)
	if openIdx := strings.LastIndex(out, "[redacted-"); openIdx >= 0 {
		if !strings.Contains(out[openIdx:], "]") {
			out = strings.TrimSpace(out[:openIdx])
		}
	}
	return out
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

// Brainstorm executes a turn-based multi-agent Bar Brainstorm operation (open, propose, vote, converge, status).
func (s *Store) Brainstorm(in BrainstormInput) (BarSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nowUTC := time.Now().UTC().Format(time.RFC3339)
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		action = "status"
	}
	switch action {
	case "open", "propose", "vote", "support", "endorse", "challenge", "converge", "status":
	default:
		return BarSession{}, fmt.Errorf("invalid brainstorm action %q (expected open, propose, vote, converge, or status)", in.Action)
	}

	var (
		pm       *ProjectMemory
		rollback func()
		err      error
	)
	if action == "open" {
		pm, _, rollback, err = s.beginTxLocked(in.TargetURL, in.Project)
		if err != nil {
			return BarSession{}, err
		}
	} else {
		pm, err = s.loadExistingLocked(in.TargetURL, in.Project)
		if errors.Is(err, ErrProjectNotFound) {
			return BarSession{}, ErrBrainstormNotFound
		}
		if err != nil {
			return BarSession{}, err
		}
		rollback = s.snapshotRollbackLocked(pm)
	}

	switch action {
	case "open":
		participants := in.Participants
		if participants <= 0 {
			participants = 10
		}
		if participants > 64 {
			participants = 64
		}
		topic := sanitizeSingleLine(in.Topic, 256)
		if strings.TrimSpace(in.TaskMode) != "" {
			pm.TaskMode = InferTaskMode(in.TaskMode, topic)
		} else if pm.TaskMode == "" && InferTaskMode("", topic) == ModeImprove {
			pm.TaskMode = ModeImprove
		}
		mode := effectiveMode(pm)
		if topic == "" {
			if mode == ModeImprove {
				topic = "Synthesize accumulated bottlenecks and DX gaps into a unified architectural upgrade plan"
			} else {
				topic = "Synthesize accumulated low/medium clues into a unified critical verification plan"
			}
		}
		barID := nextBrainstormID(pm)
		bar := BarSession{
			ID:           barID,
			Topic:        topic,
			SharedTask:   in.SharedTask,
			Participants: participants,
			Round:        1,
			CurrentSeat:  1,
			Status:       "open",
			Seats:        AssignColonyRolesForMode(participants, mode),
			Proposals:    []BarProposal{},
			CreatedUTC:   nowUTC,
			UpdatedUTC:   nowUTC,
		}
		if len(pm.Brainstorms) >= maxBrainstorms {
			pm.Brainstorms = pm.Brainstorms[1:]
		}
		pm.Brainstorms = append(pm.Brainstorms, bar)
		recomputeStats(pm)
		if err := s.persistLocked(pm); err != nil {
			rollback()
			return BarSession{}, err
		}
		return cloneBarSession(&bar), nil

	case "propose":
		bar, err := findBarMutable(pm, in.BarID)
		if err != nil {
			return BarSession{}, err
		}
		if bar.Status == "converged" {
			return BarSession{}, fmt.Errorf("brainstorm session %s is already converged", bar.ID)
		}
		if len(bar.Proposals) >= maxProposalsPerBar {
			return BarSession{}, fmt.Errorf("brainstorm session %s reached proposal limit (%d)", bar.ID, maxProposalsPerBar)
		}
		cleanHyp := sanitizeSingleLine(in.Hypothesis, maxTextBytes)
		if cleanHyp == "" {
			return BarSession{}, errors.New("hypothesis is required for brainstorm propose")
		}
		if math.IsNaN(in.Confidence) || math.IsInf(in.Confidence, 0) || in.Confidence < 0 || in.Confidence > 1.0 {
			return BarSession{}, errors.New("confidence must be between 0 and 1")
		}
		conf := in.Confidence
		if conf == 0 {
			conf = 0.65
		}
		if math.IsNaN(in.EstimatedEVUSD) || math.IsInf(in.EstimatedEVUSD, 0) || in.EstimatedEVUSD < 0 {
			return BarSession{}, errors.New("estimated_ev_usd must be non-negative")
		}
		ev := in.EstimatedEVUSD

		if in.AdvanceRound {
			bar.Round++
			bar.CurrentSeat = 1
		}
		agentID := sanitizeSingleLine(in.AgentID, 64)
		if agentID == "" {
			agentID = selectNextAnonymousSeat(bar)
		}
		for _, p := range bar.Proposals {
			if p.Round == bar.Round && strings.EqualFold(p.AgentID, agentID) {
				return BarSession{}, fmt.Errorf("%w: %s in round %d", ErrAlreadySpokeInRound, agentID, bar.Round)
			}
		}
		seat := bar.CurrentSeat
		role := normalizeRole(in.Role)
		if role == "" && seat >= 1 && seat <= len(bar.Seats) {
			role = bar.Seats[seat-1].Role
		}
		if role == "" {
			role = RoleForager
		}
		validRefs := filterExistingFindingIDs(pm, in.FindingIDs)
		prop := BarProposal{
			ID:             nextProposalID(bar),
			Round:          bar.Round,
			Seat:           seat,
			AgentID:        agentID,
			Role:           role,
			Hypothesis:     cleanHyp,
			FindingIDs:     validRefs,
			Confidence:     round3(conf),
			EstimatedEVUSD: ev,
			CreatedUTC:     nowUTC,
		}
		prop.PheromoneScore = computePheromone(prop, pm)
		bar.Proposals = append(bar.Proposals, prop)

		// Advance speaking turn round-robin to the next unspoken seat without interrupting remaining seats.
		advanceSpeakingSeat(bar)
		bar.UpdatedUTC = nowUTC
		sortProposalsByPheromone(bar.Proposals)
		if err := s.persistLocked(pm); err != nil {
			rollback()
			return BarSession{}, err
		}
		if err := s.appendBrainstormEventLocked(pm, action, bar); err != nil {
			rollback()
			return BarSession{}, err
		}
		return cloneBarSession(bar), nil

	case "vote", "support", "endorse", "challenge":
		bar, err := findBarMutable(pm, in.BarID)
		if err != nil {
			return BarSession{}, err
		}
		if bar.Status == "converged" {
			return BarSession{}, fmt.Errorf("brainstorm session %s is already converged", bar.ID)
		}
		propIdx := -1
		targetProp := strings.TrimSpace(in.ProposalID)
		for i := range bar.Proposals {
			if strings.EqualFold(bar.Proposals[i].ID, targetProp) {
				propIdx = i
				break
			}
		}
		if propIdx < 0 && len(bar.Proposals) > 0 && targetProp == "" {
			propIdx = 0
		}
		if propIdx < 0 {
			return BarSession{}, errors.New("proposal_id not found in brainstorm session")
		}
		agentID := sanitizeSingleLine(in.AgentID, 64)
		if agentID == "" {
			agentID = "anonymous-bee"
		}
		verdict := strings.ToLower(strings.TrimSpace(in.Verdict))
		if action == "challenge" || verdict == "challenge" {
			verdict = "challenge"
		} else {
			verdict = "support"
		}
		vote := ProposalVote{
			AgentID: agentID,
			Role:    normalizeRole(in.Role),
			Verdict: verdict,
			Note:    sanitizeSingleLine(in.Note, 256),
		}
		replaced := false
		for i := range bar.Proposals[propIdx].Votes {
			if strings.EqualFold(bar.Proposals[propIdx].Votes[i].AgentID, agentID) {
				bar.Proposals[propIdx].Votes[i] = vote
				replaced = true
				break
			}
		}
		if !replaced {
			if len(bar.Proposals[propIdx].Votes) >= maxVotesPerProposal {
				return BarSession{}, fmt.Errorf("proposal %s reached vote limit (%d)", bar.Proposals[propIdx].ID, maxVotesPerProposal)
			}
			bar.Proposals[propIdx].Votes = append(bar.Proposals[propIdx].Votes, vote)
		}
		bar.Proposals[propIdx].PheromoneScore = computePheromone(bar.Proposals[propIdx], pm)
		sortProposalsByPheromone(bar.Proposals)
		bar.UpdatedUTC = nowUTC
		if err := s.persistLocked(pm); err != nil {
			rollback()
			return BarSession{}, err
		}
		return cloneBarSession(bar), nil

	case "converge":
		bar, err := findBarMutable(pm, in.BarID)
		if err != nil {
			return BarSession{}, err
		}
		if bar.Status == "converged" && bar.Consensus != nil {
			return cloneBarSession(bar), nil
		}
		sortProposalsByPheromone(bar.Proposals)
		bar.Consensus = buildConsensus(bar, pm, nowUTC)
		bar.Status = "converged"
		bar.UpdatedUTC = nowUTC
		recomputeStats(pm)
		if err := s.persistLocked(pm); err != nil {
			rollback()
			return BarSession{}, err
		}
		if err := s.appendBrainstormEventLocked(pm, "converge", bar); err != nil {
			rollback()
			return BarSession{}, err
		}
		return cloneBarSession(bar), nil

	default: // "status"
		bar, err := findBarMutable(pm, in.BarID)
		if err != nil {
			return BarSession{}, err
		}
		return cloneBarSession(bar), nil
	}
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
		if entry.IsDir() {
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
	return os.Rename(tmpName, targetPath)
}

func renderContextMarkdown(pm *ProjectMemory) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "# Project Context: %s\n\n", sanitizeMarkdownInline(pm.ProjectSlug, 64))
	if cleanTarget := sanitizeMarkdownInline(pm.TargetURL, 512); cleanTarget != "" {
		_, _ = fmt.Fprintf(&b, "- **Target**: `%s`\n", cleanTarget)
	}
	_, _ = fmt.Fprintf(&b, "- **Updated**: `%s`\n", sanitizeMarkdownInline(pm.UpdatedUTC, 64))
	_, _ = fmt.Fprintf(&b, "- **Signals**: `%d` low · `%d` medium (`%d` unexpanded) · `%d` high/critical · `%d` pending chains · `%d` sibling leads\n\n",
		pm.Stats.LowCount, pm.Stats.MediumCount, pm.Stats.UnexpandedMediums, pm.Stats.HighCriticalCount, pm.Stats.PendingChains, pm.Stats.PendingLeads)

	if len(pm.Chains) > 0 {
		b.WriteString("## Synthesized Chain Candidates (Low/Medium -> Critical)\n")
		for _, c := range pm.Chains {
			_, _ = fmt.Fprintf(&b, "- **[%s] %s** (`%s`, sources: `%s`, score=`%.2f`): %s\n",
				strings.ToUpper(sanitizeMarkdownInline(c.Status, 32)),
				sanitizeMarkdownInline(c.ID, 32),
				sanitizeMarkdownInline(c.Title, 160),
				sanitizeMarkdownInline(strings.Join(c.SourceFindings, "+"), 128),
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
				sanitizeMarkdownInline(l.SuggestedPath, 256),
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
				strings.ToUpper(sanitizeMarkdownInline(f.Severity, 16)),
				sanitizeMarkdownInline(f.Category, 48),
				sanitizeMarkdownInline(f.Layer, 32),
				sanitizeMarkdownInline(f.Endpoint, 256),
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
					sanitizeMarkdownInline(sl.Role, 32),
					sanitizeMarkdownInline(sl.ModelTier, 32),
					sanitizeMarkdownInline(sl.Directive, maxTextBytes+128),
				)
			}
			break
		}
	}
	return b.String()
}

func synthesizeChains(pm *ProjectMemory, nowUTC string) []ChainCandidate {
	var disclosures, accessWeaknesses, callbacks, mutations, mediums []FindingSignal
	var perfSignals, concurrencyAndBounds, archAndReliab, dxAndTests []FindingSignal
	layerSet := make(map[string]string)

	for _, f := range pm.Findings {
		if isLowStaticNoise(f) {
			continue
		}
		sev := f.Severity
		if sev == "medium" {
			mediums = append(mediums, f)
		}
		if sev != "low" && sev != "medium" && sev != "high" {
			continue
		}
		if f.Layer != "" {
			layerSet[f.Layer] = f.ID
		}
		switch f.Category {
		case "config_exposure", "route_disclosure", "token_leak", "cors_misconfig":
			disclosures = append(disclosures, f)
		case "idor_read", "auth_weakness", "session_weakness":
			accessWeaknesses = append(accessWeaknesses, f)
		case "ssrf_primitive", "webhook_callback", "open_redirect":
			callbacks = append(callbacks, f)
		case "state_mutation", "business_logic":
			mutations = append(mutations, f)
		case "perf_bottleneck", "io_amplification":
			perfSignals = append(perfSignals, f)
		case "concurrency_hazard", "lock_contention", "resource_bound":
			concurrencyAndBounds = append(concurrencyAndBounds, f)
		case "domain_coupling", "reliability_gap", "arch_coupling":
			archAndReliab = append(archAndReliab, f)
		case "dx_friction", "test_gap":
			dxAndTests = append(dxAndTests, f)
		}
	}

	var added []ChainCandidate
	tryAdd := func(rule, title, hypothesis string, sources []string, score float64) {
		if len(pm.Chains) >= maxProjectChains || len(sources) < 2 {
			return
		}
		sorted := slices.Clone(sources)
		sort.Strings(sorted)
		sorted = slices.Compact(sorted)
		if len(sorted) < 2 {
			return
		}
		for _, existing := range pm.Chains {
			if slices.Equal(existing.SourceFindings, sorted) {
				return
			}
		}
		cand := ChainCandidate{
			ID:             nextChainID(pm),
			Title:          title,
			Rule:           rule,
			TargetSeverity: "critical",
			RecommendedW2:  "M3_LOGIC_CHAIN",
			SourceFindings: sorted,
			HopCount:       len(sorted),
			Hypothesis:     hypothesis,
			PriorityScore:  round3(score),
			Status:         "pending",
			CreatedUTC:     nowUTC,
		}
		pm.Chains = append(pm.Chains, cand)
		retCand := cand
		retCand.SourceFindings = slices.Clone(cand.SourceFindings)
		added = append(added, retCand)
	}

	// 0. Three-Hop Discovery-to-Impact Kill Chain: Disclosure + Access Weakness + Mutation/Callback.
	impactPool := append(slices.Clone(mutations), callbacks...)
	if len(disclosures) > 0 && len(accessWeaknesses) > 0 && len(impactPool) > 0 {
		for _, a := range accessWeaknesses {
			bestD, dScore, okD := bestPartnerFor(a, disclosures, true)
			bestI, iScore, okI := bestPartnerFor(a, impactPool, true)
			if okD && okI && bestD.ID != bestI.ID {
				combined := math.Min(0.99, (dScore+iScore)/2.0+0.03)
				tryAdd(
					"three_hop_kill_chain",
					"Three-Hop Discovery-to-Impact Kill Chain",
					fmt.Sprintf("Compose 3-hop path across %s (%s) -> %s (%s) -> %s (%s) to verify full end-to-end privilege or data-plane compromise.", bestD.ID, fallbackStr(bestD.Endpoint, "disclosure"), a.ID, fallbackStr(a.Endpoint, "access"), bestI.ID, fallbackStr(bestI.Endpoint, "impact")),
					[]string{bestD.ID, a.ID, bestI.ID},
					combined,
				)
			}
		}
	}

	// 1. Engineering Self-Improvement: Performance/I/O + Concurrency/Resource Bounds or Architecture (runs before generic compound rule).
	engPool := append(slices.Clone(concurrencyAndBounds), archAndReliab...)
	for _, pf := range perfSignals {
		if bestPeer, score, ok := bestPartnerFor(pf, engPool, true); ok {
			tryAdd(
				"perf_architecture_upgrade",
				"Performance & Concurrency Architecture Upgrade Chain",
				fmt.Sprintf("Unify bottleneck %s (%s) with structural constraint %s (%s) into one atomic refactor verified by go test -race and benchmarks.", pf.ID, fallbackStr(pf.Endpoint, pf.Category), bestPeer.ID, fallbackStr(bestPeer.Endpoint, bestPeer.Category)),
				[]string{pf.ID, bestPeer.ID},
				score,
			)
		}
	}

	// 2. Engineering Self-Improvement: Domain/Reliability Coupling + DX/CLI/Test Ergonomics across modules.
	dxPeerPool := append(slices.Clone(archAndReliab), dxAndTests...)
	for _, dx := range dxAndTests {
		if bestPeer, score, ok := bestPartnerFor(dx, dxPeerPool, true); ok {
			tryAdd(
				"cross_module_dx_upgrade",
				"Cross-Module Architecture & Ergonomics Upgrade Chain",
				fmt.Sprintf("Combine %s (%s) and %s (%s) into a cohesive end-to-end capability with full CLI/MCP parity and regression tests.", bestPeer.ID, fallbackStr(bestPeer.Endpoint, bestPeer.Category), dx.ID, fallbackStr(dx.Endpoint, dx.Category)),
				[]string{bestPeer.ID, dx.ID},
				score,
			)
		}
	}

	// 3. Disclosure + Access Weakness: pair every access weakness with its highest-affinity disclosure (preferring same microservice).
	for _, a := range accessWeaknesses {
		if bestD, score, ok := bestPartnerFor(a, disclosures, false); ok {
			tryAdd(
				"disclosure_plus_access_pivot",
				"Disclosure-to-Access Escalation Chain",
				fmt.Sprintf("Correlate metadata/config signal (%s on %s) with access-control weakness (%s on %s) to verify cross-tenant or administrative boundary bypass.", bestD.ID, fallbackStr(bestD.Endpoint, "surface"), a.ID, fallbackStr(a.Endpoint, "endpoint")),
				[]string{bestD.ID, a.ID},
				score,
			)
		}
	}

	// 4. Callback/SSRF + Internal Disclosure or Access Weakness: prefer same-service partner first, falling back to cross-layer internal targets.
	peerPool := append(slices.Clone(accessWeaknesses), disclosures...)
	for _, cb := range callbacks {
		if bestP, score, ok := bestPartnerFor(cb, peerPool, true); ok {
			tryAdd(
				"callback_to_internal_surface",
				"Outbound Callback-to-Internal Control Plane Chain",
				fmt.Sprintf("Combine outbound callback/redirect behavior (%s on %s) with route/access signal (%s on %s) to verify cross-layer boundary reachability.", cb.ID, fallbackStr(cb.Endpoint, "callback"), bestP.ID, fallbackStr(bestP.Endpoint, "surface")),
				[]string{cb.ID, bestP.ID},
				score,
			)
		}
	}

	// 5. Disclosure + State Mutation: prefer same-service partner (or global token/CORS leak).
	for _, m := range mutations {
		allowGlobal := false
		for _, d := range disclosures {
			if d.Category == "token_leak" || d.Category == "cors_misconfig" {
				allowGlobal = true
				break
			}
		}
		if bestD, score, ok := bestPartnerFor(m, disclosures, allowGlobal); ok {
			tryAdd(
				"disclosure_plus_state_mutation",
				"State-Mutation Integrity Escalation Chain",
				fmt.Sprintf("Verify whether leaked identifiers/Origin behavior (%s) enable unauthorized state transition on %s (%s).", bestD.ID, fallbackStr(m.Endpoint, "mutating route"), m.ID),
				[]string{bestD.ID, m.ID},
				score,
			)
		}
	}

	// 6. Same-service Multi-Medium Compound: pair distinct medium findings within the same service/package boundary.
	isImprove := effectiveMode(pm) == ModeImprove
	for i := 0; i < len(mediums); i++ {
		for j := i + 1; j < len(mediums); j++ {
			m1, m2 := mediums[i], mediums[j]
			if m1.Endpoint != "" && m1.Endpoint == m2.Endpoint {
				continue
			}
			s1, s2 := serviceKey(m1.Endpoint), serviceKey(m2.Endpoint)
			if s1 != "" && s2 != "" && s1 != s2 {
				continue
			}
			if isImprove || isEngineeringCategory(m1.Category) || isEngineeringCategory(m2.Category) {
				tryAdd(
					"compound_engineering_upgrade",
					"Compound Multi-Signal Engineering Upgrade Chain",
					fmt.Sprintf("Compose medium engineering signals %s (%s) and %s (%s) within shared package state into one cohesive refactor verified by go test -race.", m1.ID, fallbackStr(m1.Endpoint, m1.Category), m2.ID, fallbackStr(m2.Endpoint, m2.Category)),
					[]string{m1.ID, m2.ID},
					0.91,
				)
				continue
			}
			tryAdd(
				"multi_medium_compound",
				"Compound Multi-Medium Business Logic Chain",
				fmt.Sprintf("Compose medium signals %s (%s) and %s (%s) across shared workflow state to test whether combined impact reaches critical severity.", m1.ID, fallbackStr(m1.Endpoint, m1.Category), m2.ID, fallbackStr(m2.Endpoint, m2.Category)),
				[]string{m1.ID, m2.ID},
				0.91,
			)
		}
	}

	if len(pm.Chains) == 0 && len(mediums) >= 1 && len(layerSet) >= 2 {
		var ids []string
		for _, id := range layerSet {
			ids = append(ids, id)
		}
		ids = append(ids, mediums[0].ID)
		if isImprove {
			tryAdd(
				"cross_module_signal_convergence",
				"Cross-Module Multi-Package Upgrade Hypothesis",
				"Multiple engineering signals span distinct packages; unify contracts and verify end-to-end invariants with go test -race in Wave 2.",
				ids,
				0.86,
			)
		} else {
			tryAdd(
				"cross_layer_signal_convergence",
				"Cross-Layer Multi-Signal Escalation Hypothesis",
				"Multiple low/medium signals span distinct architecture layers; verify end-to-end invariant across Web/API/Infra boundaries in Wave 2.",
				ids,
				0.86,
			)
		}
	}

	return added
}

func bestPartnerFor(anchor FindingSignal, candidates []FindingSignal, allowCrossServiceFallback bool) (FindingSignal, float64, bool) {
	anchorSvc := serviceKey(anchor.Endpoint)
	var best FindingSignal
	bestScore := -1.0

	for _, c := range candidates {
		if c.ID == anchor.ID || isLowStaticNoise(c) {
			continue
		}
		if anchor.Endpoint != "" && anchor.Endpoint == c.Endpoint && anchor.Category == c.Category {
			continue
		}
		candSvc := serviceKey(c.Endpoint)
		sameSvc := anchorSvc != "" && candSvc != "" && anchorSvc == candSvc
		globalPrim := c.Category == "token_leak" || c.Category == "cors_misconfig" || anchorSvc == "" || candSvc == ""

		if !sameSvc && !globalPrim && !allowCrossServiceFallback {
			continue
		}

		score := 0.84
		if sameSvc {
			score = 0.95
		} else if globalPrim {
			score = 0.90
		}
		if anchor.Verified && c.Verified {
			score += 0.03
		}
		if c.Severity == "medium" || c.Severity == "high" {
			score += 0.01
		}
		if score > bestScore {
			bestScore = score
			best = c
		}
	}
	if bestScore < 0 {
		return FindingSignal{}, 0, false
	}
	return best, math.Min(0.99, bestScore), true
}

func findDuplicateFindingIndex(pm *ProjectMemory, endpoint, category, summary string) int {
	for i := range pm.Findings {
		f := &pm.Findings[i]
		if endpoint != "" && f.Endpoint == endpoint && f.Category == category {
			return i
		}
		if endpoint == "" && f.Endpoint == "" && f.Category == category && strings.EqualFold(f.Summary, summary) {
			return i
		}
	}
	return -1
}

func severityRank(sev string) int {
	switch sev {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func serviceKey(endpoint string) string {
	segs := strings.Split(strings.Trim(strings.ToLower(strings.TrimSpace(endpoint)), "/"), "/")
	skip := map[string]bool{
		"api": true, "internal": true, "cmd": true, "pkg": true, "src": true,
		"v1": true, "v2": true, "v3": true, "v4": true, "rest": true, "graphql": true,
	}
	for _, s := range segs {
		if s == "" || skip[s] {
			continue
		}
		return s
	}
	return ""
}

func isLowStaticNoise(f FindingSignal) bool {
	if f.Verified || (f.Severity != "low" && f.Severity != "info") {
		return false
	}
	switch serviceKey(f.Endpoint) {
	case "docs", "static", "cdn", "blog", "assets", "public":
		return true
	default:
		return false
	}
}

func deriveSiblingLeads(pm *ProjectMemory, endpoint, sourceFindingID, nowUTC string) []OpenLead {
	if len(pm.OpenLeads) >= maxProjectLeads {
		return nil
	}
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" || trimmed == "/" {
		return nil
	}
	segments := strings.Split(strings.Trim(trimmed, "/"), "/")
	if len(segments) == 0 {
		return nil
	}

	var added []OpenLead
	addLead := func(kind, scope, suggested, rationale string, priority float64) {
		if len(pm.OpenLeads) >= maxProjectLeads {
			return
		}
		if slices.Contains(pm.KnownRoutes, suggested) {
			return
		}
		for _, existing := range pm.OpenLeads {
			if existing.SuggestedPath == suggested || (existing.Kind == kind && existing.ResourceScope == scope) {
				return
			}
		}
		lead := OpenLead{
			ID:            nextLeadID(pm),
			Kind:          kind,
			ResourceScope: scope,
			SuggestedPath: suggested,
			Rationale:     rationale,
			SourceFinding: sourceFindingID,
			PriorityScore: round3(priority),
			Status:        "pending",
			CreatedUTC:    nowUTC,
		}
		pm.OpenLeads = append(pm.OpenLeads, lead)
		added = append(added, lead)
	}

	// Source-code engineering sibling leads (e.g. /internal/hive/hive.go -> /internal/hive/hive_test.go + package boundary).
	if effectiveMode(pm) == ModeImprove && isSourceCodePath(trimmed) {
		pkgScope := "/"
		if len(segments) >= 2 {
			pkgScope = "/" + strings.Join(segments[:len(segments)-1], "/")
		}
		lastSeg := segments[len(segments)-1]
		if testCand := deriveTestSiblingPath(trimmed, lastSeg); testCand != "" {
			addLead(
				"test_sibling",
				testCand,
				testCand,
				fmt.Sprintf("Source file %s flagged; verify unit, -race, and benchmark coverage in %s.", trimmed, testCand),
				0.90,
			)
		}
		prefix := pkgScope
		if prefix == "/" {
			prefix = ""
		}
		modHint := prefix + "/*.go"
		if !strings.HasSuffix(strings.ToLower(lastSeg), ".go") {
			modHint = prefix + "/*"
		}
		addLead(
			"module_sibling",
			pkgScope,
			modHint,
			fmt.Sprintf("File %s modified or flagged; inspect sibling declarations and callers across %s.", trimmed, pkgScope),
			0.82,
		)
		return added
	}

	// 1. API version sibling (e.g. /api/v1/orders <-> /api/v2/orders, /api/v3/orders -> /api/v2/orders).
	for i, seg := range segments {
		switch strings.ToLower(seg) {
		case "v1":
			alt := slices.Clone(segments)
			alt[i] = "v2"
			cand := "/" + strings.Join(alt, "/")
			addLead("version_sibling", cand, cand, fmt.Sprintf("Active v1 route %s responded; verify whether parallel v2 handler %s shares or relaxes authorization.", trimmed, cand), 0.89)
		case "v2":
			alt := slices.Clone(segments)
			alt[i] = "v1"
			cand := "/" + strings.Join(alt, "/")
			addLead("version_sibling", cand, cand, fmt.Sprintf("Active v2 route %s responded; check legacy v1 handler %s for drift.", trimmed, cand), 0.89)
		case "v3":
			alt := slices.Clone(segments)
			alt[i] = "v2"
			cand := "/" + strings.Join(alt, "/")
			addLead("version_sibling", cand, cand, fmt.Sprintf("Active v3 route %s responded; check legacy v2 handler %s for authorization drift.", trimmed, cand), 0.89)
		}
	}

	// 2. Resource sibling action family & BOLA object-ID twin.
	prefixSegs := segments
	if len(segments) >= 2 {
		prefixSegs = segments[:len(segments)-1]
	}
	scope := "/" + strings.Join(prefixSegs, "/")
	if len(segments) >= 2 && looksLikeObjectID(segments[len(segments)-1]) {
		bolaCand := scope + "/{cross_tenant_id}"
		addLead(
			"bola_object_twin",
			scope,
			bolaCand,
			fmt.Sprintf("Object-ID route %s responded; verify cross-principal BOLA/IDOR isolation on %s with baseline comparison.", trimmed, bolaCand),
			0.92,
		)
	}
	siblingHint := scope + "/{settings|admin|export|status}"
	addLead(
		"sibling_surface",
		scope,
		siblingHint,
		fmt.Sprintf("Endpoint %s yielded behavioral signal; inspect neighboring handlers under %s for consistent access controls.", trimmed, scope),
		0.78,
	)

	return added
}

func looksLikeObjectID(seg string) bool {
	s := strings.TrimSpace(seg)
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	allDigits := true
	for _, r := range s {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	// UUID v4 / hex object identifier check.
	if len(s) == 36 && strings.Count(s, "-") == 4 {
		hexCount := 0
		for _, r := range strings.ToLower(s) {
			if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
				hexCount++
			} else if r != '-' {
				return false
			}
		}
		return hexCount == 32
	}
	return false
}

func markMatchingLeadsVisited(pm *ProjectMemory, endpoint string) bool {
	changed := false
	for i := range pm.OpenLeads {
		if pm.OpenLeads[i].Status != "pending" {
			continue
		}
		if pm.OpenLeads[i].SuggestedPath == endpoint {
			pm.OpenLeads[i].Status = "verified"
			markSourceFindingExpanded(pm, pm.OpenLeads[i].SourceFinding)
			changed = true
			continue
		}
		if (pm.OpenLeads[i].Kind == "sibling_surface" || pm.OpenLeads[i].Kind == "module_sibling" || pm.OpenLeads[i].Kind == "bola_object_twin") && inLeadResourceScope(endpoint, pm.OpenLeads[i].ResourceScope) {
			// Visiting a second distinct route under the same resource scope satisfies sibling exploration!
			countInScope := 0
			for _, r := range pm.KnownRoutes {
				if inLeadResourceScope(r, pm.OpenLeads[i].ResourceScope) {
					countInScope++
				}
			}
			if countInScope >= 2 {
				pm.OpenLeads[i].Status = "verified"
				markSourceFindingExpanded(pm, pm.OpenLeads[i].SourceFinding)
				changed = true
			}
		}
	}
	return changed
}

func inLeadResourceScope(route, scope string) bool {
	if scope == "" || route == "" || route == "/" {
		return false
	}
	if scope == "/" {
		return strings.HasPrefix(route, "/") && !strings.Contains(route[1:], "/")
	}
	return strings.HasPrefix(route, scope+"/")
}

func markSourceFindingExpanded(pm *ProjectMemory, sourceID string) {
	if sourceID == "" {
		return
	}
	for i := range pm.Findings {
		if strings.EqualFold(pm.Findings[i].ID, sourceID) {
			pm.Findings[i].Expanded = true
		}
	}
}

func markPriorMediumsExpandedIfRelated(pm *ProjectMemory, newest FindingSignal) {
	newScope := resourcePrefix(newest.Endpoint)
	newSvc := serviceKey(newest.Endpoint)
	for i := range pm.Findings {
		if pm.Findings[i].Severity != "medium" || pm.Findings[i].Expanded {
			continue
		}
		oldScope := resourcePrefix(pm.Findings[i].Endpoint)
		oldSvc := serviceKey(pm.Findings[i].Endpoint)
		if newest.Severity == "high" || newest.Severity == "critical" {
			if (newSvc != "" && newSvc == oldSvc) || (newScope != "" && newScope == oldScope) || (newest.Endpoint == "" && pm.Findings[i].Endpoint == "") {
				pm.Findings[i].Expanded = true
			}
			continue
		}
		if newScope != "" && oldScope == newScope && newest.Endpoint != pm.Findings[i].Endpoint {
			pm.Findings[i].Expanded = true
		}
	}
}

func resolveItem(pm *ProjectMemory, id, status string) bool {
	target := strings.TrimSpace(id)
	for i := range pm.Chains {
		if strings.EqualFold(pm.Chains[i].ID, target) {
			prev := pm.Chains[i].Status
			pm.Chains[i].Status = status
			if prev != status {
				tel := ensureTelemetry(pm)
				switch status {
				case "verified":
					tel.ChainsVerified++
				case "ruled_out":
					tel.ChainsRuledOut++
				}
			}
			for _, fid := range pm.Chains[i].SourceFindings {
				for j := range pm.Findings {
					if strings.EqualFold(pm.Findings[j].ID, fid) {
						pm.Findings[j].Expanded = true
					}
				}
			}
			return true
		}
	}
	for i := range pm.OpenLeads {
		if strings.EqualFold(pm.OpenLeads[i].ID, target) {
			prev := pm.OpenLeads[i].Status
			pm.OpenLeads[i].Status = status
			if prev != status {
				tel := ensureTelemetry(pm)
				switch status {
				case "verified":
					tel.LeadsVerified++
				case "ruled_out":
					tel.LeadsRuledOut++
				}
			}
			if src := pm.OpenLeads[i].SourceFinding; src != "" {
				for j := range pm.Findings {
					if strings.EqualFold(pm.Findings[j].ID, src) {
						pm.Findings[j].Expanded = true
					}
				}
			}
			return true
		}
	}
	for i := range pm.Findings {
		if strings.EqualFold(pm.Findings[i].ID, target) {
			pm.Findings[i].Expanded = true
			return true
		}
	}
	return false
}

func recomputeStats(pm *ProjectMemory) {
	var st ProjectStats
	st.TotalRoutes = len(pm.KnownRoutes)
	for _, f := range pm.Findings {
		switch f.Severity {
		case "low", "info":
			st.LowCount++
		case "medium":
			st.MediumCount++
			if !f.Expanded {
				st.UnexpandedMediums++
			}
		case "high", "critical":
			st.HighCriticalCount++
		}
	}
	for _, l := range pm.OpenLeads {
		if l.Status == "pending" {
			st.PendingLeads++
		}
	}
	for _, c := range pm.Chains {
		if c.Status == "pending" {
			st.PendingChains++
		}
	}
	for _, b := range pm.Brainstorms {
		if b.Status == "open" {
			st.ActiveBrainstorms++
		}
	}
	pm.Stats = st
}

func sortedPendingChains(chains []ChainCandidate) []ChainCandidate {
	var out []ChainCandidate
	for _, c := range chains {
		if c.Status == "pending" {
			cp := c
			cp.SourceFindings = slices.Clone(c.SourceFindings)
			out = append(out, cp)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].PriorityScore != out[j].PriorityScore {
			return out[i].PriorityScore > out[j].PriorityScore
		}
		return out[i].HopCount > out[j].HopCount
	})
	return out
}

func sortedPendingLeads(leads []OpenLead) []OpenLead {
	var out []OpenLead
	for _, l := range leads {
		if l.Status == "pending" {
			out = append(out, l)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].PriorityScore > out[j].PriorityScore
	})
	return out
}

func computeDirectives(pm *ProjectMemory) []string {
	var out []string
	for _, c := range sortedPendingChains(pm.Chains) {
		if len(out) < 3 {
			out = append(out, fmt.Sprintf("[Wave 2 · Alchemist] Investigate %s (%s) combining %s -> resolve via copatel_memory_record(resolve_id=%q).", c.ID, c.Title, strings.Join(c.SourceFindings, "+"), c.ID))
		}
	}
	for _, f := range pm.Findings {
		if f.Severity == "medium" && !f.Expanded && len(out) < 4 {
			out = append(out, fmt.Sprintf("[Forager] Expand medium signal %s (%s) across adjacent workflows/auth states instead of stopping early.", f.ID, fallbackStr(f.Endpoint, f.Category)))
		}
	}
	for _, l := range sortedPendingLeads(pm.OpenLeads) {
		if len(out) < 5 {
			out = append(out, fmt.Sprintf("[Scout/Forager] Audit sibling surface %s (%s) -> mark resolved via copatel_memory_record(resolve_id=%q).", l.ID, l.SuggestedPath, l.ID))
		}
	}
	if pm.Stats.MediumCount+pm.Stats.LowCount >= 2 && len(pm.Brainstorms) == 0 && len(out) < 5 {
		out = append(out, "[Colony Bar] Open a multi-agent brainstorm via copatel_hive_brainstorm(action=\"open\") to combine low/medium clues.")
	}
	return out
}

func findBarMutable(pm *ProjectMemory, barID string) (*BarSession, error) {
	if len(pm.Brainstorms) == 0 {
		return nil, ErrBrainstormNotFound
	}
	cleanID := strings.TrimSpace(barID)
	if cleanID == "" {
		for i := len(pm.Brainstorms) - 1; i >= 0; i-- {
			if pm.Brainstorms[i].Status == "open" {
				return &pm.Brainstorms[i], nil
			}
		}
		return &pm.Brainstorms[len(pm.Brainstorms)-1], nil
	}
	for i := range pm.Brainstorms {
		if strings.EqualFold(pm.Brainstorms[i].ID, cleanID) {
			return &pm.Brainstorms[i], nil
		}
	}
	return nil, ErrBrainstormNotFound
}

func selectNextAnonymousSeat(bar *BarSession) string {
	n := max(1, bar.Participants)
	start := bar.CurrentSeat
	if start < 1 || start > n {
		start = 1
	}
	for offset := range n {
		candSeat := ((start - 1 + offset) % n) + 1
		candID := fmt.Sprintf("agent-%d", candSeat)
		alreadySpoke := false
		for _, p := range bar.Proposals {
			if p.Round == bar.Round && strings.EqualFold(p.AgentID, candID) {
				alreadySpoke = true
				break
			}
		}
		if !alreadySpoke {
			bar.CurrentSeat = candSeat
			return candID
		}
	}
	bar.Round++
	bar.CurrentSeat = 1
	return "agent-1"
}

func advanceSpeakingSeat(bar *BarSession) {
	n := max(1, bar.Participants)
	spokenInRound := 0
	for _, p := range bar.Proposals {
		if p.Round == bar.Round {
			spokenInRound++
		}
	}
	if spokenInRound >= n {
		bar.Round++
		bar.CurrentSeat = 1
		return
	}
	for offset := 1; offset <= n; offset++ {
		candSeat := ((bar.CurrentSeat - 1 + offset) % n) + 1
		candID := fmt.Sprintf("agent-%d", candSeat)
		spoke := false
		for _, p := range bar.Proposals {
			if p.Round == bar.Round && strings.EqualFold(p.AgentID, candID) {
				spoke = true
				break
			}
		}
		if !spoke {
			bar.CurrentSeat = candSeat
			return
		}
	}
	bar.CurrentSeat = (bar.CurrentSeat % n) + 1
}

func parseIDNumber(id, prefix string) int {
	if !strings.HasPrefix(id, prefix) {
		return 0
	}
	suffix := id[len(prefix):]
	if suffix == "" {
		return 0
	}
	n := 0
	for i := range len(suffix) {
		c := suffix[i]
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func nextFindingID(pm *ProjectMemory) string {
	maxNum := 0
	for _, f := range pm.Findings {
		maxNum = max(maxNum, parseIDNumber(f.ID, "F-"))
	}
	return fmt.Sprintf("F-%03d", maxNum+1)
}

func nextBrainstormID(pm *ProjectMemory) string {
	maxNum := 0
	for _, b := range pm.Brainstorms {
		maxNum = max(maxNum, parseIDNumber(b.ID, "bar-"))
	}
	return fmt.Sprintf("bar-%03d", maxNum+1)
}

func nextProposalID(bar *BarSession) string {
	maxNum := 0
	for _, p := range bar.Proposals {
		maxNum = max(maxNum, parseIDNumber(p.ID, "P-"))
	}
	return fmt.Sprintf("P-%02d", maxNum+1)
}

func nextLeadID(pm *ProjectMemory) string {
	maxNum := 0
	for _, l := range pm.OpenLeads {
		maxNum = max(maxNum, parseIDNumber(l.ID, "LEAD-"))
	}
	return fmt.Sprintf("LEAD-%03d", maxNum+1)
}

func nextChainID(pm *ProjectMemory) string {
	maxNum := 0
	for _, c := range pm.Chains {
		maxNum = max(maxNum, parseIDNumber(c.ID, "CHAIN-"))
	}
	return fmt.Sprintf("CHAIN-%03d", maxNum+1)
}

func evictOldestFinding(pm *ProjectMemory) {
	if len(pm.Findings) == 0 {
		return
	}
	evictIdx := 0
	for i, f := range pm.Findings {
		if f.Severity == "low" || f.Severity == "info" {
			evictIdx = i
			break
		}
	}
	evictedID := pm.Findings[evictIdx].ID
	pm.Findings = slices.Delete(pm.Findings, evictIdx, evictIdx+1)
	for i := range pm.OpenLeads {
		if strings.EqualFold(pm.OpenLeads[i].SourceFinding, evictedID) {
			pm.OpenLeads[i].SourceFinding = ""
		}
	}
}

func computePheromone(prop BarProposal, pm *ProjectMemory) float64 {
	supports := 0
	challenges := 0
	for _, v := range prop.Votes {
		if v.Verdict == "challenge" {
			challenges++
		} else {
			supports++
		}
	}
	evidenceBoost := 0.0
	for _, fid := range prop.FindingIDs {
		for _, f := range pm.Findings {
			if strings.EqualFold(f.ID, fid) {
				switch {
				case isLowStaticNoise(f):
					evidenceBoost -= 0.20
				case f.Verified && (f.Severity == "medium" || f.Severity == "high" || f.Severity == "critical"):
					evidenceBoost += 0.45
				case f.Verified:
					evidenceBoost += 0.25
				case f.Severity == "medium" || f.Severity == "high":
					evidenceBoost += 0.20
				default:
					evidenceBoost += 0.08
				}
			}
		}
	}
	roleBonus := 0.0
	if prop.Role == RoleAlchemist && len(prop.FindingIDs) >= 2 {
		roleBonus = 0.20
	}
	evBoost := 0.0
	if prop.EstimatedEVUSD > 0 {
		evBoost = math.Min(0.45, math.Log10(1.0+prop.EstimatedEVUSD/1000.0)*0.12)
	}
	mult := 1.0 + 0.35*float64(supports) + evidenceBoost + roleBonus + evBoost - 0.30*float64(challenges)
	if mult < 0.10 {
		mult = 0.10
	}
	return round3(prop.Confidence * mult)
}

func sortProposalsByPheromone(props []BarProposal) {
	sort.SliceStable(props, func(i, j int) bool {
		if props[i].PheromoneScore != props[j].PheromoneScore {
			return props[i].PheromoneScore > props[j].PheromoneScore
		}
		return props[i].EstimatedEVUSD > props[j].EstimatedEVUSD
	})
}

func buildConsensus(bar *BarSession, pm *ProjectMemory, nowUTC string) *ConsensusDecision {
	var winID, winAgent, winHyp string
	var winScore float64
	var src []string

	if len(bar.Proposals) > 0 {
		top := bar.Proposals[0]
		winID = top.ID
		winAgent = top.AgentID
		winHyp = top.Hypothesis
		winScore = top.PheromoneScore
		src = slices.Clone(top.FindingIDs)
	} else if len(pm.Chains) > 0 {
		c := pm.Chains[0]
		winID = c.ID
		winAgent = "alchemist-auto"
		winHyp = c.Hypothesis
		winScore = c.PriorityScore
		src = slices.Clone(c.SourceFindings)
	} else {
		winID = "SEED-01"
		winAgent = "colony"
		winHyp = bar.Topic
		winScore = 0.50
	}

	if len(src) >= 2 && len(pm.Chains) < maxProjectChains {
		sorted := slices.Clone(src)
		sort.Strings(sorted)
		sorted = slices.Compact(sorted)
		alreadyTracked := false
		for _, existing := range pm.Chains {
			if slices.Equal(existing.SourceFindings, sorted) {
				alreadyTracked = true
				break
			}
		}
		if !alreadyTracked && len(sorted) >= 2 {
			pm.Chains = append(pm.Chains, ChainCandidate{
				ID:             nextChainID(pm),
				Title:          "Colony Bar Consensus Chain (" + winID + ")",
				Rule:           "colony_consensus",
				TargetSeverity: "critical",
				RecommendedW2:  "M3_LOGIC_CHAIN",
				SourceFindings: sorted,
				Hypothesis:     winHyp,
				PriorityScore:  math.Min(0.99, round3(winScore)),
				Status:         "pending",
				CreatedUTC:     nowUTC,
			})
		}
	}

	slices := []SwarmTaskSlice{
		{Role: RoleScout, ModelTier: "routine", Directive: "Enumerate prerequisite endpoints, headers, and trust boundaries referenced by: " + winHyp},
		{Role: RoleForager, ModelTier: "routine", Directive: "Audit sibling routes and adjacent state transitions under the target resource scope."},
		{Role: RoleAlchemist, ModelTier: "flagship", Directive: "Execute Wave-2 multi-step chain verification linking accumulated low/medium signals."},
		{Role: RoleCritic, ModelTier: "flagship", Directive: "Verify response invariants to rule out reflection, mock data, or benign error envelopes."},
		{Role: RoleGuard, ModelTier: "routine", Directive: "Validate raw HTTP request/response proof via copatel_validate and run copatel_finish_check."},
	}
	if effectiveMode(pm) == ModeImprove {
		slices = []SwarmTaskSlice{
			{Role: RoleScout, ModelTier: "routine", Directive: "Map affected source files, call graphs, and hot paths for: " + winHyp},
			{Role: RoleForager, ModelTier: "routine", Directive: "Update sibling callers, CLI/MCP entrypoints, and *_test.go suites across affected packages."},
			{Role: RoleAlchemist, ModelTier: "flagship", Directive: "Implement the unified Wave-2 architectural upgrade resolving all linked bottlenecks atomically."},
			{Role: RoleCritic, ModelTier: "flagship", Directive: "Audit diff for YAGNI, lock safety, resource bounds, and backward compatibility."},
			{Role: RoleGuard, ModelTier: "routine", Directive: "Verify go test -race, benchmarks, golangci-lint (0 issues), and copatel_finish_check."},
		}
	}

	return &ConsensusDecision{
		WinningProposalID: winID,
		WinningAgentID:    winAgent,
		SharedHypothesis:  winHyp,
		PheromoneScore:    winScore,
		SourceFindings:    src,
		DecidedUTC:        nowUTC,
		RoleSlices:        slices,
	}
}

func filterExistingFindingIDs(pm *ProjectMemory, ids []string) []string {
	var out []string
	for _, raw := range ids {
		clean := strings.TrimSpace(raw)
		if clean == "" {
			continue
		}
		for _, f := range pm.Findings {
			if strings.EqualFold(f.ID, clean) && !slices.Contains(out, f.ID) {
				out = append(out, f.ID)
			}
		}
	}
	return out
}

func addRouteIfMissing(pm *ProjectMemory, route string) bool {
	if route == "" || len(pm.KnownRoutes) >= maxProjectRoutes || slices.Contains(pm.KnownRoutes, route) {
		return false
	}
	pm.KnownRoutes = append(pm.KnownRoutes, route)
	return true
}

// NormalizeRoute canonicalizes an HTTP route or file path using the same rules as ProjectMemory.KnownRoutes.
func NormalizeRoute(endpoint string) string {
	return normalizeEndpoint(endpoint, "")
}

func normalizeEndpoint(endpoint, targetURL string) string {
	raw := sanitizeSingleLine(endpoint, 512)
	if raw == "" {
		tRaw := sanitizeSingleLine(targetURL, 512)
		if tRaw != "" {
			if !strings.Contains(tRaw, "://") && !strings.ContainsAny(tRaw, " \t") {
				tRaw = "https://" + tRaw
			}
			if parsed, err := url.Parse(tRaw); err == nil && parsed.Path != "" && parsed.Path != "/" {
				raw = parsed.Path
			}
		}
	}
	if raw == "" {
		return ""
	}
	lowerRaw := strings.ToLower(raw)
	if strings.HasPrefix(lowerRaw, "http://") || strings.HasPrefix(lowerRaw, "https://") {
		if parsed, err := url.Parse(raw); err == nil {
			raw = parsed.Path
		}
		if raw == "" {
			return ""
		}
	} else {
		for strings.HasPrefix(raw, "./") {
			raw = strings.TrimPrefix(raw, "./")
		}
		if parsed, err := url.Parse(raw); err == nil && parsed.Path != "" {
			raw = parsed.Path
		} else if idx := strings.IndexAny(raw, "?#"); idx >= 0 {
			raw = raw[:idx]
		}
	}
	for strings.HasPrefix(raw, "./") {
		raw = strings.TrimPrefix(raw, "./")
	}
	for strings.HasPrefix(raw, "/./") {
		raw = "/" + strings.TrimPrefix(raw, "/./")
	}
	if raw == "" || raw == "." || raw == "/." {
		return ""
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	for len(raw) > 1 && strings.HasSuffix(raw, "/") {
		raw = strings.TrimSuffix(raw, "/")
	}
	return sanitizeSingleLine(raw, 256)
}

func resourcePrefix(endpoint string) string {
	segs := strings.Split(strings.Trim(endpoint, "/"), "/")
	if len(segs) == 0 || segs[0] == "" {
		return ""
	}
	if len(segs) >= 2 {
		return "/" + strings.Join(segs[:len(segs)-1], "/")
	}
	if isBackendSourceFile("/" + segs[0]) {
		return "/"
	}
	return "/" + segs[0]
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info", "informational":
		return "info"
	case "low":
		return "low"
	case "med", "medium", "moderate":
		return "medium"
	case "high":
		return "high"
	case "crit", "critical":
		return "critical"
	default:
		return ""
	}
}

func normalizeResolution(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "verified", "confirmed", "accepted":
		return "verified"
	default:
		return "ruled_out"
	}
}

func normalizeRole(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case RoleScout, "explorer", "recon":
		return RoleScout
	case RoleForager, "worker", "ant":
		return RoleForager
	case RoleAlchemist, "synthesizer", "architect", "chain":
		return RoleAlchemist
	case RoleCritic, "skeptic", "reviewer":
		return RoleCritic
	case RoleGuard, "validator", "verifier":
		return RoleGuard
	default:
		return ""
	}
}

func inferCategory(explicit, summary, endpoint, mode string) string {
	if clean := strings.ToLower(sanitizeSingleLine(explicit, 48)); clean != "" {
		return clean
	}
	joined := strings.ToLower(summary + " " + endpoint)
	if mode == ModeImprove {
		switch {
		case strings.Contains(joined, "perf") || strings.Contains(joined, "latency") || strings.Contains(joined, "alloc") || strings.Contains(joined, "bottleneck") || strings.Contains(joined, "amplification"):
			return "perf_bottleneck"
		case strings.Contains(joined, "race") || strings.Contains(joined, "deadlock") || strings.Contains(joined, "mutex") || strings.Contains(joined, "contention"):
			return "lock_contention"
		case strings.Contains(joined, "unbounded") || strings.Contains(joined, "evict") || strings.Contains(joined, "memory leak") || strings.Contains(joined, "oom") || strings.Contains(joined, "cap"):
			return "resource_bound"
		case strings.Contains(joined, "coupling") || strings.Contains(joined, "refactor") || strings.Contains(joined, "architect"):
			return "domain_coupling"
		case strings.Contains(joined, "reliab") || strings.Contains(joined, "retry") || strings.Contains(joined, "timeout") || strings.Contains(joined, "circuit") || strings.Contains(joined, "fallback"):
			return "reliability_gap"
		case strings.Contains(joined, "ergonom") || strings.Contains(joined, "cli") || strings.Contains(joined, "alias") || strings.Contains(joined, "ux") || strings.Contains(joined, "dx"):
			return "dx_friction"
		case strings.Contains(joined, "coverage") || strings.Contains(joined, "benchmark") || strings.Contains(joined, "test"):
			return "test_gap"
		}
		if isSourceCodePath(endpoint) {
			return "domain_coupling"
		}
	}
	switch {
	case strings.Contains(joined, "ssrf") || strings.Contains(joined, "fetch") || strings.Contains(joined, "metadata"):
		return "ssrf_primitive"
	case strings.Contains(joined, "webhook") || strings.Contains(joined, "callback"):
		return "webhook_callback"
	case strings.Contains(joined, "redirect"):
		return "open_redirect"
	case strings.Contains(joined, "idor") || strings.Contains(joined, "bola") || strings.Contains(joined, "tenant"):
		return "idor_read"
	case strings.Contains(joined, "cors"):
		return "cors_misconfig"
	case strings.Contains(joined, "token") || strings.Contains(joined, "jwt") || strings.Contains(joined, "cookie") || strings.Contains(joined, "secret"):
		return "token_leak"
	case strings.Contains(joined, "auth") || strings.Contains(joined, "role") || strings.Contains(joined, "permission") || strings.Contains(joined, "acl"):
		return "auth_weakness"
	case strings.Contains(joined, "config") || strings.Contains(joined, "debug") || strings.Contains(joined, "env") || strings.Contains(joined, "swagger") || strings.Contains(joined, "openapi"):
		return "config_exposure"
	case strings.Contains(joined, "update") || strings.Contains(joined, "delete") || strings.Contains(joined, "transfer") || strings.Contains(joined, "checkout"):
		return "state_mutation"
	default:
		return "route_disclosure"
	}
}

func effectiveMode(pm *ProjectMemory) string {
	if pm == nil {
		return ModeSecurity
	}
	if pm.TaskMode == ModeImprove {
		return ModeImprove
	}
	if pm.TaskMode == ModeSecurity {
		return ModeSecurity
	}
	for _, f := range pm.Findings {
		if isEngineeringCategory(f.Category) || isBackendSourceFile(f.Endpoint) {
			return ModeImprove
		}
	}
	return ModeSecurity
}

func isEngineeringCategory(cat string) bool {
	switch cat {
	case "perf_bottleneck", "io_amplification", "concurrency_hazard", "lock_contention", "resource_bound", "domain_coupling", "reliability_gap", "arch_coupling", "dx_friction", "test_gap":
		return true
	default:
		return false
	}
}

func isBackendSourceFile(ep string) bool {
	lower := strings.ToLower(strings.TrimSpace(ep))
	for _, ext := range []string{".go", ".py", ".ts", ".tsx", ".rs", ".java", ".c", ".cpp", ".rb"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	for _, pref := range []string{"/cmd/", "/pkg/", "/src/"} {
		if strings.HasPrefix(lower, pref) {
			return true
		}
	}
	return false
}

func isSourceCodePath(ep string) bool {
	if isBackendSourceFile(ep) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(ep))
	for _, ext := range []string{".js", ".jsx"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return strings.HasPrefix(lower, "/internal/")
}

func deriveTestSiblingPath(trimmed, lastSeg string) string {
	lower := strings.ToLower(lastSeg)
	switch {
	case strings.HasSuffix(lower, "_test.go") || strings.HasPrefix(lower, "test_") || strings.Contains(lower, ".test."):
		return ""
	case strings.HasSuffix(lower, ".go"):
		return trimmed[:len(trimmed)-3] + "_test.go"
	case strings.HasSuffix(lower, ".py"):
		dir := trimmed[:len(trimmed)-len(lastSeg)]
		return dir + "test_" + lastSeg
	case strings.HasSuffix(lower, ".ts"):
		return trimmed[:len(trimmed)-3] + ".test.ts"
	default:
		return ""
	}
}

func normalizeLayer(explicit, endpoint, category string) string {
	norm := strings.ToUpper(strings.TrimSpace(explicit))
	switch norm {
	case planner.LayerWeb, planner.LayerBackend, planner.LayerInfra, planner.LayerSupplyAccess:
		return norm
	}
	lower := strings.ToLower(endpoint + " " + category)
	switch {
	case strings.Contains(lower, "token_leak") || strings.Contains(lower, "oauth") || strings.Contains(lower, "iam") || strings.Contains(lower, "vault"):
		return planner.LayerSupplyAccess
	case strings.Contains(lower, "ssrf") || strings.Contains(lower, "infra") || strings.Contains(lower, "internal"):
		return planner.LayerInfra
	case strings.Contains(lower, "/api") || strings.Contains(lower, "graphql") || strings.Contains(lower, "idor"):
		return planner.LayerBackend
	default:
		return planner.LayerWeb
	}
}

func cloneProjectMemory(pm *ProjectMemory) ProjectMemory {
	out := *pm
	out.KnownRoutes = slices.Clone(pm.KnownRoutes)
	out.Findings = slices.Clone(pm.Findings)
	out.OpenLeads = slices.Clone(pm.OpenLeads)
	out.Chains = make([]ChainCandidate, len(pm.Chains))
	for i, c := range pm.Chains {
		c.SourceFindings = slices.Clone(c.SourceFindings)
		out.Chains[i] = c
	}
	out.Brainstorms = make([]BarSession, len(pm.Brainstorms))
	for i := range pm.Brainstorms {
		out.Brainstorms[i] = cloneBarSession(&pm.Brainstorms[i])
	}
	if pm.Telemetry != nil {
		telCopy := *pm.Telemetry
		if pm.Telemetry.ProofRejectReasons != nil {
			telCopy.ProofRejectReasons = make(map[string]int, len(pm.Telemetry.ProofRejectReasons))
			for k, v := range pm.Telemetry.ProofRejectReasons {
				telCopy.ProofRejectReasons[k] = v
			}
		}
		out.Telemetry = &telCopy
	}
	return out
}

func cloneBarSession(b *BarSession) BarSession {
	out := *b
	out.Seats = slices.Clone(b.Seats)
	out.Proposals = make([]BarProposal, len(b.Proposals))
	for i, p := range b.Proposals {
		p.FindingIDs = slices.Clone(p.FindingIDs)
		p.Votes = slices.Clone(p.Votes)
		out.Proposals[i] = p
	}
	if b.Consensus != nil {
		con := *b.Consensus
		con.SourceFindings = slices.Clone(b.Consensus.SourceFindings)
		con.RoleSlices = slices.Clone(b.Consensus.RoleSlices)
		out.Consensus = &con
	}
	return out
}

func fallbackStr(val, def string) string {
	if strings.TrimSpace(val) != "" {
		return val
	}
	return def
}

func round3(v float64) float64 {
	return math.Round(v*1000.0) / 1000.0
}

func sanitizeSingleLine(s string, maxBytes int) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return truncateUTF8(strings.Join(strings.Fields(clean), " "), maxBytes)
}

func sanitizeMarkdownInline(s string, maxBytes int) string {
	return strings.ReplaceAll(sanitizeSingleLine(s, maxBytes), "`", "'")
}

func truncateUTF8(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxBytes {
		return strings.Clone(trimmed)
	}
	for maxBytes > 0 && !utf8.RuneStart(trimmed[maxBytes]) {
		maxBytes--
	}
	return strings.Clone(strings.TrimSpace(trimmed[:maxBytes]))
}

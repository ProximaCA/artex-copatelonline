package hive

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/graph"
)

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
	ID             string             `json:"id"`
	BarID          string             `json:"bar_id,omitempty"`
	LastProposalID string             `json:"last_proposal_id,omitempty"`
	Topic          string             `json:"topic"`
	SharedTask     bool               `json:"shared_task"`
	Participants   int                `json:"participants"`
	Round          int                `json:"round"`
	CurrentSeat    int                `json:"current_seat"`
	Status         string             `json:"status"` // open | converged
	Seats          []RoleAssignment   `json:"seats,omitempty"`
	Proposals      []BarProposal      `json:"proposals"`
	Consensus      *ConsensusDecision `json:"consensus,omitempty"`
	CreatedUTC     string             `json:"created_utc"`
	UpdatedUTC     string             `json:"updated_utc"`
}

// EnvProfile caches observed target environment traits so resumed agents skip cold reconnaissance.
type EnvProfile struct {
	WAFDetected   string   `json:"waf_detected,omitempty"`
	RateLimitHint string   `json:"rate_limit_hint,omitempty"`
	AuthScheme    string   `json:"auth_scheme,omitempty"`
	Principals    []string `json:"principals,omitempty"`
	StackHints    []string `json:"stack_hints,omitempty"`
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
	ProjectSlug           string             `json:"project_slug"`
	TargetURL             string             `json:"target_url"`
	TaskMode              string             `json:"task_mode,omitempty"`
	ProjectDir            string             `json:"-"`
	CreatedUTC            string             `json:"created_utc"`
	UpdatedUTC            string             `json:"updated_utc"`
	KnownRoutes           []string           `json:"known_routes,omitempty"`
	Findings              []FindingSignal    `json:"findings,omitempty"`
	OpenLeads             []OpenLead         `json:"open_leads,omitempty"`
	Chains                []ChainCandidate   `json:"chain_candidates,omitempty"`
	Brainstorms           []BarSession       `json:"brainstorms,omitempty"`
	Telemetry             *HarnessTelemetry  `json:"telemetry,omitempty"`
	EnvProfile            *EnvProfile        `json:"env_profile,omitempty"`
	DeadEnds              []DeadEndProbe     `json:"dead_ends,omitempty"`
	GraphEdgeCalibrations map[string]float64 `json:"graph_edge_calibrations,omitempty"`
	Stats                 ProjectStats       `json:"stats"`
}

// RecordInput carries a new finding, discovered route, or lead/chain status resolution into project memory.
type RecordInput struct {
	Project    string      `json:"project"`
	TargetURL  string      `json:"target_url"`
	TaskMode   string      `json:"task_mode,omitempty"`
	SessionID  string      `json:"session_id,omitempty"`
	Endpoint   string      `json:"endpoint"`
	Method     string      `json:"method,omitempty"`
	StatusCode int         `json:"status_code,omitempty"`
	DeadEnd    bool        `json:"dead_end,omitempty"`
	EnvProfile *EnvProfile `json:"env_profile,omitempty"`
	Severity   string      `json:"severity"`
	Category   string      `json:"category"`
	Layer      string      `json:"layer"`
	Summary    string      `json:"summary"`
	AgentID    string      `json:"agent_id"`
	Verified   bool        `json:"verified"`
	ResolveID  string      `json:"resolve_id"`
	Resolution string      `json:"resolution"` // verified | ruled_out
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
	isDeadEnd := in.DeadEnd ||
		strings.EqualFold(strings.TrimSpace(in.Category), "dead_end") ||
		strings.EqualFold(strings.TrimSpace(in.Resolution), "ruled_out")

	if resID := strings.TrimSpace(in.ResolveID); resID != "" {
		status := normalizeResolution(in.Resolution)
		if matched, changed := resolveItemWithChange(pm, resID, status); matched {
			res.ResolvedItemID = resID
			res.ResolutionChanged = changed
			dirty = true
			if status == "ruled_out" && strings.HasPrefix(strings.ToUpper(resID), "LEAD-") {
				for _, l := range pm.OpenLeads {
					if strings.EqualFold(l.ID, resID) && l.SuggestedPath != "" {
						recordProjectDeadEnd(pm, DeadEndProbe{Endpoint: l.SuggestedPath, Method: in.Method, Reason: fallbackStr(sanitizeSingleLine(in.Summary, 240), "lead_ruled_out"), StatusCode: in.StatusCode, ProbedAt: nowUTC})
						break
					}
				}
			}
		}
	}
	if cleanEndpoint != "" && !isDeadEnd && !strings.ContainsAny(cleanEndpoint, " \t*{}") {
		if pm.TaskMode == "" && isBackendSourceFile(cleanEndpoint) {
			pm.TaskMode = ModeImprove
			dirty = true
		}
		if addRouteIfMissing(pm, cleanEndpoint) {
			dirty = true
		}
		if n := markMatchingLeadsVisited(pm, cleanEndpoint); n > 0 {
			ensureTelemetry(pm).LeadsVerified += n
			dirty = true
		}
	}
	if in.EnvProfile != nil && mergeEnvProfile(pm, in.EnvProfile) {
		dirty = true
	}
	if isDeadEnd && cleanEndpoint != "" {
		if recordProjectDeadEnd(pm, DeadEndProbe{Endpoint: cleanEndpoint, Method: in.Method, Reason: fallbackStr(sanitizeSingleLine(in.Summary, 240), "dead_end"), StatusCode: in.StatusCode, ProbedAt: nowUTC}) {
			dirty = true
		}
	}

	cleanSummary := sanitizeSingleLine(in.Summary, maxTextBytes)
	cleanSev := normalizeSeverity(in.Severity)
	hasExplicitFinding := !isDeadEnd && (cleanSev != "" || strings.TrimSpace(in.Category) != "")
	shouldRecordFinding := hasExplicitFinding || (cleanSummary != "" && strings.TrimSpace(in.ResolveID) == "" && !isDeadEnd)
	if shouldRecordFinding {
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
				res.NewChains = append(res.NewChains, s.syncProjectHypergraphLocked(pm, nowUTC)...)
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

			if cleanEndpoint != "" && cleanSev != "info" && !isDeadEnd {
				res.NewLeads = append(res.NewLeads, deriveSiblingLeads(pm, cleanEndpoint, sig.ID, nowUTC)...)
			}
			res.NewChains = append(res.NewChains, s.syncProjectHypergraphLocked(pm, nowUTC)...)
		}
	} else if cleanEndpoint != "" && dirty && !isDeadEnd && strings.TrimSpace(in.ResolveID) == "" {
		res.NewLeads = append(res.NewLeads, deriveSiblingLeads(pm, cleanEndpoint, "", nowUTC)...)
	}

	if dirty {
		if len(res.NewChains) == 0 && (len(pm.Findings) > 0 || len(pm.OpenLeads) > 0 || res.ResolvedItemID != "") {
			s.syncProjectHypergraphLocked(pm, nowUTC)
		}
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

// MarkEndpointVerified upgrades matching findings on an active project's endpoint to Verified=true after copatel_validate accepts HTTP proof.
func (s *Store) MarkEndpointVerified(targetURL string) error {
	return s.MarkEndpointVerifiedForProject(targetURL, "")
}

// MarkEndpointVerifiedForProject upgrades matching findings and increments telemetry on explicitProject (if initialized) plus any host-matched projects.
func (s *Store) MarkEndpointVerifiedForProject(targetURL, explicitProject string) error {
	if s == nil || (strings.TrimSpace(targetURL) == "" && strings.TrimSpace(explicitProject) == "") {
		return nil
	}
	ep := normalizeEndpoint("", targetURL)

	s.mu.Lock()
	defer s.mu.Unlock()

	matched := s.loadMatchingProjectsForVerdictLocked(targetURL, explicitProject)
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
		if ep != "" {
			if n := markMatchingLeadsVisited(pm, ep); n > 0 {
				tel.LeadsVerified += n
				upgradedFinding = true
			}
		}
		if upgradedFinding {
			s.syncProjectHypergraphLocked(pm, nowUTC)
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
	if err := s.persistWithMaskLocked(pm, persistMem); err != nil {
		*pm = backup
		s.lastPersistErr = err
	}
}

// RecordProofVerdict records HTTP proof acceptance or rejection telemetry and upgrades matching verified endpoints.
func (s *Store) RecordProofVerdict(targetURL string, accepted bool, reason string) error {
	return s.RecordProofVerdictForProject(targetURL, "", accepted, reason)
}

// RecordProofVerdictForProject records proof verdict telemetry for explicitProject (if initialized) plus any host-matched projects without double-counting.
func (s *Store) RecordProofVerdictForProject(targetURL, explicitProject string, accepted bool, reason string) error {
	if s == nil || (strings.TrimSpace(targetURL) == "" && strings.TrimSpace(explicitProject) == "") {
		return nil
	}
	if accepted {
		return s.MarkEndpointVerifiedForProject(targetURL, explicitProject)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	matched := s.loadMatchingProjectsForVerdictLocked(targetURL, explicitProject)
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
		if err := s.persistWithMaskLocked(pm, persistMem); err != nil {
			*pm = backup
			s.lastPersistErr = err
			persistErrs = append(persistErrs, err)
		}
	}
	return errors.Join(persistErrs...)
}

func (s *Store) loadMatchingProjectsForVerdictLocked(targetURL, explicitProject string) []*ProjectMemory {
	var matched []*ProjectMemory
	seen := make(map[string]struct{})
	if strings.TrimSpace(targetURL) != "" {
		for _, pm := range s.loadMatchingHostProjectsLocked(targetURL) {
			if pm != nil {
				matched = append(matched, pm)
				seen[pm.ProjectSlug] = struct{}{}
			}
		}
	}
	if ep := strings.TrimSpace(explicitProject); ep != "" {
		if pm, err := s.loadExistingLocked("", ep); err == nil && pm != nil {
			if _, ok := seen[pm.ProjectSlug]; !ok {
				matched = append(matched, pm)
			}
		}
	}
	return matched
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

// ProjectGraph returns a strictly read-only causal kill-chain Hypergraph snapshot and summary for projectSlug without disk side effects.
func (s *Store) ProjectGraph(projectSlug string) (graph.Snapshot, graph.Summary, error) {
	if s == nil {
		return graph.Snapshot{}, graph.Summary{}, errors.New("hive store is not configured")
	}
	slug, err := resolveProofProjectSlug(projectSlug)
	if err != nil {
		return graph.Snapshot{}, graph.Summary{}, err
	}

	s.mu.Lock()
	if cached := s.graphs[slug]; cached != nil {
		cached.Propagate()
		cached.ComputeLayout()
		snap, sum := cached.ExportSnapshot(), cached.Summary()
		s.mu.Unlock()
		return snap, sum, nil
	}
	var pmCopy *ProjectMemory
	if pm, ok := s.projects[slug]; ok && pm != nil {
		cp := cloneProjectMemory(pm)
		pmCopy = &cp
	}
	projDir, dirErr := s.proofProjectDirLocked(slug)
	s.mu.Unlock()

	if dirErr != nil {
		return graph.Snapshot{}, graph.Summary{}, dirErr
	}
	if projDir != "" {
		g, found, gErr := loadGraphFileReadOnly(filepath.Join(projDir, "graph.json"), slug)
		if gErr != nil {
			return graph.Snapshot{}, graph.Summary{}, gErr
		}
		if found {
			g.Propagate()
			g.ComputeLayout()
			return g.ExportSnapshot(), g.Summary(), nil
		}
		if pmCopy == nil {
			memPath := filepath.Join(projDir, "memory.json")
			if fi, sErr := os.Lstat(memPath); sErr == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular() {
				if raw, rErr := os.ReadFile(memPath); rErr == nil {
					var loaded ProjectMemory
					if json.Unmarshal(raw, &loaded) == nil {
						loaded.ProjectSlug = slug
						pmCopy = &loaded
					}
				}
			}
		}
	}
	if pmCopy == nil {
		return graph.Snapshot{}, graph.Summary{}, ErrProjectNotFound
	}
	g := buildProjectHypergraph(pmCopy)
	g.Propagate()
	g.ComputeLayout()
	return g.ExportSnapshot(), g.Summary(), nil
}

// ApplyProjectGraphPolicy applies a policy mutator to an existing project's Hypergraph under lock and persists graph.json when applied > 0.
func (s *Store) ApplyProjectGraphPolicy(projectSlug string, fn func(*graph.Hypergraph) int) (int, error) {
	if s == nil {
		return 0, errors.New("hive store is not configured")
	}
	if fn == nil {
		return 0, errors.New("graph policy callback is required")
	}
	slug, err := resolveProofProjectSlug(projectSlug)
	if err != nil {
		return 0, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	projDir, dirErr := s.proofProjectDirLocked(slug)
	if dirErr != nil {
		return 0, dirErr
	}
	g := s.graphs[slug]
	wasCached := g != nil
	if g == nil {
		if projDir != "" {
			loaded, found, gErr := loadGraphFileReadOnly(filepath.Join(projDir, "graph.json"), slug)
			if gErr != nil {
				return 0, gErr
			}
			if found {
				g = loaded
			}
		}
		if g == nil {
			pm, pmErr := s.loadExistingLocked("", slug)
			if pmErr != nil {
				return 0, pmErr
			}
			g = buildProjectHypergraph(pm)
		}
	}

	prevSnap := g.ExportSnapshot()
	applied := fn(g)
	if applied <= 0 {
		return 0, nil
	}
	g.Propagate()
	g.ComputeLayout()
	nextSnap := g.ExportSnapshot()
	if projDir != "" {
		if info, statErr := os.Stat(projDir); statErr == nil && info.IsDir() {
			raw, mErr := json.MarshalIndent(nextSnap, "", "  ")
			if mErr != nil {
				if wasCached {
					_ = g.RestoreSnapshot(prevSnap)
				}
				s.lastPersistErr = mErr
				return 0, safeStorageErr(errors.New("graph storage error"), "marshal", slug+"/graph.json", mErr)
			}
			if wErr := writeFileAtomic(filepath.Join(projDir, "graph.json"), append(raw, '\n')); wErr != nil {
				if wasCached {
					_ = g.RestoreSnapshot(prevSnap)
				}
				s.lastPersistErr = wErr
				return 0, safeStorageErr(errors.New("graph storage error"), "write", slug+"/graph.json", wErr)
			}
		}
	}
	s.cacheGraphLocked(slug, g)
	s.recordGraphEdgeCalibrationsLocked(slug, extractEdgeWeightDeltas(prevSnap, nextSnap))
	return applied, nil
}

func (s *Store) syncProjectHypergraphLocked(pm *ProjectMemory, nowUTC string) []ChainCandidate {
	prevGraph := s.graphs[pm.ProjectSlug]
	if prevGraph == nil && s.baseDir != "" && pm.ProjectSlug != "" {
		if loaded, found, err := loadGraphFileReadOnly(filepath.Join(s.baseDir, pm.ProjectSlug, "graph.json"), pm.ProjectSlug); err == nil && found {
			prevGraph = loaded
		}
	}
	g := buildProjectHypergraph(pm)
	preservePrevGraphWeights(g, prevGraph, pm.GraphEdgeCalibrations)
	g.Propagate()
	g.ComputeLayout()
	added := projectHypergraphChains(pm, g, nowUTC)
	s.cacheGraphLocked(pm.ProjectSlug, g)
	return added
}

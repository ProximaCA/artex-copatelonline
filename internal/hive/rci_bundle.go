package hive

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive/lessons"
	"github.com/ProximaCA/artex-copatelonline/internal/hive/rpg"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
)

const (
	maxGlobalLessons     = lessons.MaxGlobalLessons
	globalLessonsDirName = "_global"
	maxLessonTextBytes   = lessons.MaxLessonTextBytes
)

// ChainVerifiedXP is the XP bonus awarded when a multi-hop vulnerability chain is verified.
const ChainVerifiedXP = rpg.ChainVerifiedXP

// ErrLessonStorage indicates a server-side global lessons storage read, parse, or persistence failure.
var ErrLessonStorage = lessons.ErrLessonStorage

// ErrProfileStorage indicates a server-side gamification and fleet telemetry storage failure.
var ErrProfileStorage = rpg.ErrProfileStorage

// AgentLesson stores a deduplicated, privacy-scrubbed cheat-sheet hint shared across all newly spawned agents.
type AgentLesson = lessons.AgentLesson

// LessonInput carries a new or recurring agent cheat-sheet lesson to record globally across projects.
type LessonInput = lessons.LessonInput

// AvatarSpec holds deterministic procedural pixel-art avatar attributes for an agent or operator.
type AvatarSpec = rpg.AvatarSpec

// Achievement represents one milestone node in the operator's RPG achievement skill-tree branch.
type Achievement = rpg.Achievement

// AgentProfile tracks RPG progression, live status, and business telemetry for a single swarm agent.
type AgentProfile = rpg.AgentProfile

// OperatorProfile aggregates the fleet-wide RPG character ("home operator"), achievement branch, and business KPIs.
type OperatorProfile = rpg.OperatorProfile

// AgentActivityInput reports an incremental execution event for an agent to update RPG XP and business analytics.
type AgentActivityInput = rpg.ActivityInput

// ProfileQueryResult wraps the operator sheet, optional agent profile, and sorted leaderboard for MCP/UI consumers.
type ProfileQueryResult = rpg.ProfileQueryResult

// ProjectOverviewSummary provides lightweight project metadata for the Swarm HQ command center selector.
type ProjectOverviewSummary struct {
	ProjectSlug string       `json:"project_slug"`
	TargetURL   string       `json:"target_url,omitempty"`
	TaskMode    string       `json:"task_mode,omitempty"`
	Project     ProjectStats `json:"project_stats"`
	Board       BoardStats   `json:"board_stats"`
	UpdatedUTC  string       `json:"updated_utc,omitempty"`
}

// SwarmOverview combines Operator RPG state, agent leaderboard, active project 3-column Kanban board, and global cheat-sheets.
type SwarmOverview struct {
	Operator         OperatorProfile          `json:"operator"`
	Agents           []AgentProfile           `json:"agents"`
	Projects         []ProjectOverviewSummary `json:"projects"`
	ActiveProject    string                   `json:"active_project,omitempty"`
	ActiveBoard      SwarmBoard               `json:"active_board"`
	GlobalCheatsheet []string                 `json:"global_cheatsheet"`
	GeneratedUTC     string                   `json:"generated_utc"`
}

// BuildProceduralAvatar generates a deterministic pixel-art avatar specification for an agent or operator.
func BuildProceduralAvatar(identity, role string, level int) AvatarSpec {
	return rpg.BuildProceduralAvatar(identity, role, level)
}

// SanitizeAgentID normalizes an untrusted caller-supplied agent identifier for storage and lookups.
func SanitizeAgentID(raw string) string {
	return lessons.SanitizeIdentifier(raw, 64)
}

// FindingXP returns the XP delta awarded for recording a finding of the given severity.
func FindingXP(severity string) int {
	return rpg.FindingXP(severity)
}

// RecordLesson stores or increments a privacy-scrubbed global agent cheat-sheet lesson in RAM and <projects_dir>/_global/.
func (s *Store) RecordLesson(in LessonInput) (AgentLesson, error) {
	if s == nil {
		return AgentLesson{}, errors.New("hive store is not configured")
	}
	saved, total, err := s.lessonsMgr.Record(in)
	if err != nil {
		s.mu.Lock()
		s.lastPersistErr = err
		s.mu.Unlock()
		return AgentLesson{}, err
	}
	if total >= 3 && s.fleetMgr != nil {
		s.fleetMgr.MarkAchievementUnlocked("wisdom_keeper", saved.UpdatedUTC)
	}
	return saved, nil
}

// RecordAutoLesson automatically records a sanitized cheat-sheet hint when an agent trips a recoverable tool or network error.
func (s *Store) RecordAutoLesson(tool, errCode, message, hint string) {
	if s == nil || s.lessonsMgr == nil {
		return
	}
	total, err := s.lessonsMgr.RecordAuto(tool, errCode, message, hint)
	if err == nil && total >= 3 && s.fleetMgr != nil {
		s.fleetMgr.MarkAchievementUnlocked("wisdom_keeper", time.Now().UTC().Format(time.RFC3339))
	}
}

// ListLessons returns a read-only, priority-sorted snapshot of global agent lessons without creating files or directories.
func (s *Store) ListLessons() ([]AgentLesson, error) {
	if s == nil || s.lessonsMgr == nil {
		return []AgentLesson{}, nil
	}
	return s.lessonsMgr.List()
}

// TopCheatsheetLines returns up to limit concise, one-line cheat-sheet hints for newly spawned agents (strictly read-only).
func (s *Store) TopCheatsheetLines(limit int) []string {
	if s == nil || s.lessonsMgr == nil || limit <= 0 {
		return []string{}
	}
	return s.lessonsMgr.TopCheatsheetLines(limit)
}

// RecordAgentActivity updates per-agent RPG stats, XP, levels, and operator achievements via the coalesced fleet manager.
func (s *Store) RecordAgentActivity(in AgentActivityInput) error {
	if s == nil || s.fleetMgr == nil {
		return errors.New("hive store is not configured")
	}
	err := s.fleetMgr.RecordActivity(in, s.lessonsMgr.Count())
	if err != nil {
		s.mu.Lock()
		s.lastPersistErr = err
		s.mu.Unlock()
	}
	return err
}

// FlushFleet flushes any pending coalesced agent profile updates to disk.
func (s *Store) FlushFleet() {
	if s != nil && s.fleetMgr != nil {
		s.fleetMgr.Flush()
	}
}

// AgentProfileQuery returns the operator RPG profile, optional individual agent sheet, and sorted leaderboard (read-only).
func (s *Store) AgentProfileQuery(agentID string) (ProfileQueryResult, error) {
	if s == nil || s.fleetMgr == nil {
		return ProfileQueryResult{}, errors.New("hive store is not configured")
	}
	return s.fleetMgr.Query(agentID, s.lessonsMgr.Count(), time.Now().UTC())
}

// SwarmOverview builds a strictly read-only snapshot of operator RPG state, agent leaderboard, project list, active Kanban board, and cheat-sheet.
func (s *Store) SwarmOverview(requestedProject string) (SwarmOverview, error) {
	if s == nil || s.fleetMgr == nil {
		return SwarmOverview{}, errors.New("hive store is not configured")
	}
	now := time.Now().UTC()
	lessonItems, _ := s.lessonsMgr.List()
	op, agents, err := s.fleetMgr.SnapshotOverview(len(lessonItems), now)
	if err != nil {
		return SwarmOverview{}, err
	}

	s.mu.Lock()
	projects := s.discoverProjectsReadOnlyLocked()
	s.mu.Unlock()

	activeSlug := ""
	if cleanReq := strings.TrimSpace(requestedProject); cleanReq != "" {
		activeSlug = SlugifyTarget("", cleanReq)
		for _, p := range projects {
			if strings.EqualFold(p.ProjectSlug, cleanReq) {
				activeSlug = p.ProjectSlug
				break
			}
		}
	} else if len(projects) > 0 {
		activeSlug = projects[0].ProjectSlug
	}

	var activeBoard SwarmBoard
	if activeSlug != "" {
		b, bErr := s.loadBoardSnapshotReadOnly(activeSlug)
		if bErr != nil {
			return SwarmOverview{}, bErr
		}
		if b != nil {
			activeBoard = *b
		} else {
			activeBoard = emptySwarmBoard(activeSlug, "")
		}
	} else {
		activeBoard = emptySwarmBoard("swarm-hq", "")
	}

	cheatsheet := make([]string, 0, min(6, len(lessonItems)))
	for i, l := range lessonItems {
		if i >= 6 {
			break
		}
		cheatsheet = append(cheatsheet, fmt.Sprintf("[%s · %dx] %s", firstNonEmptyString(l.ErrorCode, l.Scope), l.Hits, sanitizeLessonText(l.CorrectUsage, maxLessonTextBytes)))
	}

	return SwarmOverview{
		Operator:         op,
		Agents:           agents,
		Projects:         projects,
		ActiveProject:    activeSlug,
		ActiveBoard:      activeBoard,
		GlobalCheatsheet: cheatsheet,
		GeneratedUTC:     now.Format(time.RFC3339),
	}, nil
}

func (s *Store) discoverProjectsReadOnlyLocked() []ProjectOverviewSummary {
	slugSet := make(map[string]struct{})
	for slug := range s.projects {
		slugSet[slug] = struct{}{}
	}
	for _, slug := range s.boardSlugsReadOnly() {
		slugSet[slug] = struct{}{}
	}
	if s.baseDir != "" {
		if entries, err := os.ReadDir(s.baseDir); err == nil {
			for _, entry := range entries {
				if !entry.IsDir() || entry.Name() == globalLessonsDirName {
					continue
				}
				slugSet[entry.Name()] = struct{}{}
			}
		}
	}

	out := make([]ProjectOverviewSummary, 0, len(slugSet))
	for slug := range slugSet {
		summary := ProjectOverviewSummary{ProjectSlug: slug}
		if pm, err := s.loadExistingLocked("", slug); err == nil && pm != nil {
			summary.TargetURL = sanitizeBoardTargetURL(pm.TargetURL)
			summary.TaskMode = pm.TaskMode
			summary.Project = pm.Stats
			summary.UpdatedUTC = pm.UpdatedUTC
		}
		if b, err := s.loadBoardSnapshotReadOnly(slug); err == nil && b != nil {
			summary.Board = b.Stats
			if summary.TargetURL == "" {
				summary.TargetURL = b.TargetURL
			}
			if b.UpdatedUTC > summary.UpdatedUTC {
				summary.UpdatedUTC = b.UpdatedUTC
			}
		}
		out = append(out, summary)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].UpdatedUTC != out[j].UpdatedUTC {
			return out[i].UpdatedUTC > out[j].UpdatedUTC
		}
		return out[i].ProjectSlug < out[j].ProjectSlug
	})
	return out
}

// ExportRCIBundle builds a privacy-scrubbed, consent-gated upstream RCI² upgrade proposal from existing project memory without mutating state.
func (s *Store) ExportRCIBundle(targetURL, explicitProject string) (RCIBundle, error) {
	pm, err := s.LoadExisting(targetURL, explicitProject)
	if err != nil {
		return RCIBundle{}, err
	}
	bundle := FormatRCIBundle(pm)
	if bundle.Eligible {
		if items, lErr := s.ListLessons(); lErr == nil {
			var recurring []AgentLesson
			for _, l := range items {
				if l.Hits >= 2 && len(recurring) < 4 {
					recurring = append(recurring, l)
				}
			}
			if len(recurring) > 0 {
				var extra strings.Builder
				extra.WriteString("\n### Recurring Agent Friction (Global Cheat-Sheet)\n")
				for _, l := range recurring {
					label := fallbackStr(sanitizeLessonIdentifier(l.Tool, 48), sanitizeLessonIdentifier(l.Scope, 48))
					if label == "" {
						label = "tool_call"
					}
					fmt.Fprintf(&extra, "- `%s` (%s, hits=%d): %s\n",
						sanitizeMarkdownCode(sanitizeLessonIdentifier(l.ID, 16), 16),
						sanitizeMarkdownInline(label, 48),
						l.Hits,
						sanitizeMarkdownInline(redactSensitiveText(l.CorrectUsage, 200), 200))
				}
				bundle.MarkdownBody += extra.String()
			}
		}
	}
	return bundle, nil
}

// FormatRCIBundle evaluates materiality and formats a privacy-scrubbed upstream RCI² proposal from pm.
func FormatRCIBundle(pm ProjectMemory) RCIBundle {
	gates := []string{
		"test -z \"$(gofmt -l .)\"",
		"go vet ./...",
		"golangci-lint run (0 issues)",
		"deslop-please --lang go (0 issues)",
		"go test -race -count=2 ./...",
		"copatel arena --compare --seed 42",
		"copatel verify-bundle",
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
		headline = lessons.TruncateWordSafe(redactSensitiveText(latestCon.SharedHypothesis, 220), 110)
	} else if len(engChains) > 0 {
		headline = lessons.TruncateWordSafe(redactSensitiveText(engChains[0].Title, 220), 110)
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
			epLabel = sanitizeMarkdownCode(cleanEP, 128)
		}
		_, _ = fmt.Fprintf(&md, "- **%s** [`%s` · `%s`] `%s` — %s\n",
			sanitizeMarkdownInline(f.ID, 16),
			strings.ToUpper(sanitizeMarkdownCode(f.Severity, 16)),
			sanitizeMarkdownCode(f.Category, 48),
			epLabel,
			sanitizeMarkdownInline(redactSensitiveText(f.Summary, 240), 240),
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
				sanitizeMarkdownCode(c.Rule, 48),
				c.PriorityScore,
				sanitizeMarkdownInline(redactSensitiveText(c.Hypothesis, 280), 280),
			)
		}
	}
	if latestCon != nil {
		_, _ = fmt.Fprintf(&md, "\n## Colony Consensus (`pheromone=%.3f`)\n- %s\n",
			latestCon.PheromoneScore,
			sanitizeMarkdownInline(redactSensitiveText(latestCon.SharedHypothesis, 320), 320),
		)
	}
	md.WriteString("\n## Mandatory CI & Zero-Bloat Gates\n")
	for _, g := range gates {
		_, _ = fmt.Fprintf(&md, "- [ ] `%s`\n", g)
	}
	bundle.MarkdownBody = md.String()
	return bundle
}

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

func sanitizeRCIEndpoint(raw string) (string, bool) { return lessons.SanitizeRCIEndpoint(raw) }
func redactSensitiveText(s string, maxBytes int) string {
	return lessons.RedactSensitiveText(s, maxBytes)
}
func sanitizeLessonIdentifier(raw string, maxBytes int) string {
	return lessons.SanitizeIdentifier(raw, maxBytes)
}
func sanitizeLessonText(raw string, maxBytes int) string { return lessons.SanitizeText(raw, maxBytes) }
func sanitizeBoardText(raw string, maxBytes int) string {
	return lessons.SanitizeBoardText(raw, maxBytes)
}
func safeStorageErr(sentinel error, op, logicalPath string, err error) error {
	return lessons.SafeStorageErr(sentinel, op, logicalPath, err)
}
func sanitizeSingleLine(s string, maxBytes int) string {
	return lessons.SanitizeSingleLine(s, maxBytes)
}
func sanitizeMarkdownCode(s string, maxBytes int) string {
	return lessons.SanitizeMarkdownCode(s, maxBytes)
}
func sanitizeMarkdownInline(s string, maxBytes int) string {
	return lessons.SanitizeMarkdownInline(s, maxBytes)
}
func truncateUTF8(s string, maxBytes int) string { return lessons.TruncateUTF8(s, maxBytes) }

func firstNonEmptyString(vals ...string) string { return rpg.FirstNonEmpty(vals...) }
func xpForCompletedTask(priority string) int    { return rpg.XPForCompletedTask(priority) }

var (
	xpTaskClaimed   = rpg.ClaimXP()
	xpSwarmHandoff  = rpg.HandoffXP()
	xpChainVerified = rpg.ChainVerifiedXP
)

func addRouteIfMissing(pm *ProjectMemory, route string) bool {
	if route == "" || len(pm.KnownRoutes) >= maxProjectRoutes || slices.Contains(pm.KnownRoutes, route) {
		return false
	}
	pm.KnownRoutes = append(pm.KnownRoutes, route)
	return true
}

// NormalizeRoute canonicalizes an HTTP route or file path using the same rules as ProjectMemory.KnownRoutes.
func NormalizeRoute(endpoint string) string {
	return lessons.NormalizeEndpoint(endpoint, "")
}

func normalizeEndpoint(endpoint, targetURL string) string {
	return lessons.NormalizeEndpoint(endpoint, targetURL)
}

func resourcePrefix(endpoint string) string { return lessons.ResourcePrefix(endpoint) }
func normalizeSeverity(s string) string     { return lessons.NormalizeSeverity(s) }
func normalizeResolution(s string) string   { return lessons.NormalizeResolution(s) }
func inferCategory(explicit, summary, endpoint, mode string) string {
	return lessons.InferCategory(explicit, summary, endpoint, mode)
}
func isEngineeringCategory(cat string) bool { return lessons.IsEngineeringCategory(cat) }
func isBackendSourceFile(ep string) bool    { return lessons.IsBackendSourceFile(ep) }
func isSourceCodePath(ep string) bool       { return lessons.IsSourceCodePath(ep) }
func deriveTestSiblingPath(trimmed, lastSeg string) string {
	return lessons.DeriveTestSiblingPath(trimmed, lastSeg)
}
func isLikelyOpaqueID(s string) bool { return lessons.LooksLikeObjectID(s) }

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
		if len(pm.OpenLeads) >= maxProjectLeads || slices.Contains(pm.KnownRoutes, suggested) {
			return
		}
		for _, existing := range pm.OpenLeads {
			if existing.SuggestedPath == suggested || (existing.Kind == kind && existing.ResourceScope == scope) {
				return
			}
		}
		lead := OpenLead{
			ID: nextLeadID(pm), Kind: kind, ResourceScope: scope, SuggestedPath: suggested,
			Rationale: rationale, SourceFinding: sourceFindingID, PriorityScore: round3(priority),
			Status: "pending", CreatedUTC: nowUTC,
		}
		pm.OpenLeads = append(pm.OpenLeads, lead)
		added = append(added, lead)
	}
	if effectiveMode(pm) == ModeImprove && isSourceCodePath(trimmed) {
		pkgScope := "/"
		if len(segments) >= 2 {
			pkgScope = "/" + strings.Join(segments[:len(segments)-1], "/")
		}
		lastSeg := segments[len(segments)-1]
		if testCand := deriveTestSiblingPath(trimmed, lastSeg); testCand != "" {
			addLead("test_sibling", testCand, testCand, fmt.Sprintf("Source file %s flagged; verify unit, -race, and benchmark coverage in %s.", trimmed, testCand), 0.90)
		}
		prefix := pkgScope
		if prefix == "/" {
			prefix = ""
		}
		modHint := prefix + "/*.go"
		if !strings.HasSuffix(strings.ToLower(lastSeg), ".go") {
			modHint = prefix + "/*"
		}
		addLead("module_sibling", pkgScope, modHint, fmt.Sprintf("File %s modified or flagged; inspect sibling declarations and callers across %s.", trimmed, pkgScope), 0.82)
		return added
	}
	if isBenignMetaRoute(segments) || strings.ContainsAny(trimmed, " \t*{}") {
		return nil
	}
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
	prefixSegs := segments
	if len(segments) >= 2 {
		prefixSegs = segments[:len(segments)-1]
	}
	scope := "/" + strings.Join(prefixSegs, "/")
	hasBOLA := false
	if len(segments) >= 2 && isLikelyOpaqueID(segments[len(segments)-1]) {
		bolaCand := scope + "/{cross_tenant_id}"
		addLead("bola_object_twin", scope, bolaCand, fmt.Sprintf("Object-ID route %s responded; verify cross-principal BOLA/IDOR isolation on %s with baseline comparison.", trimmed, bolaCand), 0.92)
		hasBOLA = true
	}
	if !hasBOLA && len(prefixSegs) >= 3 && !isNoisySiblingScope(prefixSegs[len(prefixSegs)-1]) {
		addLead("sibling_surface", scope, scope+"/{settings|admin|export|status}", fmt.Sprintf("Endpoint %s yielded behavioral signal; inspect neighboring handlers under %s for consistent access controls.", trimmed, scope), 0.78)
	}
	return added
}

func isNoisySiblingScope(seg string) bool {
	switch strings.ToLower(strings.TrimSpace(seg)) {
	case "status", "health", "metrics", "docs", "export", "tokens", "admin", "announcements":
		return true
	}
	return false
}

func isBenignMetaRoute(segments []string) bool {
	if len(segments) == 0 {
		return true
	}
	last := strings.ToLower(segments[len(segments)-1])
	switch last {
	case "health", "healthz", "ready", "readyz", "live", "livez", "metrics", "docs", "openapi", "swagger", "announcements", "favicon.ico", "robots.txt":
		return true
	}
	return false
}

func markMatchingLeadsVisited(pm *ProjectMemory, endpoint string) int {
	verified := 0
	for i := range pm.OpenLeads {
		if pm.OpenLeads[i].Status != "pending" {
			continue
		}
		if pm.OpenLeads[i].SuggestedPath == endpoint {
			pm.OpenLeads[i].Status = "verified"
			markSourceFindingExpanded(pm, pm.OpenLeads[i].SourceFinding)
			verified++
			continue
		}
		if pm.OpenLeads[i].Kind == "bola_object_twin" && inLeadResourceScope(endpoint, pm.OpenLeads[i].ResourceScope) {
			sourceEP := findingEndpointByID(pm, pm.OpenLeads[i].SourceFinding)
			if sourceEP != "" && !strings.EqualFold(sourceEP, endpoint) {
				pm.OpenLeads[i].Status = "verified"
				markSourceFindingExpanded(pm, pm.OpenLeads[i].SourceFinding)
				verified++
				continue
			}
		}
		if (pm.OpenLeads[i].Kind == "sibling_surface" || pm.OpenLeads[i].Kind == "module_sibling" || pm.OpenLeads[i].Kind == "bola_object_twin") && inLeadResourceScope(endpoint, pm.OpenLeads[i].ResourceScope) {
			countInScope := 0
			for _, r := range pm.KnownRoutes {
				if inLeadResourceScope(r, pm.OpenLeads[i].ResourceScope) {
					countInScope++
				}
			}
			if countInScope >= 2 {
				pm.OpenLeads[i].Status = "verified"
				markSourceFindingExpanded(pm, pm.OpenLeads[i].SourceFinding)
				verified++
			}
		}
	}
	return verified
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

func findingEndpointByID(pm *ProjectMemory, id string) string {
	if id == "" {
		return ""
	}
	for i := range pm.Findings {
		if strings.EqualFold(pm.Findings[i].ID, id) {
			return pm.Findings[i].Endpoint
		}
	}
	return ""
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

func fallbackStr(val, def string) string {
	if strings.TrimSpace(val) != "" {
		return val
	}
	return def
}

func round3(v float64) float64 {
	return math.Round(v*1000.0) / 1000.0
}

func sanitizeRFC3339(raw string) string { return lessons.SanitizeRFC3339(raw) }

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
	v = max(-maxMetricFloat, min(v, maxMetricFloat))
	scaled := math.Round(v * 1000)
	if math.IsInf(scaled, 0) || math.IsNaN(scaled) {
		return 0
	}
	return scaled / 1000
}

func clampNonNegInt(v int) int {
	if v <= 0 {
		return 0
	}
	return min(v, maxCounterInt)
}

func addClampedInt(cur, delta int) int {
	c, d := clampNonNegInt(cur), clampNonNegInt(delta)
	if d > maxCounterInt-c {
		return maxCounterInt
	}
	return c + d
}

func extractEdgeWeightDeltas(prevSnap, nextSnap graph.Snapshot) map[string]float64 {
	prevByID := make(map[string]float64, len(prevSnap.Edges))
	for _, e := range prevSnap.Edges {
		prevByID[e.ID] = e.Weight
	}
	deltas, changedTypes := make(map[string]float64), make(map[string]float64)
	for _, e := range nextSnap.Edges {
		if math.IsNaN(e.Weight) || math.IsInf(e.Weight, 0) || e.Weight <= 0 {
			continue
		}
		if prevW, ok := prevByID[e.ID]; !ok || math.Abs(e.Weight-prevW) > 1e-9 {
			deltas[e.ID] = e.Weight
			if e.EdgeType != "" {
				changedTypes[e.EdgeType] = e.Weight
			}
		}
	}
	for et, w := range changedTypes {
		uniform := true
		for _, e := range nextSnap.Edges {
			if e.EdgeType == et && math.Abs(e.Weight-w) > 1e-9 {
				uniform = false
				break
			}
		}
		if uniform {
			deltas[et] = w
		}
	}
	return deltas
}

func classifyRejectBucket(reason string) string {
	lower := strings.ToLower(strings.TrimSpace(reason))
	switch {
	case strings.Contains(lower, "graphql introspection"):
		return "graphql_introspection_decoy"
	case strings.Contains(lower, "banner-only"):
		return "banner_noise"
	case strings.Contains(lower, "missing target_url"):
		return "incomplete_bundle"
	case strings.Contains(lower, "require_baseline_proof") || strings.Contains(lower, "controlsample") || strings.Contains(lower, "control_sample"):
		return "missing_baseline_control_sample"
	case strings.Contains(lower, "error response"):
		return "error_body"
	case strings.Contains(lower, "principal_id"):
		return "missing_baseline_principal_id"
	case strings.Contains(lower, "status"):
		return "non_2xx_status"
	case strings.Contains(lower, "lacks verifiable"):
		return "short_body"
	default:
		return "no_exploit_indicator"
	}
}

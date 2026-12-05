package hive

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/planner"
)

const (
	maxGlobalLessons     = 64
	globalLessonsDirName = "_global"
	maxLessonTextBytes   = 320
)

// ErrLessonStorage indicates a server-side global lessons storage read, parse, or persistence failure.
var ErrLessonStorage = errors.New("global lessons storage error")

// AgentLesson stores a deduplicated, privacy-scrubbed cheat-sheet hint shared across all newly spawned agents.
type AgentLesson struct {
	ID           string `json:"id"`
	Scope        string `json:"scope"` // tool_call | network | auth | workflow | harness
	Tool         string `json:"tool,omitempty"`
	ErrorCode    string `json:"error_code,omitempty"`
	Mistake      string `json:"mistake"`
	CorrectUsage string `json:"correct_usage"`
	AgentID      string `json:"agent_id,omitempty"`
	Hits         int    `json:"hits"`
	AutoCaptured bool   `json:"auto_captured"`
	CreatedUTC   string `json:"created_utc"`
	UpdatedUTC   string `json:"updated_utc"`
}

// LessonInput carries a new or recurring agent cheat-sheet lesson to record globally across projects.
type LessonInput struct {
	Action       string `json:"action,omitempty"`
	Scope        string `json:"scope,omitempty"`
	Tool         string `json:"tool,omitempty"`
	ErrorCode    string `json:"error_code,omitempty"`
	Mistake      string `json:"mistake"`
	CorrectUsage string `json:"correct_usage"`
	AgentID      string `json:"agent_id,omitempty"`
	AutoCaptured bool   `json:"auto_captured,omitempty"`
}

// UnmarshalJSON decodes LessonInput while accepting friendly agent field aliases (fix/hint/usage, error/problem/issue, code, category/kind).
func (l *LessonInput) UnmarshalJSON(data []byte) error {
	type alias LessonInput
	aux := struct {
		*alias
		Category string `json:"category"`
		Kind     string `json:"kind"`
		Code     string `json:"code"`
		ErrorMsg string `json:"error"`
		Problem  string `json:"problem"`
		Issue    string `json:"issue"`
		Fix      string `json:"fix"`
		Hint     string `json:"hint"`
		Usage    string `json:"usage"`
	}{
		alias: (*alias)(l),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if strings.TrimSpace(l.Scope) == "" {
		if strings.TrimSpace(aux.Category) != "" {
			l.Scope = aux.Category
		} else if strings.TrimSpace(aux.Kind) != "" {
			l.Scope = aux.Kind
		}
	}
	if strings.TrimSpace(l.ErrorCode) == "" && strings.TrimSpace(aux.Code) != "" {
		l.ErrorCode = aux.Code
	}
	if strings.TrimSpace(l.Mistake) == "" {
		switch {
		case strings.TrimSpace(aux.ErrorMsg) != "":
			l.Mistake = aux.ErrorMsg
		case strings.TrimSpace(aux.Problem) != "":
			l.Mistake = aux.Problem
		case strings.TrimSpace(aux.Issue) != "":
			l.Mistake = aux.Issue
		}
	}
	if strings.TrimSpace(l.CorrectUsage) == "" {
		switch {
		case strings.TrimSpace(aux.Fix) != "":
			l.CorrectUsage = aux.Fix
		case strings.TrimSpace(aux.Hint) != "":
			l.CorrectUsage = aux.Hint
		case strings.TrimSpace(aux.Usage) != "":
			l.CorrectUsage = aux.Usage
		}
	}
	return nil
}

// RecordLesson stores or increments a privacy-scrubbed global agent cheat-sheet lesson in RAM and <projects_dir>/_global/.
func (s *Store) RecordLesson(in LessonInput) (AgentLesson, error) {
	if s == nil {
		return AgentLesson{}, errors.New("hive store is not configured")
	}
	scope := normalizeLessonScope(in.Scope, in.ErrorCode)
	tool := sanitizeLessonIdentifier(in.Tool, 64)
	errCode := strings.ToUpper(sanitizeLessonIdentifier(in.ErrorCode, 48))
	mistake := sanitizeLessonText(in.Mistake, maxLessonTextBytes)
	correct := sanitizeLessonText(in.CorrectUsage, maxLessonTextBytes)
	agentID := sanitizeLessonIdentifier(in.AgentID, 64)

	if mistake == "" && correct == "" {
		return AgentLesson{}, errors.New("mistake or correct_usage is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.loadLessonsReadOnlyLocked(); err != nil {
		return AgentLesson{}, err
	}

	backup := slices.Clone(s.lessons)
	nowUTC := time.Now().UTC().Format(time.RFC3339)

	idx := findMatchingLessonIndex(s.lessons, scope, tool, errCode, mistake)
	var saved AgentLesson
	if idx >= 0 {
		existing := &s.lessons[idx]
		existing.Hits++
		existing.UpdatedUTC = nowUTC
		if !in.AutoCaptured {
			existing.AutoCaptured = false
			if correct != "" {
				existing.CorrectUsage = correct
			}
			if mistake != "" {
				existing.Mistake = mistake
			}
		}
		if agentID != "" {
			existing.AgentID = agentID
		}
		saved = *existing
	} else {
		if mistake == "" {
			mistake = "recurring workflow friction"
		}
		if correct == "" {
			correct = canonicalLessonFix(tool, errCode)
			if correct == "" {
				correct = "Verify required fields and retry once with canonical parameters."
			}
		}
		if len(s.lessons) >= maxGlobalLessons {
			evictLowestPriorityLesson(&s.lessons)
		}
		lesson := AgentLesson{
			ID:           nextLessonID(s.lessons),
			Scope:        scope,
			Tool:         tool,
			ErrorCode:    errCode,
			Mistake:      mistake,
			CorrectUsage: correct,
			AgentID:      agentID,
			Hits:         1,
			AutoCaptured: in.AutoCaptured,
			CreatedUTC:   nowUTC,
			UpdatedUTC:   nowUTC,
		}
		s.lessons = append(s.lessons, lesson)
		saved = lesson
	}

	if err := s.persistLessonsLocked(); err != nil {
		s.lessons = backup
		s.lastPersistErr = err
		return AgentLesson{}, err
	}
	if len(s.lessons) >= 3 {
		if fErr := s.loadFleetReadOnlyLocked(); fErr == nil && s.fleet != nil {
			if s.fleet.AchievementUnlocked == nil {
				s.fleet.AchievementUnlocked = make(map[string]string)
			}
			if s.fleet.AchievementUnlocked["wisdom_keeper"] == "" {
				backupFleet := cloneFleetRecord(s.fleet)
				s.fleet.AchievementUnlocked["wisdom_keeper"] = nowUTC
				s.fleet.UpdatedUTC = nowUTC
				if pErr := s.persistFleetLocked(); pErr != nil {
					s.fleet = backupFleet
				}
			}
		}
	}
	return saved, nil
}

// RecordAutoLesson automatically records a sanitized cheat-sheet hint when an agent trips a recoverable tool or network error.
func (s *Store) RecordAutoLesson(tool, errCode, message, hint string) {
	if s == nil {
		return
	}
	codeUpper := strings.ToUpper(strings.TrimSpace(errCode))
	if codeUpper == "" {
		return
	}
	fix := canonicalLessonFix(strings.TrimSpace(tool), codeUpper)
	if fix == "" {
		fix = hint
	}
	_, _ = s.RecordLesson(LessonInput{
		Scope:        normalizeLessonScope("", codeUpper),
		Tool:         tool,
		ErrorCode:    codeUpper,
		Mistake:      message,
		CorrectUsage: fix,
		AutoCaptured: true,
	})
}

// ListLessons returns a read-only, priority-sorted snapshot of global agent lessons without creating files or directories.
func (s *Store) ListLessons() ([]AgentLesson, error) {
	if s == nil {
		return []AgentLesson{}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLessonsReadOnlyLocked(); err != nil {
		return nil, err
	}
	out := make([]AgentLesson, len(s.lessons))
	copy(out, s.lessons)
	sortLessonsByPriority(out)
	return out, nil
}

// TopCheatsheetLines returns up to limit concise, one-line cheat-sheet hints for newly spawned agents (strictly read-only).
func (s *Store) TopCheatsheetLines(limit int) []string {
	if s == nil || limit <= 0 {
		return []string{}
	}
	lessons, err := s.ListLessons()
	if err != nil || len(lessons) == 0 {
		return []string{}
	}
	if len(lessons) > limit {
		lessons = lessons[:limit]
	}
	out := make([]string, 0, len(lessons))
	for _, l := range lessons {
		tool := sanitizeLessonIdentifier(l.Tool, 64)
		errCode := strings.ToUpper(sanitizeLessonIdentifier(l.ErrorCode, 48))
		tag := sanitizeLessonIdentifier(l.Scope, 32)
		if tool != "" && errCode != "" {
			tag = fmt.Sprintf("%s · %s", tool, errCode)
		} else if tool != "" {
			tag = tool
		} else if errCode != "" {
			tag = errCode
		}
		if tag == "" {
			tag = "tool_call"
		}
		usage := sanitizeLessonText(l.CorrectUsage, maxLessonTextBytes)
		out = append(out, fmt.Sprintf("[%s · %dx] %s", tag, l.Hits, usage))
	}
	return out
}

func (s *Store) loadLessonsReadOnlyLocked() error {
	if s.lessonsLoaded {
		return nil
	}
	if s.baseDir == "" {
		s.lessonsLoaded = true
		return nil
	}
	path := filepath.Join(s.baseDir, globalLessonsDirName, "lessons.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		s.lessonsLoaded = true
		return nil
	}
	if err != nil {
		return safeStorageErr(ErrLessonStorage, "read", "_global/lessons.json", err)
	}
	var loaded []AgentLesson
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return safeStorageErr(ErrLessonStorage, "corrupt", "_global/lessons.json", err)
	}
	for i := range loaded {
		loaded[i] = sanitizeLoadedLesson(loaded[i])
	}
	for len(loaded) > maxGlobalLessons {
		evictLowestPriorityLesson(&loaded)
	}
	s.lessons = loaded
	s.lessonsLoaded = true
	return nil
}

func sanitizeLoadedLesson(l AgentLesson) AgentLesson {
	l.ID = sanitizeLessonIdentifier(l.ID, 32)
	l.ErrorCode = strings.ToUpper(sanitizeLessonIdentifier(l.ErrorCode, 48))
	l.Scope = normalizeLessonScope(l.Scope, l.ErrorCode)
	l.Tool = sanitizeLessonIdentifier(l.Tool, 64)
	if l.ErrorCode == "UNKNOWN_TOOL" {
		l.Tool = "unknown_tool"
	}
	l.Mistake = sanitizeLessonText(l.Mistake, maxLessonTextBytes)
	l.CorrectUsage = sanitizeLessonText(l.CorrectUsage, maxLessonTextBytes)
	l.AgentID = sanitizeLessonIdentifier(l.AgentID, 64)
	l.CreatedUTC = sanitizeSingleLine(l.CreatedUTC, 48)
	l.UpdatedUTC = sanitizeSingleLine(l.UpdatedUTC, 48)
	return l
}

func (s *Store) persistLessonsLocked() error {
	if s.baseDir == "" {
		return nil
	}
	dir := filepath.Join(s.baseDir, globalLessonsDirName)
	dirExisted := false
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		dirExisted = true
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return safeStorageErr(ErrLessonStorage, "mkdir", "_global", err)
	}

	jsonPath := filepath.Join(dir, "lessons.json")
	mdPath := filepath.Join(dir, "LESSONS.md")
	prevJSON, prevJSONErr := os.ReadFile(jsonPath)
	hadPrevJSON := prevJSONErr == nil

	rawJSON, err := json.MarshalIndent(s.lessons, "", "  ")
	if err != nil {
		if !dirExisted {
			_ = os.Remove(dir)
		}
		return safeStorageErr(ErrLessonStorage, "marshal", "_global/lessons.json", err)
	}
	if err := writeFileAtomic(jsonPath, rawJSON); err != nil {
		if !dirExisted {
			_ = os.Remove(dir)
		}
		return safeStorageErr(ErrLessonStorage, "write", "_global/lessons.json", err)
	}
	if err := writeFileAtomic(mdPath, []byte(renderLessonsMarkdown(s.lessons))); err != nil {
		if hadPrevJSON {
			_ = writeFileAtomic(jsonPath, prevJSON)
		} else {
			_ = os.Remove(jsonPath)
			if !dirExisted {
				_ = os.Remove(dir)
			}
		}
		return safeStorageErr(ErrLessonStorage, "write", "_global/LESSONS.md", err)
	}
	return nil
}

func safeStorageErr(sentinel error, op, logicalPath string, err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Err != nil {
		return fmt.Errorf("%w: %s %s: %s", sentinel, op, logicalPath, pathErr.Err.Error())
	}
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) && linkErr.Err != nil {
		return fmt.Errorf("%w: %s %s: %s", sentinel, op, logicalPath, linkErr.Err.Error())
	}
	var synErr *json.SyntaxError
	if errors.As(err, &synErr) {
		return fmt.Errorf("%w: %s %s: %s", sentinel, op, logicalPath, synErr.Error())
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return fmt.Errorf("%w: %s %s: %s", sentinel, op, logicalPath, typeErr.Error())
	}
	return fmt.Errorf("%w: %s %s: %s", sentinel, op, logicalPath, redactSensitiveText(err.Error(), 240))
}

func renderLessonsMarkdown(lessons []AgentLesson) string {
	sorted := slices.Clone(lessons)
	sortLessonsByPriority(sorted)
	var b strings.Builder
	b.WriteString("# Copatel Global Agent Cheat-Sheet (`_global/LESSONS.md`)\n\n")
	b.WriteString("Shared, privacy-scrubbed tool-call, retry, and network gotchas learned by prior agents. Follow these rules on first call to save tokens and avoid repeat errors.\n\n")
	for _, l := range sorted {
		scope := sanitizeLessonIdentifier(l.Scope, 32)
		if scope == "" {
			scope = "tool_call"
		}
		tag := sanitizeMarkdownCode(scope, 32)
		if tool := sanitizeLessonIdentifier(l.Tool, 64); tool != "" {
			tag += " / " + sanitizeMarkdownCode(tool, 64)
		}
		if errCode := strings.ToUpper(sanitizeLessonIdentifier(l.ErrorCode, 48)); errCode != "" {
			tag += " / " + sanitizeMarkdownCode(errCode, 48)
		}
		fmt.Fprintf(&b, "- **%s** (`%s`, hits=%d): avoid _%s_ -> **%s**\n",
			sanitizeMarkdownInline(sanitizeLessonIdentifier(l.ID, 16), 16), tag, l.Hits,
			sanitizeMarkdownInline(redactSensitiveText(l.Mistake, 220), 220),
			sanitizeMarkdownInline(redactSensitiveText(l.CorrectUsage, 260), 260))
	}
	return b.String()
}

func normalizeLessonScope(explicit, errCode string) string {
	switch strings.ToLower(strings.TrimSpace(explicit)) {
	case "tool_call", "tool", "schema", "args":
		return "tool_call"
	case "network", "http", "bridge", "retry", "timeout":
		return "network"
	case "auth", "token", "permission":
		return "auth"
	case "workflow", "order", "sequence":
		return "workflow"
	case "harness", "rci", "validator", "hive":
		return "harness"
	}
	upper := strings.ToUpper(strings.TrimSpace(errCode))
	switch {
	case strings.HasPrefix(upper, "ARTEX_"):
		return "network"
	case upper == "UNAUTHORIZED" || upper == "FORBIDDEN" || upper == "INVALID_RESTORE_TOKEN" || upper == "RESTORE_TOKEN_EXPIRED":
		return "auth"
	case upper == "PROJECT_NOT_FOUND" || upper == "BRAINSTORM_NOT_FOUND" || upper == "ALREADY_SPOKE_IN_ROUND" || upper == "SESSION_NOT_FOUND" || upper == "TASK_ALREADY_CLAIMED" || upper == "TASK_NOT_FOUND" || upper == "EXPLORATION_NOT_FOUND":
		return "workflow"
	default:
		return "tool_call"
	}
}

func canonicalLessonFix(tool, errCode string) string {
	switch errCode {
	case "MISSING_TARGET_URL":
		return "Pass target_url (or aliases target/url) with an http:// or https:// scheme on session/memory calls."
	case "MISSING_SESSION_ID":
		return "Pass session_id (or alias id) returned by copatel_session_start."
	case "SESSION_NOT_FOUND":
		return "Session ID expired or unknown; start a fresh session with copatel_session_start (project memory auto-hydrates)."
	case "PROJECT_NOT_FOUND":
		if tool == "copatel_rci_propose" {
			return "Record engineering signals via copatel_memory_record(task_mode=\"improve\") before calling copatel_rci_propose."
		}
		return "Initialize project memory with copatel_memory_record or copatel_project_context before read-only queries."
	case "UNAUTHORIZED":
		return "Pass COPATEL_ADMIN_TOKEN via HTTP Authorization header (RFC 6750), or run local stdio copatel mcp."
	case "ALREADY_SPOKE_IN_ROUND":
		return "Each agent proposes once per brainstorm round; wait for peers or pass advance_round=true to open the next round."
	case "BRAINSTORM_NOT_FOUND":
		return "Call copatel_hive_brainstorm(action=\"open\") before propose, vote, or converge."
	case "TASK_ALREADY_CLAIMED":
		return "Another agent already claimed that Kanban task; call copatel_swarm_board(action=\"claim\") without task_id to auto-assign the next unclaimed task."
	case "TASK_NOT_FOUND":
		return "Task ID not found on this project board; call copatel_swarm_board(action=\"sync\") or action=\"status\" to list active task IDs."
	case "INVALID_RESTORE_TOKEN":
		return "Pass the exact restore_token returned by copatel_session_start or useful activity for that exploration_id, or pass target_url to copatel_session_start for a fresh session."
	case "RESTORE_TOKEN_EXPIRED":
		return "Short-lived restore_token TTL expired; pass target_url on copatel_session_start to start a new session with automatic project memory hydration."
	case "EXPLORATION_NOT_FOUND":
		return "No saved checkpoint exists for that exploration_id; start a session with copatel_session_start(target_url=...) to initialize a checkpoint and receive a restore_token."
	case "ARTEX_UNREACHABLE", "ARTEX_TIMEOUT", "ARTEX_DISPATCH_FAILED", "ARTEX_BAD_GATEWAY":
		return "ARTEX bridge is degraded or unreachable; pass fallback_local=true on copatel_session_start to keep running locally without stalling."
	case "UNKNOWN_TOOL":
		return "Check tools/list for the 16 canonical copatel_* tools (shorthand aliases like plan, session_start, session_restore, rci_cycle, cheatsheet, swarm_board, agent_profile are accepted)."
	case "INVALID_JSON":
		return "Send a valid single JSON object matching the tool inputSchema (avoid trailing text or malformed quotes)."
	default:
		return ""
	}
}

func sanitizeLessonIdentifier(raw string, maxBytes int) string {
	redacted := redactSensitiveText(raw, max(maxBytes, 512))
	if strings.Contains(redacted, "[redacted-") {
		return ""
	}
	clean := sanitizeSingleLine(redacted, maxBytes)
	if clean == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		}
	}
	return truncateUTF8(b.String(), maxBytes)
}

func sanitizeLessonText(raw string, maxBytes int) string {
	return sanitizeSingleLine(redactSensitiveText(raw, maxBytes), maxBytes)
}

func isGenericLessonErrorCode(errCode string) bool {
	return errCode == "INVALID_ARGUMENT" || errCode == "INVALID_JSON"
}

func findMatchingLessonIndex(lessons []AgentLesson, scope, tool, errCode, mistake string) int {
	for i, l := range lessons {
		if tool != "" && errCode != "" && !isGenericLessonErrorCode(errCode) && l.Tool == tool && l.ErrorCode == errCode {
			return i
		}
		if l.Scope == scope && l.Tool == tool && mistake != "" && strings.EqualFold(l.Mistake, mistake) {
			return i
		}
	}
	return -1
}

func nextLessonID(lessons []AgentLesson) string {
	maxNum := 0
	for _, l := range lessons {
		maxNum = max(maxNum, parseIDNumber(l.ID, "LSN-"))
	}
	return fmt.Sprintf("LSN-%03d", maxNum+1)
}

func evictLowestPriorityLesson(lessons *[]AgentLesson) {
	if len(*lessons) == 0 {
		return
	}
	evictIdx := 0
	for i := 1; i < len(*lessons); i++ {
		cur := (*lessons)[i]
		best := (*lessons)[evictIdx]
		// Prefer evicting auto-captured lessons before manually curated ones, then lowest hits, then oldest update.
		if cur.AutoCaptured != best.AutoCaptured {
			if cur.AutoCaptured {
				evictIdx = i
			}
			continue
		}
		if cur.Hits < best.Hits || (cur.Hits == best.Hits && cur.UpdatedUTC < best.UpdatedUTC) {
			evictIdx = i
		}
	}
	*lessons = append((*lessons)[:evictIdx], (*lessons)[evictIdx+1:]...)
}

func sortLessonsByPriority(lessons []AgentLesson) {
	sort.SliceStable(lessons, func(i, j int) bool {
		if lessons[i].Hits != lessons[j].Hits {
			return lessons[i].Hits > lessons[j].Hits
		}
		if lessons[i].AutoCaptured != lessons[j].AutoCaptured {
			return !lessons[i].AutoCaptured
		}
		return lessons[i].UpdatedUTC > lessons[j].UpdatedUTC
	})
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

package lessons

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MaxGlobalLessons bounds the number of global cheat-sheet lessons retained across projects.
	MaxGlobalLessons = 64
	// GlobalDirName is the reserved directory name holding global cheat-sheets and runtime files.
	GlobalDirName = "_global"
	// MaxLessonTextBytes bounds the byte length of individual lesson mistake/fix text.
	MaxLessonTextBytes = 320
)

var (
	reDynamicIDs = regexp.MustCompile(`\b(?:exp-[A-Za-z0-9_-]{2,}|(?:copatel|sess)-[0-9a-fA-F]{4,}|TASK-\d+|FIND-\d+|LEAD-\d+|CHAIN-\d+|LSN-\d+|RCI-\d+|bar-\d+|P-\d+)\b`)
	reQuotedVal  = regexp.MustCompile(`"[^"\r\n]{1,64}"`)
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

// Manager persists and queries deduplicated global agent lessons under <baseDir>/_global/.
type Manager struct {
	mu             sync.Mutex
	baseDir        string
	items          []AgentLesson
	loaded         bool
	lastPersistErr error
}

// NewManager creates a thread-safe global lesson Manager optionally backed by baseDir.
func NewManager(baseDir string) *Manager {
	return &Manager{baseDir: strings.TrimSpace(baseDir)}
}

// LastPersistError returns the most recent disk persistence error encountered by Manager.
func (m *Manager) LastPersistError() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastPersistErr
}

// Record stores or increments a privacy-scrubbed global cheat-sheet lesson and returns it alongside the total lesson count.
func (m *Manager) Record(in LessonInput) (AgentLesson, int, error) {
	if m == nil {
		return AgentLesson{}, 0, errors.New("lesson manager is not configured")
	}
	scope := NormalizeScope(in.Scope, in.ErrorCode)
	tool := SanitizeIdentifier(in.Tool, 64)
	errCode := strings.ToUpper(SanitizeIdentifier(in.ErrorCode, 48))
	rawMistake := in.Mistake
	if in.AutoCaptured {
		rawMistake = FingerprintAutoMistake(rawMistake)
	}
	mistake := SanitizeText(rawMistake, MaxLessonTextBytes)
	correct := SanitizeText(in.CorrectUsage, MaxLessonTextBytes)
	agentID := SanitizeIdentifier(in.AgentID, 64)

	if mistake == "" && correct == "" {
		return AgentLesson{}, 0, errors.New("mistake or correct_usage is required")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.loadReadOnlyLocked(); err != nil {
		return AgentLesson{}, 0, err
	}

	backup := slices.Clone(m.items)
	nowUTC := time.Now().UTC().Format(time.RFC3339)

	idx := findMatchingIndex(m.items, scope, tool, errCode, mistake, in.AutoCaptured)
	var saved AgentLesson
	if idx >= 0 {
		existing := &m.items[idx]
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
			correct = CanonicalFix(tool, errCode)
			if correct == "" {
				correct = "Verify required fields and retry once with canonical parameters."
			}
		}
		if len(m.items) >= MaxGlobalLessons {
			evictLowestPriority(&m.items)
		}
		lesson := AgentLesson{
			ID:           nextLessonID(m.items),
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
		m.items = append(m.items, lesson)
		saved = lesson
	}

	if err := m.persistLocked(); err != nil {
		m.items = backup
		m.lastPersistErr = err
		return AgentLesson{}, len(m.items), err
	}
	return saved, len(m.items), nil
}

// RecordAuto automatically records a fingerprinted, sanitized cheat-sheet hint when an agent trips a recoverable error.
func (m *Manager) RecordAuto(tool, errCode, message, hint string) (int, error) {
	if m == nil {
		return 0, nil
	}
	codeUpper := strings.ToUpper(strings.TrimSpace(errCode))
	if codeUpper == "" {
		return 0, nil
	}
	fix := CanonicalFix(strings.TrimSpace(tool), codeUpper)
	if fix == "" {
		fix = hint
	}
	_, total, err := m.Record(LessonInput{
		Scope:        NormalizeScope("", codeUpper),
		Tool:         tool,
		ErrorCode:    codeUpper,
		Mistake:      message,
		CorrectUsage: fix,
		AutoCaptured: true,
	})
	return total, err
}

// List returns a read-only, priority-sorted snapshot of global agent lessons without creating files or directories.
func (m *Manager) List() ([]AgentLesson, error) {
	if m == nil {
		return []AgentLesson{}, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.loadReadOnlyLocked(); err != nil {
		return nil, err
	}
	out := make([]AgentLesson, len(m.items))
	copy(out, m.items)
	SortByPriority(out)
	return out, nil
}

// Count returns the number of loaded global lessons without modifying disk.
func (m *Manager) Count() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = m.loadReadOnlyLocked()
	return len(m.items)
}

// TopCheatsheetLines returns up to limit concise one-line cheat-sheet hints strictly read-only.
func (m *Manager) TopCheatsheetLines(limit int) []string {
	if m == nil || limit <= 0 {
		return []string{}
	}
	list, err := m.List()
	if err != nil || len(list) == 0 {
		return []string{}
	}
	if len(list) > limit {
		list = list[:limit]
	}
	out := make([]string, 0, len(list))
	for _, l := range list {
		tool := SanitizeIdentifier(l.Tool, 64)
		errCode := strings.ToUpper(SanitizeIdentifier(l.ErrorCode, 48))
		tag := SanitizeIdentifier(l.Scope, 32)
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
		usage := SanitizeText(l.CorrectUsage, MaxLessonTextBytes)
		out = append(out, fmt.Sprintf("[%s · %dx] %s", tag, l.Hits, usage))
	}
	return out
}

func (m *Manager) loadReadOnlyLocked() error {
	if m.loaded {
		return nil
	}
	if m.baseDir == "" {
		m.loaded = true
		return nil
	}
	path := filepath.Join(m.baseDir, GlobalDirName, "lessons.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		m.loaded = true
		return nil
	}
	if err != nil {
		return SafeStorageErr(ErrLessonStorage, "read", "_global/lessons.json", err)
	}
	var loaded []AgentLesson
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return SafeStorageErr(ErrLessonStorage, "corrupt", "_global/lessons.json", err)
	}
	for i := range loaded {
		loaded[i] = sanitizeLoadedLesson(loaded[i])
	}
	for len(loaded) > MaxGlobalLessons {
		evictLowestPriority(&loaded)
	}
	m.items = loaded
	m.loaded = true
	return nil
}

func (m *Manager) persistLocked() error {
	if m.baseDir == "" {
		return nil
	}
	dir := filepath.Join(m.baseDir, GlobalDirName)
	dirExisted := false
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		dirExisted = true
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return SafeStorageErr(ErrLessonStorage, "mkdir", "_global", err)
	}

	jsonPath := filepath.Join(dir, "lessons.json")
	mdPath := filepath.Join(dir, "LESSONS.md")
	prevJSON, prevJSONErr := os.ReadFile(jsonPath)
	hadPrevJSON := prevJSONErr == nil

	rawJSON, err := json.MarshalIndent(m.items, "", "  ")
	if err != nil {
		if !dirExisted {
			_ = os.Remove(dir)
		}
		return SafeStorageErr(ErrLessonStorage, "marshal", "_global/lessons.json", err)
	}
	if err := WriteFileAtomic(jsonPath, rawJSON); err != nil {
		if !dirExisted {
			_ = os.Remove(dir)
		}
		return SafeStorageErr(ErrLessonStorage, "write", "_global/lessons.json", err)
	}
	if err := WriteFileAtomic(mdPath, []byte(renderLessonsMarkdown(m.items))); err != nil {
		if hadPrevJSON {
			_ = WriteFileAtomic(jsonPath, prevJSON)
		} else {
			_ = os.Remove(jsonPath)
			if !dirExisted {
				_ = os.Remove(dir)
			}
		}
		return SafeStorageErr(ErrLessonStorage, "write", "_global/LESSONS.md", err)
	}
	return nil
}

// FingerprintAutoMistake replaces dynamic session/task/exploration/brainstorm IDs with canonical placeholders so auto-lessons deduplicate cleanly.
func FingerprintAutoMistake(raw string) string {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return ""
	}
	clean = reDynamicIDs.ReplaceAllStringFunc(clean, func(tok string) string {
		switch {
		case strings.HasPrefix(tok, "exp-"):
			return "<exploration_id>"
		case strings.HasPrefix(tok, "copatel-"), strings.HasPrefix(tok, "sess-"):
			return "<session_id>"
		case strings.HasPrefix(tok, "TASK-"):
			return "<task_id>"
		case strings.HasPrefix(tok, "FIND-"):
			return "<finding_id>"
		case strings.HasPrefix(tok, "LEAD-"):
			return "<lead_id>"
		case strings.HasPrefix(tok, "CHAIN-"):
			return "<chain_id>"
		case strings.HasPrefix(tok, "bar-"):
			return "<bar_id>"
		case strings.HasPrefix(tok, "P-"):
			return "<proposal_id>"
		case strings.HasPrefix(tok, "RCI-"):
			return "<cycle_id>"
		default:
			return "<id>"
		}
	})
	return reQuotedVal.ReplaceAllString(clean, `"<val>"`)
}

// NormalizeScope maps explicit scopes or error codes into one of tool_call, network, auth, workflow, or harness.
func NormalizeScope(explicit, errCode string) string {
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
	case strings.HasPrefix(upper, "ARTEX_") || upper == "MESH_SYNC_ERROR" || upper == "MESH_CAPACITY_EXCEEDED":
		return "network"
	case upper == "UNAUTHORIZED" || upper == "FORBIDDEN" || upper == "INVALID_RESTORE_TOKEN" || upper == "RESTORE_TOKEN_EXPIRED" || upper == "MESH_AUTH_FAILED" || upper == "MESH_TOKEN_EXPIRED" || upper == "MESH_NODE_REVOKED":
		return "auth"
	case upper == "PROJECT_NOT_FOUND" || upper == "BRAINSTORM_NOT_FOUND" || upper == "ALREADY_SPOKE_IN_ROUND" || upper == "SESSION_NOT_FOUND" || upper == "TASK_ALREADY_CLAIMED" || upper == "TASK_NOT_FOUND" || upper == "EXPLORATION_NOT_FOUND" || upper == "MESH_EPOCH_STALE" || upper == "PROVIDER_HOURLY_BUDGET_EXCEEDED" || upper == "EMERGENCY_STOP_ACTIVE":
		return "workflow"
	default:
		return "tool_call"
	}
}

// CanonicalFix returns a concise canonical recovery instruction for known Copatel v1..v4 error codes.
func CanonicalFix(tool, errCode string) string {
	switch errCode {
	case "MISSING_TARGET_URL":
		return "Pass target_url (or aliases target/url) with an http:// or https:// scheme on session/memory calls."
	case "MISSING_SESSION_ID":
		return "Pass session_id (or alias id) returned by copatel_session_start."
	case "SESSION_NOT_FOUND":
		return "Session ID expired or unknown; resume via copatel_session_restore(exploration_id, restore_token) or start a fresh session with copatel_session_start."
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
	case "MESH_EPOCH_STALE":
		return "Your Kanban lease was superseded by a newer fence_epoch; re-claim or call copatel_swarm_board(action=\"status\") before mutating the task."
	case "PROVIDER_HOURLY_BUDGET_EXCEEDED":
		return "Provider hourly USD cap reached; wait retry_after_sec, switch to a lower-cost/local model role, or raise provider_hourly_caps in /swarm settings."
	case "EMERGENCY_STOP_ACTIVE":
		return "Global emergency stop is active; pause probes and wait for the operator to clear emergency_stop in runtime config."
	case "INVALID_POLICY_MODE":
		return "Use a valid policy_mode: thompson_whittle, ucb_ev, or static_legacy."
	case "INVALID_PROJECT_SLUG":
		return "Pass a flat alphanumeric project slug (no slashes, '..' traversal, or reserved '_global')."
	case "MESH_AUTH_FAILED", "MESH_TOKEN_EXPIRED", "MESH_NODE_REVOKED":
		return "Re-join the mesh coordinator with copatel mesh join to obtain a fresh non-revoked cmn1 bearer token."
	case "MESH_SYNC_ERROR", "MESH_CAPACITY_EXCEEDED":
		return "Check coordinator health (/healthz) and active node capacity before retrying federated RPCs."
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

func sanitizeLoadedLesson(l AgentLesson) AgentLesson {
	l.ID = SanitizeIdentifier(l.ID, 32)
	l.ErrorCode = strings.ToUpper(SanitizeIdentifier(l.ErrorCode, 48))
	l.Scope = NormalizeScope(l.Scope, l.ErrorCode)
	l.Tool = SanitizeIdentifier(l.Tool, 64)
	if l.ErrorCode == "UNKNOWN_TOOL" {
		l.Tool = "unknown_tool"
	}
	l.Mistake = SanitizeText(l.Mistake, MaxLessonTextBytes)
	l.CorrectUsage = SanitizeText(l.CorrectUsage, MaxLessonTextBytes)
	l.AgentID = SanitizeIdentifier(l.AgentID, 64)
	l.CreatedUTC = SanitizeSingleLine(l.CreatedUTC, 48)
	l.UpdatedUTC = SanitizeSingleLine(l.UpdatedUTC, 48)
	return l
}

func renderLessonsMarkdown(items []AgentLesson) string {
	sorted := slices.Clone(items)
	SortByPriority(sorted)
	var b strings.Builder
	b.WriteString("# Copatel Global Agent Cheat-Sheet (`_global/LESSONS.md`)\n\n")
	b.WriteString("Shared, privacy-scrubbed tool-call, retry, and network gotchas learned by prior agents. Follow these rules on first call to save tokens and avoid repeat errors.\n\n")
	for _, l := range sorted {
		scope := SanitizeIdentifier(l.Scope, 32)
		if scope == "" {
			scope = "tool_call"
		}
		tag := SanitizeMarkdownCode(scope, 32)
		if tool := SanitizeIdentifier(l.Tool, 64); tool != "" {
			tag += " / " + SanitizeMarkdownCode(tool, 64)
		}
		if errCode := strings.ToUpper(SanitizeIdentifier(l.ErrorCode, 48)); errCode != "" {
			tag += " / " + SanitizeMarkdownCode(errCode, 48)
		}
		_, _ = fmt.Fprintf(&b, "- **%s** (`%s`, hits=%d): avoid _%s_ -> **%s**\n",
			SanitizeMarkdownInline(SanitizeIdentifier(l.ID, 16), 16), tag, l.Hits,
			SanitizeMarkdownInline(RedactSensitiveText(l.Mistake, 220), 220),
			SanitizeMarkdownInline(RedactSensitiveText(l.CorrectUsage, 260), 260))
	}
	return b.String()
}

func isGenericLessonErrorCode(errCode string) bool {
	return errCode == "INVALID_ARGUMENT" || errCode == "INVALID_JSON"
}

func findMatchingIndex(items []AgentLesson, scope, tool, errCode, mistake string, autoCaptured bool) int {
	fpMistake := ""
	if autoCaptured {
		fpMistake = FingerprintAutoMistake(mistake)
	}
	for i, l := range items {
		if tool != "" && errCode != "" && !isGenericLessonErrorCode(errCode) && l.Tool == tool && l.ErrorCode == errCode {
			return i
		}
		if l.Scope == scope && l.Tool == tool && mistake != "" && strings.EqualFold(l.Mistake, mistake) {
			return i
		}
		if autoCaptured && l.AutoCaptured && l.Scope == scope && l.Tool == tool && l.ErrorCode == errCode && fpMistake != "" && strings.EqualFold(FingerprintAutoMistake(l.Mistake), fpMistake) {
			return i
		}
	}
	return -1
}

func nextLessonID(items []AgentLesson) string {
	maxNum := 0
	for _, l := range items {
		if strings.HasPrefix(l.ID, "LSN-") {
			if n, err := strconv.Atoi(strings.TrimPrefix(l.ID, "LSN-")); err == nil && n > maxNum {
				maxNum = n
			}
		}
	}
	return fmt.Sprintf("LSN-%03d", maxNum+1)
}

func evictLowestPriority(items *[]AgentLesson) {
	if len(*items) == 0 {
		return
	}
	evictIdx := 0
	for i := 1; i < len(*items); i++ {
		cur := (*items)[i]
		best := (*items)[evictIdx]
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
	*items = append((*items)[:evictIdx], (*items)[evictIdx+1:]...)
}

// SortByPriority orders lessons by hit count descending, curated before auto-captured, then newest update.
func SortByPriority(items []AgentLesson) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Hits != items[j].Hits {
			return items[i].Hits > items[j].Hits
		}
		if items[i].AutoCaptured != items[j].AutoCaptured {
			return !items[i].AutoCaptured
		}
		return items[i].UpdatedUTC > items[j].UpdatedUTC
	})
}

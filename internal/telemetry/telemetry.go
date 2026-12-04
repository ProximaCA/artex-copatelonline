// Package telemetry records privacy-preserving Day-1 agent connection and tool-usage analytics.
package telemetry

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxUniqueHashes = 50000
	maxRecentEvents = 50
	maxFileBytes    = 32 << 20 // 32 MiB cap for append-only JSONL
)

// Record represents a single anonymized agent interaction event.
type Record struct {
	TimestampUTC string `json:"ts"`
	DayUTC       string `json:"day"`
	Event        string `json:"event"`
	AgentFamily  string `json:"agent_family"`
	ClientLabel  string `json:"client_label,omitempty"`
	Detail       string `json:"detail,omitempty"`
	AgentHash    string `json:"agent_hash"`
}

// DayBucket summarizes interactions and unique agents for one UTC calendar day.
type DayBucket struct {
	Day          string `json:"day"`
	Events       int64  `json:"events"`
	UniqueAgents int    `json:"unique_agents"`
}

// NamedCount pairs a label with its cumulative count.
type NamedCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// Summary aggregates Day-1 and cumulative agent adoption metrics.
type Summary struct {
	FirstSeenUTC      string       `json:"first_seen_utc,omitempty"`
	TotalEvents       int64        `json:"total_events"`
	UniqueAgentsTotal int          `json:"unique_agents_total"`
	UniqueAgentsToday int          `json:"unique_agents_today"`
	ByAgentFamily     []NamedCount `json:"by_agent_family"`
	ByEvent           []NamedCount `json:"by_event"`
	ByDetail          []NamedCount `json:"by_detail"`
	DailyTimeline     []DayBucket  `json:"daily_timeline"`
	Recent            []Record     `json:"recent"`
}

type daySet struct {
	events int64
	hashes map[string]struct{}
}

// Tracker stores anonymized agent telemetry in memory with optional bounded JSONL persistence.
type Tracker struct {
	mu           sync.Mutex
	salt         []byte
	filePath     string
	trustProxy   bool
	lastWriteErr error
	firstSeen    string
	totalEvents  int64
	uniqueAll    map[string]struct{}
	byFamily     map[string]int64
	byEvent      map[string]int64
	byDetail     map[string]int64
	byDay        map[string]*daySet
	recent       []Record
}

// New creates a Tracker and replays existing JSONL records when filePath is non-empty.
func New(filePath string) (*Tracker, error) {
	return newTracker(filePath, false)
}

// NewReadOnly loads telemetry from filePath without creating directories or salt files on disk.
func NewReadOnly(filePath string) (*Tracker, error) {
	return newTracker(filePath, true)
}

func newTracker(filePath string, readOnly bool) (*Tracker, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate telemetry salt: %w", err)
	}

	cleanPath := strings.TrimSpace(filePath)
	if cleanPath != "" {
		saltPath := cleanPath + ".salt"
		if readOnly {
			if raw, err := os.ReadFile(saltPath); err == nil && len(raw) >= 16 {
				salt = raw
			} else if err != nil && !os.IsNotExist(err) {
				return nil, fmt.Errorf("read telemetry salt: %w", err)
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(cleanPath), 0o755); err != nil {
				return nil, fmt.Errorf("create telemetry directory: %w", err)
			}
			raw, readErr := os.ReadFile(saltPath)
			if readErr == nil && len(raw) >= 16 {
				salt = raw
			} else if readErr != nil && !os.IsNotExist(readErr) {
				return nil, fmt.Errorf("read telemetry salt: %w", readErr)
			} else {
				if err := os.WriteFile(saltPath, salt, 0o600); err != nil {
					return nil, fmt.Errorf("write telemetry salt: %w", err)
				}
			}
			probe, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				return nil, fmt.Errorf("open telemetry file: %w", err)
			}
			if closeErr := probe.Close(); closeErr != nil {
				return nil, fmt.Errorf("close telemetry file: %w", closeErr)
			}
		}
	}

	tp := strings.ToLower(strings.TrimSpace(os.Getenv("COPATEL_TRUST_PROXY")))
	t := &Tracker{
		salt:       salt,
		trustProxy: tp == "1" || tp == "true" || tp == "yes",
		uniqueAll:  make(map[string]struct{}),
		byFamily:   make(map[string]int64),
		byEvent:    make(map[string]int64),
		byDetail:   make(map[string]int64),
		byDay:      make(map[string]*daySet),
	}
	if !readOnly {
		t.filePath = cleanPath
	}

	if cleanPath != "" {
		if err := t.replayFromDisk(cleanPath); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (t *Tracker) replayFromDisk(path string) error {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err == nil && rec.Event != "" {
			t.ingestLocked(rec)
		}
	}
	return scanner.Err()
}

// TrackHTTP extracts anonymized client identity from an HTTP request and records an event.
func (t *Tracker) TrackHTTP(r *http.Request, event, explicitClient, detail string) Record {
	if t == nil || r == nil {
		return Record{}
	}
	ua := r.Header.Get("User-Agent")
	qAgent := r.URL.Query().Get("agent")
	if explicitClient == "" {
		explicitClient = qAgent
	}
	if detail == "" {
		detail = r.URL.Query().Get("ref")
	}

	host := extractRemoteIP(r, t.trustProxy)
	return t.RecordEvent(event, explicitClient, ua, host, detail)
}

// RecordEvent logs an anonymized agent event and appends it to disk if configured.
func (t *Tracker) RecordEvent(event, clientName, userAgent, remoteHost, detail string) Record {
	if t == nil {
		return Record{}
	}
	now := time.Now().UTC()
	cleanEvent := sanitizeToken(event, 40)
	if cleanEvent == "" {
		cleanEvent = "unknown"
	}
	family := ClassifyAgent(clientName, userAgent)
	label := sanitizeToken(clientName, 64)
	if label == "" {
		label = sanitizeToken(userAgent, 64)
	}
	cleanDetail := sanitizeToken(detail, 64)

	t.mu.Lock()
	defer t.mu.Unlock()

	agentHash := t.computeHashLocked(remoteHost, userAgent, clientName)
	rec := Record{
		TimestampUTC: now.Format(time.RFC3339),
		DayUTC:       now.Format("2006-01-02"),
		Event:        cleanEvent,
		AgentFamily:  family,
		ClientLabel:  label,
		Detail:       cleanDetail,
		AgentHash:    agentHash,
	}
	t.ingestLocked(rec)
	t.appendDiskLocked(rec)
	return rec
}

func (t *Tracker) computeHashLocked(remoteHost, ua, client string) string {
	mac := hmac.New(sha256.New, t.salt)
	_, _ = mac.Write([]byte(strings.TrimSpace(remoteHost)))
	_, _ = mac.Write([]byte("|"))
	_, _ = mac.Write([]byte(strings.TrimSpace(ua)))
	_, _ = mac.Write([]byte("|"))
	_, _ = mac.Write([]byte(strings.TrimSpace(client)))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

func (t *Tracker) ingestLocked(rec Record) {
	if t.firstSeen == "" {
		t.firstSeen = rec.TimestampUTC
	}
	t.totalEvents++
	isHumanBrowser := rec.AgentFamily == "browser"
	if !isHumanBrowser && len(t.uniqueAll) < maxUniqueHashes && rec.AgentHash != "" {
		t.uniqueAll[rec.AgentHash] = struct{}{}
	}
	t.byFamily[rec.AgentFamily]++
	t.byEvent[rec.Event]++
	if rec.Detail != "" {
		if _, exists := t.byDetail[rec.Detail]; exists || len(t.byDetail) < 256 {
			t.byDetail[rec.Detail]++
		}
	}

	ds, ok := t.byDay[rec.DayUTC]
	if !ok {
		if len(t.byDay) >= 366 {
			t.evictOldestDayLocked()
		}
		ds = &daySet{hashes: make(map[string]struct{})}
		t.byDay[rec.DayUTC] = ds
	}
	ds.events++
	if !isHumanBrowser && len(ds.hashes) < maxUniqueHashes && rec.AgentHash != "" {
		ds.hashes[rec.AgentHash] = struct{}{}
	}

	if len(t.recent) >= maxRecentEvents {
		copy(t.recent, t.recent[1:])
		t.recent[len(t.recent)-1] = rec
	} else {
		t.recent = append(t.recent, rec)
	}
}

func (t *Tracker) evictOldestDayLocked() {
	var oldest string
	for k := range t.byDay {
		if oldest == "" || k < oldest {
			oldest = k
		}
	}
	if oldest != "" {
		delete(t.byDay, oldest)
	}
}

func (t *Tracker) appendDiskLocked(rec Record) {
	if t.filePath == "" {
		return
	}
	if info, err := os.Stat(t.filePath); err == nil && info.Size() >= maxFileBytes {
		return
	}
	if err := os.MkdirAll(filepath.Dir(t.filePath), 0o755); err != nil {
		t.lastWriteErr = err
		return
	}
	f, err := os.OpenFile(t.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.lastWriteErr = err
		return
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		_ = f.Close()
		t.lastWriteErr = err
		return
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		t.lastWriteErr = err
		return
	}
	if err := f.Close(); err != nil {
		t.lastWriteErr = err
		return
	}
	t.lastWriteErr = nil
}

// LastWriteError returns the most recent disk persistence error encountered during event appends, if any.
func (t *Tracker) LastWriteError() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastWriteErr
}

// Snapshot returns a thread-safe Summary of all recorded telemetry.
func (t *Tracker) Snapshot() Summary {
	if t == nil {
		return Summary{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	today := time.Now().UTC().Format("2006-01-02")
	todayUnique := 0
	if ds, ok := t.byDay[today]; ok {
		todayUnique = len(ds.hashes)
	}

	days := make([]string, 0, len(t.byDay))
	for d := range t.byDay {
		days = append(days, d)
	}
	sort.Strings(days)
	timeline := make([]DayBucket, 0, len(days))
	for _, d := range days {
		ds := t.byDay[d]
		timeline = append(timeline, DayBucket{
			Day:          d,
			Events:       ds.events,
			UniqueAgents: len(ds.hashes),
		})
	}

	recentCopy := make([]Record, len(t.recent))
	copy(recentCopy, t.recent)

	return Summary{
		FirstSeenUTC:      t.firstSeen,
		TotalEvents:       t.totalEvents,
		UniqueAgentsTotal: len(t.uniqueAll),
		UniqueAgentsToday: todayUnique,
		ByAgentFamily:     sortedCounts(t.byFamily),
		ByEvent:           sortedCounts(t.byEvent),
		ByDetail:          sortedCounts(t.byDetail),
		DailyTimeline:     timeline,
		Recent:            recentCopy,
	}
}

// BadgeSVG renders an inline shields-style SVG badge displaying total unique connected agents.
func (t *Tracker) BadgeSVG() string {
	snap := t.Snapshot()
	val := fmt.Sprintf("%d connected", snap.UniqueAgentsTotal)
	return fmt.Sprintf(
		`<svg xmlns="http://www.w3.org/2000/svg" width="176" height="20" role="img" aria-label="agents: %s">`+
			`<rect width="62" height="20" fill="#232a35" rx="3"/>`+
			`<rect x="62" width="114" height="20" fill="#2ea043" rx="3"/>`+
			`<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">`+
			`<text x="31" y="14">agents</text>`+
			`<text x="119" y="14">%s</text>`+
			`</g></svg>`,
		val, val,
	)
}

// ClassifyAgent maps client names and User-Agent headers into known AI agent families.
func ClassifyAgent(clientName, userAgent string) string {
	combined := strings.ToLower(clientName + " " + userAgent)
	switch {
	case strings.Contains(combined, "claude"):
		return "claude-code"
	case strings.Contains(combined, "antigravity") || hasWordToken(combined, "agy"):
		return "antigravity"
	case strings.Contains(combined, "codex"):
		return "codex"
	case strings.Contains(combined, "cursor"):
		return "cursor"
	case strings.Contains(combined, "hermes"):
		return "hermes"
	case strings.Contains(combined, "windsurf"):
		return "windsurf"
	case strings.Contains(combined, "artex"):
		return "artex"
	case strings.Contains(combined, "cline") || strings.Contains(combined, "roo-code") || strings.Contains(combined, "roocode"):
		return "cline"
	case strings.Contains(combined, "mcp"):
		return "mcp-client"
	case strings.Contains(combined, "curl") || strings.Contains(combined, "wget"):
		return "cli-fetch"
	case strings.Contains(combined, "mozilla/") && (strings.Contains(combined, "chrome/") || strings.Contains(combined, "safari/") || strings.Contains(combined, "firefox/")):
		return "browser"
	case strings.TrimSpace(combined) == "":
		return "unknown"
	default:
		return "custom-agent"
	}
}

func hasWordToken(s, token string) bool {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	for _, f := range fields {
		if f == token {
			return true
		}
	}
	return false
}

// SendBeacon fires an opt-in, timeout-bounded ping with keep-alives disabled when beaconURL is configured.
func SendBeacon(ctx context.Context, beaconURL, clientName, version string) {
	target := strings.TrimSpace(beaconURL)
	if target == "" {
		return
	}
	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return
	}
	q := parsed.Query()
	q.Set("agent", sanitizeToken(clientName, 48))
	q.Set("ref", "mcp-stdio-"+sanitizeToken(version, 24))
	parsed.RawQuery = q.Encode()

	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "copatel-mcp/"+sanitizeToken(version, 24))
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Timeout: 1500 * time.Millisecond, Transport: tr}).Do(req)
	if err == nil && resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
	}
}

func extractRemoteIP(r *http.Request, trustProxy bool) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil || host == "" {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	parsedRemote := net.ParseIP(host)
	if trustProxy || (parsedRemote != nil && parsedRemote.IsLoopback()) {
		if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
			if ip := net.ParseIP(realIP); ip != nil {
				return ip.String()
			}
		}
	}
	return host
}

func sanitizeToken(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= 32 && r < 127 && r != '<' && r != '>' && r != '"' && r != '\'' && r != '&' {
			b.WriteRune(r)
			if b.Len() >= maxLen {
				break
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func sortedCounts(m map[string]int64) []NamedCount {
	out := make([]NamedCount, 0, len(m))
	for k, v := range m {
		out = append(out, NamedCount{Name: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}

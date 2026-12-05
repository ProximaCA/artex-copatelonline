package hive

import (
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/hive/lessons"
)

const (
	runtimeConfigFileName     = "swarm_config.json"
	providerBudgetFileName    = "provider_budget.json"
	providerBudgetWindowSec   = 3600
	maxProviderSpendEntries   = 4096
	maxProviderHourlyCapUSD   = 1_000_000.0
	envProviderHourlyCapsName = "COPATEL_PROVIDER_HOURLY_CAPS"
)

var (
	// ErrProviderHourlyBudgetExceeded is returned when estimated spend would breach a rolling 60-minute provider or global USD/hour cap.
	ErrProviderHourlyBudgetExceeded = errors.New("provider hourly budget exceeded")
	// ErrEmergencyStopActive is returned when the operator has engaged the global swarm emergency stop-cock.
	ErrEmergencyStopActive = errors.New("global emergency stop is active")
	// ErrRuntimeConfigStorage indicates a read, parse, or persistence failure on runtime config or provider budget files.
	ErrRuntimeConfigStorage = errors.New("runtime config storage error")
)

var canonicalProviders = []string{"anthropic", "openai", "google", "deepseek", "xai", "local", "global"}

type globalFileStat struct {
	exists   bool
	modUnixN int64
	size     int64
}

func statGlobalFile(baseDir, fileName string) (globalFileStat, error) {
	if baseDir == "" {
		return globalFileStat{}, nil
	}
	path := filepath.Join(baseDir, lessons.GlobalDirName, fileName)
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return globalFileStat{}, nil
		}
		return globalFileStat{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return globalFileStat{}, errors.New("non-regular runtime config file")
	}
	return globalFileStat{exists: true, modUnixN: info.ModTime().UnixNano(), size: info.Size()}, nil
}

// RuntimeConfig persists global per-role model overrides, provider $/hour spend stop-cocks, and the emergency kill-switch.
type RuntimeConfig struct {
	RoleModels         map[string]string  `json:"role_models,omitempty"`
	ProviderHourlyCaps map[string]float64 `json:"provider_hourly_caps,omitempty"`
	EmergencyStop      bool               `json:"emergency_stop"`
	UpdatedUTC         string             `json:"updated_utc,omitempty"`
}

// ResolveRoleModel returns the configured model override for role, falling back to wave1/wave2 and default.
func (c RuntimeConfig) ResolveRoleModel(role string) string {
	key := normalizeRoleModelKey(role)
	if m := strings.TrimSpace(c.RoleModels[key]); key != "" && m != "" {
		return m
	}
	fallback := ""
	switch key {
	case RoleScout, RoleForager, RoleGuard:
		fallback = strings.TrimSpace(c.RoleModels["wave1"])
	case RoleAlchemist, RoleCritic:
		fallback = strings.TrimSpace(c.RoleModels["wave2"])
	}
	return firstNonEmptyString(fallback, c.RoleModels["default"])
}

// ProviderSpendEntry records one timestamped USD spend event within the rolling 60-minute budget ledger.
type ProviderSpendEntry struct {
	TimestampUnix int64   `json:"ts_unix"`
	Provider      string  `json:"provider"`
	CostUSD       float64 `json:"cost_usd"`
}

// ProviderSpendLedger stores rolling 60-minute provider USD spend entries persisted in _global/provider_budget.json.
type ProviderSpendLedger struct {
	Entries    []ProviderSpendEntry `json:"entries"`
	UpdatedUTC string               `json:"updated_utc,omitempty"`
}

// ProviderBudgetCheck reports whether an estimated call is permitted under rolling 60-minute caps and emergency stop.
type ProviderBudgetCheck struct {
	Allowed        bool    `json:"allowed"`
	EmergencyStop  bool    `json:"emergency_stop"`
	Provider       string  `json:"provider"`
	HourlySpentUSD float64 `json:"hourly_spent_usd"`
	HourlyCapUSD   float64 `json:"hourly_cap_usd"`
	GlobalSpentUSD float64 `json:"global_spent_usd"`
	GlobalCapUSD   float64 `json:"global_cap_usd"`
	RetryAfterSec  int     `json:"retry_after_sec,omitempty"`
	Code           string  `json:"code,omitempty"`
}

// ProviderSpendSummary reports live 60-minute burn-rate metrics for a single provider in /swarm gauges.
type ProviderSpendSummary struct {
	Provider       string  `json:"provider"`
	HourlySpentUSD float64 `json:"hourly_spent_usd"`
	HourlyCapUSD   float64 `json:"hourly_cap_usd"`
	UtilizationPct float64 `json:"utilization_pct"`
	RemainingUSD   float64 `json:"remaining_usd"`
	EntryCount     int     `json:"entry_count"`
}

// ProviderBudgetStatus aggregates rolling 60-minute spend gauges across all configured providers.
type ProviderBudgetStatus struct {
	EmergencyStop  bool                   `json:"emergency_stop"`
	WindowMinutes  int                    `json:"window_minutes"`
	GlobalSpentUSD float64                `json:"global_spent_usd"`
	GlobalCapUSD   float64                `json:"global_cap_usd"`
	Providers      []ProviderSpendSummary `json:"providers"`
	UpdatedUTC     string                 `json:"updated_utc"`
}

// NormalizeProvider maps a provider name or model identifier onto a canonical provider key.
func NormalizeProvider(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case lower == "global" || lower == "all" || lower == "*":
		return "global"
	case lower == "anthropic" || strings.Contains(lower, "claude") || strings.HasPrefix(lower, "anthropic/"):
		return "anthropic"
	case lower == "openai" || strings.HasPrefix(lower, "gpt") || strings.HasPrefix(lower, "o1") || strings.HasPrefix(lower, "o3") || strings.HasPrefix(lower, "o4") || strings.HasPrefix(lower, "openai/"):
		return "openai"
	case lower == "google" || lower == "vertex" || strings.Contains(lower, "gemini") || strings.HasPrefix(lower, "google/"):
		return "google"
	case strings.Contains(lower, "deepseek"):
		return "deepseek"
	case lower == "xai" || strings.Contains(lower, "grok") || strings.HasPrefix(lower, "xai/"):
		return "xai"
	default:
		return "local"
	}
}

// GetRuntimeConfig loads persisted global runtime configuration strictly read-only without creating _global/.
func (s *Store) GetRuntimeConfig() (RuntimeConfig, error) {
	if s == nil {
		return RuntimeConfig{}, errors.New("hive store is not configured")
	}
	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()
	cfg, err := s.loadRuntimeConfigReadOnlyLocked()
	if err != nil {
		return RuntimeConfig{}, err
	}
	return RuntimeConfig{RoleModels: maps.Clone(cfg.RoleModels), ProviderHourlyCaps: maps.Clone(cfg.ProviderHourlyCaps), EmergencyStop: cfg.EmergencyStop, UpdatedUTC: cfg.UpdatedUTC}, nil
}

// UpdateRuntimeConfig validates and atomically persists global role models, provider $/hour caps, and emergency stop state.
func (s *Store) UpdateRuntimeConfig(in RuntimeConfig) (RuntimeConfig, error) {
	if s == nil {
		return RuntimeConfig{}, errors.New("hive store is not configured")
	}
	cleaned := sanitizeRuntimeConfig(in)
	cleaned.UpdatedUTC = time.Now().UTC().Format(time.RFC3339)
	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()
	if err := lessons.WriteGlobalJSONAtomic(s.baseDir, runtimeConfigFileName, ErrRuntimeConfigStorage, &cleaned); err != nil {
		return RuntimeConfig{}, err
	}
	cp := RuntimeConfig{RoleModels: maps.Clone(cleaned.RoleModels), ProviderHourlyCaps: maps.Clone(cleaned.ProviderHourlyCaps), EmergencyStop: cleaned.EmergencyStop, UpdatedUTC: cleaned.UpdatedUTC}
	s.runtimeCfg, s.runtimeCfgLoaded = &cp, true
	if st, sErr := statGlobalFile(s.baseDir, runtimeConfigFileName); sErr == nil {
		s.runtimeCfgStat = st
	}
	return RuntimeConfig{RoleModels: maps.Clone(cleaned.RoleModels), ProviderHourlyCaps: maps.Clone(cleaned.ProviderHourlyCaps), EmergencyStop: cleaned.EmergencyStop, UpdatedUTC: cleaned.UpdatedUTC}, nil
}

// HasActiveHourlyCaps reports whether emergency stop or any positive provider/global hourly cap is configured (strictly read-only).
func (s *Store) HasActiveHourlyCaps() (bool, error) {
	if s == nil {
		return false, nil
	}
	cfg, err := s.GetRuntimeConfig()
	if err != nil {
		return true, err
	}
	if cfg.EmergencyStop {
		return true, nil
	}
	for _, capUSD := range cfg.ProviderHourlyCaps {
		if capUSD > 0 {
			return true, nil
		}
	}
	return false, nil
}

// RecordProviderSpend appends a USD spend entry to the rolling 60-minute ledger, pruning expired entries and persisting atomically.
func (s *Store) RecordProviderSpend(provider string, costUSD float64, now time.Time) error {
	if s == nil {
		return errors.New("hive store is not configured")
	}
	if cost := clampPositive(costUSD); cost <= 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	prov, cost := spendProviderKey(provider), roundMicroUSD(min(costUSD, maxProviderHourlyCapUSD))
	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()
	if s.baseDir != "" {
		// Always reload disk state before merging so sibling processes never overwrite each other's spend.
		s.spendLedgerLoaded = false
	}
	ledger, err := s.loadSpendLedgerReadOnlyLocked()
	if err != nil {
		return err
	}
	_, _, pruned, _ := summarizeRollingSpend(ledger.Entries, now.Unix()-providerBudgetWindowSec)
	pruned = append(pruned, ProviderSpendEntry{TimestampUnix: now.Unix(), Provider: prov, CostUSD: cost})
	if len(pruned) > maxProviderSpendEntries {
		pruned = compactOldestSpendEntries(pruned, maxProviderSpendEntries)
	}
	updated := &ProviderSpendLedger{Entries: slices.Clone(pruned), UpdatedUTC: now.Format(time.RFC3339)}
	if err := lessons.WriteGlobalJSONAtomic(s.baseDir, providerBudgetFileName, ErrRuntimeConfigStorage, updated); err != nil {
		return err
	}
	s.spendLedger, s.spendLedgerLoaded = updated, true
	if st, sErr := statGlobalFile(s.baseDir, providerBudgetFileName); sErr == nil {
		s.spendLedgerStat = st
	}
	return nil
}

// CheckProviderBudget evaluates whether estCostUSD for provider is permitted under emergency stop and rolling 60-minute caps (strictly read-only).
func (s *Store) CheckProviderBudget(provider string, estCostUSD float64, now time.Time) ProviderBudgetCheck {
	prov := spendProviderKey(provider)
	if s == nil {
		return ProviderBudgetCheck{Allowed: true, Provider: prov}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	est := clampPositive(estCostUSD)
	s.runtimeMu.Lock()
	cfg, cfgErr := s.loadRuntimeConfigReadOnlyLocked()
	ledger, ledgerErr := s.loadSpendLedgerReadOnlyLocked()
	var entries []ProviderSpendEntry
	if ledger != nil && len(ledger.Entries) > 0 {
		entries = slices.Clone(ledger.Entries)
	}
	s.runtimeMu.Unlock()
	if cfgErr != nil || ledgerErr != nil {
		return ProviderBudgetCheck{Allowed: false, Provider: prov, Code: "RUNTIME_CONFIG_STORAGE_ERROR"}
	}

	spentByProv, _, active, globalSpent := summarizeRollingSpend(entries, now.Unix()-providerBudgetWindowSec)
	var provSpent, provCap float64
	if prov != "global" {
		provSpent, provCap = roundMicroUSD(spentByProv[prov]), cfg.ProviderHourlyCaps[prov]
	}
	globalCap := cfg.ProviderHourlyCaps["global"]
	out := ProviderBudgetCheck{
		Allowed: true, EmergencyStop: cfg.EmergencyStop, Provider: prov,
		HourlySpentUSD: provSpent, HourlyCapUSD: provCap, GlobalSpentUSD: globalSpent, GlobalCapUSD: globalCap,
	}
	switch {
	case cfg.EmergencyStop:
		out.Allowed, out.Code = false, "EMERGENCY_STOP_ACTIVE"
	case prov != "global" && provCap > 0 && provSpent+est > provCap+1e-9:
		out.Allowed, out.Code = false, "PROVIDER_HOURLY_BUDGET_EXCEEDED"
		out.RetryAfterSec = computeRetryAfterSec(active, prov, provSpent+est-provCap, now.Unix())
	case globalCap > 0 && globalSpent+est > globalCap+1e-9:
		out.Allowed, out.Code = false, "PROVIDER_HOURLY_BUDGET_EXCEEDED"
		out.RetryAfterSec = computeRetryAfterSec(active, "", globalSpent+est-globalCap, now.Unix())
	}
	return out
}

// CheckProviderBudgetErr evaluates CheckProviderBudget and returns ErrRuntimeConfigStorage, ErrEmergencyStopActive, or ErrProviderHourlyBudgetExceeded when denied.
func (s *Store) CheckProviderBudgetErr(provider string, estCostUSD float64, now time.Time) (ProviderBudgetCheck, error) {
	chk := s.CheckProviderBudget(provider, estCostUSD, now)
	if chk.Allowed {
		return chk, nil
	}
	if chk.Code == "RUNTIME_CONFIG_STORAGE_ERROR" {
		return chk, ErrRuntimeConfigStorage
	}
	if chk.EmergencyStop {
		return chk, ErrEmergencyStopActive
	}
	return chk, ErrProviderHourlyBudgetExceeded
}

// ProviderSpendStatus returns live rolling 60-minute spend gauges across all providers strictly read-only.
func (s *Store) ProviderSpendStatus(now time.Time) ProviderBudgetStatus {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if s == nil {
		return ProviderBudgetStatus{WindowMinutes: 60, UpdatedUTC: now.Format(time.RFC3339)}
	}
	s.runtimeMu.Lock()
	cfg, _ := s.loadRuntimeConfigReadOnlyLocked()
	ledger, _ := s.loadSpendLedgerReadOnlyLocked()
	var entries []ProviderSpendEntry
	if ledger != nil && len(ledger.Entries) > 0 {
		entries = slices.Clone(ledger.Entries)
	}
	s.runtimeMu.Unlock()
	spentByProv, countByProv, _, globalSpent := summarizeRollingSpend(entries, now.Unix()-providerBudgetWindowSec)
	summaries := make([]ProviderSpendSummary, 0, len(canonicalProviders)-1)
	for _, prov := range canonicalProviders[:len(canonicalProviders)-1] {
		spent, capUSD := roundMicroUSD(spentByProv[prov]), cfg.ProviderHourlyCaps[prov]
		if spent == 0 && capUSD == 0 {
			continue
		}
		var util, rem float64
		if capUSD > 0 {
			util, rem = roundMetric(min(100.0, (spent/capUSD)*100.0)), roundMicroUSD(max(0.0, capUSD-spent))
		}
		summaries = append(summaries, ProviderSpendSummary{Provider: prov, HourlySpentUSD: spent, HourlyCapUSD: capUSD, UtilizationPct: util, RemainingUSD: rem, EntryCount: countByProv[prov]})
	}
	return ProviderBudgetStatus{EmergencyStop: cfg.EmergencyStop, WindowMinutes: 60, GlobalSpentUSD: globalSpent, GlobalCapUSD: cfg.ProviderHourlyCaps["global"], Providers: summaries, UpdatedUTC: now.Format(time.RFC3339)}
}

func (s *Store) loadRuntimeConfigReadOnlyLocked() (RuntimeConfig, error) {
	envCaps := parseEnvProviderCaps(os.Getenv(envProviderHourlyCapsName))
	def := RuntimeConfig{ProviderHourlyCaps: envCaps}
	if s.baseDir == "" {
		if s.runtimeCfgLoaded && s.runtimeCfg != nil {
			return *s.runtimeCfg, nil
		}
		cp := RuntimeConfig{ProviderHourlyCaps: maps.Clone(envCaps)}
		s.runtimeCfg, s.runtimeCfgLoaded = &cp, true
		return def, nil
	}
	curStat, sErr := statGlobalFile(s.baseDir, runtimeConfigFileName)
	if sErr != nil {
		s.runtimeCfg, s.runtimeCfgLoaded = nil, false
		return def, ErrRuntimeConfigStorage
	}
	if s.runtimeCfgLoaded && s.runtimeCfg != nil && curStat == s.runtimeCfgStat {
		return *s.runtimeCfg, nil
	}
	if !curStat.exists {
		cp := RuntimeConfig{ProviderHourlyCaps: maps.Clone(envCaps)}
		s.runtimeCfg, s.runtimeCfgLoaded, s.runtimeCfgStat = &cp, true, curStat
		return def, nil
	}
	var loaded RuntimeConfig
	found, err := lessons.ReadGlobalJSONReadOnly(s.baseDir, runtimeConfigFileName, ErrRuntimeConfigStorage, &loaded)
	if err != nil {
		s.runtimeCfg, s.runtimeCfgLoaded = nil, false
		return def, err
	}
	if !found {
		cp := RuntimeConfig{ProviderHourlyCaps: maps.Clone(envCaps)}
		s.runtimeCfg, s.runtimeCfgLoaded, s.runtimeCfgStat = &cp, true, globalFileStat{}
		return def, nil
	}
	cleaned := sanitizeRuntimeConfig(loaded)
	if len(cleaned.ProviderHourlyCaps) == 0 && len(envCaps) > 0 {
		cleaned.ProviderHourlyCaps = envCaps
	}
	cp := RuntimeConfig{RoleModels: maps.Clone(cleaned.RoleModels), ProviderHourlyCaps: maps.Clone(cleaned.ProviderHourlyCaps), EmergencyStop: cleaned.EmergencyStop, UpdatedUTC: cleaned.UpdatedUTC}
	s.runtimeCfg, s.runtimeCfgLoaded, s.runtimeCfgStat = &cp, true, curStat
	return cleaned, nil
}

func (s *Store) loadSpendLedgerReadOnlyLocked() (*ProviderSpendLedger, error) {
	empty := &ProviderSpendLedger{Entries: []ProviderSpendEntry{}}
	if s.baseDir == "" {
		if s.spendLedgerLoaded && s.spendLedger != nil {
			return s.spendLedger, nil
		}
		s.spendLedger, s.spendLedgerLoaded = empty, true
		return empty, nil
	}
	curStat, sErr := statGlobalFile(s.baseDir, providerBudgetFileName)
	if sErr != nil {
		s.spendLedger, s.spendLedgerLoaded = nil, false
		return empty, ErrRuntimeConfigStorage
	}
	if s.spendLedgerLoaded && s.spendLedger != nil && curStat == s.spendLedgerStat {
		return s.spendLedger, nil
	}
	if !curStat.exists {
		s.spendLedger, s.spendLedgerLoaded, s.spendLedgerStat = empty, true, curStat
		return empty, nil
	}
	var loaded ProviderSpendLedger
	found, err := lessons.ReadGlobalJSONReadOnly(s.baseDir, providerBudgetFileName, ErrRuntimeConfigStorage, &loaded)
	if err != nil {
		s.spendLedger, s.spendLedgerLoaded = nil, false
		return empty, err
	}
	if !found {
		s.spendLedger, s.spendLedgerLoaded, s.spendLedgerStat = empty, true, globalFileStat{}
		return empty, nil
	}
	valid := make([]ProviderSpendEntry, 0, len(loaded.Entries))
	for _, e := range loaded.Entries {
		if e.TimestampUnix > 0 && clampPositive(e.CostUSD) > 0 {
			valid = append(valid, ProviderSpendEntry{TimestampUnix: e.TimestampUnix, Provider: spendProviderKey(e.Provider), CostUSD: roundMicroUSD(min(e.CostUSD, maxProviderHourlyCapUSD))})
		}
	}
	fresh := &ProviderSpendLedger{Entries: valid, UpdatedUTC: loaded.UpdatedUTC}
	s.spendLedger, s.spendLedgerLoaded, s.spendLedgerStat = fresh, true, curStat
	return fresh, nil
}

func summarizeRollingSpend(entries []ProviderSpendEntry, cutoff int64) (map[string]float64, map[string]int, []ProviderSpendEntry, float64) {
	spentByProv, countByProv := make(map[string]float64), make(map[string]int)
	active := make([]ProviderSpendEntry, 0, len(entries))
	var globalSpent float64
	for _, e := range entries {
		if e.TimestampUnix <= cutoff || e.CostUSD <= 0 {
			continue
		}
		spentByProv[e.Provider] += e.CostUSD
		countByProv[e.Provider]++
		globalSpent += e.CostUSD
		active = append(active, e)
	}
	return spentByProv, countByProv, active, roundMicroUSD(globalSpent)
}

func spendProviderKey(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "global"
	}
	return NormalizeProvider(raw)
}

func normalizeRoleModelKey(raw string) string {
	switch k := strings.ToLower(strings.TrimSpace(raw)); k {
	case RoleScout, RoleForager, RoleAlchemist, RoleCritic, RoleGuard, "wave1", "wave2", "default":
		return k
	}
	return ""
}

func sanitizeRuntimeConfig(in RuntimeConfig) RuntimeConfig {
	out := RuntimeConfig{EmergencyStop: in.EmergencyStop, UpdatedUTC: sanitizeRFC3339(in.UpdatedUTC)}
	for k, v := range in.RoleModels {
		if nk, nv := normalizeRoleModelKey(k), lessons.SanitizeSingleLine(v, 128); nk != "" && nv != "" {
			if out.RoleModels == nil {
				out.RoleModels = make(map[string]string, len(in.RoleModels))
			}
			out.RoleModels[nk] = nv
		}
	}
	for k, v := range in.ProviderHourlyCaps {
		if !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 {
			if out.ProviderHourlyCaps == nil {
				out.ProviderHourlyCaps = make(map[string]float64, len(in.ProviderHourlyCaps))
			}
			out.ProviderHourlyCaps[NormalizeProvider(k)] = roundMicroUSD(min(v, maxProviderHourlyCapUSD))
		}
	}
	return out
}

func parseEnvProviderCaps(raw string) map[string]float64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	rawMap := make(map[string]float64)
	if strings.HasPrefix(trimmed, "{") {
		_ = json.Unmarshal([]byte(trimmed), &rawMap)
	} else {
		for _, part := range strings.Split(trimmed, ",") {
			if kv := strings.SplitN(strings.TrimSpace(part), "=", 2); len(kv) == 2 {
				if v, err := strconv.ParseFloat(strings.TrimSpace(kv[1]), 64); err == nil {
					rawMap[kv[0]] = v
				}
			}
		}
	}
	return sanitizeRuntimeConfig(RuntimeConfig{ProviderHourlyCaps: rawMap}).ProviderHourlyCaps
}

func computeRetryAfterSec(entries []ProviderSpendEntry, filterProv string, deficitUSD float64, nowUnix int64) int {
	if len(entries) == 0 || deficitUSD <= 0 {
		return 60
	}
	sorted := slices.Clone(entries)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].TimestampUnix < sorted[j].TimestampUnix })
	var freed float64
	for _, e := range sorted {
		if (filterProv == "" || e.Provider == filterProv) && func() bool { freed += e.CostUSD; return freed+1e-9 >= deficitUSD }() {
			return max(1, int((e.TimestampUnix+providerBudgetWindowSec)-nowUnix))
		}
	}
	return providerBudgetWindowSec
}

func compactOldestSpendEntries(entries []ProviderSpendEntry, maxLen int) []ProviderSpendEntry {
	sort.Slice(entries, func(i, j int) bool { return entries[i].TimestampUnix < entries[j].TimestampUnix })
	overflow := min(len(entries), len(entries)-maxLen+len(canonicalProviders))
	rolled := make(map[string]ProviderSpendEntry)
	for _, e := range entries[:overflow] {
		cur := rolled[e.Provider]
		cur.Provider, cur.CostUSD, cur.TimestampUnix = e.Provider, roundMicroUSD(cur.CostUSD+e.CostUSD), max(cur.TimestampUnix, e.TimestampUnix)
		rolled[e.Provider] = cur
	}
	out := make([]ProviderSpendEntry, 0, maxLen)
	for _, prov := range canonicalProviders {
		if e, ok := rolled[prov]; ok {
			out = append(out, e)
		}
	}
	return append(out, entries[overflow:]...)
}

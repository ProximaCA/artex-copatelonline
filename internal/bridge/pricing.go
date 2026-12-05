package bridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ProximaCA/artex-copatelonline/internal/planner"
)

var (
	activePricingMu      sync.RWMutex
	activePricingCatalog []planner.ModelProfile
)

// SetActivePricingCatalog installs a merged pricing catalog override used by DefaultProfiles and ResolveProfile.
// Passing an empty slice clears the override and reverts to planner.DefaultCatalog.
func SetActivePricingCatalog(profiles []planner.ModelProfile) {
	activePricingMu.Lock()
	defer activePricingMu.Unlock()
	if len(profiles) == 0 {
		activePricingCatalog = nil
		return
	}
	activePricingCatalog = append([]planner.ModelProfile(nil), profiles...)
}

// DefaultProfiles returns a defensive copy of the active pricing catalog override when set, or planner.DefaultCatalog.
func DefaultProfiles() []planner.ModelProfile {
	activePricingMu.RLock()
	active := activePricingCatalog
	activePricingMu.RUnlock()
	if len(active) > 0 {
		return append([]planner.ModelProfile(nil), active...)
	}
	return planner.DefaultCatalog()
}

// ResolveProfile looks up a model profile by ID or model name from DefaultProfiles.
func ResolveProfile(idOrModel string) (planner.ModelProfile, bool) {
	key := strings.ToLower(strings.TrimSpace(idOrModel))
	if key == "" {
		return planner.ModelProfile{}, false
	}
	for _, p := range DefaultProfiles() {
		if strings.ToLower(strings.TrimSpace(p.ID)) == key || strings.ToLower(strings.TrimSpace(p.Model)) == key {
			return p, true
		}
	}
	return planner.ModelProfile{}, false
}

const (
	maxPricingFileBytes = 1 << 20 // 1 MiB
	maxPricingRatePerM  = 10_000.0
)

type rawPricingEntry struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	Model           string  `json:"model"`
	InputPerMillion float64 `json:"input_per_million"`
	OutPerMillion   float64 `json:"output_per_million"`
	PriceInputPerM  float64 `json:"price_input_per_m"`
	PriceOutputPerM float64 `json:"price_output_per_m"`
}

// LoadPricingOverrides loads validated ModelProfile pricing overrides from a regular non-symlink JSON file.
// It accepts either a top-level JSON array or an object containing a "profiles" array.
func LoadPricingOverrides(path string) ([]planner.ModelProfile, error) {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." {
		return nil, errors.New("pricing file path is required")
	}
	fi, err := os.Lstat(clean)
	if err != nil {
		return nil, fmt.Errorf("stat pricing file: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("pricing file must be a regular non-symlink file")
	}
	if fi.Size() > maxPricingFileBytes {
		return nil, errors.New("pricing file exceeds maximum allowed size")
	}
	f, err := os.Open(clean)
	if err != nil {
		return nil, fmt.Errorf("open pricing file: %w", err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxPricingFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read pricing file: %w", err)
	}
	if int64(len(raw)) > maxPricingFileBytes {
		return nil, errors.New("pricing file exceeds maximum allowed size")
	}

	var entries []rawPricingEntry
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("parse pricing array: %w", err)
		}
	} else {
		var env struct {
			Profiles []rawPricingEntry `json:"profiles"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, fmt.Errorf("parse pricing object: %w", err)
		}
		entries = env.Profiles
	}
	if len(entries) == 0 {
		return nil, errors.New("pricing file contains no model profiles")
	}

	out := make([]planner.ModelProfile, 0, len(entries))
	for i, e := range entries {
		id := strings.TrimSpace(e.ID)
		model := strings.TrimSpace(e.Model)
		if id == "" {
			id = model
		}
		if id == "" {
			return nil, fmt.Errorf("pricing entry %d missing id or model", i)
		}
		name := strings.TrimSpace(e.Name)
		if name == "" {
			name = id
		}
		if model == "" {
			model = id
		}
		inRate := e.InputPerMillion
		if inRate == 0 && e.PriceInputPerM != 0 {
			inRate = e.PriceInputPerM
		}
		outRate := e.OutPerMillion
		if outRate == 0 && e.PriceOutputPerM != 0 {
			outRate = e.PriceOutputPerM
		}
		if !isValidRate(inRate) || !isValidRate(outRate) {
			return nil, fmt.Errorf("pricing entry %q has invalid token rate", id)
		}
		out = append(out, planner.ModelProfile{
			ID:              id,
			Name:            name,
			Model:           model,
			InputPerMillion: inRate,
			OutPerMillion:   outRate,
			FromCatalog:     false,
		})
	}
	return out, nil
}

// MergePricingCatalog overlays overrides onto base by profile ID while preserving base ordering and appending new profiles.
func MergePricingCatalog(base, overrides []planner.ModelProfile) []planner.ModelProfile {
	if len(overrides) == 0 {
		return append([]planner.ModelProfile(nil), base...)
	}
	out := make([]planner.ModelProfile, 0, len(base)+len(overrides))
	idxByID := make(map[string]int, len(base))
	for _, p := range base {
		idxByID[p.ID] = len(out)
		out = append(out, p)
	}
	for _, ov := range overrides {
		if idx, exists := idxByID[ov.ID]; exists {
			out[idx] = ov
			continue
		}
		idxByID[ov.ID] = len(out)
		out = append(out, ov)
	}
	return out
}

func isValidRate(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= maxPricingRatePerM
}

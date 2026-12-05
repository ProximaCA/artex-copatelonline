package bridge

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/planner"
)

func TestLoadPricingOverridesFormatsAndMerge(t *testing.T) {
	dir := t.TempDir()

	// 1. Top-level array format.
	arrPath := filepath.Join(dir, "array.json")
	arrJSON := `[
		{"id":"fast-tier","name":"Fast Custom","model":"gemini-2.5-flash","input_per_million":0.15,"output_per_million":0.60},
		{"model":"claude-sonnet-4","price_input_per_m":3.0,"price_output_per_m":15.0}
	]`
	if err := os.WriteFile(arrPath, []byte(arrJSON), 0o600); err != nil {
		t.Fatalf("write array pricing file: %v", err)
	}
	profs, err := LoadPricingOverrides(arrPath)
	if err != nil {
		t.Fatalf("LoadPricingOverrides array: %v", err)
	}
	if len(profs) != 2 {
		t.Fatalf("expected 2 profiles, got %d", len(profs))
	}
	if profs[0].ID != "fast-tier" || profs[0].InputPerMillion != 0.15 || profs[0].OutPerMillion != 0.60 {
		t.Fatalf("unexpected profile[0]: %+v", profs[0])
	}
	if profs[1].ID != "claude-sonnet-4" || profs[1].Name != "claude-sonnet-4" || profs[1].InputPerMillion != 3.0 || profs[1].OutPerMillion != 15.0 {
		t.Fatalf("unexpected profile[1] alias fallback: %+v", profs[1])
	}

	// 2. Envelope {"profiles": [...]} format.
	objPath := filepath.Join(dir, "obj.json")
	objJSON := `{"profiles":[{"id":"deep-tier","model":"o3-pro","price_input_per_m":2.5,"price_output_per_m":12.5}]}`
	if err := os.WriteFile(objPath, []byte(objJSON), 0o600); err != nil {
		t.Fatalf("write object pricing file: %v", err)
	}
	objProfs, err := LoadPricingOverrides(objPath)
	if err != nil || len(objProfs) != 1 || objProfs[0].ID != "deep-tier" || objProfs[0].OutPerMillion != 12.5 {
		t.Fatalf("unexpected object profiles: %+v (err=%v)", objProfs, err)
	}

	// 3. MergePricingCatalog replaces matching IDs in place and appends new entries.
	base := []planner.ModelProfile{
		{ID: "fast-tier", Name: "Default Fast", Model: "old-fast", InputPerMillion: 0.5, OutPerMillion: 1.0, FromCatalog: true},
		{ID: "mid-tier", Name: "Default Mid", Model: "old-mid", InputPerMillion: 1.0, OutPerMillion: 2.0, FromCatalog: true},
	}
	merged := MergePricingCatalog(base, profs)
	if len(merged) != 3 {
		t.Fatalf("expected 3 merged profiles, got %d", len(merged))
	}
	if merged[0].ID != "fast-tier" || merged[0].Model != "gemini-2.5-flash" || merged[0].InputPerMillion != 0.15 {
		t.Fatalf("expected fast-tier overridden in place, got %+v", merged[0])
	}
	if merged[1].ID != "mid-tier" || merged[1].Model != "old-mid" {
		t.Fatalf("expected mid-tier preserved, got %+v", merged[1])
	}
	if merged[2].ID != "claude-sonnet-4" {
		t.Fatalf("expected new profile appended, got %+v", merged[2])
	}

	// 4. WR-01: SetActivePricingCatalog makes overrides active in DefaultProfiles, ResolveProfile, and standalone Client.
	t.Cleanup(func() { SetActivePricingCatalog(nil) })
	SetActivePricingCatalog(merged)
	if prof, ok := ResolveProfile("fast-tier"); !ok || prof.InputPerMillion != 0.15 {
		t.Fatalf("WR-01: ResolveProfile missed active pricing override: ok=%v prof=%+v", ok, prof)
	}
	standalone := NewClient("", "")
	cached := standalone.FetchProfilesCached(t.Context())
	if len(cached) != 3 || cached[0].InputPerMillion != 0.15 {
		t.Fatalf("WR-01: standalone FetchProfilesCached did not return active pricing catalog: %+v", cached)
	}
}

func TestLoadPricingOverridesValidationAndSymlinkRejection(t *testing.T) {
	dir := t.TempDir()

	if _, err := LoadPricingOverrides(""); err == nil {
		t.Fatalf("expected error on empty path")
	}

	// Reject symlinks cleanly.
	realFile := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realFile, []byte(`[{"id":"a","input_per_million":1,"output_per_million":2}]`), 0o600); err != nil {
		t.Fatalf("write real file: %v", err)
	}
	linkFile := filepath.Join(dir, "link.json")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := LoadPricingOverrides(linkFile); err == nil {
		t.Fatalf("expected symlink pricing file to be rejected")
	}

	cases := []struct {
		name string
		body string
	}{
		{"empty_array", `[]`},
		{"missing_id_and_model", `[{"name":"unnamed","input_per_million":1,"output_per_million":1}]`},
		{"negative_input", `[{"id":"bad","input_per_million":-0.5,"output_per_million":1}]`},
		{"negative_alias_input", `[{"id":"bad-alias","price_input_per_m":-1.0,"price_output_per_m":1}]`},
		{"excessive_output", `[{"id":"huge","input_per_million":1,"output_per_million":99999}]`},
	}
	for _, tc := range cases {
		p := filepath.Join(dir, tc.name+".json")
		if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
			t.Fatalf("write %s: %v", tc.name, err)
		}
		if _, err := LoadPricingOverrides(p); err == nil {
			t.Fatalf("case %s: expected validation error, got nil", tc.name)
		}
	}
}

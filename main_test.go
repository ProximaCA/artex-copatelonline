package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/cli"
)

func TestCLISubcommandsAndValidationBounds(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := cli.Run([]string{"version"}, "v1.0.0", &out, &errBuf); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(out.String(), "artex-copatelonline v1.0.0") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	if err := cli.Run([]string{"plan", "--target", "https://api.example.com", "--budget", "1000", "--max-workers", "12", "--json"}, "v1.0.0", &out, &errBuf); err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	if !strings.Contains(out.String(), `"regime": "abundance"`) {
		t.Fatalf("expected abundance JSON plan, got %s", out.String())
	}

	// Negative budget and invalid port must be rejected cleanly.
	if err := cli.Run([]string{"plan", "--budget", "-5"}, "v1.0.0", &out, &errBuf); err == nil {
		t.Fatalf("expected negative budget to fail")
	}
	if err := cli.Run([]string{"serve", "--port", "70000"}, "v1.0.0", &out, &errBuf); err == nil {
		t.Fatalf("expected invalid port to fail")
	}

	tmp := t.TempDir()
	skillPath := filepath.Join(tmp, "skills", "copatel", "SKILL.md")
	out.Reset()
	if err := cli.Run([]string{"skill", "--out", skillPath}, "v1.0.0", &out, &errBuf); err != nil {
		t.Fatalf("skill failed: %v", err)
	}
	raw, err := os.ReadFile(skillPath)
	if err != nil || !strings.Contains(string(raw), "Copatel MatrixGuard Protocol") {
		t.Fatalf("unexpected skill output: %v", err)
	}

	evPath := filepath.Join(tmp, "evidence.json")
	_ = os.WriteFile(evPath, []byte(`{"target_url":"https://vault.example.com","layer":"L4_SUPPLY_ACCESS","method":"M3_LOGIC_CHAIN","http_method":"GET","status_code":200,"request_raw":"GET / HTTP/1.1","response_body":"{\"vault_token\":\"s.ok\"}"}`), 0o600)
	out.Reset()
	if err := cli.Run([]string{"validate", "--input", evPath}, "v1.0.0", &out, &errBuf); err != nil {
		t.Fatalf("validate failed: %v", err)
	}
}

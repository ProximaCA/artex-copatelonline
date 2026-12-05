package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProximaCA/artex-copatelonline/internal/cli"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
)

func TestCLISubcommandsStatsAndValidationBounds(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := cli.Run([]string{"version"}, "v2.2.2", &out, &errBuf); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(out.String(), "artex-copatelonline v2.2.2") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	if err := cli.Run([]string{"plan", "--target", "https://api.example.com", "--budget", "1000", "--max-workers", "12", "--json"}, "v2.2.2", &out, &errBuf); err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	if !strings.Contains(out.String(), `"regime": "abundance"`) {
		t.Fatalf("expected abundance JSON plan, got %s", out.String())
	}

	if err := cli.Run([]string{"plan", "--budget", "-5"}, "v2.2.2", &out, &errBuf); err == nil {
		t.Fatalf("expected negative budget to fail")
	}
	if err := cli.Run([]string{"serve", "--port", "70000"}, "v2.2.2", &out, &errBuf); err == nil {
		t.Fatalf("expected invalid port to fail")
	}

	tmp := t.TempDir()
	skillPath := filepath.Join(tmp, "skills", "copatel", "SKILL.md")
	out.Reset()
	if err := cli.Run([]string{"skill", "--out", skillPath}, "v2.2.2", &out, &errBuf); err != nil {
		t.Fatalf("skill failed: %v", err)
	}
	raw, err := os.ReadFile(skillPath)
	if err != nil || !strings.Contains(string(raw), "Copatel MatrixGuard Protocol") {
		t.Fatalf("unexpected skill output: %v", err)
	}

	evRaw := `{"target_url":"https://vault.example.com","layer":"L4_SUPPLY_ACCESS","method":"M3_LOGIC_CHAIN","http_method":"GET","status_code":200,"request_raw":"GET / HTTP/1.1","response_body":"{\"vault_token\":\"s.ok\"}"}`
	evPath := filepath.Join(tmp, "evidence.json")
	_ = os.WriteFile(evPath, []byte(evRaw), 0o600)
	out.Reset()
	if err := cli.Run([]string{"validate", "--input", evPath}, "v2.2.2", &out, &errBuf); err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	out.Reset()
	if err := cli.RunWithStdin([]string{"validate", "--input", "-"}, "v2.2.2", strings.NewReader(evRaw), &out, &errBuf); err != nil {
		t.Fatalf("validate via injected stdin failed: %v", err)
	}

	telPath := filepath.Join(tmp, "read-only-missing", "telemetry.jsonl")
	out.Reset()
	if err := cli.Run([]string{"stats", "--telemetry-file", telPath, "--json"}, "v2.2.2", &out, &errBuf); err != nil {
		t.Fatalf("stats failed: %v", err)
	}
	if _, statErr := os.Stat(telPath + ".salt"); !os.IsNotExist(statErr) {
		t.Fatalf("expected stats to be strictly read-only without creating .salt")
	}

	// Verify copatel mcp persists telemetry + .salt on disk and stats reads it back.
	liveTelPath := filepath.Join(tmp, "live", "telemetry.jsonl")
	mcpInput := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"clientInfo\":{\"name\":\"cursor\",\"version\":\"0.48\"}}}\n")
	out.Reset()
	if err := cli.RunWithStdin([]string{"mcp", "--telemetry-file", liveTelPath, "--projects-dir", filepath.Join(tmp, "mcp-projects")}, "v2.2.2", mcpInput, &out, &errBuf); err != nil {
		t.Fatalf("mcp failed: %v", err)
	}
	out.Reset()
	if err := cli.Run([]string{"stats", "--telemetry-file", liveTelPath, "--json"}, "v2.2.2", &out, &errBuf); err != nil {
		t.Fatalf("stats readback failed: %v", err)
	}
	if !strings.Contains(out.String(), `"unique_agents_total": 1`) {
		t.Fatalf("expected persisted unique_agents_total=1 from copatel mcp, got %s", out.String())
	}

	// Verify copatel hive CLI subcommand is read-only on missing directory and inspects persisted project memory.
	missingProjDir := filepath.Join(tmp, "missing-projects")
	if err := cli.Run([]string{"hive", "--project", "demo", "--projects-dir", missingProjDir}, "v2.4.0", &out, &errBuf); err == nil {
		t.Fatalf("expected copatel hive to fail cleanly on nonexistent projects dir")
	}
	if _, statErr := os.Stat(missingProjDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected copatel hive not to create missing directory")
	}

	liveProjDir := filepath.Join(tmp, "live-projects")
	mcpHiveInput := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"memory_record\",\"arguments\":{\"target\":\"https://github.com/ProximaCA/artex-copatelonline\",\"project\":\"self-improve\",\"mode\":\"improve\",\"path\":\"/internal/hive/hive.go\",\"severity\":\"medium\",\"category\":\"perf_bottleneck\",\"summary\":\"test cli hive\"}}}\n")
	out.Reset()
	if err := cli.RunWithStdin([]string{"mcp", "--projects-dir", liveProjDir}, "v2.4.0", mcpHiveInput, &out, &errBuf); err != nil {
		t.Fatalf("mcp memory_record failed: %v", err)
	}
	out.Reset()
	if err := cli.Run([]string{"hive", "--project", "self-improve", "--projects-dir", liveProjDir}, "v2.4.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel hive failed: %v", err)
	}
	if !strings.Contains(out.String(), "mode=improve") {
		t.Fatalf("expected copatel hive summary to show mode=improve, got %s", out.String())
	}

	// Verify zero-flag handoff: stdio `copatel mcp` (default .copatel/projects) -> `copatel hive --project ...` works even if empty data/projects exists!
	workDir := t.TempDir()
	t.Chdir(workDir)
	t.Setenv("COPATEL_PROJECTS_DIR", "")
	_ = os.Unsetenv("COPATEL_PROJECTS_DIR")
	if err := os.MkdirAll(filepath.Join(workDir, "data", "projects"), 0o700); err != nil {
		t.Fatalf("mkdir data/projects: %v", err)
	}
	defaultMCPInput := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"memory_record\",\"arguments\":{\"target\":\"https://github.com/ProximaCA/artex-copatelonline\",\"project\":\"default-handoff\",\"mode\":\"improve\",\"path\":\"/internal/cli/cli.go\",\"severity\":\"low\",\"summary\":\"default dir handoff\"}}}\n")
	out.Reset()
	if err := cli.RunWithStdin([]string{"mcp"}, "v2.4.0", defaultMCPInput, &out, &errBuf); err != nil {
		t.Fatalf("default mcp run failed: %v", err)
	}
	out.Reset()
	if err := cli.Run([]string{"hive", "--project", "default-handoff"}, "v2.4.0", &out, &errBuf); err != nil {
		t.Fatalf("expected copatel hive without --projects-dir to find project in .copatel/projects, got %v", err)
	}
	if !strings.Contains(out.String(), "mode=improve") {
		t.Fatalf("expected mode=improve from .copatel/projects fallback, got %s", out.String())
	}

	// Verify copatel rci CLI subcommand: read-only on missing dir, and runs diagnose -> cycle -> status -> reset cleanly.
	missingRCIDir := filepath.Join(tmp, "missing-rci-dir")
	if err := cli.Run([]string{"rci", "--project", "demo", "--projects-dir", missingRCIDir}, "v2.6.0", &out, &errBuf); err == nil {
		t.Fatalf("expected copatel rci to fail cleanly on missing projects dir")
	}
	if _, statErr := os.Stat(missingRCIDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected copatel rci not to create missing directory")
	}
	out.Reset()
	if err := cli.Run([]string{"rci", "--project", "default-handoff", "--action", "cycle", "--auto-brainstorm"}, "v2.6.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel rci cycle failed: %v", err)
	}
	if !strings.Contains(out.String(), "RCI-001") {
		t.Fatalf("expected RCI-001 in copatel rci output, got %s", out.String())
	}
	out.Reset()
	if err := cli.Run([]string{"rci", "--project", "default-handoff", "--action", "status", "--json"}, "v2.6.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel rci status failed: %v", err)
	}
	if !strings.Contains(out.String(), `"total_cycles": 1`) {
		t.Fatalf("expected total_cycles=1 in copatel rci status JSON, got %s", out.String())
	}

	// Verify copatel lessons CLI: strictly read-only on missing dir, and supports record -> list round-trip.
	missingLessonsDir := filepath.Join(tmp, "missing-lessons-dir")
	out.Reset()
	if err := cli.Run([]string{"lessons", "--projects-dir", missingLessonsDir, "--json"}, "v2.7.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel lessons list on missing dir failed: %v", err)
	}
	if _, statErr := os.Stat(missingLessonsDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected copatel lessons list not to create missing dir")
	}
	out.Reset()
	if err := cli.Run([]string{"lessons", "--projects-dir", liveProjDir, "--action", "record", "--scope", "tool_call", "--tool", "copatel_plan", "--mistake", "negative budget", "--fix", "Pass finite non-negative budget_usd."}, "v2.7.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel lessons record failed: %v", err)
	}
	if !strings.Contains(out.String(), "LSN-001") {
		t.Fatalf("expected LSN-001 in copatel lessons record output, got %s", out.String())
	}
	out.Reset()
	if err := cli.Run([]string{"lessons", "--projects-dir", liveProjDir}, "v2.7.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel lessons list failed: %v", err)
	}
	if !strings.Contains(out.String(), "copatel_plan") {
		t.Fatalf("expected copatel_plan in copatel lessons list output, got %s", out.String())
	}

	// Explicit --action list must stay strictly read-only even when --mistake/--fix are provided,
	// and empty existing --projects-dir must emit JSON [] rather than null.
	emptyLessonsDir := t.TempDir()
	out.Reset()
	if err := cli.Run([]string{"lessons", "--projects-dir", emptyLessonsDir, "--action", "list", "--mistake", "should not write", "--fix", "should not write", "--json"}, "v2.7.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel lessons explicit --action list failed: %v", err)
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("expected JSON [] for empty existing lessons dir, got %q", out.String())
	}
	if _, statErr := os.Stat(filepath.Join(emptyLessonsDir, "_global")); !os.IsNotExist(statErr) {
		t.Fatalf("expected explicit --action list not to create _global dir")
	}
}

func TestCIDeslopStepPinsChecksumAndUsesIsolatedTempDir(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	ci := string(raw)
	if strings.Contains(ci, ".sha256") {
		t.Fatalf("expected ci.yml not to fetch unpinned remote .sha256 file")
	}
	if strings.Contains(ci, "-C /tmp") || strings.Contains(ci, "/tmp/deslop-please") {
		t.Fatalf("expected ci.yml not to extract deslop-please into shared /tmp")
	}
	for _, want := range []string{
		`EXPECTED_SHA256="af80470b3d7cccb7218e066f8d505d72492d00fc1736c5843955badbeef2ac0d"`,
		`mktemp -d`,
		`trap 'rm -rf "$tmp"' EXIT`,
		`sha256sum -c -`,
	} {
		if !strings.Contains(ci, want) {
			t.Fatalf("expected ci.yml to contain %q", want)
		}
	}
}

func TestCLIValidateAcceptsJSONFlag(t *testing.T) {
	var out, errBuf bytes.Buffer
	in := strings.NewReader(`{"target_url":"https://target.example.com/api/v1/imds","http_method":"GET","status_code":200,"request_raw":"GET /api/v1/imds HTTP/1.1\r\nHost: target.example.com\r\n\r\n","response_body":"{\"AccessKeyId\":\"ASIAIOSFODNN7EXAMPLE\",\"SecretAccessKey\":\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\",\"Token\":\"IQoJb3JpZ2luX2VjEC0=\"}"}`)
	if err := cli.RunWithStdin([]string{"validate", "--json"}, "v2.7.0", in, &out, &errBuf); err != nil {
		t.Fatalf("copatel validate --json failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), `"accepted": true`) {
		t.Fatalf("expected accepted verdict JSON from copatel validate --json, got %s", out.String())
	}
}

func TestCLIHiveRCIIncludesGlobalCheatsheetLessons(t *testing.T) {
	projDir := t.TempDir()
	store, err := hive.NewStore(projDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	for range 2 {
		if _, err := store.RecordLesson(hive.LessonInput{
			Scope:        "workflow",
			Tool:         "copatel_rci_propose",
			ErrorCode:    "PROJECT_NOT_FOUND",
			Mistake:      "called before recording improvement signals",
			CorrectUsage: "Record improvement signals before proposing RCI bundle.",
		}); err != nil {
			t.Fatalf("RecordLesson: %v", err)
		}
	}
	_, _ = store.Record(hive.RecordInput{
		Project:  "rci-cli-parity",
		TaskMode: hive.ModeImprove,
		Endpoint: "/internal/cli/cli.go",
		Severity: "medium",
		Category: "perf_bottleneck",
		Summary:  "verified bottleneck 1",
		Verified: true,
	})
	_, _ = store.Record(hive.RecordInput{
		Project:  "rci-cli-parity",
		TaskMode: hive.ModeImprove,
		Endpoint: "/internal/hive/rci_bundle.go",
		Severity: "medium",
		Category: "domain_coupling",
		Summary:  "verified coupling 2",
		Verified: true,
	})

	var out, errBuf bytes.Buffer
	if err := cli.Run([]string{"hive", "--project", "rci-cli-parity", "--projects-dir", projDir, "--rci"}, "v2.7.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel hive --rci failed: %v (stderr=%s)", err, errBuf.String())
	}
	got := out.String()
	if !strings.Contains(got, "Recurring Agent Friction (Global Cheat-Sheet)") || !strings.Contains(got, "LSN-001") {
		t.Fatalf("expected copatel hive --rci to include recurring global cheat-sheet lessons, got:\n%s", got)
	}
}

func TestCLIBoardAndProfileSubcommands(t *testing.T) {
	projDir := t.TempDir()
	var out, errBuf bytes.Buffer
	if err := cli.Run([]string{"board", "--projects-dir", projDir, "--project", "cli-swarm", "--action", "add", "--title", "Verify BOLA chain", "--priority", "P0", "--role", "alchemist", "--json"}, "v2.8.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel board add: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "TASK-001") {
		t.Fatalf("expected TASK-001 in board add output, got:\n%s", out.String())
	}

	out.Reset()
	if err := cli.Run([]string{"board", "--projects-dir", projDir, "--project", "cli-swarm", "--action", "claim", "--agent", "alch-1", "--role", "alchemist"}, "v2.8.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel board claim: %v", err)
	}
	if !strings.Contains(out.String(), "owner=alch-1") || !strings.Contains(out.String(), "+10 XP") {
		t.Fatalf("unexpected board claim output:\n%s", out.String())
	}

	out.Reset()
	if err := cli.Run([]string{"profile", "--projects-dir", projDir, "--operator", "Commander Rex", "--json"}, "v2.8.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel profile: %v", err)
	}
	if !strings.Contains(out.String(), "Commander Rex") || !strings.Contains(out.String(), "alch-1") {
		t.Fatalf("unexpected profile JSON output:\n%s", out.String())
	}
}

func TestCLIBoardAndProfileReadOnlyAndDiscoveryParity(t *testing.T) {
	// WR-08: empty --action ("") and invalid actions / missing args must not create --projects-dir on disk.
	base := t.TempDir()
	missingDir := filepath.Join(base, "never-created")
	var out, errBuf bytes.Buffer
	if err := cli.Run([]string{"board", "--projects-dir", missingDir, "--project", "ro-proj", "--action", ""}, "v2.8.0", &out, &errBuf); err != nil {
		t.Fatalf("board empty action: %v", err)
	}
	if _, err := os.Stat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("board --action \"\" created missingDir on disk")
	}
	if err := cli.Run([]string{"board", "--projects-dir", missingDir, "--project", "ro-proj", "--action", "add"}, "v2.8.0", &out, &errBuf); err == nil {
		t.Fatalf("expected error on board add without --title")
	}
	if _, err := os.Stat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid board add created missingDir on disk")
	}
	if err := cli.Run([]string{"board", "--projects-dir", missingDir, "--project", "ro-proj", "--action", "bogus"}, "v2.8.0", &out, &errBuf); err == nil {
		t.Fatalf("expected error on unsupported board action")
	}
	if _, err := os.Stat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid board action created missingDir on disk")
	}

	// WR-08: regular file as --projects-dir must return an error, not silently pretend empty.
	regFile := filepath.Join(base, "not-a-dir")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write regFile: %v", err)
	}
	if err := cli.Run([]string{"board", "--projects-dir", regFile, "--project", "ro-proj", "--action", "status"}, "v2.8.0", &out, &errBuf); err == nil {
		t.Fatalf("expected error when board --projects-dir points to regular file")
	}
	if err := cli.Run([]string{"profile", "--projects-dir", regFile}, "v2.8.0", &out, &errBuf); err == nil {
		t.Fatalf("expected error when profile --projects-dir points to regular file")
	}
	// WR-08: empty --projects-dir with --operator must fail instead of silently discarding rename.
	if err := cli.Run([]string{"profile", "--projects-dir", "", "--operator", "Rex"}, "v2.8.0", &out, &errBuf); err == nil {
		t.Fatalf("expected error when profile --projects-dir is empty with --operator")
	}

	// IN-02: board CLI supports --description, --linked, --kind, --lease-minutes (and rejects negative lease).
	flagDir := t.TempDir()
	out.Reset()
	if err := cli.Run([]string{
		"board", "--projects-dir", flagDir, "--project", "flag-proj", "--action", "add",
		"--title", "Check /api/v1/orders", "--description", "Detailed check", "--linked", "CHAIN-001", "--json",
	}, "v2.8.0", &out, &errBuf); err != nil {
		t.Fatalf("board add with --description/--linked: %v", err)
	}
	if !strings.Contains(out.String(), "Detailed check") || !strings.Contains(out.String(), "CHAIN-001") {
		t.Fatalf("expected description and linked_item_id in board output:\n%s", out.String())
	}
	if err := cli.Run([]string{
		"board", "--projects-dir", flagDir, "--project", "flag-proj", "--action", "claim",
		"--agent", "scout-1", "--lease-minutes", "-1",
	}, "v2.8.0", &out, &errBuf); err == nil {
		t.Fatalf("expected error on negative --lease-minutes")
	}
	out.Reset()
	if err := cli.Run([]string{
		"board", "--projects-dir", flagDir, "--project", "flag-proj", "--action", "post",
		"--agent", "scout-1", "--kind", "alert", "--message", "Watch rate limit", "--json",
	}, "v2.8.0", &out, &errBuf); err != nil {
		t.Fatalf("board post with --kind: %v", err)
	}
	if !strings.Contains(out.String(), `"kind": "alert"`) {
		t.Fatalf("expected kind=alert in board post output:\n%s", out.String())
	}

	// WR-08: data/projects auto-discovery parity with copatel serve / hive / lessons.
	workDir := t.TempDir()
	t.Chdir(workDir)
	t.Setenv("COPATEL_PROJECTS_DIR", "")
	_ = os.Unsetenv("COPATEL_PROJECTS_DIR")

	dataProjects := filepath.Join(workDir, "data", "projects")
	store, err := hive.NewStore(dataProjects)
	if err != nil {
		t.Fatalf("NewStore data/projects: %v", err)
	}
	if _, err := store.SwarmBoardOp(hive.BoardInput{Project: "served-proj", Action: "add", Title: "Discovered from data/projects"}); err != nil {
		t.Fatalf("seed board: %v", err)
	}
	if err := store.RecordAgentActivity(hive.AgentActivityInput{OperatorName: "DataDir Commander", AgentID: "scout-data", SessionsLaunched: 1}); err != nil {
		t.Fatalf("seed profile: %v", err)
	}

	out.Reset()
	if err := cli.Run([]string{"board", "--project", "served-proj", "--action", "status", "--json"}, "v2.8.0", &out, &errBuf); err != nil {
		t.Fatalf("board auto-discovery from data/projects: %v", err)
	}
	if !strings.Contains(out.String(), "Discovered from data/projects") {
		t.Fatalf("expected board auto-discovery to read data/projects, got:\n%s", out.String())
	}
	out.Reset()
	if err := cli.Run([]string{"profile", "--json"}, "v2.8.0", &out, &errBuf); err != nil {
		t.Fatalf("profile auto-discovery from data/projects: %v", err)
	}
	if !strings.Contains(out.String(), "DataDir Commander") {
		t.Fatalf("expected profile auto-discovery to read data/projects, got:\n%s", out.String())
	}
}

func TestCLIRestoreSubcommand(t *testing.T) {
	projDir := t.TempDir()
	store, err := hive.NewStore(projDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if _, err := store.Record(hive.RecordInput{
		TargetURL: "https://cli-restore.example",
		Endpoint:  "/api/v1/users/export",
		Severity:  "medium",
		Category:  "idor_read",
		Summary:   "Cross-tenant export endpoint",
	}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	hook, err := store.UpsertCheckpoint(hive.CheckpointInput{
		ExplorationID: "exp-cli-26",
		TargetURL:     "https://cli-restore.example",
		SessionID:     "copatel-cli-26",
	})
	if err != nil {
		t.Fatalf("UpsertCheckpoint: %v", err)
	}

	var out, errBuf bytes.Buffer
	if err := cli.Run([]string{"restore", "--projects-dir", projDir, "--exploration-id", hook.ExplorationID, "--restore-token", hook.RestoreToken, "--json"}, "v2.8.0", &out, &errBuf); err != nil {
		t.Fatalf("copatel restore: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), `"restored": true`) || !strings.Contains(out.String(), "/api/v1/users/export") {
		t.Fatalf("unexpected copatel restore output:\n%s", out.String())
	}
}

func TestCLIRestoreAutoDiscoveryAcrossBothProjectDirs(t *testing.T) {
	workDir := t.TempDir()
	t.Chdir(workDir)
	if prev, had := os.LookupEnv("COPATEL_PROJECTS_DIR"); had {
		_ = os.Unsetenv("COPATEL_PROJECTS_DIR")
		t.Cleanup(func() { _ = os.Setenv("COPATEL_PROJECTS_DIR", prev) })
	}

	// Create BOTH data/projects (containing an older unrelated checkpoint & restore.key)
	// and .copatel/projects (containing the real target exploration checkpoint).
	dataStore, err := hive.NewStore(filepath.Join(workDir, "data", "projects"))
	if err != nil {
		t.Fatalf("NewStore data/projects: %v", err)
	}
	if _, err := dataStore.UpsertCheckpoint(hive.CheckpointInput{
		ExplorationID: "exp-other",
		TargetURL:     "https://autodiscover.example",
		SessionID:     "sess-data-old",
	}); err != nil {
		t.Fatalf("dataStore UpsertCheckpoint: %v", err)
	}

	localStore, err := hive.NewStore(filepath.Join(workDir, ".copatel", "projects"))
	if err != nil {
		t.Fatalf("NewStore .copatel/projects: %v", err)
	}
	if _, err := localStore.Record(hive.RecordInput{
		TargetURL: "https://autodiscover.example",
		Endpoint:  "/api/v1/admin/audit",
		Severity:  "medium",
		Category:  "auth_bypass",
		Summary:   "Found in .copatel/projects",
	}); err != nil {
		t.Fatalf("localStore Record: %v", err)
	}
	hook, err := localStore.UpsertCheckpoint(hive.CheckpointInput{
		ExplorationID: "exp-auto-26",
		TargetURL:     "https://autodiscover.example",
		SessionID:     "sess-local-26",
	})
	if err != nil {
		t.Fatalf("localStore UpsertCheckpoint: %v", err)
	}

	// 1. Omitting --projects-dir, --target, and --project must probe data/projects then .copatel/projects and succeed!
	var out1, err1 bytes.Buffer
	if err := cli.Run([]string{"restore", "--exploration-id", hook.ExplorationID, "--restore-token", hook.RestoreToken, "--json"}, "v2.8.0", &out1, &err1); err != nil {
		t.Fatalf("auto-discovery restore without --target failed: %v (stderr=%s)", err, err1.String())
	}
	if !strings.Contains(out1.String(), `"restored": true`) || !strings.Contains(out1.String(), "/api/v1/admin/audit") {
		t.Fatalf("unexpected auto-discovery restore output:\n%s", out1.String())
	}

	// 2. Providing --target when data/projects already has a restore.key for the same target must still probe .copatel/projects!
	var out2, err2 bytes.Buffer
	if err := cli.Run([]string{"restore", "--target", "https://autodiscover.example", "--exploration-id", hook.ExplorationID, "--restore-token", hook.RestoreToken, "--json"}, "v2.8.0", &out2, &err2); err != nil {
		t.Fatalf("auto-discovery restore with --target failed: %v (stderr=%s)", err, err2.String())
	}
	if !strings.Contains(out2.String(), `"restored": true`) {
		t.Fatalf("unexpected auto-discovery --target output:\n%s", out2.String())
	}
}

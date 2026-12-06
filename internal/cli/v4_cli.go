package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/cli/proxy"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

const (
	defaultProxyListenAddr = "127.0.0.1:8890"
	defaultProxyRPS        = 25.0
	maxInitConfigBytes     = 1 << 20 // 1 MiB
)

type rciBundleProvenance struct {
	BundlePath      string `json:"bundle_path"`
	Verified        bool   `json:"verified"`
	ReceiptsChecked int    `json:"receipts_checked"`
	AcceptedCount   int    `json:"accepted_count"`
	ChainMerkleRoot string `json:"chain_merkle_root"`
	SignerPubKey    string `json:"signer_pubkey"`
	ElapsedMicros   int64  `json:"elapsed_us"`
}

type rciProposalReport struct {
	ProjectSlug   string              `json:"project_slug,omitempty"`
	Before        rciBundleProvenance `json:"before_bundle"`
	After         rciBundleProvenance `json:"after_bundle"`
	AcceptedDelta int                 `json:"accepted_delta"`
	UpstreamRCI2  *hive.RCIBundle     `json:"upstream_rci2,omitempty"`
}

func runProxy(args []string, stdout, stderr io.Writer) error {
	p, token, err := buildProxyFromArgs(args, stderr)
	if err != nil {
		return err
	}
	addr, err := p.Start()
	if err != nil {
		return err
	}
	defer func() { _ = p.Close() }()

	_, _ = fmt.Fprintf(stdout, "copatel proxy listening on http://%s\n", addr)
	_, _ = fmt.Fprintf(stderr, "wire proxy capture API: http://%s/__wire/captures/{id}\nAuthorization: Bearer %s\n", addr, token)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

func buildProxyFromArgs(args []string, stderr io.Writer) (*proxy.Proxy, string, error) {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", defaultProxyListenAddr, "loopback listen address (127.0.0.1:<port>)")
	allowHosts := fs.String("allow-hosts", os.Getenv("COPATEL_PROXY_ALLOW_HOSTS"), "optional comma-separated allowed target hosts (supports *.domain)")
	allowLoopback := fs.Bool("allow-loopback", false, "allow proxying to loopback targets (disabled by default for SSRF defense)")
	allowPrivate := fs.Bool("allow-private", false, "allow proxying to RFC1918 private-network staging/Docker targets (cloud metadata link-local remains blocked)")
	rps := fs.Float64("rps", defaultProxyRPS, "maximum sliding-window requests per second (0 disables)")
	maxCaptures := fs.Int("max-captures", 0, "maximum in-memory wire captures retained (default 512, max 8192)")
	dedup := fs.Bool("dedup", false, "enable swarm-wide idempotent GET/HEAD response deduplication cache")
	dedupTTL := fs.Duration("dedup-ttl", 60*time.Second, "TTL for proxy swarm dedup cache entries")
	autoProofProj := fs.String("auto-proof-project", "", "optional project slug for background wire-attested cpr2 auto-proof sealing (requires --data-dir)")
	token := fs.String("token", apperr.FirstNonEmpty(os.Getenv("COPATEL_PROXY_TOKEN"), os.Getenv("COPATEL_ADMIN_TOKEN")), "bearer token protecting /__wire/captures/{id} (auto-generated if empty)")
	dataDir := fs.String("data-dir", os.Getenv("COPATEL_PROJECTS_DIR"), "optional Copatel projects/data directory for Provider $/hour Stop-Cock enforcement")
	provider := fs.String("provider", "global", "provider key for rolling $/hour budget stop-cock")
	estCost := fs.Float64("est-cost", 0, "estimated per-request USD cost for provider stop-cock")
	if err := fs.Parse(args); err != nil {
		return nil, "", err
	}
	if math.IsNaN(*rps) || math.IsInf(*rps, 0) || *rps < 0 {
		return nil, "", errors.New("proxy --rps must be a finite non-negative number")
	}
	if *maxCaptures < 0 || *maxCaptures > 8192 {
		return nil, "", errors.New("proxy --max-captures must be between 0 and 8192")
	}
	if *dedupTTL < 0 {
		return nil, "", errors.New("proxy --dedup-ttl must be non-negative")
	}
	if strings.TrimSpace(*autoProofProj) != "" && strings.TrimSpace(*dataDir) == "" {
		return nil, "", errors.New("proxy --auto-proof-project requires --data-dir (or COPATEL_PROJECTS_DIR)")
	}
	if math.IsNaN(*estCost) || math.IsInf(*estCost, 0) || *estCost < 0 {
		return nil, "", errors.New("proxy --est-cost must be a finite non-negative number")
	}

	adminTok := strings.TrimSpace(*token)
	if adminTok == "" {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return nil, "", errors.New("proxy failed to generate ephemeral bearer token")
		}
		adminTok = hex.EncodeToString(raw)
		_, _ = fmt.Fprintf(stderr, "copatel proxy generated ephemeral token: %s\n", adminTok)
	}

	var hv *hive.Store
	if cleanDir := strings.TrimSpace(*dataDir); cleanDir != "" {
		store, err := hive.NewStore(cleanDir)
		if err != nil {
			return nil, "", fmt.Errorf("proxy init data-dir: %w", err)
		}
		hv = store
	}

	p, err := proxy.New(proxy.Config{
		ListenAddr:        strings.TrimSpace(*listen),
		AdminToken:        adminTok,
		AllowedHosts:      splitCommaTrimmed(*allowHosts),
		AllowLoopback:     *allowLoopback,
		AllowPrivate:      *allowPrivate,
		MaxRPS:            *rps,
		MaxCaptures:       *maxCaptures,
		EnableDedup:       *dedup,
		DedupTTL:          *dedupTTL,
		AutoProofProject:  strings.TrimSpace(*autoProofProj),
		Hive:              hv,
		Provider:          strings.TrimSpace(*provider),
		EstRequestCostUSD: *estCost,
	})
	if err != nil {
		return nil, "", err
	}
	return p, adminTok, nil
}

func runExportReport(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("export-report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "path to proof bundle JSON file (use '-' for stdin)")
	format := fs.String("format", "sarif", "output report format: sarif | h1 | ghsa | md")
	outPath := fs.String("out", "", "optional output file path (writes to stdout when empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	target := strings.TrimSpace(*bundlePath)
	if target == "" && fs.NArg() > 0 {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if target == "" {
		return errors.New("export-report requires --bundle <path> (or '-' for stdin)")
	}
	bundle, err := loadAndDecodeBundle(target, stdin)
	if err != nil {
		return err
	}

	var outBytes []byte
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "sarif":
		raw, err := proof.ExportSARIF(bundle)
		if err != nil {
			return fmt.Errorf("export sarif: %w", err)
		}
		if len(raw) == 0 || raw[len(raw)-1] != '\n' {
			raw = append(raw, '\n')
		}
		outBytes = raw
	case "h1", "hackerone", "md", "markdown":
		outBytes = []byte(proof.ExportHackerOneMarkdown(bundle))
	case "ghsa", "github":
		outBytes = []byte(proof.ExportGHSAMarkdown(bundle))
	default:
		return fmt.Errorf("invalid --format %q (expected sarif, h1, ghsa, or md)", *format)
	}

	cleanOut := strings.TrimSpace(*outPath)
	if cleanOut == "" {
		_, err := stdout.Write(outBytes)
		return err
	}
	cleanOut = filepath.Clean(cleanOut)
	if fi, err := os.Lstat(cleanOut); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("export-report refusing to write through symlink")
	}
	if err := apperr.WriteFileAtomic(cleanOut, outBytes, 0o600); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	_, _ = fmt.Fprintf(stdout, "wrote %s (%d bytes)\n", cleanOut, len(outBytes))
	return nil
}

func runInit(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	client := fs.String("client", "all", "target MCP client: claude | cursor | codex | antigravity | all")
	writeFlag := fs.Bool("write", false, "write config file(s) atomically with .bak backup (prints JSON only by default)")
	binaryFlag := fs.String("binary", "", "optional explicit absolute path to copatel binary")
	configDir := fs.String("config-dir", "", "optional base home directory for --write (defaults to user home)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	binPath := strings.TrimSpace(*binaryFlag)
	if binPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolve copatel executable: %w", err)
		}
		binPath = exe
	}
	absBin, err := filepath.Abs(binPath)
	if err != nil {
		return fmt.Errorf("resolve absolute binary path: %w", err)
	}

	baseDir := strings.TrimSpace(*configDir)
	if baseDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("resolve home directory: %w", err)
		}
		baseDir = home
	}

	targets, singleClient, err := resolveInitTargets(strings.ToLower(strings.TrimSpace(*client)), baseDir)
	if err != nil {
		return err
	}
	serverEntry := map[string]any{
		"command": absBin,
		"args":    []string{"mcp"},
	}

	if !*writeFlag {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if singleClient {
			return enc.Encode(map[string]any{
				"mcpServers": map[string]any{"copatel": serverEntry},
			})
		}
		out := make(map[string]any, len(targets))
		for _, t := range targets {
			out[t.name] = map[string]any{
				"path": t.path,
				"config": map[string]any{
					"mcpServers": map[string]any{"copatel": serverEntry},
				},
			}
		}
		return enc.Encode(out)
	}

	type writeSummary struct {
		Client string `json:"client"`
		Path   string `json:"path"`
		Backup string `json:"backup,omitempty"`
	}
	results := make([]writeSummary, 0, len(targets))
	for _, t := range targets {
		backupPath, werr := writeInitConfigAtomic(t.path, serverEntry)
		if werr != nil {
			return fmt.Errorf("init write %s: %w", t.name, werr)
		}
		results = append(results, writeSummary{Client: t.name, Path: t.path, Backup: backupPath})
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"written": results})
}

type initTarget struct {
	name string
	path string
}

func resolveInitTargets(client, baseDir string) ([]initTarget, bool, error) {
	all := []initTarget{
		{name: "claude", path: filepath.Join(baseDir, ".claude.json")},
		{name: "cursor", path: filepath.Join(baseDir, ".cursor", "mcp.json")},
		{name: "codex", path: filepath.Join(baseDir, ".codex", "mcp.json")},
		{name: "antigravity", path: filepath.Join(baseDir, ".gemini", "antigravity", "mcp_config.json")},
	}
	if client == "" || client == "all" {
		return all, false, nil
	}
	for _, t := range all {
		if t.name == client {
			return []initTarget{t}, true, nil
		}
	}
	return nil, false, fmt.Errorf("invalid --client %q (expected claude, cursor, codex, antigravity, or all)", client)
}

func writeInitConfigAtomic(targetPath string, serverEntry map[string]any) (string, error) {
	clean := filepath.Clean(targetPath)
	doc := make(map[string]any)
	backupPath := ""

	if fi, err := os.Lstat(clean); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return "", errors.New("refusing to overwrite symlink or non-regular config file")
		}
		if fi.Size() > maxInitConfigBytes {
			return "", errors.New("existing config file exceeds maximum allowed size")
		}
		orig, rerr := os.ReadFile(clean)
		if rerr != nil {
			return "", rerr
		}
		backupPath = clean + ".bak"
		if bfi, berr := os.Lstat(backupPath); berr == nil && bfi.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("refusing to write backup through symlink")
		}
		if berr := apperr.WriteFileAtomic(backupPath, orig, 0o600); berr != nil {
			return "", fmt.Errorf("write backup: %w", berr)
		}
		if len(bytes.TrimSpace(orig)) > 0 {
			if jerr := json.Unmarshal(orig, &doc); jerr != nil {
				return "", fmt.Errorf("existing config is not valid JSON object: %w", jerr)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	servers, ok := doc["mcpServers"].(map[string]any)
	if !ok || servers == nil {
		servers = make(map[string]any)
	}
	servers["copatel"] = serverEntry
	doc["mcpServers"] = servers

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	encoded = append(encoded, '\n')
	if err := apperr.WriteFileAtomic(clean, encoded, 0o600); err != nil {
		return "", err
	}
	return backupPath, nil
}

func parseProviderHourlyCaps(raw string) (map[string]float64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	out := make(map[string]float64)
	for _, part := range strings.Split(trimmed, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		k, v, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("invalid --provider-hourly-caps entry %q (expected provider=usd)", item)
		}
		prov := hive.NormalizeProvider(k)
		if prov == "" {
			return nil, fmt.Errorf("invalid provider name in %q", item)
		}
		capUSD, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || math.IsNaN(capUSD) || math.IsInf(capUSD, 0) || capUSD <= 0 {
			return nil, fmt.Errorf("invalid hourly cap value in %q (must be > 0)", item)
		}
		out[prov] = capUSD
	}
	if len(out) == 0 {
		return nil, errors.New("--provider-hourly-caps contained no valid entries")
	}
	return out, nil
}

func applyServeProviderHourlyCaps(hv *hive.Store, raw string) error {
	caps, err := parseProviderHourlyCaps(raw)
	if err != nil || len(caps) == 0 {
		return err
	}
	cfg, err := hv.GetRuntimeConfig()
	if err != nil {
		return fmt.Errorf("load runtime config for hourly caps: %w", err)
	}
	if cfg.ProviderHourlyCaps == nil {
		cfg.ProviderHourlyCaps = make(map[string]float64, len(caps))
	}
	for k, v := range caps {
		cfg.ProviderHourlyCaps[k] = v
	}
	if _, err := hv.UpdateRuntimeConfig(cfg); err != nil {
		return fmt.Errorf("apply --provider-hourly-caps: %w", err)
	}
	return nil
}

func loadServePricingCatalog(pricingFile string) ([]planner.ModelProfile, int, error) {
	clean := strings.TrimSpace(pricingFile)
	if clean == "" {
		return nil, 0, nil
	}
	overrides, err := bridge.LoadPricingOverrides(clean)
	if err != nil {
		return nil, 0, fmt.Errorf("load --pricing-file: %w", err)
	}
	merged := bridge.MergePricingCatalog(planner.DefaultCatalog(), overrides)
	return merged, len(overrides), nil
}

func runRCIPropose(beforePath, afterPath string, pm *hive.ProjectMemory, asJSON bool, stdout io.Writer) error {
	cleanBefore := strings.TrimSpace(beforePath)
	cleanAfter := strings.TrimSpace(afterPath)
	if cleanBefore == "" || cleanAfter == "" {
		return errors.New("rci --propose requires both --before-bundle and --after-bundle")
	}
	beforeProv, err := verifyBundleProvenance(cleanBefore)
	if err != nil {
		return fmt.Errorf("before-bundle verification failed: %w", err)
	}
	afterProv, err := verifyBundleProvenance(cleanAfter)
	if err != nil {
		return fmt.Errorf("after-bundle verification failed: %w", err)
	}
	rep := rciProposalReport{
		Before:        beforeProv,
		After:         afterProv,
		AcceptedDelta: afterProv.AcceptedCount - beforeProv.AcceptedCount,
	}
	if pm != nil {
		rep.ProjectSlug = pm.ProjectSlug
		rciBundle := hive.FormatRCIBundle(*pm)
		rep.UpstreamRCI2 = &rciBundle
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	_, _ = fmt.Fprintf(stdout, "RCI² Verified Proposal (accepted_delta=%+d)\n", rep.AcceptedDelta)
	_, _ = fmt.Fprintf(stdout, "  before: verified=%t receipts=%d accepted=%d root=%s\n",
		beforeProv.Verified, beforeProv.ReceiptsChecked, beforeProv.AcceptedCount, beforeProv.ChainMerkleRoot)
	_, _ = fmt.Fprintf(stdout, "  after:  verified=%t receipts=%d accepted=%d root=%s\n",
		afterProv.Verified, afterProv.ReceiptsChecked, afterProv.AcceptedCount, afterProv.ChainMerkleRoot)
	if rep.UpstreamRCI2 != nil {
		_, _ = fmt.Fprintf(stdout, "  rci2:   eligible=%t title=%s\n", rep.UpstreamRCI2.Eligible, rep.UpstreamRCI2.Title)
	}
	return nil
}

func verifyBundleProvenance(path string) (rciBundleProvenance, error) {
	b, err := loadAndDecodeBundle(path, nil)
	if err != nil {
		return rciBundleProvenance{}, err
	}
	rep := proof.VerifyBundle(b, "")
	if !rep.Verified {
		return rciBundleProvenance{}, &ExitError{Code: rep.ExitCode, Err: errors.New(rep.Code)}
	}
	return rciBundleProvenance{
		BundlePath:      path,
		Verified:        true,
		ReceiptsChecked: rep.ReceiptsChecked,
		AcceptedCount:   rep.AcceptedCount,
		ChainMerkleRoot: rep.ChainMerkleRoot,
		SignerPubKey:    rep.SignerPubKey,
		ElapsedMicros:   rep.ElapsedMicros,
	}, nil
}

func loadAndDecodeBundle(target string, stdin io.Reader) (proof.Bundle, error) {
	raw, err := readBundleInput(target, stdin)
	if err != nil {
		return proof.Bundle{}, err
	}
	var bundle proof.Bundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&bundle); err != nil {
		return proof.Bundle{}, &ExitError{Code: proof.ExitTamper, Err: errors.New("PROOF_TAMPERED: invalid proof bundle JSON")}
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return proof.Bundle{}, &ExitError{Code: proof.ExitTamper, Err: errors.New("PROOF_TAMPERED: trailing data after proof bundle JSON")}
	}
	return bundle, nil
}

func splitCommaTrimmed(csv string) []string {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if clean := strings.TrimSpace(p); clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func openBrowserBestEffort(targetURL string) {
	if os.Getenv("CI") != "" || strings.TrimSpace(targetURL) == "" {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return
		}
		cmd = exec.Command("xdg-open", targetURL)
	}
	_ = cmd.Start()
}

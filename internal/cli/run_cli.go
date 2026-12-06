package cli

import (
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
	"strings"
	"syscall"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/cli/proxy"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

func runWrappedCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	allowHosts := fs.String("allow-hosts", os.Getenv("COPATEL_PROXY_ALLOW_HOSTS"), "optional comma-separated allowed target hosts (supports *.domain)")
	allowLoopback := fs.Bool("allow-loopback", false, "allow proxying to loopback targets (disabled by default for SSRF defense)")
	allowPrivate := fs.Bool("allow-private", false, "allow proxying to RFC1918 private-network staging/Docker targets (cloud metadata link-local remains blocked)")
	dedup := fs.Bool("dedup", true, "enable swarm-wide idempotent GET/HEAD response deduplication cache")
	dedupTTL := fs.Duration("dedup-ttl", 60*time.Second, "TTL for proxy swarm dedup cache entries")
	maxCaptures := fs.Int("max-captures", 4096, "maximum in-memory wire captures retained (up to 8192)")
	rps := fs.Float64("rps", 0, "maximum requests per second (0 disables)")
	project := fs.String("project", "copatel-run", "project slug for automatic wire-attested cpr2 proof sealing")
	dataDir := fs.String("data-dir", os.Getenv("COPATEL_PROJECTS_DIR"), "projects directory for auto-proof vault persistence (temp dir if omitted when --out-bundle/--out-sarif is set)")
	outBundle := fs.String("out-bundle", "", "optional path to export verified cpr2 proof bundle JSON on exit")
	outSARIF := fs.String("out-sarif", "", "optional path to export white-label SARIF 2.1.0 report on exit")
	quiet := fs.Bool("quiet", false, "suppress 1-line summary on stderr")

	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return errors.New("usage: copatel run [flags] -- <command> [args...]")
	}
	if math.IsNaN(*rps) || math.IsInf(*rps, 0) || *rps < 0 {
		return errors.New("run --rps must be a finite non-negative number")
	}
	if *maxCaptures < 0 || *maxCaptures > 8192 {
		return errors.New("run --max-captures must be between 0 and 8192")
	}
	if *dedupTTL < 0 {
		return errors.New("run --dedup-ttl must be non-negative")
	}

	rawTok := make([]byte, 16)
	if _, err := rand.Read(rawTok); err != nil {
		return errors.New("run failed to generate ephemeral proxy token")
	}
	proxyTok := hex.EncodeToString(rawTok)

	cleanDir := strings.TrimSpace(*dataDir)
	needAutoVault := cleanDir != "" || strings.TrimSpace(*outBundle) != "" || strings.TrimSpace(*outSARIF) != ""
	var hv *hive.Store
	if needAutoVault {
		if cleanDir == "" {
			td, err := os.MkdirTemp("", "copatel-run-*")
			if err != nil {
				return fmt.Errorf("run temp dir: %w", err)
			}
			cleanDir = td
			defer func() { _ = os.RemoveAll(td) }()
		}
		store, err := hive.NewStore(cleanDir)
		if err != nil {
			return fmt.Errorf("run init data-dir: %w", err)
		}
		hv = store
	}

	autoProj := ""
	if hv != nil {
		autoProj = strings.TrimSpace(*project)
		if autoProj == "" {
			autoProj = "copatel-run"
		}
	}

	p, err := proxy.New(proxy.Config{
		ListenAddr:       "127.0.0.1:0",
		AdminToken:       proxyTok,
		AllowedHosts:     splitCommaTrimmed(*allowHosts),
		AllowLoopback:    *allowLoopback,
		AllowPrivate:     *allowPrivate,
		MaxRPS:           *rps,
		MaxCaptures:      *maxCaptures,
		EnableDedup:      *dedup,
		DedupTTL:         *dedupTTL,
		AutoProofProject: autoProj,
		Hive:             hv,
	})
	if err != nil {
		return err
	}
	addr, err := p.Start()
	if err != nil {
		return err
	}
	defer func() { _ = p.Close() }()

	// Write ephemeral MITM CA PEM so wrapped HTTPS clients can trust the local wire proxy.
	caFile, err := writeTempCAFile(p.CACertPEM())
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(caFile) }()

	proxyURL := "http://" + addr
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = mergeEnvOverrides(os.Environ(), map[string]string{
		"HTTP_PROXY":            proxyURL,
		"HTTPS_PROXY":           proxyURL,
		"http_proxy":            proxyURL,
		"https_proxy":           proxyURL,
		"ALL_PROXY":             "",
		"all_proxy":             "",
		"NO_PROXY":              "",
		"no_proxy":              "",
		"COPATEL_PROXY_URL":     proxyURL,
		"COPATEL_PROXY_TOKEN":   proxyTok,
		"COPATEL_PROXY_CA_FILE": caFile,
		"NODE_EXTRA_CA_CERTS":   caFile,
	})

	runErr := cmd.Run()
	// Drain proxy before reading final stats and exporting vault artifacts.
	_ = p.Close()
	stats := p.Stats()

	var exportErr error
	if hv != nil && autoProj != "" && (strings.TrimSpace(*outBundle) != "" || strings.TrimSpace(*outSARIF) != "") {
		exportErr = exportRunArtifacts(hv, autoProj, strings.TrimSpace(*outBundle), strings.TrimSpace(*outSARIF))
	}

	if !*quiet {
		savedPct := 0.0
		if stats.TotalRequests > 0 {
			savedPct = float64(stats.DedupHits) * 100.0 / float64(stats.TotalRequests)
		}
		_, _ = fmt.Fprintf(stderr, "copatel run: proxied=%d upstream=%d dedup_saved=%d (%.1f%%) auto_proofs=%d\n",
			stats.TotalRequests, stats.UpstreamRequests, stats.DedupHits, savedPct, stats.AutoProofsSealed)
	}

	if runErr != nil {
		if exportErr != nil {
			_, _ = fmt.Fprintf(stderr, "copatel run export warning: %v\n", exportErr)
		}
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code := ee.ExitCode()
			if code <= 0 {
				code = 1
			}
			return &ExitError{Code: code, Err: runErr}
		}
		return runErr
	}
	return exportErr
}

func writeTempCAFile(pemBytes []byte) (string, error) {
	f, err := os.CreateTemp("", "copatel-proxy-ca-*.pem")
	if err != nil {
		return "", fmt.Errorf("create temp proxy CA file: %w", err)
	}
	path := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if _, err := f.Write(pemBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func exportRunArtifacts(hv *hive.Store, project, outBundle, outSARIF string) error {
	slug := hive.SlugifyTarget("", project)
	vault, err := hv.OpenProofVault(slug)
	if err != nil {
		return fmt.Errorf("export run proof vault: %w", err)
	}
	bundle, err := vault.ExportBundle(false)
	if err != nil {
		return fmt.Errorf("export run bundle: %w", err)
	}
	if outBundle != "" {
		clean := filepath.Clean(outBundle)
		if fi, sErr := os.Lstat(clean); sErr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("run --out-bundle refusing to write through symlink")
		}
		raw, mErr := json.MarshalIndent(bundle, "", "  ")
		if mErr != nil {
			return mErr
		}
		if wErr := apperr.WriteFileAtomic(clean, append(raw, '\n'), 0o600); wErr != nil {
			return fmt.Errorf("write --out-bundle: %w", wErr)
		}
	}
	if outSARIF != "" {
		clean := filepath.Clean(outSARIF)
		if fi, sErr := os.Lstat(clean); sErr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("run --out-sarif refusing to write through symlink")
		}
		sarifBytes, sErr := proof.ExportSARIF(bundle)
		if sErr != nil {
			return fmt.Errorf("export --out-sarif: %w", sErr)
		}
		if len(sarifBytes) == 0 || sarifBytes[len(sarifBytes)-1] != '\n' {
			sarifBytes = append(sarifBytes, '\n')
		}
		if wErr := apperr.WriteFileAtomic(clean, sarifBytes, 0o600); wErr != nil {
			return fmt.Errorf("write --out-sarif: %w", wErr)
		}
	}
	return nil
}

func mergeEnvOverrides(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, _ := strings.Cut(entry, "=")
		if _, replaced := overrides[k]; replaced {
			continue
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

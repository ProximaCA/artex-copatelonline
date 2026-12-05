package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | warn | fail
	Detail string `json:"detail"`
}

type doctorReport struct {
	OK     bool          `json:"ok"`
	Checks []doctorCheck `json:"checks"`
}

func runDoctor(args []string, version string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", os.Getenv("COPATEL_PROJECTS_DIR"), "optional Copatel projects/data directory to inspect read-only")
	targetURL := fs.String("url", "", "optional running Copatel server URL for /healthz check")
	asJSON := fs.Bool("json", false, "output preflight report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	resolvedDir := strings.TrimSpace(*dataDir)
	if resolvedDir == "" {
		for _, cand := range []string{"data/projects", ".copatel/projects"} {
			if info, err := os.Stat(cand); err == nil && info.IsDir() {
				resolvedDir = cand
				break
			}
		}
	}

	checks := []doctorCheck{
		{Name: "version", Status: "ok", Detail: fmt.Sprintf("artex-copatelonline %s (%s %s/%s)", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)},
		checkDoctorZeroDeps(),
		checkDoctorDataDir(resolvedDir),
		checkDoctorRuntimeConfig(resolvedDir),
		checkDoctorHealthz(strings.TrimSpace(*targetURL)),
		checkDoctorProofSelfTest(),
	}

	okAll := true
	for _, c := range checks {
		if c.Status == "fail" {
			okAll = false
		}
	}
	rep := doctorReport{OK: okAll, Checks: checks}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	} else {
		for _, c := range checks {
			_, _ = fmt.Fprintf(stdout, "[%-4s] %-15s %s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
		}
	}
	if !okAll {
		return errors.New("doctor preflight check failed")
	}
	return nil
}

func checkDoctorZeroDeps() doctorCheck {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return doctorCheck{Name: "zero_deps", Status: "ok", Detail: "pure Go stdlib build (build info unavailable)"}
	}
	if len(bi.Deps) > 0 {
		return doctorCheck{Name: "zero_deps", Status: "fail", Detail: fmt.Sprintf("detected %d external module dependencies (expected 0)", len(bi.Deps))}
	}
	return doctorCheck{Name: "zero_deps", Status: "ok", Detail: "0 external dependencies (pure Go stdlib)"}
}

func checkDoctorDataDir(dir string) doctorCheck {
	if dir == "" {
		return doctorCheck{Name: "data_dir", Status: "ok", Detail: "not initialized yet (read-only preflight clean)"}
	}
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return doctorCheck{Name: "data_dir", Status: "ok", Detail: fmt.Sprintf("%s not created yet (read-only)", dir)}
		}
		return doctorCheck{Name: "data_dir", Status: "fail", Detail: fmt.Sprintf("cannot stat %s: %v", dir, err)}
	}
	if !info.IsDir() {
		return doctorCheck{Name: "data_dir", Status: "fail", Detail: fmt.Sprintf("%s is not a directory", dir)}
	}
	perm := info.Mode().Perm()
	if perm&0o002 != 0 {
		return doctorCheck{Name: "data_dir", Status: "warn", Detail: fmt.Sprintf("%s is world-writable (%04o); recommend 0750", dir, perm)}
	}
	return doctorCheck{Name: "data_dir", Status: "ok", Detail: fmt.Sprintf("%s (%04o)", dir, perm)}
}

func checkDoctorRuntimeConfig(dir string) doctorCheck {
	if dir == "" {
		return doctorCheck{Name: "runtime_config", Status: "ok", Detail: "default runtime config (no stop-cock active)"}
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return doctorCheck{Name: "runtime_config", Status: "ok", Detail: "default runtime config (data dir not yet created)"}
	}
	store, err := hive.NewStore(dir)
	if err != nil {
		return doctorCheck{Name: "runtime_config", Status: "fail", Detail: fmt.Sprintf("open hive store: %v", err)}
	}
	cfg, err := store.GetRuntimeConfig()
	if err != nil {
		return doctorCheck{Name: "runtime_config", Status: "fail", Detail: fmt.Sprintf("runtime config error: %v", err)}
	}
	if cfg.EmergencyStop {
		return doctorCheck{Name: "runtime_config", Status: "warn", Detail: "global emergency_stop is ACTIVE"}
	}
	if chk, cerr := store.CheckProviderBudgetErr("global", 0, time.Now().UTC()); cerr != nil {
		return doctorCheck{Name: "runtime_config", Status: "warn", Detail: fmt.Sprintf("stop-cock triggered: %v (retry_after=%ds)", cerr, chk.RetryAfterSec)}
	}
	return doctorCheck{
		Name:   "runtime_config",
		Status: "ok",
		Detail: fmt.Sprintf("role_models=%d provider_caps=%d emergency_stop=false", len(cfg.RoleModels), len(cfg.ProviderHourlyCaps)),
	}
}

func checkDoctorHealthz(rawURL string) doctorCheck {
	if rawURL == "" {
		return doctorCheck{Name: "healthz", Status: "ok", Detail: "skipped (no --url provided)"}
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return doctorCheck{Name: "healthz", Status: "fail", Detail: "invalid --url (expected http:// or https://)"}
	}
	if parsed.Path == "" || parsed.Path == "/" {
		parsed.Path = "/healthz"
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultHealthcheckTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return doctorCheck{Name: "healthz", Status: "fail", Detail: "failed to construct healthz request"}
	}
	client := &http.Client{
		Timeout: defaultHealthcheckTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return doctorCheck{Name: "healthz", Status: "fail", Detail: fmt.Sprintf("probe %s failed: %v", parsed.String(), err)}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHealthcheckBodyBytes))
	if resp.StatusCode != http.StatusOK {
		return doctorCheck{Name: "healthz", Status: "fail", Detail: fmt.Sprintf("%s returned HTTP %d", parsed.String(), resp.StatusCode)}
	}
	return doctorCheck{Name: "healthz", Status: "ok", Detail: fmt.Sprintf("%s HTTP 200", parsed.String())}
}

func checkDoctorProofSelfTest() doctorCheck {
	v, err := proof.OpenVault("", "doctor-selftest", "selftest")
	if err != nil {
		return doctorCheck{Name: "proof_selftest", Status: "fail", Detail: fmt.Sprintf("open vault: %v", err)}
	}
	if _, err := v.Append(proof.AppendInput{
		Evidence: proof.EvidenceInput{
			TargetURL:    "https://selftest.local/health",
			Layer:        planner.LayerBackend,
			Method:       "authz",
			HTTPMethod:   http.MethodGet,
			StatusCode:   http.StatusOK,
			RequestRaw:   "GET /health HTTP/1.1\r\nHost: selftest.local\r\n\r\n",
			ResponseBody: `{"ok":true}`,
		},
		Verdict: proof.VerdictInput{
			Accepted:          true,
			Reason:            "doctor self-test",
			ResolvedAssetTier: "A2_HIGH",
			CalibratedLossUSD: 1000,
			ExpectedValueUSD:  500,
		},
	}); err != nil {
		return doctorCheck{Name: "proof_selftest", Status: "fail", Detail: fmt.Sprintf("append receipt: %v", err)}
	}
	b, err := v.ExportBundle(false)
	if err != nil {
		return doctorCheck{Name: "proof_selftest", Status: "fail", Detail: fmt.Sprintf("export bundle: %v", err)}
	}
	rep := proof.VerifyBundle(b, b.SignerPubKey)
	if !rep.Verified || rep.ExitCode != proof.ExitValid {
		return doctorCheck{Name: "proof_selftest", Status: "fail", Detail: fmt.Sprintf("verify failed: %s", rep.Code)}
	}
	return doctorCheck{Name: "proof_selftest", Status: "ok", Detail: fmt.Sprintf("cpr1 Ed25519 sign+verify OK (%d us)", rep.ElapsedMicros)}
}

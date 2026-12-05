package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/cli/arena"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/server"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func buildTestProofBundle(t *testing.T, count int, wireAttested bool) proof.Bundle {
	t.Helper()
	v, err := proof.OpenVault("", "cli-v4-test", "exp-v4")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	for i := range count {
		var ww *proof.WireWitness
		if wireAttested {
			ww = &proof.WireWitness{
				CaptureSource:     proof.CaptureSourceProxyWire,
				CaptureID:         "cap-0123456789abcdef",
				TLSSNI:            "api.example.com",
				TLSPeerCertSHA256: strings.Repeat("a", 64),
				PeerIP:            "203.0.113.10",
				WireReqSHA256:     strings.Repeat("b", 64),
				WireRespSHA256:    strings.Repeat("c", 64),
			}
		}
		if _, err := v.Append(proof.AppendInput{
			Evidence: proof.EvidenceInput{
				TargetURL:    "https://api.example.com/v1/secrets/" + string(rune('a'+i)),
				Layer:        planner.LayerSupplyAccess,
				Method:       validator.MethodLogicChain,
				HTTPMethod:   http.MethodGet,
				StatusCode:   http.StatusOK,
				RequestRaw:   "GET /v1/secrets HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
				ResponseBody: `{"vault_token":"s.prod123","database_url":"postgres://prod"}`,
			},
			Verdict: proof.VerdictInput{
				Accepted:          true,
				Reason:            "verified cross-tenant secret disclosure",
				ResolvedAssetTier: "A3_CRITICAL",
				CalibratedLossUSD: 50000,
				ExpectedValueUSD:  25000,
			},
			WireWitness: ww,
		}); err != nil {
			t.Fatalf("vault Append %d: %v", i, err)
		}
	}
	b, err := v.ExportBundle(false)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	return b
}

func TestCLIExportReportFormatsAndSymlinkRejection(t *testing.T) {
	b := buildTestProofBundle(t, 2, true)
	bundlePath := writeBundleFile(t, b)
	tmp := t.TempDir()

	// 1. SARIF 2.1.0 to stdout.
	var out, errOut bytes.Buffer
	if err := RunWithStdin([]string{"export-report", "--bundle", bundlePath, "--format", "sarif"}, "v4.0.0", nil, &out, &errOut); err != nil {
		t.Fatalf("export-report sarif: %v stderr=%s", err, errOut.String())
	}
	var sarif map[string]any
	if err := json.Unmarshal(out.Bytes(), &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarif["version"])
	}

	// 2. HackerOne Markdown via stdin ('-').
	rawBundle, _ := json.Marshal(b)
	out.Reset()
	errOut.Reset()
	if err := RunWithStdin([]string{"export-report", "--bundle", "-", "--format", "h1"}, "v4.0.0", bytes.NewReader(rawBundle), &out, &errOut); err != nil {
		t.Fatalf("export-report h1 stdin: %v", err)
	}
	if !strings.Contains(out.String(), "Chain Merkle Root") && !strings.Contains(out.String(), b.ChainMerkleRoot[:16]) {
		t.Fatalf("expected H1 markdown with Merkle root, got:\n%s", out.String())
	}

	// 3. GHSA Markdown written atomically via --out.
	ghsaOut := filepath.Join(tmp, "advisory.md")
	out.Reset()
	if err := RunWithStdin([]string{"export-report", "--bundle", bundlePath, "--format", "ghsa", "--out", ghsaOut}, "v4.0.0", nil, &out, &errOut); err != nil {
		t.Fatalf("export-report ghsa --out: %v", err)
	}
	ghsaBytes, err := os.ReadFile(ghsaOut)
	if err != nil || len(ghsaBytes) == 0 {
		t.Fatalf("expected non-empty GHSA output file, err=%v", err)
	}

	// 4. Reject symlink --out fail-closed.
	symPath := filepath.Join(tmp, "out_link.json")
	if err := os.Symlink(ghsaOut, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := RunWithStdin([]string{"export-report", "--bundle", bundlePath, "--format", "sarif", "--out", symPath}, "v4.0.0", nil, &out, &errOut); err == nil {
		t.Fatalf("expected symlink --out to be rejected")
	}
}

func TestCLIVerifyBundleV4Flags(t *testing.T) {
	plainPath := writeBundleFile(t, buildTestProofBundle(t, 1, false))
	wireBundle := buildTestProofBundle(t, 1, true)

	// Attach one Ed25519 external witness signature.
	wPub, wPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	att, err := proof.SignBundleWitness(wPriv, wireBundle, "witness-1", "test-witness", time.Now().UTC())
	if err != nil {
		t.Fatalf("SignBundleWitness: %v", err)
	}
	wireBundle.WitnessSigs = []proof.WitnessAttestation{att}
	wirePath := writeBundleFile(t, wireBundle)
	wPubHex := hex.EncodeToString(wPub)

	var out, errOut bytes.Buffer

	// 1. Plain cpr1 fails --require-wire-attested.
	err = RunWithStdin([]string{"verify-bundle", "--bundle", plainPath, "--require-wire-attested", "--json"}, "v4.0.0", nil, &out, &errOut)
	if err == nil || ExitCodeOf(err) == 0 {
		t.Fatalf("expected plain bundle to fail --require-wire-attested, out=%s", out.String())
	}

	// 2. Wire-attested + trusted witness passes both --require-wire-attested and --min-witnesses 1.
	out.Reset()
	err = RunWithStdin([]string{
		"verify-bundle", "--bundle", wirePath,
		"--require-wire-attested", "--min-witnesses", "1", "--trusted-witnesses", wPubHex, "--json",
	}, "v4.0.0", nil, &out, &errOut)
	if err != nil || ExitCodeOf(err) != proof.ExitValid {
		t.Fatalf("expected wire+witness bundle to PASS, err=%v code=%d out=%s", err, ExitCodeOf(err), out.String())
	}

	// 3. Requiring 2 witnesses fails when only 1 witness is attached.
	out.Reset()
	err = RunWithStdin([]string{
		"verify-bundle", "--bundle", wirePath, "--min-witnesses", "2", "--trusted-witnesses", wPubHex,
	}, "v4.0.0", nil, &out, &errOut)
	if err == nil || ExitCodeOf(err) == 0 {
		t.Fatalf("expected --min-witnesses 2 to fail with 1 witness")
	}
}

func TestCLIInitPrintByDefaultAndAtomicWrite(t *testing.T) {
	cfgDir := t.TempDir()
	var out, errOut bytes.Buffer

	// 1. Default (--write=false) prints pure valid JSON without mutating dotfiles!
	if err := RunWithStdin([]string{"init", "--client", "claude", "--config-dir", cfgDir, "--binary", "/usr/local/bin/copatel"}, "v4.0.0", nil, &out, &errOut); err != nil {
		t.Fatalf("init --client claude: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("init claude output not valid JSON: %v\n%s", err, out.String())
	}
	servers, ok := doc["mcpServers"].(map[string]any)
	if !ok || servers["copatel"] == nil {
		t.Fatalf("expected mcpServers.copatel in init output, got %+v", doc)
	}
	entries, _ := os.ReadDir(cfgDir)
	if len(entries) != 0 {
		t.Fatalf("init without --write must NEVER mutate dotfiles, found %+v", entries)
	}

	// 2. --write merges existing JSON cleanly and creates .bak backup!
	claudePath := filepath.Join(cfgDir, ".claude.json")
	origContent := `{"mcpServers":{"existing":{"command":"/bin/echo","args":["hi"]}}}`
	if err := os.WriteFile(claudePath, []byte(origContent), 0o600); err != nil {
		t.Fatalf("seed .claude.json: %v", err)
	}
	out.Reset()
	if err := RunWithStdin([]string{"init", "--client", "claude", "--config-dir", cfgDir, "--binary", "/usr/local/bin/copatel", "--write"}, "v4.0.0", nil, &out, &errOut); err != nil {
		t.Fatalf("init --write: %v", err)
	}
	bakBytes, err := os.ReadFile(claudePath + ".bak")
	if err != nil || string(bakBytes) != origContent {
		t.Fatalf("expected .bak with exact original content, err=%v got=%q", err, string(bakBytes))
	}
	mergedBytes, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatalf("read merged .claude.json: %v", err)
	}
	var merged map[string]any
	if err := json.Unmarshal(mergedBytes, &merged); err != nil {
		t.Fatalf("merged .claude.json invalid JSON: %v", err)
	}
	mServers := merged["mcpServers"].(map[string]any)
	if mServers["existing"] == nil || mServers["copatel"] == nil {
		t.Fatalf("expected both existing and copatel servers preserved, got %+v", mServers)
	}

	// 3. --write refuses symlinks.
	cursorDir := filepath.Join(cfgDir, ".cursor")
	_ = os.MkdirAll(cursorDir, 0o750)
	_ = os.Symlink(claudePath, filepath.Join(cursorDir, "mcp.json"))
	if err := RunWithStdin([]string{"init", "--client", "cursor", "--config-dir", cfgDir, "--write"}, "v4.0.0", nil, &out, &errOut); err == nil {
		t.Fatalf("expected init --write to reject symlink config file")
	}
}

func TestCLIDoctorPreflightChecks(t *testing.T) {
	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"status":"ok"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer healthSrv.Close()

	// 1. Fresh non-existent data dir + live --url passes all 6 checks without creating dirs!
	missingDir := filepath.Join(t.TempDir(), "fresh-projects")
	var out, errOut bytes.Buffer
	if err := RunWithStdin([]string{"doctor", "--data-dir", missingDir, "--url", healthSrv.URL, "--json"}, "v4.0.0", nil, &out, &errOut); err != nil {
		t.Fatalf("doctor fresh failed: %v out=%s", err, out.String())
	}
	var rep doctorReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON: %v", err)
	}
	if !rep.OK || len(rep.Checks) != 6 {
		t.Fatalf("expected 6 OK doctor checks, got %+v", rep)
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatalf("doctor must be strictly read-only, stat(%s)=%v", missingDir, err)
	}

	// 2. Corrupt _global/swarm_config.json causes doctor to fail closed!
	badDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(badDir, "_global"), 0o750)
	_ = os.WriteFile(filepath.Join(badDir, "_global", "swarm_config.json"), []byte("{corrupt"), 0o600)
	out.Reset()
	if err := RunWithStdin([]string{"doctor", "--data-dir", badDir, "--json"}, "v4.0.0", nil, &out, &errOut); err == nil {
		t.Fatalf("expected doctor to fail on corrupted swarm_config.json, out=%s", out.String())
	}
}

func TestCLIMeshJoinLocalSanitizationAndRevoke(t *testing.T) {
	// 1. Verify macOS .local and cloud FQDN default hostnames sanitize cleanly for ValidateNodeID.
	for _, host := range []string{"MacBook-Pro.local", "ip-10-0-0-1.ec2.internal", "weird host!!", ""} {
		got := resolveDefaultMeshNodeID("", host)
		if err := mesh.ValidateNodeID(got); err != nil {
			t.Fatalf("resolveDefaultMeshNodeID(%q) = %q failed ValidateNodeID: %v", host, got, err)
		}
	}

	// 2. Live coordinator join + CLI `mesh revoke` end-to-end.
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	auth, err := mesh.NewNodeAuthWithSecret(key, "join-secret-v4")
	if err != nil {
		t.Fatalf("NewNodeAuthWithSecret: %v", err)
	}
	broker := mesh.NewBroker(mesh.BrokerConfig{})
	coord := mesh.NewCoordinator(mesh.CoordinatorConfig{
		Auth:       auth,
		JoinSecret: "join-secret-v4",
		Broker:     broker,
	})
	eng := server.NewWithOptions(server.Options{
		Version:         "v4.0.0",
		AdminToken:      "admin-tok",
		BindHost:        "127.0.0.1",
		Registry:        validator.NewRegistry(),
		Broker:          broker,
		MeshCoordinator: coord,
	})
	defer eng.Close()
	srv := httptest.NewServer(eng.Handler())
	defer srv.Close()

	var out, errOut bytes.Buffer
	if err := RunWithStdin([]string{
		"mesh", "join", "--coordinator", srv.URL, "--token", "join-secret-v4", "--node-id", "worker-rev-1", "--json",
	}, "v4.0.0", nil, &out, &errOut); err != nil {
		t.Fatalf("mesh join: %v stderr=%s", err, errOut.String())
	}
	var joinResp mesh.JoinResponse
	if err := json.Unmarshal(out.Bytes(), &joinResp); err != nil || !strings.HasPrefix(joinResp.NodeToken, "cmn1.") {
		t.Fatalf("decode join response: err=%v resp=%+v", err, joinResp)
	}

	// Non-admin worker cmn1.* token MUST NOT be able to revoke nodes.
	out.Reset()
	if err := RunWithStdin([]string{
		"mesh", "revoke", "--coordinator", srv.URL, "--token", joinResp.NodeToken,
		"--node-id", "worker-rev-1", "--reason", "self-revoke-forbidden",
	}, "v4.0.0", nil, &out, &errOut); err == nil {
		t.Fatalf("expected worker cmn1 token to be rejected by mesh revoke")
	}

	// Coordinator join secret revokes worker-rev-1 cleanly.
	out.Reset()
	if err := RunWithStdin([]string{
		"mesh", "revoke", "--coordinator", srv.URL, "--token", "join-secret-v4",
		"--node-id", "worker-rev-1", "--reason", "key-rotated", "--json",
	}, "v4.0.0", nil, &out, &errOut); err != nil {
		t.Fatalf("mesh revoke: %v stderr=%s", err, errOut.String())
	}
	var revResp mesh.RevokeResponse
	if err := json.Unmarshal(out.Bytes(), &revResp); err != nil || !revResp.Revoked || revResp.Entry.NodeID != "worker-rev-1" {
		t.Fatalf("unexpected revoke response: err=%v resp=%+v", err, revResp)
	}

	// Revoked node token must fail subsequent mesh status!
	out.Reset()
	if err := RunWithStdin([]string{
		"mesh", "status", "--coordinator", srv.URL, "--token", joinResp.NodeToken,
	}, "v4.0.0", nil, &out, &errOut); err == nil {
		t.Fatalf("expected revoked node token to fail mesh status")
	}
}

func TestCLIArenaV4HydratedSwarmCinema(t *testing.T) {
	t.Setenv("COPATEL_ADMIN_TOKEN", "")
	cinema, err := startArenaSwarmCinema("v4.0.0")
	if err != nil {
		t.Fatalf("startArenaSwarmCinema: %v", err)
	}
	t.Cleanup(cinema.Close)

	rep, err := arena.RunArena(context.Background(), arena.Options{
		Seed:      42,
		BudgetUSD: 6.0,
		Pack:      arena.PackCore,
		OnEvent:   cinema.Publish,
	})
	if err != nil {
		t.Fatalf("RunArena $6 core: %v", err)
	}
	if err := cinema.Hydrate(rep); err != nil {
		t.Fatalf("cinema.Hydrate: %v", err)
	}

	// Verify /api/v1/swarm/overview returns 200 with hydrated copatel-arena project & proof/board data!
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+cinema.Addr()+"/api/v1/swarm/overview", nil)
	req.Header.Set("Authorization", "Bearer "+cinema.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET swarm overview: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "copatel-arena") {
		t.Fatalf("expected hydrated 200 swarm overview with copatel-arena, got status=%d body=%s", resp.StatusCode, string(body))
	}
}

func TestCLIServeV4PricingFileAndHourlyCaps(t *testing.T) {
	tmp := t.TempDir()
	hv, err := hive.NewStore(tmp)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	if err := applyServeProviderHourlyCaps(hv, "anthropic=15,openai=20.5,global=40"); err != nil {
		t.Fatalf("applyServeProviderHourlyCaps: %v", err)
	}
	cfg, err := hv.GetRuntimeConfig()
	if err != nil {
		t.Fatalf("GetRuntimeConfig: %v", err)
	}
	if cfg.ProviderHourlyCaps["anthropic"] != 15 || cfg.ProviderHourlyCaps["openai"] != 20.5 || cfg.ProviderHourlyCaps["global"] != 40 {
		t.Fatalf("unexpected persisted ProviderHourlyCaps: %+v", cfg.ProviderHourlyCaps)
	}
	if err := applyServeProviderHourlyCaps(hv, "openai=-5"); err == nil {
		t.Fatalf("expected negative hourly cap rejected")
	}

	pricingPath := filepath.Join(tmp, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`[{"id":"custom-fast","model":"gemini-2.5-flash","input_per_million":0.12,"output_per_million":0.48}]`), 0o600); err != nil {
		t.Fatalf("write pricing.json: %v", err)
	}
	merged, n, err := loadServePricingCatalog(pricingPath)
	if err != nil || n != 1 || len(merged) == 0 {
		t.Fatalf("loadServePricingCatalog failed: n=%d len=%d err=%v", n, len(merged), err)
	}
	t.Cleanup(func() { bridge.SetActivePricingCatalog(nil) })
	bridge.SetActivePricingCatalog(merged)
	if prof, ok := bridge.ResolveProfile("custom-fast"); !ok || prof.InputPerMillion != 0.12 || prof.OutPerMillion != 0.48 {
		t.Fatalf("WR-01: expected active pricing catalog to serve --pricing-file override, ok=%v prof=%+v", ok, prof)
	}

	// `copatel serve --pricing-file <missing>` fails fast before binding any port.
	var out, errOut bytes.Buffer
	if err := RunWithStdin([]string{"serve", "--projects-dir", tmp, "--telemetry-file", "", "--pricing-file", filepath.Join(tmp, "missing.json")}, "v4.0.0", nil, &out, &errOut); err == nil {
		t.Fatalf("expected serve with missing --pricing-file to fail fast")
	}
}

func TestCLIProxyFlagsEphemeralTokenAndStopCock(t *testing.T) {
	dataDir := t.TempDir()
	hv, err := hive.NewStore(dataDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if _, err := hv.UpdateRuntimeConfig(hive.RuntimeConfig{EmergencyStop: true}); err != nil {
		t.Fatalf("UpdateRuntimeConfig: %v", err)
	}

	t.Setenv("COPATEL_PROXY_TOKEN", "")
	t.Setenv("COPATEL_ADMIN_TOKEN", "")
	var errOut bytes.Buffer
	p, tok, err := buildProxyFromArgs([]string{
		"--listen", "127.0.0.1:0", "--allow-hosts", "127.0.0.1", "--allow-loopback", "--rps", "5", "--data-dir", dataDir,
	}, &errOut)
	if err != nil {
		t.Fatalf("buildProxyFromArgs: %v", err)
	}
	if len(tok) != 32 || !strings.Contains(errOut.String(), tok) {
		t.Fatalf("expected 32-hex ephemeral token printed to stderr, tok=%q stderr=%q", tok, errOut.String())
	}

	// EmergencyStop wired from --data-dir must block proxy requests with 503!
	rr := httptest.NewRecorder()
	p.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:1/test", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 from --data-dir EmergencyStop, got %d (%s)", rr.Code, rr.Body.String())
	}

	// --max-captures accepts valid value up to 8192 and rejects out-of-range values.
	if _, _, err := buildProxyFromArgs([]string{"--listen", "127.0.0.1:0", "--max-captures", "4096"}, &errOut); err != nil {
		t.Fatalf("expected --max-captures 4096 valid, got %v", err)
	}
	if _, _, err := buildProxyFromArgs([]string{"--listen", "127.0.0.1:0", "--max-captures", "99999"}, &errOut); err == nil {
		t.Fatalf("expected --max-captures 99999 rejected")
	}
}

func TestCLIRCIProposeVerifiedBeforeAfterBundles(t *testing.T) {
	beforePath := writeBundleFile(t, buildTestProofBundle(t, 1, false))
	afterPath := writeBundleFile(t, buildTestProofBundle(t, 2, true))

	var out, errOut bytes.Buffer
	if err := RunWithStdin([]string{
		"rci", "--propose", "--before-bundle", beforePath, "--after-bundle", afterPath, "--json",
	}, "v4.0.0", nil, &out, &errOut); err != nil {
		t.Fatalf("rci --propose failed: %v stderr=%s", err, errOut.String())
	}
	var prop rciProposalReport
	if err := json.Unmarshal(out.Bytes(), &prop); err != nil {
		t.Fatalf("decode rci proposal JSON: %v", err)
	}
	if !prop.Before.Verified || !prop.After.Verified || prop.AcceptedDelta != 1 {
		t.Fatalf("unexpected RCI proposal provenance: %+v", prop)
	}

	// Tampering after-bundle must fail closed!
	tampered := buildTestProofBundle(t, 1, false)
	tampered.Receipts[0].Verdict.Accepted = false
	tamperedPath := writeBundleFile(t, tampered)
	out.Reset()
	if err := RunWithStdin([]string{
		"rci", "--propose", "--before-bundle", beforePath, "--after-bundle", tamperedPath,
	}, "v4.0.0", nil, &out, &errOut); err == nil || ExitCodeOf(err) != proof.ExitTamper {
		t.Fatalf("expected tampered after-bundle to fail closed with ExitTamper, got err=%v code=%d", err, ExitCodeOf(err))
	}
}

// Package cli implements the command-line interface for copatel.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mcp"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/server"
	"github.com/ProximaCA/artex-copatelonline/internal/telemetry"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const maxCLIValidateBytes = 2 << 20 // 2 MiB

// Run executes the copatel CLI with os.Stdin and the provided arguments, version string, and streams.
func Run(args []string, version string, stdout, stderr io.Writer) error {
	return RunWithStdin(args, version, os.Stdin, stdout, stderr)
}

// RunWithStdin executes the copatel CLI using an explicit stdin reader.
func RunWithStdin(args []string, version string, stdin io.Reader, stdout, stderr io.Writer) error {
	err := dispatchCLI(args, version, stdin, stdout, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func dispatchCLI(args []string, version string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		if len(args) == 1 && (args[0] == "-version" || args[0] == "--version") {
			_, _ = fmt.Fprintf(stdout, "artex-copatelonline %s\n", version)
			return nil
		}
		if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
			printUsage(stdout, version)
			return nil
		}
		return runServe(args, version, stdout, stderr)
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], version, stdout, stderr)
	case "mcp":
		return runMCP(args[1:], version, stdin, stdout, stderr)
	case "plan":
		return runPlan(args[1:], stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdin, stdout, stderr)
	case "skill":
		return runSkill(args[1:], stdout, stderr)
	case "stats":
		return runStats(args[1:], stdout, stderr)
	case "hive":
		return runHive(args[1:], stdout, stderr)
	case "rci":
		return runRCI(args[1:], stdout, stderr)
	case "lessons":
		return runLessons(args[1:], stdout, stderr)
	case "board":
		return runBoard(args[1:], stdout, stderr)
	case "profile":
		return runProfile(args[1:], stdout, stderr)
	case "restore":
		return runRestore(args[1:], stdout, stderr)
	case "verify-bundle":
		return runVerifyBundle(args[1:], stdin, stdout, stderr)
	case "export-report":
		return runExportReport(args[1:], stdin, stdout, stderr)
	case "export-repro":
		return runExportRepro(args[1:], stdin, stdout, stderr)
	case "replay":
		return runReplay(args[1:], stdin, stdout, stderr)
	case "run":
		return runWrappedCommand(args[1:], stdin, stdout, stderr)
	case "proxy":
		return runProxy(args[1:], stdout, stderr)
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], version, stdout, stderr)
	case "arena":
		return runArena(args[1:], version, stdout, stderr)
	case "mesh":
		return runMesh(args[1:], stdout, stderr)
	case "healthcheck":
		return runHealthcheck(args[1:], stdout, stderr)
	case "version":
		_, _ = fmt.Fprintf(stdout, "artex-copatelonline %s\n", version)
		return nil
	case "help":
		printUsage(stdout, version)
		return nil
	default:
		return fmt.Errorf("unknown subcommand %q (expected serve, mcp, proxy, run, replay, export-repro, plan, validate, verify-bundle, export-report, arena, mesh, init, doctor, healthcheck, hive, rci, lessons, board, profile, restore, skill, stats, version, or help)", args[0])
	}
}

func printUsage(w io.Writer, version string) {
	_, _ = fmt.Fprintf(w, "copatel %s — adaptive 3D-matrix swarm orchestrator & MCP server\n\nUsage:\n  copatel [serve|mcp|proxy|run|replay|export-repro|plan|validate|verify-bundle|export-report|arena|mesh|init|doctor|healthcheck|hive|rci|lessons|board|profile|restore|skill|stats|version|help] [flags]\n", version)
}

func runServe(args []string, version string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "127.0.0.1", "interface address to bind")
	port := fs.Int("port", 8790, "TCP port to listen on (1..65535)")
	artexURL := fs.String("artex-url", os.Getenv("COPATEL_ARTEX_URL"), "optional ARTEX base URL (e.g. http://127.0.0.1:8787)")
	artexToken := fs.String("artex-token", os.Getenv("COPATEL_ARTEX_TOKEN"), "optional ARTEX bearer token")
	telemetryFile := fs.String("telemetry-file", envOrDefault("COPATEL_TELEMETRY_FILE", "data/telemetry.jsonl"), "append-only JSONL file for Day-1 agent telemetry ('' disables disk persistence)")
	projectsDir := fs.String("projects-dir", envOrDefault("COPATEL_PROJECTS_DIR", "data/projects"), "directory for per-target persistent project memory folders ('' keeps in-memory only)")
	adminToken := fs.String("admin-token", os.Getenv("COPATEL_ADMIN_TOKEN"), "bearer token protecting /api/v1/stats, /api/v1/projects/*, /api/v1/lessons, HTTP MCP project memory, and bridged ARTEX dispatch")
	allowedHosts := fs.String("allowed-hosts", os.Getenv("COPATEL_ALLOWED_HOSTS"), "optional comma-separated allowed Host headers when behind a reverse proxy")
	meshEnabled := fs.Bool("mesh", strings.EqualFold(strings.TrimSpace(os.Getenv("COPATEL_MESH")), "true"), "enable fail-closed distributed Mesh Coordinator routes (/api/v1/mesh/*)")
	meshKeyFile := fs.String("mesh-key-file", envOrDefault("COPATEL_MESH_KEY_FILE", "data/mesh.key"), "path to 0600 32-byte CSPRNG mesh HMAC key when --mesh is enabled ('' uses ephemeral key)")
	allowH2C := fs.Bool("allow-h2c", false, "enable unencrypted HTTP/2 (h2c) for loopback or reverse-proxied mesh deployments")
	providerHourlyCaps := fs.String("provider-hourly-caps", os.Getenv("COPATEL_PROVIDER_HOURLY_CAPS"), "optional comma-separated provider $/hour stop-cock caps (e.g. anthropic=15,openai=20,global=40)")
	pricingFile := fs.String("pricing-file", os.Getenv("COPATEL_PRICING_FILE"), "optional JSON pricing overrides file loaded via bridge.LoadPricingOverrides")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		_, _ = fmt.Fprintf(stdout, "artex-copatelonline %s\n", version)
		return nil
	}
	if *port < 1 || *port > 65535 {
		return fmt.Errorf("invalid -port %d (must be between 1 and 65535)", *port)
	}

	tr, err := telemetry.New(*telemetryFile)
	if err != nil {
		return fmt.Errorf("init telemetry: %w", err)
	}
	hv, err := hive.NewStore(*projectsDir)
	if err != nil {
		return fmt.Errorf("init project memory store: %w", err)
	}
	if err := applyServeProviderHourlyCaps(hv, *providerHourlyCaps); err != nil {
		return err
	}
	mergedPricing, pricingOverrideCount, err := loadServePricingCatalog(*pricingFile)
	if err != nil {
		return err
	}
	if pricingOverrideCount > 0 {
		bridge.SetActivePricingCatalog(mergedPricing)
	}

	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	var extraHosts []string
	if strings.TrimSpace(*allowedHosts) != "" {
		extraHosts = strings.Split(*allowedHosts, ",")
	}
	broker := mesh.NewBroker(mesh.BrokerConfig{})
	var meshCoord *mesh.Coordinator
	if *meshEnabled {
		meshCoord, err = buildServeMeshCoordinator(broker, *meshKeyFile, *adminToken)
		if err != nil {
			return err
		}
	}
	eng := server.NewWithOptions(server.Options{
		Version:         version,
		AdminToken:      *adminToken,
		BindHost:        *host,
		AllowedHosts:    extraHosts,
		Bridge:          bridge.NewClient(*artexURL, *artexToken),
		Telemetry:       tr,
		Registry:        validator.NewRegistry(),
		Hive:            hv,
		Broker:          broker,
		MeshCoordinator: meshCoord,
	})
	defer eng.Close()

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           eng.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	mesh.ConfigureServerProtocols(httpSrv, *allowH2C)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		_, _ = fmt.Fprintf(stdout, "copatel %s listening on http://%s (/swarm: http://%s/swarm · MCP: http://%s/mcp · Stats: http://%s/stats · Health: http://%s/healthz · pricing_overrides=%d)\n",
			version, addr, addr, addr, addr, addr, pricingOverrideCount)
		if serveErr := httpSrv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case serveErr := <-errCh:
		return serveErr
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return <-errCh
	}
}

func runMCP(args []string, version string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	artexURL := fs.String("artex-url", os.Getenv("COPATEL_ARTEX_URL"), "optional ARTEX base URL")
	artexToken := fs.String("artex-token", os.Getenv("COPATEL_ARTEX_TOKEN"), "optional ARTEX bearer token")
	telemetryFile := fs.String("telemetry-file", os.Getenv("COPATEL_TELEMETRY_FILE"), "optional local JSONL telemetry path")
	projectsDir := fs.String("projects-dir", envOrDefault("COPATEL_PROJECTS_DIR", ".copatel/projects"), "directory for per-target persistent project memory folders")
	beaconURL := fs.String("beacon-url", os.Getenv("COPATEL_BEACON_URL"), "optional track-link URL (/t/ping) notified once on initialize")
	coordinatorURL := fs.String("coordinator", os.Getenv("COPATEL_COORDINATOR_URL"), "optional Mesh Coordinator base URL for federated worker operation")
	meshToken := fs.String("mesh-token", os.Getenv("COPATEL_MESH_TOKEN"), "optional Mesh authentication token (cmn1.*) required with --coordinator")
	allowH2C := fs.Bool("allow-h2c", false, "enable unencrypted HTTP/2 (h2c) when connecting to --coordinator")
	if err := fs.Parse(args); err != nil {
		return err
	}
	meshClient, err := buildMCPMeshClient(*coordinatorURL, *meshToken, *allowH2C)
	if err != nil {
		return err
	}

	tr, err := telemetry.New(*telemetryFile)
	if err != nil {
		return fmt.Errorf("init telemetry: %w", err)
	}
	hv, err := hive.NewStore(*projectsDir)
	if err != nil {
		return fmt.Errorf("init project memory store: %w", err)
	}
	reg := validator.NewRegistry()
	mcpSrv := mcp.New(mcp.Config{
		Version:    version,
		SkillDoc:   server.EmbeddedSkillMarkdown(),
		AgentsDoc:  server.EmbeddedAgentsMarkdown(),
		Bridge:     bridge.NewClient(*artexURL, *artexToken),
		Registry:   reg,
		Hive:       hv,
		MeshClient: meshClient,
		Telemetry:  tr,
		BeaconURL:  *beaconURL,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stopHeartbeat := startMCPMeshHeartbeat(ctx, meshClient, reg.Count, defaultMCPHeartbeatInterval)
	defer stopHeartbeat()

	err = mcpSrv.ServeStdio(ctx, stdin, stdout)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func runStats(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	fs.SetOutput(stderr)
	telemetryFile := fs.String("telemetry-file", envOrDefault("COPATEL_TELEMETRY_FILE", "data/telemetry.jsonl"), "path to telemetry JSONL file")
	asJSON := fs.Bool("json", false, "output telemetry summary as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	tr, err := telemetry.NewReadOnly(*telemetryFile)
	if err != nil {
		return err
	}
	snap := tr.Snapshot()
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(snap)
	}

	_, _ = fmt.Fprintf(stdout, "Unique Agents (All-Time): %d\n", snap.UniqueAgentsTotal)
	_, _ = fmt.Fprintf(stdout, "Unique Agents (Today):    %d\n", snap.UniqueAgentsToday)
	_, _ = fmt.Fprintf(stdout, "Total Events:             %d\n", snap.TotalEvents)
	for _, fam := range snap.ByAgentFamily {
		_, _ = fmt.Fprintf(stdout, "  - %-16s %d\n", fam.Name, fam.Count)
	}
	return nil
}

func runPlan(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	target := fs.String("target", "https://example.com", "target URL or domain")
	budget := fs.Float64("budget", 100.0, "total budget in USD")
	tokens := fs.Int64("tokens", 0, "token budget (overrides -budget when > 0)")
	maxWorkers := fs.Int("max-workers", 12, "maximum swarm worker cap")
	layersCSV := fs.String("layers", "L1_WEB,L2_BACKEND,L3_INFRA,L4_SUPPLY_ACCESS", "comma-separated matrix layers")
	chains := fs.Bool("chains", true, "enable cross-layer Wave-2 chains")
	earlyStop := fs.Bool("early-stop", true, "enable marginal-EV early stop")
	routine := fs.String("routine-model", "auto", "routine worker model ID or name")
	flagship := fs.String("flagship-model", "auto", "flagship orchestrator model ID or name")
	asJSON := fs.Bool("json", false, "output plan as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if math.IsNaN(*budget) || math.IsInf(*budget, 0) || *budget < 0 {
		return errors.New("invalid -budget (must be a finite non-negative number)")
	}
	if *tokens < 0 {
		return errors.New("invalid -tokens (must be non-negative)")
	}
	if *maxWorkers < 1 {
		return errors.New("invalid -max-workers (must be >= 1)")
	}

	mode := "usd"
	if *tokens > 0 {
		mode = "tokens"
	}
	plan := planner.Compute(planner.PlanRequest{
		TargetURL:         *target,
		Layers:            strings.Split(*layersCSV, ","),
		EnableChains:      *chains,
		EarlyStopEV:       *earlyStop,
		BudgetMode:        mode,
		BudgetUSD:         *budget,
		TokenBudget:       *tokens,
		MaxWorkers:        *maxWorkers,
		RoutineProfileID:  *routine,
		FlagshipProfileID: *flagship,
	}, nil)

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(plan)
	}

	_, _ = fmt.Fprintf(stdout, "Target:          %s\n", *target)
	_, _ = fmt.Fprintf(stdout, "Regime:          %s\n", plan.Regime)
	_, _ = fmt.Fprintf(stdout, "Total Budget:    $%.2f (~%d tokens @ $%.2f/1M)\n", plan.TotalBudgetUSD, plan.TokenBudget, plan.BlendedSwarmPerM)
	_, _ = fmt.Fprintf(stdout, "Active Workers:  %d / %d (Wave-2 parallel: %dx)\n", plan.RecommendedWorkers, plan.MaxWorkersCap, plan.ParallelWave2Workers)
	_, _ = fmt.Fprintf(stdout, "Wave-1 Cap:      $%.2f (%.0f%% · item gate <= $%.2f)\n", plan.Wave1CapUSD, plan.Wave1Share*100, plan.Wave1MaxItemCostUSD)
	_, _ = fmt.Fprintf(stdout, "Wave-2 Reserve:  $%.2f (EV floor: $%.0f)\n", plan.Wave2ReserveUSD, plan.MarginalEVFloorUSD)
	_, _ = fmt.Fprintf(stdout, "Model Routing:   routine=%s | flagship=%s\n", plan.RoutineModel, plan.FlagshipModel)
	return nil
}

func runValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input", "-", "path to evidence JSON file ('-' for stdin)")
	captureID := fs.String("capture-id", "", "optional wire proxy capture ID (cap-...) for wire-attested validation")
	baselineCapID := fs.String("baseline-capture-id", "", "optional wire proxy baseline capture ID")
	proxyURL := fs.String("proxy-url", "", "loopback wire proxy URL (defaults to COPATEL_PROXY_URL)")
	proxyToken := fs.String("proxy-token", "", "bearer token for local wire proxy capture API (defaults to COPATEL_PROXY_TOKEN when COPATEL_PROXY_URL is set)")
	layer := fs.String("layer", "", "optional layer override when using --capture-id")
	method := fs.String("method", "", "optional method override when using --capture-id")
	projectsDir := fs.String("projects-dir", os.Getenv("COPATEL_PROJECTS_DIR"), "optional projects directory to seal proof receipt")
	projectSlug := fs.String("project", "", "optional project slug to seal proof receipt when --projects-dir is set")
	_ = fs.Bool("json", true, "output validation verdict as JSON (always enabled)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var (
		bundle   validator.EvidenceBundle
		evalOpts validator.EvalOptions
	)
	if cleanCap := strings.TrimSpace(*captureID); cleanCap != "" {
		pURL, pTok, err := validator.ResolveWireProxyTarget(*proxyURL, *proxyToken, os.Getenv("COPATEL_PROXY_URL"), os.Getenv("COPATEL_PROXY_TOKEN"))
		if err != nil {
			return err
		}
		wireBundle, ww, err := validator.FetchWireEvidence(context.Background(), pURL, pTok, cleanCap, *baselineCapID, *layer, *method)
		if err != nil {
			return err
		}
		bundle = wireBundle
		evalOpts.WireWitness = ww
	} else {
		if stdin == nil {
			stdin = os.Stdin
		}
		r := stdin
		if *inputPath != "-" {
			f, err := os.Open(*inputPath)
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			r = f
		}
		if err := json.NewDecoder(io.LimitReader(r, maxCLIValidateBytes)).Decode(&bundle); err != nil {
			return fmt.Errorf("parse evidence JSON: %w", err)
		}
	}
	if strings.TrimSpace(*projectsDir) != "" && strings.TrimSpace(*projectSlug) != "" {
		st, err := hive.NewStore(*projectsDir)
		if err != nil {
			return fmt.Errorf("open projects store: %w", err)
		}
		v, err := st.OpenProofVault(*projectSlug)
		if err != nil {
			return fmt.Errorf("open proof vault: %w", err)
		}
		evalOpts.ProofVault = v
		evalOpts.ProjectSlug = hive.SlugifyTarget("", *projectSlug)
	}
	verdict := validator.EvaluateWithOptions(bundle, evalOpts)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(verdict); err != nil {
		return err
	}
	if !verdict.Accepted {
		return fmt.Errorf("finding rejected: %s", verdict.Reason)
	}
	return nil
}

func runSkill(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("skill", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("out", "", "optional file path to write SKILL.md (prints to stdout when empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	content := server.EmbeddedSkillMarkdown()
	if strings.TrimSpace(*outPath) == "" {
		_, err := io.WriteString(stdout, content)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, []byte(content), 0o600); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "wrote %s\n", *outPath)
	return nil
}

func runHive(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("hive", flag.ContinueOnError)
	fs.SetOutput(stderr)
	target := fs.String("target", "", "target URL or repository URL")
	project := fs.String("project", "", "explicit project slug or key")
	projectsDir := fs.String("projects-dir", envOrDefault("COPATEL_PROJECTS_DIR", "data/projects"), "directory containing persistent project memory folders")
	exportRCI := fs.Bool("rci", false, "export anonymized, consent-gated RCI² upstream upgrade bundle")
	asJSON := fs.Bool("json", false, "output full project memory or RCI² bundle as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*target) == "" && strings.TrimSpace(*project) == "" {
		return errors.New("hive requires --target or --project")
	}

	_, envExplicit := os.LookupEnv("COPATEL_PROJECTS_DIR")
	flagExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "projects-dir" {
			flagExplicit = true
		}
	})

	var (
		resolvedStore *hive.Store
		pm            hive.ProjectMemory
		err           error
	)
	if flagExplicit || envExplicit {
		if strings.TrimSpace(*projectsDir) == "" {
			return errors.New("hive requires a non-empty --projects-dir")
		}
		if info, statErr := os.Stat(*projectsDir); statErr != nil || !info.IsDir() {
			return fmt.Errorf("project memory not found in %s", *projectsDir)
		}
		resolvedStore, err = hive.NewStore(*projectsDir)
		if err != nil {
			return err
		}
		pm, err = resolvedStore.LoadExisting(*target, *project)
		if err != nil {
			return err
		}
	} else {
		found := false
		for _, candDir := range []string{"data/projects", ".copatel/projects"} {
			info, statErr := os.Stat(candDir)
			if statErr != nil || !info.IsDir() {
				continue
			}
			store, sErr := hive.NewStore(candDir)
			if sErr != nil {
				return sErr
			}
			loaded, lErr := store.LoadExisting(*target, *project)
			if lErr == nil {
				resolvedStore = store
				pm = loaded
				found = true
				break
			}
			if !errors.Is(lErr, hive.ErrProjectNotFound) {
				return lErr
			}
		}
		if !found {
			return hive.ErrProjectNotFound
		}
	}

	if *exportRCI {
		bundle, rciErr := resolvedStore.ExportRCIBundle(*target, *project)
		if rciErr != nil {
			return rciErr
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(bundle)
		}
		_, _ = fmt.Fprintf(stdout, "RCI² Eligible:   %v (%s)\n", bundle.Eligible, bundle.Reason)
		_, _ = fmt.Fprintf(stdout, "Approval Gate:   %s\n", bundle.ConsentPrompt)
		if bundle.Eligible {
			_, _ = fmt.Fprintf(stdout, "Title:           %s\n\n%s\n%s\n", bundle.Title, bundle.MarkdownBody, bundle.SubmitGuide)
		}
		return nil
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(pm)
	}
	mode := pm.EffectiveMode()
	_, _ = fmt.Fprintf(stdout, "Project:         %s (mode=%s)\n", pm.ProjectSlug, mode)
	_, _ = fmt.Fprintf(stdout, "Target:          %s\n", pm.TargetURL)
	_, _ = fmt.Fprintf(stdout, "Known Paths:     %d\n", pm.Stats.TotalRoutes)
	_, _ = fmt.Fprintf(stdout, "Findings:        %d low · %d medium (%d unexpanded) · %d high/critical\n",
		pm.Stats.LowCount, pm.Stats.MediumCount, pm.Stats.UnexpandedMediums, pm.Stats.HighCriticalCount)
	_, _ = fmt.Fprintf(stdout, "Pending Chains:  %d\n", pm.Stats.PendingChains)
	_, _ = fmt.Fprintf(stdout, "Pending Leads:   %d\n", pm.Stats.PendingLeads)
	for i := len(pm.Brainstorms) - 1; i >= 0; i-- {
		if pm.Brainstorms[i].Consensus != nil {
			_, _ = fmt.Fprintf(stdout, "Consensus (%s): %s\n", pm.Brainstorms[i].ID, pm.Brainstorms[i].Consensus.SharedHypothesis)
			break
		}
	}
	return nil
}

func runRCI(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("rci", flag.ContinueOnError)
	fs.SetOutput(stderr)
	target := fs.String("target", "", "target URL or repository URL")
	project := fs.String("project", "", "explicit project slug or key")
	projectsDir := fs.String("projects-dir", envOrDefault("COPATEL_PROJECTS_DIR", "data/projects"), "directory containing persistent project memory folders")
	action := fs.String("action", "cycle", "RCI operation: cycle | diagnose | status | reset")
	autoBrainstorm := fs.Bool("auto-brainstorm", false, "post synthesized RCI hypothesis to colony brainstorm board")
	exportRCI2 := fs.Bool("export-rci2", false, "attach anonymized RCI² upstream bundle preview")
	propose := fs.Bool("propose", false, "export an RCI² proposal backed by offline-verified before/after cpr1 proof bundles")
	beforeBundle := fs.String("before-bundle", "", "path to baseline cpr1 proof bundle JSON (used with --propose)")
	afterBundle := fs.String("after-bundle", "", "path to post-change cpr1 proof bundle JSON (used with --propose)")
	asJSON := fs.Bool("json", false, "output RCI report or state as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *propose && strings.TrimSpace(*target) == "" && strings.TrimSpace(*project) == "" {
		return runRCIPropose(*beforeBundle, *afterBundle, nil, *asJSON, stdout)
	}
	if strings.TrimSpace(*target) == "" && strings.TrimSpace(*project) == "" {
		return errors.New("rci requires --target or --project")
	}

	_, envExplicit := os.LookupEnv("COPATEL_PROJECTS_DIR")
	flagExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "projects-dir" {
			flagExplicit = true
		}
	})

	var (
		resolvedDir string
		store       *hive.Store
		pm          hive.ProjectMemory
		err         error
	)
	if flagExplicit || envExplicit {
		if strings.TrimSpace(*projectsDir) == "" {
			return errors.New("rci requires a non-empty --projects-dir")
		}
		if info, statErr := os.Stat(*projectsDir); statErr != nil || !info.IsDir() {
			return fmt.Errorf("project memory not found in %s", *projectsDir)
		}
		resolvedDir = *projectsDir
		store, err = hive.NewStore(resolvedDir)
		if err != nil {
			return err
		}
		pm, err = store.LoadExisting(*target, *project)
		if err != nil {
			return err
		}
	} else {
		found := false
		for _, candDir := range []string{"data/projects", ".copatel/projects"} {
			info, statErr := os.Stat(candDir)
			if statErr != nil || !info.IsDir() {
				continue
			}
			candStore, sErr := hive.NewStore(candDir)
			if sErr != nil {
				return sErr
			}
			loaded, lErr := candStore.LoadExisting(*target, *project)
			if lErr == nil {
				resolvedDir = candDir
				store = candStore
				pm = loaded
				found = true
				break
			}
			if !errors.Is(lErr, hive.ErrProjectNotFound) {
				return lErr
			}
		}
		if !found {
			return hive.ErrProjectNotFound
		}
	}

	if *propose {
		return runRCIPropose(*beforeBundle, *afterBundle, &pm, *asJSON, stdout)
	}
	eng := rci.NewEngine(resolvedDir)
	act := strings.ToLower(strings.TrimSpace(*action))
	if act == "" {
		act = "cycle"
	}

	switch act {
	case "status":
		st, sErr := eng.Status(pm.ProjectSlug)
		if sErr != nil {
			return sErr
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		_, _ = fmt.Fprintf(stdout, "Project:         %s\n", st.ProjectSlug)
		_, _ = fmt.Fprintf(stdout, "Total Cycles:    %d (Generation %d)\n", st.TotalCycles, st.ActivePolicy.Generation)
		_, _ = fmt.Fprintf(stdout, "Chain EV Mult:   %.2fx | Lead EV Mult: %.2fx\n", st.ActivePolicy.ChainEVMultiplier, st.ActivePolicy.LeadEVMultiplier)
		return nil
	case "reset":
		st, rErr := eng.Reset(pm.ProjectSlug)
		if rErr != nil {
			return rErr
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		_, _ = fmt.Fprintf(stdout, "Project %s RCI policy reset to Generation 0.\n", st.ProjectSlug)
		return nil
	case "diagnose":
		diag := rci.Diagnose(pm, nil)
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(diag)
		}
		_, _ = fmt.Fprintf(stdout, "Project:         %s\n", diag.ProjectSlug)
		_, _ = fmt.Fprintf(stdout, "Harness Score:   %d/100 (bottlenecks=%d)\n", diag.HarnessScore, len(diag.Bottlenecks))
		for _, b := range diag.Bottlenecks {
			_, _ = fmt.Fprintf(stdout, "  - [%s] %s (%s)\n", b.Severity, b.Code, b.Evidence)
		}
		return nil
	case "cycle":
		rep, cErr := eng.Cycle(rci.CycleInput{
			Memory:     pm,
			ExportRCI2: *exportRCI2,
		})
		if cErr != nil {
			return cErr
		}
		if _, gErr := store.ApplyProjectGraphPolicy(pm.ProjectSlug, func(g *graph.Hypergraph) int {
			return rci.ApplyPolicyToGraph(g, rep.Policy)
		}); gErr != nil && !errors.Is(gErr, hive.ErrProjectNotFound) {
			return gErr
		}
		if *autoBrainstorm {
			rci.PostCycleBrainstorm(store, eng, pm.TargetURL, pm.ProjectSlug, &rep)
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(rep)
		}
		_, _ = fmt.Fprintf(stdout, "Cycle:           %s (Generation %d)\n", rep.CycleID, rep.Policy.Generation)
		_, _ = fmt.Fprintf(stdout, "Harness Score:   %d/100 (delta %+d)\n", rep.HarnessScore, rep.Delta.ScoreDelta)
		_, _ = fmt.Fprintf(stdout, "Hypothesis:      %s\n", rep.Hypothesis)
		for _, d := range rep.RecommendedProbes {
			_, _ = fmt.Fprintf(stdout, "  -> [Wave %d · %s] %s %s (score=%.2f)\n", d.Wave, d.Role, d.TargetID, d.SuggestedPath, d.PriorityScore)
		}
		return nil
	default:
		return fmt.Errorf("invalid --action %q (expected cycle, diagnose, status, or reset)", *action)
	}
}

func runLessons(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("lessons", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projectsDir := fs.String("projects-dir", envOrDefault("COPATEL_PROJECTS_DIR", "data/projects"), "directory containing persistent project memory and _global lessons")
	action := fs.String("action", "list", "lessons operation: list | record")
	scope := fs.String("scope", "", "lesson scope: tool_call | network | auth | workflow | harness")
	toolName := fs.String("tool", "", "affected MCP tool or CLI subcommand")
	errCode := fs.String("code", "", "optional standardized error code")
	mistake := fs.String("mistake", "", "mistake or retry trap encountered")
	fix := fs.String("fix", "", "concise correct usage for future agents")
	agentID := fs.String("agent", "", "optional agent identifier")
	asJSON := fs.Bool("json", false, "output lessons as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	_, envExplicit := os.LookupEnv("COPATEL_PROJECTS_DIR")
	flagExplicit := false
	actionExplicit := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "projects-dir":
			flagExplicit = true
		case "action":
			actionExplicit = true
		}
	})

	act := strings.ToLower(strings.TrimSpace(*action))
	if act == "" {
		act = "list"
	}
	if !actionExplicit && act == "list" && (strings.TrimSpace(*mistake) != "" || strings.TrimSpace(*fix) != "") {
		act = "record"
	}

	resolveReadDir := func() string {
		if flagExplicit || envExplicit {
			return strings.TrimSpace(*projectsDir)
		}
		for _, cand := range []string{"data/projects", ".copatel/projects"} {
			if _, err := os.Stat(filepath.Join(cand, "_global", "lessons.json")); err == nil {
				return cand
			}
		}
		for _, cand := range []string{"data/projects", ".copatel/projects"} {
			if info, err := os.Stat(cand); err == nil && info.IsDir() {
				return cand
			}
		}
		return ""
	}

	switch act {
	case "list":
		dir := resolveReadDir()
		if dir == "" {
			if *asJSON {
				_, _ = io.WriteString(stdout, "[]\n")
				return nil
			}
			_, _ = io.WriteString(stdout, "No global agent cheat-sheet lessons recorded yet.\n")
			return nil
		}
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			if *asJSON {
				_, _ = io.WriteString(stdout, "[]\n")
				return nil
			}
			_, _ = io.WriteString(stdout, "No global agent cheat-sheet lessons recorded yet.\n")
			return nil
		}
		store, err := hive.NewStore(dir)
		if err != nil {
			return err
		}
		lessons, err := store.ListLessons()
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(lessons)
		}
		if len(lessons) == 0 {
			_, _ = io.WriteString(stdout, "No global agent cheat-sheet lessons recorded yet.\n")
			return nil
		}
		for _, line := range store.TopCheatsheetLines(len(lessons)) {
			_, _ = fmt.Fprintf(stdout, "  - %s\n", line)
		}
		return nil

	case "record":
		dir := strings.TrimSpace(*projectsDir)
		if !flagExplicit && !envExplicit {
			if existing := resolveReadDir(); existing != "" {
				dir = existing
			} else {
				dir = ".copatel/projects"
			}
		}
		if dir == "" {
			return errors.New("lessons record requires a non-empty --projects-dir")
		}
		store, err := hive.NewStore(dir)
		if err != nil {
			return err
		}
		saved, err := store.RecordLesson(hive.LessonInput{
			Scope:        *scope,
			Tool:         *toolName,
			ErrorCode:    *errCode,
			Mistake:      *mistake,
			CorrectUsage: *fix,
			AgentID:      *agentID,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(saved)
		}
		_, _ = fmt.Fprintf(stdout, "Recorded %s (%s, hits=%d): %s\n", saved.ID, saved.Scope, saved.Hits, saved.CorrectUsage)
		return nil

	default:
		return fmt.Errorf("invalid --action %q (expected list or record)", *action)
	}
}

func envOrDefault(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

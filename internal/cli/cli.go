// Package cli implements the command-line interface for copatel.
package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/server"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const maxCLIValidateBytes = 2 << 20 // 2 MiB

// Run executes the copatel CLI with the provided arguments, version string, and streams.
func Run(args []string, version string, stdout, stderr io.Writer) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		if len(args) == 1 && (args[0] == "-version" || args[0] == "--version") {
			_, _ = fmt.Fprintf(stdout, "artex-copatelonline %s\n", version)
			return nil
		}
		return runServe(args, version, stdout, stderr)
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], version, stdout, stderr)
	case "plan":
		return runPlan(args[1:], stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "skill":
		return runSkill(args[1:], stdout, stderr)
	case "version":
		_, _ = fmt.Fprintf(stdout, "artex-copatelonline %s\n", version)
		return nil
	default:
		return fmt.Errorf("unknown subcommand %q (expected serve, plan, validate, skill, or version)", args[0])
	}
}

func runServe(args []string, version string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "127.0.0.1", "interface address to bind")
	port := fs.Int("port", 8790, "TCP port to listen on (1..65535)")
	artexURL := fs.String("artex-url", os.Getenv("COPATEL_ARTEX_URL"), "optional ARTEX base URL (e.g. http://127.0.0.1:8787)")
	artexToken := fs.String("artex-token", os.Getenv("COPATEL_ARTEX_TOKEN"), "optional ARTEX bearer token")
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

	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	eng := server.New(bridge.NewClient(*artexURL, *artexToken))
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           eng.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	_, _ = fmt.Fprintf(stdout, "copatel %s listening on http://%s\n", version, addr)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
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

func runValidate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inputPath := fs.String("input", "-", "path to evidence JSON file ('-' for stdin)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var r io.Reader = os.Stdin
	if *inputPath != "-" {
		f, err := os.Open(*inputPath)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		r = f
	}

	var bundle validator.EvidenceBundle
	if err := json.NewDecoder(io.LimitReader(r, maxCLIValidateBytes)).Decode(&bundle); err != nil {
		return fmt.Errorf("parse evidence JSON: %w", err)
	}
	verdict := validator.Evaluate(bundle)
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

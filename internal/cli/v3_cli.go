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
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/cli/arena"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/server"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const (
	maxVerifyBundleBytes        = 64 << 20 // 64 MiB
	defaultHealthcheckURL       = "http://127.0.0.1:8790/healthz"
	defaultHealthcheckTimeout   = 3 * time.Second
	maxHealthcheckBodyBytes     = 4096
	defaultMCPHeartbeatInterval = 10 * time.Second
)

// ExitError pairs an operational CLI error with a deterministic process exit code.
type ExitError struct {
	Code int
	Err  error
}

// Error returns the error message for ExitError.
func (e *ExitError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

// Unwrap returns the wrapped error for errors.Is and errors.As matching.
func (e *ExitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ExitCode returns the deterministic numeric exit status associated with this error.
func (e *ExitError) ExitCode() int {
	if e == nil {
		return 0
	}
	return e.Code
}

// ExitCodeOf extracts the deterministic exit code from err (0 for nil, 1 for untyped errors).
func ExitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var ee *ExitError
	if errors.As(err, &ee) && ee.Code > 0 {
		return ee.Code
	}
	return 1
}

func runVerifyBundle(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify-bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "path to proof bundle JSON file (use '-' for stdin)")
	pubKeyHex := fs.String("pubkey", "", "optional hex-encoded Ed25519 public key pin")
	requireWire := fs.Bool("require-wire-attested", false, "require every accepted receipt to carry a cpr2 proxy_wire WireWitness")
	minWitnesses := fs.Int("min-witnesses", 0, "minimum distinct trusted external witness signatures required")
	trustedWitnesses := fs.String("trusted-witnesses", "", "comma-separated hex-encoded trusted witness Ed25519 public keys (required when --min-witnesses > 0)")
	asJSON := fs.Bool("json", false, "output verification report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *minWitnesses < 0 {
		return errors.New("verify-bundle --min-witnesses must be non-negative")
	}

	target := strings.TrimSpace(*bundlePath)
	if target == "" && fs.NArg() > 0 {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if target == "" {
		return errors.New("verify-bundle requires --bundle <path> (or '-' for stdin)")
	}

	bundle, err := loadAndDecodeBundle(target, stdin)
	if err != nil {
		return err
	}

	report := proof.VerifyBundleWithOptions(bundle, proof.VerifyOptions{
		ExpectedPubKeyHex:     strings.TrimSpace(*pubKeyHex),
		RequireWireAttested:   *requireWire,
		MinWitnesses:          *minWitnesses,
		TrustedWitnessPubKeys: splitCommaTrimmed(*trustedWitnesses),
	})
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		writeVerifyBundleSummary(stdout, report)
	}

	if !report.Verified {
		detail := report.Code
		if len(report.Errors) > 0 {
			detail = fmt.Sprintf("%s: %s", report.Code, report.Errors[0])
		}
		return &ExitError{Code: report.ExitCode, Err: errors.New(detail)}
	}
	return nil
}

func runArena(args []string, version string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("arena", flag.ContinueOnError)
	fs.SetOutput(stderr)
	_ = fs.Bool("compare", true, "run 3-way side-by-side comparison (unquoted vs v2.9 vs v4.0)")
	seed := fs.Uint64("seed", arena.DefaultSeed, "deterministic RNG seed")
	budget := fs.Float64("budget", arena.DefaultBudgetUSD, "campaign USD budget cap")
	pack := fs.String("pack", arena.PackCore, "arena benchmark pack: core (4 loopback targets)")
	byoa := fs.String("byoa", "", "optional external agent command benchmarked against live loopback arena targets")
	agentCmd := fs.String("agent-cmd", "", "alias for --byoa")
	outSVG := fs.String("out-svg", "", "optional output path for 1200x675 SVG chart")
	outProofs := fs.String("out-proofs", "", "optional output path for offline-verifiable cpr1 ProofBundle JSON")
	asJSON := fs.Bool("json", false, "output arena benchmark report as JSON")
	serveSwarm := fs.Bool("serve-swarm", false, "serve live /swarm Cinema on loopback hydrated from the completed arena report")
	openFlag := fs.Bool("open", false, "open /swarm#key=<token> in local browser when --serve-swarm is enabled")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var (
		onEvent func(arena.Event)
		cinema  *arenaSwarmCinema
	)
	if *serveSwarm {
		var err error
		cinema, err = startArenaSwarmCinema(version)
		if err != nil {
			return err
		}
		defer cinema.Close()
		swarmURL := cinema.SwarmURL()
		_, _ = fmt.Fprintf(stderr, "copatel arena /swarm cinema live at %s\nAuthorization: Bearer %s\n", swarmURL, cinema.Token())
		onEvent = func(ev arena.Event) {
			cinema.Publish(ev)
		}
	}

	resolvedAgentCmd := strings.TrimSpace(*byoa)
	if resolvedAgentCmd == "" {
		resolvedAgentCmd = strings.TrimSpace(*agentCmd)
	}
	rep, err := arena.RunArena(ctx, arena.Options{
		Seed:         *seed,
		BudgetUSD:    *budget,
		Pack:         strings.TrimSpace(*pack),
		AgentCmd:     resolvedAgentCmd,
		ProofOutPath: strings.TrimSpace(*outProofs),
		SVGOutPath:   strings.TrimSpace(*outSVG),
		OnEvent:      onEvent,
	})
	if err != nil {
		return err
	}

	if cinema != nil {
		if herr := cinema.Hydrate(rep); herr != nil {
			return herr
		}
		if *openFlag {
			openBrowserBestEffort(cinema.SwarmURL())
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	} else {
		_, _ = io.WriteString(stdout, arena.FormatSummaryTable(rep))
	}

	if cinema != nil {
		_, _ = fmt.Fprintf(stderr, "press Ctrl+C to stop /swarm cinema server\n")
		<-ctx.Done()
	}
	return nil
}

type arenaSwarmCinema struct {
	eng      *server.Engine
	hive     *hive.Store
	registry *validator.Registry
	broker   *mesh.Broker
	httpSrv  *http.Server
	tempDir  string
	addr     string
	token    string
}

func startArenaSwarmCinema(version string) (*arenaSwarmCinema, error) {
	token := strings.TrimSpace(os.Getenv("COPATEL_ADMIN_TOKEN"))
	if token == "" {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return nil, errors.New("arena failed to generate ephemeral admin token")
		}
		token = hex.EncodeToString(raw)
	}
	tempDir, err := os.MkdirTemp("", "copatel-arena-swarm-*")
	if err != nil {
		return nil, errors.New("arena failed to allocate isolated swarm temp store")
	}
	hv, err := hive.NewStore(tempDir)
	if err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, fmt.Errorf("arena failed to init isolated hive store: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, errors.New("arena failed to bind loopback /swarm cinema listener")
	}
	reg := validator.NewRegistry()
	broker := mesh.NewBroker(mesh.BrokerConfig{})
	eng := server.NewWithOptions(server.Options{
		Version:    version,
		AdminToken: token,
		BindHost:   "127.0.0.1",
		Registry:   reg,
		Hive:       hv,
		Broker:     broker,
	})
	srv := &http.Server{
		Handler:           eng.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return &arenaSwarmCinema{
		eng:      eng,
		hive:     hv,
		registry: reg,
		broker:   broker,
		httpSrv:  srv,
		tempDir:  tempDir,
		addr:     ln.Addr().String(),
		token:    token,
	}, nil
}

func (c *arenaSwarmCinema) Addr() string { return c.addr }

func (c *arenaSwarmCinema) Token() string { return c.token }

func (c *arenaSwarmCinema) SwarmURL() string {
	return fmt.Sprintf("http://%s/swarm#key=%s", c.addr, url.QueryEscape(c.token))
}

func (c *arenaSwarmCinema) Publish(ev arena.Event) {
	if c != nil && c.broker != nil {
		c.broker.Publish("swarm", ev.Phase, ev)
	}
}

func (c *arenaSwarmCinema) Hydrate(rep arena.Report) error {
	if c == nil || c.hive == nil {
		return nil
	}
	const arenaTarget = "http://127.0.0.1/copatel-arena"
	pm, err := c.hive.LoadOrInit(arenaTarget, "copatel-arena")
	if err != nil {
		return fmt.Errorf("hydrate arena project: %w", err)
	}
	slug := pm.ProjectSlug

	// 1. Hydrate live cpr1 proof receipts into the temp project vault.
	if rep.ProofBundle != nil && len(rep.ProofBundle.Receipts) > 0 {
		v, err := c.hive.OpenProofVault(slug)
		if err != nil {
			return fmt.Errorf("hydrate arena proof vault: %w", err)
		}
		for _, rec := range rep.ProofBundle.Receipts {
			_, _ = v.Append(proof.AppendInput{
				Evidence: proof.EvidenceInput{
					TargetURL:    arenaTarget + "/receipt-" + fmt.Sprintf("%d", rec.Seq),
					Layer:        planner.LayerBackend,
					Method:       validator.MethodLogicChain,
					HTTPMethod:   http.MethodGet,
					StatusCode:   http.StatusOK,
					RequestRaw:   fmt.Sprintf("GET /arena/receipt-%d HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", rec.Seq),
					ResponseBody: fmt.Sprintf(`{"seq":%d,"reason":%q}`, rec.Seq, rec.Verdict.Reason),
				},
				Verdict:     rec.Verdict,
				WireWitness: rec.WireWitness,
			})
		}
	}

	// 2. Hydrate causal hypergraph nodes and edges from arena targets.
	_, _ = c.hive.ApplyProjectGraphPolicy(slug, func(g *graph.Hypergraph) int {
		_ = g.AddNode(graph.Node{ID: "arena_root", Kind: graph.KindRoute, Label: "Arena Loopback Surface", LogOdds: 1.5})
		added := 0
		for i, tgt := range rep.Targets {
			nid := fmt.Sprintf("arena_tgt_%d", i+1)
			_ = g.AddNode(graph.Node{ID: nid, Kind: graph.KindImpact, Label: tgt, ImpactUSD: 8000})
			_ = g.AddHyperedge(graph.Hyperedge{
				ID:       fmt.Sprintf("arena_edge_%d", i+1),
				TailIDs:  []string{"arena_root"},
				HeadID:   nid,
				EdgeType: "arena_kill_chain",
				Weight:   0.85,
			})
			added++
		}
		g.Propagate()
		return added
	})

	// 3. Hydrate Kanban board tasks & summary message from arena regimes.
	for _, rm := range rep.Regimes {
		addRes, addErr := c.hive.SwarmBoardOp(hive.BoardInput{
			TargetURL: arenaTarget,
			Project:   slug,
			Action:    "add",
			Title:     fmt.Sprintf("%s: %d verified ($%.0f EV, %.0fx ROI)", rm.Regime, rm.VerifiedFindings, rm.VerifiedEVUSD, rm.ROIMultiple),
			Role:      hive.RoleAlchemist,
			Priority:  "high",
		})
		if addErr == nil && addRes.Task != nil {
			clRes, clErr := c.hive.SwarmBoardOp(hive.BoardInput{
				TargetURL: arenaTarget,
				Project:   slug,
				Action:    "claim",
				TaskID:    addRes.Task.ID,
				AgentID:   rm.Regime,
				Role:      hive.RoleAlchemist,
			})
			if clErr == nil && clRes.Task != nil {
				_, _ = c.hive.SwarmBoardOp(hive.BoardInput{
					TargetURL:  arenaTarget,
					Project:    slug,
					Action:     "complete",
					TaskID:     addRes.Task.ID,
					AgentID:    rm.Regime,
					FenceEpoch: clRes.Task.FenceEpoch,
					Resolution: "verified",
					CostUSD:    rm.CostUSD,
					EVUSD:      rm.VerifiedEVUSD,
				})
			}
		}
	}
	_, _ = c.hive.SwarmBoardOp(hive.BoardInput{
		TargetURL: arenaTarget,
		Project:   slug,
		Action:    "post",
		AgentID:   "arena-runner",
		ToAgent:   "all",
		Role:      hive.RoleGuard,
		Kind:      "summary",
		Message:   fmt.Sprintf("Arena seed=%d pack=%s budget=$%.2f hydrated", rep.Seed, rep.Pack, rep.BudgetUSD),
	})

	if c.registry != nil {
		sess := validator.NewSession("arena-live", planner.Compute(planner.PlanRequest{
			TargetURL: arenaTarget,
			BudgetUSD: rep.BudgetUSD,
		}, nil))
		sess.SetTargetProject(arenaTarget, slug)
		c.registry.Put("arena-live", sess)
	}
	if c.broker != nil {
		c.broker.Publish("swarm", "hydrated", map[string]any{"project_slug": slug, "seed": rep.Seed, "pack": rep.Pack})
	}
	return nil
}

func (c *arenaSwarmCinema) Close() {
	if c == nil {
		return
	}
	if c.httpSrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.httpSrv.Shutdown(shutCtx)
	}
	if c.eng != nil {
		c.eng.Close()
	}
	if c.tempDir != "" {
		_ = os.RemoveAll(c.tempDir)
	}
}

func runHealthcheck(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetURL := fs.String("url", defaultHealthcheckURL, "HTTP(S) health endpoint URL to probe")
	timeout := fs.Duration("timeout", defaultHealthcheckTimeout, "request timeout (e.g. 3s)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cleanURL := strings.TrimSpace(*targetURL)
	parsed, err := url.Parse(cleanURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return errors.New("healthcheck requires a valid http:// or https:// --url")
	}
	if *timeout <= 0 {
		return errors.New("healthcheck --timeout must be positive")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cleanURL, nil)
	if err != nil {
		return errors.New("healthcheck failed to construct request")
	}
	client := &http.Client{
		Timeout: *timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck probe failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHealthcheckBodyBytes))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned HTTP %d", resp.StatusCode)
	}
	_, _ = fmt.Fprintf(stdout, "ok status=%d\n", resp.StatusCode)
	return nil
}

func runMesh(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("mesh requires subcommand: join, status, or revoke")
	}
	switch args[0] {
	case "join":
		return runMeshJoin(args[1:], stdout, stderr)
	case "status":
		return runMeshStatus(args[1:], stdout, stderr)
	case "revoke":
		return runMeshRevoke(args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown mesh subcommand %q (expected join, status, or revoke)", args[0])
	}
}

func resolveDefaultMeshNodeID(explicit, hostname string) string {
	if clean := strings.TrimSpace(explicit); clean != "" {
		return clean
	}
	if sanitized := mesh.SanitizeNodeID(hostname); sanitized != "" {
		return sanitized
	}
	return "copatel-worker"
}

func runMeshJoin(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("mesh join", flag.ContinueOnError)
	fs.SetOutput(stderr)
	coordURL := fs.String("coordinator", os.Getenv("COPATEL_COORDINATOR_URL"), "Mesh Coordinator base URL")
	token := fs.String("token", os.Getenv("COPATEL_MESH_TOKEN"), "Mesh join secret or cmn1.* node token")
	nodeID := fs.String("node-id", "", "worker node identifier (defaults to sanitized hostname)")
	addr := fs.String("addr", "", "optional advertised worker address")
	role := fs.String("role", "worker", "mesh node role (worker|observer)")
	allowH2C := fs.Bool("allow-h2c", false, "enable unencrypted HTTP/2 (h2c) transport")
	asJSON := fs.Bool("json", false, "output join response as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	host, _ := os.Hostname()
	cleanNode := resolveDefaultMeshNodeID(*nodeID, host)
	client, err := buildMeshClient(*coordURL, *token, cleanNode, *addr, *role, *allowH2C)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := client.Join(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}
	_, _ = fmt.Fprintf(stdout, "joined node=%s status=%s lease_ttl=%ds expires=%s nodes=%d\nnode_token=%s\n",
		resp.Node.NodeID, resp.Node.Status, resp.LeaseTTLSeconds, resp.ExpiresAt.UTC().Format(time.RFC3339), len(resp.Nodes), resp.NodeToken)
	return nil
}

func runMeshRevoke(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("mesh revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	coordURL := fs.String("coordinator", os.Getenv("COPATEL_COORDINATOR_URL"), "Mesh Coordinator base URL")
	token := fs.String("token", resolveMeshJoinSecret(os.Getenv("COPATEL_MESH_TOKEN")), "Mesh Coordinator admin join secret")
	nodeID := fs.String("node-id", "", "worker node identifier to revoke")
	reason := fs.String("reason", "", "optional revocation reason")
	allowH2C := fs.Bool("allow-h2c", false, "enable unencrypted HTTP/2 (h2c) transport")
	asJSON := fs.Bool("json", false, "output revoke response as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	targetNode := strings.TrimSpace(*nodeID)
	if targetNode == "" {
		return errors.New("mesh revoke requires --node-id <id>")
	}
	client, err := buildMeshClient(*coordURL, *token, "mesh-admin", "", "observer", *allowH2C)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := client.RevokeNode(ctx, targetNode, strings.TrimSpace(*reason))
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}
	_, _ = fmt.Fprintf(stdout, "revoked=%t node=%s reason=%s at=%s\n",
		resp.Revoked, resp.Entry.NodeID, resp.Entry.Reason, resp.Entry.RevokedAt.UTC().Format(time.RFC3339))
	return nil
}

func runMeshStatus(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("mesh status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	coordURL := fs.String("coordinator", os.Getenv("COPATEL_COORDINATOR_URL"), "Mesh Coordinator base URL")
	token := fs.String("token", os.Getenv("COPATEL_MESH_TOKEN"), "Mesh node token (cmn1.*)")
	allowH2C := fs.Bool("allow-h2c", false, "enable unencrypted HTTP/2 (h2c) transport")
	asJSON := fs.Bool("json", false, "output mesh status as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client, err := buildMeshClient(*coordURL, *token, "status-probe", "", "observer", *allowH2C)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	st, err := client.Status(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	_, _ = fmt.Fprintf(stdout, "mesh online=%d/%d subscribers=%d latest_event=%d\n",
		st.OnlineNodes, st.TotalNodes, st.ActiveSubscribers, st.LatestEventID)
	for _, n := range st.Nodes {
		_, _ = fmt.Fprintf(stdout, "  - %s status=%s role=%s active_tasks=%d addr=%s\n",
			n.NodeID, n.Status, n.Role, n.ActiveTasks, n.Addr)
	}
	return nil
}

func buildMeshClient(coordURL, token, nodeID, addr, role string, allowH2C bool) (*mesh.Client, error) {
	cleanURL := strings.TrimSpace(coordURL)
	cleanToken := strings.TrimSpace(token)
	if cleanURL == "" {
		return nil, errors.New("mesh requires --coordinator <url>")
	}
	if cleanToken == "" {
		return nil, errors.New("mesh requires --token <cmn1...|secret>")
	}
	cfg := mesh.ClientConfig{
		CoordinatorURL: cleanURL,
		NodeID:         strings.TrimSpace(nodeID),
		Addr:           strings.TrimSpace(addr),
		Role:           strings.TrimSpace(role),
		AllowH2C:       allowH2C,
		Timeout:        10 * time.Second,
	}
	if strings.HasPrefix(cleanToken, "cmn1.") {
		cfg.NodeToken = cleanToken
	} else {
		cfg.JoinSecret = cleanToken
	}
	return mesh.NewClient(cfg)
}

func resolveMeshJoinSecret(adminToken string) string {
	for _, candidate := range []string{
		os.Getenv("COPATEL_MESH_JOIN_SECRET"),
		os.Getenv("COPATEL_MESH_SECRET"),
		adminToken,
	} {
		if clean := strings.TrimSpace(candidate); clean != "" {
			return clean
		}
	}
	return ""
}

func buildServeMeshCoordinator(broker *mesh.Broker, keyFile, adminToken string) (*mesh.Coordinator, error) {
	var key []byte
	var err error
	if clean := strings.TrimSpace(keyFile); clean != "" {
		key, err = mesh.LoadOrCreateKey(clean)
		if err != nil {
			return nil, fmt.Errorf("init mesh key: %w", err)
		}
	} else {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, errors.New("init ephemeral mesh key failed")
		}
	}
	joinSecret := resolveMeshJoinSecret(adminToken)
	auth, err := mesh.NewNodeAuthWithSecret(key, joinSecret)
	if err != nil {
		return nil, fmt.Errorf("init mesh auth: %w", err)
	}
	return mesh.NewCoordinator(mesh.CoordinatorConfig{
		Auth:       auth,
		JoinSecret: joinSecret,
		Broker:     broker,
	}), nil
}

func buildMCPMeshClient(coordURL, meshToken string, allowH2C bool) (*mesh.Client, error) {
	cleanURL := strings.TrimSpace(coordURL)
	cleanToken := strings.TrimSpace(meshToken)
	if cleanURL == "" && cleanToken == "" {
		return nil, nil
	}
	if cleanURL == "" {
		return nil, errors.New("mcp --mesh-token requires --coordinator <url>")
	}
	if cleanToken == "" {
		return nil, errors.New("mcp --coordinator requires --mesh-token <cmn1...>")
	}
	nodeID := "mcp-worker"
	if host, err := os.Hostname(); err == nil {
		if sanitized := mesh.SanitizeNodeID(host); sanitized != "" {
			nodeID = sanitized
		}
	}
	return buildMeshClient(cleanURL, cleanToken, nodeID, "", "worker", allowH2C)
}

func startMCPMeshHeartbeat(ctx context.Context, client *mesh.Client, activeTasksFn func() int, interval time.Duration) func() {
	if client == nil {
		return func() {}
	}
	if interval <= 0 {
		interval = defaultMCPHeartbeatInterval
	}
	if activeTasksFn == nil {
		activeTasksFn = func() int { return 0 }
	}
	hbCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		pulse := func() {
			callTimeout := min(5*time.Second, interval)
			if callTimeout < 200*time.Millisecond {
				callTimeout = 200 * time.Millisecond
			}
			callCtx, callCancel := context.WithTimeout(hbCtx, callTimeout)
			defer callCancel()
			if client.NodeToken() == "" {
				_, _ = client.Join(callCtx)
				return
			}
			_, _ = client.Heartbeat(callCtx, activeTasksFn())
		}
		pulse()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				pulse()
			}
		}
	}()
	return func() {
		cancel()
		wg.Wait()
	}
}

func readBundleInput(target string, stdin io.Reader) ([]byte, error) {
	if target == "-" {
		if stdin == nil {
			return nil, errors.New("stdin reader is unavailable")
		}
		data, err := io.ReadAll(io.LimitReader(stdin, maxVerifyBundleBytes+1))
		if err != nil {
			return nil, errors.New("failed to read proof bundle from stdin")
		}
		if len(data) > maxVerifyBundleBytes {
			return nil, errors.New("proof bundle exceeds maximum allowed size")
		}
		return data, nil
	}

	fi, err := os.Lstat(target)
	if err != nil {
		return nil, errors.New("failed to stat proof bundle file")
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("proof bundle path must be a regular non-symlink file")
	}
	if fi.Size() > maxVerifyBundleBytes {
		return nil, errors.New("proof bundle file exceeds maximum allowed size")
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, errors.New("failed to open proof bundle file")
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxVerifyBundleBytes+1))
	if err != nil || len(data) > maxVerifyBundleBytes {
		return nil, errors.New("failed to read proof bundle file")
	}
	return data, nil
}

func writeVerifyBundleSummary(w io.Writer, rep proof.VerifyReport) {
	status := "VERIFIED"
	if !rep.Verified {
		status = "FAILED (" + rep.Code + ")"
	}
	_, _ = fmt.Fprintf(w, "status=%s exit_code=%d receipts=%d accepted=%d redacted=%d wire_attested=%d witnesses=%d goodhart_max=%.2fx elapsed_us=%d\n",
		status, rep.ExitCode, rep.ReceiptsChecked, rep.AcceptedCount, rep.RedactedCount, rep.WireAttestedCount, rep.WitnessCount, rep.GoodhartRatioMax, rep.ElapsedMicros)
	if rep.ChainMerkleRoot != "" {
		_, _ = fmt.Fprintf(w, "merkle_root=%s\n", rep.ChainMerkleRoot)
	}
	if rep.SignerPubKey != "" {
		_, _ = fmt.Fprintf(w, "signer_pubkey=%s\n", rep.SignerPubKey)
	}
	for _, msg := range rep.Errors {
		_, _ = fmt.Fprintf(w, "error=%s\n", msg)
	}
}

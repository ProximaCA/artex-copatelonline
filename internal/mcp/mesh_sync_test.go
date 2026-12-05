package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/bridge"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/planner"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

func TestMCPCanonicalToolCountRemainsExactly16(t *testing.T) {
	defs := toolDefinitions()
	if len(defs) != 16 {
		t.Fatalf("expected strictly 16 canonical MCP tools, got %d", len(defs))
	}
}

func startLoopbackMeshCoordinatorForMCP(t *testing.T, coordHive *hive.Store) (string, string, func()) {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	joinSecret := "mcp-mesh-secret-v3"
	auth, err := mesh.NewNodeAuthWithSecret(key, joinSecret)
	if err != nil {
		t.Fatalf("NewNodeAuthWithSecret: %v", err)
	}
	syncFn := func(_ context.Context, req mesh.SyncRequest) (mesh.SyncResponse, error) {
		return handleCoordinatorSyncForMCPTest(coordHive, req), nil
	}
	coord := mesh.NewCoordinator(mesh.CoordinatorConfig{
		Auth:          auth,
		JoinSecret:    joinSecret,
		Broker:        mesh.NewBroker(mesh.BrokerConfig{}),
		OnSyncTask:    syncFn,
		OnSyncProof:   syncFn,
		OnSyncGraph:   syncFn,
		OnSyncRestore: syncFn,
	})
	mux := http.NewServeMux()
	coord.RegisterRoutes(mux)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	mesh.ConfigureServerProtocols(srv, true)
	go func() { _ = srv.Serve(ln) }()

	shutdown := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
	t.Cleanup(shutdown)
	return "http://" + ln.Addr().String(), joinSecret, shutdown
}

func handleCoordinatorSyncForMCPTest(store *hive.Store, req mesh.SyncRequest) mesh.SyncResponse {
	op := strings.ToLower(strings.TrimSpace(req.Op))
	switch {
	case strings.HasPrefix(op, "task."):
		var in hive.BoardInput
		_ = json.Unmarshal(req.Payload, &in)
		if in.Project == "" {
			in.Project = req.Project
		}
		res, err := store.SwarmBoardOp(in)
		if err != nil {
			status := http.StatusBadRequest
			code := apperr.CodeInvalidArgument
			switch {
			case errors.Is(err, hive.ErrStaleFenceEpoch):
				status = http.StatusConflict
				code = "MESH_EPOCH_STALE"
			case errors.Is(err, hive.ErrTaskNotFound):
				status = http.StatusNotFound
				code = apperr.CodeTaskNotFound
			}
			return mesh.SyncResponse{OK: false, Code: code, Error: err.Error(), HTTPStatus: status}
		}
		raw, _ := json.Marshal(res)
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}

	case strings.HasPrefix(op, "graph."):
		snap, sum, err := store.ProjectGraph(req.Project)
		if err != nil {
			code := apperr.CodeInvalidArgument
			if errors.Is(err, hive.ErrProjectNotFound) {
				code = apperr.CodeProjectNotFound
			}
			return mesh.SyncResponse{OK: false, Code: code, Error: err.Error(), HTTPStatus: http.StatusNotFound}
		}
		raw, _ := json.Marshal(map[string]any{"project": req.Project, "snapshot": snap, "summary": sum})
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}

	case op == "proof.list":
		slug := req.Project
		recs, err := store.ListProofReceipts(slug)
		if err != nil {
			code := apperr.CodeInvalidArgument
			status := http.StatusBadRequest
			if errors.Is(err, hive.ErrProjectNotFound) {
				code = apperr.CodeProjectNotFound
				status = http.StatusNotFound
			}
			return mesh.SyncResponse{OK: false, Code: code, Error: err.Error(), HTTPStatus: status}
		}
		if recs == nil {
			recs = []proof.Receipt{}
		}
		raw, _ := json.Marshal(map[string]any{"project_slug": slug, "count": len(recs), "receipts": recs})
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}

	case op == "proof.append":
		var p struct {
			Project string            `json:"project"`
			Append  proof.AppendInput `json:"append"`
		}
		if err := json.Unmarshal(req.Payload, &p); err != nil {
			return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidJSON, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
		}
		v, err := store.OpenProofVault(firstNonEmpty(p.Project, req.Project))
		if err != nil {
			return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
		}
		rec, err := v.Append(p.Append)
		if err != nil {
			return mesh.SyncResponse{OK: false, Code: apperr.CodeInternalError, Error: err.Error(), HTTPStatus: http.StatusInternalServerError}
		}
		raw, _ := json.Marshal(rec)
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}

	case op == "restore.checkpoint":
		var in hive.CheckpointInput
		_ = json.Unmarshal(req.Payload, &in)
		in.Now = time.Time{}
		if in.Project == "" {
			in.Project = req.Project
		}
		hook, err := store.UpsertCheckpoint(in)
		if err != nil {
			return mesh.SyncResponse{OK: false, Code: apperr.CodeInvalidArgument, Error: err.Error(), HTTPStatus: http.StatusBadRequest}
		}
		raw, _ := json.Marshal(hook)
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}

	case op == "restore.restore":
		var in hive.RestoreInput
		_ = json.Unmarshal(req.Payload, &in)
		if in.Project == "" {
			in.Project = req.Project
		}
		res, err := store.VerifyAndRestoreCheckpoint(in)
		if err != nil {
			code := apperr.CodeInvalidArgument
			switch {
			case errors.Is(err, hive.ErrInvalidRestoreToken):
				code = apperr.CodeInvalidRestoreToken
			case errors.Is(err, hive.ErrRestoreTokenExpired):
				code = apperr.CodeRestoreTokenExpired
			case errors.Is(err, hive.ErrExplorationNotFound):
				code = apperr.CodeExplorationNotFound
			}
			return mesh.SyncResponse{OK: false, Code: code, Error: err.Error(), HTTPStatus: http.StatusUnauthorized}
		}
		raw, _ := json.Marshal(res)
		return mesh.SyncResponse{OK: true, Data: raw, HTTPStatus: http.StatusOK}
	}
	return mesh.SyncResponse{OK: false, Code: "MESH_UNSUPPORTED_OP", Error: "unsupported op", HTTPStatus: http.StatusBadRequest}
}

func TestMCPMeshFederationEndToEndCR05(t *testing.T) {
	coordHive, err := hive.NewStore(filepath.Join(t.TempDir(), "coord-projects"))
	if err != nil {
		t.Fatalf("coordHive: %v", err)
	}
	// Seed Coordinator project + hypergraph so graph.get returns non-empty topology.
	if _, err := coordHive.Record(hive.RecordInput{
		TargetURL: "https://fed.example.com",
		Project:   "fed-proj",
		Endpoint:  "/api/v1/proxy",
		Severity:  "high",
		Category:  "ssrf",
		Layer:     planner.LayerBackend,
		Summary:   "SSRF to AWS IMDS metadata endpoint",
		Verified:  true,
	}); err != nil {
		t.Fatalf("seed coord finding: %v", err)
	}

	coordURL, joinSecret, shutdownCoord := startLoopbackMeshCoordinatorForMCP(t, coordHive)
	client, err := mesh.NewClient(mesh.ClientConfig{
		CoordinatorURL: coordURL,
		JoinSecret:     joinSecret,
		NodeID:         "worker-mcp-1",
		Role:           "worker",
		AllowH2C:       true,
		Timeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatalf("mesh.NewClient: %v", err)
	}
	if _, err := client.Join(context.Background()); err != nil {
		t.Fatalf("mesh Join: %v", err)
	}

	workerHive, err := hive.NewStore(filepath.Join(t.TempDir(), "worker-projects"))
	if err != nil {
		t.Fatalf("workerHive: %v", err)
	}
	srv := New(Config{
		Hive:       workerHive,
		Registry:   validator.NewRegistry(),
		MeshClient: client,
	})

	// 0. Unseeded brand-new project succeeds gracefully when Coordinator returns 404 PROJECT_NOT_FOUND on graph.get (CR-01 + WR-05).
	unseededRes := srv.executeTool(context.Background(), "copatel_project_context", json.RawMessage(`{"project":"unseeded-new-proj","target_url":"https://brandnew.example.com"}`), nil)
	if unseededRes.IsError {
		t.Fatalf("federated project_context on unseeded project should succeed on 404 PROJECT_NOT_FOUND, got: %+v", unseededRes.Content)
	}
	unseededMap, ok := unseededRes.StructuredContent.(map[string]any)
	if !ok || unseededMap["mesh_federated"] != true || unseededMap["proof_count"] != 0 {
		t.Fatalf("expected unseeded federated project_context mesh_federated=true proof_count=0, got %#v", unseededRes.StructuredContent)
	}
	if _, hasGraph := unseededMap["graph_summary"]; hasGraph {
		t.Fatalf("expected no graph_summary for unseeded project, got %#v", unseededMap["graph_summary"])
	}

	// 1. Federated copatel_swarm_board add + claim -> lands on coordHive.
	addRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{"action":"add","project":"fed-proj","title":"Verify IMDS chain","priority":"P0","role":"alchemist","agent_id":"worker-mcp-1"}`), nil)
	if addRes.IsError {
		t.Fatalf("federated board add failed: %+v", addRes.Content)
	}
	claimRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{"action":"claim","project":"fed-proj","role":"alchemist","agent_id":"worker-mcp-1"}`), nil)
	if claimRes.IsError {
		t.Fatalf("federated board claim failed: %+v", claimRes.Content)
	}
	coordBoard, err := coordHive.SwarmBoardOp(hive.BoardInput{Project: "fed-proj", Action: "status"})
	if err != nil || coordBoard.Board.Stats.InProgressCount != 1 {
		t.Fatalf("expected coordinator board to have 1 in_progress task, got err=%v stats=%+v", err, coordBoard.Board.Stats)
	}

	// 2. Federated copatel_project_context fetches graph_summary via graph.get.
	ctxRes := srv.executeTool(context.Background(), "copatel_project_context", json.RawMessage(`{"project":"fed-proj","target_url":"https://fed.example.com"}`), nil)
	if ctxRes.IsError {
		t.Fatalf("federated project_context failed: %+v", ctxRes.Content)
	}
	ctxMap, ok := ctxRes.StructuredContent.(map[string]any)
	if !ok || ctxMap["mesh_federated"] != true {
		t.Fatalf("expected mesh_federated=true in project_context, got %#v", ctxRes.StructuredContent)
	}
	gSum, ok := ctxMap["graph_summary"].(graph.Summary)
	if !ok || gSum.NodeCount == 0 {
		t.Fatalf("expected coordinator graph_summary with NodeCount > 0, got %#v", ctxMap["graph_summary"])
	}

	// 3. Federated copatel_validate appends receipt to Coordinator ProofVault via proof.append.
	valRes := srv.executeTool(context.Background(), "copatel_validate", json.RawMessage(`{
		"project_slug":"fed-proj",
		"target_url":"https://fed.example.com/api/v1/proxy?url=http://169.254.169.254/latest/meta-data/iam",
		"layer":"L2_BACKEND","method":"M3_LOGIC_CHAIN","http_method":"GET","status_code":200,
		"request_raw":"GET /api/v1/proxy HTTP/1.1",
		"response_body":"{\"AccessKeyId\":\"ASIAIOSFODNN7EXAMPLE\",\"SecretAccessKey\":\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"}"
	}`), nil)
	if valRes.IsError {
		t.Fatalf("federated validate failed: %+v", valRes.Content)
	}
	verdict, ok := valRes.StructuredContent.(validator.Verdict)
	if !ok || !verdict.Accepted || verdict.Receipt == nil || verdict.Receipt.Seq != 1 {
		t.Fatalf("expected federated accepted verdict with coordinator receipt seq=1, got %+v", valRes.StructuredContent)
	}
	coordBundle, err := coordHive.ExportProofBundle("fed-proj", false)
	if err != nil || len(coordBundle.Receipts) != 1 {
		t.Fatalf("expected 1 receipt in coordinator vault, got err=%v count=%d", err, len(coordBundle.Receipts))
	}
	if rep := proof.VerifyBundle(coordBundle, coordBundle.SignerPubKey); !rep.Verified {
		t.Fatalf("coordinator bundle failed offline verify: %+v", rep)
	}

	// 3b. WR-05: Federated copatel_project_context reflects Coordinator proof_count=1 (not local worker disk 0).
	ctxAfterProof := srv.executeTool(context.Background(), "copatel_project_context", json.RawMessage(`{"project":"fed-proj","target_url":"https://fed.example.com"}`), nil)
	if ctxAfterProof.IsError {
		t.Fatalf("federated project_context after proof failed: %+v", ctxAfterProof.Content)
	}
	afterProofMap, ok := ctxAfterProof.StructuredContent.(map[string]any)
	if !ok || afterProofMap["proof_count"] != 1 {
		t.Fatalf("expected Coordinator proof_count=1 in federated project_context, got %#v", afterProofMap["proof_count"])
	}

	// 3c. CR-01: Domain 404 TASK_NOT_FOUND and 401 INVALID_RESTORE_TOKEN surface exact domain codes (not MESH_SYNC_ERROR).
	missingTaskRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{"action":"complete","project":"fed-proj","task_id":"TASK-999","agent_id":"worker-mcp-1"}`), nil)
	if !missingTaskRes.IsError || errCodeFromToolResult(missingTaskRes) != apperr.CodeTaskNotFound {
		t.Fatalf("expected exact %s on missing federated task, got isErr=%v code=%q content=%+v", apperr.CodeTaskNotFound, missingTaskRes.IsError, errCodeFromToolResult(missingTaskRes), missingTaskRes.Content)
	}
	badRestoreRes := srv.executeTool(context.Background(), "copatel_session_restore", json.RawMessage(`{"exploration_id":"exp-fed-proj","restore_token":"crt1.forged.token","project":"fed-proj"}`), nil)
	if !badRestoreRes.IsError || errCodeFromToolResult(badRestoreRes) != apperr.CodeInvalidRestoreToken {
		t.Fatalf("expected exact %s on invalid federated restore token, got isErr=%v code=%q content=%+v", apperr.CodeInvalidRestoreToken, badRestoreRes.IsError, errCodeFromToolResult(badRestoreRes), badRestoreRes.Content)
	}

	// 3d. CR-01: Invalid cmn1 node token still fails closed as MESH_SYNC_ERROR.
	badClient, err := mesh.NewClient(mesh.ClientConfig{
		CoordinatorURL: coordURL,
		NodeToken:      "cmn1.worker-mcp-1.1.0000000000000000000000000000000000000000000000000000000000000000",
		NodeID:         "worker-mcp-1",
		AllowH2C:       true,
		Timeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatalf("badClient: %v", err)
	}
	badSrv := New(Config{Hive: workerHive, Registry: validator.NewRegistry(), MeshClient: badClient})
	badAuthRes := badSrv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{"action":"status","project":"fed-proj"}`), nil)
	if !badAuthRes.IsError || errCodeFromToolResult(badAuthRes) != codeMeshSyncError {
		t.Fatalf("expected fail-closed %s on invalid cmn1 token, got isErr=%v code=%q", codeMeshSyncError, badAuthRes.IsError, errCodeFromToolResult(badAuthRes))
	}

	// 4. Federated copatel_session_start -> checkpoint synced -> second worker restores via restore.restore.
	startRes := srv.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{"target_url":"https://fed.example.com","project":"fed-proj","budget_usd":40,"policy_mode":"ucb_ev"}`), nil)
	if startRes.IsError {
		t.Fatalf("federated session_start failed: %+v", startRes.Content)
	}
	launch, ok := startRes.StructuredContent.(bridge.LaunchResult)
	if !ok || launch.RestoreToken == "" || launch.ExplorationID == "" {
		t.Fatalf("expected coordinator restore_token from session_start, got %+v", startRes.StructuredContent)
	}
	worker2Hive, _ := hive.NewStore(filepath.Join(t.TempDir(), "worker2-projects"))
	srv2 := New(Config{Hive: worker2Hive, Registry: validator.NewRegistry(), MeshClient: client})
	restorePayload, _ := json.Marshal(map[string]any{
		"exploration_id": launch.ExplorationID,
		"restore_token":  launch.RestoreToken,
		"project":        "fed-proj",
	})
	restRes := srv2.executeTool(context.Background(), "copatel_session_restore", restorePayload, nil)
	if restRes.IsError {
		t.Fatalf("federated session_restore on worker-2 failed: %+v", restRes.Content)
	}

	// 5. Coordinator shutdown must fail visibly with structured error (never silently fall back to local disk).
	shutdownCoord()
	errRes := srv.executeTool(context.Background(), "copatel_swarm_board", json.RawMessage(`{"action":"status","project":"fed-proj"}`), nil)
	if !errRes.IsError {
		t.Fatalf("expected structured error when coordinator is unreachable")
	}
}

func TestMCPRCICycleAndSessionPolicyPropagationWR06(t *testing.T) {
	baseDir := filepath.Join(t.TempDir(), "rci-projects")
	hv, err := hive.NewStore(baseDir)
	if err != nil {
		t.Fatalf("hive.NewStore: %v", err)
	}
	eng := rci.NewEngine(baseDir)
	reg := validator.NewRegistry()
	srv := New(Config{
		Hive:     hv,
		RCI:      eng,
		Registry: reg,
	})

	// Seed project with disclosure + access + callback findings on the same service so hive synthesizes
	// >=2 multi-hop chains (emitting BOTH BanditPriorNudges and GraphEdgeCalibration on rci.Cycle).
	rec1, err := hv.Record(hive.RecordInput{
		TargetURL: "https://rci.example.com",
		Project:   "rci-proj",
		Endpoint:  "/api/v1/billing/config",
		Severity:  "medium",
		Category:  "token_leak",
		Layer:     planner.LayerBackend,
		Summary:   "Internal service token leaked in billing config response",
		Verified:  true,
	})
	if err != nil {
		t.Fatalf("record finding 1: %v", err)
	}
	rec2, err := hv.Record(hive.RecordInput{
		TargetURL: "https://rci.example.com",
		Project:   "rci-proj",
		Endpoint:  "/api/v1/billing/orders/42",
		Severity:  "high",
		Category:  "idor_read",
		Layer:     planner.LayerBackend,
		Summary:   "Cross-tenant IDOR read on billing orders",
		Verified:  true,
	})
	if err != nil {
		t.Fatalf("record finding 2: %v", err)
	}
	if _, err := hv.Record(hive.RecordInput{
		TargetURL: "https://rci.example.com",
		Project:   "rci-proj",
		Endpoint:  "/api/v1/billing/webhook",
		Severity:  "high",
		Category:  "ssrf_primitive",
		Layer:     planner.LayerBackend,
		Summary:   "SSRF callback primitive on billing webhook preview",
		Verified:  true,
	}); err != nil {
		t.Fatalf("record finding 3: %v", err)
	}
	pm, err := hv.LoadExisting("https://rci.example.com", "rci-proj")
	if err != nil || len(pm.Chains) < 2 {
		t.Fatalf("expected >=2 chains generated from findings (new1=%d new2=%d), got err=%v len=%d", len(rec1.NewChains), len(rec2.NewChains), err, len(pm.Chains))
	}
	verifiedChain := pm.Chains[0]
	if _, err := hv.Record(hive.RecordInput{
		TargetURL:  "https://rci.example.com",
		Project:    "rci-proj",
		ResolveID:  verifiedChain.ID,
		Resolution: "verified",
	}); err != nil {
		t.Fatalf("verify first chain: %v", err)
	}
	// Ensure a matching hyperedge exists with initial weight 0.50 for GraphEdgeCalibration.
	ruleKey := strings.TrimSpace(verifiedChain.Rule)
	if ruleKey == "" {
		ruleKey = verifiedChain.ID
	}
	if _, err := hv.ApplyProjectGraphPolicy("rci-proj", func(g *graph.Hypergraph) int {
		_ = g.AddNode(graph.Node{ID: "n-src", Kind: graph.KindRoute, Layer: planner.LayerBackend, AssetTier: validator.TierCritical, Label: "/api/v1/fetch"})
		_ = g.AddNode(graph.Node{ID: "n-dst", Kind: graph.KindAsset, Layer: planner.LayerInfra, AssetTier: validator.TierCritical, Label: "imds-creds", ImpactUSD: 250000})
		_ = g.AddHyperedge(graph.Hyperedge{
			ID:         "edge-rci-target",
			TailIDs:    []string{"n-src"},
			HeadID:     "n-dst",
			EdgeType:   ruleKey,
			Weight:     0.50,
			Confidence: 0.90,
		})
		return 1
	}); err != nil {
		t.Fatalf("seed project graph edge: %v", err)
	}

	// Start active session BEFORE RCI cycle.
	startRes := srv.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{"target_url":"https://rci.example.com","project":"rci-proj","budget_usd":50,"policy_mode":"ucb_ev"}`), nil)
	if startRes.IsError {
		t.Fatalf("session_start failed: %+v", startRes.Content)
	}
	launch := startRes.StructuredContent.(bridge.LaunchResult)
	liveSess, ok := reg.Get(launch.SessionID)
	if !ok {
		t.Fatalf("live session not found")
	}
	targetKey := bandit.ArmKey{Layer: planner.LayerBackend, Method: validator.MethodLogicChain, AssetTier: validator.TierCritical}.Normalize()
	alphaBefore := armAlphaFromSnapshot(liveSess.BanditSnapshot(), targetKey)

	// Run MCP copatel_rci_cycle -> must mutate live session bandit AND project graph.
	cycleRes := srv.executeTool(context.Background(), "copatel_rci_cycle", json.RawMessage(`{"action":"cycle","project":"rci-proj","session_id":"`+launch.SessionID+`"}`), nil)
	if cycleRes.IsError {
		t.Fatalf("copatel_rci_cycle failed: %+v", cycleRes.Content)
	}
	alphaAfter := armAlphaFromSnapshot(liveSess.BanditSnapshot(), targetKey)
	if alphaAfter <= alphaBefore {
		t.Fatalf("expected live session bandit alpha to increase after RCI cycle: before=%v after=%v", alphaBefore, alphaAfter)
	}

	gSnap, _, err := hv.ProjectGraph("rci-proj")
	if err != nil {
		t.Fatalf("ProjectGraph after RCI: %v", err)
	}
	foundCalibrated := false
	for _, e := range gSnap.Edges {
		if e.ID == "edge-rci-target" && e.Weight == 0.85 {
			foundCalibrated = true
			break
		}
	}
	if !foundCalibrated {
		t.Fatalf("expected hyperedge edge-rci-target weight recalibrated to 0.85, got edges=%+v", gSnap.Edges)
	}

	// Subsequent session_start for the same project automatically applies persisted active RCI policy.
	start2Res := srv.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{"target_url":"https://rci.example.com","project":"rci-proj","budget_usd":50,"policy_mode":"ucb_ev"}`), nil)
	if start2Res.IsError {
		t.Fatalf("second session_start failed: %+v", start2Res.Content)
	}
	launch2 := start2Res.StructuredContent.(bridge.LaunchResult)
	sess2, _ := reg.Get(launch2.SessionID)
	if got := armAlphaFromSnapshot(sess2.BanditSnapshot(), targetKey); got <= alphaBefore {
		t.Fatalf("expected newly started session to inherit active RCI bandit priors: baseline=%v got=%v", alphaBefore, got)
	}

	// WR-01: Repeated warm restores of a checkpoint carrying a saved BanditSnapshot must NOT compound additive nudges.
	curExpID := launch.ExplorationID
	curToken := launch.RestoreToken
	for i := range 3 {
		restorePayload, _ := json.Marshal(map[string]any{
			"exploration_id": curExpID,
			"restore_token":  curToken,
			"project":        "rci-proj",
		})
		restRes := srv.executeTool(context.Background(), "copatel_session_restore", restorePayload, nil)
		if restRes.IsError {
			t.Fatalf("session_restore #%d failed: %+v", i+1, restRes.Content)
		}
		restLaunch := restRes.StructuredContent.(bridge.LaunchResult)
		restSess, _ := reg.Get(restLaunch.SessionID)
		if got := armAlphaFromSnapshot(restSess.BanditSnapshot(), targetKey); got != alphaAfter {
			t.Fatalf("restore #%d compounded bandit alpha: want exact %v, got %v", i+1, alphaAfter, got)
		}
		curExpID = restLaunch.ExplorationID
		curToken = restLaunch.RestoreToken
	}

	// Legacy checkpoint without saved BanditSnapshot still receives active RCI policy once on restore.
	legacyHook, err := hv.UpsertCheckpoint(hive.CheckpointInput{
		ExplorationID:   "exp-rci-legacy",
		TargetURL:       "https://rci.example.com",
		Project:         "rci-proj",
		SessionID:       "sess-legacy",
		ActivitySummary: "legacy checkpoint without bandit snapshot",
	})
	if err != nil {
		t.Fatalf("UpsertCheckpoint legacy: %v", err)
	}
	legacyPayload, _ := json.Marshal(map[string]any{
		"exploration_id": legacyHook.ExplorationID,
		"restore_token":  legacyHook.RestoreToken,
		"project":        "rci-proj",
	})
	legacyRes := srv.executeTool(context.Background(), "copatel_session_restore", legacyPayload, nil)
	if legacyRes.IsError {
		t.Fatalf("legacy session_restore failed: %+v", legacyRes.Content)
	}
	legacyLaunch := legacyRes.StructuredContent.(bridge.LaunchResult)
	legacySess, _ := reg.Get(legacyLaunch.SessionID)
	if got := armAlphaFromSnapshot(legacySess.BanditSnapshot(), targetKey); got != alphaAfter {
		t.Fatalf("expected legacy checkpoint restore to apply active RCI policy once: want %v, got %v", alphaAfter, got)
	}
}

func errCodeFromToolResult(res toolResult) string {
	env, ok := res.StructuredContent.(map[string]any)
	if !ok {
		return ""
	}
	if detail, ok := env["error"].(apperr.Detail); ok {
		return detail.Code
	}
	return ""
}

func armAlphaFromSnapshot(snap bandit.Snapshot, key bandit.ArmKey) float64 {
	for _, a := range snap.Arms {
		if a.Key == key {
			return a.Alpha
		}
	}
	return 0
}

func TestMCPSessionAuthorizeExplicitLayerRoutingWR07(t *testing.T) {
	hv, err := hive.NewStore(filepath.Join(t.TempDir(), "layer-projects"))
	if err != nil {
		t.Fatalf("hive.NewStore: %v", err)
	}
	reg := validator.NewRegistry()
	srv := New(Config{Hive: hv, Registry: reg})

	startRes := srv.executeTool(context.Background(), "copatel_session_start", json.RawMessage(`{
		"target_url":"https://infra.example.com",
		"project":"infra-proj",
		"budget_usd":60,
		"layers":["L1_WEB","L2_BACKEND","L3_INFRA"],
		"policy_mode":"ucb_ev"
	}`), nil)
	if startRes.IsError {
		t.Fatalf("session_start failed: %+v", startRes.Content)
	}
	launch := startRes.StructuredContent.(bridge.LaunchResult)

	authPayload, _ := json.Marshal(map[string]any{
		"session_id":       launch.SessionID,
		"wave":             2,
		"layer":            planner.LayerInfra,
		"method":           validator.MethodLogicChain,
		"asset_tier":       validator.TierCritical,
		"branch_key":       "CHAIN-001",
		"chain_depth":      2,
		"chain_delta_ev":   75000,
		"cost_usd":         0.50,
		"estimated_ev_usd": 120000,
		"tokens":           1200,
		"made_progress":    true,
		"hypothesis":       "SSRF pivot to L3_INFRA IMDS",
	})
	authRes := srv.executeTool(context.Background(), "copatel_session_authorize", authPayload, nil)
	if authRes.IsError {
		t.Fatalf("session_authorize failed: %+v", authRes.Content)
	}
	dec, ok := authRes.StructuredContent.(validator.ProbeDecision)
	if !ok || !dec.Allowed || dec.BanditDecision == nil {
		t.Fatalf("expected allowed probe with BanditDecision, got %+v", authRes.StructuredContent)
	}
	if dec.BanditDecision.Arm.Layer != planner.LayerInfra {
		t.Fatalf("expected BanditDecision.Arm.Layer=%s (not L1_WEB default), got %s", planner.LayerInfra, dec.BanditDecision.Arm.Layer)
	}
}

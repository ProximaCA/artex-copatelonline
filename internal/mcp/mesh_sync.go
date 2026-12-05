package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
	"github.com/ProximaCA/artex-copatelonline/internal/graph"
	"github.com/ProximaCA/artex-copatelonline/internal/hive"
	"github.com/ProximaCA/artex-copatelonline/internal/mesh"
	"github.com/ProximaCA/artex-copatelonline/internal/proof"
	"github.com/ProximaCA/artex-copatelonline/internal/rci"
	"github.com/ProximaCA/artex-copatelonline/internal/validator"
)

const (
	codeMeshSyncError     = "MESH_SYNC_ERROR"
	maxPolicySessionScan  = 1024
	defaultMeshRPCTimeout = 10 * time.Second
)

func (s *Server) meshRPCContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		return context.WithTimeout(context.Background(), defaultMeshRPCTimeout)
	}
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, defaultMeshRPCTimeout)
}

func (s *Server) syncMeshBoardOp(ctx context.Context, in hive.BoardInput) (hive.BoardResult, *apperr.Detail) {
	if strings.TrimSpace(in.Action) == "" {
		in.Action = "status"
	}
	payload, err := json.Marshal(in)
	if err != nil {
		d := apperr.New(apperr.CodeInvalidJSON, "failed to encode board sync payload", "Check copatel_swarm_board arguments.", false)
		return hive.BoardResult{}, &d
	}
	slug := hive.SlugifyTarget(in.TargetURL, in.Project)
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	resp, err := s.cfg.MeshClient.SyncRPC(rpcCtx, mesh.SyncRequest{
		Op:         "task.op",
		Project:    slug,
		FenceEpoch: in.FenceEpoch,
		Payload:    payload,
	})
	if err != nil {
		d := apperr.New(codeMeshSyncError, "mesh coordinator board sync failed: "+err.Error(), "Verify --coordinator reachability and cmn1 node token.", true)
		return hive.BoardResult{}, &d
	}
	if !resp.OK {
		d := mapMeshSyncError(resp, "Retry or check board state on the Mesh Coordinator.")
		return hive.BoardResult{}, &d
	}
	var out hive.BoardResult
	if err := json.Unmarshal(resp.Data, &out); err != nil {
		d := apperr.New(codeMeshSyncError, "invalid coordinator board sync response", "Check coordinator version compatibility.", false)
		return hive.BoardResult{}, &d
	}
	return out, nil
}

func (s *Server) syncMeshRestore(ctx context.Context, in hive.RestoreInput) (hive.RestoreResult, error) {
	payload, err := json.Marshal(in)
	if err != nil {
		return hive.RestoreResult{}, errors.New("failed to encode restore sync payload")
	}
	slug := hive.SlugifyTarget(in.TargetURL, in.Project)
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	resp, err := s.cfg.MeshClient.SyncRPC(rpcCtx, mesh.SyncRequest{
		Op:      "restore.restore",
		Project: slug,
		Payload: payload,
	})
	if err != nil {
		return hive.RestoreResult{}, fmt.Errorf("mesh coordinator restore sync failed: %w", err)
	}
	if !resp.OK {
		return hive.RestoreResult{}, mapMeshRestoreError(resp)
	}
	var out hive.RestoreResult
	if err := json.Unmarshal(resp.Data, &out); err != nil {
		return hive.RestoreResult{}, errors.New("invalid coordinator restore response")
	}
	return out, nil
}

func (s *Server) syncMeshCheckpoint(ctx context.Context, in hive.CheckpointInput) (hive.RestoreHook, error) {
	payload, err := json.Marshal(in)
	if err != nil {
		return hive.RestoreHook{}, errors.New("failed to encode checkpoint sync payload")
	}
	slug := hive.SlugifyTarget(in.TargetURL, in.Project)
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	resp, err := s.cfg.MeshClient.SyncRPC(rpcCtx, mesh.SyncRequest{
		Op:      "restore.checkpoint",
		Project: slug,
		Payload: payload,
	})
	if err != nil {
		return hive.RestoreHook{}, fmt.Errorf("mesh coordinator checkpoint sync failed: %w", err)
	}
	if !resp.OK {
		msg := strings.TrimSpace(resp.Error)
		if msg == "" {
			msg = "mesh checkpoint sync rejected"
		}
		return hive.RestoreHook{}, errors.New(msg)
	}
	var hook hive.RestoreHook
	if err := json.Unmarshal(resp.Data, &hook); err != nil {
		return hive.RestoreHook{}, errors.New("invalid coordinator checkpoint response")
	}
	return hook, nil
}

func (s *Server) syncMeshGraphGet(ctx context.Context, slug string) (graph.Summary, bool, *apperr.Detail) {
	cleanSlug := hive.SlugifyTarget("", slug)
	payload, _ := json.Marshal(map[string]string{"project": cleanSlug})
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	resp, err := s.cfg.MeshClient.SyncRPC(rpcCtx, mesh.SyncRequest{
		Op:      "graph.get",
		Project: cleanSlug,
		Payload: payload,
	})
	if err != nil {
		d := apperr.New(codeMeshSyncError, "mesh coordinator graph sync failed: "+err.Error(), "Verify --coordinator reachability and cmn1 node token.", true)
		return graph.Summary{}, false, &d
	}
	if !resp.OK {
		if resp.Code == apperr.CodeProjectNotFound {
			return graph.Summary{}, false, nil
		}
		d := mapMeshSyncError(resp, "Verify project slug and coordinator permissions.")
		return graph.Summary{}, false, &d
	}
	var decoded struct {
		Summary graph.Summary `json:"summary"`
	}
	if err := json.Unmarshal(resp.Data, &decoded); err != nil {
		d := apperr.New(codeMeshSyncError, "invalid coordinator graph response", "Check coordinator version compatibility.", false)
		return graph.Summary{}, false, &d
	}
	return decoded.Summary, true, nil
}

func (s *Server) syncMeshProofCount(ctx context.Context, slug string) (int, *apperr.Detail) {
	cleanSlug := hive.SlugifyTarget("", slug)
	payload, _ := json.Marshal(map[string]string{"project": cleanSlug})
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	resp, err := s.cfg.MeshClient.SyncRPC(rpcCtx, mesh.SyncRequest{
		Op:      "proof.list",
		Project: cleanSlug,
		Payload: payload,
	})
	if err != nil {
		d := apperr.New(codeMeshSyncError, "mesh coordinator proof count sync failed: "+err.Error(), "Verify --coordinator reachability and cmn1 node token.", true)
		return 0, &d
	}
	if !resp.OK {
		if resp.Code == apperr.CodeProjectNotFound {
			return 0, nil
		}
		d := mapMeshSyncError(resp, "Verify project slug and coordinator permissions.")
		return 0, &d
	}
	var decoded struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(resp.Data, &decoded); err != nil {
		d := apperr.New(codeMeshSyncError, "invalid coordinator proof list response", "Check coordinator version compatibility.", false)
		return 0, &d
	}
	return decoded.Count, nil
}

func (s *Server) syncMeshProofAppend(ctx context.Context, slug string, ev validator.EvidenceBundle, verdict validator.Verdict, wireWitness *proof.WireWitness) (*proof.Receipt, *apperr.Detail) {
	cleanSlug := hive.SlugifyTarget("", slug)
	if cleanSlug == "" {
		return nil, nil
	}
	var base *proof.BaselineInput
	if ev.Baseline != nil {
		base = &proof.BaselineInput{
			StatusCode:   ev.Baseline.StatusCode,
			ResponseBody: ev.Baseline.ResponseBody,
			PrincipalID:  ev.Baseline.PrincipalID,
		}
	}
	var headers map[string]string
	if len(ev.ResponseHeader) > 0 {
		headers = maps.Clone(ev.ResponseHeader)
	}
	reqBody := struct {
		Project           string            `json:"project"`
		SecondControlBody string            `json:"second_control_body,omitempty"`
		Append            proof.AppendInput `json:"append"`
	}{
		Project:           cleanSlug,
		SecondControlBody: ev.SecondControlBody,
		Append: proof.AppendInput{
			Evidence: proof.EvidenceInput{
				TargetURL:       ev.TargetURL,
				Layer:           ev.Layer,
				Method:          ev.Method,
				HTTPMethod:      ev.HTTPMethod,
				StatusCode:      ev.StatusCode,
				RequestRaw:      ev.RequestRaw,
				ResponseBody:    ev.ResponseBody,
				ResponseHeaders: headers,
				Baseline:        base,
			},
			Verdict: proof.VerdictInput{
				Accepted:              verdict.Accepted,
				Reason:                verdict.Reason,
				ResolvedAssetTier:     verdict.ResolvedAssetTier,
				CriticalityConfidence: verdict.CriticalityConfidence,
				CalibratedLossUSD:     verdict.CalibratedLossUSD,
				ExpectedValueUSD:      verdict.ExpectedValueUSD,
				GoodhartRatio:         verdict.GoodhartRatio,
				SignalsMatched:        slices.Clone(verdict.SignalsMatched),
			},
			WireWitness: wireWitness,
			Timestamp:   time.Now().UTC(),
		},
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		d := apperr.New(apperr.CodeInvalidJSON, "failed to encode proof append payload", "Check evidence fields.", false)
		return nil, &d
	}
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	resp, err := s.cfg.MeshClient.SyncRPC(rpcCtx, mesh.SyncRequest{
		Op:      "proof.append",
		Project: cleanSlug,
		Payload: payload,
	})
	if err != nil {
		d := apperr.New(codeMeshSyncError, "mesh coordinator proof sync failed: "+err.Error(), "Verify --coordinator reachability and cmn1 node token.", true)
		return nil, &d
	}
	if !resp.OK {
		d := mapMeshSyncError(resp, "Check coordinator proof vault permissions and project slug.")
		return nil, &d
	}
	var rec proof.Receipt
	if err := json.Unmarshal(resp.Data, &rec); err != nil {
		d := apperr.New(codeMeshSyncError, "invalid coordinator proof receipt response", "Check coordinator version compatibility.", false)
		return nil, &d
	}
	return &rec, nil
}

func (s *Server) syncMeshMemoryRecord(ctx context.Context, in hive.RecordInput) (hive.RecordResult, *apperr.Detail) {
	payload, err := json.Marshal(in)
	if err != nil {
		d := apperr.New(apperr.CodeInvalidJSON, "failed to encode memory record payload", "Check copatel_memory_record arguments.", false)
		return hive.RecordResult{}, &d
	}
	slug := hive.SlugifyTarget(in.TargetURL, in.Project)
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	resp, err := s.cfg.MeshClient.SyncRPC(rpcCtx, mesh.SyncRequest{
		Op:      "memory.record",
		Project: slug,
		Payload: payload,
	})
	if err != nil {
		d := apperr.New(codeMeshSyncError, "mesh coordinator memory.record sync failed: "+err.Error(), "Verify --coordinator reachability and cmn1 node token.", true)
		return hive.RecordResult{}, &d
	}
	if !resp.OK {
		d := mapMeshSyncError(resp, "Check memory record inputs on the Mesh Coordinator.")
		return hive.RecordResult{}, &d
	}
	var out hive.RecordResult
	if err := json.Unmarshal(resp.Data, &out); err != nil {
		d := apperr.New(codeMeshSyncError, "invalid coordinator memory.record response", "Check coordinator version compatibility.", false)
		return hive.RecordResult{}, &d
	}
	return out, nil
}

func (s *Server) syncMeshMemoryFinish(ctx context.Context, targetURL, project string, budget hive.SessionBudgetState) (hive.FinishVerdict, *apperr.Detail) {
	slug := hive.SlugifyTarget(targetURL, project)
	reqBody := struct {
		Project   string                  `json:"project"`
		TargetURL string                  `json:"target_url,omitempty"`
		Budget    hive.SessionBudgetState `json:"budget"`
	}{
		Project:   slug,
		TargetURL: targetURL,
		Budget:    budget,
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		d := apperr.New(apperr.CodeInvalidJSON, "failed to encode memory.finish payload", "Check copatel_finish_check arguments.", false)
		return hive.FinishVerdict{}, &d
	}
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	resp, err := s.cfg.MeshClient.SyncRPC(rpcCtx, mesh.SyncRequest{
		Op:      "memory.finish",
		Project: slug,
		Payload: payload,
	})
	if err != nil {
		d := apperr.New(codeMeshSyncError, "mesh coordinator memory.finish sync failed: "+err.Error(), "Verify --coordinator reachability and cmn1 node token.", true)
		return hive.FinishVerdict{}, &d
	}
	if !resp.OK {
		d := mapMeshSyncError(resp, "Verify project identifier on the Mesh Coordinator.")
		return hive.FinishVerdict{}, &d
	}
	var out hive.FinishVerdict
	if err := json.Unmarshal(resp.Data, &out); err != nil {
		d := apperr.New(codeMeshSyncError, "invalid coordinator memory.finish response", "Check coordinator version compatibility.", false)
		return hive.FinishVerdict{}, &d
	}
	return out, nil
}

func (s *Server) syncMeshBrainstormOp(ctx context.Context, in hive.BrainstormInput) (hive.BarSession, *apperr.Detail) {
	payload, err := json.Marshal(in)
	if err != nil {
		d := apperr.New(apperr.CodeInvalidJSON, "failed to encode brainstorm.op payload", "Check copatel_hive_brainstorm arguments.", false)
		return hive.BarSession{}, &d
	}
	slug := hive.SlugifyTarget(in.TargetURL, in.Project)
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	resp, err := s.cfg.MeshClient.SyncRPC(rpcCtx, mesh.SyncRequest{
		Op:      "brainstorm.op",
		Project: slug,
		Payload: payload,
	})
	if err != nil {
		d := apperr.New(codeMeshSyncError, "mesh coordinator brainstorm.op sync failed: "+err.Error(), "Verify --coordinator reachability and cmn1 node token.", true)
		return hive.BarSession{}, &d
	}
	if !resp.OK {
		d := mapMeshSyncError(resp, "Check brainstorm parameters on the Mesh Coordinator.")
		return hive.BarSession{}, &d
	}
	var out hive.BarSession
	if err := json.Unmarshal(resp.Data, &out); err != nil {
		d := apperr.New(codeMeshSyncError, "invalid coordinator brainstorm.op response", "Check coordinator version compatibility.", false)
		return hive.BarSession{}, &d
	}
	return out, nil
}

func (s *Server) syncMeshRCICycle(
	ctx context.Context,
	action, targetURL, project string,
	snap *validator.SessionSnapshot,
	autoBrainstorm, exportRCI2 bool,
) (any, *rci.HarnessPolicy, *apperr.Detail) {
	slug := hive.SlugifyTarget(targetURL, project)
	reqBody := struct {
		Action         string                     `json:"action"`
		Project        string                     `json:"project"`
		TargetURL      string                     `json:"target_url,omitempty"`
		Session        *validator.SessionSnapshot `json:"session,omitempty"`
		AutoBrainstorm bool                       `json:"auto_brainstorm,omitempty"`
		ExportRCI2     bool                       `json:"export_rci2,omitempty"`
	}{
		Action:         action,
		Project:        slug,
		TargetURL:      targetURL,
		Session:        snap,
		AutoBrainstorm: autoBrainstorm,
		ExportRCI2:     exportRCI2,
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		d := apperr.New(apperr.CodeInvalidJSON, "failed to encode rci.cycle payload", "Check copatel_rci_cycle arguments.", false)
		return nil, nil, &d
	}
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	resp, err := s.cfg.MeshClient.SyncRPC(rpcCtx, mesh.SyncRequest{
		Op:      "rci.cycle",
		Project: slug,
		Payload: payload,
	})
	if err != nil {
		d := apperr.New(codeMeshSyncError, "mesh coordinator rci.cycle sync failed: "+err.Error(), "Verify --coordinator reachability and cmn1 node token.", true)
		return nil, nil, &d
	}
	if !resp.OK {
		d := mapMeshSyncError(resp, "Check RCI state on the Mesh Coordinator.")
		return nil, nil, &d
	}
	switch action {
	case "status", "reset":
		var st rci.ProjectState
		if err := json.Unmarshal(resp.Data, &st); err != nil {
			d := apperr.New(codeMeshSyncError, "invalid coordinator rci.cycle state response", "Check coordinator version compatibility.", false)
			return nil, nil, &d
		}
		return st, nil, nil
	case "diagnose":
		var diag rci.Diagnostic
		if err := json.Unmarshal(resp.Data, &diag); err != nil {
			d := apperr.New(codeMeshSyncError, "invalid coordinator rci.cycle diagnostic response", "Check coordinator version compatibility.", false)
			return nil, nil, &d
		}
		return diag, nil, nil
	default:
		var rep rci.CycleReport
		if err := json.Unmarshal(resp.Data, &rep); err != nil {
			d := apperr.New(codeMeshSyncError, "invalid coordinator rci.cycle report response", "Check coordinator version compatibility.", false)
			return nil, nil, &d
		}
		pol := rep.Policy
		return rep, &pol, nil
	}
}

func (s *Server) syncMeshLessonOp(ctx context.Context, in hive.LessonInput) (map[string]any, *apperr.Detail) {
	payload, err := json.Marshal(in)
	if err != nil {
		d := apperr.New(apperr.CodeInvalidJSON, "failed to encode lesson.op payload", "Check copatel_lesson_record arguments.", false)
		return nil, &d
	}
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	resp, err := s.cfg.MeshClient.SyncRPC(rpcCtx, mesh.SyncRequest{
		Op:      "lesson.op",
		Payload: payload,
	})
	if err != nil {
		d := apperr.New(codeMeshSyncError, "mesh coordinator lesson.op sync failed: "+err.Error(), "Verify --coordinator reachability and cmn1 node token.", true)
		return nil, &d
	}
	if !resp.OK {
		d := mapMeshSyncError(resp, "Check global lessons parameters on the Mesh Coordinator.")
		return nil, &d
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Data, &out); err != nil {
		d := apperr.New(codeMeshSyncError, "invalid coordinator lesson.op response", "Check coordinator version compatibility.", false)
		return nil, &d
	}
	if out == nil {
		out = map[string]any{}
	}
	if strings.EqualFold(in.Action, "list") {
		if out["lessons"] == nil {
			out["lessons"] = []hive.AgentLesson{}
		}
	}
	if out["cheatsheet"] == nil {
		out["cheatsheet"] = []string{}
	}
	return out, nil
}

// SyncMeshCRDTMerge synchronizes a local CRDTState with the Mesh Coordinator via crdt.merge RPC.
func (s *Server) SyncMeshCRDTMerge(ctx context.Context, state mesh.CRDTState) (mesh.CRDTMergeResponse, *apperr.Detail) {
	if s == nil || s.cfg.MeshClient == nil {
		d := apperr.New(codeMeshSyncError, "mesh client is not configured", "Attach MeshClient before calling CRDT sync.", false)
		return mesh.CRDTMergeResponse{}, &d
	}
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()

	merged, err := s.cfg.MeshClient.MergeCRDT(rpcCtx, state)
	if err != nil {
		d := apperr.New(codeMeshSyncError, "mesh coordinator crdt.merge failed: "+err.Error(), "Verify --coordinator reachability and cmn1 node token.", true)
		return mesh.CRDTMergeResponse{}, &d
	}
	return merged, nil
}

func (s *Server) syncMeshCRDTBestEffort(ctx context.Context, slug string) (bool, bool) {
	if s == nil || s.cfg.MeshClient == nil || strings.TrimSpace(slug) == "" {
		return false, false
	}
	state := s.buildLocalCRDTState(slug)
	rpcCtx, cancel := s.meshRPCContext(ctx)
	defer cancel()
	merged, err := s.cfg.MeshClient.MergeCRDT(rpcCtx, state)
	if err != nil {
		return false, false
	}
	return true, merged.Changed
}

func (s *Server) buildLocalCRDTState(slug string) mesh.CRDTState {
	cleanSlug := hive.SlugifyTarget("", slug)
	state := mesh.CRDTState{Project: cleanSlug}
	if s == nil || s.cfg.Hive == nil || cleanSlug == "" {
		return state
	}
	if board, err := s.cfg.Hive.SwarmBoardStatus("", cleanSlug); err == nil && len(board.Tasks) > 0 {
		state.Tasks = make(map[string]mesh.CRDTTask, len(board.Tasks))
		for _, t := range board.Tasks {
			state.Tasks[t.ID] = mesh.CRDTTask{
				ID:           t.ID,
				Status:       t.Column,
				OwnerAgentID: t.OwnerAgentID,
				FenceEpoch:   t.FenceEpoch,
				Payload:      t.Title,
			}
		}
	}
	if pm, err := s.cfg.Hive.LoadExisting("", cleanSlug); err == nil && len(pm.Findings) > 0 {
		state.Findings = make(map[string]mesh.CRDTItem, len(pm.Findings))
		for _, f := range pm.Findings {
			state.Findings[f.ID] = mesh.CRDTItem{
				ID:      f.ID,
				Kind:    f.Severity,
				Summary: f.Summary,
			}
		}
	}
	return state
}

func mapMeshSyncError(resp mesh.SyncResponse, defaultHint string) apperr.Detail {
	code := strings.TrimSpace(resp.Code)
	if code == "" {
		code = codeMeshSyncError
	}
	msg := strings.TrimSpace(resp.Error)
	if msg == "" {
		msg = "mesh coordinator rejected sync request"
	}
	retryable := code == "MESH_EPOCH_STALE" || code == apperr.CodeTaskAlreadyClaimed || code == codeMeshSyncError
	hint := defaultHint
	switch code {
	case "MESH_EPOCH_STALE":
		hint = "Refresh the task via copatel_swarm_board(action=\"status\") or re-claim to obtain the latest fence_epoch."
	case apperr.CodeTaskAlreadyClaimed:
		hint = "Call copatel_swarm_board(action=\"claim\") without task_id to claim the next available task."
	case apperr.CodeTaskNotFound:
		hint = "Call copatel_swarm_board(action=\"sync\") or action=\"status\" to list active task IDs."
	case apperr.CodeBrainstormNotFound:
		hint = "Call copatel_hive_brainstorm with action=\"open\" first."
	case apperr.CodeAlreadySpokeInRound:
		hint = "Wait for other colony seats to speak or set advance_round=true to start the next round."
	case apperr.CodeProjectNotFound:
		hint = "Initialize project memory or pass an active session_id first."
	}
	return apperr.New(code, msg, hint, retryable)
}

func mapMeshRestoreError(resp mesh.SyncResponse) error {
	switch strings.TrimSpace(resp.Code) {
	case apperr.CodeInvalidRestoreToken:
		return hive.ErrInvalidRestoreToken
	case apperr.CodeRestoreTokenExpired:
		return hive.ErrRestoreTokenExpired
	case apperr.CodeExplorationNotFound:
		return hive.ErrExplorationNotFound
	default:
		msg := strings.TrimSpace(resp.Error)
		if msg == "" {
			msg = "mesh coordinator rejected session restore"
		}
		return errors.New(msg)
	}
}

func (s *Server) applyRCIPolicyToProject(slug string, pol rci.HarnessPolicy) {
	if s == nil || strings.TrimSpace(slug) == "" {
		return
	}
	canon := hive.SlugifyTarget("", slug)
	s.applyRCIPolicyToProjectSessions(canon, pol)
	if s.cfg.Hive != nil {
		_, _ = s.cfg.Hive.ApplyProjectGraphPolicy(canon, func(g *graph.Hypergraph) int {
			return rci.ApplyPolicyToGraph(g, pol)
		})
	}
}

func (s *Server) applyRCIPolicyToProjectSessions(canonSlug string, pol rci.HarnessPolicy) int {
	if s == nil || s.cfg.Registry == nil || canonSlug == "" {
		return 0
	}
	applied := 0
	for _, snap := range s.cfg.Registry.Snapshots(maxPolicySessionScan) {
		if hive.SlugifyTarget("", snap.ProjectSlug) != canonSlug {
			continue
		}
		if sess, ok := s.cfg.Registry.Get(snap.ID); ok && sess != nil {
			applied += sess.ApplyBanditPolicy(func(b *bandit.Engine) int {
				return rci.ApplyPolicyToBandit(b, pol)
			})
		}
	}
	return applied
}

func (s *Server) applyActiveRCIPolicyToSession(sess *validator.Session, slug string) {
	if s == nil || sess == nil || s.cfg.RCI == nil || strings.TrimSpace(slug) == "" {
		return
	}
	canon := hive.SlugifyTarget("", slug)
	if pol, ok := s.cfg.RCI.ActivePolicy(canon); ok {
		sess.ApplyBanditPolicy(func(b *bandit.Engine) int {
			return rci.ApplyPolicyToBandit(b, pol)
		})
	}
}

func applyAuthorizeProbeOverrides(pctx *validator.ProbeContext, req mcpAuthorizeArgs) {
	if pctx == nil {
		return
	}
	if layer := strings.TrimSpace(req.Layer); layer != "" {
		pctx.Layer = layer
	}
	if req.ChainDepth > 0 {
		pctx.ChainDepth = req.ChainDepth
	}
	if !math.IsNaN(req.ChainDeltaEV) && !math.IsInf(req.ChainDeltaEV, 0) && req.ChainDeltaEV > 0 {
		pctx.ChainDeltaEV = req.ChainDeltaEV
	}
}

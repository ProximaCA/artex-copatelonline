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

func (s *Server) syncMeshProofAppend(ctx context.Context, slug string, ev validator.EvidenceBundle, verdict validator.Verdict) (*proof.Receipt, *apperr.Detail) {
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
		Project string            `json:"project"`
		Append  proof.AppendInput `json:"append"`
	}{
		Project: cleanSlug,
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
			Timestamp: time.Now().UTC(),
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

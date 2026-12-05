package mesh

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
)

// CRDTTask holds last-writer-wins task state ordered monotonically by (FenceEpoch, UpdatedUnixNS, NodeID).
type CRDTTask struct {
	ID            string `json:"id"`
	Status        string `json:"status"`
	OwnerAgentID  string `json:"owner_agent_id,omitempty"`
	FenceEpoch    uint64 `json:"fence_epoch"`
	UpdatedUnixNS int64  `json:"updated_unix_ns"`
	NodeID        string `json:"node_id"`
	Payload       string `json:"payload,omitempty"`
}

// CRDTItem holds a grow-only finding or lesson record merged by ID with monotonic HitCount.
type CRDTItem struct {
	ID            string `json:"id"`
	Kind          string `json:"kind,omitempty"`
	Summary       string `json:"summary,omitempty"`
	HitCount      int    `json:"hit_count,omitempty"`
	UpdatedUnixNS int64  `json:"updated_unix_ns,omitempty"`
	NodeID        string `json:"node_id,omitempty"`
	Payload       string `json:"payload,omitempty"`
}

// CRDTNode holds a replicated graph node merged by max ObservedAt and set union of EvidenceRefs.
type CRDTNode struct {
	ID           string   `json:"id"`
	Label        string   `json:"label,omitempty"`
	ObservedAt   int64    `json:"observed_at,omitempty"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
	Verified     bool     `json:"verified,omitempty"`
	Posterior    float64  `json:"posterior,omitempty"`
}

// CRDTState is a commutative join-semilattice snapshot across tasks, findings, lessons, graph nodes, and proof roots.
type CRDTState struct {
	Project    string              `json:"project,omitempty"`
	Tasks      map[string]CRDTTask `json:"tasks,omitempty"`
	Findings   map[string]CRDTItem `json:"findings,omitempty"`
	Lessons    map[string]CRDTItem `json:"lessons,omitempty"`
	GraphNodes map[string]CRDTNode `json:"graph_nodes,omitempty"`
	ProofRoots map[string]string   `json:"proof_roots,omitempty"`
	ProofSeqs  map[string]uint64   `json:"proof_seqs,omitempty"`
}

// CRDTMergeResponse is the structured SyncResponse.Data payload returned by crdt.merge RPC handlers.
type CRDTMergeResponse struct {
	State   CRDTState `json:"state"`
	Changed bool      `json:"changed"`
}

// MergeCRDT performs an associative, commutative, idempotent join-semilattice merge of local and remote states.
// Neither input is mutated; changed is true iff the merged state advances beyond local.
func MergeCRDT(local, remote CRDTState) (CRDTState, bool) {
	var merged CRDTState
	merged.Project = joinStringMax(local.Project, remote.Project)
	changed := merged.Project != local.Project

	var ch bool
	merged.Tasks, ch = mergeCRDTTasks(local.Tasks, remote.Tasks)
	changed = changed || ch
	merged.Findings, ch = mergeCRDTItems(local.Findings, remote.Findings)
	changed = changed || ch
	merged.Lessons, ch = mergeCRDTItems(local.Lessons, remote.Lessons)
	changed = changed || ch
	merged.GraphNodes, ch = mergeCRDTNodes(local.GraphNodes, remote.GraphNodes)
	changed = changed || ch
	merged.ProofRoots, merged.ProofSeqs, ch = mergeProofRoots(local.ProofRoots, local.ProofSeqs, remote.ProofRoots, remote.ProofSeqs)
	return merged, changed || ch
}

func joinStringMax(a, b string) string {
	if b != "" && (a == "" || b > a) {
		return b
	}
	return a
}

func mergeCRDTTasks(local, remote map[string]CRDTTask) (map[string]CRDTTask, bool) {
	if len(local) == 0 && len(remote) == 0 {
		return nil, false
	}
	out := make(map[string]CRDTTask, max(len(local), len(remote)))
	for k, v := range local {
		out[k] = v
	}
	changed := false
	for k, rv := range remote {
		if lv, ok := out[k]; !ok || compareCRDTTask(rv, lv) > 0 {
			out[k], changed = rv, true
		}
	}
	return out, changed
}

func compareCRDTTask(a, b CRDTTask) int {
	return cmp.Or(
		cmp.Compare(a.FenceEpoch, b.FenceEpoch),
		cmp.Compare(a.UpdatedUnixNS, b.UpdatedUnixNS),
		cmp.Compare(a.NodeID, b.NodeID),
		cmp.Compare(a.Status, b.Status),
		cmp.Compare(a.OwnerAgentID, b.OwnerAgentID),
		cmp.Compare(a.Payload, b.Payload),
		cmp.Compare(a.ID, b.ID),
	)
}

func mergeCRDTItems(local, remote map[string]CRDTItem) (map[string]CRDTItem, bool) {
	if len(local) == 0 && len(remote) == 0 {
		return nil, false
	}
	out := make(map[string]CRDTItem, max(len(local), len(remote)))
	for k, v := range local {
		out[k] = v
	}
	changed := false
	for k, rv := range remote {
		lv, exists := out[k]
		if !exists {
			out[k], changed = rv, true
			continue
		}
		joined := lv
		if compareCRDTItemMeta(rv, lv) > 0 {
			joined = rv
		}
		joined.HitCount = max(lv.HitCount, rv.HitCount)
		if joined != lv {
			out[k], changed = joined, true
		}
	}
	return out, changed
}

func compareCRDTItemMeta(a, b CRDTItem) int {
	return cmp.Or(
		cmp.Compare(a.UpdatedUnixNS, b.UpdatedUnixNS),
		cmp.Compare(a.NodeID, b.NodeID),
		cmp.Compare(a.Summary, b.Summary),
		cmp.Compare(a.Payload, b.Payload),
		cmp.Compare(a.Kind, b.Kind),
		cmp.Compare(a.ID, b.ID),
	)
}

func mergeCRDTNodes(local, remote map[string]CRDTNode) (map[string]CRDTNode, bool) {
	if len(local) == 0 && len(remote) == 0 {
		return nil, false
	}
	sanitize := func(v float64) float64 {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0
		}
		return v
	}
	out := make(map[string]CRDTNode, max(len(local), len(remote)))
	for k, v := range local {
		v.EvidenceRefs, v.Posterior = normalizeStringSet(v.EvidenceRefs), sanitize(v.Posterior)
		out[k] = v
	}
	changed := false
	for k, rv := range remote {
		rv.EvidenceRefs, rv.Posterior = normalizeStringSet(rv.EvidenceRefs), sanitize(rv.Posterior)
		lv, exists := out[k]
		if !exists {
			out[k], changed = rv, true
			continue
		}
		joined := lv
		joined.ObservedAt, joined.Label, joined.ID = max(lv.ObservedAt, rv.ObservedAt), joinStringMax(lv.Label, rv.Label), joinStringMax(lv.ID, rv.ID)
		joined.Verified = lv.Verified || rv.Verified
		if rv.Posterior > lv.Posterior {
			joined.Posterior = rv.Posterior
		}
		joined.EvidenceRefs = normalizeStringSet(append(slices.Clone(lv.EvidenceRefs), rv.EvidenceRefs...))
		if joined.ObservedAt != lv.ObservedAt || joined.Label != lv.Label || joined.ID != lv.ID ||
			joined.Verified != lv.Verified || joined.Posterior != lv.Posterior || !slices.Equal(joined.EvidenceRefs, lv.EvidenceRefs) {
			out[k], changed = joined, true
		}
	}
	return out, changed
}

func normalizeStringSet(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func mergeProofRoots(lRoots map[string]string, lSeqs map[string]uint64, rRoots map[string]string, rSeqs map[string]uint64) (map[string]string, map[string]uint64, bool) {
	if len(lRoots) == 0 && len(rRoots) == 0 {
		return nil, nil, false
	}
	roots := make(map[string]string, max(len(lRoots), len(rRoots)))
	seqs := make(map[string]uint64, max(len(lSeqs), len(rSeqs)))
	for k, root := range lRoots {
		roots[k] = root
		if lSeqs != nil && lSeqs[k] > 0 {
			seqs[k] = lSeqs[k]
		}
	}
	changed := false
	for k, rRoot := range rRoots {
		var rExp uint64
		if rSeqs != nil {
			rExp = rSeqs[k]
		}
		rSeq := proofRootSeq(rExp, rRoot)
		lRoot, exists := roots[k]
		lExp := seqs[k]
		lSeq := proofRootSeq(lExp, lRoot)
		if !exists || cmp.Or(cmp.Compare(rSeq, lSeq), cmp.Compare(rRoot, lRoot), cmp.Compare(rExp, lExp)) > 0 {
			roots[k] = rRoot
			if rExp > 0 {
				seqs[k] = rExp
			} else {
				delete(seqs, k)
			}
			changed = true
		}
	}
	if len(seqs) == 0 {
		seqs = nil
	}
	return roots, seqs, changed
}

func proofRootSeq(explicit uint64, root string) uint64 {
	if explicit > 0 {
		return explicit
	}
	prefix, _, ok := strings.Cut(root, ":")
	if !ok || prefix == "" {
		return 0
	}
	parsed, err := strconv.ParseUint(prefix, 10, 64)
	if err != nil {
		return 0
	}
	return parsed
}

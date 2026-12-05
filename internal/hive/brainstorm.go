package hive

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AssignColonyRoles distributes workerCount slots across bee/ant colony castes using standard security mandates.
func AssignColonyRoles(workerCount int) []RoleAssignment {
	return AssignColonyRolesForMode(workerCount, ModeSecurity)
}

// AssignColonyRolesForMode distributes workerCount slots across colony castes with mandates tailored to security or engineering improvement.
func AssignColonyRolesForMode(workerCount int, taskMode string) []RoleAssignment {
	if workerCount <= 0 {
		workerCount = 6
	}
	if workerCount > 64 {
		workerCount = 64
	}
	isImprove := InferTaskMode(taskMode, "") == ModeImprove

	roles := make([]string, 0, workerCount)
	switch workerCount {
	case 1:
		roles = append(roles, RoleAlchemist)
	case 2:
		roles = append(roles, RoleScout, RoleAlchemist)
	case 3:
		roles = append(roles, RoleScout, RoleAlchemist, RoleGuard)
	case 4:
		roles = append(roles, RoleScout, RoleForager, RoleAlchemist, RoleGuard)
	default:
		nGuard := max(1, workerCount/10)
		nCritic := max(1, workerCount/8)
		nAlchemist := max(1, (workerCount*2+4)/10)
		rem := workerCount - (nGuard + nCritic + nAlchemist)
		nScout := (rem + 1) / 2
		nForager := rem - nScout
		for range nScout {
			roles = append(roles, RoleScout)
		}
		for range nForager {
			roles = append(roles, RoleForager)
		}
		for range nAlchemist {
			roles = append(roles, RoleAlchemist)
		}
		for range nCritic {
			roles = append(roles, RoleCritic)
		}
		for range nGuard {
			roles = append(roles, RoleGuard)
		}
	}

	out := make([]RoleAssignment, 0, len(roles))
	for i, role := range roles {
		tier := "routine"
		wave := 1
		mandate := "Map exposed endpoints, parameters, and trust boundaries; record all routes and low/medium clues."
		if isImprove {
			mandate = "Map hot paths, module dependencies, and bottlenecks across source files; record factual low/medium improvement clues."
		}
		switch role {
		case RoleForager:
			tier = "routine"
			wave = 1
			mandate = "Follow high-pheromone trails and inspect sibling endpoints derived from prior discoveries."
			if isImprove {
				mandate = "Inspect sibling source and *_test.go files plus adjacent callers across package boundaries."
			}
		case RoleAlchemist:
			tier = "flagship"
			wave = 2
			mandate = "Synthesize accumulated low and medium findings into verified cross-layer critical risk chains."
			if isImprove {
				mandate = "Synthesize accumulated low and medium bottlenecks/DX gaps into unified high-leverage architectural upgrades."
			}
		case RoleCritic:
			tier = "flagship"
			wave = 2
			mandate = "Challenge weak assumptions in Bar Brainstorm rounds and filter false-positive traps early."
			if isImprove {
				mandate = "Challenge over-engineered proposals (YAGNI, unnecessary external dependencies, API breakage) in Bar Brainstorm."
			}
		case RoleGuard:
			tier = "routine"
			wave = 2
			mandate = "Verify concrete HTTP request/response evidence via copatel_validate and enforce copatel_finish_check."
			if isImprove {
				mandate = "Verify zero regressions via go test -race, benchmarks, golangci-lint (0 issues), and copatel_finish_check."
			}
		}
		out = append(out, RoleAssignment{
			Seat:      i + 1,
			AgentSlot: fmt.Sprintf("agent-%d", i+1),
			Role:      role,
			ModelTier: tier,
			WaveFocus: wave,
			Mandate:   mandate,
		})
	}
	return out
}

// SummarizeRoles condenses a RoleAssignment slice into per-role counts.
func SummarizeRoles(roster []RoleAssignment) []RoleSummary {
	order := []string{RoleScout, RoleForager, RoleAlchemist, RoleCritic, RoleGuard}
	counts := make(map[string]int, len(order))
	for _, r := range roster {
		counts[r.Role]++
	}
	var out []RoleSummary
	for _, k := range order {
		if counts[k] > 0 {
			out = append(out, RoleSummary{Role: k, Count: counts[k]})
		}
	}
	return out
}

// Brainstorm executes a turn-based multi-agent Bar Brainstorm operation (open, propose, vote, converge, status).
func (s *Store) Brainstorm(in BrainstormInput) (BarSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nowUTC := time.Now().UTC().Format(time.RFC3339)
	action := strings.ToLower(strings.TrimSpace(in.Action))
	switch action {
	case "":
		action = "status"
	case "start":
		action = "open"
	case "consensus":
		action = "converge"
	}
	switch action {
	case "open", "propose", "vote", "support", "endorse", "challenge", "converge", "status":
	default:
		return BarSession{}, fmt.Errorf("invalid brainstorm action %q (expected open/start, propose, vote, converge/consensus, or status)", in.Action)
	}

	var (
		pm       *ProjectMemory
		rollback func()
		err      error
	)
	if action == "open" {
		pm, _, rollback, err = s.beginTxLocked(in.TargetURL, in.Project)
		if err != nil {
			return BarSession{}, err
		}
	} else {
		pm, err = s.loadExistingLocked(in.TargetURL, in.Project)
		if errors.Is(err, ErrProjectNotFound) {
			return BarSession{}, ErrBrainstormNotFound
		}
		if err != nil {
			return BarSession{}, err
		}
		rollback = s.snapshotRollbackLocked(pm)
	}

	switch action {
	case "open":
		participants := in.Participants
		if participants <= 0 {
			participants = 10
		}
		if participants > 64 {
			participants = 64
		}
		topic := sanitizeSingleLine(in.Topic, 256)
		if strings.TrimSpace(in.TaskMode) != "" {
			pm.TaskMode = InferTaskMode(in.TaskMode, topic)
		} else if pm.TaskMode == "" && InferTaskMode("", topic) == ModeImprove {
			pm.TaskMode = ModeImprove
		}
		mode := effectiveMode(pm)
		if topic == "" {
			if mode == ModeImprove {
				topic = "Synthesize accumulated bottlenecks and DX gaps into a unified architectural upgrade plan"
			} else {
				topic = "Synthesize accumulated low/medium clues into a unified critical verification plan"
			}
		}
		barID := nextBrainstormID(pm)
		bar := BarSession{
			ID:           barID,
			Topic:        topic,
			SharedTask:   in.SharedTask,
			Participants: participants,
			Round:        1,
			CurrentSeat:  1,
			Status:       "open",
			Seats:        AssignColonyRolesForMode(participants, mode),
			Proposals:    []BarProposal{},
			CreatedUTC:   nowUTC,
			UpdatedUTC:   nowUTC,
		}
		if len(pm.Brainstorms) >= maxBrainstorms {
			pm.Brainstorms = pm.Brainstorms[1:]
		}
		pm.Brainstorms = append(pm.Brainstorms, bar)
		recomputeStats(pm)
		if err := s.persistLocked(pm); err != nil {
			rollback()
			return BarSession{}, err
		}
		return cloneBarSession(&bar), nil

	case "propose":
		bar, err := findBarMutable(pm, in.BarID)
		if err != nil {
			return BarSession{}, err
		}
		if bar.Status == "converged" {
			return BarSession{}, fmt.Errorf("brainstorm session %s is already converged", bar.ID)
		}
		if len(bar.Proposals) >= maxProposalsPerBar {
			return BarSession{}, fmt.Errorf("brainstorm session %s reached proposal limit (%d)", bar.ID, maxProposalsPerBar)
		}
		cleanHyp := sanitizeSingleLine(in.Hypothesis, maxTextBytes)
		if cleanHyp == "" {
			return BarSession{}, errors.New("hypothesis is required for brainstorm propose")
		}
		if math.IsNaN(in.Confidence) || math.IsInf(in.Confidence, 0) || in.Confidence < 0 || in.Confidence > 1.0 {
			return BarSession{}, errors.New("confidence must be between 0 and 1")
		}
		conf := in.Confidence
		if conf == 0 {
			conf = 0.65
		}
		if math.IsNaN(in.EstimatedEVUSD) || math.IsInf(in.EstimatedEVUSD, 0) || in.EstimatedEVUSD < 0 {
			return BarSession{}, errors.New("estimated_ev_usd must be non-negative")
		}
		ev := in.EstimatedEVUSD

		if in.AdvanceRound {
			bar.Round++
			bar.CurrentSeat = 1
		}
		agentID := sanitizeSingleLine(in.AgentID, 64)
		if agentID == "" {
			agentID = selectNextAnonymousSeat(bar)
		}
		for _, p := range bar.Proposals {
			if p.Round == bar.Round && strings.EqualFold(p.AgentID, agentID) {
				return BarSession{}, fmt.Errorf("%w: %s in round %d", ErrAlreadySpokeInRound, agentID, bar.Round)
			}
		}
		seat := bar.CurrentSeat
		role := normalizeRole(in.Role)
		if role == "" && seat >= 1 && seat <= len(bar.Seats) {
			role = bar.Seats[seat-1].Role
		}
		if role == "" {
			role = RoleForager
		}
		validRefs := filterExistingFindingIDs(pm, in.FindingIDs)
		prop := BarProposal{
			ID:             nextProposalID(bar),
			Round:          bar.Round,
			Seat:           seat,
			AgentID:        agentID,
			Role:           role,
			Hypothesis:     cleanHyp,
			FindingIDs:     validRefs,
			Confidence:     round3(conf),
			EstimatedEVUSD: ev,
			CreatedUTC:     nowUTC,
		}
		prop.PheromoneScore = computePheromone(prop, pm)
		bar.Proposals = append(bar.Proposals, prop)
		bar.LastProposalID = prop.ID

		// Advance speaking turn round-robin to the next unspoken seat without interrupting remaining seats.
		advanceSpeakingSeat(bar)
		bar.UpdatedUTC = nowUTC
		sortProposalsByPheromone(bar.Proposals)
		if err := s.persistLocked(pm); err != nil {
			rollback()
			return BarSession{}, err
		}
		if err := s.appendBrainstormEventLocked(pm, action, bar); err != nil {
			rollback()
			return BarSession{}, err
		}
		out := cloneBarSession(bar)
		out.Seats = nil
		return out, nil

	case "vote", "support", "endorse", "challenge":
		bar, err := findBarMutable(pm, in.BarID)
		if err != nil {
			return BarSession{}, err
		}
		if bar.Status == "converged" {
			return BarSession{}, fmt.Errorf("brainstorm session %s is already converged", bar.ID)
		}
		propIdx := -1
		targetProp := strings.TrimSpace(in.ProposalID)
		for i := range bar.Proposals {
			if strings.EqualFold(bar.Proposals[i].ID, targetProp) {
				propIdx = i
				break
			}
		}
		if propIdx < 0 && len(bar.Proposals) > 0 && targetProp == "" {
			propIdx = 0
		}
		if propIdx < 0 {
			return BarSession{}, errors.New("proposal_id not found in brainstorm session")
		}
		agentID := sanitizeSingleLine(in.AgentID, 64)
		if agentID == "" {
			agentID = "anonymous-bee"
		}
		verdict := strings.ToLower(strings.TrimSpace(in.Verdict))
		if action == "challenge" || verdict == "challenge" {
			verdict = "challenge"
		} else {
			verdict = "support"
		}
		vote := ProposalVote{
			AgentID: agentID,
			Role:    normalizeRole(in.Role),
			Verdict: verdict,
			Note:    sanitizeSingleLine(in.Note, 256),
		}
		replaced := false
		for i := range bar.Proposals[propIdx].Votes {
			if strings.EqualFold(bar.Proposals[propIdx].Votes[i].AgentID, agentID) {
				bar.Proposals[propIdx].Votes[i] = vote
				replaced = true
				break
			}
		}
		if !replaced {
			if len(bar.Proposals[propIdx].Votes) >= maxVotesPerProposal {
				return BarSession{}, fmt.Errorf("proposal %s reached vote limit (%d)", bar.Proposals[propIdx].ID, maxVotesPerProposal)
			}
			bar.Proposals[propIdx].Votes = append(bar.Proposals[propIdx].Votes, vote)
		}
		bar.Proposals[propIdx].PheromoneScore = computePheromone(bar.Proposals[propIdx], pm)
		sortProposalsByPheromone(bar.Proposals)
		bar.UpdatedUTC = nowUTC
		if err := s.persistLocked(pm); err != nil {
			rollback()
			return BarSession{}, err
		}
		out := cloneBarSession(bar)
		out.Seats = nil
		return out, nil

	case "converge":
		bar, err := findBarMutable(pm, in.BarID)
		if err != nil {
			return BarSession{}, err
		}
		if bar.Status == "converged" && bar.Consensus != nil {
			out := cloneBarSession(bar)
			out.Seats = nil
			return out, nil
		}
		sortProposalsByPheromone(bar.Proposals)
		bar.Consensus = buildConsensus(bar, pm, nowUTC)
		bar.Status = "converged"
		bar.UpdatedUTC = nowUTC
		recomputeStats(pm)
		if err := s.persistLocked(pm); err != nil {
			rollback()
			return BarSession{}, err
		}
		if err := s.appendBrainstormEventLocked(pm, "converge", bar); err != nil {
			rollback()
			return BarSession{}, err
		}
		out := cloneBarSession(bar)
		out.Seats = nil
		return out, nil

	default: // "status"
		bar, err := findBarMutable(pm, in.BarID)
		if err != nil {
			return BarSession{}, err
		}
		return cloneBarSession(bar), nil
	}
}

func findBarMutable(pm *ProjectMemory, barID string) (*BarSession, error) {
	if len(pm.Brainstorms) == 0 {
		return nil, ErrBrainstormNotFound
	}
	cleanID := strings.TrimSpace(barID)
	if cleanID == "" {
		for i := len(pm.Brainstorms) - 1; i >= 0; i-- {
			if pm.Brainstorms[i].Status == "open" {
				return &pm.Brainstorms[i], nil
			}
		}
		return &pm.Brainstorms[len(pm.Brainstorms)-1], nil
	}
	for i := range pm.Brainstorms {
		if strings.EqualFold(pm.Brainstorms[i].ID, cleanID) {
			return &pm.Brainstorms[i], nil
		}
	}
	return nil, ErrBrainstormNotFound
}

func selectNextAnonymousSeat(bar *BarSession) string {
	n := max(1, bar.Participants)
	start := bar.CurrentSeat
	if start < 1 || start > n {
		start = 1
	}
	for offset := range n {
		candSeat := ((start - 1 + offset) % n) + 1
		candID := fmt.Sprintf("agent-%d", candSeat)
		alreadySpoke := false
		for _, p := range bar.Proposals {
			if p.Round == bar.Round && strings.EqualFold(p.AgentID, candID) {
				alreadySpoke = true
				break
			}
		}
		if !alreadySpoke {
			bar.CurrentSeat = candSeat
			return candID
		}
	}
	bar.Round++
	bar.CurrentSeat = 1
	return "agent-1"
}

func advanceSpeakingSeat(bar *BarSession) {
	n := max(1, bar.Participants)
	spokenInRound := 0
	for _, p := range bar.Proposals {
		if p.Round == bar.Round {
			spokenInRound++
		}
	}
	if spokenInRound >= n {
		bar.Round++
		bar.CurrentSeat = 1
		return
	}
	for offset := 1; offset <= n; offset++ {
		candSeat := ((bar.CurrentSeat - 1 + offset) % n) + 1
		candID := fmt.Sprintf("agent-%d", candSeat)
		spoke := false
		for _, p := range bar.Proposals {
			if p.Round == bar.Round && strings.EqualFold(p.AgentID, candID) {
				spoke = true
				break
			}
		}
		if !spoke {
			bar.CurrentSeat = candSeat
			return
		}
	}
	bar.CurrentSeat = (bar.CurrentSeat % n) + 1
}

func nextBrainstormID(pm *ProjectMemory) string {
	maxNum := 0
	for _, b := range pm.Brainstorms {
		maxNum = max(maxNum, parseIDNumber(b.ID, "bar-"))
	}
	return fmt.Sprintf("bar-%03d", maxNum+1)
}

func nextProposalID(bar *BarSession) string {
	maxNum := 0
	for _, p := range bar.Proposals {
		maxNum = max(maxNum, parseIDNumber(p.ID, "P-"))
	}
	return fmt.Sprintf("P-%02d", maxNum+1)
}

func computePheromone(prop BarProposal, pm *ProjectMemory) float64 {
	supports := 0
	challenges := 0
	for _, v := range prop.Votes {
		if v.Verdict == "challenge" {
			challenges++
		} else {
			supports++
		}
	}
	evidenceBoost := 0.0
	for _, fid := range prop.FindingIDs {
		for _, f := range pm.Findings {
			if strings.EqualFold(f.ID, fid) {
				switch {
				case isLowStaticNoise(f):
					evidenceBoost -= 0.20
				case f.Verified && (f.Severity == "medium" || f.Severity == "high" || f.Severity == "critical"):
					evidenceBoost += 0.45
				case f.Verified:
					evidenceBoost += 0.25
				case f.Severity == "medium" || f.Severity == "high":
					evidenceBoost += 0.20
				default:
					evidenceBoost += 0.08
				}
			}
		}
	}
	roleBonus := 0.0
	if prop.Role == RoleAlchemist && len(prop.FindingIDs) >= 2 {
		roleBonus = 0.20
	}
	evBoost := 0.0
	if prop.EstimatedEVUSD > 0 {
		evBoost = math.Min(0.45, math.Log10(1.0+prop.EstimatedEVUSD/1000.0)*0.12)
	}
	mult := 1.0 + 0.35*float64(supports) + evidenceBoost + roleBonus + evBoost - 0.30*float64(challenges)
	if mult < 0.10 {
		mult = 0.10
	}
	return round3(prop.Confidence * mult)
}

func sortProposalsByPheromone(props []BarProposal) {
	sort.SliceStable(props, func(i, j int) bool {
		if props[i].PheromoneScore != props[j].PheromoneScore {
			return props[i].PheromoneScore > props[j].PheromoneScore
		}
		return props[i].EstimatedEVUSD > props[j].EstimatedEVUSD
	})
}

func buildConsensus(bar *BarSession, pm *ProjectMemory, nowUTC string) *ConsensusDecision {
	var winID, winAgent, winHyp string
	var winScore float64
	var src []string

	if len(bar.Proposals) > 0 {
		top := bar.Proposals[0]
		winID = top.ID
		winAgent = top.AgentID
		winHyp = top.Hypothesis
		winScore = top.PheromoneScore
		src = slices.Clone(top.FindingIDs)
	} else if len(pm.Chains) > 0 {
		c := pm.Chains[0]
		winID = c.ID
		winAgent = "alchemist-auto"
		winHyp = c.Hypothesis
		winScore = c.PriorityScore
		src = slices.Clone(c.SourceFindings)
	} else {
		winID = "SEED-01"
		winAgent = "colony"
		winHyp = bar.Topic
		winScore = 0.50
	}

	if len(src) >= 2 && len(pm.Chains) < maxProjectChains {
		sorted := slices.Clone(src)
		sort.Strings(sorted)
		sorted = slices.Compact(sorted)
		alreadyTracked := false
		for _, existing := range pm.Chains {
			if slices.Equal(existing.SourceFindings, sorted) {
				alreadyTracked = true
				break
			}
		}
		if !alreadyTracked && len(sorted) >= 2 {
			pm.Chains = append(pm.Chains, ChainCandidate{
				ID:             nextChainID(pm),
				Title:          "Colony Bar Consensus Chain (" + winID + ")",
				Rule:           "colony_consensus",
				TargetSeverity: "critical",
				RecommendedW2:  "M3_LOGIC_CHAIN",
				SourceFindings: sorted,
				Hypothesis:     winHyp,
				PriorityScore:  math.Min(0.99, round3(winScore)),
				Status:         "pending",
				CreatedUTC:     nowUTC,
			})
		}
	}

	slices := []SwarmTaskSlice{
		{Role: RoleScout, ModelTier: "routine", Directive: "Enumerate prerequisite endpoints, headers, and trust boundaries referenced by: " + winHyp},
		{Role: RoleForager, ModelTier: "routine", Directive: "Audit sibling routes and adjacent state transitions under the target resource scope."},
		{Role: RoleAlchemist, ModelTier: "flagship", Directive: "Execute Wave-2 multi-step chain verification linking accumulated low/medium signals."},
		{Role: RoleCritic, ModelTier: "flagship", Directive: "Verify response invariants to rule out reflection, mock data, or benign error envelopes."},
		{Role: RoleGuard, ModelTier: "routine", Directive: "Validate raw HTTP request/response proof via copatel_validate and run copatel_finish_check."},
	}
	if effectiveMode(pm) == ModeImprove {
		slices = []SwarmTaskSlice{
			{Role: RoleScout, ModelTier: "routine", Directive: "Map affected source files, call graphs, and hot paths for: " + winHyp},
			{Role: RoleForager, ModelTier: "routine", Directive: "Update sibling callers, CLI/MCP entrypoints, and *_test.go suites across affected packages."},
			{Role: RoleAlchemist, ModelTier: "flagship", Directive: "Implement the unified Wave-2 architectural upgrade resolving all linked bottlenecks atomically."},
			{Role: RoleCritic, ModelTier: "flagship", Directive: "Audit diff for YAGNI, lock safety, resource bounds, and backward compatibility."},
			{Role: RoleGuard, ModelTier: "routine", Directive: "Verify go test -race, benchmarks, golangci-lint (0 issues), and copatel_finish_check."},
		}
	}

	return &ConsensusDecision{
		WinningProposalID: winID,
		WinningAgentID:    winAgent,
		SharedHypothesis:  winHyp,
		PheromoneScore:    winScore,
		SourceFindings:    src,
		DecidedUTC:        nowUTC,
		RoleSlices:        slices,
	}
}

func filterExistingFindingIDs(pm *ProjectMemory, ids []string) []string {
	var out []string
	for _, raw := range ids {
		clean := strings.TrimSpace(raw)
		if clean == "" {
			continue
		}
		for _, f := range pm.Findings {
			if strings.EqualFold(f.ID, clean) && !slices.Contains(out, f.ID) {
				out = append(out, f.ID)
			}
		}
	}
	return out
}

func normalizeRole(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case RoleScout, "explorer", "recon":
		return RoleScout
	case RoleForager, "worker", "ant":
		return RoleForager
	case RoleAlchemist, "synthesizer", "architect", "chain":
		return RoleAlchemist
	case RoleCritic, "skeptic", "reviewer":
		return RoleCritic
	case RoleGuard, "validator", "verifier":
		return RoleGuard
	default:
		return ""
	}
}

func cloneBarSession(b *BarSession) BarSession {
	out := *b
	if out.BarID == "" {
		out.BarID = out.ID
	}
	out.Seats = slices.Clone(b.Seats)
	out.Proposals = make([]BarProposal, len(b.Proposals))
	for i, p := range b.Proposals {
		p.FindingIDs = slices.Clone(p.FindingIDs)
		p.Votes = slices.Clone(p.Votes)
		out.Proposals[i] = p
	}
	if b.Consensus != nil {
		con := *b.Consensus
		con.SourceFindings = slices.Clone(b.Consensus.SourceFindings)
		con.RoleSlices = slices.Clone(b.Consensus.RoleSlices)
		out.Consensus = &con
	}
	return out
}

func resolveItem(pm *ProjectMemory, id, status string) bool {
	matched, _ := resolveItemWithChange(pm, id, status)
	return matched
}

func resolveItemWithChange(pm *ProjectMemory, id, status string) (bool, bool) {
	target := strings.TrimSpace(id)
	for i := range pm.Chains {
		if strings.EqualFold(pm.Chains[i].ID, target) {
			prev := pm.Chains[i].Status
			pm.Chains[i].Status = status
			changed := prev != status
			if changed {
				tel := ensureTelemetry(pm)
				switch status {
				case "verified":
					tel.ChainsVerified++
				case "ruled_out":
					tel.ChainsRuledOut++
				}
			}
			for _, fid := range pm.Chains[i].SourceFindings {
				for j := range pm.Findings {
					if strings.EqualFold(pm.Findings[j].ID, fid) {
						pm.Findings[j].Expanded = true
					}
				}
			}
			return true, changed
		}
	}
	for i := range pm.OpenLeads {
		if strings.EqualFold(pm.OpenLeads[i].ID, target) {
			prev := pm.OpenLeads[i].Status
			pm.OpenLeads[i].Status = status
			changed := prev != status
			if changed {
				tel := ensureTelemetry(pm)
				switch status {
				case "verified":
					tel.LeadsVerified++
				case "ruled_out":
					tel.LeadsRuledOut++
				}
			}
			if src := pm.OpenLeads[i].SourceFinding; src != "" {
				for j := range pm.Findings {
					if strings.EqualFold(pm.Findings[j].ID, src) {
						pm.Findings[j].Expanded = true
					}
				}
			}
			return true, changed
		}
	}
	for i := range pm.Findings {
		if strings.EqualFold(pm.Findings[i].ID, target) {
			changed := !pm.Findings[i].Expanded
			pm.Findings[i].Expanded = true
			return true, changed
		}
	}
	return false, false
}

func parseIDNumber(id, prefix string) int {
	suffix, ok := strings.CutPrefix(id, prefix)
	if !ok || suffix == "" {
		return 0
	}
	if n, err := strconv.Atoi(suffix); err == nil && n > 0 {
		return n
	}
	return 0
}

func nextFindingID(pm *ProjectMemory) string {
	n := 0
	for _, f := range pm.Findings {
		n = max(n, parseIDNumber(f.ID, "F-"))
	}
	return fmt.Sprintf("F-%03d", n+1)
}
func nextLeadID(pm *ProjectMemory) string {
	n := 0
	for _, l := range pm.OpenLeads {
		n = max(n, parseIDNumber(l.ID, "LEAD-"))
	}
	return fmt.Sprintf("LEAD-%03d", n+1)
}
func nextChainID(pm *ProjectMemory) string {
	n := 0
	for _, c := range pm.Chains {
		n = max(n, parseIDNumber(c.ID, "CHAIN-"))
	}
	return fmt.Sprintf("CHAIN-%03d", n+1)
}

func evictOldestFinding(pm *ProjectMemory) {
	if len(pm.Findings) == 0 {
		return
	}
	evictIdx := 0
	for i, f := range pm.Findings {
		if f.Severity == "low" || f.Severity == "info" {
			evictIdx = i
			break
		}
	}
	evictedID := pm.Findings[evictIdx].ID
	pm.Findings = slices.Delete(pm.Findings, evictIdx, evictIdx+1)
	for i := range pm.OpenLeads {
		if strings.EqualFold(pm.OpenLeads[i].SourceFinding, evictedID) {
			pm.OpenLeads[i].SourceFinding = ""
		}
	}
}

func recordProjectDeadEnd(pm *ProjectMemory, probe DeadEndProbe) bool {
	cleaned := sanitizeDeadEndProbes([]DeadEndProbe{probe}, 1)
	if len(cleaned) == 0 {
		return false
	}
	d := cleaned[0]
	for i := range pm.DeadEnds {
		if pm.DeadEnds[i].Endpoint == d.Endpoint && pm.DeadEnds[i].Method == d.Method {
			pm.DeadEnds[i] = d
			return true
		}
	}
	if len(pm.DeadEnds) >= 128 {
		pm.DeadEnds = pm.DeadEnds[1:]
	}
	pm.DeadEnds = append(pm.DeadEnds, d)
	return true
}

func mergeEnvProfile(pm *ProjectMemory, in *EnvProfile) bool {
	if pm == nil || in == nil {
		return false
	}
	var cur EnvProfile
	if pm.EnvProfile != nil {
		cur = *pm.EnvProfile
		cur.Principals, cur.StackHints = slices.Clone(pm.EnvProfile.Principals), slices.Clone(pm.EnvProfile.StackHints)
	}
	changed := false
	set := func(dst *string, raw string) {
		if v := sanitizeSingleLine(raw, 80); v != "" && v != *dst {
			*dst, changed = v, true
		}
	}
	addSlice := func(dst *[]string, items []string) {
		for _, item := range items {
			if v := sanitizeSingleLine(item, 64); v != "" && len(*dst) < 16 && !slices.Contains(*dst, v) {
				*dst, changed = append(*dst, v), true
			}
		}
	}
	set(&cur.WAFDetected, in.WAFDetected)
	set(&cur.RateLimitHint, in.RateLimitHint)
	set(&cur.AuthScheme, in.AuthScheme)
	addSlice(&cur.Principals, in.Principals)
	addSlice(&cur.StackHints, in.StackHints)
	if changed {
		pm.EnvProfile = &cur
	}
	return changed
}

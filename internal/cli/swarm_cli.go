package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ProximaCA/artex-copatelonline/internal/hive"
)

func runBoard(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("board", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projectsDir := fs.String("projects-dir", envOrDefault("COPATEL_PROJECTS_DIR", ".copatel/projects"), "Directory holding per-target project folders")
	target := fs.String("target", "", "Target URL")
	project := fs.String("project", "", "Project slug or key")
	action := fs.String("action", "status", "Action: status, sync, add, claim, complete, release, block, post, or handoff")
	taskID := fs.String("task", "", "Task ID (TASK-xxx)")
	title := fs.String("title", "", "Task title (for add)")
	description := fs.String("description", "", "Optional task details (for add)")
	priority := fs.String("priority", "P2", "Task priority: P0, P1, P2, or P3")
	role := fs.String("role", "", "Colony role: scout, forager, alchemist, critic, or guard")
	agent := fs.String("agent", "", "Calling agent ID")
	toAgent := fs.String("to", "", "Recipient agent ID (for post or handoff)")
	linked := fs.String("linked", "", "Optional linked item ID (CHAIN-xxx or LEAD-xxx)")
	message := fs.String("message", "", "Relay message, blocker reason, or completion note")
	kind := fs.String("kind", "", "Relay message kind: note, handoff, blocker, alert, or celebrate")
	leaseMinutes := fs.Int("lease-minutes", 0, "Optional task lease duration in minutes (1-180)")
	resolution := fs.String("resolution", "", "Resolution for complete: verified, ruled_out, or completed")
	tokens := fs.Int("tokens", 0, "Tokens spent on task")
	cost := fs.Float64("cost", 0, "USD cost spent on task")
	duration := fs.Float64("duration", 0, "Wall-clock seconds spent on task")
	ev := fs.Float64("ev", 0, "Estimated expected value captured in USD")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*target) == "" && strings.TrimSpace(*project) == "" {
		return errors.New("board requires --target or --project")
	}

	act := strings.ToLower(strings.TrimSpace(*action))
	if act == "" {
		act = "status"
	}
	if err := validateBoardCLIArgs(act, *title, *agent, *taskID, *message, *leaseMinutes); err != nil {
		return err
	}

	_, envExplicit := os.LookupEnv("COPATEL_PROJECTS_DIR")
	flagExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "projects-dir" {
			flagExplicit = true
		}
	})

	slug := hive.SlugifyTarget(*target, *project)
	dir, err := resolveSwarmProjectsDir("board", *projectsDir, flagExplicit || envExplicit, act == "status", []string{
		filepath.Join(slug, "board.json"),
		filepath.Join(slug, "memory.json"),
	})
	if err != nil {
		return err
	}
	if act == "status" && dir == "" {
		store, sErr := hive.NewStore("")
		if sErr != nil {
			return sErr
		}
		board, bErr := store.SwarmBoardStatus(*target, *project)
		if bErr != nil {
			return bErr
		}
		return renderBoardOutput(stdout, hive.BoardResult{Action: "status", ProjectSlug: board.ProjectSlug, Board: board}, *asJSON)
	}
	store, err := hive.NewStore(dir)
	if err != nil {
		return err
	}
	res, err := store.SwarmBoardOp(hive.BoardInput{
		TargetURL:    *target,
		Project:      *project,
		Action:       act,
		TaskID:       *taskID,
		Title:        *title,
		Description:  *description,
		Priority:     *priority,
		Role:         *role,
		AgentID:      *agent,
		ToAgent:      *toAgent,
		LinkedItemID: *linked,
		Message:      *message,
		Kind:         *kind,
		LeaseMinutes: *leaseMinutes,
		Resolution:   *resolution,
		TokensUsed:   *tokens,
		CostUSD:      *cost,
		DurationSec:  *duration,
		EVUSD:        *ev,
	})
	if err != nil {
		return err
	}
	return renderBoardOutput(stdout, res, *asJSON)
}

func validateBoardCLIArgs(act, title, agent, taskID, message string, leaseMinutes int) error {
	if leaseMinutes < 0 {
		return errors.New("lease-minutes must be non-negative")
	}
	switch act {
	case "status", "sync":
		return nil
	case "add":
		if strings.TrimSpace(title) == "" {
			return errors.New("title is required to add a swarm task")
		}
		return nil
	case "claim":
		if strings.TrimSpace(agent) == "" {
			return errors.New("agent_id is required to claim a swarm task")
		}
		return nil
	case "complete", "release", "block":
		if strings.TrimSpace(taskID) == "" {
			return fmt.Errorf("task is required for board action %q", act)
		}
		return nil
	case "post", "handoff":
		if strings.TrimSpace(message) == "" {
			return errors.New("message is required for post or handoff action")
		}
		return nil
	default:
		return fmt.Errorf("unsupported swarm board action %q (use status, sync, add, claim, complete, release, block, post, or handoff)", act)
	}
}

func resolveSwarmProjectsDir(cmdName, rawDir string, explicit, readOnly bool, markerRelPaths []string) (string, error) {
	if explicit {
		dir := strings.TrimSpace(rawDir)
		if dir == "" {
			return "", fmt.Errorf("%s requires a non-empty --projects-dir", cmdName)
		}
		if readOnly {
			info, err := os.Stat(dir)
			if errors.Is(err, os.ErrNotExist) {
				return "", nil
			}
			if err != nil {
				return "", err
			}
			if !info.IsDir() {
				return "", fmt.Errorf("projects-dir %q is not a directory", dir)
			}
		}
		return dir, nil
	}

	candidates := []string{"data/projects", ".copatel/projects"}
	for _, cand := range candidates {
		info, cErr := os.Stat(cand)
		if errors.Is(cErr, os.ErrNotExist) || (cErr == nil && !info.IsDir()) {
			continue
		}
		if cErr != nil {
			return "", cErr
		}
		for _, rel := range markerRelPaths {
			_, err := os.Stat(filepath.Join(cand, rel))
			if err == nil {
				return cand, nil
			}
			if !errors.Is(err, os.ErrNotExist) {
				return "", err
			}
		}
	}
	for _, cand := range candidates {
		info, err := os.Stat(cand)
		if err == nil {
			if info.IsDir() {
				return cand, nil
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	if readOnly {
		return "", nil
	}
	return ".copatel/projects", nil
}

func renderBoardOutput(stdout io.Writer, res hive.BoardResult, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	st := res.Board.Stats
	_, _ = fmt.Fprintf(stdout, "Project: %s | Todo: %d | In Progress: %d | Done: %d | Messages: %d\n",
		res.ProjectSlug, st.TodoCount, st.InProgressCount, st.DoneCount, st.MessageCount)
	if res.Task != nil {
		_, _ = fmt.Fprintf(stdout, "Task:    %s [%s/%s] (%s) owner=%s — %s\n",
			res.Task.ID, res.Task.Priority, res.Task.Role, res.Task.Column, res.Task.OwnerAgentID, res.Task.Title)
	}
	if res.XPAwarded > 0 {
		_, _ = fmt.Fprintf(stdout, "XP:      +%d XP awarded\n", res.XPAwarded)
	}
	return nil
}

func runProfile(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("profile", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projectsDir := fs.String("projects-dir", envOrDefault("COPATEL_PROJECTS_DIR", ".copatel/projects"), "Directory holding _global/agents.json")
	agent := fs.String("agent", "", "Optional agent ID to inspect")
	operatorName := fs.String("operator", "", "Optional new name for your home operator RPG character")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	_, envExplicit := os.LookupEnv("COPATEL_PROJECTS_DIR")
	flagExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "projects-dir" {
			flagExplicit = true
		}
	})

	opName := strings.TrimSpace(*operatorName)
	dir, err := resolveSwarmProjectsDir("profile", *projectsDir, flagExplicit || envExplicit, opName == "", []string{
		filepath.Join("_global", "agents.json"),
		filepath.Join("_global", "lessons.json"),
	})
	if err != nil {
		return err
	}
	store, err := hive.NewStore(dir)
	if err != nil {
		return err
	}
	if opName != "" {
		if err := store.RecordAgentActivity(hive.AgentActivityInput{OperatorName: opName}); err != nil {
			return err
		}
	}
	res, err := store.AgentProfileQuery(*agent)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	op := res.Operator
	_, _ = fmt.Fprintf(stdout, "Operator: %s (%s, Lv.%d · %d/%d XP)\n", op.OperatorName, op.Title, op.Level, op.XP, op.NextLevelXP)
	_, _ = fmt.Fprintf(stdout, "Fleet:    %d active / %d total agents | %d tasks done | %d tokens | $%.2f cost | $%.0f EV (%.0fx ROI)\n",
		op.ActiveAgents, op.TotalAgentsSpawned, op.TotalTasksCompleted, op.TotalTokens, op.TotalCostUSD, op.TotalEVUSD, op.ROIEVPerUSD)
	return nil
}

func runRestore(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projectsDir := fs.String("projects-dir", envOrDefault("COPATEL_PROJECTS_DIR", ".copatel/projects"), "Directory holding persisted project checkpoints")
	explorationID := fs.String("exploration-id", "", "Exploration identifier bound to restore_token")
	restoreToken := fs.String("restore-token", "", "Short-lived HMAC restore_token (crt1.*)")
	target := fs.String("target", "", "Optional target URL hint")
	project := fs.String("project", "", "Optional project slug hint")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	expID := strings.TrimSpace(*explorationID)
	tok := strings.TrimSpace(*restoreToken)
	if expID == "" {
		return errors.New("restore requires --exploration-id")
	}
	if tok == "" {
		return errors.New("restore requires --restore-token")
	}

	_, envExplicit := os.LookupEnv("COPATEL_PROJECTS_DIR")
	flagExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "projects-dir" {
			flagExplicit = true
		}
	})

	var candidates []string
	if flagExplicit || envExplicit {
		dir, err := resolveSwarmProjectsDir("restore", *projectsDir, true, true, nil)
		if err != nil {
			return err
		}
		if dir == "" {
			return hive.ErrExplorationNotFound
		}
		candidates = []string{dir}
	} else {
		var err error
		candidates, err = existingProjectDirs("data/projects", ".copatel/projects")
		if err != nil {
			return err
		}
		if len(candidates) == 0 {
			return hive.ErrExplorationNotFound
		}
	}

	var (
		res           hive.RestoreResult
		restored      bool
		invalidTokErr error
		storageErr    error
	)
	for _, cand := range candidates {
		store, sErr := hive.NewStore(cand)
		if sErr != nil {
			return sErr
		}
		r, vErr := store.VerifyAndRestoreCheckpoint(hive.RestoreInput{
			ExplorationID: expID,
			RestoreToken:  tok,
			TargetURL:     *target,
			Project:       *project,
		})
		if vErr == nil {
			res = r
			restored = true
			break
		}
		if errors.Is(vErr, hive.ErrRestoreTokenExpired) {
			return vErr
		}
		if errors.Is(vErr, hive.ErrInvalidRestoreToken) {
			if invalidTokErr == nil {
				invalidTokErr = vErr
			}
			continue
		}
		if !errors.Is(vErr, hive.ErrExplorationNotFound) {
			if storageErr == nil {
				storageErr = vErr
			}
			continue
		}
	}
	if !restored {
		switch {
		case invalidTokErr != nil:
			return invalidTokErr
		case storageErr != nil:
			return storageErr
		default:
			return hive.ErrExplorationNotFound
		}
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	_, _ = fmt.Fprintf(stdout, "Restored:      %s (iteration #%d, project=%s)\n", res.ExplorationID, res.Iteration, res.ProjectSlug)
	_, _ = fmt.Fprintf(stdout, "Warm Context:  %d routes | %d findings | %d pending leads | %d pending chains | %d Kanban tasks\n",
		res.Savings.RestoredRoutes, res.Savings.RestoredFindings, res.Savings.RestoredPendingLeads, res.Savings.RestoredPendingChains, res.Savings.RestoredKanbanTasks)
	_, _ = fmt.Fprintf(stdout, "Saved Rewarm:  ~%d tokens (%.1f%% budget saved) | Expires: %s\n",
		res.Savings.EstimatedSavedRewarmToks, res.Savings.EstimatedSavedBudgetPct, res.Hook.ExpiresUTC)
	return nil
}

func existingProjectDirs(dirs ...string) ([]string, error) {
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		info, err := os.Stat(d)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.IsDir() {
			out = append(out, d)
		}
	}
	return out, nil
}

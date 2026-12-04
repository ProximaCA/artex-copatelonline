package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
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
	priority := fs.String("priority", "P2", "Task priority: P0, P1, P2, or P3")
	role := fs.String("role", "", "Colony role: scout, forager, alchemist, critic, or guard")
	agent := fs.String("agent", "", "Calling agent ID")
	toAgent := fs.String("to", "", "Recipient agent ID (for post or handoff)")
	message := fs.String("message", "", "Relay message, blocker reason, or completion note")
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
	dir := strings.TrimSpace(*projectsDir)
	if dir == "" {
		return errors.New("board requires a non-empty --projects-dir")
	}
	act := strings.ToLower(strings.TrimSpace(*action))
	if act == "status" {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			store, _ := hive.NewStore("")
			board, bErr := store.SwarmBoardStatus(*target, *project)
			if bErr != nil {
				return bErr
			}
			return renderBoardOutput(stdout, hive.BoardResult{Action: "status", ProjectSlug: board.ProjectSlug, Board: board}, *asJSON)
		}
	}
	store, err := hive.NewStore(dir)
	if err != nil {
		return err
	}
	res, err := store.SwarmBoardOp(hive.BoardInput{
		TargetURL:   *target,
		Project:     *project,
		Action:      act,
		TaskID:      *taskID,
		Title:       *title,
		Priority:    *priority,
		Role:        *role,
		AgentID:     *agent,
		ToAgent:     *toAgent,
		Message:     *message,
		Resolution:  *resolution,
		TokensUsed:  *tokens,
		CostUSD:     *cost,
		DurationSec: *duration,
		EVUSD:       *ev,
	})
	if err != nil {
		return err
	}
	return renderBoardOutput(stdout, res, *asJSON)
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
	dir := strings.TrimSpace(*projectsDir)
	if strings.TrimSpace(*operatorName) == "" {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			dir = ""
		}
	}
	store, err := hive.NewStore(dir)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*operatorName) != "" {
		if err := store.RecordAgentActivity(hive.AgentActivityInput{OperatorName: *operatorName}); err != nil {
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

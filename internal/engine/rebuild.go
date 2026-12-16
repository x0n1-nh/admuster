package engine

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/x0n1-nh/admuster/internal/model"
)

// Rebuild plans a saved task again from its definition, keeping only what
// happened to it so far. campaign.json is a plain file, so for an integration it
// does not decide what is run. The second result says, in words, what the saved
// task had instead. def must have a task with the same id.
func Rebuild(t *model.Task, def *model.ToolDef, c *model.Campaign, defaultTimeout int) (*model.Task, []string) {
	fresh := planTask(c, def, *taskDef(def, t.ID), contextOf(def), defaultTimeout)
	var diff []string
	note := func(what, saved, now string) {
		if saved != now {
			diff = append(diff, fmt.Sprintf("%s: the campaign has %s, the approved definition %s", what, orNone(saved), orNone(now)))
		}
	}
	list := func(what string, saved, now []string) {
		if !slices.Equal(saved, now) { // compared as lists: joined, two arguments can look like one
			diff = append(diff, fmt.Sprintf("%s: the campaign has %s, the approved definition %s", what, ShowArgs(saved), ShowArgs(now)))
		}
	}
	note("tool name", t.ToolName, fresh.ToolName)
	note("task name", t.Name, fresh.Name)
	list("arguments", t.Args, fresh.Args)
	if t.Context != fresh.Context {
		saved := t.Context.Label()
		if !t.Context.Valid() {
			saved = fmt.Sprintf("%q, which is none of the known ones", string(t.Context))
		}
		diff = append(diff, fmt.Sprintf("context: the campaign has %s, the approved definition %s", saved, fresh.Context.Label()))
	}
	note("folder", t.WorkingDir, fresh.WorkingDir)
	note("time limit", fmt.Sprintf("%d s", t.TimeoutSecs), fmt.Sprintf("%d s", fresh.TimeoutSecs))
	list("expected files", t.OutputGlobs, fresh.OutputGlobs)
	note("exit code must be 0", fmt.Sprint(t.ExpectExitZero), fmt.Sprint(fresh.ExpectExitZero))
	note("interactive", fmt.Sprint(t.Interactive), fmt.Sprint(fresh.Interactive))
	list("waits for", t.DependsOn, fresh.DependsOn)

	fresh.Enabled, fresh.PlanNote = t.Enabled, t.PlanNote
	fresh.Manual = fresh.Manual || t.Manual
	fresh.DefinitionSHA256 = t.DefinitionSHA256 // the launch check compares it
	fresh.EffectiveContext, fresh.ContextNote = t.EffectiveContext, t.ContextNote
	fresh.Status, fresh.ExitCode, fresh.StartedAt, fresh.FinishedAt = t.Status, t.ExitCode, t.StartedAt, t.FinishedAt
	fresh.Error, fresh.Diagnostic, fresh.OutputFiles = t.Error, t.Diagnostic, t.OutputFiles
	fresh.LogsUncleaned, fresh.UncleanedByThisRun = t.LogsUncleaned, t.UncleanedByThisRun
	return fresh, diff
}

var plainArgRe = regexp.MustCompile(`^[A-Za-z0-9_./:\\={}@,+-]+$`)

// ShowArgs shows where each argument begins and ends: anything but plain
// characters is put in quotes.
func ShowArgs(args []string) string {
	if len(args) == 0 {
		return "(none)"
	}
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = a
		if !plainArgRe.MatchString(a) {
			out[i] = `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
		}
	}
	return strings.Join(out, " ")
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

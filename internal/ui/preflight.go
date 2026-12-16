package ui

import (
	"fmt"
	"strings"

	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/preflight"
)

// newChecker returns a fresh (un-cached) preflight checker, so every screen
// re-probes the host — e.g. after the operator installs RSAT and resumes.
func (a *App) newChecker() *preflight.Checker {
	ck := preflight.New(a.toolManager())
	ck.Check = a.launchCheck()
	return ck
}

// preflightTasks evaluates and prints the readiness of every task that the
// engine would launch under opts. Read-only: nothing is installed or changed.
func (a *App) preflightTasks(c *model.Campaign, opts engine.RunOptions) []preflight.TaskCheck {
	var tasks []*model.Task
	for _, t := range c.Tasks {
		if engine.WillRun(t, a.Catalog.Tool(t.ToolID), opts) {
			tasks = append(tasks, t)
		}
	}
	checks := a.newChecker().Tasks(tasks, a.Catalog.Tool, a.Elevated)
	a.printPreflight(checks)
	return checks
}

func (a *App) printPreflight(checks []preflight.TaskCheck) {
	if a.richPreflight(checks) {
		return
	}
	st := a.p.st()
	fmt.Println(st.Title("\n=== Preflight (read-only readiness check) ==="))
	if len(checks) == 0 {
		fmt.Println("  no tasks to run.")
		return
	}
	fmt.Printf("  %-3s %-16s %-28s %-20s %s\n", "#", "Tool", "Task", "Context", "Readiness")
	fmt.Println("  " + strings.Repeat("-", 90))
	for i, ck := range checks {
		state := paintReady(st, ck.Tool.State, string(ck.Tool.State))
		if !ck.Runnable && strings.HasPrefix(ck.Reason, "CONTEXT") {
			state = st.Attention("BLOCKED (context)")
		}
		fmt.Printf("  %-3d %-16s %-28s %-20s %s\n", i+1, trunc(ck.Task.ToolName, 16),
			trunc(ck.Task.Name, 28), ck.Task.Context.Label(), state)
		if !ck.Runnable {
			fmt.Printf("        why: %s\n", ck.Reason)
			if ck.Tool.Hint != "" && !strings.HasPrefix(ck.Reason, "CONTEXT") {
				fmt.Printf("        fix: %s\n", ck.Tool.Hint)
			}
		} else if ck.Warning != "" {
			fmt.Println(st.Attention(fmt.Sprintf("        warning: %s (the task will be attempted)", ck.Warning)))
		}
	}
	run, blocked := preflight.Counts(checks)
	fmt.Printf("\n  %d task(s) ready to run, %d not runnable.\n", run, blocked)
}

// resumeWithPreflight runs the preflight before a resume / selective rerun and
// lets the operator decide what to do with not-runnable tasks. It returns the
// options to run with, or ok=false if the operator went back.
func (a *App) resumeWithPreflight(c *model.Campaign, opts engine.RunOptions) (engine.RunOptions, bool) {
	checks := a.preflightTasks(c, opts)
	runnable, blocked := preflight.Counts(checks)
	if blocked == 0 {
		return opts, true
	}
	reasons := preflight.BlockedReasons(checks)
	if runnable == 0 {
		fmt.Println(a.p.st().Attention("\n  NO EXECUTABLE TASKS among those selected: fix the prerequisites above first."))
		switch a.p.choice("\nProceed:", []string{
			"Back (nothing is run)",
			"Re-generate the diagnostic report (tasks recorded as BLOCKED, no tool launched)",
		}, 0) {
		case 1:
			opts.Blocked = reasons
			return opts, true
		default:
			return opts, false
		}
	}
	switch a.p.choice("\nProceed:", []string{
		fmt.Sprintf("Run %d ready task(s); record %d not-ready task(s) as BLOCKED", runnable, blocked),
		"Run and ATTEMPT the not-ready tasks anyway",
		"Back",
	}, 0) {
	case 0:
		opts.Blocked = reasons
		return opts, true
	case 1:
		return opts, true
	default:
		return opts, false
	}
}

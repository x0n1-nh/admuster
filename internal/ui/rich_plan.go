package ui

import (
	"fmt"
	"strings"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/preflight"
)

// richPlan is the plan in the rich style: where the results go and how many
// tasks; the table itself comes with the preflight. False when plain.
func (a *App) richPlan(c *model.Campaign) bool {
	t, ok := a.p.themed()
	if !ok {
		return false
	}
	n := 0
	for _, task := range c.Tasks {
		if task.Enabled {
			n++
		}
	}
	fmt.Println(t.Fit("  " + t.KV("Output", shown(c.OutputDir), 8)))
	fmt.Println(t.Fit("  " + t.KV("Domain", shown(c.Domain), 8)))
	fmt.Printf("  %s task(s) planned.\n", t.Bold(fmt.Sprint(n)))
	for _, task := range c.Tasks {
		if task.Enabled && task.PlanNote != "" {
			for _, l := range wrapKeepIndent("  note: "+shown(task.Name)+": "+shown(task.PlanNote), max(t.Width, 20)) {
				fmt.Println(t.Paint(console.ToneInfo, l))
			}
		}
	}
	return true
}

// planColumns gives the widths of Tool, Task, Runs as and Type that fit in
// room: the preferred widths, narrowed (Task first) down to a minimum.
func planColumns(room int) [4]int {
	w := [4]int{16, 28, 20, 11}
	least := [4]int{8, 8, 10, 6}
	for _, i := range []int{1, 2, 0, 3} {
		over := w[0] + w[1] + w[2] + w[3] - room
		if over <= 0 {
			break
		}
		w[i] -= min(over, w[i]-least[i])
	}
	return w
}

func cell(t console.Theme, s string, width int) string {
	return console.Pad(console.Fit(s, width, t.Glyph("ellipsis")), width)
}

// richPreflight is the plan and its readiness as one table. False when plain.
func (a *App) richPreflight(checks []preflight.TaskCheck) bool {
	t, ok := a.p.themed()
	if !ok {
		return false
	}
	W := max(t.Width, 40)
	fmt.Println()
	fmt.Println(t.Rule("Plan and preflight"))
	if len(checks) == 0 {
		fmt.Println(t.Paint(console.ToneInfo, "  no tasks to run."))
		return true
	}
	const readyW = 9
	cols := planColumns(W - 19)
	row := func(n, tool, task, runs, typ, ready string) string {
		return "  " + console.Pad(n, 3) + " " + cell(t, tool, cols[0]) + " " + cell(t, task, cols[1]) + " " +
			cell(t, runs, cols[2]) + " " + typ + " " + ready
	}
	fmt.Println(t.Fit(t.Paint(console.ToneInfo, row("#", "Tool", "Task", "Runs as", cell(t, "Type", cols[3]), "Ready"))))
	fmt.Println("  " + t.Paint(console.ToneFaint, strings.Repeat(t.Glyph("h"), W-2)))
	under := func(tone console.Tone, s string) {
		for _, l := range wrapKeepIndent("      "+s, W) {
			fmt.Println(t.Paint(tone, l))
		}
	}
	cut := false
	for i, ck := range checks {
		task := ck.Task
		typ := t.Paint(console.ToneInfo, cell(t, "auto", cols[3]))
		switch {
		case task.Manual:
			typ = t.Paint(console.ToneFaint, cell(t, "manual", cols[3]))
		case task.Interactive:
			typ = t.Paint(console.ToneRunning, cell(t, "interactive", cols[3]))
		}
		ready := t.Paint(console.ToneGood, t.Glyph("ok")+" ready")
		switch {
		case !ck.Runnable:
			ready = t.Paint(console.ToneAttention, t.Glyph("warn")+" blocked")
		case ck.Tool.State == preflight.NotApplicable:
			ready = t.Paint(console.ToneInfo, t.Glyph("dot")+" n/a")
		}
		fmt.Println(t.Fit(row(fmt.Sprint(i+1), t.Bold(cell(t, shown(task.ToolName), cols[0])), shown(task.Name),
			shown(task.Context.Label()), typ, ready)))
		if !ck.Runnable {
			under(console.ToneAttention, "why: "+shown(ck.Reason))
			if ck.Tool.Hint != "" && !strings.HasPrefix(ck.Reason, "CONTEXT") {
				under(console.ToneAttention, "fix: "+shown(ck.Tool.Hint))
			}
		} else if ck.Warning != "" {
			under(console.ToneAttention, "warning: "+shown(ck.Warning)+" (the task will be attempted)")
		}
		// What will really be started. {{password}} stays a placeholder.
		if !task.Manual && len(task.Args) > 0 {
			args := shown(argsForDisplay(task.Args))
			fitted := console.Fit(args, W-6, t.Glyph("ellipsis"))
			cut = cut || fitted != args
			fmt.Println(t.Paint(console.ToneFaint, "      "+fitted))
		}
	}
	run, blocked := preflight.Counts(checks)
	sep := t.Paint(console.ToneFaint, map[bool]string{true: " · ", false: " - "}[t.Unicode])
	bl := t.Paint(console.ToneFaint, fmt.Sprintf("%d blocked", blocked))
	if blocked > 0 {
		bl = t.Paint(console.ToneAttention, fmt.Sprintf("%d blocked", blocked))
	}
	fmt.Println()
	fmt.Println("  " + t.Paint(console.ToneGood, fmt.Sprintf("%d ready", run)) + sep + bl)
	if cut {
		fmt.Println(t.Paint(console.ToneFaint, t.Fit("  Arguments cut to the window; the dry-run shows them whole.")))
	}
	return true
}

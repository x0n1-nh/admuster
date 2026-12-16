package ui

import (
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/preflight"
)

func planChecks() []preflight.TaskCheck {
	ok := &model.Task{ID: "a", ToolName: "AlphaCheck with a long name", Name: "Collect everything about the domain", Context: model.CtxDomainAdmin,
		Args: []string{"-d", "corp.example", "-p", "{{password}}"}}
	blocked := &model.Task{ID: "b", ToolName: "BravoCollect", Name: "Bravo", Context: model.CtxStandardUser, Interactive: true}
	long := &model.Task{ID: "c", ToolName: "Charlie", Name: "Charlie", Context: model.CtxLocalAdmin, Args: []string{strings.Repeat("x", 300)}}
	return []preflight.TaskCheck{
		{Task: ok, Tool: preflight.Result{State: preflight.Ready}, Runnable: true},
		{Task: blocked, Tool: preflight.Result{State: preflight.MissingTool, Hint: "put bravo.exe in the tools folder, then use Resume to run it again"},
			Reason: "MISSING TOOL: bravo.exe not found in the tool folder, a reason long enough to need a second line on a narrow console"},
		{Task: long, Tool: preflight.Result{State: preflight.Ready}, Runnable: true, Warning: "module not verified"},
	}
}

func richPlan(t *testing.T, width int) string {
	a := testApp(t, "")
	a.p.theme = func() console.Theme { return console.Theme{On: true, Unicode: true, Width: width} }
	return console.StripEscapes(printed(t, func() { a.printPreflight(planChecks()) }))
}

func TestRichPlanTableFits(t *testing.T) {
	for _, w := range []int{60, 100} {
		out := richPlan(t, w)
		lines := strings.Split(out, "\n")
		for _, l := range lines {
			if console.Width(l) > w {
				t.Errorf("width %d: line of %d: %q", w, console.Width(l), l)
			}
		}
		for _, want := range []string{"Plan and preflight", "Runs as", "Ready", "1 blocked", "2 ready"} {
			if !strings.Contains(out, want) {
				t.Errorf("width %d: %q missing:\n%s", w, want, out)
			}
		}
		for i, l := range lines {
			if strings.Contains(l, "Bravo") && strings.Contains(l, " 2 ") {
				if i+1 >= len(lines) || !strings.Contains(lines[i+1], "why: MISSING TOOL") {
					t.Errorf("width %d: the blocked row is not followed by its reason:\n%s", w, out)
				}
			}
		}
		if !strings.Contains(out, "fix: put bravo.exe") || !strings.Contains(out, "warning: module not verified") {
			t.Errorf("width %d: fix or warning missing:\n%s", w, out)
		}
	}
}

func TestRichPlanArgsCut(t *testing.T) {
	out := richPlan(t, 100)
	found := false
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "xxxx") {
			found = strings.HasSuffix(l, "…")
		}
	}
	if !found {
		t.Errorf("the long arguments are not cut with …:\n%s", out)
	}
	if !strings.Contains(out, "-d corp.example -p {{password}}") {
		t.Errorf("short arguments not shown whole")
	}
}

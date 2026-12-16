package ui

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/output"
	"github.com/x0n1-nh/admuster/internal/preflight"
)

// testStyle is the style of scripted prompters: nil, so none, except while a
// test shows the screens as a console with colour would.
var testStyle func() console.Style

var sgr = regexp.MustCompile("\x1b\\[[0-9;]*m")

func withColour(t *testing.T) console.Style {
	t.Helper()
	t.Setenv("NO_COLOR", "")
	st := console.StyleFor(console.Display{Dynamic: true})
	testStyle = func() console.Style { return st }
	t.Cleanup(func() { testStyle = nil })
	return st
}

// The same screens as the references, in colour: with the colour taken away,
// every character must be the same as in the references.
func TestColourChangesNoWord(t *testing.T) {
	withColour(t)
	coloured := 0
	plainText = func(s string) string {
		if sgr.MatchString(s) {
			coloured++
		}
		return sgr.ReplaceAllString(s, "")
	}
	t.Cleanup(func() { plainText = nil })
	screens := map[string]func(*testing.T){
		"campaign": TestReferenceCampaign, "finalisation": TestReferenceFailedFinalisation,
		"tool manager": TestReferenceToolManager, "update check": TestReferenceUpdateCheck, "settings": TestReferenceSettings,
	}
	for name, f := range screens {
		t.Run(name, f)
	}
	if coloured != len(screens) {
		t.Errorf("%d of %d screens had colour", coloured, len(screens))
	}
}

func TestColourByMeaning(t *testing.T) {
	st := withColour(t)
	a := testApp(t, "")
	task := func(id, name string, s model.Status, why string) *model.Task {
		return &model.Task{ID: id, Name: name, ToolName: "Tool", Enabled: true, Status: s, Error: why}
	}
	c := &model.Campaign{Client: "Example Corp", ID: "C-1", Status: model.CampaignCompletedWithErros, Tasks: []*model.Task{
		task("1", "Works", model.StatusCompleted, ""), task("2", "Breaks", model.StatusFailed, "exit 1"),
		task("3", "Waits", model.StatusBlocked, "missing"),
	}}
	out := printed(t, func() { a.printRunSummary(c, output.Layout{}) })
	for _, want := range []string{
		st.Attention("COMPLETED_WITH_ERRORS"), st.Good("completed: 1"), st.Bad("failed: 1"), st.Attention("skipped/blocked: 1"),
		" timeout: 0 ", " cancelled: 0 ", // nothing happened, no colour
		st.Bad("    - Breaks [failed]: exit 1"), st.Attention("    - Waits [blocked]: missing"),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in the summary:\n%q", want, out)
		}
	}

	out = printed(t, func() { a.printTaskStatus(c) })
	if want := st.Bad(fmt.Sprintf("%-10s", model.StatusFailed)) + " 0"; !strings.Contains(out, want) {
		t.Errorf("no %q in:\n%q", want, out)
	}

	out = printed(t, func() {
		a.printPreflight([]preflight.TaskCheck{
			{Task: c.Tasks[0], Runnable: true, Tool: preflight.Result{State: preflight.Ready}},
			{Task: c.Tasks[1], Reason: "MISSING TOOL: x", Tool: preflight.Result{State: preflight.MissingTool}},
		})
	})
	for _, want := range []string{st.Good("READY"), st.Attention("MISSING TOOL")} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in the preflight:\n%q", want, out)
		}
	}
}

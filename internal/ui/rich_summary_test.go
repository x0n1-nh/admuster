package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/output"
)

func on(a *App, width int) {
	a.p.theme = func() console.Theme { return console.Theme{On: true, Unicode: true, Width: width} }
}

func summaryCampaign(t *testing.T, cause string) *model.Campaign {
	dir := t.TempDir()
	work := filepath.Join(dir, "tools", "alpha", "t1")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "t1.stderr.log"), []byte("denied"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &model.Campaign{Client: "Example Corp", ID: "S-1", OutputDir: dir, Status: model.CampaignCompletedWithErros, Tasks: []*model.Task{
		{ID: "t1", ToolName: "AlphaCheck", Name: "Health check", Enabled: true, Status: model.StatusFailed, ExitCode: 1,
			Error: "non-zero exit code 1", Diagnostic: cause, WorkingDir: work},
		{ID: "t2", ToolName: "BravoCollect", Name: "Collection", Enabled: true, Status: model.StatusBlocked, Error: "MISSING TOOL: bravo.exe"},
		{ID: "t3", ToolName: "Charlie", Name: "Scan", Enabled: true, Status: model.StatusCompleted},
	}}
}

func TestRichSummaryNeedsALook(t *testing.T) {
	a := testApp(t, "")
	on(a, 100)
	c := summaryCampaign(t, "access denied")
	seen := console.StripEscapes(printed(t, func() { a.printRunSummary(c, output.NewLayout(c.OutputDir)) }))
	for _, want := range []string{"COMPLETED WITH ERRORS", "Example Corp / S-1", "Needs a look", "Health check", "non-zero exit code 1",
		"access denied", "tools/alpha/t1/t1.stderr.log", "Collection", "MISSING TOOL: bravo.exe", "Files", "summary.md", "Next", "Resume"} {
		if !strings.Contains(seen, want) {
			t.Errorf("%q missing:\n%s", want, seen)
		}
	}
	if strings.Contains(seen, filepath.Join(c.OutputDir, "summary.md")) {
		t.Errorf("summary.md not relative to the campaign folder:\n%s", seen)
	}
	for _, l := range strings.Split(seen, "\n") {
		if console.Width(l) > 100 {
			t.Errorf("wider than 100: %q", l)
		}
	}
}

func TestRichSummaryHostileCause(t *testing.T) {
	a := testApp(t, "")
	on(a, 100)
	c := summaryCampaign(t, "evil\x1b]0;x\x07\nsecond line")
	out := printed(t, func() { a.printRunSummary(c, output.NewLayout(c.OutputDir)) })
	if strings.Contains(out, "\x1b]0") || strings.Contains(out, "\x07") {
		t.Errorf("hostile cause printed raw: %q", out)
	}
	if !strings.Contains(console.StripEscapes(out), "evil?]0;x??second line") {
		t.Errorf("the cause is not on one line, cleaned:\n%s", console.StripEscapes(out))
	}
}

// The colours are for the screen: no file a run writes carries them.
func TestNoEscapeInFiles(t *testing.T) {
	silence(t)
	a, c := overriddenApp(t, "\n")
	on(a, 100)
	if err := a.runCampaign(c, engine.RunOptions{Blocked: map[string]string{"t1": "test"}}); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"summary.md", "campaign.json", "logs/execution.jsonl", "manual-checklist.md"} {
		got := read(t, filepath.Join(c.OutputDir, filepath.FromSlash(file)))
		if strings.Contains(got, "\x1b") || strings.Contains(got, `\u001b`) {
			t.Errorf("%s carries an escape sequence", file)
		}
	}
}

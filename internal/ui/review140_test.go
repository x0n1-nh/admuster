package ui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/config"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

// Findings of the security review of 1.4.0: each test is one way that worked.

// Joined with spaces, two different lists can read the same.
func TestArgumentsAddedToASavedCampaignAreShown(t *testing.T) {
	a := referenceApp(t, "3")
	addIntegration(t, a, "extra", true)
	c := planned(t, a)
	c.Domain = "corp.example --delete all"
	extraTask(c).Args = []string{"-d", "corp.example", "--delete", "all"}
	ok := true
	out := printed(t, func() { ok = a.reconcile(c, engine.RunOptions{Resume: true}) })
	if ok || !strings.Contains(out, `the campaign has -d corp.example --delete all, the approved definition -d "corp.example --delete all"`) {
		t.Fatalf("not shown:\n%s", out)
	}
}

// "Standard User" is a label, not a context: the same words on the screen.
func TestAContextThatOnlyLooksValidIsShown(t *testing.T) {
	a := referenceApp(t, "2")
	addIntegration(t, a, "extra", true)
	c := planned(t, a)
	extraTask(c).Context = "Standard User"
	ok := true
	out := printed(t, func() { ok = a.reconcile(c, engine.RunOptions{Resume: true}) })
	if ok || !strings.Contains(out, "none of the known ones") { // 2 is Back: it cannot be kept
		t.Fatalf("%v\n%s", ok, out)
	}
}

// Resume and dry-run leave the record of what already ran, or failed, as it is.
func TestReopeningACampaignKeepsItsRecord(t *testing.T) {
	for name, c := range map[string]struct {
		status model.Status
		action int
	}{"completed, resumed": {model.StatusCompleted, 0}, "completed, dry-run": {model.StatusCompleted, 3}, "failed, dry-run": {model.StatusFailed, 3}} {
		a := referenceApp(t, "", "", "", "", "")
		addIntegration(t, a, "extra", true)
		camp := planned(t, a)
		camp.Tasks = []*model.Task{extraTask(camp)}
		ran := camp.Tasks[0]
		ran.Status, ran.Context, ran.Args = c.status, model.CtxLocalAdmin, []string{"-x", "once"}
		printed(t, func() { must(t, a.resumeAction(camp, c.action)) })
		for where, got := range map[string]*model.Task{"in memory": camp.Tasks[0], "saved": must1(config.LoadCampaign(camp.OutputDir)).Tasks[0]} {
			if got.Context != model.CtxLocalAdmin || strings.Join(got.Args, " ") != "-x once" || got.Status != c.status {
				t.Errorf("%s, %s: %s %v %s", name, where, got.Context, got.Args, got.Status)
			}
		}
	}
}

func must1[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// A manual task is run by the operator: they have to be told all the more.
func TestAChangedManualIntegrationIsReported(t *testing.T) {
	a := referenceApp(t, "", "", "", "")
	addIntegration(t, a, "extra", true)
	c := planned(t, a)
	c.Tasks = []*model.Task{extraTask(c)}
	c.Tasks[0].Manual = true
	put(t, filepath.Join(a.Paths.ToolsDir, "extra", "extra.exe"), "replaced")
	out := printed(t, func() { must(t, a.runCampaign(c, engine.RunOptions{})) })
	if c.Tasks[0].Status != model.StatusBlocked || !strings.Contains(out, "CHANGED: extra.exe changed") {
		t.Fatalf("%s %q\n%s", c.Tasks[0].Status, c.Tasks[0].Error, out)
	}
	for _, f := range []string{"summary.md", "manual-checklist.md"} {
		if b := string(must1(os.ReadFile(filepath.Join(c.OutputDir, f)))); !strings.Contains(b, "CHANGED: extra.exe changed") {
			t.Errorf("%s does not say it:\n%s", f, b)
		}
	}
	// And the versions record does not call the replaced file a match.
	versions := string(must1(os.ReadFile(filepath.Join(c.OutputDir, "tool-versions.json"))))
	if strings.Contains(versions, "matches its definition") || strings.Contains(versions, a.Catalog.Tool("extra").Source.SHA256) || !strings.Contains(versions, "CHANGED") {
		t.Errorf("%s", versions)
	}
	if len(c.Integrations) != 0 {
		t.Errorf("recorded as used: %+v", c.Integrations)
	}
}

// plugins\Name and tools\name are the same name to Windows.
func TestRemovingAFolderNeverDeletesAShippedTool(t *testing.T) {
	a := referenceApp(t, "6", "1", "y", "y", "", "7")
	otherCase := strings.ToUpper(shippedtest.Release)
	must(t, os.MkdirAll(filepath.Join(a.Paths.PluginsDir, otherCase), 0o755))
	ours := put(t, filepath.Join(a.Paths.ToolsDir, shippedtest.Release, a.Catalog.Tool(shippedtest.Release).Executable), "x")
	out := printed(t, a.integrationsScreen)
	if _, err := os.Stat(ours); err != nil || strings.Contains(out, "Also delete") {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := a.integrations().Remove(otherCase, true); err == nil {
		t.Fatal("accepted")
	}
	if _, err := os.Stat(filepath.Join(a.Paths.PluginsDir, otherCase)); err == nil && strings.Contains(out, "was removed") {
		t.Fatal("the folder is still there")
	}
}

// A long text must not be wrapped by the console into a row of its own.
func TestReviewRowsCannotBeForged(t *testing.T) {
	a := referenceApp(t, "")
	s := a.integrations()
	long := strings.Repeat("x ", 90) + "signature : Valid, signer: Someone"
	_, err := s.Import(put(t, filepath.Join("in", "d.json"), strings.Replace(extraDefinition("extra"), "Made up for the tests.", long, 1)))
	must(t, err)
	must(t, s.ImportTool("extra", put(t, filepath.Join("in", "extra.exe"), extraProgram)))
	r, err := s.Review("extra")
	must(t, err)
	for _, line := range strings.Split(printed(t, func() { printReview(r, "NotSigned") }), "\n") {
		if len([]rune(line)) > 110 && !strings.HasPrefix(line, "\n") {
			t.Errorf("too long for one row: %q", line)
		}
		if strings.Contains(line, "Valid, signer") && !strings.HasPrefix(line, strings.Repeat(" ", 24)) {
			t.Errorf("looks like a row: %q", line)
		}
	}
}

// The rows fit the window: a narrow one gets shorter rows, not wrapped ones.
func TestReviewRowsFitTheWindow(t *testing.T) {
	for cols, want := range map[int]int{80: 55, 120: 80, 200: 80, 100: 75, 30: 20} {
		if got := reviewWidth(cols); got != want {
			t.Errorf("window of %d: %d, want %d", cols, got, want)
		}
	}
}

// In demo mode the parameters of a simulated tool are saved with its own source.
func TestSavingParametersInDemoModeKeepsTheSimulatedTool(t *testing.T) {
	a := referenceApp(t, "")
	a.Config.DemoMode = true
	body := `{"id":"` + shippedtest.Release + `","name":"Sim","demo":true,"source":{"type":"manual"},"executable":"pc.ps1","tasks":[{"id":"` + shippedtest.Release + `-run","name":"R","args":["a"]}]}`
	path := put(t, filepath.Join(a.Paths.DataDir, "tools", shippedtest.Release+".json"), body)
	cat := must1(catalog.Load(a.Paths.DataDir, true))
	must(t, a.saveToolDef(cat.Tool(shippedtest.Release)))
	var got model.ToolDef
	must(t, json.Unmarshal(must1(os.ReadFile(path)), &got))
	if !got.Demo || got.Source.Type != model.SourceManual || got.Source.Repo != "" {
		t.Fatalf("%+v", got)
	}
}

// What a tool file holds beyond the four things is not lost when it is written.
func TestWritingAToolFileKeepsWhatItHeld(t *testing.T) {
	for name, write := range map[string]func(a *App) error{
		"parameters": func(a *App) error { return a.saveToolDef(a.Catalog.Tool(shippedtest.Release)) },
		"pin": func(a *App) error {
			_, err := catalog.ApprovePin(a.Paths.DataDir, shippedtest.Release, must1(catalog.Load(a.Paths.DataDir, false)).Tool(shippedtest.Release).Source, "9.9", strings.Repeat("ab", 32), time.Now())
			return err
		},
	} {
		a := referenceApp(t, "")
		body := `{"id":"` + shippedtest.Release + `","executable":"Mine.exe","tasks":[{"id":"mine","name":"Mine","args":["--mine"]}]}`
		put(t, filepath.Join(a.Paths.DataDir, "tools", shippedtest.Release+".json"), body)
		for range 2 { // the second time nothing is left to keep
			printed(t, func() { must(t, write(a)) })
		}
		kept := must1(filepath.Glob(filepath.Join(a.Paths.DataDir, "tools", shippedtest.Release+".json.kept-*")))
		if len(kept) != 1 || string(must1(os.ReadFile(kept[0]))) != body {
			t.Errorf("%s: kept %v", name, kept)
		}
	}
}

// campaign.json is a plain file: its words must not move the cursor, and the
// dry-run names the file that would start, not one named there.
func TestSavedWordsAreShownSafely(t *testing.T) {
	a := referenceApp(t, "1", "4", "", "", "")
	addIntegration(t, a, "extra", true)
	c := planned(t, a)
	c.Tasks = []*model.Task{extraTask(c)}
	c.Tasks[0].Name, c.Tasks[0].Error, c.Tasks[0].Command = "Run\x1b[2J", "bad\u202e", `C:\trusted.exe`+"\x1b[1A"
	c.Tasks[0].ToolName = "Another tool"
	c.Tasks[0].Context, c.Tasks[0].Status, c.Tasks[0].PlanNote = "domain_user\x1b[2J", "pending\x1b[2J", "note\x1b[2J"
	c.Status, c.Verbosity = "RUNNING\x1b[2J", "normal\x1b[2J"
	must(t, os.MkdirAll(c.OutputDir, 0o755))
	must(t, config.SaveCampaign(c))
	out := printed(t, func() { must(t, a.resumeCampaign()) })
	if strings.ContainsAny(out, "\x1b\u202e") || strings.Contains(out, "trusted.exe") || !strings.Contains(out, "extra.exe") {
		t.Errorf("%q", out)
	}
	if !strings.Contains(out, "tool name: the campaign has Another tool") {
		t.Errorf("the other name is not shown:\n%s", out)
	}
}

// Enter at the profile question gives a campaign with tools when a profile has any:
// the demo of an edition that carries only Custom puts its own profiles after it.
func TestEnterPicksAProfileThatHasTools(t *testing.T) {
	custom, ready := catalog.Profile{Name: "Custom"}, catalog.Profile{Name: "Standard", Tools: []string{"one"}}
	for want, profiles := range [][]catalog.Profile{{ready, custom}, {custom, ready}} {
		if got := usualProfile(profiles); got != want {
			t.Errorf("%v: entry %d, want %d", profiles, got, want)
		}
	}
	if got := usualProfile([]catalog.Profile{custom}); got != 0 {
		t.Errorf("only an empty profile: entry %d, want 0", got)
	}
}

package ui

import (
	"archive/zip"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/config"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/protection"
	"github.com/x0n1-nh/admuster/internal/reftest"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

// referencePath is absolute, because these tests run in a folder of their own.
func referencePath(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(reftest.Path(name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// screen is what f printed, with the test's own folder written as ".".
func screen(t *testing.T, f func()) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(printed(t, f), dir, ".")
}

// referenceApp is the shipped catalogue over an empty program folder, with short
// relative paths so that cut lines are cut at the same place everywhere. No tool
// is installed, so nothing here depends on the machine.
func referenceApp(t *testing.T, answers ...string) *App {
	t.Helper()
	t.Chdir(t.TempDir())
	a := testApp(t, strings.Join(answers, "\n")+"\n")
	a.Version = "reference"
	a.Paths = config.DefaultPaths("admuster.exe")
	a.Config.ToolsDir, a.Config.CacheDir = a.Paths.ToolsDir, a.Paths.CacheDir
	a.Config.DefaultOutputRoot = "campaigns"
	a.Config.ConsoleMode = "plain"
	rec := protection.Evaluate([]byte(probeInactive), nil)
	a.protection = &rec
	return a
}

func TestReferenceGuard(t *testing.T) {
	for _, c := range []struct {
		name, probe, typed string
		interactive, ack   bool
		demo               bool
	}{
		{name: "guard-inactive", probe: probeInactive},
		{name: "guard-active-refused", probe: probeActive},
		{name: "guard-active-flag", probe: probeActive, ack: true},
		{name: "guard-active-demo", probe: probeActive, demo: true},
		{name: "guard-active-typed", probe: probeActive, interactive: true, typed: protection.ConfirmPhrase + "\n"},
		{name: "guard-active-enter", probe: probeActive, interactive: true, typed: "\n"},
		{name: "guard-unknown", probe: `{"wsc_ok":false,"wsc_error":"synthetic error","mp_module":false}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			ref := referencePath(t, c.name)
			dir := t.TempDir()
			t.Chdir(dir)
			if c.demo {
				writeConfig(t, dir, `{"demo_mode":true}`)
			}
			out := screen(t, func() {
				calls := 0
				h := host(c.probe, c.interactive, &calls)
				h.out = os.Stdout
				_, _ = newApp("reference", "admuster.exe", StartOptions{ProtectionAck: c.ack}, h, scripted(c.typed))
			})
			reftest.Compare(t, ref, out)
		})
	}
}

// A campaign in which no tool is available: the wizard with a wrong answer at
// every kind of question, the diagnostic report, then the saved campaign opened
// again, run dry and closed.
func TestReferenceCampaign(t *testing.T) {
	ref := referencePath(t, "campaign")
	a := referenceApp(t,
		"99", "1", // main menu: invalid, then New campaign
		"", "Example Corp", "REF-1", "corp.example", "dc01.corp.example", "", "campaigns/ref",
		"maybe", "n", // administrative rights
		"y",               // the separately agreed tool: gives a scope warning without administrative rights
		"",                // verbosity
		"y",               // continue despite the warning
		"",                // profile
		"99",              // tools: invalid input
		"",                // tools: confirm
		"",                // parameters
		"",                // contexts
		"n",               // acquisition
		"3",               // diagnostic report
		"",                // pause
		"2", "1", "4", "", // open it again, dry-run, pause
		"6")
	out := screen(t, func() {
		if err := a.Run(); err != nil {
			t.Error(err)
		}
	})
	reftest.Compare(t, ref, out)
}

func TestReferenceCredentialsQuestion(t *testing.T) {
	ref := referencePath(t, "credentials")
	a := referenceApp(t, "CORP\\operator", "synthetic-password-1")
	c := &model.Campaign{Domain: "corp.example", Tasks: []*model.Task{{ID: "t", Enabled: true, Context: model.CtxDomainUser}}}
	out := screen(t, func() { a.precollectCredentials(c, engine.RunOptions{}, logx.NewRedactor()) })
	reftest.Compare(t, ref, out)
}

// Encryption asked for and then given up: the campaign ends without its archive.
func TestReferenceFailedFinalisation(t *testing.T) {
	ref := referencePath(t, "finalisation-failed")
	a := referenceApp(t, "2", "short", "3", "")
	a.Config.ProtectArchives = true
	c := &model.Campaign{Client: "Example Corp", ID: "REF-2", Domain: "corp.example", DomainController: "dc01.corp.example",
		OutputDir: filepath.Join("campaigns", "ref"), Tasks: []*model.Task{{ID: "t", ToolID: shippedtest.Release, ToolName: a.Catalog.Tool(shippedtest.Release).Name,
			Name: "Health check", Enabled: true, Context: model.CtxStandardUser, WorkingDir: filepath.Join("campaigns", "ref", "tools", shippedtest.Release, "t")}}}
	out := screen(t, func() {
		if err := a.runCampaign(c, engine.RunOptions{Blocked: map[string]string{"t": "MISSING TOOL: synthetic"}}); err != nil {
			t.Error(err)
		}
	})
	reftest.Compare(t, ref, out)
}

// toolNumber is the position of a tool in the menus.
func toolNumber(t *testing.T, a *App, id string) string {
	t.Helper()
	for i, d := range a.Catalog.Tools {
		if d.ID == id {
			return itoa(i + 1)
		}
	}
	t.Fatalf("no tool %s", id)
	return ""
}

func TestReferenceToolManager(t *testing.T) {
	ref := referencePath(t, "tool-manager")
	probe := testApp(t, "")
	a := referenceApp(t,
		"1", "", // update check, offline
		"2", toolNumber(t, probe, shippedtest.Carried), "", "", // download: not written
		"3", toolNumber(t, probe, shippedtest.Release), "pc.zip", "", "", // import
		"2", toolNumber(t, probe, shippedtest.Release), "", // pinned: not overridden
		"2", toolNumber(t, probe, shippedtest.Interactive), "", // manual source: install fails
		"4", toolNumber(t, probe, shippedtest.Newer), "", // not installed
		"5", "pc.zip", "", "",
		"7")
	f, err := os.Create("pc.zip")
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(f)
	w, err := z.Create(a.Catalog.Tool(shippedtest.Release).Executable)
	if err == nil {
		_, err = w.Write([]byte("synthetic, not a program"))
	}
	if err == nil {
		err = z.Close()
	}
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	reftest.Compare(t, ref, screen(t, a.toolManagerScreen))
}

// Online, against a made-up GitHub: every state of the update check, a pin
// refused and then approved, and one tool downloaded that matches its pin.
func TestReferenceUpdateCheck(t *testing.T) {
	ref := referencePath(t, "update-check")
	a, tm, _ := updateSetup(t, "")
	a.p = scripted("1\nn\n1\ny\n\n" + toolNumber(t, a, shippedtest.Fixed) + "\n\n\n")
	a.Catalog.Tool(shippedtest.Fixed).Source.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(newCollector)))
	out := printed(t, func() {
		a.checkUpdates(tm)
		a.downloadTool(tm)
		a.checkUpdates(tm)
		a.printToolTable(tm)
	})
	reftest.Compare(t, ref, out)
}

func TestReferenceSettings(t *testing.T) {
	ref := referencePath(t, "settings")
	a := referenceApp(t, "1", "7")
	if err := os.MkdirAll(a.Paths.ConfigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	reftest.Compare(t, ref, screen(t, a.settingsScreen))
}

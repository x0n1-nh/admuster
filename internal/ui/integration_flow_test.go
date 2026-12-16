package ui

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

const extraProgram = "synthetic, not a program"

// extraDefinition is an integration that needs nothing from the machine.
func extraDefinition(id string) string {
	return fmt.Sprintf(`{
  "schema": 1, "id": %[1]q, "name": "Extra %[1]s", "version": "1.2", "description": "Made up for the tests.",
  "category": "inventory", "effects": "read-only",
  "provenance": { "author": "Tests", "origin": "https://example.org/extra", "license": "MIT" },
  "platforms": ["windows/amd64"],
  "artifact": { "file": "extra.exe", "version": "3.4", "sha256": "%[2]x", "archive": false },
  "run": { "executable": "extra.exe", "interpreter": "none", "context": "standard_user" },
  "tasks": [{ "id": "%[1]s-run", "name": "Run extra", "args": ["-d", "{{domain}}"], "timeout_seconds": 60,
    "expect_exit_zero": true, "outputs": [{ "glob": "extra.csv", "format": "csv", "required": true }] }]
}`, id, sha256.Sum256([]byte(extraProgram)))
}

func put(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// addIntegration imports one, with its file, and approves it when asked.
func addIntegration(t *testing.T, a *App, id string, approve bool) {
	t.Helper()
	s := a.integrations()
	if _, err := s.Import(put(t, filepath.Join("in", id+".json"), extraDefinition(id))); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportTool(id, put(t, filepath.Join("in", "extra.exe"), extraProgram)); err != nil {
		t.Fatal(err)
	}
	if approve {
		r, err := s.Review(id)
		if err == nil {
			err = s.Approve(r, id, time.Now())
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	a.refreshIntegrations()
}

func TestIntegrationsComeLastAndAreNeverPreselected(t *testing.T) {
	a := referenceApp(t, "")
	before := len(a.Catalog.Tools)
	addIntegration(t, a, "aaa-first", true) // would sort before every shipped tool
	addIntegration(t, a, "not-yet", false)
	var ids []string
	out := printed(t, func() {
		ids, _ = a.selectTools(catalog.Profile{Name: "Mine", Tools: []string{shippedtest.Release, "aaa-first", "not-yet"}})
	})
	if strings.Join(ids, ",") != shippedtest.Release {
		t.Errorf("selected %v", ids)
	}
	if want := fmt.Sprintf("  %d) [ ] Extra aaa-first", before+1); !strings.Contains(out, want) || !strings.Contains(out, "[inventory] (integration)") {
		t.Errorf("not listed last as an integration:\n%s", out)
	}
	if strings.Contains(out, "Extra not-yet") || !strings.Contains(out, "1 integration(s) not listed: not-yet NOT APPROVED") {
		t.Errorf("the one that is not approved:\n%s", out)
	}
}

// Download, import, pin, update check and acquisition do not compare a file with
// the approved definition.
func TestOlderMenusDoNotOfferIntegrations(t *testing.T) {
	a := referenceApp(t, "")
	addIntegration(t, a, "extra", true)
	if err := os.RemoveAll(filepath.Join(a.Paths.ToolsDir, "extra")); err != nil {
		t.Fatal(err)
	}
	out := printed(t, func() {
		for _, f := range []func(){
			func() { a.p = scripted("\n\n\n"); a.pickTool("Pick:") },
			func() { a.Config.OfflineMode = true; a.ensureToolsReady(t.Context(), []string{"extra"}, true) },
		} {
			f()
		}
	})
	if strings.Contains(out, "Extra extra") || strings.Contains(out, "Tool acquisition") {
		t.Fatalf("offered:\n%s", out)
	}
	_, tm, _ := updateSetup(t, "")
	a.Config.OfflineMode = false
	a.p = scripted("\n\n\n")
	if out := printed(t, func() { a.checkUpdates(tm) }); strings.Contains(out, "Extra extra") || !strings.Contains(out, a.Catalog.Tool(shippedtest.Release).Name) {
		t.Fatalf("the update check names it:\n%s", out)
	}
}

// planned is a saved campaign with one shipped tool and the integration.
func planned(t *testing.T, a *App) *model.Campaign {
	t.Helper()
	c := &model.Campaign{Client: "Example", ID: "INT", Domain: "corp.example", DomainController: "dc.corp.example",
		OutputDir: filepath.Join("campaigns", "int"), HasAdmin: true}
	tasks, err := engine.BuildPlan(engine.PlanInput{Campaign: c, Catalog: a.Catalog, SelectedTools: []string{shippedtest.Release, "extra"}, DefaultTimeout: 60})
	if err != nil {
		t.Fatal(err)
	}
	c.Tasks = tasks
	return c
}

func extraTask(c *model.Campaign) *model.Task {
	for _, t := range c.Tasks {
		if t.ToolID == "extra" {
			return t
		}
	}
	return nil
}

// A saved campaign may name an integration that is gone, switched off or not the
// same any more. Its task is blocked with the reason; the rest of the campaign
// goes on and is finalised.
func TestSavedCampaignWithAnUnusableIntegration(t *testing.T) {
	for name, c := range map[string]struct {
		change func(t *testing.T, a *App)
		want   string
	}{
		"removed":    {func(t *testing.T, a *App) { must(t, a.integrations().Remove("extra", false)) }, "NOT APPROVED: there is no integration"},
		"disabled":   {func(t *testing.T, a *App) { must(t, a.integrations().SetEnabled("extra", false)) }, "DISABLED: disabled by the operator"},
		"file added": {func(t *testing.T, a *App) { put(t, filepath.Join("tools", "extra", "evil.dll"), "x") }, "CHANGED: new file: evil.dll"},
		"other version": {func(t *testing.T, a *App) {
			put(t, filepath.Join("plugins", "extra", "integration.json"), extraDefinition("extra")+"\n")
		}, "CHANGED: the definition changed"},
	} {
		t.Run(name, func(t *testing.T) {
			a := referenceApp(t, "1", "", "", "", "")
			addIntegration(t, a, "extra", true)
			camp := planned(t, a)
			c.change(t, a)
			a.refreshIntegrations()
			out := printed(t, func() { must(t, a.resumeAction(camp, 0)) }) // none can run: "2" is the diagnostic report
			if !strings.Contains(out, c.want) {
				t.Fatalf("the preflight does not say %q:\n%s", c.want, out)
			}
			// The same with "Re-generate the diagnostic report".
			a.p = scripted("2\n\n\n\n")
			out = printed(t, func() { must(t, a.resumeAction(camp, 0)) })
			task := extraTask(camp)
			if task.Status != model.StatusBlocked || !strings.Contains(task.Error, c.want) {
				t.Fatalf("status=%s error=%q\n%s", task.Status, task.Error, out)
			}
			if !strings.Contains(out, "=== Campaign finished ===") || strings.Contains(out, "FINALIZATION FAILED") {
				t.Fatalf("not finalised:\n%s", out)
			}
		})
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestEditedCampaignIsShownAndDecided(t *testing.T) {
	setup := func(answer string) (*App, *model.Campaign) {
		a := referenceApp(t, answer)
		addIntegration(t, a, "extra", true)
		c := planned(t, a)
		task := extraTask(c)
		task.Args, task.Context, task.WorkingDir = []string{"--delete", "all"}, model.CtxDomainAdmin, "elsewhere"
		return a, c
	}
	var ok bool
	a, c := setup("") // Enter
	out := printed(t, func() { ok = a.reconcile(c, engine.RunOptions{Resume: true}) })
	if task := extraTask(c); !ok || strings.Join(task.Args, " ") != "-d corp.example" || task.Context != model.CtxStandardUser || task.WorkingDir == "elsewhere" {
		t.Fatalf("Enter does not take the approved definition: %+v", task)
	}
	for _, want := range []string{"--delete all", "Domain Administrator", "elsewhere"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is not shown:\n%s", want, out)
		}
	}
	a, c = setup("2")
	printed(t, func() { ok = a.reconcile(c, engine.RunOptions{Resume: true}) })
	if task := extraTask(c); !ok || task.Args[0] != "--delete" || task.Context != model.CtxDomainAdmin || task.WorkingDir == "elsewhere" {
		t.Fatalf("keeping the campaign's values: %+v", task)
	}
	a, c = setup("3")
	if printed(t, func() { ok = a.reconcile(c, engine.RunOptions{Resume: true}) }); ok {
		t.Fatal("Back goes on")
	}
	// A password cannot be kept, so there is nothing to choose but the definition.
	a, c = setup("2")
	extraTask(c).Args = []string{"-p", "{{password}}"}
	if printed(t, func() { ok = a.reconcile(c, engine.RunOptions{Resume: true}) }); ok {
		t.Fatal("with a password in the arguments the second choice must be Back")
	}
	// Untouched: no question.
	a, c = setup("")
	c = planned(t, a)
	if out := printed(t, func() { ok = a.reconcile(c, engine.RunOptions{Resume: true}) }); !ok || out != "" {
		t.Fatalf("asked about an untouched campaign: %q", out)
	}
}

// What is edited for an integration holds for one campaign.
func TestParametersOfAnIntegrationAreForOneCampaign(t *testing.T) {
	a := referenceApp(t, "y", "-p secret", "-x {{password}}", "-x {{domain}}")
	addIntegration(t, a, "extra", true)
	var args map[string][]string
	out := printed(t, func() { args = a.configureParameters([]string{"extra"}) })
	if got := strings.Join(args["extra-run"], " "); got != "-x {{domain}}" || strings.Count(out, "invalid:") != 2 {
		t.Fatalf("args=%q\n%s", got, out)
	}
	if def := a.Catalog.Tool("extra"); def.Tasks[0].Args[0] != "-d" {
		t.Fatal("the definition in use changed")
	}
	if strings.Contains(out, "on-disk default") {
		t.Fatal("it offers to save them as the default")
	}
	if _, err := os.Stat(filepath.Join("data", "tools", "extra.json")); err == nil {
		t.Fatal("it wrote a tool file")
	}
}

func TestDemoModeHasNoIntegrations(t *testing.T) {
	a := referenceApp(t, "")
	addIntegration(t, a, "extra", true)
	a.Config.DemoMode = true
	a.refreshIntegrations()
	if a.Catalog.Tool("extra") != nil || a.integrations() != nil || a.launchCheck() != nil {
		t.Fatal("demo mode sees the integrations")
	}
}

// evidence returns the three files of the delivered record that name integrations.
func evidence(t *testing.T, c *model.Campaign) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, name := range []string{"campaign.json", "tool-versions.json", "summary.md"} {
		b, err := os.ReadFile(filepath.Join(c.OutputDir, name))
		must(t, err)
		out[name] = string(b)
	}
	return out
}

func TestEvidenceOfAnIntegration(t *testing.T) {
	a := referenceApp(t, "", "", "", "")
	addIntegration(t, a, "extra", true)
	ref := *a.Catalog.Tool("extra").Integration
	if ref.ApprovedAt == "" || len(ref.ToolSHA256) != 64 {
		t.Fatalf("%+v", ref)
	}
	c := planned(t, a)
	extraTask(c).Manual = true // nothing is started; the approval is checked all the same
	printed(t, func() { must(t, a.runCampaign(c, engine.RunOptions{Only: []string{"extra-run"}})) })
	for name, text := range evidence(t, c) {
		for _, want := range []string{ref.Origin, ref.Version, ref.DefinitionSHA256, ref.ToolSHA256, ref.ApprovedAt} {
			if want == "" || !strings.Contains(text, want) {
				t.Errorf("%s does not carry %q", name, want)
			}
		}
	}
	if s := evidence(t, c)["summary.md"]; !strings.Contains(s, ": not started by the program") {
		t.Errorf("%s", s)
	}
	// Finalised again after the integration is gone: the record stays.
	must(t, a.integrations().Remove("extra", true))
	a.refreshIntegrations()
	a.p = scripted("\n\n\n\n")
	printed(t, func() { must(t, a.runCampaign(c, engine.RunOptions{Resume: true, Only: []string{"none"}})) })
	if s := evidence(t, c)["summary.md"]; !strings.Contains(s, ref.DefinitionSHA256) {
		t.Error("the record was lost")
	}
}

func TestEvidenceWithoutIntegrationsIsUnchanged(t *testing.T) {
	a := referenceApp(t, "", "", "", "")
	addIntegration(t, a, "extra", true) // approved, not used
	c := planned(t, a)
	c.Tasks = c.Tasks[:1]
	printed(t, func() { must(t, a.runCampaign(c, engine.RunOptions{Only: []string{"none"}})) })
	for name, text := range evidence(t, c) {
		if strings.Contains(strings.ToLower(text), "integration") || strings.Contains(text, "definition_sha256") {
			t.Errorf("%s names integrations:\n%s", name, text)
		}
	}
}

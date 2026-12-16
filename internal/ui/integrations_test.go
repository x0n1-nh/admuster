package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/integration"
)

// The whole life of an integration, as the operator types it.
func TestWholeLifeThroughTheScreens(t *testing.T) {
	a := referenceApp(t, "")
	def := put(t, filepath.Join("in", "extra.json"), extraDefinition("extra"))
	file := put(t, filepath.Join("in", "extra (1).exe"), extraProgram)
	must(t, os.Mkdir("out", 0o755))
	state := func() string {
		t.Helper()
		l := a.integrations().List()
		if len(l) != 1 {
			t.Fatalf("%d integrations", len(l))
		}
		return string(l[0].State)
	}
	do := func(want, state1 string, answers ...string) string {
		t.Helper()
		// Opened from the Tool Manager, as entry 6; then Back twice.
		a.p = scripted("6\n" + strings.Join(answers, "\n") + "\n\n7\n7\n")
		out := printed(t, a.toolManagerScreen)
		if !strings.Contains(out, want) {
			t.Fatalf("%q is not said:\n%s", want, out[strings.Index(out, "=== Integrations"):])
		}
		if state1 != "" && state() != state1 {
			t.Fatalf("after %v it is %s, want %s\n%s", answers, state(), state1, out[strings.Index(out, "=== Integrations"):])
		}
		return out
	}
	do("Imported extra. It is NOT APPROVED", "NOT APPROVED", "1", `"`+def+`"`)
	do("import the tool's file first", "NOT APPROVED", "3", "1")
	do("The file is the one its definition names", "NOT APPROVED", "2", "1", file)
	do("Not approved. Nothing changed.", "NOT APPROVED", "3", "1", "")
	do("Not approved. Nothing changed.", "NOT APPROVED", "3", "1", "yes")
	do("There is none for this.", "NOT APPROVED", "5")
	out := do("extra is approved and enabled", "APPROVED", "3", "1", "extra")
	for _, want := range []string{
		"https://example.org/extra", "Tests", "MIT", "not stated", "extra.exe, version 3.4", "files approved      : 1",
		"-d {{domain}}", "Standard User", "60 s", "must be 0", "extra.csv (csv, required)", "started by the program",
		"The author declares this tool read-only. The program cannot verify that.",
		"Approval covers these exact files. Any change asks for a new review.",
		a.integrations().List()[0].DefinitionSHA256, a.integrations().List()[0].Def.Artifact.SHA256,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the review does not show %q", want)
		}
	}
	if !strings.Contains(out, "Extra extra") {
		t.Error("the Tool Manager does not list it after the approval")
	}
	do("extra is disabled.", "DISABLED", "4", "1")
	do("extra is enabled.", "APPROVED", "4", "1")
	do("Written out", "APPROVED", "5", "1", "out")
	if _, err := os.Stat(filepath.Join("out", "extra.integration.json.sha256")); err != nil {
		t.Error(err)
	}
	do("that folder does not exist", "APPROVED", "5", "1", "nowhere")
	do("Nothing was removed.", "APPROVED", "6", "1", "")
	do("extra was removed.", "", "6", "1", "y", "y")
	if left := entries(t, a.Paths.ToolsDir); len(left) != 0 || len(a.integrations().List()) != 0 {
		t.Fatalf("left: %v", left)
	}
}

func TestReviewOfAToolThatIsNotReadOnly(t *testing.T) {
	a := referenceApp(t, "")
	body := strings.Replace(extraDefinition("extra"), `"read-only"`, `"changes"`, 1)
	s := a.integrations()
	_, err := s.Import(put(t, filepath.Join("in", "d.json"), body))
	must(t, err)
	must(t, s.ImportTool("extra", put(t, filepath.Join("in", "extra.exe"), extraProgram)))
	r, err := s.Review("extra")
	must(t, err)
	out := printed(t, func() { printReview(r, "x") })
	if !strings.Contains(out, "manual: the program never starts it") || !strings.Contains(out, "Its tasks stay manual.") ||
		strings.Contains(out, "read-only") {
		t.Fatalf("%s", out)
	}
}

// A file name, a folder name or a definition can carry characters that move the
// cursor or turn the text around.
func TestHostileTextIsNeverPrinted(t *testing.T) {
	a := referenceApp(t, "")
	hostile := "bad‮​"
	if err := os.MkdirAll(filepath.Join(a.Paths.PluginsDir, hostile), 0o755); err != nil {
		t.Skip("this name cannot be made here: ", err)
	}
	put(t, filepath.Join("in", "x.json"), strings.Replace(extraDefinition("extra"), `"schema": 1,`, `"schema": 1, "a`+"‮"+`b": 1,`, 1))
	a.p = scripted("1\nin/x.json\n\n1\nin/" + hostile + "\n\n7\n")
	out := printed(t, a.integrationsScreen)
	if strings.ContainsAny(out, "‮​\x1b") {
		t.Fatalf("%q", out)
	}
	if !strings.Contains(out, "bad??") || strings.Count(out, "not imported") != 2 {
		t.Fatalf("%s", out)
	}
}

func TestNoIntegrationsScreenInDemoMode(t *testing.T) {
	a := referenceApp(t, "")
	a.Config.DemoMode = true
	if out := printed(t, a.integrationsScreen); !strings.Contains(out, "Not available in demo mode.") {
		t.Fatal(out)
	}
}

// Every state has a word of its own, and none could be read as READY.
func TestIntegrationStatesAreNotReady(t *testing.T) {
	for _, s := range []integration.State{integration.NotApproved, integration.Approved, integration.Disabled, integration.Changed, integration.Broken} {
		if strings.Contains(string(s), "READY") {
			t.Errorf("%s", s)
		}
	}
}

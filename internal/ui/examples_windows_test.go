package ui

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/config"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/ldapstub"
	"github.com/x0n1-nh/admuster/internal/model"
)

// The examples as an operator uses them: imported and approved through the
// screens, started for real, and their result collected, also when the run goes
// wrong. Nothing is simulated but the operator.
func TestExamplesForReal(t *testing.T) {
	folder, err := filepath.Abs(filepath.Join("..", "..", "demo", "integrations"))
	must(t, err)
	for name, c := range map[string]struct {
		id, script string // script replaces the example's own, when set
		timeout    string
		status     model.Status
		verdict    string
		left       string // a file that must be among the collected ones
		said       string // by the script itself, in its logs: it really ran
	}{
		"as delivered": {"example", "", "", model.StatusCompleted, "VALID", "example.csv", "example.csv written"},
		"fails": {"example", `param($OutDir); 'a,b' | Set-Content (Join-Path $OutDir 'partial.txt'); [Console]::Error.WriteLine('no luck'); exit 3`,
			"", model.StatusFailed, "INVALID", "partial.txt", "no luck"},
		"killed": {"example", `param($OutDir); 'a,b' | Set-Content (Join-Path $OutDir 'partial.txt'); Write-Output 'started'; Start-Sleep 120`,
			"8", model.StatusTimeout, "INVALID", "partial.txt", "started"},
		"empty file": {"example", `param($OutDir); New-Item -ItemType File (Join-Path $OutDir 'example.csv') | Out-Null; Write-Output 'nothing found'; exit 0`,
			"", "", "EMPTY", "example.csv", "nothing found"},
		"server answers": {"example-rootdse", "", "", model.StatusCompleted, "VALID", "rootdse.csv", "rootdse.csv written, 6 attributes"},
		"no server":      {"example-rootdse", "", "", model.StatusFailed, "INVALID", "example-rootdse-read.stderr.log", "rootdse failed: "},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "server answers" {
				ldapstub.Start(t, "corp.example")
			}
			a := referenceApp(t, "")
			here, err := os.Getwd()
			must(t, err)
			a.Paths = config.DefaultPaths(filepath.Join(here, "admuster.exe")) // absolute, as when installed
			a.Config.ToolsDir, a.Config.CacheDir = a.Paths.ToolsDir, a.Paths.CacheDir
			definition, err := os.ReadFile(filepath.Join(folder, c.id, "integration.json"))
			must(t, err)
			var d struct {
				Artifact struct{ File, SHA256 string }
				Tasks    []struct {
					ID      string
					Timeout int `json:"timeout_seconds"`
				}
			}
			must(t, json.Unmarshal(definition, &d))
			script, err := os.ReadFile(filepath.Join(folder, c.id, d.Artifact.File))
			must(t, err)
			text := string(definition)
			if c.script != "" {
				script = []byte(c.script)
				text = strings.Replace(text, d.Artifact.SHA256, fmt.Sprintf("%x", sha256.Sum256(script)), 1)
			}
			if c.timeout != "" {
				text = strings.Replace(text, `"timeout_seconds": 60`, `"timeout_seconds": `+c.timeout, 1)
			}
			def := put(t, filepath.Join("received files", "integration.json"), text)
			file := put(t, filepath.Join("received files", d.Artifact.File), string(script))

			a.p = scripted(strings.Join([]string{"6", "1", def, "", "2", "1", file, "", "3", "1", c.id, "", "7", "7"}, "\n") + "\n")
			out := printed(t, a.toolManagerScreen)
			if !strings.Contains(out, c.id+" is approved and enabled") {
				t.Fatalf("%s", out)
			}

			camp := &model.Campaign{Client: "Example", ID: "EX", Domain: "corp.example", DomainController: "127.0.0.1",
				OutputDir: filepath.Join(here, "campaigns", "with space")}
			camp.Tasks, err = engine.BuildPlan(engine.PlanInput{Campaign: camp, Catalog: a.Catalog, SelectedTools: []string{c.id}, DefaultTimeout: 60})
			must(t, err)
			a.p = scripted("\n\n\n")
			out = printed(t, func() { must(t, a.runCampaign(camp, engine.RunOptions{})) })
			task := camp.Tasks[0]
			if c.status != "" && task.Status != c.status {
				t.Errorf("status %s (%s), want %s", task.Status, task.Error, c.status)
			}
			if c.status == "" && task.Status == model.StatusCompleted {
				t.Errorf("a run that left an empty file counts as completed")
			}
			logs := ""
			for _, stream := range []string{".stdout.log", ".stderr.log"} {
				b, _ := os.ReadFile(filepath.Join(task.WorkingDir, task.ID+stream))
				logs += string(b)
			}
			if !strings.Contains(logs, c.said) {
				t.Errorf("%q is not in the task's logs: %q", c.said, logs)
			}
			if strings.Contains(out, "FINALIZATION FAILED") {
				t.Errorf("not finalised:\n%s", out)
			}
			if c.left == "rootdse.csv" {
				if b, _ := os.ReadFile(filepath.Join(task.WorkingDir, c.left)); !strings.Contains(string(b), `"defaultNamingContext","DC=corp,DC=example"`) {
					t.Errorf("rootdse.csv does not hold what the server said: %q", b)
				}
			}
			validation, err := os.ReadFile(filepath.Join(camp.OutputDir, "validation.json"))
			must(t, err)
			if !strings.Contains(string(validation), `"`+c.verdict+`"`) {
				t.Errorf("verdict %s missing: %s", c.verdict, validation)
			}
			sums, err := os.ReadFile(filepath.Join(camp.OutputDir, "SHA256SUMS.txt"))
			must(t, err)
			if !strings.Contains(string(sums), c.left) {
				t.Errorf("%s was not collected:\n%s", c.left, sums)
			}
			if len(camp.Integrations) != 1 || !camp.Integrations[0].Started {
				t.Errorf("recorded: %+v", camp.Integrations)
			}
			if s := string(must1(os.ReadFile(filepath.Join(camp.OutputDir, "summary.md")))); !strings.Contains(s, ": started by the program") {
				t.Errorf("summary.md does not say that it was started:\n%s", s)
			}
			// The run must not change what was approved, or the next one is refused.
			if s := a.integrations().List()[0]; string(s.State) != "APPROVED" {
				t.Errorf("after the run it is %s: %s", s.State, s.Why)
			}
		})
	}
}

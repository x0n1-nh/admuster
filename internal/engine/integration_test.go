package engine

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/output"
	"github.com/x0n1-nh/admuster/internal/privilege"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

// countingEngine plans every tool and counts launches instead of making any.
func countingEngine(t *testing.T, tools ...*model.ToolDef) (*Engine, *model.Campaign, *int) {
	t.Helper()
	base := t.TempDir()
	c := &model.Campaign{Client: "Example", ID: "T", Domain: "corp.example", DomainController: "dc.corp.example", OutputDir: filepath.Join(base, "out")}
	var ids []string
	for _, def := range tools {
		ids = append(ids, def.ID)
		dir := filepath.Join(base, "tools", def.ID)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, def.Executable), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cat := catalog.New(tools, nil)
	tasks, err := BuildPlan(PlanInput{Campaign: c, Catalog: cat, SelectedTools: ids, DefaultTimeout: 60})
	if err != nil {
		t.Fatal(err)
	}
	c.Tasks = tasks
	launches := 0
	red := logx.NewRedactor()
	return &Engine{Campaign: c, Catalog: cat, Tools: toolmgr.New(filepath.Join(base, "tools"), base, true, nil),
		Redactor: red, Log: logx.NewWriter(io.Discard, logx.LevelDebug, red), Layout: output.NewLayout(c.OutputDir), ContinueOnError: true,
		Runner: func(context.Context, privilege.Spec, privilege.LineFunc) (privilege.Result, error) {
			launches++
			return privilege.Result{}, nil
		}}, c, &launches
}

func plainTool(id string) *model.ToolDef {
	return &model.ToolDef{ID: id, Name: id, Executable: id + ".exe", DefaultContext: model.CtxStandardUser, Source: model.Source{Type: model.SourceManual},
		Tasks: []model.TaskDef{{ID: id + "-task", Name: "Task", Args: []string{"-d", "{{domain}}", "-o", "{{workdir}}"}, TimeoutSeconds: 60}}}
}

const defSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func integrationTool(id string) *model.ToolDef {
	def := plainTool(id)
	def.Source.Type = model.SourceIntegration
	def.Integration = &model.IntegrationRef{DefinitionSHA256: defSHA}
	return def
}

func run(t *testing.T, e *Engine, opts RunOptions) {
	t.Helper()
	if err := e.Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationRunsOnlyThroughTheCheck(t *testing.T) {
	for name, c := range map[string]struct {
		check    LaunchCheck
		launches int
		reason   string
	}{
		"approved": {func(*model.Task, *model.ToolDef) error { return nil }, 1, ""},
		"refused":  {func(*model.Task, *model.ToolDef) error { return errors.New("CHANGED: new file: evil.dll") }, 0, "new file: evil.dll"},
		"no check": {nil, 0, "cannot be checked"},
	} {
		e, camp, launches := countingEngine(t, integrationTool("extra"), plainTool("ours"))
		e.Check = c.check
		run(t, e, RunOptions{}) // as with "ATTEMPT the not-ready tasks anyway"
		task := findTask(camp, "extra-task")
		if *launches != c.launches+1 {
			t.Errorf("%s: %d launches, want %d", name, *launches, c.launches+1)
		}
		if c.launches == 0 && (task.Status != model.StatusBlocked || !strings.Contains(task.Error, c.reason)) {
			t.Errorf("%s: status=%s error=%q", name, task.Status, task.Error)
		}
		if c.launches == 1 && task.Status != model.StatusCompleted {
			t.Errorf("%s: status=%s error=%q", name, task.Status, task.Error)
		}
		// What is recorded is what was started, never what was refused.
		if len(camp.Integrations) != c.launches || (c.launches == 1 && (!camp.Integrations[0].Started || camp.Integrations[0].DefinitionSHA256 != defSHA)) {
			t.Errorf("%s: recorded %+v", name, camp.Integrations)
		}
		if findTask(camp, "ours-task").Status != model.StatusCompleted {
			t.Errorf("%s: the other tool did not run", name)
		}
	}
}

// The check is the last thing before the start: the folder of an earlier attempt
// is not touched by a start that is refused.
func TestRefusedIntegrationKeepsTheEarlierAttempt(t *testing.T) {
	e, c, _ := countingEngine(t, integrationTool("extra"))
	task := c.Tasks[0]
	if err := os.MkdirAll(task.WorkingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(task.WorkingDir, "evidence.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.Check = func(*model.Task, *model.ToolDef) error { return errors.New("no") }
	run(t, e, RunOptions{})
	if _, err := os.Stat(filepath.Join(task.WorkingDir, "evidence.txt")); err != nil {
		t.Fatal("the evidence was moved")
	}
}

// campaign.json is a plain file: it can make a task manual, not automatic.
func TestManualComesFromTheDefinition(t *testing.T) {
	for name, mark := range map[string]func(*model.ToolDef){
		"manual task":      func(d *model.ToolDef) { d.Tasks[0].Manual = true },
		"bruteforce addon": func(d *model.ToolDef) { d.BruteforceAddon = true },
		"embedded script":  func(d *model.ToolDef) { d.Source.Type = model.SourceEmbedded },
	} {
		def := plainTool("careful")
		mark(def)
		e, c, launches := countingEngine(t, def)
		c.Tasks[0].Manual, c.Tasks[0].Enabled, c.Tasks[0].BruteforceAddon = false, true, false // edited by hand
		for _, opts := range []RunOptions{{}, {Resume: true}, {Only: []string{"careful-task"}}} {
			if WillRun(c.Tasks[0], def, opts) {
				t.Errorf("%s: WillRun says the engine would start it (%+v)", name, opts)
			}
			run(t, e, opts)
		}
		if *launches != 0 || c.Tasks[0].Status != model.StatusManual || !c.Tasks[0].Manual {
			t.Errorf("%s: launches=%d status=%s", name, *launches, c.Tasks[0].Status)
		}
	}
	// The other way round the campaign counts: what was planned as manual stays so.
	e, c, launches := countingEngine(t, plainTool("ours"))
	c.Tasks[0].Manual = true
	if run(t, e, RunOptions{}); *launches != 0 {
		t.Error("a task saved as manual was started")
	}
}

func TestUnknownToolOrTaskIsRefused(t *testing.T) {
	for name, change := range map[string]func(*model.Task){
		"tool": func(t *model.Task) { t.ToolID = "gone" },
		"task": func(t *model.Task) { t.ID = "gone" },
	} {
		e, c, launches := countingEngine(t, plainTool("ours"), plainTool("other"))
		change(c.Tasks[0])
		run(t, e, RunOptions{DryRun: true})
		if c.Tasks[0].Status != model.StatusPending {
			t.Errorf("%s: the dry-run changed the status to %s", name, c.Tasks[0].Status)
		}
		run(t, e, RunOptions{})
		if *launches != 1 || c.Tasks[0].Status != model.StatusBlocked || !strings.Contains(c.Tasks[0].Error, "gone") {
			t.Errorf("%s: launches=%d status=%s error=%q", name, *launches, c.Tasks[0].Status, c.Tasks[0].Error)
		}
	}
}

func TestPlanOfAnIntegration(t *testing.T) {
	def := integrationTool("extra")
	c := &model.Campaign{Domain: "corp.example", OutputDir: "out"}
	in := PlanInput{Campaign: c, Catalog: catalog.New([]*model.ToolDef{def}, nil), SelectedTools: []string{"extra"},
		Args: map[string][]string{"extra-task": {"-x", "{{domain}}"}}}
	tasks, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	if tasks[0].DefinitionSHA256 != defSHA || strings.Join(tasks[0].Args, " ") != "-x corp.example" {
		t.Fatalf("%+v", tasks[0])
	}
	if def.Tasks[0].Args[0] != "-d" {
		t.Fatal("arguments of one campaign changed the definition")
	}
}

func TestRebuild(t *testing.T) {
	def := integrationTool("extra")
	_, c, _ := countingEngine(t, def)
	saved := c.Tasks[0]
	saved.Status, saved.Error = model.StatusFailed, "earlier"
	if fresh, diff := Rebuild(saved, def, c, 60); len(diff) != 0 || fresh.Status != model.StatusFailed || fresh.Error != "earlier" {
		t.Fatalf("an untouched task differs: %v %+v", diff, fresh)
	}
	edited := *saved
	edited.Args, edited.Context = []string{"--delete", "everything"}, model.CtxDomainAdmin
	edited.WorkingDir, edited.TimeoutSecs, edited.OutputGlobs, edited.Interactive = "/elsewhere", 1, []string{"x"}, true
	fresh, diff := Rebuild(&edited, def, c, 60)
	if strings.Join(fresh.Args, " ") != strings.Join(saved.Args, " ") || fresh.Context != saved.Context ||
		fresh.WorkingDir != saved.WorkingDir || fresh.TimeoutSecs != 60 || len(fresh.OutputGlobs) != 0 || fresh.Interactive {
		t.Fatalf("%+v", fresh)
	}
	said := strings.Join(diff, "\n")
	for _, want := range []string{"--delete everything", "Domain Administrator", "folder", "time limit", "expected files", "interactive"} {
		if !strings.Contains(said, want) {
			t.Errorf("%q is not among the differences:\n%s", want, said)
		}
	}
}

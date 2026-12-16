package preflight

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

// fakeProbe simulates host state with synthetic values only.
type fakeProbe struct {
	paths   map[string]bool
	modules map[string]bool
	modErr  error
}

func (f fakeProbe) LookPath(name string) (string, error) {
	if f.paths[name] {
		return `C:\fake\` + name, nil
	}
	return "", errors.New("not found")
}

func (f fakeProbe) PSModuleAvailable(name string) (bool, error) {
	if f.modErr != nil {
		return false, f.modErr
	}
	return f.modules[name], nil
}

func rsatLike() *model.ToolDef {
	return &model.ToolDef{
		ID: "golf", Name: "RSAT", Executable: "inv.ps1", Interpreter: "powershell",
		Source: model.Source{Type: model.SourceBuiltin},
		Requires: []model.Requirement{{
			Kind: "powershell_module", Name: "ActiveDirectory", AltFiles: []string{"ActiveDirectory.psd1"}, Hint: "install RSAT",
		}},
	}
}

func setup(t *testing.T, def *model.ToolDef, files ...string) *toolmgr.Manager {
	t.Helper()
	dir := t.TempDir()
	for _, f := range files {
		p := filepath.Join(dir, def.ID, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return toolmgr.New(dir, filepath.Join(dir, "_cache"), true, nil)
}

// Regression: the script is present but the ActiveDirectory module is
// not — this must NOT be classified READY.
func TestScriptPresentButModuleMissingIsMissingDependency(t *testing.T) {
	def := rsatLike()
	c := &Checker{Tools: setup(t, def, "inv.ps1"), Probe: fakeProbe{paths: map[string]bool{"powershell.exe": true}}}
	r := c.Tool(def)
	if r.State != MissingDependency {
		t.Fatalf("state = %s, want MISSING DEPENDENCY (%s)", r.State, r.Detail)
	}
	if r.Hint == "" {
		t.Fatal("expected an operator hint")
	}
	if r.State.Runnable() {
		t.Fatal("missing dependency must not be runnable")
	}
}

func TestModuleInstalledIsReady(t *testing.T) {
	def := rsatLike()
	c := &Checker{Tools: setup(t, def, "inv.ps1"), Probe: fakeProbe{
		paths: map[string]bool{"powershell.exe": true}, modules: map[string]bool{"ActiveDirectory": true}}}
	if r := c.Tool(def); r.State != Ready {
		t.Fatalf("state = %s, want READY (%s)", r.State, r.Detail)
	}
}

func TestPortableModuleSatisfiesRequirement(t *testing.T) {
	def := rsatLike()
	c := &Checker{Tools: setup(t, def, "inv.ps1", "ActiveDirectory.psd1"), Probe: fakeProbe{paths: map[string]bool{"powershell.exe": true}}}
	if r := c.Tool(def); r.State != Ready {
		t.Fatalf("state = %s, want READY via portable module (%s)", r.State, r.Detail)
	}
}

func TestProbeFailureIsUnknownButRunnable(t *testing.T) {
	def := rsatLike()
	c := &Checker{Tools: setup(t, def, "inv.ps1"), Probe: fakeProbe{
		paths: map[string]bool{"powershell.exe": true}, modErr: errors.New("probe timed out")}}
	r := c.Tool(def)
	if r.State != Unknown || !r.State.Runnable() {
		t.Fatalf("state = %s, want UNKNOWN (runnable)", r.State)
	}
}

func TestMissingToolAndIncompatible(t *testing.T) {
	def := rsatLike()
	c := &Checker{Tools: setup(t, def), Probe: fakeProbe{}}
	if r := c.Tool(def); r.State != MissingTool {
		t.Fatalf("state = %s, want MISSING TOOL", r.State)
	}

	ps := &model.ToolDef{ID: "noint", Executable: "x.ps1"}
	c = &Checker{Tools: setup(t, ps, "x.ps1"), Probe: fakeProbe{}}
	if r := c.Tool(ps); r.State != Incompatible {
		t.Fatalf("ps1 without interpreter: state = %s, want INCOMPATIBLE", r.State)
	}

	bad := &model.ToolDef{ID: "badint", Executable: "x.rb", Interpreter: "ruby"}
	c = &Checker{Tools: setup(t, bad, "x.rb"), Probe: fakeProbe{}}
	if r := c.Tool(bad); r.State != Incompatible {
		t.Fatalf("unknown interpreter: state = %s, want INCOMPATIBLE", r.State)
	}
}

func TestPythonInterpreterMissing(t *testing.T) {
	def := &model.ToolDef{ID: "py", Executable: "t.py", Interpreter: "python"}
	c := &Checker{Tools: setup(t, def, "t.py"), Probe: fakeProbe{}}
	if r := c.Tool(def); r.State != MissingDependency {
		t.Fatalf("state = %s, want MISSING DEPENDENCY", r.State)
	}
}

func TestTasksContextAndReasons(t *testing.T) {
	def := &model.ToolDef{ID: "sim", Executable: "sim.exe", Tasks: []model.TaskDef{{ID: "a"}, {ID: "b"}}}
	c := &Checker{Tools: setup(t, def, "sim.exe"), Probe: fakeProbe{}}
	tasks := []*model.Task{
		{ID: "a", ToolID: "sim", Context: model.CtxStandardUser},
		{ID: "b", ToolID: "sim", Context: model.CtxLocalAdmin},
		{ID: "c", ToolID: "ghost", Context: model.CtxStandardUser},
	}
	lookup := func(id string) *model.ToolDef {
		if id == "sim" {
			return def
		}
		return nil
	}
	// Elevated orchestrator: the Standard User task is blocked by context.
	checks := c.Tasks(tasks, lookup, true)
	run, blocked := Counts(checks)
	if run != 1 || blocked != 2 {
		t.Fatalf("runnable=%d blocked=%d, want 1/2", run, blocked)
	}
	reasons := BlockedReasons(checks)
	if _, ok := reasons["a"]; !ok {
		t.Fatal("standard-user task under elevation must be blocked")
	}
	if _, ok := reasons["c"]; !ok {
		t.Fatal("unknown tool must be blocked")
	}
	// Not elevated: both sim tasks run.
	run, _ = Counts(c.Tasks(tasks[:2], lookup, false))
	if run != 2 {
		t.Fatalf("runnable=%d, want 2", run)
	}
}

type refusal string

func (r refusal) Error() string     { return string(r) + ": the reason" }
func (r refusal) Readiness() string { return string(r) }

func TestIntegrationReadiness(t *testing.T) {
	def := &model.ToolDef{ID: "extra", Executable: "extra.exe", Integration: &model.IntegrationRef{}, Tasks: []model.TaskDef{{ID: "run"}}}
	task := &model.Task{ID: "run", ToolID: "extra", Context: model.CtxStandardUser, DefinitionSHA256: "f00d"}
	present := setup(t, def, "extra.exe")
	answer := func(err error) func(*model.Task, *model.ToolDef) error {
		return func(*model.Task, *model.ToolDef) error { return err }
	}
	for name, c := range map[string]struct {
		check  func(*model.Task, *model.ToolDef) error
		def    *model.ToolDef
		want   State
		reason string
	}{
		"approved":    {answer(nil), def, Ready, ""},
		"changed":     {answer(refusal("CHANGED")), def, "CHANGED", "CHANGED: the reason"},
		"no check":    {nil, def, NotApproved, "NOT APPROVED: its approval cannot be checked"},
		"other error": {answer(errors.New("disk")), def, NotApproved, "NOT APPROVED: disk"},
		"gone":        {answer(refusal("DISABLED")), nil, "DISABLED", "DISABLED: the reason"},
	} {
		ck := &Checker{Tools: present, Probe: fakeProbe{}, Check: c.check}
		got := ck.Tasks([]*model.Task{task}, func(string) *model.ToolDef { return c.def }, false)[0]
		if got.Tool.State != c.want || got.Reason != c.reason || got.Runnable != (c.want == Ready) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A saved task that the tool does not have.
	plain := &model.ToolDef{ID: "extra", Executable: "extra.exe", Tasks: []model.TaskDef{{ID: "other"}}}
	ck := &Checker{Tools: present, Probe: fakeProbe{}}
	if got := ck.Tasks([]*model.Task{{ID: "run", ToolID: "extra"}}, func(string) *model.ToolDef { return plain }, false)[0]; got.Runnable {
		t.Errorf("unknown task: %+v", got)
	}
}

// Real host probe (read-only): a module that always ships with Windows
// PowerShell is found, and a synthetic name is not.
func TestHostProberRealModules(t *testing.T) {
	if _, err := (HostProber{}).LookPath("powershell.exe"); err != nil {
		t.Skip("powershell.exe not available")
	}
	ok, err := HostProber{}.PSModuleAvailable("Microsoft.PowerShell.Utility")
	if err != nil || !ok {
		t.Fatalf("Microsoft.PowerShell.Utility: ok=%v err=%v", ok, err)
	}
	ok, err = HostProber{}.PSModuleAvailable("Admuster.Synthetic.NoSuchModule")
	if err != nil || ok {
		t.Fatalf("synthetic module: ok=%v err=%v", ok, err)
	}
	if _, err := (HostProber{}).PSModuleAvailable("bad'name"); err == nil {
		t.Fatal("module names with quotes must be rejected")
	}
}

package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/config"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/privilege"
)

// Confirmation tests for the 1.2.1 audit. Each test
// states the CORRECT behaviour, so it fails while the defect is present. Only
// invented names and passwords are used; no domain is contacted.

// A task that exits 0 but produces none of its declared outputs
// must not be recorded as a success.
func TestAuditEmptyOutputIsNotSuccess(t *testing.T) {
	tmp := t.TempDir()
	dataDir, toolsDir := filepath.Join(tmp, "data"), filepath.Join(tmp, "tools")
	writeToolDef(t, dataDir, "simtool", simDef)
	writeToolScript(t, toolsDir, "simtool", "sim.ps1", "Write-Output 'nothing produced'\nexit 0\n")
	eng, c := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"simtool"})
	if err := eng.Run(context.Background(), RunOptions{}); err != nil {
		t.Fatal(err)
	}
	tk := findTask(c, "sim-run")
	if tk.Status == model.StatusCompleted {
		t.Fatalf("task with no declared output recorded as %q (error text %q)", tk.Status, tk.Error)
	}
}

// Output files of an earlier attempt must not make a rerun that
// produced nothing look valid.
func TestAuditLeftoverOutputIsNotValidForRerun(t *testing.T) {
	tmp := t.TempDir()
	dataDir, toolsDir := filepath.Join(tmp, "data"), filepath.Join(tmp, "tools")
	writeToolDef(t, dataDir, "simtool", simDef)
	flag := filepath.Join(tmp, "attempt1.flag") // outside the working folder: survives a set-aside
	writeToolScript(t, toolsDir, "simtool", "sim.ps1",
		"if (-not (Test-Path -LiteralPath '"+flag+"')) { 'x' | Out-File 'out.txt'; 'x' | Out-File -LiteralPath '"+flag+"' }\nexit 0\n")
	eng, c := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"simtool"})
	if err := eng.Run(context.Background(), RunOptions{}); err != nil {
		t.Fatal(err)
	}
	if tk := findTask(c, "sim-run"); tk.Status != model.StatusCompleted {
		t.Fatalf("control: first attempt should complete, got %s %s", tk.Status, tk.Error)
	}
	if err := eng.Run(context.Background(), RunOptions{Only: []string{"sim-run"}}); err != nil {
		t.Fatal(err)
	}
	tk := findTask(c, "sim-run")
	if tk.Status == model.StatusCompleted {
		t.Fatalf("rerun produced nothing but is recorded as completed (error text %q)", tk.Error)
	}
}

// A rerun must not destroy the raw logs of the earlier attempt.
func TestAuditRerunKeepsEarlierLogs(t *testing.T) {
	tmp := t.TempDir()
	dataDir, toolsDir := filepath.Join(tmp, "data"), filepath.Join(tmp, "tools")
	writeToolDef(t, dataDir, "simtool", simDef)
	flag := filepath.Join(tmp, "attempt1.flag") // outside the working folder: survives a set-aside
	writeToolScript(t, toolsDir, "simtool", "sim.ps1",
		"if (Test-Path -LiteralPath '"+flag+"') { Write-Output 'second-attempt-line' } else { Write-Output 'first-attempt-line'; 'x' | Out-File -LiteralPath '"+flag+"' }\n'x' | Out-File 'out.txt'\nexit 0\n")
	eng, c := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"simtool"})
	for i := 0; i < 2; i++ {
		opts := RunOptions{}
		if i == 1 {
			opts.Only = []string{"sim-run"}
		}
		if err := eng.Run(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
	}
	tk := findTask(c, "sim-run")
	found := false
	_ = filepath.Walk(eng.Layout.Root, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			if b, e := os.ReadFile(p); e == nil && strings.Contains(string(b), "first-attempt-line") {
				found = true
			}
		}
		return nil
	})
	if !found {
		t.Fatalf("raw output of the first attempt is gone after the rerun (work dir %s)", tk.WorkingDir)
	}
}

// A launch under other credentials that never started (here: a
// local user that does not exist) must not be recorded as completed, even for a
// tool whose exit code is not trusted (expect_exit_zero=false, like AlphaCheck).
const noExitCodeDef = `{
  "id":"simtool","name":"Sim Tool","category":"audit","source":{"type":"manual"},
  "executable":"sim.ps1","interpreter":"powershell","default_context":"domain_user",
  "tasks":[
    {"id":"sim-a","name":"Sim A","args":[],"timeout_seconds":60,"expect_exit_zero":false},
    {"id":"sim-b","name":"Sim B","args":[],"timeout_seconds":60,"expect_exit_zero":false}]
}`

func logonEngine(t *testing.T, def string) (*Engine, *model.Campaign, *int, string) {
	t.Helper()
	tmp := t.TempDir()
	dataDir, toolsDir := filepath.Join(tmp, "data"), filepath.Join(tmp, "tools")
	marker := filepath.Join(tmp, "ran.txt")
	writeToolDef(t, dataDir, "simtool", def)
	writeToolScript(t, toolsDir, "simtool", "sim.ps1", "'x' | Out-File -LiteralPath '"+marker+"'\nexit 0\n")
	eng, c := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"simtool"})
	eng.CredFunc = func(model.ExecContext) (*privilege.Credential, error) {
		return &privilege.Credential{Username: `.\admuster-audit-nouser`, Password: "Invented-Pw-0001"}, nil
	}
	launches := 0
	eng.Runner = func(ctx context.Context, s privilege.Spec, f privilege.LineFunc) (privilege.Result, error) {
		if s.Cred != nil {
			launches++
		}
		return privilege.Run(ctx, s, f)
	}
	return eng, c, &launches, marker
}

func TestAuditNeverStartedTaskIsNotCompleted(t *testing.T) {
	eng, c, _, marker := logonEngine(t, noExitCodeDef)
	if err := eng.Run(context.Background(), RunOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("control failed: the tool ran although the logon cannot succeed")
	}
	tk := findTask(c, "sim-a")
	if tk.Status == model.StatusCompleted {
		t.Fatalf("task that never started recorded as completed (exit %d, error %q)", tk.ExitCode, tk.Error)
	}
}

// After a launch with a credential has failed, the same credential
// must not be tried again by the next task (account lockout risk).
func TestAuditWrongPasswordIsNotReused(t *testing.T) {
	eng, _, launches, _ := logonEngine(t, noExitCodeDef)
	if err := eng.Run(context.Background(), RunOptions{}); err != nil {
		t.Fatal(err)
	}
	if *launches > 1 {
		t.Fatalf("the same credential that just failed was used for %d launches", *launches)
	}
}

// Other observation: an unknown dependency id placed before others must not
// leave a dangling dependency (it would make the planner dereference nothing).
func TestAuditPlanDropsEveryUnknownDependency(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("planner panicked on an unknown dependency: %v", r)
		}
	}()
	tasks := []*model.Task{
		{ID: "a", DependsOn: []string{"gone-1", "gone-2", "b"}},
		{ID: "b"},
	}
	out, err := topoSort(tasks)
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range out {
		for _, d := range tk.DependsOn {
			if d != "b" {
				t.Errorf("task %s still depends on unknown task %q", tk.ID, d)
			}
		}
	}
}

// Second review, finding 1: while a credentialed task is running, the campaign
// file on disk must already say so. If the program is killed during the task,
// "Re-finalize" has only that file to know that a raw log may hold the password.
func TestAuditReview2UncleanedMarkIsOnDiskWhileTheTaskRuns(t *testing.T) {
	eng, c, _, _ := logonEngine(t, noExitCodeDef)
	var seen *model.Task
	eng.Runner = func(ctx context.Context, s privilege.Spec, f privilege.LineFunc) (privilege.Result, error) {
		if seen == nil {
			saved, err := config.LoadCampaign(c.OutputDir)
			if err != nil {
				t.Fatalf("campaign file not readable during the run: %v", err)
			}
			seen = findTask(saved, "sim-a")
		}
		return privilege.Result{ExitCode: 0}, nil
	}
	if err := eng.Run(context.Background(), RunOptions{}); err != nil {
		t.Fatal(err)
	}
	if seen == nil {
		t.Fatal("control: the task was never launched")
	}
	if !seen.LogsUncleaned || seen.Status != model.StatusRunning {
		t.Fatalf("on disk during the run: status %q, logs-uncleaned %v", seen.Status, seen.LogsUncleaned)
	}
}

// Second review, finding 3: a credentialed task stopped by timeout or Ctrl+C runs
// as another user, outside this program's reach, and may still write to its log
// after it was cleaned. The mark must stay, in memory and on disk.
func TestAuditReview2StoppedCredentialedTaskKeepsTheMark(t *testing.T) {
	for _, how := range []string{"timeout", "interrupt"} {
		eng, c, _, _ := logonEngine(t, noExitCodeDef)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		findTask(c, "sim-a").TimeoutSecs = 1
		eng.Runner = func(runCtx context.Context, s privilege.Spec, f privilege.LineFunc) (privilege.Result, error) {
			if how == "interrupt" {
				cancel()
			}
			<-runCtx.Done()
			return privilege.Result{ExitCode: -1}, runCtx.Err()
		}
		if err := eng.Run(ctx, RunOptions{Only: []string{"sim-a"}}); err != nil {
			t.Fatal(err)
		}
		saved, err := config.LoadCampaign(c.OutputDir)
		if err != nil {
			t.Fatal(err)
		}
		if !findTask(saved, "sim-a").LogsUncleaned {
			t.Errorf("%s: the campaign file says the log is clean (task status %q)", how, findTask(saved, "sim-a").Status)
		}
		if !findTask(c, "sim-a").UncleanedByThisRun {
			t.Errorf("%s: the run does not record that it still holds the password of this log", how)
		}
	}
}

// Control for the one above: a mark carried over from an earlier attempt is not
// something this run can answer for, so it must not claim the password.
func TestAuditReview2CarriedMarkIsNotClaimedByThisRun(t *testing.T) {
	eng, c, _, _ := logonEngine(t, noExitCodeDef)
	tk := findTask(c, "sim-a")
	tk.LogsUncleaned = true
	eng.Runner = func(context.Context, privilege.Spec, privilege.LineFunc) (privilege.Result, error) {
		return privilege.Result{ExitCode: 0}, nil
	}
	if err := eng.Run(context.Background(), RunOptions{Only: []string{"sim-a"}}); err != nil {
		t.Fatal(err)
	}
	if !tk.LogsUncleaned || tk.UncleanedByThisRun {
		t.Fatalf("uncleaned %v, claimed by this run %v", tk.LogsUncleaned, tk.UncleanedByThisRun)
	}
}

// Second review, extra: if the campaign file cannot record that the log is not
// cleaned yet, a credentialed task must not be started.
func TestAuditReview2NoLaunchWhenTheMarkCannotBeSaved(t *testing.T) {
	eng, c, _, _ := logonEngine(t, noExitCodeDef)
	// A non-empty folder where the campaign file belongs: every save fails.
	if err := os.MkdirAll(filepath.Join(c.OutputDir, "campaign.json", "blocker"), 0o755); err != nil {
		t.Fatal(err)
	}
	launches := 0
	eng.Runner = func(context.Context, privilege.Spec, privilege.LineFunc) (privilege.Result, error) {
		launches++
		return privilege.Result{ExitCode: 0}, nil
	}
	if err := eng.Run(context.Background(), RunOptions{Only: []string{"sim-a"}}); err != nil {
		t.Fatal(err)
	}
	if launches != 0 {
		t.Fatalf("the task was launched %d time(s) although the campaign file cannot be saved", launches)
	}
	tk := findTask(c, "sim-a")
	if tk.Status != model.StatusFailed || !strings.Contains(tk.Error, "campaign file") || tk.LogsUncleaned {
		t.Fatalf("status %q, error %q, uncleaned %v", tk.Status, tk.Error, tk.LogsUncleaned)
	}
}

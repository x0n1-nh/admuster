package engine

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/output"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

// writeToolDef writes a tool definition JSON into the data dir of a made-up program.
func writeToolDef(t *testing.T, dataDir, id, json string) {
	t.Helper()
	dir := filepath.Join(dataDir, "tools")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte(json), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeToolScript places a script in the tool's install dir so it resolves.
func writeToolScript(t *testing.T, toolsDir, id, name, body string) {
	t.Helper()
	dir := filepath.Join(toolsDir, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newTestEngine(t *testing.T, dataDir, toolsDir, outDir string, selected []string) (*Engine, *model.Campaign) {
	t.Helper()
	load := func() (*catalog.Catalog, error) { return catalog.Load("", false) }
	if _, err := os.Stat(filepath.Join(dataDir, "tools")); err == nil { // as if the program carried these instead
		load = func() (*catalog.Catalog, error) { return catalog.LoadFrom(os.DirFS(filepath.Dir(dataDir)), "", false) }
	}
	cat, err := load()
	if err != nil {
		t.Fatal(err)
	}
	tm := toolmgr.New(toolsDir, filepath.Join(toolsDir, "_cache"), true, nil)
	red := logx.NewRedactor()
	logger := logx.NewWriter(io.Discard, logx.LevelDebug, red)

	c := &model.Campaign{
		Client: "TestCo", ID: "T-1", Domain: "corp.local",
		DomainController: "dc.corp.local", OutputDir: outDir,
	}
	tasks, err := BuildPlan(PlanInput{
		Campaign: c, Catalog: cat, SelectedTools: selected, DefaultTimeout: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Tasks = tasks

	eng := &Engine{
		Campaign: c, Catalog: cat, Tools: tm, Log: logger, Redactor: red,
		Layout: output.NewLayout(outDir), ContinueOnError: true,
	}
	return eng, c
}

func findTask(c *model.Campaign, id string) *model.Task {
	for _, t := range c.Tasks {
		if t.ID == id {
			return t
		}
	}
	return nil
}

func TestEngineRunSuccess(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	toolsDir := filepath.Join(tmp, "tools")
	outDir := filepath.Join(tmp, "out")

	writeToolDef(t, dataDir, "faketool", `{
	  "id":"faketool","name":"Fake Tool","category":"audit","source":{"type":"manual"},
	  "executable":"fake.ps1","interpreter":"powershell","default_context":"standard_user",
	  "tasks":[{"id":"fake-run","name":"Fake Run","args":[],"timeout_seconds":60,"output_globs":["out.txt"],"expect_exit_zero":true}]
	}`)
	writeToolScript(t, toolsDir, "faketool", "fake.ps1",
		"Write-Output 'hello from fake tool'\n\"result\" | Out-File -FilePath (Join-Path (Get-Location) 'out.txt')\nexit 0\n")

	eng, c := newTestEngine(t, dataDir, toolsDir, outDir, []string{"faketool"})
	if err := eng.Run(context.Background(), RunOptions{}); err != nil {
		t.Fatal(err)
	}
	tk := findTask(c, "fake-run")
	if tk.Status != model.StatusCompleted {
		t.Fatalf("status = %s, err=%s", tk.Status, tk.Error)
	}
	if tk.ExitCode != 0 {
		t.Fatalf("exit = %d", tk.ExitCode)
	}
	if _, err := os.Stat(filepath.Join(tk.WorkingDir, "out.txt")); err != nil {
		t.Fatalf("output not produced: %v", err)
	}
}

func TestEngineMissingExecutableFails(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	writeToolDef(t, dataDir, "brokentool", `{
	  "id":"brokentool","name":"Broken","category":"audit","source":{"type":"manual"},
	  "executable":"does-not-exist.exe","default_context":"standard_user",
	  "tasks":[{"id":"broken-run","name":"Broken Run","args":[],"expect_exit_zero":true}]
	}`)
	eng, c := newTestEngine(t, dataDir, filepath.Join(tmp, "tools"), filepath.Join(tmp, "out"), []string{"brokentool"})
	_ = eng.Run(context.Background(), RunOptions{})
	tk := findTask(c, "broken-run")
	if tk.Status != model.StatusFailed {
		t.Fatalf("expected failed, got %s", tk.Status)
	}
}

func TestEngineNonZeroExitTolerated(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	toolsDir := filepath.Join(tmp, "tools")
	writeToolDef(t, dataDir, "flaky", `{
	  "id":"flaky","name":"Flaky","category":"audit","source":{"type":"manual"},
	  "executable":"flaky.ps1","interpreter":"powershell","default_context":"standard_user",
	  "tasks":[{"id":"flaky-run","name":"Flaky Run","args":[],"timeout_seconds":60,"output_globs":["out.txt"],"expect_exit_zero":false}]
	}`)
	writeToolScript(t, toolsDir, "flaky", "flaky.ps1",
		"\"x\" | Out-File -FilePath (Join-Path (Get-Location) 'out.txt')\nexit 3\n")

	eng, c := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"flaky"})
	_ = eng.Run(context.Background(), RunOptions{})
	tk := findTask(c, "flaky-run")
	// AlphaCheck-style: non-zero exit is not a failure when expect_exit_zero=false
	// and output was produced.
	if tk.Status != model.StatusCompleted {
		t.Fatalf("expected completed, got %s (%s)", tk.Status, tk.Error)
	}
	if tk.ExitCode != 3 {
		t.Fatalf("exit = %d, want 3", tk.ExitCode)
	}
}

func TestEngineTimeout(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	toolsDir := filepath.Join(tmp, "tools")
	writeToolDef(t, dataDir, "slow", `{
	  "id":"slow","name":"Slow","category":"audit","source":{"type":"manual"},
	  "executable":"slow.ps1","interpreter":"powershell","default_context":"standard_user",
	  "tasks":[{"id":"slow-run","name":"Slow Run","args":[],"timeout_seconds":1,"expect_exit_zero":true}]
	}`)
	writeToolScript(t, toolsDir, "slow", "slow.ps1", "Start-Sleep -Seconds 10\n")

	eng, c := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"slow"})
	_ = eng.Run(context.Background(), RunOptions{})
	tk := findTask(c, "slow-run")
	if tk.Status != model.StatusTimeout {
		t.Fatalf("expected timeout status, got %s", tk.Status)
	}
	if c.Status != model.CampaignFailed {
		t.Fatalf("single timed-out task → campaign FAILED, got %s", c.Status)
	}
}

func TestEngineDependencyBlockedOnSkip(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	toolsDir := filepath.Join(tmp, "tools")
	writeToolDef(t, dataDir, "chain", `{
	  "id":"chain","name":"Chain","category":"audit","source":{"type":"manual"},
	  "executable":"step.ps1","interpreter":"powershell","default_context":"standard_user",
	  "tasks":[
	    {"id":"chain-a","name":"Step A","args":[],"timeout_seconds":60,"expect_exit_zero":true},
	    {"id":"chain-b","name":"Step B","args":[],"depends_on":["chain-a"],"timeout_seconds":60,"expect_exit_zero":true}
	  ]
	}`)
	writeToolScript(t, toolsDir, "chain", "step.ps1", "Write-Output 'step'\n\"x\" | Out-File (Join-Path (Get-Location) 'o.txt')\nexit 0\n")

	eng, c := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"chain"})
	_ = eng.Run(context.Background(), RunOptions{Skip: []string{"chain-a"}})

	a := findTask(c, "chain-a")
	b := findTask(c, "chain-b")
	if a.Status != model.StatusSkipped {
		t.Fatalf("chain-a expected skipped, got %s", a.Status)
	}
	if b.Status != model.StatusBlocked {
		t.Fatalf("chain-b expected blocked, got %s", b.Status)
	}
}

func TestEngineUnicodeAndSpacePath(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	toolsDir := filepath.Join(tmp, "tools")
	// Output dir with spaces and non-ASCII characters.
	outDir := filepath.Join(tmp, "Clïent Acmé (SA-AD) 2026", "out")

	writeToolDef(t, dataDir, "faketool", `{
	  "id":"faketool","name":"Fake Tool","category":"audit","source":{"type":"manual"},
	  "executable":"fake.ps1","interpreter":"powershell","default_context":"standard_user",
	  "tasks":[{"id":"fake-run","name":"Fake Run","args":[],"timeout_seconds":60,"output_globs":["out.txt"],"expect_exit_zero":true}]
	}`)
	writeToolScript(t, toolsDir, "faketool", "fake.ps1",
		"Write-Output 'ok'\n\"x\" | Out-File -FilePath (Join-Path (Get-Location) 'out.txt')\nexit 0\n")

	eng, c := newTestEngine(t, dataDir, toolsDir, outDir, []string{"faketool"})
	if err := eng.Run(context.Background(), RunOptions{}); err != nil {
		t.Fatal(err)
	}
	tk := findTask(c, "fake-run")
	if tk.Status != model.StatusCompleted {
		t.Fatalf("status = %s err=%s (unicode/space path handling failed)", tk.Status, tk.Error)
	}
	if _, err := os.Stat(filepath.Join(tk.WorkingDir, "out.txt")); err != nil {
		t.Fatalf("output not produced under unicode/space path: %v", err)
	}
}

func TestEngineContextMismatchBlocks(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	toolsDir := filepath.Join(tmp, "tools")
	writeToolDef(t, dataDir, "std", `{
	  "id":"std","name":"Std","category":"audit","source":{"type":"manual"},
	  "executable":"s.ps1","interpreter":"powershell","default_context":"standard_user",
	  "tasks":[{"id":"std-run","name":"Std Run","args":[],"timeout_seconds":60,"expect_exit_zero":true}]
	}`)
	writeToolScript(t, toolsDir, "std", "s.ps1", "Write-Output ok\nexit 0\n")

	eng, c := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"std"})
	eng.Elevated = true // orchestrator elevated → a Standard User task is a mismatch
	_ = eng.Run(context.Background(), RunOptions{})
	tk := findTask(c, "std-run")
	if tk.Status != model.StatusFailed {
		t.Fatalf("expected blocked/failed on context mismatch, got %s", tk.Status)
	}
	if tk.EffectiveContext != model.CtxLocalAdmin {
		t.Fatalf("effective context should be recorded as elevated, got %s", tk.EffectiveContext)
	}
	if !strings.Contains(tk.Error, "context") {
		t.Fatalf("error should mention context mismatch: %s", tk.Error)
	}
}

func TestEngineCancellationInterrupts(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	toolsDir := filepath.Join(tmp, "tools")
	// The plan orders tasks by tool Name; "AAA Slow" sorts first and sleeps,
	// "ZZZ Fast" must remain pending (never reached before the cancel).
	writeToolDef(t, dataDir, "aaa-slow", `{
	  "id":"aaa-slow","name":"AAA Slow","category":"audit","source":{"type":"manual"},
	  "executable":"s.ps1","interpreter":"powershell","default_context":"standard_user",
	  "tasks":[{"id":"aaa-run","name":"Slow Run","args":[],"timeout_seconds":60,"expect_exit_zero":true}]
	}`)
	writeToolScript(t, toolsDir, "aaa-slow", "s.ps1", "Start-Sleep -Seconds 30\n")
	writeToolDef(t, dataDir, "zzz-fast", `{
	  "id":"zzz-fast","name":"ZZZ Fast","category":"audit","source":{"type":"manual"},
	  "executable":"f.ps1","interpreter":"powershell","default_context":"standard_user",
	  "tasks":[{"id":"zzz-run","name":"Fast Run","args":[],"timeout_seconds":60,"expect_exit_zero":true}]
	}`)
	writeToolScript(t, toolsDir, "zzz-fast", "f.ps1", "'x' | Out-File (Join-Path (Get-Location) 'o.txt')\n")

	eng, c := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"aaa-slow", "zzz-fast"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = eng.Run(ctx, RunOptions{}); close(done) }()
	time.Sleep(1200 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not return after cancel")
	}

	if c.Status != model.CampaignInterrupted {
		t.Fatalf("campaign must be INTERRUPTED, got %s", c.Status)
	}
	if s := findTask(c, "aaa-run").Status; s != model.StatusCancelled {
		t.Fatalf("running task should be CANCELLED, got %s", s)
	}
	if s := findTask(c, "zzz-run").Status; s != model.StatusPending {
		t.Fatalf("unreached task should stay PENDING, got %s", s)
	}
}

func TestEngineResumeAndSelectiveRerun(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	toolsDir := filepath.Join(tmp, "tools")
	outDir := filepath.Join(tmp, "out")
	writeToolDef(t, dataDir, "counter", `{
	  "id":"counter","name":"Counter","category":"audit","source":{"type":"manual"},
	  "executable":"counter.ps1","interpreter":"powershell","default_context":"standard_user",
	  "tasks":[{"id":"counter-run","name":"Counter Run","args":[],"timeout_seconds":60,"output_globs":["out.txt"],"expect_exit_zero":true}]
	}`)
	// Each run appends to runs.txt OUTSIDE the task working dir: a new attempt
	// starts with a clean working dir (the old one is kept as .attempt-N).
	runsFile := filepath.Join(tmp, "runs.txt")
	writeToolScript(t, toolsDir, "counter", "counter.ps1",
		"Add-Content -LiteralPath '"+runsFile+"' -Value 'run'\n\"x\" | Out-File (Join-Path (Get-Location) 'out.txt')\nexit 0\n")

	eng, c := newTestEngine(t, dataDir, toolsDir, outDir, []string{"counter"})
	tk := findTask(c, "counter-run")

	// First run.
	if err := eng.Run(context.Background(), RunOptions{}); err != nil {
		t.Fatal(err)
	}
	if tk.Status != model.StatusCompleted {
		t.Fatalf("first run status = %s", tk.Status)
	}
	if n := lineCount(runsFile); n != 1 {
		t.Fatalf("after first run, runs=%d want 1", n)
	}

	// Resume: completed task must be skipped (not re-executed).
	if err := eng.Run(context.Background(), RunOptions{Resume: true}); err != nil {
		t.Fatal(err)
	}
	if n := lineCount(runsFile); n != 1 {
		t.Fatalf("resume re-ran a completed task: runs=%d want 1", n)
	}

	// Selective rerun: explicitly re-run the task.
	if err := eng.Run(context.Background(), RunOptions{Only: []string{"counter-run"}}); err != nil {
		t.Fatal(err)
	}
	if n := lineCount(runsFile); n != 2 {
		t.Fatalf("selective rerun did not re-execute: runs=%d want 2", n)
	}
	if tk.Status != model.StatusCompleted {
		t.Fatalf("after rerun status = %s", tk.Status)
	}
}

func lineCount(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(strings.TrimRight(string(b), "\r\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

func TestEngineDryRunExecutesNothing(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	toolsDir := filepath.Join(tmp, "tools")
	writeToolDef(t, dataDir, "faketool", `{
	  "id":"faketool","name":"Fake Tool","category":"audit","source":{"type":"manual"},
	  "executable":"fake.ps1","interpreter":"powershell","default_context":"standard_user",
	  "tasks":[{"id":"fake-run","name":"Fake Run","args":[],"output_globs":["out.txt"],"expect_exit_zero":true}]
	}`)
	writeToolScript(t, toolsDir, "faketool", "fake.ps1", "\"x\" | Out-File (Join-Path (Get-Location) 'out.txt')\n")

	outDir := filepath.Join(tmp, "out")
	eng, c := newTestEngine(t, dataDir, toolsDir, outDir, []string{"faketool"})
	var infos int
	eng.OnEvent = func(ev Event) {
		if ev.Type == EvInfo {
			infos++
		}
	}
	_ = eng.Run(context.Background(), RunOptions{DryRun: true})

	tk := findTask(c, "fake-run")
	if tk.Status != model.StatusPending {
		t.Fatalf("dry-run should not change status, got %s", tk.Status)
	}
	if infos == 0 {
		t.Fatal("expected dry-run preview events")
	}
}

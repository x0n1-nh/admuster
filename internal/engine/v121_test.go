package engine

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

// Regression tests for the v1.2.1 corrective release.
// Only synthetic data and simulated processes are used.

const simDef = `{
  "id":"simtool","name":"Sim Tool","category":"audit","source":{"type":"manual"},
  "executable":"sim.ps1","interpreter":"powershell","default_context":"standard_user",
  "tasks":[{"id":"sim-run","name":"Sim Run","args":[],"timeout_seconds":60,"output_globs":["out.txt"],"expect_exit_zero":true}]
}`

// A task the preflight marked not runnable is recorded BLOCKED
// with its reason and is never launched; a plan with only blocked tasks ends
// FAILED but still runs to completion (diagnostic report possible).
func TestEnginePreflightBlockedTaskNeverLaunched(t *testing.T) {
	tmp := t.TempDir()
	dataDir, toolsDir := filepath.Join(tmp, "data"), filepath.Join(tmp, "tools")
	writeToolDef(t, dataDir, "simtool", simDef)
	marker := filepath.Join(tmp, "launched.txt")
	writeToolScript(t, toolsDir, "simtool", "sim.ps1", "'x' | Out-File -FilePath '"+marker+"'\nexit 0\n")

	eng, c := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"simtool"})
	blocked := map[string]string{"sim-run": "MISSING DEPENDENCY: PowerShell module ActiveDirectory is not installed"}

	// Dry-run reports it as not runnable and executes nothing.
	var infos []string
	eng.OnEvent = func(ev Event) {
		if ev.Type == EvInfo {
			infos = append(infos, ev.Message)
		}
	}
	if err := eng.Run(context.Background(), RunOptions{DryRun: true, Blocked: blocked}); err != nil {
		t.Fatal(err)
	}
	if len(infos) != 1 || !strings.Contains(infos[0], "NOT RUNNABLE") {
		t.Fatalf("dry-run should flag the task as not runnable, got %v", infos)
	}
	if findTask(c, "sim-run").Status != model.StatusPending {
		t.Fatal("dry-run must not change task state")
	}

	if err := eng.Run(context.Background(), RunOptions{Blocked: blocked}); err != nil {
		t.Fatal(err)
	}
	tk := findTask(c, "sim-run")
	if tk.Status != model.StatusBlocked || !strings.HasPrefix(tk.Error, "preflight: MISSING DEPENDENCY") {
		t.Fatalf("status=%s error=%q", tk.Status, tk.Error)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a preflight-blocked task was launched")
	}
	if c.Status != model.CampaignFailed {
		t.Fatalf("campaign status = %s, want FAILED", c.Status)
	}

	// Once the prerequisite is fixed, Resume runs it (the resume flow).
	if err := eng.Run(context.Background(), RunOptions{Resume: true}); err != nil {
		t.Fatal(err)
	}
	if tk.Status != model.StatusFailed && tk.Status != model.StatusCompleted {
		t.Fatalf("resume did not attempt the task: %s", tk.Status)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("resume should have launched the previously blocked task")
	}
}

func TestWillRun(t *testing.T) {
	done := &model.Task{ID: "a", Enabled: true, Status: model.StatusCompleted}
	failed := &model.Task{ID: "b", Enabled: true, Status: model.StatusFailed}
	manual := &model.Task{ID: "c", Enabled: true, Manual: true}
	off := &model.Task{ID: "d", Enabled: false}
	cases := []struct {
		t    *model.Task
		opts RunOptions
		want bool
	}{
		{done, RunOptions{}, true},
		{done, RunOptions{Resume: true}, false},
		{failed, RunOptions{Resume: true}, true},
		{done, RunOptions{Only: []string{"a"}}, true},
		{failed, RunOptions{Only: []string{"a"}}, false},
		{failed, RunOptions{Skip: []string{"b"}}, false},
		{manual, RunOptions{}, false},
		{off, RunOptions{}, false},
	}
	for i, cs := range cases {
		if got := WillRun(cs.t, nil, cs.opts); got != cs.want {
			t.Errorf("case %d: WillRun=%v want %v", i, got, cs.want)
		}
	}
}

// A failing PowerShell tool gets a synthetic diagnostic
// (the real message, not just the exit code); the stderr evidence stays
// verbatim; every captured line is one JSONL record with a per-stream seq.
func TestEngineFailureDiagnosticAndJSONLSequence(t *testing.T) {
	tmp := t.TempDir()
	dataDir, toolsDir := filepath.Join(tmp, "data"), filepath.Join(tmp, "tools")
	writeToolDef(t, dataDir, "simtool", simDef)
	writeToolScript(t, toolsDir, "simtool", "sim.ps1",
		"$ErrorActionPreference = 'Stop'\nWrite-Output 'starting synthetic collector'\n"+
			"throw 'ActiveDirectory module not available. Install RSAT-AD-PowerShell or provide the portable module.'\n")

	eng, c := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"simtool"})
	var logBuf bytes.Buffer
	eng.Log = logx.NewWriter(&logBuf, logx.LevelDebug, eng.Redactor)
	if err := eng.Run(context.Background(), RunOptions{}); err != nil {
		t.Fatal(err)
	}
	tk := findTask(c, "sim-run")
	if tk.Status != model.StatusFailed || tk.ExitCode == 0 {
		t.Fatalf("status=%s exit=%d", tk.Status, tk.ExitCode)
	}
	if !strings.HasPrefix(tk.Error, "non-zero exit code") {
		t.Fatalf("classification should stay the exit code: %q", tk.Error)
	}
	want := "ActiveDirectory module not available. Install RSAT-AD-PowerShell or provide the portable module."
	if tk.Diagnostic != want {
		t.Fatalf("diagnostic = %q\nwant %q", tk.Diagnostic, want)
	}
	stderr, err := os.ReadFile(filepath.Join(tk.WorkingDir, "sim-run.stderr.log"))
	if err != nil || !strings.Contains(string(stderr), "CategoryInfo") {
		t.Fatalf("stderr evidence must be preserved verbatim: %v\n%s", err, stderr)
	}

	var seqStderr []float64
	var haveDiag bool
	for _, ln := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		var e logx.Entry
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", ln, err)
		}
		if e.Fields["stream"] == "stderr" {
			seqStderr = append(seqStderr, e.Fields["seq"].(float64))
		}
		if e.Message == "task diagnostic" && e.Fields["diagnostic"] == want {
			haveDiag = true
		}
	}
	if len(seqStderr) < 2 {
		t.Fatalf("expected a multi-line PowerShell error record, got %d stderr lines", len(seqStderr))
	}
	for i, s := range seqStderr {
		if int(s) != i+1 {
			t.Fatalf("stderr seq not contiguous: %v", seqStderr)
		}
	}
	if !haveDiag {
		t.Fatal("missing single-record 'task diagnostic' entry in JSONL")
	}
}

// "No administrative rights" at setup changes the plan: admin
// contexts become their non-admin equivalent and the change is recorded.
func TestPlanRestrictAdminDowngrades(t *testing.T) {
	cat, err := catalog.Load("", false)
	if err != nil {
		t.Fatal(err)
	}
	c := &model.Campaign{Client: "Synth", ID: "X", Domain: "corp.example", DomainController: "dc01.corp.example",
		OutputDir: filepath.Join(t.TempDir(), "out")}
	sel := []string{shippedtest.Address, shippedtest.Release} // Address defaults to domain_admin
	ctxs := map[string]model.ExecContext{}
	for _, def := range cat.Tools {
		if def.ID == shippedtest.Release {
			ctxs[def.Tasks[0].ID] = model.CtxLocalAdmin
		}
	}
	withAdmin, err := BuildPlan(PlanInput{Campaign: c, Catalog: cat, SelectedTools: sel, Contexts: ctxs})
	if err != nil {
		t.Fatal(err)
	}
	noAdmin, err := BuildPlan(PlanInput{Campaign: c, Catalog: cat, SelectedTools: sel, Contexts: ctxs, RestrictAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range withAdmin {
		if tk.PlanNote != "" {
			t.Fatalf("no downgrade expected with admin available: %s", tk.PlanNote)
		}
	}
	for _, tk := range noAdmin {
		if tk.Context.NeedsAdmin() {
			t.Fatalf("task %s kept admin context %s", tk.ID, tk.Context)
		}
		switch tk.ToolID {
		case shippedtest.Address:
			if tk.Context != model.CtxDomainUser || tk.PlanNote == "" {
				t.Fatalf(shippedtest.Address+": ctx=%s note=%q", tk.Context, tk.PlanNote)
			}
		case shippedtest.Release:
			if tk.Context != model.CtxStandardUser || tk.PlanNote == "" {
				t.Fatalf(shippedtest.Release+": ctx=%s note=%q", tk.Context, tk.PlanNote)
			}
		}
	}
}

// A synthetic password supplied to a credentialed task,
// echoed by the (simulated) tool on stdout and stderr, must not appear in ANY
// persistent artifact — campaign.json, logs, captured output, summary,
// manifest, validation, nor inside the standard archive. The test first
// asserts the artifacts exist and that the secret really reached the tool, so
// an empty search cannot pass vacuously.
func TestSyntheticPasswordAbsentFromAllArtifacts(t *testing.T) {
	const secret = "Synth-Pa55w0rd-7f3a91"
	const archivePw = "Synth-Archive-Pa55-c4e2"
	tmp := t.TempDir()
	dataDir, toolsDir := filepath.Join(tmp, "data"), filepath.Join(tmp, "tools")
	outDir := filepath.Join(tmp, "campaign")
	writeToolDef(t, dataDir, "credtool", `{
	  "id":"credtool","name":"Cred Tool","category":"inventory","source":{"type":"manual"},
	  "executable":"cred.exe","default_context":"domain_user",
	  "tasks":[{"id":"cred-run","name":"Cred Run","args":["-u","{{username}}","-p","{{password}}","-o","{{workdir}}"],
	            "timeout_seconds":60,"output_globs":["result.csv"],"expect_exit_zero":true}]
	}`)
	writeToolScript(t, toolsDir, "credtool", "cred.exe", "synthetic placeholder binary")

	eng, c := newTestEngine(t, dataDir, toolsDir, outDir, []string{"credtool"})
	layout := output.NewLayout(outDir)
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	logger, err := logx.New(layout.ExecutionLog(), logx.LevelDebug, eng.Redactor)
	if err != nil {
		t.Fatal(err)
	}
	eng.Log = logger
	eng.CredFunc = func(model.ExecContext) (*privilege.Credential, error) {
		return &privilege.Credential{Username: `CORP\synthetic.user`, Password: secret}, nil
	}
	reached := false
	eng.Runner = func(_ context.Context, s privilege.Spec, onLine privilege.LineFunc) (privilege.Result, error) {
		reached = strings.Contains(strings.Join(s.Args, " "), secret) && s.Cred != nil && s.Cred.Password == secret
		echo := "binding as synthetic.user with password " + secret
		_ = os.WriteFile(s.StdoutLog, []byte(echo+"\r\n"), 0o644)
		_ = os.WriteFile(s.StderrLog, []byte("warning: "+echo+"\r\n"), 0o644)
		onLine("stdout", echo)
		onLine("stderr", "warning: "+echo)
		_ = os.WriteFile(filepath.Join(s.WorkingDir, "result.csv"), []byte("SamAccountName\nsynthetic.user\n"), 0o644)
		return privilege.Result{ExitCode: 0, Mode: "simulated"}, nil
	}
	if err := eng.Run(context.Background(), RunOptions{}); err != nil {
		t.Fatal(err)
	}
	_ = logger.Close()
	if !reached {
		t.Fatal("the synthetic secret never reached the tool: the test would be vacuous")
	}
	tk := findTask(c, "cred-run")
	if tk.Status != model.StatusCompleted {
		t.Fatalf("status=%s err=%s", tk.Status, tk.Error)
	}

	// Finalization as the UI does it.
	vr := []output.ValidationResult{output.ValidateTask(tk, tk.WorkingDir)}
	_ = layout.WriteValidation(vr)
	_ = layout.WriteToolVersions(nil, nil)
	_ = layout.WriteChecklist(c)
	_ = layout.WriteSummary(output.SummaryInput{Campaign: c, Validation: vr, ArchiveName: "campaign.zip", LogsPath: layout.LogsDir()})
	if _, err := layout.BuildManifest(); err != nil {
		t.Fatal(err)
	}
	plainZip := filepath.Join(tmp, "campaign.zip")
	if _, err := output.CreateArchive(outDir, plainZip, ""); err != nil {
		t.Fatal(err)
	}
	encZip := filepath.Join(tmp, "campaign.aes256.zip")
	if _, err := output.CreateArchive(outDir, encZip, archivePw); err != nil {
		t.Fatal(err)
	}

	// Non-vacuous: the expected artifacts exist.
	required := []string{"campaign.json", "summary.md", "SHA256SUMS.txt", "validation.json",
		"manual-checklist.md", "tool-versions.json", filepath.Join("logs", "execution.jsonl"),
		filepath.Join(tk.WorkingDir, "cred-run.stdout.log"), filepath.Join(tk.WorkingDir, "cred-run.stderr.log")}
	for _, r := range required {
		p := r
		if !filepath.IsAbs(p) {
			p = filepath.Join(outDir, r)
		}
		fi, err := os.Stat(p)
		if err != nil || fi.Size() == 0 {
			t.Fatalf("expected non-empty artifact %s: %v", r, err)
		}
	}
	so, _ := os.ReadFile(filepath.Join(tk.WorkingDir, "cred-run.stdout.log"))
	if !strings.Contains(string(so), "binding as synthetic.user") {
		t.Fatal("captured stdout lost its non-secret content")
	}

	scanned := 0
	check := func(name string, b []byte) {
		scanned++
		for _, needle := range []string{secret, archivePw} {
			if bytes.Contains(b, []byte(needle)) {
				t.Errorf("secret found in %s", name)
			}
		}
	}
	_ = filepath.Walk(tmp, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || strings.HasPrefix(p, toolsDir) || strings.HasPrefix(p, dataDir) {
			return nil
		}
		b, _ := os.ReadFile(p)
		check(p, b)
		return nil
	})
	zr, err := zip.OpenReader(plainZip)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		check("zip:"+f.Name, b)
	}
	if scanned < 15 {
		t.Fatalf("only %d files scanned: artifact set unexpectedly small", scanned)
	}
}

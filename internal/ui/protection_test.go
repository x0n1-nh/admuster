package ui

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/config"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/protection"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

const (
	probeActive   = `{"wsc_ok":true,"products":[{"displayName":"Windows Defender","productState":397568}],"mp_module":true,"mp_ok":true,"realtime":true}`
	probeInactive = `{"wsc_ok":true,"products":[],"mp_module":false}`
)

// host is a startupHost whose protection query answers with the given output.
func host(probe string, interactive bool, calls *int) startupHost {
	return startupHost{
		read: func(context.Context) model.ProtectionRecord {
			*calls++
			return protection.Evaluate([]byte(probe), nil)
		},
		interactive: interactive,
		out:         io.Discard,
	}
}

func scripted(input string) *prompter {
	return &prompter{r: bufio.NewReader(strings.NewReader(input)), style: testStyle}
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range list {
		out = append(out, e.Name())
	}
	return out
}

// The guard comes first: a refused start leaves the program folder as it was.
func TestStartupRefusalWritesNothing(t *testing.T) {
	silence(t)
	for name, probe := range map[string]string{"active": probeActive, "unknown": "garbage"} {
		base, calls := t.TempDir(), 0
		a, err := newApp("test", filepath.Join(base, "admuster.exe"), StartOptions{}, host(probe, false, &calls), scripted(""))
		if !errors.Is(err, protection.ErrRefused) || a != nil || calls != 1 {
			t.Fatalf("%s: app=%v err=%v calls=%d", name, a != nil, err, calls)
		}
		if got := entries(t, base); len(got) != 0 {
			t.Fatalf("%s: a refused start wrote %v", name, got)
		}
	}
}

func TestStartupInactiveStartsAndKeepsTheRecord(t *testing.T) {
	silence(t)
	base, calls := t.TempDir(), 0
	a, err := newApp("test", filepath.Join(base, "x.exe"), StartOptions{}, host(probeInactive, false, &calls), scripted(""))
	if err != nil {
		t.Fatal(err)
	}
	if a.protection == nil || a.protection.State != model.ProtectionInactive || a.protection.Override != nil {
		t.Fatalf("record = %+v", a.protection)
	}
	if len(entries(t, base)) == 0 {
		t.Fatal("startup did not continue")
	}
}

// The phrase is read from the same input the menus use, so nothing is lost.
func TestStartupTypedPhrase(t *testing.T) {
	silence(t)
	base, calls := t.TempDir(), 0
	a, err := newApp("test", filepath.Join(base, "x.exe"), StartOptions{}, host(probeActive, true, &calls),
		scripted(protection.ConfirmPhrase+"\nnext answer\n"))
	if err != nil {
		t.Fatal(err)
	}
	if a.protection.Override == nil || a.protection.Override.Method != protection.MethodTyped {
		t.Fatalf("override = %+v", a.protection.Override)
	}
	if next := a.p.line(""); next != "next answer" {
		t.Fatalf("the menu would read %q", next)
	}
}

func TestStartupAckFlag(t *testing.T) {
	silence(t)
	base, calls := t.TempDir(), 0
	a, err := newApp("test", filepath.Join(base, "x.exe"), StartOptions{ProtectionAck: true}, host(probeActive, false, &calls), scripted(""))
	if err != nil {
		t.Fatal(err)
	}
	if a.protection.Override == nil || a.protection.Override.Method != protection.MethodFlag {
		t.Fatalf("override = %+v", a.protection.Override)
	}
	if got := read(t, filepath.Join(base, "config", "protection-overrides.jsonl")); !strings.Contains(got, protection.MethodFlag) {
		t.Fatalf("the override is not on disk at startup:\n%s", got)
	}
}

func writeConfig(t *testing.T, base, body string) {
	t.Helper()
	dir := filepath.Join(base, "config")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestStartupDemoModeReportsButStarts(t *testing.T) {
	silence(t)
	base, calls := t.TempDir(), 0
	writeConfig(t, base, `{"demo_mode":true}`)
	a, err := newApp("test", filepath.Join(base, "x.exe"), StartOptions{}, host(probeActive, false, &calls), scripted(""))
	if err != nil || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	if !a.protection.DemoMode || a.protection.State != model.ProtectionActive || a.protection.Override != nil {
		t.Fatalf("record = %+v", a.protection)
	}
}

// The acknowledgement can only come from the command line, never from a file
// left in the program folder.
func TestStartupAckCannotComeFromTheConfigFile(t *testing.T) {
	silence(t)
	base, calls := t.TempDir(), 0
	writeConfig(t, base, `{"protection_ack":true,"protection-ack":true,"ProtectionAck":true}`)
	_, err := newApp("test", filepath.Join(base, "x.exe"), StartOptions{}, host(probeActive, false, &calls), scripted(""))
	if !errors.Is(err, protection.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
}

func overriddenApp(t *testing.T, input string) (*App, *model.Campaign) {
	t.Helper()
	a := testApp(t, input)
	rec := protection.Evaluate([]byte(probeActive), nil)
	rec.Override = &model.ProtectionOverride{Method: protection.MethodFlag, At: time.Now()}
	a.protection = &rec
	dir := filepath.Join(t.TempDir(), "campaign")
	c := &model.Campaign{Client: "Synth", ID: "P-1", Domain: "synth.test", DomainController: "dc.synth.test", OutputDir: dir,
		Tasks: []*model.Task{{ID: "t1", ToolID: shippedtest.Builtin, ToolName: "RSAT", Name: "Inventory", Enabled: true,
			Status: model.StatusPending, Context: model.CtxStandardUser, WorkingDir: filepath.Join(dir, "tools", shippedtest.Builtin, "t1")}}}
	return a, c
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A run (here with its task blocked, so nothing is launched) leaves the state
// and the override in the campaign file, the log, the environment record and
// both reports.
func TestRunEvidenceCarriesProtection(t *testing.T) {
	silence(t)
	a, c := overriddenApp(t, "\n")
	if err := a.runCampaign(c, engine.RunOptions{Blocked: map[string]string{"t1": "test"}}); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{
		"campaign.json":        `"method": "--protection-ack"`,
		"environment.json":     `"startup_protection"`,
		"summary.md":           "PROTECTION OVERRIDE",
		"manual-checklist.md":  "PROTECTION OVERRIDE",
		"logs/execution.jsonl": "startup protection state: OVERRIDDEN",
	} {
		if got := read(t, filepath.Join(c.OutputDir, filepath.FromSlash(file))); !strings.Contains(got, want) {
			t.Errorf("%s lacks %q:\n%s", file, want, got)
		}
	}
}

func TestSavedCampaignCarriesProtection(t *testing.T) {
	silence(t)
	a, c := overriddenApp(t, "3\n") // "Save campaign and return to menu"
	if err := a.proceedNew(c, nil); err != nil {
		t.Fatal(err)
	}
	saved, err := config.LoadCampaign(c.OutputDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Protection) != 1 || saved.Protection[0].Override == nil || saved.Protection[0].Actions[0] != "save" {
		t.Fatalf("protection = %+v", saved.Protection)
	}
}

// Re-finalising in a later, clean session keeps the earlier override on record.
func TestRefinalizeAddsItsSessionAndKeepsTheOverride(t *testing.T) {
	silence(t)
	a, c := overriddenApp(t, "\n")
	protection.Attach(c, a.protection, "run")
	clean := protection.Evaluate([]byte(probeInactive), nil)
	clean.CheckedAt = a.protection.CheckedAt.Add(time.Hour)
	a.protection = &clean
	if err := os.MkdirAll(c.OutputDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := a.resumeAction(c, 2); err != nil {
		t.Fatal(err)
	}
	saved, err := config.LoadCampaign(c.OutputDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Protection) != 2 || saved.Protection[0].Override == nil || saved.Protection[1].Actions[0] != "re-finalize" {
		t.Fatalf("protection = %+v", saved.Protection)
	}
	if !strings.Contains(read(t, filepath.Join(c.OutputDir, "summary.md")), "PROTECTION OVERRIDE") {
		t.Fatal("the summary lost the override label")
	}
}

// The record is part of the very first write of a run: here the run stops right
// after it, because the tools folder cannot be created.
func TestRunRecordsBeforeAnythingElseCanFail(t *testing.T) {
	silence(t)
	a, c := overriddenApp(t, "")
	if err := os.MkdirAll(c.OutputDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.OutputDir, "tools"), []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.runCampaign(c, engine.RunOptions{}); err == nil {
		t.Fatal("the run should have failed")
	}
	if got := read(t, filepath.Join(c.OutputDir, "campaign.json")); !strings.Contains(got, protection.MethodFlag) {
		t.Fatalf("campaign.json lacks the override:\n%s", got)
	}
}

// Changing the verbosity of a campaign rewrites its file: the session is noted.
func TestVerbosityChangeRecordsTheSession(t *testing.T) {
	silence(t)
	a, c := overriddenApp(t, "")
	if err := config.SaveCampaign(c); err != nil {
		t.Fatal(err)
	}
	// folder, "Change console verbosity", Verbose, "Back"
	a.p = scripted(c.OutputDir + "\n5\n2\n6\n")
	if err := a.resumeCampaign(); err != nil {
		t.Fatal(err)
	}
	saved, err := config.LoadCampaign(c.OutputDir)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Verbosity != "verbose" || len(saved.Protection) != 1 || saved.Protection[0].Override == nil {
		t.Fatalf("verbosity=%q protection=%+v", saved.Verbosity, saved.Protection)
	}
}

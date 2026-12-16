package ui

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/config"
	"github.com/x0n1-nh/admuster/internal/defender"
	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/preflight"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

func init() { shippedtest.Use() }

// testApp builds an App over the embedded catalog with scripted input.
func testApp(t *testing.T, input string) *App {
	t.Helper()
	cat, err := catalog.Load("", false)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	return &App{
		Version: "test",
		Paths:   config.Paths{Base: base, ToolsDir: filepath.Join(base, "tools"), CacheDir: filepath.Join(base, "cache"), DataDir: filepath.Join(base, "data")},
		Config:  &model.AppConfig{OfflineMode: true, DefaultTimeoutSecs: 60},
		Catalog: cat,
		p:       scripted(input),
		// The real probe takes seconds on Windows; no test reads its answer.
		defenderCheck: func(context.Context) *defender.Status {
			return &defender.Status{Errors: []string{"not read in tests"}}
		},
	}
}

func silence(t *testing.T) {
	t.Helper()
	old := os.Stdout
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = devnull
	t.Cleanup(func() { os.Stdout = old; devnull.Close() })
}

// Custom starts from an EMPTY selection (it used to pre-select the
// five recommended tools), while Standard keeps its preset.
func TestCustomProfileStartsEmpty(t *testing.T) {
	silence(t)
	a := testApp(t, "\n") // confirm the preset as shown
	custom := a.Catalog.Profile("Custom")
	if custom == nil {
		t.Fatal("Custom profile missing")
	}
	sel, omitted := a.selectTools(*custom)
	if len(sel) != 0 {
		t.Fatalf("Custom must start empty, got %v", sel)
	}
	if len(omitted) == 0 {
		t.Fatal("recommended tools not selected should be reported")
	}

	a = testApp(t, "\n")
	standard := *a.Catalog.Profile("Standard")
	left := 0
	for _, d := range a.Catalog.Tools {
		if d.Mandatory && !slices.Contains(standard.Tools, d.ID) {
			left++
		}
	}
	sel, omitted = a.selectTools(standard)
	if len(sel) != len(standard.Tools) || len(sel) == 0 || len(omitted) != left {
		t.Fatalf("Standard preset: sel=%v omitted=%v, want %v and %d left out", sel, omitted, standard.Tools, left)
	}
}

// Individual selection: toggling one item in Custom selects exactly that tool.
func TestCustomProfileIndividualSelection(t *testing.T) {
	silence(t)
	a := testApp(t, "")
	idx := -1
	for i, d := range a.Catalog.Tools {
		if d.ID == shippedtest.Builtin {
			idx = i + 1
		}
	}
	if idx < 0 {
		t.Fatal(shippedtest.Builtin + " not in catalog")
	}
	a.p = &prompter{r: bufio.NewReader(strings.NewReader(itoa(idx) + "\n\n"))}
	sel, _ := a.selectTools(*a.Catalog.Profile("Custom"))
	if len(sel) != 1 || sel[0] != shippedtest.Builtin {
		t.Fatalf("expected only "+shippedtest.Builtin+", got %v", sel)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// All selected tools missing -> the preflight
// blocks every task -> NO credential prompt is needed before "running".
func TestMissingToolsNeedNoCredentials(t *testing.T) {
	silence(t)
	a := testApp(t, "")
	c := &model.Campaign{Client: "Synth", ID: "S-1", Domain: "corp.example", DomainController: "dc01.corp.example",
		OutputDir: filepath.Join(t.TempDir(), "out"), HasAdmin: true}
	tasks, err := engine.BuildPlan(engine.PlanInput{Campaign: c, Catalog: a.Catalog,
		SelectedTools: a.Catalog.Profile("Standard").Tools, DefaultTimeout: 60})
	if err != nil {
		t.Fatal(err)
	}
	c.Tasks = tasks
	if len(a.credentialContexts(c, engine.RunOptions{})) == 0 {
		t.Fatal("precondition: the Standard plan has credentialed tasks")
	}
	tm := toolmgr.New(a.Paths.ToolsDir, a.Paths.CacheDir, true, nil) // empty tools dir
	checks := preflight.New(tm).Tasks(c.Tasks, a.Catalog.Tool, false)
	runnable, blocked := preflight.Counts(checks)
	if runnable != 0 || blocked == 0 {
		t.Fatalf("all tools missing: runnable=%d blocked=%d", runnable, blocked)
	}
	opts := engine.RunOptions{Blocked: preflight.BlockedReasons(checks)}
	if got := a.credentialContexts(c, opts); len(got) != 0 {
		t.Fatalf("credentials would be requested for blocked tasks: %v", got)
	}
}

// Resume must not ask credentials for tasks already completed.
func TestResumeCredentialsOnlyForRemainingTasks(t *testing.T) {
	c := &model.Campaign{Tasks: []*model.Task{
		{ID: "a", Enabled: true, Context: model.CtxDomainAdmin, Status: model.StatusCompleted},
		{ID: "b", Enabled: true, Context: model.CtxDomainUser, Status: model.StatusFailed},
		{ID: "c", Enabled: true, Context: model.CtxStandardUser, Status: model.StatusFailed},
	}}
	got := testApp(t, "").credentialContexts(c, engine.RunOptions{Resume: true})
	if len(got) != 1 || got[0] != model.CtxDomainUser {
		t.Fatalf("got %v, want only Domain User", got)
	}
}

// The campaign's verbosity is preserved on resume; v1.2.0 campaigns
// (no stored verbosity) fall back to the application setting.
func TestCampaignVerbosityPreserved(t *testing.T) {
	cfg := &model.AppConfig{Verbosity: "normal"}
	if v := campaignVerbosity(&model.Campaign{Verbosity: "debug"}, cfg); v != "debug" {
		t.Fatalf("got %s, want debug", v)
	}
	if v := campaignVerbosity(&model.Campaign{}, cfg); v != "normal" {
		t.Fatalf("got %s, want fallback normal", v)
	}
	if v := campaignVerbosity(&model.Campaign{}, &model.AppConfig{}); v != "normal" {
		t.Fatalf("got %s, want default normal", v)
	}
}

// Archive naming makes the format visible.
func TestArchivePathNaming(t *testing.T) {
	base := filepath.Join("C:", "camp", "Acme_X")
	cases := map[[2]bool]string{
		{false, false}: base + ".zip",
		{true, false}:  base + ".partial.zip",
		{false, true}:  base + ".aes256.zip",
		{true, true}:   base + ".partial.aes256.zip",
	}
	for k, want := range cases {
		if got := archivePath(base, k[0], k[1]); got != want {
			t.Errorf("partial=%v enc=%v: got %s want %s", k[0], k[1], got, want)
		}
	}
}

// The standard ZIP is the default; AES needs an explicit choice and a
// confirmed password; a mismatch falls back to the standard ZIP.
func TestChooseArchivePassword(t *testing.T) {
	silence(t)
	if pw, ok := testApp(t, "\n").chooseArchivePassword(); pw != "" || !ok {
		t.Fatal("default must be the standard ZIP")
	}
	if pw, ok := testApp(t, "2\nSynth-Pass-123\nSynth-Pass-123\n").chooseArchivePassword(); pw != "Synth-Pass-123" || !ok {
		t.Fatalf("AES with confirmed password: got %q %v", pw, ok)
	}
	// An unconfirmed password never ends in a silent standard ZIP: with no more
	// answers the safe choice is to write no archive.
	if pw, ok := testApp(t, "2\nA-1-long-enough\nB-2-long-enough\nA-1-long-enough\nB-2-long-enough\n").chooseArchivePassword(); pw != "" || ok {
		t.Fatalf("unconfirmed password must not produce an archive: got %q %v", pw, ok)
	}
	// The standard ZIP after a failed attempt needs an explicit choice (2).
	if pw, ok := testApp(t, "2\n\n2\n").chooseArchivePassword(); pw != "" || !ok {
		t.Fatalf("explicit standard ZIP after a failed attempt: got %q %v", pw, ok)
	}
}

// Compatibility: a campaign.json written by v1.2.0 (no verbosity, plan_note,
// diagnostic, omitted_recommended fields) loads and resumes correctly.
func TestV120CampaignCompatibility(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "campaign_v120.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "campaign.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := config.LoadCampaign(dir)
	if err != nil {
		t.Fatalf("v1.2.0 campaign failed to load: %v", err)
	}
	if c.Status != model.CampaignFailed || len(c.Tasks) != 1 || c.Verbosity != "" {
		t.Fatalf("unexpected load result: status=%s tasks=%d verbosity=%q", c.Status, len(c.Tasks), c.Verbosity)
	}
	tk := c.Tasks[0]
	if !engine.WillRun(tk, nil, engine.RunOptions{Resume: true}) {
		t.Fatal("failed v1.2.0 task must be resumable")
	}
	if v := campaignVerbosity(c, &model.AppConfig{Verbosity: "verbose"}); v != "verbose" {
		t.Fatalf("fallback verbosity = %s", v)
	}
	// Round-trip: saving keeps the original data and adds nothing secret.
	c.OutputDir = dir
	if err := config.SaveCampaign(c); err != nil {
		t.Fatal(err)
	}
	c2, err := config.LoadCampaign(dir)
	if err != nil || c2.Tasks[0].Error != tk.Error || c2.Tasks[0].Context != model.CtxStandardUser {
		t.Fatalf("round-trip mismatch: %v", err)
	}
}

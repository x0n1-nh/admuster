package output

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
)

// The summary shows the synthetic cause next to
// the classification, points to the full evidence, lists preflight-blocked
// tasks with their reason, and states the archive format.
func TestSummaryShowsCauseEvidenceBlockedAndFormat(t *testing.T) {
	root := t.TempDir()
	l := NewLayout(root)
	if err := l.Ensure(); err != nil {
		t.Fatal(err)
	}
	wd := l.TaskWorkDir("golf", "golf-inventory")
	if err := os.MkdirAll(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wd, "golf-inventory.stderr.log"), []byte(psRecord), 0o644)
	c := &model.Campaign{Client: "Synth", ID: "S-1", OutputDir: root, Status: model.CampaignFailed,
		OmittedRecommended: []string{"AlphaCheck"},
		Tasks: []*model.Task{
			{ID: "golf-inventory", ToolID: "golf", ToolName: "Golf", Name: "Golf inventory", Enabled: true,
				Status: model.StatusFailed, ExitCode: 1, WorkingDir: wd, Error: "non-zero exit code 1",
				Diagnostic: "ActiveDirectory module not available."},
			{ID: "sh", ToolID: "bravo", ToolName: "BravoCollect", Name: "Collection", Enabled: true,
				Status: model.StatusBlocked, Error: "preflight: MISSING TOOL: BravoCollect.exe not found in the tool folder",
				PlanNote: "planned as Domain User instead of Domain Administrator: no administrative rights declared at setup (results may be partial)"},
		}}
	for _, enc := range []bool{false, true} {
		if err := l.WriteSummary(SummaryInput{Campaign: c, ArchiveName: "x.zip", Encrypted: enc}); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(l.SummaryFile())
		s := string(b)
		for _, want := range []string{
			"non-zero exit code 1",
			"Cause (from tool output): ActiveDirectory module not available.",
			"Full evidence: `tools/golf/golf-inventory/golf-inventory.stderr.log`",
			"**Collection** (blocked): preflight: MISSING TOOL",
			"## Plan adjustments",
			"## Recommended tools NOT selected",
		} {
			if !strings.Contains(s, want) {
				t.Fatalf("summary missing %q:\n%s", want, s)
			}
		}
		fmtLine := "standard ZIP, extractable natively by Windows Explorer"
		if enc {
			fmtLine = "Windows Explorer cannot extract it"
		}
		if !strings.Contains(s, fmtLine) {
			t.Fatalf("encrypted=%v: summary missing format line %q", enc, fmtLine)
		}
	}
}

// Every artifact listed in SHA256SUMS.txt is present and
// its hash matches; the manifest has no unparsable line.
func TestManifestEntriesMatchFiles(t *testing.T) {
	root := t.TempDir()
	l := NewLayout(root)
	if err := l.Ensure(); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"summary.md":                "# synthetic\n",
		"validation.json":           "[]\n",
		"tools/golf/t/accounts.csv": "SamAccountName\nsynthetic.user\n",
		"tools/golf/t/t.stderr.log": "",
		"logs/execution.jsonl":      "{}\n",
	}
	for n, body := range files {
		p := filepath.Join(root, filepath.FromSlash(n))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.BuildManifest(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(l.ManifestFile())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	seen := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		ln := sc.Text()
		if strings.TrimSpace(ln) == "" {
			continue
		}
		parts := strings.SplitN(ln, "  ", 2)
		if len(parts) != 2 || len(parts[0]) != 64 {
			t.Fatalf("unparsable manifest line %q", ln)
		}
		got, err := FileSHA256(filepath.Join(root, filepath.FromSlash(parts[1])))
		if err != nil {
			t.Fatalf("manifest lists missing file %s", parts[1])
		}
		if !strings.EqualFold(got, parts[0]) {
			t.Fatalf("hash mismatch for %s", parts[1])
		}
		seen++
	}
	if seen < len(files) {
		t.Fatalf("manifest covers %d files, expected at least %d", seen, len(files))
	}
}

// A task that was never launched is NOT_RUN, not INVALID.
func TestValidateTaskNotRun(t *testing.T) {
	for _, st := range []model.Status{model.StatusBlocked, model.StatusSkipped, model.StatusPending} {
		r := ValidateTask(&model.Task{ID: "x", Status: st, OutputGlobs: []string{"*.csv"}}, t.TempDir())
		if r.Verdict != VerdictNotRun || r.Valid {
			t.Fatalf("%s: verdict=%s", st, r.Verdict)
		}
	}
	r := ValidateTask(&model.Task{ID: "x", Status: model.StatusFailed, OutputGlobs: []string{"*.csv"}}, t.TempDir())
	if r.Verdict != VerdictInvalid {
		t.Fatalf("failed run with no output: verdict=%s, want INVALID", r.Verdict)
	}
}

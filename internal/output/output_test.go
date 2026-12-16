package output

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
)

func TestValidateTaskValidWhenAllGlobsSatisfied(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "report.html"), []byte("<html>ok</html>"), 0o644)
	os.WriteFile(filepath.Join(dir, "data.xml"), []byte("<root/>"), 0o644)
	task := &model.Task{ID: "x", OutputGlobs: []string{"*.html", "*.xml"}}
	res := ValidateTask(task, dir)
	if res.Verdict != VerdictValid || !res.Valid {
		t.Fatalf("expected VALID, got %s (%s)", res.Verdict, res.Note)
	}
}

func TestValidateTaskPartialWhenSomeGlobsMissing(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "report.html"), []byte("<html>ok</html>"), 0o644)
	task := &model.Task{ID: "x", OutputGlobs: []string{"*.html", "*.xml"}}
	res := ValidateTask(task, dir)
	if res.Verdict != VerdictPartial {
		t.Fatalf("expected PARTIAL, got %s", res.Verdict)
	}
}

func TestValidateTaskEmptyWhenZeroSize(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "out.csv"), []byte{}, 0o644)
	task := &model.Task{ID: "x", OutputGlobs: []string{"*.csv"}}
	res := ValidateTask(task, dir)
	if res.Verdict != VerdictEmpty {
		t.Fatalf("expected EMPTY, got %s", res.Verdict)
	}
}

func TestValidateTaskInvalidFormat(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "out.zip"), []byte("not a zip"), 0o644)
	task := &model.Task{ID: "x", OutputGlobs: []string{"*.zip"}}
	res := ValidateTask(task, dir)
	// Present but wrong format → not VALID (EMPTY/INVALID).
	if res.Valid || res.Verdict == VerdictValid {
		t.Fatalf("bad-format file should not be VALID, got %s", res.Verdict)
	}
}

func TestValidateTaskMissingOutput(t *testing.T) {
	dir := t.TempDir()
	task := &model.Task{ID: "x", OutputGlobs: []string{"*.xml"}}
	res := ValidateTask(task, dir)
	if res.Verdict != VerdictInvalid {
		t.Fatalf("expected INVALID when no output present, got %s", res.Verdict)
	}
}

func TestValidateTaskNoGlobIsUnverified(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "stdout.log"), []byte("output"), 0o644)
	task := &model.Task{ID: "x"}
	res := ValidateTask(task, dir)
	if res.Verdict != VerdictUnverified || res.Valid {
		t.Fatalf("no declared outputs must be UNVERIFIED (not auto-valid), got %s valid=%v", res.Verdict, res.Valid)
	}
}

func TestLayoutEnsureFailsOnUnwritableParent(t *testing.T) {
	tmp := t.TempDir()
	// Make a regular file, then try to root a campaign dir *under* that file.
	blocker := filepath.Join(tmp, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := NewLayout(filepath.Join(blocker, "campaign"))
	if err := l.Ensure(); err == nil {
		t.Fatal("expected Ensure to fail when the parent path is a file")
	}
}

func TestArchiveIncludesSummaryAndManifestCoversThem(t *testing.T) {
	root := t.TempDir()
	l := NewLayout(root)
	if err := l.Ensure(); err != nil {
		t.Fatal(err)
	}
	// Metadata + summary are written BEFORE the manifest/archive in the real
	// finalize order; emulate that here.
	os.WriteFile(l.SummaryFile(), []byte("# summary\n"), 0o644)
	os.WriteFile(l.ValidationFile(), []byte(`{"results":[]}`), 0o644)
	os.MkdirAll(filepath.Join(l.ToolsDir(), "x", "run"), 0o755)
	os.WriteFile(filepath.Join(l.ToolsDir(), "x", "run", "out.txt"), []byte("data"), 0o644)

	entries, err := l.BuildManifest()
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, e := range entries {
		have[e.Rel] = true
	}
	if !have["summary.md"] || !have["validation.json"] {
		t.Fatalf("manifest must cover summary.md and validation.json; got %v", entries)
	}

	dest := filepath.Join(t.TempDir(), "c.zip")
	if _, err := CreateArchive(root, dest, ""); err != nil {
		t.Fatal(err)
	}
	r, err := zip.OpenReader(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	inZip := map[string]bool{}
	for _, f := range r.File {
		inZip[f.Name] = true
	}
	for _, want := range []string{"summary.md", "validation.json", "SHA256SUMS.txt"} {
		if !inZip[want] {
			t.Fatalf("%s must be inside the archive", want)
		}
	}
}

func TestManifestAndArchive(t *testing.T) {
	root := t.TempDir()
	// Populate campaign dir.
	os.MkdirAll(filepath.Join(root, "tools", "alpha"), 0o755)
	os.WriteFile(filepath.Join(root, "tools", "alpha", "a.xml"), []byte("data"), 0o644)
	os.WriteFile(filepath.Join(root, "environment.json"), []byte("{}"), 0o644)

	l := NewLayout(root)
	entries, err := l.BuildManifest()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < 2 {
		t.Fatalf("expected >=2 manifest entries, got %d", len(entries))
	}
	if _, err := os.Stat(l.ManifestFile()); err != nil {
		t.Fatalf("manifest not written: %v", err)
	}

	dest := filepath.Join(t.TempDir(), "campaign.zip")
	res, err := CreateArchive(root, dest, "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verified {
		t.Fatalf("archive not verified: %s", res.Note)
	}
	if res.SHA256 == "" {
		t.Fatal("archive hash missing")
	}
	// Reopen and ensure the manifest is inside.
	r, err := zip.OpenReader(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	found := false
	for _, f := range r.File {
		if f.Name == "SHA256SUMS.txt" {
			found = true
		}
	}
	if !found {
		t.Fatal("manifest not included in archive")
	}
	// Sidecar hash file exists.
	if _, err := os.Stat(dest + ".sha256"); err != nil {
		t.Fatalf("sha256 sidecar missing: %v", err)
	}
}

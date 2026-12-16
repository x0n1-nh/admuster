package output

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
)

// Confirmation tests for the 1.2.1 audit. Each test
// states the CORRECT behaviour, so it fails while the defect is present.

// An empty folder that happens to match an expected name is not
// an output.
func TestAuditEmptyMatchingFolderIsNotValid(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "Output"), 0o755); err != nil {
		t.Fatal(err)
	}
	task := &model.Task{ID: "x", OutputGlobs: []string{"Output"}}
	if res := ValidateTask(task, dir); res.Valid {
		t.Fatalf("an empty folder was accepted as a valid output (verdict %s)", res.Verdict)
	}
}

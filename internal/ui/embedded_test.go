package ui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

func carriedApp(t *testing.T, input string) *App {
	t.Helper()
	a := testApp(t, input)
	cat, err := catalog.Load(a.Paths.DataDir, false)
	if err != nil {
		t.Fatal(err)
	}
	a.Catalog = cat
	return a
}

func carriedOnDisk(a *App) bool {
	_, err := os.Stat(filepath.Join(a.Paths.ToolsDir, shippedtest.Carried, a.Catalog.Tool(shippedtest.Carried).Executable))
	return err == nil
}

// Pressing Enter through the acquisition step must not put the script on disk.
func TestAcquiringACarriedScriptNeedsItsOwnYes(t *testing.T) {
	a := carriedApp(t, "\n\n")
	out := printed(t, func() { a.ensureToolsReady(context.Background(), []string{shippedtest.Carried}, true) })
	if !strings.Contains(out, "antivirus") || !strings.Contains(out, "[y/N]") || carriedOnDisk(a) {
		t.Fatalf("on disk=%v output:\n%s", carriedOnDisk(a), out)
	}
}

// With both confirmations it goes through the verified install, offline too. The
// pin is broken here so that nothing is really written.
func TestAcquiringACarriedScriptUsesTheVerifiedInstall(t *testing.T) {
	a := carriedApp(t, "y\ny\n")
	a.Catalog.Tool(shippedtest.Carried).Source.SHA256 = strings.Repeat("0", 64)
	out := printed(t, func() { a.ensureToolsReady(context.Background(), []string{shippedtest.Carried}, true) })
	if !strings.Contains(out, "INTEGRITY CHECK FAILED") || carriedOnDisk(a) {
		t.Fatalf("output:\n%s", out)
	}
}

// The Tool Manager's download entry gives the same warning and needs the same yes.
func TestDownloadingACarriedScriptFromTheToolManagerAsksFirst(t *testing.T) {
	a := carriedApp(t, "")
	entry := 0
	for i, d := range a.Catalog.Tools {
		if d.ID == shippedtest.Carried {
			entry = i + 1
		}
	}
	a = carriedApp(t, fmt.Sprintf("%d\n\n\n", entry))
	out := printed(t, func() { a.downloadTool(a.toolManager()) })
	if !strings.Contains(out, "antivirus") || !strings.Contains(out, "Not written") || carriedOnDisk(a) {
		t.Fatalf("on disk=%v output:\n%s", carriedOnDisk(a), out)
	}
}

// An earlier import under another file name: the campaign step cannot replace it,
// so it says where that is done instead of asking to write and then refusing.
func TestAcquiringACarriedScriptOverAnImportedCopyPointsToTheToolManager(t *testing.T) {
	a := carriedApp(t, "y\ny\n")
	own := filepath.Join(t.TempDir(), "own-copy.ps1")
	if err := os.WriteFile(own, []byte("# operator's copy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := a.toolManager().ImportPortable(a.Catalog.Tool(shippedtest.Carried), own, "mine"); err != nil {
		t.Fatal(err)
	}
	out := printed(t, func() { a.ensureToolsReady(context.Background(), []string{shippedtest.Carried}, true) })
	if !strings.Contains(out, "Tool Manager > Download / update") || strings.Contains(out, "Write it to disk") || carriedOnDisk(a) {
		t.Fatalf("output:\n%s", out)
	}
}

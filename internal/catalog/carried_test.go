package catalog

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

// Writing it to disk raises antivirus alerts: that happens only when the
// operator asks for this tool, never as part of starting the program.
func TestACarriedScriptIsNotWrittenToDiskAtStartup(t *testing.T) {
	c, err := Load("", false)
	if err != nil {
		t.Fatal(err)
	}
	carried := c.Tool(shippedtest.Carried).Executable
	content := string(EmbeddedToolFile(shippedtest.Carried, carried))
	if content == "" {
		t.Fatal("the script is not carried")
	}
	dir := t.TempDir()
	if err := c.MaterializeScripts(dir); err != nil {
		t.Fatal(err)
	}
	written := 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			written++
			if b, _ := os.ReadFile(p); string(b) == content || strings.EqualFold(d.Name(), carried) {
				t.Errorf("written at startup: %s", p)
			}
		}
		return nil
	})
	if written == 0 || EmbeddedScript(carried) != nil {
		t.Fatalf("scripts written=%d", written)
	}
}

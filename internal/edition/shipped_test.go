package edition

import (
	"io/fs"
	"strings"
	"testing"

	assets "github.com/x0n1-nh/admuster"
	"github.com/x0n1-nh/admuster/internal/catalog"
)

// The other tests may run on a made-up catalogue. This one looks at what the
// program really carries: the public edition has no tool, no script and only the
// profile that starts empty; another edition has tools.
func TestWhatThisEditionCarries(t *testing.T) {
	b, err := fs.ReadFile(assets.FS, "data/EDITION")
	if err != nil {
		t.Fatal(err)
	}
	name, _, _ := strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	c, err := catalog.Load("", false)
	if err != nil || len(c.Warnings) != 0 {
		t.Fatalf("%v %q", err, c.Warnings)
	}
	if name != "public" {
		if len(c.Tools) == 0 || DetectedAs() == "" {
			t.Errorf("edition %q: %d tools, detected as %q", name, len(c.Tools), DetectedAs())
		}
		return
	}
	if len(c.Tools) != 0 || len(c.Profiles) != 1 || c.Profiles[0].Name != "Custom" || len(c.Profiles[0].Tools) != 0 || DetectedAs() != "" {
		t.Errorf("%d tools, profiles %+v, detected as %q", len(c.Tools), c.Profiles, DetectedAs())
	}
	var files []string
	if err := fs.WalkDir(assets.FS, "data", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(files, " "); got != "data/EDITION data/THIRD-PARTY-NOTICES.md data/profiles/profiles.json" {
		t.Errorf("files carried: %s", got)
	}
}

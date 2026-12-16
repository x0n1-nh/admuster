package catalog

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	assets "github.com/x0n1-nh/admuster"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

var (
	newSHA   = strings.Repeat("ab", 32)
	approval = time.Date(2026, 12, 8, 17, 30, 0, 0, time.FixedZone("local", 3600))
)

func loadTool(t *testing.T, dir, id string) *model.ToolDef {
	t.Helper()
	c, err := Load(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Warnings) != 0 {
		t.Fatalf("warnings: %v", c.Warnings)
	}
	def := c.Tool(id)
	if def == nil {
		t.Fatalf("no tool %s", id)
	}
	return def
}

func toolFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "tools", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range m {
		m[i] = filepath.Base(m[i])
	}
	return m
}

// Only the pin moves: tasks, arguments and everything else stay as they were.
func TestApprovePinWritesAnOverrideThatOnlyMovesThePin(t *testing.T) {
	for _, id := range []string{shippedtest.Release, shippedtest.Newer, shippedtest.Fixed} {
		dir := t.TempDir()
		before := loadTool(t, dir, id)
		got, err := ApprovePin(dir, id, before.Source, "v99.0.0", newSHA, approval)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		after := loadTool(t, dir, id)
		if !reflect.DeepEqual(got, after) {
			t.Fatalf("%s: returned definition differs from what is on disk", id)
		}
		s := after.Source
		if s.Tag != "v99.0.0" || s.SHA256 != newSHA || !s.ApprovedByOperator || s.ApprovedAt != "2026-12-08T17:30:00+01:00" {
			t.Fatalf("%s: source = %+v", id, s)
		}
		want := *before
		want.Source.Tag, want.Source.SHA256 = s.Tag, s.SHA256
		want.Source.ApprovedByOperator, want.Source.ApprovedAt = true, s.ApprovedAt
		if !reflect.DeepEqual(&want, after) {
			t.Fatalf("%s: more than the pin changed:\n%+v\n%+v", id, want, *after)
		}
		if f := toolFiles(t, dir); len(f) != 1 || f[0] != id+".json" {
			t.Fatalf("%s: files = %v", id, f)
		}
		body, _ := os.ReadFile(filepath.Join(dir, "tools", id+".json"))
		host, _ := os.Hostname()
		names := []string{host}
		if u, err := user.Current(); err == nil {
			names = append(names, u.Username, u.HomeDir)
		}
		for _, n := range names {
			if n != "" && strings.Contains(string(body), n) {
				t.Fatalf("%s: the file names the host or the user (%q)", id, n)
			}
		}
		// The shipped pattern is a regular expression and must survive unchanged.
		if after.Source.AssetPattern != before.Source.AssetPattern {
			t.Fatalf("%s: asset pattern changed", id)
		}
	}
}

// An operator's own edits in the on-disk file are kept.
func TestApprovePinKeepsOperatorEdits(t *testing.T) {
	dir := t.TempDir()
	def := loadTool(t, dir, shippedtest.Newer)
	def.Tasks[0].Args = []string{"-c", "less"}
	writeDef(t, dir, shippedtest.Newer+".json", def)
	shown := loadTool(t, dir, shippedtest.Newer)
	if _, err := ApprovePin(dir, shippedtest.Newer, shown.Source, "v99.0.0", newSHA, approval); err != nil {
		t.Fatal(err)
	}
	if got := loadTool(t, dir, shippedtest.Newer).Tasks[0].Args; !reflect.DeepEqual(got, []string{"-c", "less"}) {
		t.Fatalf("args = %v", got)
	}
}

func TestApprovePinRefusals(t *testing.T) {
	dir := t.TempDir()
	src := func(id string) model.Source { return loadTool(t, dir, id).Source }
	stale := src(shippedtest.Newer)
	stale.Tag = "v0.0.1"
	cases := []struct {
		name, id string
		shown    model.Source
		tag, sha string
	}{
		{"url tool", shippedtest.Address, src(shippedtest.Address), "v2", newSHA},
		{"manual tool", shippedtest.ByHand, src(shippedtest.ByHand), "v2", newSHA},
		{"builtin tool", shippedtest.Builtin, src(shippedtest.Builtin), "v2", newSHA},
		{"unknown tool", "nothing", model.Source{}, "v2", newSHA},
		{"no version", shippedtest.Newer, src(shippedtest.Newer), "", newSHA},
		{"short hash", shippedtest.Newer, src(shippedtest.Newer), "v99.0.0", "abcd"},
		{"not hex", shippedtest.Newer, src(shippedtest.Newer), "v99.0.0", strings.Repeat("zz", 32)},
		{"definition changed since it was shown", shippedtest.Newer, stale, "v99.0.0", newSHA},
	}
	for _, c := range cases {
		if _, err := ApprovePin(dir, c.id, c.shown, c.tag, c.sha, approval); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
	if f := toolFiles(t, dir); len(f) != 0 {
		t.Fatalf("a refused pin wrote %v", f)
	}
}

// Another file for the same tool that loads later would win over the new pin:
// say so and leave the folder as it was.
func TestApprovePinDetectsAShadowingFile(t *testing.T) {
	for _, existing := range []bool{false, true} {
		dir := t.TempDir()
		def := loadTool(t, dir, shippedtest.Newer)
		writeDef(t, dir, "zz-"+shippedtest.Newer+".json", def)
		var original []byte
		if existing {
			writeDef(t, dir, shippedtest.Newer+".json", def)
			original, _ = os.ReadFile(filepath.Join(dir, "tools", shippedtest.Newer+".json"))
		}
		before := toolFiles(t, dir)
		_, err := ApprovePin(dir, shippedtest.Newer, def.Source, "v99.0.0", newSHA, approval)
		if err == nil {
			t.Fatalf("existing=%v: a pin that has no effect was reported as set", existing)
		}
		if got := toolFiles(t, dir); !reflect.DeepEqual(got, before) {
			t.Fatalf("existing=%v: files %v, were %v", existing, got, before)
		}
		if existing {
			now, _ := os.ReadFile(filepath.Join(dir, "tools", shippedtest.Newer+".json"))
			if string(now) != string(original) {
				t.Fatal("the previous file was not put back")
			}
		}
	}
}

func writeDef(t *testing.T, dir, name string, def *model.ToolDef) {
	t.Helper()
	b, err := json.MarshalIndent(def, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tools", name), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// Writing the pin must not destroy what is already in the file.
func TestApprovePinDoesNotDestroyTheExistingFile(t *testing.T) {
	for name, body := range map[string]func(def model.ToolDef) []byte{
		"defines another tool": func(def model.ToolDef) []byte {
			def.ID = "my-custom"
			b, _ := json.Marshal(def)
			return b
		},
		"holds a field the program does not know": func(def model.ToolDef) []byte {
			b, _ := json.Marshal(def)
			return append([]byte(`{"_my_note":"keep me",`), b[1:]...)
		},
	} {
		dir := t.TempDir()
		def := loadTool(t, "", shippedtest.Newer)
		content := body(*def)
		path := filepath.Join(dir, "tools", shippedtest.Newer+".json")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ApprovePin(dir, shippedtest.Newer, def.Source, "v99.0.0", newSHA, approval); err == nil {
			t.Errorf("%s: overwritten", name)
		}
		if got, _ := os.ReadFile(path); string(got) != string(content) {
			t.Errorf("%s: the file changed", name)
		}
	}
}

// The files shipped in data\tools must all be acceptable to rewrite.
func TestApprovePinAcceptsEveryShippedDefinition(t *testing.T) {
	cat, err := Load("", false)
	if err != nil {
		t.Fatal(err)
	}
	moved := 0
	for _, def := range cat.Tools {
		if def.Source.Type != model.SourceGitHubRelease {
			continue
		}
		shipped, err := fs.ReadFile(assets.FS, "data/tools/"+def.ID+".json")
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "tools", def.ID+".json")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, shipped, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ApprovePin(dir, def.ID, def.Source, "v99.0.0", newSHA, approval); err != nil {
			t.Errorf("%s: %v", def.ID, err)
		}
		moved++
	}
	if moved != 3 {
		t.Fatalf("release tools checked: %d", moved)
	}
}

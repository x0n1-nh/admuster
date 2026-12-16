package integration

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

const script = "synthetic script"

type fixture struct {
	*testing.T
	*Store
	base string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	base := t.TempDir()
	return &fixture{t, &Store{
		PluginsDir:    filepath.Join(base, "plugins"),
		ApprovalsPath: filepath.Join(base, "config", "integrations.json"),
		Tools:         toolmgr.New(filepath.Join(base, "tools"), filepath.Join(base, "cache"), true, nil),
		Taken:         func(id string) bool { return id == "alpha" || id == "alpha-check" },
	}, base}
}

func (f *fixture) write(rel, body string) string {
	f.Helper()
	p := filepath.Join(f.base, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		f.Fatal(err)
	}
	return p
}

// definition is the good example for the script above, under another id if given.
func (f *fixture) definition(id string) string {
	s := good(f.T)
	s = strings.ReplaceAll(s, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", fmt.Sprintf("%x", sha256.Sum256([]byte(script))))
	return strings.ReplaceAll(s, `"example-rootdse`, `"`+id)
}

func (f *fixture) must(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

func (f *fixture) state(id string) Entry {
	f.Helper()
	for _, e := range f.List() {
		if e.ID == id {
			return e
		}
	}
	f.Fatalf("no integration %q", id)
	return Entry{}
}

func (f *fixture) expect(id string, want State, why string) {
	f.Helper()
	if e := f.state(id); e.State != want || !strings.Contains(e.Why, why) {
		f.Fatalf("%s is %q (%s), want %q (%s)", id, e.State, e.Why, want, why)
	}
}

const id = "example-rootdse"

// imported has the definition and the tool's file in place, not approved.
func imported(t *testing.T) *fixture {
	f := newFixture(t)
	_, err := f.Import(f.write("in/def.json", f.definition(id)))
	f.must(err)
	f.must(f.ImportTool(id, f.write("in/rootdse (1).ps1", script)))
	return f
}

func approved(t *testing.T) *fixture {
	f := imported(t)
	r, err := f.Review(id)
	f.must(err)
	f.must(f.Approve(r, id, time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)))
	f.expect(id, Approved, "")
	return f
}

// usable is the list of usable tools alone.
func (f *fixture) usable() []*model.ToolDef {
	defs, _ := f.Usable()
	return defs
}

func (f *fixture) check() error {
	def := &model.ToolDef{}
	if defs := f.usable(); len(defs) == 1 {
		def = defs[0]
	} else {
		d, err := Parse([]byte(f.definition(id)))
		f.must(err)
		def = d.ToolDef(fmt.Sprintf("%x", sha256.Sum256([]byte(f.definition(id)))))
	}
	return f.Check(&model.Task{ID: "example-rootdse-read", ToolID: id, DefinitionSHA256: def.Integration.DefinitionSHA256}, def)
}

func TestNothingIsCreatedByLooking(t *testing.T) {
	f := newFixture(t)
	if l := f.List(); len(l) != 0 || len(f.usable()) != 0 {
		t.Fatalf("%v", l)
	}
	if left, _ := os.ReadDir(f.base); len(left) != 0 {
		t.Fatalf("created %v", left)
	}
}

func TestImportDoesNotApprove(t *testing.T) {
	f := newFixture(t)
	e, err := f.Import(f.write("in/def.json", f.definition(id)))
	f.must(err)
	if e.State != NotApproved || len(f.usable()) != 0 {
		t.Fatalf("%+v", e)
	}
	f.expect(id, NotApproved, "file is not imported")
	if _, err := f.Review(id); err == nil {
		t.Fatal("it can be reviewed without the tool's file")
	}
	f.must(f.ImportTool(id, f.write("in/x.ps1", script)))
	f.expect(id, NotApproved, "not reviewed")
	if err := f.check(); err == nil {
		t.Fatal("it could be started")
	}
	if _, err := os.Stat(f.ApprovalsPath); err == nil {
		t.Fatal("importing wrote the approvals file")
	}
}

func TestImportRefusals(t *testing.T) {
	f := imported(t)
	for name, c := range map[string]struct{ def, want string }{
		"same id again":         {f.definition(id), "already"},
		"id of a shipped tool":  {strings.Replace(f.definition("other"), `"id": "other"`, `"id": "alpha"`, 1), "already used"},
		"task of a shipped one": {strings.Replace(f.definition("other"), `"other-read"`, `"alpha-check"`, 1), "already used"},
		"task of another one":   {strings.Replace(f.definition("other"), `"other-read"`, `"example-rootdse-read"`, 1), "already used"},
		"broken":                {"{", "JSON"},
		"too large":             {strings.Repeat("x", MaxDefinitionSize+1), "larger"},
	} {
		if _, err := f.Import(f.write("in/x.json", c.def)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	if l, _ := os.ReadDir(f.PluginsDir); len(l) != 1 {
		t.Fatalf("a refused import left something: %v", l)
	}
}

func TestToolFileMustBeTheOneOfTheDefinition(t *testing.T) {
	f := newFixture(t)
	_, err := f.Import(f.write("in/def.json", f.definition(id)))
	f.must(err)
	if err := f.ImportTool(id, f.write("in/x.ps1", script+" ")); err == nil {
		t.Fatal("another file was accepted")
	}
	f.expect(id, NotApproved, "file is not imported")
}

func TestApprovalNeedsTheID(t *testing.T) {
	f := imported(t)
	r, err := f.Review(id)
	f.must(err)
	for _, typed := range []string{"", "y", "yes", "EXAMPLE-ROOTDSE", id + "x"} {
		if err := f.Approve(r, typed, time.Now()); err == nil {
			t.Errorf("%q approved it", typed)
		}
	}
	f.expect(id, NotApproved, "")
	f.must(f.Approve(r, " "+id+" ", time.Now()))
	f.expect(id, Approved, "")
	defs := f.usable()
	if len(defs) != 1 || defs[0].Integration.ApprovedAt == "" {
		t.Fatalf("usable = %+v", defs)
	}
	if err := f.check(); err != nil {
		t.Fatal(err)
	}
}

// linkFolder makes a link to a folder. On Windows a normal user cannot make
// symbolic links but can make junctions, so that is the one to worry about.
func linkFolder(target, link string) error {
	if runtime.GOOS != "windows" {
		return os.Symlink(target, link)
	}
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		return fmt.Errorf("mklink: %w: %s", err, out)
	}
	return nil
}

// A tool's or a definition's folder that is itself a link is not followed.
func TestLinkedFoldersAreNotFollowed(t *testing.T) {
	f := approved(t)
	tool := filepath.Join(f.base, "tools", id)
	f.must(os.Rename(tool, filepath.Join(f.base, "elsewhere")))
	f.must(linkFolder(filepath.Join(f.base, "elsewhere"), tool))
	f.expect(id, Changed, "link")

	f = approved(t)
	def := filepath.Join(f.base, "plugins", id)
	f.must(os.Rename(def, filepath.Join(f.base, "elsewhere")))
	f.must(linkFolder(filepath.Join(f.base, "elsewhere"), def))
	f.expect(id, Broken, "link")
	f.must(f.Remove(id, false))
	if _, err := os.Stat(filepath.Join(f.base, "elsewhere", "integration.json")); err != nil {
		t.Fatal("removing the link deleted what it points to")
	}
}

// What the operator approves is what was on the screen.
func TestApprovalOfSomethingThatChangedSinceTheReview(t *testing.T) {
	for name, change := range map[string]func(f *fixture){
		"definition": func(f *fixture) { f.write("plugins/"+id+"/integration.json", f.definition(id)+"\n") },
		"new file":   func(f *fixture) { f.write("tools/"+id+"/evil.dll", "x") },
	} {
		f := imported(t)
		r, err := f.Review(id)
		f.must(err)
		change(f)
		if err := f.Approve(r, id, time.Now()); err == nil {
			t.Errorf("%s: approved", name)
		}
		f.expect(id, NotApproved, "")
	}
}

// The record beside the tool says which file was imported; it is a plain file,
// so the script itself is compared as well.
func TestApprovalNeedsTheImportedFile(t *testing.T) {
	f := imported(t)
	f.write("tools/"+id+"/rootdse.ps1", "something else")
	if _, err := f.Review(id); err == nil || !strings.Contains(err.Error(), "not the file the definition names") {
		t.Fatalf("err = %v", err)
	}
	f = imported(t)
	f.must(os.Remove(filepath.Join(f.base, "tools", id, ".admuster-tool.json")))
	if _, err := f.Review(id); err == nil {
		t.Fatal("a tool without a record can be reviewed")
	}
}

func TestAnyChangeWithdrawsTheApproval(t *testing.T) {
	dir := "tools/" + id + "/"
	for name, c := range map[string]struct {
		change func(f *fixture)
		why    string
	}{
		"definition":    {func(f *fixture) { f.write("plugins/"+id+"/integration.json", f.definition(id)+" ") }, "definition changed"},
		"tool":          {func(f *fixture) { f.write(dir+"rootdse.ps1", script+"!") }, "rootdse.ps1 changed"},
		"library added": {func(f *fixture) { f.write(dir+"evil.dll", "x") }, "new file: evil.dll"},
		"in a folder":   {func(f *fixture) { f.write(dir+"cache/deep/a.tmp", "x") }, "new file: cache/deep/a.tmp"},
		"removed":       {func(f *fixture) { f.must(os.Remove(filepath.Join(f.base, "tools", id, "rootdse.ps1"))) }, "rootdse.ps1 is missing"},
		"whole folder":  {func(f *fixture) { f.must(os.RemoveAll(filepath.Join(f.base, "tools", id))) }, "missing"},
		"a link": {func(f *fixture) {
			f.must(linkFolder(f.base, filepath.Join(f.base, "tools", id, "link")))
		}, "link"},
	} {
		t.Run(name, func(t *testing.T) {
			f := approved(t)
			before := f.usable()[0]
			c.change(f)
			f.expect(id, Changed, c.why)
			if len(f.usable()) != 0 {
				t.Error("still offered")
			}
			task := &model.Task{ID: "example-rootdse-read", ToolID: id, DefinitionSHA256: before.Integration.DefinitionSHA256}
			if err := f.Check(task, before); err == nil || !strings.Contains(err.Error(), c.why) {
				t.Errorf("the check before launch says %v", err)
			}
		})
	}
}

func TestAnnouncedFilesAreAllowed(t *testing.T) {
	f := approved(t)
	f.write("tools/"+id+"/cache/one.tmp", "x")
	f.expect(id, Approved, "")
	// One that was there at the review may change too.
	r, err := f.Review(id)
	f.must(err)
	if len(r.Allowed) != 1 || r.Allowed[0] != "cache/one.tmp" {
		t.Fatalf("allowed = %v", r.Allowed)
	}
	f.must(f.Approve(r, id, time.Now()))
	f.write("tools/"+id+"/cache/one.tmp", "y")
	f.expect(id, Approved, "")
}

func TestLaunchCheckComparesTheCampaign(t *testing.T) {
	f := approved(t)
	def := f.usable()[0]
	for name, task := range map[string]*model.Task{
		"no fingerprint":  {ID: "example-rootdse-read", ToolID: id},
		"old fingerprint": {ID: "example-rootdse-read", ToolID: id, DefinitionSHA256: strings.Repeat("0", 64)},
		"unknown task":    {ID: "other", ToolID: id, DefinitionSHA256: def.Integration.DefinitionSHA256},
		"a password": {ID: "example-rootdse-read", ToolID: id, DefinitionSHA256: def.Integration.DefinitionSHA256,
			Args: []string{"{{password}}"}},
	} {
		if err := f.Check(task, def); err == nil {
			t.Errorf("%s: it would be started", name)
		}
	}
	if f.Check(&model.Task{ID: "x", ToolID: id}, nil) == nil || f.Check(&model.Task{}, &model.ToolDef{ID: id}) == nil {
		t.Error("a tool without a definition would be started")
	}
}

func TestDisableAndEnable(t *testing.T) {
	f := approved(t)
	def := f.usable()[0]
	f.must(f.SetEnabled(id, false))
	f.expect(id, Disabled, "")
	if len(f.usable()) != 0 {
		t.Error("still offered")
	}
	if f.Check(&model.Task{ID: "example-rootdse-read", ToolID: id, DefinitionSHA256: def.Integration.DefinitionSHA256}, def) == nil {
		t.Error("it would be started")
	}
	f.must(f.SetEnabled(id, true))
	f.expect(id, Approved, "")
	if err := imported(t).SetEnabled(id, true); err == nil {
		t.Error("enabling approved it")
	}
}

func TestDamagedApprovalsApproveNothing(t *testing.T) {
	for name, body := range map[string]string{
		"cut off": `{"schema":1,"integrations":{"example-rootdse":{`, "empty": "", "a list": "[]", "other schema": `{"schema":2,"integrations":{}}`,
		"unknown field": `{"schema":1,"integrations":{},"all":true}`, "wrong type": `{"schema":1,"integrations":{"example-rootdse":true}}`,
	} {
		f := approved(t)
		f.write("config/integrations.json", body)
		f.expect(id, NotApproved, "integrations.json")
		if len(f.usable()) != 0 {
			t.Errorf("%s: still offered", name)
		}
		// A new approval works, and the damaged file is kept aside.
		r, err := f.Review(id)
		f.must(err)
		f.must(f.Approve(r, id, time.Now()))
		f.expect(id, Approved, "")
		if b, err := os.ReadFile(f.ApprovalsPath + ".damaged"); err != nil || string(b) != body {
			t.Errorf("%s: the damaged file was not kept (%v)", name, err)
		}
	}
	f := approved(t)
	f.must(os.Remove(f.ApprovalsPath))
	f.must(os.Mkdir(f.ApprovalsPath, 0o755))
	f.expect(id, NotApproved, "integrations.json")
}

func TestHandPlacedFolders(t *testing.T) {
	f := approved(t)
	f.write("plugins/by-hand/integration.json", f.definition("by-hand"))
	f.write("plugins/other-name/integration.json", f.definition("not-that-name"))
	f.write("plugins/broken/integration.json", "{")
	f.write("plugins/empty/readme.txt", "x")
	f.write("plugins/alpha/integration.json", strings.Replace(f.definition("zz"), `"id": "zz"`, `"id": "alpha"`, 1))
	f.write("plugins/loose-file.json", "x")
	f.expect("by-hand", NotApproved, "")
	f.expect("other-name", Broken, "not-that-name")
	f.expect("broken", Broken, "JSON")
	f.expect("empty", Broken, "")
	f.expect("alpha", Broken, "already used")
	f.expect(id, Approved, "") // the others do not touch it
	if got := f.usable(); len(got) != 1 || got[0].ID != id {
		t.Fatalf("usable = %v", got)
	}
}

// Which of two definitions owns a task id cannot be decided: neither runs.
func TestTwoIntegrationsWithTheSameTask(t *testing.T) {
	f := approved(t)
	def := f.usable()[0]
	f.write("plugins/twin/integration.json", strings.Replace(f.definition("twin"), `"twin-read"`, `"example-rootdse-read"`, 1))
	f.expect(id, Broken, "twin")
	f.expect("twin", Broken, id)
	if f.Check(&model.Task{ID: "example-rootdse-read", ToolID: id, DefinitionSHA256: def.Integration.DefinitionSHA256}, def) == nil {
		t.Error("it would be started")
	}
}

func TestExportCarriesNoApproval(t *testing.T) {
	f := approved(t)
	out := filepath.Join(f.base, "out")
	f.must(os.Mkdir(out, 0o755))
	path, err := f.Export(id, out)
	f.must(err)
	b, err := os.ReadFile(path)
	f.must(err)
	if string(b) != f.definition(id) {
		t.Fatal("the exported definition is not the approved one, byte for byte")
	}
	side, err := os.ReadFile(path + ".sha256")
	f.must(err)
	if want := fmt.Sprintf("%x  %s\n", sha256.Sum256(b), filepath.Base(path)); string(side) != want {
		t.Fatalf("sidecar %q, want %q", side, want)
	}
	if _, err := f.Export(id, out); err == nil {
		t.Error("it wrote over an existing file")
	}
	other := newFixture(t)
	_, err = other.Import(path)
	other.must(err)
	other.must(other.ImportTool(id, other.write("in/x.ps1", script)))
	other.expect(id, NotApproved, "")
	if _, err := imported(t).Export(id, out); err == nil {
		t.Error("an integration that is not approved was exported")
	}
}

func TestRemove(t *testing.T) {
	f := approved(t)
	f.must(f.Remove(id, false))
	if len(f.List()) != 0 {
		t.Fatal("still there")
	}
	if _, err := os.Stat(filepath.Join(f.base, "tools", id, "rootdse.ps1")); err != nil {
		t.Fatal("the tool's files were deleted without being asked for")
	}
	// The same definition again: the old approval must not come back.
	_, err := f.Import(f.write("in/def.json", f.definition(id)))
	f.must(err)
	f.expect(id, NotApproved, "")
	f.must(f.Remove(id, true))
	if _, err := os.Stat(filepath.Join(f.base, "tools", id)); err == nil {
		t.Fatal("the tool's files are still there")
	}
	for _, bad := range []string{"", ".", "..", "../config", "a/b", "never-there"} {
		if err := f.Remove(bad, true); err == nil {
			t.Errorf("Remove(%q) did something", bad)
		}
	}
	// A folder that took the name of a shipped tool: that tool's files are not ours.
	f.write("plugins/alpha/integration.json", "{")
	f.write("tools/alpha/AlphaCheck.exe", "x")
	if err := f.Remove("alpha", true); err == nil {
		t.Error("the files of a shipped tool would be deleted")
	}
	f.must(f.Remove("alpha", false))
}

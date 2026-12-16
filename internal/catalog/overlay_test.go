package catalog

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	assets "github.com/x0n1-nh/admuster"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

func init() { shippedtest.Use() }

// loadWith loads the shipped catalog over a folder holding one tool file.
func loadWith(t *testing.T, name, body string) *Catalog {
	t.Helper()
	dir := t.TempDir()
	putTool(t, dir, name, body)
	c, err := Load(dir, false)
	if err != nil {
		t.Fatalf("the program would not start: %v", err)
	}
	return c
}

func putTool(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tools", name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func warned(c *Catalog, parts ...string) bool {
	for _, w := range c.Warnings {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(w, p)
		}
		if all {
			return true
		}
	}
	return false
}

func shipped(t *testing.T, id string) *model.ToolDef {
	t.Helper()
	c, err := Load("", false)
	if err != nil || c.Tool(id) == nil {
		t.Fatalf("%s: %v", id, err)
	}
	return c.Tool(id)
}

// A file cannot add a tool.
func TestNewToolFileIsIgnored(t *testing.T) {
	c := loadWith(t, "extra.json", `{"id":"extra","name":"Extra","mandatory":true,"source":{"type":"manual"},"executable":"x.exe",
	  "default_context":"domain_admin","tasks":[{"id":"extra-run","name":"R","args":["-p","{{password}}"]}]}`)
	if c.Tool("extra") != nil || !warned(c, "extra.json", `"extra"`, "Integrations") {
		t.Fatalf("tool=%v warnings=%q", c.Tool("extra"), c.Warnings)
	}
}

// What decides which program runs, as whom and by whose
// hand stays as shipped, and a note says so.
func TestOnlyFourThingsCanBeChanged(t *testing.T) {
	for field, change := range map[string]func(d *model.ToolDef){
		"executable":       func(d *model.ToolDef) { d.Executable = "../../outside.exe" },
		"interpreter":      func(d *model.ToolDef) { d.Interpreter = "powershell" },
		"archive":          func(d *model.ToolDef) { d.Archive = !d.Archive },
		"mandatory":        func(d *model.ToolDef) { d.Mandatory = !d.Mandatory },
		"default_context":  func(d *model.ToolDef) { d.DefaultContext = model.CtxDomainAdmin },
		"requires_admin":   func(d *model.ToolDef) { d.RequiresAdmin = !d.RequiresAdmin },
		"bruteforce_addon": func(d *model.ToolDef) { d.BruteforceAddon = !d.BruteforceAddon },
		"requires":         func(d *model.ToolDef) { d.Requires = []model.Requirement{{Kind: "command", Name: "x"}} },
		"source.type":      func(d *model.ToolDef) { d.Source.Type = model.SourceBuiltin },
		"source.repo":      func(d *model.ToolDef) { d.Source.Repo = "someone/else" },
		"source.asset_pattern": func(d *model.ToolDef) {
			d.Source.AssetPattern = ".*"
		},
		"source.check_url": func(d *model.ToolDef) { d.Source.CheckURL = "https://example.org/x" },
		"manual":           func(d *model.ToolDef) { d.Tasks[0].Manual = !d.Tasks[0].Manual },
		"interactive":      func(d *model.ToolDef) { d.Tasks[0].Interactive = !d.Tasks[0].Interactive },
		"expect_exit_zero": func(d *model.ToolDef) { d.Tasks[0].ExpectExitZero = !d.Tasks[0].ExpectExitZero },
		"depends_on":       func(d *model.ToolDef) { d.Tasks[0].DependsOn = []string{"x"} },
	} {
		for _, id := range []string{shippedtest.Release, shippedtest.Manual, shippedtest.Watched, shippedtest.Address} {
			want := shipped(t, id)
			changed := shipped(t, id)
			change(changed)
			if reflect.DeepEqual(want, changed) {
				continue // this tool already is so
			}
			b, _ := json.Marshal(changed)
			c := loadWith(t, id+".json", string(b))
			if got := c.Tool(id); !reflect.DeepEqual(got, want) {
				t.Errorf("%s of %s was taken:\n%+v", field, id, got)
			}
			// What is simply absent from the file (a "manual" left out, for example)
			// stays as shipped too, and is not worth a note.
			if key := field[strings.LastIndex(field, ".")+1:]; strings.Contains(string(b), `"`+key+`":`) && !warned(c, id+".json", field) {
				t.Errorf("%s of %s: no note, warnings=%q", field, id, c.Warnings)
			}
		}
	}
}

func TestTasksOfAToolFile(t *testing.T) {
	want := shipped(t, shippedtest.Release)
	c := loadWith(t, shippedtest.Release+".json", `{"id":"`+shippedtest.Release+`","tasks":[{"id":"mine","name":"Mine","args":["--all"]}]}`)
	if !reflect.DeepEqual(c.Tool(shippedtest.Release), want) || !warned(c, `"mine"`) || !warned(c, shippedtest.ReleaseTask, "not in this file") {
		t.Fatalf("%+v %q", c.Tool(shippedtest.Release), c.Warnings)
	}
	// The same task twice: which one counts cannot be said.
	c = loadWith(t, shippedtest.Release+".json", `{"id":"`+shippedtest.Release+`","tasks":[{"id":"`+shippedtest.ReleaseTask+`","args":["--a"]},{"id":"`+shippedtest.ReleaseTask+`","args":["--b"]}]}`)
	if !reflect.DeepEqual(c.Tool(shippedtest.Release), want) || !warned(c, "twice") {
		t.Fatalf("%+v %q", c.Tool(shippedtest.Release), c.Warnings)
	}
}

// A file may hold only what it changes: the rest is not "different".
func TestShortToolFile(t *testing.T) {
	c := loadWith(t, shippedtest.Release+".json", "\xef\xbb\xbf"+`{"id":"`+shippedtest.Release+`","tasks":[{"id":"`+shipped(t, shippedtest.Release).Tasks[0].ID+`","args":["--only"],"timeout_seconds":77,"output_globs":["sub/*.txt"]}]}`)
	want := shipped(t, shippedtest.Release)
	want.Tasks[0].Args, want.Tasks[0].TimeoutSeconds, want.Tasks[0].OutputGlobs = []string{"--only"}, 77, []string{"sub/*.txt"}
	if len(c.Warnings) != 0 || !reflect.DeepEqual(c.Tool(shippedtest.Release), want) {
		t.Fatalf("%q\n%+v", c.Warnings, c.Tool(shippedtest.Release))
	}
	if reflect.DeepEqual(shipped(t, shippedtest.Release).Tasks, want.Tasks) {
		t.Fatal("the comparison proves nothing")
	}
}

func TestBadValuesOfTheFourThings(t *testing.T) {
	task := `{"id":"` + shippedtest.Release + `","tasks":[{"id":"` + shippedtest.ReleaseTask + `",%s}]}`
	source := `{"id":"` + shippedtest.Release + `","source":{"type":"github_release","repo":"` + shipped(t, shippedtest.Release).Source.Repo + `",%s}}`
	sha := strings.Repeat("ab", 32)
	for name, body := range map[string]string{
		"password in clear":      strings.Replace(task, "%s", `"args":["-p","Summer2031"]`, 1),
		"unknown placeholder":    strings.Replace(task, "%s", `"args":["{{nope}}"]`, 1),
		"negative timeout":       strings.Replace(task, "%s", `"timeout_seconds":-1`, 1),
		"output above":           strings.Replace(task, "%s", `"output_globs":["../*.html"]`, 1),
		"output above, backward": strings.Replace(task, "%s", `"output_globs":["a\\..\\..\\*.html"]`, 1),
		"output on a drive":      strings.Replace(task, "%s", `"output_globs":["C:\\Windows\\*.log"]`, 1),
		"output on a drive, rel": strings.Replace(task, "%s", `"output_globs":["C:x.log"]`, 1),
		"output from the root":   strings.Replace(task, "%s", `"output_globs":["/etc/*"]`, 1),
		"output on a share":      strings.Replace(task, "%s", `"output_globs":["\\\\host\\share\\*"]`, 1),
		"output, bad pattern":    strings.Replace(task, "%s", `"output_globs":["[a"]`, 1),
		"output, empty pattern":  strings.Replace(task, "%s", `"output_globs":[""]`, 1),
		"pin with no hash":       strings.Replace(source, "%s", `"tag":"9.9","sha256":""`, 1),
		"pin with a short hash":  strings.Replace(source, "%s", `"tag":"9.9","sha256":"abcd"`, 1),
		"pin with no version":    strings.Replace(source, "%s", `"tag":"","sha256":"`+sha+`"`, 1),
		"version that hides":     strings.Replace(source, "%s", `"tag":"9.9\u202e","sha256":"`+sha+`"`, 1),
		"hash of another repo":   `{"id":"` + shippedtest.Release + `","source":{"type":"github_release","repo":"someone/else","tag":"9.9","sha256":"` + sha + `"}}`,
	} {
		c := loadWith(t, shippedtest.Release+".json", body)
		why := map[string]string{"pin with no hash": "64-digit", "pin with a short hash": "64-digit", "pin with no version": "version is missing",
			"version that hides": "not plain text", "hash of another repo": "no other pin"}[name]
		if !reflect.DeepEqual(c.Tool(shippedtest.Release), shipped(t, shippedtest.Release)) || !warned(c, shippedtest.Release+".json", why) {
			t.Errorf("%s: warnings=%q\n%+v", name, c.Warnings, c.Tool(shippedtest.Release))
		}
	}
}

// One damaged file does not stop the program, and changes nothing.
func TestBrokenToolFileIsSkipped(t *testing.T) {
	for name, body := range map[string]string{"cut short": `{"id":"` + shippedtest.Release + `","tasks":[{"id":"ping`, "empty": "", "a list": "[]",
		"two documents": `{"id":"` + shippedtest.Release + `"} {"id":"` + shippedtest.Manual + `"}`, "no id": `{"name":"x"}`, "wrong type": `{"id":"` + shippedtest.Release + `","tasks":"all"}`,
		"huge": `{"id":"` + shippedtest.Release + `"}` + strings.Repeat(" ", maxToolFile)} {
		c := loadWith(t, shippedtest.Release+".json", body)
		if len(c.Tools) != len(shippedIDs(t)) || !reflect.DeepEqual(c.Tool(shippedtest.Release), shipped(t, shippedtest.Release)) || !warned(c, shippedtest.Release+".json", "ignored") {
			t.Errorf("%s: %q", name, c.Warnings)
		}
	}
}

func shippedIDs(t *testing.T) []string {
	t.Helper()
	c, err := Load("", false)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, d := range c.Tools {
		ids = append(ids, d.ID)
	}
	return ids
}

// The plan keeps one task for each id.
func TestShippedTaskIDsAreUnique(t *testing.T) {
	c, err := Load("", false)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, d := range c.Tools {
		for _, td := range d.Tasks {
			if other, ok := seen[td.ID]; ok {
				t.Errorf("%s is a task of %s and of %s", td.ID, other, d.ID)
			}
			seen[td.ID] = d.ID
		}
	}
}

func TestDemoFilesOnlyInDemoMode(t *testing.T) {
	dir := t.TempDir()
	demo := func(id, task string) string {
		return `{"id":"` + id + `","name":"Simulated ` + id + `","demo":true,"source":{"type":"manual"},"executable":"s.ps1","interpreter":"powershell","tasks":[{"id":"` + task + `","name":"R","args":[]}]}`
	}
	putTool(t, dir, shippedtest.Release+".json", demo(shippedtest.Release, shippedtest.Release+"-run")) // as run-demo.ps1 does
	putTool(t, dir, "demo-slow.json", demo("demo-slow", "demo-slow-run"))
	putTool(t, dir, "zz-same-task.json", demo("zz", "demo-slow-run"))
	putTool(t, dir, "broken.json", "{")

	c, err := Load(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if c.Tool("demo-slow") != nil || !reflect.DeepEqual(c.Tool(shippedtest.Release), shipped(t, shippedtest.Release)) || !warned(c, shippedtest.Release+".json", "demo") {
		t.Fatalf("outside demo mode: %+v %q", c.Tool(shippedtest.Release), c.Warnings)
	}
	c, err = Load(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tools) != 2 || c.Tool(shippedtest.Release).Name != "Simulated "+shippedtest.Release || c.Tool("demo-slow") == nil {
		t.Fatalf("in demo mode: %d tools, %q", len(c.Tools), c.Warnings)
	}
	if !warned(c, "zz-same-task.json", "demo-slow-run") || !warned(c, "broken.json") {
		t.Fatalf("%q", c.Warnings)
	}
}

// R5: what 1.3.0 left in data\tools is a whole definition. Its pin and its
// arguments count, and other wording than today's is not worth a warning.
func TestOperatorPinAndSavedArgumentsStillWork(t *testing.T) {
	dir := t.TempDir()
	old := shipped(t, shippedtest.Newer)
	old.Name, old.Description, old.Category = "Newer (old name)", "Older words.", "older"
	old.Source.Homepage, old.Source.Notes = "https://example.org/old", "older"
	old.Tasks[0].Name, old.Tasks[0].Description = "Older", "Older"
	old.Source.Tag, old.Source.SHA256 = "v2.19.0", strings.ToUpper(newSHA)
	old.Source.ApprovedByOperator, old.Source.ApprovedAt = true, "2026-12-08T17:30:00+01:00"
	old.Tasks[0].Args = []string{"-c", "less"}
	writeDef(t, dir, shippedtest.Newer+".json", old)

	got := loadTool(t, dir, shippedtest.Newer) // fails on any warning
	want := shipped(t, shippedtest.Newer)
	want.Source.Tag, want.Source.SHA256 = "v2.19.0", newSHA
	want.Source.ApprovedByOperator, want.Source.ApprovedAt = true, "2026-12-08T17:30:00+01:00"
	want.Tasks[0].Args = []string{"-c", "less"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("\n%+v\n%+v", got, want)
	}
	if _, err := ApprovePin(dir, shippedtest.Newer, got.Source, "v99.0.0", newSHA, approval); err != nil {
		t.Fatal(err)
	}
	if got = loadTool(t, dir, shippedtest.Newer); got.Source.Tag != "v99.0.0" || got.Tasks[0].Args[1] != "less" {
		t.Fatalf("%+v", got)
	}
}

// A pin moved by hand: two lines changed by hand in the shipped file.
func TestHandEditedPin(t *testing.T) {
	b, err := fs.ReadFile(assets.FS, "data/tools/"+shippedtest.Release+".json")
	if err != nil {
		t.Fatal(err)
	}
	src := shipped(t, shippedtest.Release).Source
	body := strings.NewReplacer(`"`+src.Tag+`"`, `"4.0.0.0"`, src.SHA256, newSHA).Replace(string(b))
	dir := t.TempDir()
	putTool(t, dir, shippedtest.Release+".json", body)
	if s := loadTool(t, dir, shippedtest.Release).Source; s.Tag != "4.0.0.0" || s.SHA256 != newSHA {
		t.Fatalf("%+v", s)
	}
}

func TestPinOfAToolTakenFromAnAddress(t *testing.T) {
	commit := strings.Repeat("1a", 20)
	src := shipped(t, shippedtest.Address).Source
	i := strings.Index(src.URL, shippedtest.AddressRepo+"/") + len(shippedtest.AddressRepo+"/")
	moved := src.URL[:i] + commit + src.URL[i+40:]
	file := func(url string) string {
		b, _ := json.Marshal(map[string]any{"id": shippedtest.Address, "source": map[string]any{"type": "url", "url": url, "tag": "commit " + commit, "sha256": newSHA}})
		return string(b)
	}
	c := loadWith(t, shippedtest.Address+".json", file(moved))
	if s := c.Tool(shippedtest.Address).Source; s.URL != moved || s.SHA256 != newSHA || len(c.Warnings) != 0 {
		t.Fatalf("%+v %q", s, c.Warnings)
	}
	for _, bad := range []string{
		strings.Replace(moved, shippedtest.AddressRepo, "someone/else", 1), strings.Replace(moved, commit, "master", 1),
		strings.Replace(moved, "https:", "http:", 1), "https://example.org/" + commit, moved + "?x",
	} {
		c := loadWith(t, shippedtest.Address+".json", file(bad))
		if c.Tool(shippedtest.Address).Source != src || !warned(c, "source.url") {
			t.Errorf("%s: %+v %q", bad, c.Tool(shippedtest.Address).Source, c.Warnings)
		}
	}
}

// The version that the records name must be the one that is downloaded.
func TestPinThatNamesAnotherCommitIsNotTaken(t *testing.T) {
	src := shipped(t, shippedtest.Address).Source
	i := strings.Index(src.URL, shippedtest.AddressRepo+"/") + len(shippedtest.AddressRepo+"/")
	b, _ := json.Marshal(map[string]any{"id": shippedtest.Address, "source": map[string]any{"url": src.URL[:i] + strings.Repeat("1a", 20) + src.URL[i+40:], "sha256": newSHA}})
	c := loadWith(t, shippedtest.Address+".json", string(b))
	if c.Tool(shippedtest.Address).Source != src || !warned(c, "does not name the commit") {
		t.Fatalf("%+v %q", c.Tool(shippedtest.Address).Source, c.Warnings)
	}
}

// Files made by the program have no influence on tools that carry no pin.
func TestPinOfACarriedToolIsNotTaken(t *testing.T) {
	for _, id := range []string{shippedtest.Carried, shippedtest.Watched} {
		d := shipped(t, id)
		d.Source.Tag, d.Source.SHA256 = "x", newSHA
		b, _ := json.Marshal(d)
		c := loadWith(t, id+".json", string(b))
		if c.Tool(id).Source != shipped(t, id).Source || !warned(c, "source.sha256") {
			t.Errorf("%s: %+v %q", id, c.Tool(id).Source, c.Warnings)
		}
	}
}

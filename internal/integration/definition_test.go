package integration

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
)

func good(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/good.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// edit replaces old, which must be there exactly once, with new.
func edit(t *testing.T, s, old, new string) string {
	t.Helper()
	if strings.Count(s, old) != 1 {
		t.Fatalf("%q is in the definition %d times, want 1", old, strings.Count(s, old))
	}
	return strings.Replace(s, old, new, 1)
}

func TestGoodDefinition(t *testing.T) {
	d, err := Parse([]byte(good(t)))
	if err != nil {
		t.Fatal(err)
	}
	def := d.ToolDef("f00d")
	if def.ID != "example-rootdse" || def.Source.Type != model.SourceIntegration || def.Interpreter != "powershell" ||
		def.Executable != "rootdse.ps1" || def.DefaultContext != model.CtxStandardUser || def.Mandatory || def.Demo || def.BruteforceAddon {
		t.Fatalf("tool = %+v", def)
	}
	if len(def.Requires) != 1 || def.Requires[0].Name != "powershell.exe" {
		t.Fatalf("requires = %+v", def.Requires)
	}
	if r := def.Integration; r == nil || r.DefinitionSHA256 != "f00d" || r.Version != "1.0.0" ||
		r.ToolSHA256 != d.Artifact.SHA256 || r.Origin != "https://example.org/rootdse" {
		t.Fatalf("integration = %+v", def.Integration)
	}
	task := def.Tasks[0]
	if task.Manual || !task.ExpectExitZero || task.TimeoutSeconds != 120 || len(task.Args) != 4 {
		t.Fatalf("task = %+v", task)
	}
	// Only what must be there is checked after the run.
	if len(task.OutputGlobs) != 1 || task.OutputGlobs[0] != "rootdse.csv" {
		t.Fatalf("outputs = %v", task.OutputGlobs)
	}
}

func TestOtherGoodDefinitions(t *testing.T) {
	g := good(t)
	program := edit(t, edit(t, edit(t, g, `"file": "rootdse.ps1"`, `"file": "tool.exe"`), `"executable": "rootdse.ps1", "interpreter": "powershell"`,
		`"executable": "tool.exe", "interpreter": "none"`), `"cache/*.tmp"`, ``)
	for name, s := range map[string]string{
		"saved by Notepad":      "\xEF\xBB\xBF" + strings.ReplaceAll(g, "\n", "\r\n"),
		"a program":             program,
		"an archive":            edit(t, edit(t, program, `"file": "tool.exe"`, `"file": "tool.zip"`), `"archive": false`, `"archive": true`),
		"domain user":           edit(t, g, `"standard_user"`, `"domain_user"`),
		"user name in the args": edit(t, g, `"{{dc}}"`, `"{{username}}"`),
		"no outputs":            edit(t, g, g[strings.Index(g, `[{ "glob"`):strings.Index(g, "\n  }],")], `[]`),
		"optional fields absent": edit(t, edit(t, edit(t, g, ",\n  \"parser\": null", ""), `, "writes_beside": ["cache/*.tmp"]`, ""),
			`, "reviewed_by": "A. Reviewer"`, ""),
		"parser named": edit(t, g, `"parser": null`, `"parser": "rootdse-csv"`),
	} {
		if _, err := Parse([]byte(s)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Every refusal has a definition that triggers it and nothing else: one change
// to the good one. want is part of the reason shown to the operator.
func TestEveryRefusal(t *testing.T) {
	rlo, zero := "\u202e", "\u200b"
	for _, c := range []struct{ name, old, new, want string }{
		{"unknown field", `"schema": 1,`, `"schema": 1, "extra": 1,`, `unknown field "extra"`},
		{"unknown field inside", `"archive": false`, `"archive": false, "url": "https://x"`, `unknown field "url"`},
		{"mandatory", `"schema": 1,`, `"schema": 1, "mandatory": true,`, `unknown field "mandatory"`},
		{"demo", `"schema": 1,`, `"schema": 1, "demo": true,`, `unknown field "demo"`},
		{"bruteforce_addon", `"schema": 1,`, `"schema": 1, "bruteforce_addon": true,`, `unknown field "bruteforce_addon"`},
		{"source", `"schema": 1,`, `"schema": 1, "source": {"type":"url"},`, `unknown field "source"`},
		{"depends_on", `"timeout_seconds": 120,`, `"timeout_seconds": 120, "depends_on": ["alpha-check"],`, `unknown field "depends_on"`},
		{"manual mark", `"timeout_seconds": 120,`, `"timeout_seconds": 120, "manual": false,`, `unknown field "manual"`},
		{"missing field", `"effects": "read-only",`, ``, `effects is missing`},
		{"missing field inside", `"license": "MIT", `, ``, `provenance.license is missing`},
		{"missing in a task", `"expect_exit_zero": true,`, ``, `tasks[0].expect_exit_zero is missing`},
		{"null", `"name": "Example: directory root"`, `"name": null`, `name is null`},
		{"repeated field", `"effects": "read-only",`, `"effects": "read-only", "effects": "changes",`, `"effects" appears twice`},
		{"capital letters in a field", `"effects": "read-only",`, `"Effects": "read-only",`, `"Effects"`},
		{"wrong type", `"schema": 1,`, `"schema": "1",`, `schema`},
		{"other schema", `"schema": 1,`, `"schema": 2,`, `schema 2`},
		{"text after the end", "\"parser\": null\n}", "\"parser\": null\n} {}", `after the end`},
		{"not JSON", `"schema": 1,`, `schema: 1,`, `not valid JSON`},
		{"other platform", `["windows/amd64"]`, `["linux/amd64"]`, `platforms`},
		{"second platform", `["windows/amd64"]`, `["windows/amd64", "linux/amd64"]`, `platforms`},
		{"control character", `"name": "Example: directory root"`, `"name": "Example\u001b[2J"`, `name has a character that cannot be shown`},
		{"new line", `"license": "MIT"`, `"license": "MIT\nApproved"`, `provenance.license has a character`},
		{"text direction", `"Reads the public root`, `"` + rlo + `Reads the public root`, `description has a character`},
		{"zero width", `"A. Reviewer"`, `"A.` + zero + ` Reviewer"`, `provenance.reviewed_by has a character`},
		{"hidden in an argument", `"-Server"`, `"-Ser` + zero + `ver"`, `tasks[0].args[0] has a character`},
		{"empty name", `"name": "Example: directory root"`, `"name": " "`, `name is empty`},
		{"long name", `"name": "Example: directory root"`, `"name": "` + strings.Repeat("x", 61) + `"`, `name is longer`},
		{"id with a space", `"id": "example-rootdse"`, `"id": "example rootdse"`, `id "example rootdse"`},
		{"id with capitals", `"id": "example-rootdse"`, `"id": "Example"`, `id "Example"`},
		{"id with a path", `"id": "example-rootdse"`, `"id": "../evil"`, `id "../evil"`},
		{"id of dots", `"id": "example-rootdse"`, `"id": ".."`, `id ".."`},
		{"reserved id", `"id": "example-rootdse"`, `"id": "com1"`, `reserved`},
		{"task id with a path", `"id": "example-rootdse-read"`, `"id": "a/b"`, `tasks[0].id "a/b"`},
		{"reserved task id", `"id": "example-rootdse-read"`, `"id": "nul"`, `reserved`},
		{"no tasks", "\"tasks\": [{", "\"tasks\": [], \"x\": [{", `unknown field "x"`},
		{"hash too short", `"sha256": "0123456789abcdef`, `"sha256": "0123456789`, `artifact.sha256`},
		{"hash in capitals", `"sha256": "0123456789abcdef`, `"sha256": "0123456789ABCDEF`, `artifact.sha256`},
		{"file with a path", `"file": "rootdse.ps1"`, `"file": "x/rootdse.ps1"`, `artifact.file`},
		{"absolute executable", `"executable": "rootdse.ps1"`, `"executable": "/rootdse.ps1"`, `run.executable`},
		{"drive letter", `"executable": "rootdse.ps1"`, `"executable": "C:/rootdse.ps1"`, `run.executable`},
		{"alternate stream", `"executable": "rootdse.ps1"`, `"executable": "rootdse.ps1:x.ps1"`, `run.executable`},
		{"out of the folder", `"executable": "rootdse.ps1"`, `"executable": "../../outside.ps1"`, `run.executable`},
		{"backslash", `"executable": "rootdse.ps1"`, `"executable": "bin\\rootdse.ps1"`, `use "/"`},
		{"pattern as executable", `"executable": "rootdse.ps1"`, `"executable": "*.ps1"`, `run.executable`},
		{"another file than the artifact", `"executable": "rootdse.ps1"`, `"executable": "other.ps1"`, `must be the same file`},
		{"unknown interpreter", `"interpreter": "powershell"`, `"interpreter": "cmd"`, `run.interpreter`},
		{"script without interpreter", `"interpreter": "powershell"`, `"interpreter": "none"`, `.exe`},
		{"wrong interpreter", `"interpreter": "powershell"`, `"interpreter": "python"`, `.py`},
		{"local administrator", `"standard_user"`, `"local_admin"`, `administrator`},
		{"domain administrator", `"standard_user"`, `"domain_admin"`, `administrator`},
		{"unknown context", `"standard_user"`, `"system"`, `run.context`},
		{"unknown placeholder", `"{{dc}}"`, `"{{server}}"`, `unknown placeholder {{server}}`},
		{"loose braces", `"{{dc}}"`, `"{{ dc }}"`, `braces`},
		{"password placeholder", `"{{dc}}"`, `"{{password}}"`, `password`},
		{"typed password", `"-Server", "{{dc}}"`, `"-p", "secret"`, `password`},
		{"unknown effects", `"effects": "read-only"`, `"effects": "readonly"`, `effects`},
		{"category", `"category": "inventory"`, `"category": "My Tools"`, `category`},
		{"no time limit", `"timeout_seconds": 120`, `"timeout_seconds": 0`, `timeout_seconds`},
		{"time limit over a day", `"timeout_seconds": 120`, `"timeout_seconds": 86401`, `timeout_seconds`},
		{"output out of the folder", `"glob": "rootdse.csv"`, `"glob": "../rootdse.csv"`, `tasks[0].outputs[0].glob`},
		{"absolute output", `"glob": "rootdse.csv"`, `"glob": "/rootdse.csv"`, `tasks[0].outputs[0].glob`},
		{"output with a placeholder", `"glob": "rootdse.csv"`, `"glob": "{{domain}}.csv"`, `tasks[0].outputs[0].glob`},
		{"output that is also our log", `"glob": "rootdse.csv", "format": "csv"`, `"glob": "*", "format": "other"`, `the program's own logs`},
		{"output of another kind", `"glob": "rootdse.csv"`, `"glob": "rootdse.json"`, `format`},
		{"unknown format", `"format": "csv"`, `"format": "xlsx"`, `format`},
		{"writes anything beside", `"cache/*.tmp"`, `"*"`, `run.writes_beside[0]`},
		{"writes anything with a dot", `"cache/*.tmp"`, `"*.*"`, `run.writes_beside[0]`},
		{"writes over the tool", `"cache/*.tmp"`, `"root*"`, `run.writes_beside[0]`},
		{"writes elsewhere", `"cache/*.tmp"`, `"../*.tmp"`, `run.writes_beside[0]`},
		{"unknown requirement", `"kind": "command"`, `"kind": "service"`, `requires[0].kind`},
		{"requirement with a quote", `"name": "powershell.exe"`, `"name": "a' ; b"`, `requires[0].name`},
		{"parser with a path", `"parser": null`, `"parser": "../x"`, `parser`},
	} {
		s := edit(t, good(t), c.old, c.new)
		d, err := Parse([]byte(s))
		if err == nil {
			t.Errorf("%s: accepted: %+v", c.name, d)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: the reason is %q, want it to name %q", c.name, err, c.want)
		}
	}
}

func TestRefusedAsAWhole(t *testing.T) {
	g := good(t)
	task := g[strings.Index(g, `[{`+"\n    \"id\""):strings.Index(g, "}],\n  \"parser\"")] + "}"
	for name, c := range map[string]struct{ s, want string }{
		"empty file":     {"", "empty"},
		"a list":         {"[]", "JSON"},
		"too large":      {g + strings.Repeat(" ", MaxDefinitionSize), "larger than"},
		"not UTF-8":      {strings.Replace(g, "ADMuster project", "ADMuster \xff", 1), "UTF-8"},
		"no task at all": {strings.Replace(g, task+"]", "[]", 1), "tasks is empty"},
		"task twice":     {strings.Replace(g, task, task+", "+strings.TrimPrefix(task, "["), 1), "used twice"},
	} {
		if _, err := Parse([]byte(c.s)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want %q", name, err, c.want)
		}
	}
}

// The author's declaration decides whether the program may start the tool.
func TestNotReadOnlyIsManual(t *testing.T) {
	for _, c := range []struct{ effects, category string }{
		{"changes", "inventory"}, {"unknown", "inventory"}, {"read-only", "credentials"},
	} {
		s := edit(t, good(t), `"read-only"`, fmt.Sprintf("%q", c.effects))
		s = edit(t, s, `"category": "inventory"`, fmt.Sprintf(`"category": %q`, c.category))
		d, err := Parse([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		if def := d.ToolDef(""); !def.Tasks[0].Manual {
			t.Errorf("effects %s, category %s: the task would be started by the program", c.effects, c.category)
		}
	}
}

// Package integration lets the operator add a local tool without rebuilding the
// program. A tool comes with a definition file that says what it is and how it is
// started. Importing it approves nothing: the operator reviews the definition and
// the tool's files, and the approval holds for exactly those.
package integration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/model"
)

const (
	// SchemaVersion is the only definition format this version reads.
	SchemaVersion = 1
	// MaxDefinitionSize is the largest definition file accepted, in bytes.
	MaxDefinitionSize = 256 << 10

	platform          = "windows/amd64"
	maxTimeoutSeconds = 24 * 60 * 60
	maxNameLength     = 60
	maxTextLength     = 500 // of any text: all of it is shown at the review
	maxArgs           = 100
	maxTasks          = 50
	effectsReadOnly   = "read-only"
)

// Definition is an integration.json file. Every field must be present, except
// those tagged optional.
type Definition struct {
	Schema      int           `json:"schema"`
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Version     string        `json:"version"`
	Description string        `json:"description"`
	Category    string        `json:"category"`
	Effects     string        `json:"effects"` // read-only, changes or unknown: the author's word
	Provenance  Provenance    `json:"provenance"`
	Platforms   []string      `json:"platforms"`
	Requires    []Requirement `json:"requires" optional:"true"`
	Artifact    Artifact      `json:"artifact"`
	Run         Run           `json:"run"`
	Tasks       []Task        `json:"tasks"`
	// Parser is recorded and shown as "declared, not used".
	Parser *string `json:"parser" optional:"true"`
}

// Provenance says where a definition comes from.
type Provenance struct {
	Author     string `json:"author"`
	Origin     string `json:"origin"`
	License    string `json:"license"`
	ReviewedBy string `json:"reviewed_by" optional:"true"`
}

// Requirement is a prerequisite checked before a run, never installed.
type Requirement struct {
	Kind string `json:"kind"` // powershell_module or command
	Name string `json:"name"`
	Hint string `json:"hint" optional:"true"`
}

// Artifact is the tool's own file: one script or program, or one ZIP.
type Artifact struct {
	File    string `json:"file"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Archive bool   `json:"archive"`
}

// Run says how the tool is started.
type Run struct {
	Executable  string            `json:"executable"`
	Interpreter string            `json:"interpreter"` // none, powershell or python
	Context     model.ExecContext `json:"context"`
	// WritesBeside lists what the tool may create in its own folder. Any other
	// new file there makes the next start a refusal.
	WritesBeside []string `json:"writes_beside" optional:"true"`
}

// Task is one command line of the tool.
type Task struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Args           []string `json:"args"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	ExpectExitZero bool     `json:"expect_exit_zero"`
	Outputs        []Output `json:"outputs"`
}

// Output is a file the task writes in its working folder.
type Output struct {
	Glob     string `json:"glob"`
	Format   string `json:"format"` // csv, json, xml, html, zip or other
	Required bool   `json:"required"`
}

// ReadOnly reports whether the author declares that the tool changes nothing and
// collects no credentials. Only then may the program start it by itself.
func (d *Definition) ReadOnly() bool {
	return d.Effects == effectsReadOnly && d.Category != "credentials"
}

// ToolDef is the definition as the rest of the program uses it. sha256 is the
// fingerprint of the definition file it was read from.
func (d *Definition) ToolDef(sha256 string) *model.ToolDef {
	def := &model.ToolDef{
		ID: d.ID, Name: d.Name, Category: d.Category, Description: d.Description,
		Source:         model.Source{Type: model.SourceIntegration, Homepage: d.Provenance.Origin, Tag: d.Artifact.Version, SHA256: d.Artifact.SHA256},
		Archive:        d.Artifact.Archive,
		Executable:     d.Run.Executable,
		DefaultContext: d.Run.Context,
		Integration: &model.IntegrationRef{Origin: d.Provenance.Origin, Version: d.Version,
			DefinitionSHA256: sha256, ToolSHA256: d.Artifact.SHA256},
	}
	if d.Run.Interpreter != "none" {
		def.Interpreter = d.Run.Interpreter
	}
	for _, r := range d.Requires {
		def.Requires = append(def.Requires, model.Requirement{Kind: r.Kind, Name: r.Name, Hint: r.Hint})
	}
	for _, t := range d.Tasks {
		td := model.TaskDef{ID: t.ID, Name: t.Name, Args: append([]string(nil), t.Args...), Manual: !d.ReadOnly(),
			TimeoutSeconds: t.TimeoutSeconds, ExpectExitZero: t.ExpectExitZero}
		for _, o := range t.Outputs {
			if o.Required {
				td.OutputGlobs = append(td.OutputGlobs, o.Glob)
			}
		}
		def.Tasks = append(def.Tasks, td)
	}
	return def
}

// Parse reads a definition and refuses anything it does not fully understand.
// The error names the field and the reason.
func Parse(b []byte) (*Definition, error) {
	if len(b) > MaxDefinitionSize {
		return nil, fmt.Errorf("the file is larger than %d KB", MaxDefinitionSize>>10)
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}) // Notepad adds it
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, errors.New("the file is empty")
	}
	if !utf8.Valid(b) {
		return nil, errors.New("the file is not UTF-8 text")
	}
	if err := checkKeys(b); err != nil {
		return nil, err
	}
	var d Definition
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return nil, errors.New(Printable(strings.TrimPrefix(err.Error(), "json: ")))
	}
	var raw any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	if err := checkPresent(raw, reflect.TypeOf(d), ""); err != nil {
		return nil, err
	}
	if err := checkText(reflect.ValueOf(d), ""); err != nil {
		return nil, err
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	return &d, nil
}

// checkKeys walks the raw JSON: one object, nothing after it, no field given
// twice (the JSON package would silently keep the last one) and none written
// with other letter case (it would accept it).
func checkKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	notJSON := func(err error) error { return fmt.Errorf("not valid JSON: %s", Printable(err.Error())) }
	first := true
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if first && tok != json.Delim('{') {
			return errors.New("the file must hold one object")
		}
		first = false
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := k.(string)
				if key != strings.ToLower(key) {
					return fmt.Errorf("field %q: field names are in lower case", Printable(key))
				}
				if seen[key] {
					return fmt.Errorf("%q appears twice", Printable(key))
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case json.Delim('['):
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	if err := walk(); err != nil {
		return notJSON(err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("there is more text after the end of the definition")
	}
	return nil
}

// checkPresent compares what the file holds with the fields of t.
func checkPresent(raw any, t reflect.Type, at string) error {
	switch t.Kind() {
	case reflect.Struct:
		fields, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("%s is not an object", at)
		}
		for i := range t.NumField() {
			f := t.Field(i)
			name := join(at, f.Tag.Get("json"))
			v, there := fields[f.Tag.Get("json")]
			if f.Type.Kind() == reflect.Pointer && v == nil {
				continue
			}
			if !there {
				if f.Tag.Get("optional") != "" {
					continue
				}
				return fmt.Errorf("%s is missing", name)
			}
			if v == nil {
				return fmt.Errorf("%s is null", name)
			}
			if err := checkPresent(v, f.Type, name); err != nil {
				return err
			}
		}
	case reflect.Slice:
		list, _ := raw.([]any)
		for i, v := range list {
			name := fmt.Sprintf("%s[%d]", at, i)
			if v == nil {
				return fmt.Errorf("%s is null", name)
			}
			if err := checkPresent(v, t.Elem(), name); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkText refuses, in every text of the definition, characters that could make
// the review screen show something else than what is there.
func checkText(v reflect.Value, at string) error {
	switch v.Kind() {
	case reflect.String:
		if strings.IndexFunc(v.String(), hidden) >= 0 {
			return fmt.Errorf("%s has a character that cannot be shown (control, invisible or text direction)", at)
		}
		if utf8.RuneCountInString(v.String()) > maxTextLength {
			return fmt.Errorf("%s is longer than %d characters", at, maxTextLength)
		}
	case reflect.Pointer:
		if !v.IsNil() {
			return checkText(v.Elem(), at)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if err := checkText(v.Field(i), join(at, v.Type().Field(i).Tag.Get("json"))); err != nil {
				return err
			}
		}
	case reflect.Slice:
		for i := range v.Len() {
			if err := checkText(v.Index(i), fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func join(at, name string) string {
	if at == "" {
		return name
	}
	return at + "." + name
}

// hidden is true for what does not show as itself.
func hidden(r rune) bool { return catalog.Hidden(r) }

// Printable makes text from a file safe to show in a message.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if hidden(r) {
			return '?'
		}
		return r
	}, s)
}

var (
	plainIDRe   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	reservedRe  = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])$`)
	sha256Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostNameRe  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	anyPlaceRe  = regexp.MustCompile(`\{\{\w+\}\}`)
	formatFiles = map[string][]string{"csv": {".csv"}, "json": {".json"}, "xml": {".xml"}, "html": {".html", ".htm"}, "zip": {".zip"}, "other": nil}
	scriptTypes = map[string]string{"none": ".exe", "powershell": ".ps1", "python": ".py"}
)

// check is everything that is not about the form of the file.
func (d *Definition) check() error {
	if d.Schema != SchemaVersion {
		return fmt.Errorf("schema %d is not supported: this version reads schema %d", d.Schema, SchemaVersion)
	}
	if err := plainID("id", d.ID, 40); err != nil {
		return err
	}
	for _, f := range []struct{ name, value string }{
		{"name", d.Name}, {"version", d.Version}, {"description", d.Description}, {"provenance.author", d.Provenance.Author},
		{"provenance.origin", d.Provenance.Origin}, {"provenance.license", d.Provenance.License}, {"artifact.version", d.Artifact.Version},
		{"provenance.reviewed_by", orDash(d.Provenance.ReviewedBy)},
	} {
		if strings.TrimSpace(f.value) == "" {
			return fmt.Errorf("%s is empty", f.name)
		}
		// These are printed next to the program's own words, and some of them in
		// summary.md: nothing that could be taken for a row or a cell of its own.
		if strings.Contains(f.value, "  ") {
			return fmt.Errorf("%s has two spaces in a row", f.name)
		}
		if f.name != "description" && strings.ContainsAny(f.value, "|`*<>[]") {
			return fmt.Errorf("%s may not contain | ` * < > [ ]", f.name)
		}
	}
	for _, f := range []struct{ name, value string }{{"name", d.Name}, {"version", d.Version}, {"artifact.version", d.Artifact.Version}} {
		if utf8.RuneCountInString(f.value) > maxNameLength {
			return fmt.Errorf("%s is longer than %d characters", f.name, maxNameLength)
		}
	}
	if !plainIDRe.MatchString(d.Category) || len(d.Category) > 20 {
		return fmt.Errorf("category %q: one word in lower case, such as inventory, audit or credentials", d.Category)
	}
	switch d.Effects {
	case effectsReadOnly, "changes", "unknown":
	default:
		return fmt.Errorf("effects %q: must be read-only, changes or unknown", d.Effects)
	}
	if len(d.Platforms) != 1 || d.Platforms[0] != platform {
		return fmt.Errorf("platforms: this program runs tools for %s only", platform)
	}
	for i, r := range d.Requires {
		if r.Kind != "powershell_module" && r.Kind != "command" {
			return fmt.Errorf("requires[%d].kind %q: must be powershell_module or command", i, r.Kind)
		}
		if !hostNameRe.MatchString(r.Name) {
			return fmt.Errorf("requires[%d].name %q: letters, digits, dot, dash and underscore only", i, r.Name)
		}
	}
	if err := d.checkRun(); err != nil {
		return err
	}
	if len(d.Tasks) == 0 {
		return errors.New("tasks is empty: there is nothing to run")
	}
	if len(d.Tasks) > maxTasks {
		return fmt.Errorf("tasks: at most %d", maxTasks)
	}
	seen := map[string]bool{}
	for i := range d.Tasks {
		at := fmt.Sprintf("tasks[%d]", i)
		if err := d.Tasks[i].check(at); err != nil {
			return err
		}
		if seen[d.Tasks[i].ID] {
			return fmt.Errorf("%s.id %q is used twice", at, d.Tasks[i].ID)
		}
		seen[d.Tasks[i].ID] = true
	}
	if d.Parser != nil && !plainIDRe.MatchString(*d.Parser) {
		return fmt.Errorf("parser %q: a plain name or null", *d.Parser)
	}
	return nil
}

func (d *Definition) checkRun() error {
	a, r := d.Artifact, d.Run
	if err := plainPath("artifact.file", a.File, false); err != nil {
		return err
	}
	if strings.Contains(a.File, "/") {
		return fmt.Errorf("artifact.file %q: a file name without folders", a.File)
	}
	if !sha256Re.MatchString(a.SHA256) {
		return errors.New("artifact.sha256: must be 64 hexadecimal digits in lower case")
	}
	if isZip := strings.EqualFold(path.Ext(a.File), ".zip"); isZip != a.Archive {
		return fmt.Errorf("artifact.archive is %v but artifact.file is %q: a .zip is an archive, anything else is not", a.Archive, a.File)
	}
	if err := plainPath("run.executable", r.Executable, false); err != nil {
		return err
	}
	if !a.Archive && r.Executable != a.File {
		return fmt.Errorf("run.executable %q and artifact.file %q must be the same file when there is no archive", r.Executable, a.File)
	}
	ext, ok := scriptTypes[r.Interpreter]
	if !ok {
		return fmt.Errorf("run.interpreter %q: must be none, powershell or python", r.Interpreter)
	}
	if !strings.EqualFold(path.Ext(r.Executable), ext) {
		return fmt.Errorf("run.executable %q: interpreter %s runs a %s file", r.Executable, r.Interpreter, ext)
	}
	switch {
	case !r.Context.Valid():
		return fmt.Errorf("run.context %q: must be %s or %s", r.Context, model.CtxStandardUser, model.CtxDomainUser)
	case r.Context.NeedsAdmin():
		return fmt.Errorf("run.context %q: a definition cannot ask for an administrator. The operator can choose one for a single campaign", r.Context)
	}
	for i, p := range r.WritesBeside {
		at := fmt.Sprintf("run.writes_beside[%d]", i)
		if err := plainPath(at, p, true); err != nil {
			return err
		}
		if strings.Trim(p, "*?./") == "" || matches(p, r.Executable) {
			return fmt.Errorf("%s %q: it would also allow the tool's own file to appear or change", at, p)
		}
	}
	return nil
}

func (t *Task) check(at string) error {
	if err := plainID(at+".id", t.ID, 60); err != nil {
		return err
	}
	if strings.TrimSpace(t.Name) == "" {
		return fmt.Errorf("%s.name is empty", at)
	}
	if strings.Contains(t.Name, "  ") || strings.ContainsAny(t.Name, "|`*<>[]") {
		return fmt.Errorf("%s.name may not contain | ` * < > [ ] or two spaces in a row", at)
	}
	if len(t.Args) > maxArgs {
		return fmt.Errorf("%s.args: at most %d", at, maxArgs)
	}
	if utf8.RuneCountInString(t.Name) > maxNameLength {
		return fmt.Errorf("%s.name is longer than %d characters", at, maxNameLength)
	}
	if bad := CheckArgs(t.Args); bad != "" {
		return fmt.Errorf("%s.args: %s", at, bad)
	}
	if t.TimeoutSeconds < 1 || t.TimeoutSeconds > maxTimeoutSeconds {
		return fmt.Errorf("%s.timeout_seconds %d: must be between 1 and %d", at, t.TimeoutSeconds, maxTimeoutSeconds)
	}
	for i, o := range t.Outputs {
		where := fmt.Sprintf("%s.outputs[%d]", at, i)
		if err := plainPath(where+".glob", o.Glob, true); err != nil {
			return err
		}
		if matches(o.Glob, t.ID+".stdout.log") || matches(o.Glob, t.ID+".stderr.log") {
			return fmt.Errorf("%s.glob %q would also match the program's own logs, so it would prove nothing", where, o.Glob)
		}
		exts, ok := formatFiles[o.Format]
		if !ok {
			return fmt.Errorf("%s.format %q: must be csv, json, xml, html, zip or other", where, o.Format)
		}
		fits := len(exts) == 0
		for _, e := range exts {
			fits = fits || strings.EqualFold(path.Ext(o.Glob), e)
		}
		if !fits {
			return fmt.Errorf("%s: format %s does not go with a file named %q", where, o.Format, o.Glob)
		}
	}
	return nil
}

// CheckArgs returns what is wrong with an integration's arguments, or "". It is
// the rule for every tool, and no password in any form.
func CheckArgs(args []string) string {
	if catalog.LiteralPassword(args) {
		return "a password must not be typed here"
	}
	if bad := catalog.ValidateArgs(args); bad != "" {
		return bad
	}
	for _, a := range args {
		if strings.Contains(a, "{{password}}") {
			return "an integration cannot receive a password ({{password}})"
		}
		if rest := anyPlaceRe.ReplaceAllString(a, ""); strings.Contains(rest, "{{") || strings.Contains(rest, "}}") {
			return fmt.Sprintf("loose braces in %q: a placeholder is written {{name}}, without spaces", a)
		}
	}
	return ""
}

// orDash stands for an optional text that is not there.
func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func plainID(at, id string, max int) error {
	if !plainIDRe.MatchString(id) || len(id) > max {
		return fmt.Errorf("%s %q: lower-case letters, digits and single dashes only, at most %d", at, id, max)
	}
	if reservedRe.MatchString(id) {
		return fmt.Errorf("%s %q is a reserved name in Windows", at, id)
	}
	return nil
}

// plainPath accepts a path that stays inside the folder it is relative to, on
// Windows as well: no drive, no alternate stream, no "..", no reserved name.
func plainPath(at, p string, pattern bool) error {
	if strings.Contains(p, `\`) {
		return fmt.Errorf("%s %q: use \"/\" between folders", at, p)
	}
	forbidden := `:"<>|{}[]`
	if !pattern {
		forbidden += "*?"
	}
	if strings.ContainsAny(p, forbidden) {
		return fmt.Errorf("%s %q has a character that is not allowed there", at, p)
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || strings.Trim(part, ".") == "" || strings.HasSuffix(part, ".") || strings.TrimSpace(part) != part {
			return fmt.Errorf("%s %q must name something inside the tool's own folder, without \"..\" and without a leading \"/\"", at, p)
		}
		if stem, _, _ := strings.Cut(part, "."); reservedRe.MatchString(stem) {
			return fmt.Errorf("%s %q uses a reserved name in Windows", at, p)
		}
	}
	return nil
}

// matches compares a pattern with a relative path as Windows compares names:
// without regard to letter case.
func matches(pattern, name string) bool {
	ok, err := path.Match(strings.ToLower(pattern), strings.ToLower(name))
	return err == nil && ok
}

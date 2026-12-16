package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
)

// A file in data\tools is plain text next to the program, and nobody is asked
// before it is used. So it can change four things of a tool the program carries:
// the arguments, the time limit and the output patterns of a task, and the
// version pin. What decides which program runs, as whom and by whose hand comes
// from the shipped definition. Other tools go through Integrations, where the
// operator approves them.

const (
	maxToolFile    = 1 << 20
	maxTaskTimeout = 7 * 24 * 60 * 60 // seconds
	onlyTheseFour  = "a file here can change only arguments, time limit, output patterns and version pin of a tool of this program"
)

// applyToolFiles applies the files of dir. A file that cannot be used is left out
// with a warning: it never stops the program.
func (c *Catalog) applyToolFiles(dir string, demoMode bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			c.warn("data/tools ignored: %v", err)
		}
		return
	}
	shipped := map[string]*model.ToolDef{}
	for _, t := range c.Tools {
		shipped[t.ID] = t
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := readToolFile(filepath.Join(dir, e.Name()))
		if err == nil {
			err = c.applyToolFile(e.Name(), b, shipped, demoMode)
		}
		if err != nil {
			c.warn("%s ignored: %v", e.Name(), err)
		}
	}
}

func (c *Catalog) warn(format string, args ...any) {
	c.Warnings = append(c.Warnings, fmt.Sprintf(format, args...))
}

func readToolFile(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxToolFile+1))
	if err == nil && len(b) > maxToolFile {
		err = errors.New("it is larger than 1 MB")
	}
	return trimBOM(b), err
}

func (c *Catalog) applyToolFile(name string, b []byte, shipped map[string]*model.ToolDef, demoMode bool) error {
	var head struct {
		ID    string            `json:"id"`
		Demo  bool              `json:"demo"`
		Tasks []json.RawMessage `json:"tasks"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		return err
	}
	switch {
	case head.ID == "":
		return errors.New("it has no tool id")
	case demoMode && head.Demo:
		return c.addDemoTool(name, b)
	case demoMode:
		return nil // only simulated tools are kept in demo mode
	case head.Demo:
		return errors.New("it is a demo tool, and the program is not in demo mode")
	case shipped[head.ID] == nil:
		return fmt.Errorf("this program has no tool %q. Add your own tools in Tool Manager > Integrations", head.ID)
	}

	// Read over a copy of the shipped definition: what the file does not say is
	// not a difference.
	disk := cloneTool(shipped[head.ID])
	disk.Tasks = nil
	top := map[string]json.RawMessage{}
	if err := json.Unmarshal(b, &top); err != nil {
		return err
	}
	saysTasks := false
	for k := range top {
		if strings.EqualFold(k, "tasks") {
			saysTasks = true
			delete(top, k)
		}
		if strings.EqualFold(k, "requires") {
			disk.Requires = nil // a list is read whole, not over the old one
		}
	}
	rest, err := json.Marshal(top)
	if err != nil {
		return err
	}
	var unknown []string
	if err := decodeOver(rest, disk, &unknown); err != nil {
		return err
	}
	for _, raw := range head.Tasks {
		var id struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &id); err != nil {
			return err
		}
		td := model.TaskDef{ID: id.ID}
		for _, t := range cloneTool(shipped[head.ID]).Tasks {
			if t.ID == id.ID {
				td = t
			}
		}
		if err := decodeOver(raw, &td, &unknown); err != nil {
			return err
		}
		disk.Tasks = append(disk.Tasks, td)
	}
	if !saysTasks {
		disk.Tasks = cloneTool(shipped[head.ID]).Tasks
	}
	for _, u := range unknown {
		c.warn("%s: %s (field ignored — check for typos)", name, u)
	}

	def, notes := overlay(shipped[head.ID], disk)
	for _, n := range notes {
		c.warn("%s: %s", name, n)
	}
	if len(notes) > 0 {
		c.warn("%s: %s", name, onlyTheseFour)
	}
	for i, t := range c.Tools {
		if t.ID == def.ID {
			c.Tools[i] = def
		}
	}
	return nil
}

// decodeOver reads b into v, adding to unknown what v has no field for.
func decodeOver(b []byte, v any, unknown *[]string) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err != nil && strings.Contains(err.Error(), "unknown field") {
		*unknown = append(*unknown, err.Error())
		err = json.Unmarshal(b, v)
	}
	return err
}

func cloneTool(d *model.ToolDef) *model.ToolDef {
	out := *d
	out.Requires = slices.Clone(d.Requires)
	out.Tasks = slices.Clone(d.Tasks)
	for i := range out.Tasks {
		t := &out.Tasks[i]
		t.Args, t.DependsOn, t.OutputGlobs = slices.Clone(t.Args), slices.Clone(t.DependsOn), slices.Clone(t.OutputGlobs)
	}
	return &out
}

// overlay returns the shipped definition with the permitted changes of disk, and
// one note for each other thing in which disk differs. Differences in wording
// (names, descriptions, links) are not noted: a whole definition saved by an
// earlier version keeps the words of that version.
func overlay(shipped, disk *model.ToolDef) (*model.ToolDef, []string) {
	out := cloneTool(shipped)
	var notes []string
	kept := func(field string, was, is any) bool {
		a, b := reflect.ValueOf(was), reflect.ValueOf(is)
		if reflect.DeepEqual(was, is) || (a.Kind() == reflect.Slice && a.Len() == 0 && b.Len() == 0) {
			return false
		}
		notes = append(notes, fmt.Sprintf("%s kept as shipped (%#v)", field, was))
		return true
	}
	kept("mandatory", shipped.Mandatory, disk.Mandatory)
	kept("archive", shipped.Archive, disk.Archive)
	kept("executable", shipped.Executable, disk.Executable)
	kept("interpreter", shipped.Interpreter, disk.Interpreter)
	kept("default_context", string(shipped.DefaultContext), string(disk.DefaultContext))
	kept("requires_admin", shipped.RequiresAdmin, disk.RequiresAdmin)
	kept("bruteforce_addon", shipped.BruteforceAddon, disk.BruteforceAddon)
	if !slices.EqualFunc(shipped.Requires, disk.Requires, func(a, b model.Requirement) bool {
		return a.Kind == b.Kind && a.Name == b.Name && slices.Equal(a.AltFiles, b.AltFiles)
	}) {
		notes = append(notes, "requires kept as shipped")
	}

	was, is := shipped.Source, disk.Source
	other := kept("source.type", string(was.Type), string(is.Type))
	other = kept("source.repo", was.Repo, is.Repo) || other
	other = kept("source.asset_pattern", was.AssetPattern, is.AssetPattern) || other
	other = kept("source.check_url", was.CheckURL, is.CheckURL) || other
	if !sameButCommit(was.URL, is.URL) {
		other = kept("source.url", was.URL, is.URL) || other
	}
	is.SHA256 = strings.ToLower(is.SHA256)
	if is.Tag != was.Tag || is.SHA256 != was.SHA256 || is.URL != was.URL || is.ApprovedByOperator != was.ApprovedByOperator || is.ApprovedAt != was.ApprovedAt {
		why := ""
		switch {
		case other || (was.Type != model.SourceGitHubRelease && was.Type != model.SourceURL):
			why = "this source takes no other pin"
		case is.Tag == "" || len(is.Tag) > 100 || !printable(is.Tag):
			why = "the version is missing or not plain text"
		case !sha256Re.MatchString(is.SHA256):
			why = "a pin needs its 64-digit SHA-256"
		case is.URL != was.URL && !strings.Contains(is.Tag, strings.Trim(commitRe.FindString(is.URL), "/")):
			why = "source.tag does not name the commit in source.url"
		}
		if why != "" {
			notes = append(notes, "source.tag and source.sha256 kept as shipped: "+why)
		} else {
			out.Source.Tag, out.Source.SHA256, out.Source.URL = is.Tag, is.SHA256, is.URL
			out.Source.ApprovedByOperator = is.ApprovedByOperator
			if _, err := time.Parse(time.RFC3339, is.ApprovedAt); err == nil {
				out.Source.ApprovedAt = is.ApprovedAt
			}
		}
	}

	times := map[string]int{}
	for _, t := range disk.Tasks {
		times[t.ID]++
	}
	for i := range out.Tasks {
		t := &out.Tasks[i]
		switch times[t.ID] {
		case 0:
			notes = append(notes, fmt.Sprintf("task %q is not in this file: it stays as shipped", t.ID))
		case 1:
			d := disk.Tasks[slices.IndexFunc(disk.Tasks, func(d model.TaskDef) bool { return d.ID == t.ID })]
			at := fmt.Sprintf("task %q: ", t.ID)
			kept(at+"manual", t.Manual, d.Manual)
			kept(at+"interactive", t.Interactive, d.Interactive)
			kept(at+"expect_exit_zero", t.ExpectExitZero, d.ExpectExitZero)
			kept(at+"depends_on", t.DependsOn, d.DependsOn)
			if bad := badArgs(d.Args); bad != "" {
				notes = append(notes, at+"args kept as shipped: "+bad)
			} else {
				t.Args = d.Args
			}
			if d.TimeoutSeconds < 0 || d.TimeoutSeconds > maxTaskTimeout {
				notes = append(notes, fmt.Sprintf("%stimeout_seconds kept as shipped: it must be between 0 and %d", at, maxTaskTimeout))
			} else {
				t.TimeoutSeconds = d.TimeoutSeconds
			}
			if bad := slices.IndexFunc(d.OutputGlobs, func(g string) bool { return !insideFolder(g) }); bad >= 0 {
				notes = append(notes, fmt.Sprintf("%soutput_globs kept as shipped: %q is not a pattern inside the task's folder", at, d.OutputGlobs[bad]))
			} else {
				t.OutputGlobs = d.OutputGlobs
			}
		default:
			notes = append(notes, fmt.Sprintf("task %q is in this file twice: it stays as shipped", t.ID))
		}
		delete(times, t.ID)
	}
	for _, t := range disk.Tasks {
		if times[t.ID] > 0 {
			notes = append(notes, fmt.Sprintf("task %q ignored: the tool has no such task", t.ID))
			delete(times, t.ID)
		}
	}
	return out, notes
}

// commitRe is the part of a raw address that names the exact revision.
var commitRe = regexp.MustCompile(`/[0-9a-f]{40}/`)

func sameButCommit(a, b string) bool {
	return a == b || (len(commitRe.FindAllString(b, -1)) == 1 &&
		commitRe.ReplaceAllString(a, "/*/") == commitRe.ReplaceAllString(b, "/*/"))
}

func printable(s string) bool {
	return strings.IndexFunc(s, Hidden) < 0
}

func badArgs(args []string) string {
	for _, a := range args {
		if !printable(a) {
			return fmt.Sprintf("%q has characters that cannot be shown", a)
		}
	}
	return ValidateArgs(args)
}

// insideFolder reports whether p, with "/" or "\" between folders, names
// something inside the folder it is read from. It may hold * and ?.
func insideFolder(p string) bool {
	p = strings.ReplaceAll(p, `\`, "/")
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, ":") || !printable(p) {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		// Windows drops dots and spaces at the end of a name.
		if part != "." && part != "" && strings.TrimRight(part, ". ") == "" {
			return false
		}
	}
	_, err := path.Match(p, "")
	return err == nil
}

// addDemoTool adds or replaces a simulated tool. Only demo mode uses them.
func (c *Catalog) addDemoTool(name string, b []byte) error {
	var td model.ToolDef
	var unknown []string
	if err := decodeOver(b, &td, &unknown); err != nil {
		return err
	}
	if td.Executable != "" && !insideFolder(td.Executable) {
		return fmt.Errorf("executable %q is not inside the tool's folder", td.Executable)
	}
	ids := map[string]bool{}
	for _, t := range c.Tools {
		for _, task := range t.Tasks {
			ids[task.ID] = ids[task.ID] || (t.Demo && t.ID != td.ID)
		}
	}
	for _, task := range td.Tasks {
		if ids[task.ID] {
			return fmt.Errorf("another tool already has a task %q", task.ID)
		}
		ids[task.ID] = true
	}
	for _, u := range unknown {
		c.warn("%s: %s (field ignored — check for typos)", name, u)
	}
	for i, t := range c.Tools {
		if t.ID == td.ID {
			c.Tools[i] = &td
			return nil
		}
	}
	c.Tools = append(c.Tools, &td)
	return nil
}

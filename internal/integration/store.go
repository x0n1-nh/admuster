package integration

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/config"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

// State says whether an integration may be used. Only Approved may.
type State string

const (
	NotApproved State = "NOT APPROVED"
	Approved    State = "APPROVED"
	Disabled    State = "DISABLED"
	Changed     State = "CHANGED"
	Broken      State = "BROKEN"
)

const definitionFile = "integration.json"

// Entry is one folder of plugins\ as it is now.
type Entry struct {
	ID               string
	Def              *Definition // nil when the definition cannot be used
	DefinitionSHA256 string
	State            State
	Why              string // for every state but Approved
	ApprovedAt       string
}

// Store reads and writes the integrations of this copy of the program. It keeps
// nothing in memory: every question is answered from the files as they are.
type Store struct {
	PluginsDir    string
	ApprovalsPath string
	Tools         *toolmgr.Manager
	// Taken reports whether a tool or task id belongs to the shipped catalogue.
	Taken func(id string) bool
}

// approval is what the operator accepted, and for which exact files.
type approval struct {
	DefinitionSHA256 string            `json:"definition_sha256"`
	ToolSHA256       string            `json:"tool_sha256"`
	Files            map[string]string `json:"files"`
	ApprovedAt       string            `json:"approved_at"`
	Enabled          bool              `json:"enabled"`
}

type approvals struct {
	Schema       int                 `json:"schema"`
	Integrations map[string]approval `json:"integrations"`
}

// CheckError is the reason an integration is not started.
type CheckError struct {
	State State
	Why   string
}

func (e *CheckError) Error() string { return string(e.State) + ": " + e.Why }

// Readiness is the word shown for it in the readiness column.
func (e *CheckError) Readiness() string { return string(e.State) }

// readApprovals returns no approval at all when the file cannot be fully
// understood. No file means that nothing was approved yet.
func (s *Store) readApprovals() (approvals, error) {
	none := approvals{Schema: SchemaVersion, Integrations: map[string]approval{}}
	b, err := os.ReadFile(s.ApprovalsPath)
	if errors.Is(err, os.ErrNotExist) {
		return none, nil
	}
	bad := func(why any) (approvals, error) {
		return none, fmt.Errorf("%s cannot be used, so nothing counts as approved: %s", filepath.Base(s.ApprovalsPath), Printable(fmt.Sprint(why)))
	}
	if err != nil {
		return bad(err)
	}
	var a approvals
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return bad(err)
	}
	if a.Schema != SchemaVersion {
		return bad(fmt.Sprintf("schema %d", a.Schema))
	}
	if a.Integrations == nil {
		a.Integrations = map[string]approval{}
	}
	return a, nil
}

// changeApprovals applies edit and writes the file. A file that cannot be read is
// kept aside instead of being written over.
func (s *Store) changeApprovals(edit func(map[string]approval)) error {
	a, err := s.readApprovals()
	if err != nil {
		if err := os.Rename(s.ApprovalsPath, s.ApprovalsPath+".damaged"); err != nil {
			return err
		}
	}
	edit(a.Integrations)
	return config.WriteJSONAtomic(s.ApprovalsPath, a)
}

// dropApproval forgets the approval of id. When the file cannot be read it is set
// aside: otherwise an approval in it could come back later, with no new review.
func (s *Store) dropApproval(id string) error {
	a, err := s.readApprovals()
	if _, there := a.Integrations[id]; err == nil && !there {
		return nil
	}
	return s.changeApprovals(func(m map[string]approval) { delete(m, id) })
}

// OwnsToolFiles reports whether tools\<id> can only be this integration's. A
// folder of plugins\ can have any name, also one that Windows takes for that of a
// tool of the program.
func (s *Store) OwnsToolFiles(id string) bool {
	return plainID("id", id, 40) == nil && (s.Taken == nil || !s.Taken(id))
}

// definitions reads every folder of plugins\, without looking at the tools.
// Entries that cannot be used are Broken; the others have no state yet.
func (s *Store) definitions() []Entry {
	dirs, err := os.ReadDir(s.PluginsDir)
	if err != nil {
		return nil
	}
	var out []Entry
	owner := map[string][]int{} // task id -> entries
	for _, d := range dirs {
		if d.Type().IsRegular() {
			continue
		}
		e := Entry{ID: d.Name()}
		e.Def, e.DefinitionSHA256, err = s.read(d.Name())
		if err == nil {
			err = s.free(e.Def)
		}
		if err != nil {
			e.Def, e.State, e.Why = nil, Broken, err.Error()
		} else {
			for _, t := range e.Def.Tasks {
				owner[t.ID] = append(owner[t.ID], len(out))
			}
		}
		out = append(out, e)
	}
	for task, who := range owner {
		if len(who) < 2 {
			continue
		}
		for _, i := range who {
			var others []string
			for _, j := range who {
				if j != i {
					others = append(others, out[j].ID)
				}
			}
			out[i].Def, out[i].State = nil, Broken
			out[i].Why = fmt.Sprintf("task id %q is also used by %s: remove one of them", task, strings.Join(others, ", "))
		}
	}
	return out
}

// read parses one definition. The folder must carry its id.
func (s *Store) read(name string) (*Definition, string, error) {
	dir := filepath.Join(s.PluginsDir, name)
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return nil, "", errors.New("it is a link, not a folder")
	}
	b, err := readLimited(filepath.Join(dir, definitionFile))
	if err != nil {
		return nil, "", err
	}
	d, err := Parse(b)
	if err != nil {
		return nil, "", err
	}
	if d.ID != name {
		return nil, "", fmt.Errorf("the definition is for %q, not for this folder", d.ID)
	}
	return d, fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// readLimited reads a plain file, and never more than a definition can be.
func readLimited(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("no definition could be read: %s", Printable(err.Error()))
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file", Printable(filepath.Base(path)))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxDefinitionSize+1))
}

// free refuses ids that belong to the program's own tools.
func (s *Store) free(d *Definition) error {
	ids := []string{d.ID}
	for _, t := range d.Tasks {
		ids = append(ids, t.ID)
	}
	for _, id := range ids {
		if s.Taken != nil && s.Taken(id) {
			return fmt.Errorf("id %q is already used by a tool of the program", id)
		}
	}
	return nil
}

// judge completes an entry with its state: the approval, the definition and the
// tool's files are read now.
func (s *Store) judge(e Entry, a approvals, readErr error) Entry {
	if e.State == Broken {
		return e
	}
	ok, approvedOnce := a.Integrations[e.ID]
	files, filesErr := TreeFiles(filepath.Join(s.Tools.ToolsDir, e.ID))
	switch {
	case readErr != nil:
		e.State, e.Why = NotApproved, readErr.Error()
	case !approvedOnce && filesErr == nil && len(files) == 0:
		e.State, e.Why = NotApproved, "the tool's file is not imported yet"
	case !approvedOnce:
		e.State, e.Why = NotApproved, "not reviewed yet"
	case ok.DefinitionSHA256 != e.DefinitionSHA256 || ok.ToolSHA256 != e.Def.Artifact.SHA256:
		e.State, e.Why = Changed, "the definition changed since it was approved"
	case filesErr != nil:
		e.State, e.Why = Changed, "the tool's files cannot be checked: "+Printable(filesErr.Error())
	default:
		covered, _ := split(files, e.Def.Run.WritesBeside)
		if diff := difference(ok.Files, covered); diff != "" {
			e.State = Changed
			e.Why = diff + " (review it again; what the tool writes beside itself has to be in writes_beside)"
			break
		}
		e.ApprovedAt = ok.ApprovedAt
		if !ok.Enabled {
			e.State, e.Why = Disabled, "disabled by the operator"
			break
		}
		e.State = Approved
	}
	return e
}

// List returns every integration with its state, in the order of their ids.
func (s *Store) List() []Entry {
	a, err := s.readApprovals()
	out := s.definitions()
	for i := range out {
		out[i] = s.judge(out[i], a, err)
	}
	return out
}

// entry is List for one id, so that only its own files are read.
func (s *Store) entry(id string) (Entry, bool) {
	for _, e := range s.definitions() {
		if e.ID == id {
			a, err := s.readApprovals()
			return s.judge(e, a, err), true
		}
	}
	return Entry{}, false
}

// Usable returns the approved integrations as tools, by name, and the entries
// that cannot be used now.
func (s *Store) Usable() ([]*model.ToolDef, []Entry) {
	var usable []*model.ToolDef
	var others []Entry
	for _, e := range s.List() {
		if e.State != Approved {
			others = append(others, e)
			continue
		}
		def := e.Def.ToolDef(e.DefinitionSHA256)
		def.Integration.ApprovedAt = e.ApprovedAt
		usable = append(usable, def)
	}
	sort.SliceStable(usable, func(i, j int) bool { return usable[i].Name < usable[j].Name })
	return usable, others
}

// Check is the gate in front of every launch. It reads everything again and
// returns nil only for an integration that is approved as it is now, and for a
// task planned from that same definition.
func (s *Store) Check(t *model.Task, def *model.ToolDef) error {
	refuse := func(st State, format string, args ...any) error { return &CheckError{st, fmt.Sprintf(format, args...)} }
	e, there := s.entry(t.ToolID)
	switch {
	case !there:
		return refuse(NotApproved, "there is no integration %q in this copy of the program", Printable(t.ToolID))
	case e.State != Approved:
		return refuse(e.State, "%s", e.Why)
	case def == nil || def.Integration == nil || def.ID != t.ToolID || def.Integration.DefinitionSHA256 != e.DefinitionSHA256:
		return refuse(Changed, "the definition changed while the program was running: start the program again")
	case t.DefinitionSHA256 != e.DefinitionSHA256:
		return refuse(Changed, "the campaign was planned with another definition of this integration: plan a new campaign")
	}
	known := false
	for _, td := range def.Tasks {
		known = known || td.ID == t.ID
	}
	if !known {
		return refuse(Changed, "the approved definition has no task %q", Printable(t.ID))
	}
	for _, a := range t.Args {
		if strings.Contains(a, "{{password}}") {
			return refuse(Changed, "an integration cannot receive a password")
		}
	}
	return nil
}

// Import copies a definition into plugins\. It starts nothing and approves
// nothing.
func (s *Store) Import(path string) (Entry, error) {
	b, err := readLimited(path)
	if err != nil {
		return Entry{}, err
	}
	d, err := Parse(b)
	if err != nil {
		return Entry{}, err
	}
	if err := s.free(d); err != nil {
		return Entry{}, err
	}
	dir := filepath.Join(s.PluginsDir, d.ID)
	if _, err := os.Lstat(dir); err == nil {
		return Entry{}, fmt.Errorf("integration %q is already there: remove it first to import another definition", d.ID)
	}
	for _, other := range s.definitions() {
		if other.Def == nil {
			continue
		}
		for _, t := range other.Def.Tasks {
			for _, mine := range d.Tasks {
				if t.ID == mine.ID {
					return Entry{}, fmt.Errorf("task id %q is already used by integration %q", t.ID, other.ID)
				}
			}
		}
	}
	// An approval left from an earlier import of the same id does not count.
	if err := s.dropApproval(d.ID); err != nil {
		return Entry{}, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Entry{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, definitionFile), b, 0o644); err != nil {
		_ = os.RemoveAll(dir)
		return Entry{}, err
	}
	e, _ := s.entry(d.ID)
	return e, nil
}

// usableDefinition is the entry for id, or why its definition cannot be used.
func (s *Store) usableDefinition(id string) (Entry, error) {
	e, there := s.entry(id)
	if !there {
		return e, fmt.Errorf("there is no integration %q", Printable(id))
	}
	if e.Def == nil {
		return e, errors.New(e.Why)
	}
	return e, nil
}

// ImportTool puts the tool's file in place, if it is the one the definition names.
func (s *Store) ImportTool(id, path string) error {
	e, err := s.usableDefinition(id)
	if err != nil {
		return err
	}
	a := e.Def.Artifact
	_, err = s.Tools.InstallArtifact(id, path, a.File, a.Version, a.SHA256, a.Archive)
	return err
}

// Review is everything an approval covers, as it was when it was shown.
type Review struct {
	Entry
	Executable  string            // full path of what will be started
	Files       map[string]string // covered by the approval
	FilesSHA256 string            // one fingerprint for all of them
	Allowed     []string          // already there, not covered: the tool may write them
}

// Review reads the definition and the tool's files for the operator to judge.
func (s *Store) Review(id string) (Review, error) {
	e, err := s.usableDefinition(id)
	if err != nil {
		return Review{}, err
	}
	dir := filepath.Join(s.Tools.ToolsDir, id)
	files, err := TreeFiles(dir)
	if err != nil {
		return Review{}, err
	}
	info, recorded := s.Tools.Installed(id)
	if len(files) == 0 || !recorded {
		return Review{}, errors.New("import the tool's file first")
	}
	r := Review{Entry: e, Executable: filepath.Join(dir, filepath.FromSlash(e.Def.Run.Executable))}
	r.Files, r.Allowed = split(files, e.Def.Run.WritesBeside)
	r.FilesSHA256 = fingerprint(r.Files)
	sum, there := r.Files[strings.ToLower(e.Def.Run.Executable)]
	if !there {
		return Review{}, fmt.Errorf("%s is not among the tool's files", e.Def.Run.Executable)
	}
	if info.SHA256 != e.Def.Artifact.SHA256 || (!e.Def.Artifact.Archive && sum != e.Def.Artifact.SHA256) {
		return Review{}, errors.New("what is in the tool's folder is not the file the definition names: import it again")
	}
	return r, nil
}

// ErrNotTyped means that the operator did not type the id, so nothing changed.
var ErrNotTyped = errors.New("the id was not typed: not approved, nothing changed")

// Approve records the approval of exactly what r showed.
func (s *Store) Approve(r Review, typedID string, at time.Time) error {
	if strings.TrimSpace(typedID) != r.ID {
		return ErrNotTyped
	}
	now, err := s.Review(r.ID)
	if err != nil {
		return err
	}
	if now.DefinitionSHA256 != r.DefinitionSHA256 || now.FilesSHA256 != r.FilesSHA256 {
		return errors.New("something changed while it was on the screen: not approved, review it again")
	}
	if err := s.changeApprovals(func(m map[string]approval) {
		m[r.ID] = approval{DefinitionSHA256: r.DefinitionSHA256, ToolSHA256: r.Def.Artifact.SHA256, Files: r.Files,
			ApprovedAt: at.Format(time.RFC3339), Enabled: true}
	}); err != nil {
		return err
	}
	if e, _ := s.entry(r.ID); e.State != Approved {
		return fmt.Errorf("not approved: %s", e.Why)
	}
	return nil
}

// SetEnabled switches an approved integration on or off. It never approves.
func (s *Store) SetEnabled(id string, on bool) error {
	e, there := s.entry(id)
	if !there || (e.State != Approved && e.State != Disabled) {
		return errors.New("only an approved integration can be enabled or disabled")
	}
	return s.changeApprovals(func(m map[string]approval) {
		a := m[id]
		a.Enabled = on
		m[id] = a
	})
}

// Export writes the definition and its SHA-256 to a folder, for someone else to
// import and review. The approval is not in it, and neither is the tool.
func (s *Store) Export(id, dir string) (string, error) {
	e, there := s.entry(id)
	if !there || e.State != Approved {
		return "", errors.New("only an approved integration can be exported")
	}
	b, err := readLimited(filepath.Join(s.PluginsDir, id, definitionFile))
	if err != nil {
		return "", err
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256(b)); sum != e.DefinitionSHA256 {
		return "", errors.New("the definition changed: not exported")
	}
	name := id + "." + definitionFile
	path := filepath.Join(dir, name)
	if err := writeNew(path, b); err != nil {
		return "", err
	}
	return path, writeNew(path+".sha256", []byte(e.DefinitionSHA256+"  "+name+"\n"))
}

// writeNew never writes over a file that is already there.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Remove deletes the definition and the approval, and the tool's files too when
// asked.
func (s *Store) Remove(id string, toolFiles bool) error {
	if _, there := s.entry(id); !there { // also keeps id a direct child of plugins\
		return fmt.Errorf("there is no integration %q", Printable(id))
	}
	if toolFiles && !s.OwnsToolFiles(id) {
		return fmt.Errorf("tools\\%s does not belong to this integration alone: its files are not deleted", Printable(id))
	}
	if err := s.dropApproval(id); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(s.PluginsDir, id)); err != nil {
		return err
	}
	if toolFiles {
		return os.RemoveAll(filepath.Join(s.Tools.ToolsDir, id))
	}
	return nil
}

// Package output organizes everything a campaign produces: per-tool working
// directories, environment and version records, output validation, the manual
// checklist, a SHA-256 manifest of collected files, a final summary, and a
// verified ZIP archive.
package output

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/defender"
	"github.com/x0n1-nh/admuster/internal/model"
)

// Layout resolves the standard subpaths of a campaign output directory.
type Layout struct {
	Root string
}

func NewLayout(root string) Layout { return Layout{Root: root} }

func (l Layout) ToolsDir() string         { return filepath.Join(l.Root, "tools") }
func (l Layout) LogsDir() string          { return filepath.Join(l.Root, "logs") }
func (l Layout) ExecutionLog() string     { return filepath.Join(l.LogsDir(), "execution.jsonl") }
func (l Layout) EnvironmentFile() string  { return filepath.Join(l.Root, "environment.json") }
func (l Layout) ToolVersionsFile() string { return filepath.Join(l.Root, "tool-versions.json") }
func (l Layout) ValidationFile() string   { return filepath.Join(l.Root, "validation.json") }
func (l Layout) ChecklistFile() string    { return filepath.Join(l.Root, "manual-checklist.md") }
func (l Layout) ManifestFile() string     { return filepath.Join(l.Root, "SHA256SUMS.txt") }
func (l Layout) SummaryFile() string      { return filepath.Join(l.Root, "summary.md") }

// TaskWorkDir returns the per-task working directory (under tools/<toolid>/<taskid>).
func (l Layout) TaskWorkDir(toolID, taskID string) string {
	return filepath.Join(l.ToolsDir(), toolID, taskID)
}

// Ensure creates the base directory skeleton.
func (l Layout) Ensure() error {
	for _, d := range []string{l.Root, l.ToolsDir(), l.LogsDir()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// Environment captures host/runtime facts for the record.
type Environment struct {
	CollectedAt time.Time        `json:"collected_at"`
	Hostname    string           `json:"hostname"`
	OS          string           `json:"os"`
	Arch        string           `json:"arch"`
	NumCPU      int              `json:"num_cpu"`
	User        string           `json:"user"`
	Elevated    bool             `json:"elevated"`
	OrchVersion string           `json:"orchestrator_version"`
	Defender    *defender.Status `json:"windows_defender,omitempty"`
	// StartupProtection is the campaign's record of the startup guard, one entry
	// per program session (see model.Campaign.Protection).
	StartupProtection []model.ProtectionSession `json:"startup_protection,omitempty"`
}

// CollectEnvironment gathers environment info. user/elevated are passed in from
// the privilege package to avoid an import cycle.
func CollectEnvironment(orchVersion, user string, elevated bool, def *defender.Status) *Environment {
	host, _ := os.Hostname()
	return &Environment{
		CollectedAt: time.Now(),
		Hostname:    host,
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		NumCPU:      runtime.NumCPU(),
		User:        user,
		Elevated:    elevated,
		OrchVersion: orchVersion,
		Defender:    def,
	}
}

// WriteEnvironment persists the environment record.
func (l Layout) WriteEnvironment(env *Environment) error {
	return writeJSON(l.EnvironmentFile(), env)
}

// ToolVersion is one entry of the versions-used record.
type ToolVersion struct {
	ToolID    string `json:"tool_id"`
	ToolName  string `json:"tool_name"`
	Version   string `json:"version"`
	Source    string `json:"source"`
	SHA256    string `json:"sha256,omitempty"`
	AssetName string `json:"asset_name,omitempty"`
	Installed bool   `json:"installed"`
	Integrity string `json:"integrity,omitempty"` // how SHA-256 was established
	Signature string `json:"signature,omitempty"` // Authenticode status (authenticity)
	Signer    string `json:"signer,omitempty"`
}

// WriteToolVersions persists the versions used during the campaign, and what was
// approved for the integrations among them.
func (l Layout) WriteToolVersions(versions []ToolVersion, uses []model.IntegrationUse) error {
	sort.Slice(versions, func(i, j int) bool { return versions[i].ToolID < versions[j].ToolID })
	record := map[string]any{
		"collected_at": time.Now(),
		"tools":        versions,
	}
	if len(uses) > 0 {
		record["integrations"] = uses
	}
	return writeJSON(l.ToolVersionsFile(), record)
}

// Verdict is the output-validation verdict (not derived from exit code alone).
type Verdict string

const (
	VerdictValid      Verdict = "VALID"      // all expected outputs present, non-empty, format-ok
	VerdictPartial    Verdict = "PARTIAL"    // some expected outputs satisfied, others missing/empty
	VerdictEmpty      Verdict = "EMPTY"      // expected outputs present but empty/zero-size
	VerdictInvalid    Verdict = "INVALID"    // expected outputs missing, or failed a format check
	VerdictUnverified Verdict = "UNVERIFIED" // nothing to verify against (no declared outputs / manual)
	VerdictNotRun     Verdict = "NOT_RUN"    // the task was never launched (blocked/skipped/pending)
)

// ValidationResult records the output validation for one task.
type ValidationResult struct {
	TaskID     string   `json:"task_id"`
	ToolID     string   `json:"tool_id"`
	Status     string   `json:"status"`
	Expected   []string `json:"expected_globs,omitempty"`
	FilesFound []string `json:"files_found"`
	Verdict    Verdict  `json:"verdict"`
	Valid      bool     `json:"valid"` // true only when Verdict == VALID
	Note       string   `json:"note,omitempty"`
}

// WriteValidation persists all validation results.
func (l Layout) WriteValidation(results []ValidationResult) error {
	return writeJSON(l.ValidationFile(), map[string]any{
		"collected_at": time.Now(),
		"results":      results,
	})
}

// ValidateTask verifies a task's declared outputs by presence, size and (where
// applicable) format — never by exit code alone. It returns one of five
// verdicts. A task with no declared outputs is UNVERIFIED, not auto-valid.
func ValidateTask(t *model.Task, workDir string) ValidationResult {
	res := ValidationResult{
		TaskID:   t.ID,
		ToolID:   t.ToolID,
		Status:   string(t.Status),
		Expected: t.OutputGlobs,
	}
	found := listFiles(workDir)
	res.FilesFound = relPaths(workDir, found)

	switch t.Status {
	case model.StatusBlocked, model.StatusSkipped, model.StatusPending:
		// Never launched: there is no output to judge (not "INVALID").
		res.Verdict = VerdictNotRun
		res.Note = "task was not launched (" + string(t.Status) + ")"
		return res
	}
	if t.Manual {
		res.Verdict = VerdictUnverified
		res.Note = "manual task: outputs are operator-provided and not auto-verified"
		return res
	}
	if len(t.OutputGlobs) == 0 {
		res.Verdict = VerdictUnverified
		res.Note = "no expected outputs declared; cannot verify (stdout/stderr captured in logs)"
		return res
	}

	// Classify each declared glob independently, so a mix of present/missing
	// outputs is reported as PARTIAL rather than silently passing or failing.
	satisfied, emptyish, missing := 0, 0, 0
	var badFmt []string
	for _, g := range t.OutputGlobs {
		matches, _ := filepath.Glob(filepath.Join(workDir, g))
		matches = append(matches, globNonLog(workDir, g)...)
		best := 0 // 0=missing, 1=present-but-empty/badfmt, 2=good
		for _, mt := range matches {
			fi, err := os.Stat(mt)
			if err != nil {
				continue
			}
			if fi.IsDir() {
				// A folder is an output only when something non-empty is in it.
				if dirHasContent(mt) {
					best = max2(best, 2)
				} else {
					best = max2(best, 1)
				}
				continue
			}
			if fi.Size() == 0 {
				best = max2(best, 1)
				continue
			}
			if ok, why := formatOK(mt); ok {
				best = max2(best, 2)
			} else {
				best = max2(best, 1)
				badFmt = append(badFmt, why)
			}
		}
		switch best {
		case 2:
			satisfied++
		case 1:
			emptyish++
		default:
			missing++
		}
	}

	switch {
	case satisfied == len(t.OutputGlobs):
		res.Verdict = VerdictValid
		res.Valid = true
	case satisfied > 0:
		res.Verdict = VerdictPartial
		res.Note = fmt.Sprintf("%d/%d expected outputs satisfied", satisfied, len(t.OutputGlobs))
	case emptyish > 0 && missing == 0:
		res.Verdict = VerdictEmpty
		res.Note = "expected outputs present but empty or wrong format"
	default:
		res.Verdict = VerdictInvalid
		res.Note = "expected output files not found"
	}
	if len(badFmt) > 0 && res.Note != "" {
		res.Note += "; " + badFmt[0]
	}
	return res
}

// dirHasContent reports whether dir holds at least one non-empty file.
func dirHasContent(dir string) bool {
	found := false
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() && fi.Size() > 0 {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func max2(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// globNonLog is a placeholder hook (returns nothing) kept so a future expansion
// could include non-filesystem evidence; filepath.Glob already covers files.
func globNonLog(workDir, g string) []string { return nil }

// formatOK does a light, best-effort format sanity check by extension.
func formatOK(path string) (bool, string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, "unreadable: " + filepath.Base(path)
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".zip":
		if len(b) >= 2 && b[0] == 'P' && b[1] == 'K' {
			return true, ""
		}
		return false, "not a zip: " + filepath.Base(path)
	case ".xml":
		if bytesIndexNonSpace(b) == '<' {
			return true, ""
		}
		return false, "not xml: " + filepath.Base(path)
	case ".html", ".htm":
		if bytesIndexNonSpace(b) == '<' {
			return true, ""
		}
		return false, "not html: " + filepath.Base(path)
	case ".json":
		c := bytesIndexNonSpace(b)
		if c == '{' || c == '[' {
			return true, ""
		}
		return false, "not json: " + filepath.Base(path)
	case ".csv":
		// A CSV should have at least one line with content.
		if len(strings.TrimSpace(string(b))) > 0 {
			return true, ""
		}
		return false, "empty csv: " + filepath.Base(path)
	default:
		return len(b) > 0, ""
	}
}

func bytesIndexNonSpace(b []byte) byte {
	for _, c := range b {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != 0xEF && c != 0xBB && c != 0xBF {
			return c
		}
	}
	return 0
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func listFiles(dir string) []string {
	var out []string
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return nil
		}
		out = append(out, p)
		return nil
	})
	sort.Strings(out)
	return out
}

func relPaths(base string, paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if r, err := filepath.Rel(base, p); err == nil {
			out = append(out, filepath.ToSlash(r))
		} else {
			out = append(out, p)
		}
	}
	return out
}

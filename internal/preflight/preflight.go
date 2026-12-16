// Package preflight performs read-only, diagnostic readiness checks before a
// campaign runs: is each tool present, are its runtime prerequisites (an
// interpreter, a PowerShell module) actually available, is it compatible with
// how it would be launched, and can its task run in the requested execution
// context. It never installs, downloads or modifies anything on the host.
package preflight

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/privilege"
	"github.com/x0n1-nh/admuster/internal/psenv"
)

// State is the readiness verdict for a tool.
type State string

const (
	Ready             State = "READY"
	MissingTool       State = "MISSING TOOL"
	MissingDependency State = "MISSING DEPENDENCY"
	Incompatible      State = "INCOMPATIBLE"
	// Unknown means a prerequisite could not be verified (the probe itself
	// failed). The task is still attempted, with a warning.
	Unknown State = "UNKNOWN"
	// NotApproved is an integration the operator has not approved as it is now.
	// Its check can also answer CHANGED, DISABLED or BROKEN.
	NotApproved State = "NOT APPROVED"
	// NotApplicable is used for enabler/manual tools with no executable.
	NotApplicable State = "N/A"
)

// Runnable reports whether a task whose tool is in this state should be
// launched by the engine.
func (s State) Runnable() bool { return s == Ready || s == Unknown }

// rank orders states by severity (worst wins when combining checks).
func (s State) rank() int {
	switch s {
	case MissingTool:
		return 5
	case Incompatible:
		return 4
	case MissingDependency:
		return 3
	case Unknown:
		return 2
	case Ready:
		return 1
	}
	return 0
}

// Result is the readiness of one tool.
type Result struct {
	State  State
	Detail string // what was found / missing
	Hint   string // how the operator can fix it (never done automatically)
}

// Prober abstracts the host probes so they can be faked in tests.
type Prober interface {
	LookPath(name string) (string, error)
	// PSModuleAvailable reports whether a PowerShell module is installed
	// (Get-Module -ListAvailable). A non-nil error means "could not verify".
	PSModuleAvailable(name string) (bool, error)
}

// Resolver locates a tool's executable (implemented by toolmgr.Manager).
type Resolver interface {
	ResolveExecutable(def *model.ToolDef) (string, error)
}

// Checker evaluates tool readiness. Results are cached per tool for the
// lifetime of the Checker (create a new one to re-probe).
type Checker struct {
	Tools Resolver
	Probe Prober
	// Check says why an integration must not start (nil when it may). Without it
	// no integration is ready. The engine asks the same again before the launch.
	Check func(t *model.Task, def *model.ToolDef) error
	cache map[string]Result
}

// New returns a Checker using the real host probes.
func New(tools Resolver) *Checker {
	return &Checker{Tools: tools, Probe: HostProber{}}
}

// Tool returns the readiness of a tool definition.
func (c *Checker) Tool(def *model.ToolDef) Result {
	if c.cache == nil {
		c.cache = map[string]Result{}
	}
	if r, ok := c.cache[def.ID]; ok {
		return r
	}
	r := c.check(def)
	c.cache[def.ID] = r
	return r
}

func (c *Checker) check(def *model.ToolDef) Result {
	if def.Executable == "" && def.Interpreter == "" {
		return Result{State: NotApplicable, Detail: "enabler / manual (nothing to launch)"}
	}

	// 1. Tool present?
	exe, err := c.Tools.ResolveExecutable(def)
	if err != nil || exe == "" {
		return Result{State: MissingTool, Detail: fmt.Sprintf("%s not found in the tool folder", orName(def.Executable)), Hint: acquireHint(def)}
	}

	// 2. Compatible with how it would be launched?
	interp := strings.ToLower(strings.TrimSpace(def.Interpreter))
	ext := strings.ToLower(filepath.Ext(exe))
	switch interp {
	case "", "powershell", "python":
	default:
		return Result{State: Incompatible, Detail: fmt.Sprintf("unsupported interpreter %q", def.Interpreter),
			Hint: "use interpreter \"powershell\", \"python\" or none in the tool definition"}
	}
	if interp == "" {
		switch ext {
		case ".exe", ".bat", ".cmd", ".com":
		case ".ps1":
			return Result{State: Incompatible, Detail: "PowerShell script without interpreter \"powershell\"", Hint: "set \"interpreter\": \"powershell\" in the tool definition"}
		case ".py":
			return Result{State: Incompatible, Detail: "Python script without interpreter \"python\"", Hint: "set \"interpreter\": \"python\" in the tool definition"}
		default:
			return Result{State: Incompatible, Detail: fmt.Sprintf("%s is not a Windows executable (.exe/.bat/.cmd)", filepath.Base(exe))}
		}
	}

	worst := Result{State: Ready, Detail: filepath.Base(exe)}
	merge := func(r Result) {
		if r.State.rank() > worst.State.rank() {
			worst = r
		}
	}

	// 3. Interpreter available?
	switch interp {
	case "powershell":
		if _, err := c.Probe.LookPath("powershell.exe"); err != nil {
			merge(Result{State: MissingDependency, Detail: "Windows PowerShell (powershell.exe) not found on PATH"})
		}
	case "python":
		if _, err := c.Probe.LookPath("python"); err != nil {
			merge(Result{State: MissingDependency, Detail: "Python runtime not found on PATH",
				Hint: "provide an approved Python runtime or a standalone build of the tool"})
		}
	}

	// 4. Declared prerequisites.
	for _, req := range def.Requires {
		merge(c.requirement(req, filepath.Dir(exe)))
	}
	return worst
}

func (c *Checker) requirement(req model.Requirement, toolDir string) Result {
	for _, alt := range req.AltFiles {
		if fi, err := os.Stat(filepath.Join(toolDir, alt)); err == nil && !fi.IsDir() {
			return Result{State: Ready, Detail: fmt.Sprintf("%s satisfied by %s in the tool folder", req.Name, alt)}
		}
	}
	switch req.Kind {
	case "powershell_module":
		ok, err := c.Probe.PSModuleAvailable(req.Name)
		if err != nil {
			return Result{State: Unknown, Detail: fmt.Sprintf("could not verify PowerShell module %s: %v", req.Name, err), Hint: req.Hint}
		}
		if !ok {
			return Result{State: MissingDependency, Detail: fmt.Sprintf("PowerShell module %s is not installed", req.Name), Hint: req.Hint}
		}
		return Result{State: Ready}
	case "command":
		if _, err := c.Probe.LookPath(req.Name); err != nil {
			return Result{State: MissingDependency, Detail: fmt.Sprintf("%s not found on PATH", req.Name), Hint: req.Hint}
		}
		return Result{State: Ready}
	default:
		return Result{State: Unknown, Detail: fmt.Sprintf("unrecognised requirement kind %q (%s)", req.Kind, req.Name), Hint: req.Hint}
	}
}

// TaskCheck is the preflight verdict for one task.
type TaskCheck struct {
	Task     *model.Task
	Tool     Result
	Runnable bool
	// Reason explains why a task is not runnable (tool state or context).
	Reason string
	// Warning is set for runnable tasks with an unverified prerequisite.
	Warning string
}

// Tasks evaluates the given tasks: tool readiness plus execution-context
// compatibility (a Standard User task under an elevated orchestrator is not
// runnable — the engine would block it anyway).
func (c *Checker) Tasks(tasks []*model.Task, tool func(id string) *model.ToolDef, elevated bool) []TaskCheck {
	var out []TaskCheck
	for _, t := range tasks {
		tc := TaskCheck{Task: t, Runnable: true}
		def := tool(t.ToolID)
		switch {
		case t.DefinitionSHA256 != "" || (def != nil && def.Integration != nil):
			tc.Tool = c.integration(t, def)
		case def == nil:
			tc.Tool = Result{State: MissingTool, Detail: "tool definition not found in the catalog"}
		case !hasTask(def, t.ID):
			tc.Tool = Result{State: MissingTool, Detail: fmt.Sprintf("the catalog has no task %q for this tool", t.ID)}
		default:
			tc.Tool = c.Tool(def)
		}
		switch {
		case tc.Tool.State == NotApplicable, tc.Tool.State.Runnable():
			if tc.Tool.State == Unknown {
				tc.Warning = tc.Tool.Detail
			}
		default:
			tc.Runnable = false
			tc.Reason = string(tc.Tool.State) + ": " + tc.Tool.Detail
		}
		if tc.Runnable {
			if _, ok, note := privilege.VerifyContext(t.Context, elevated); !ok {
				tc.Runnable = false
				tc.Reason = "CONTEXT: " + note
			}
		}
		out = append(out, tc)
	}
	return out
}

// integration is the readiness of a task of an integration: first whether it may
// start at all, then whether it could.
func (c *Checker) integration(t *model.Task, def *model.ToolDef) Result {
	err := errors.New("its approval cannot be checked")
	if c.Check != nil {
		err = c.Check(t, def)
	}
	if err == nil {
		return c.Tool(def)
	}
	r := Result{State: NotApproved, Detail: err.Error(), Hint: "see Tool Manager > Integrations"}
	var known interface{ Readiness() string }
	if errors.As(err, &known) {
		r.State = State(known.Readiness())
		r.Detail = strings.TrimPrefix(r.Detail, known.Readiness()+": ")
	}
	return r
}

func hasTask(def *model.ToolDef, id string) bool {
	for _, t := range def.Tasks {
		if t.ID == id {
			return true
		}
	}
	return false
}

// Counts summarises a preflight.
func Counts(checks []TaskCheck) (runnable, blocked int) {
	for _, c := range checks {
		if c.Runnable {
			runnable++
		} else {
			blocked++
		}
	}
	return
}

// BlockedReasons maps not-runnable task ids to their reason (engine input).
func BlockedReasons(checks []TaskCheck) map[string]string {
	m := map[string]string{}
	for _, c := range checks {
		if !c.Runnable {
			m[c.Task.ID] = c.Reason
		}
	}
	return m
}

func orName(s string) string {
	if s == "" {
		return "executable"
	}
	return s
}

func acquireHint(def *model.ToolDef) string {
	switch def.Source.Type {
	case model.SourceManual:
		return "import an approved portable copy (Tool Manager > Import a portable copy)"
	case model.SourceBuiltin:
		return "bundled with the orchestrator: restart it to re-extract the script"
	case model.SourceIntegration:
		return "import its file (Tool Manager > Integrations)"
	case model.SourceEmbedded:
		return "carried inside the program: unpack it with Tool Manager > Download / update (works offline)"
	case model.SourceGitHubRelease, model.SourceURL:
		return "download it (Tool Manager > Download / update), or import a portable copy when offline"
	}
	return ""
}

// HostProber probes the real host. It only reads state.
type HostProber struct{}

// LookPath resolves an executable on PATH.
func (HostProber) LookPath(name string) (string, error) { return exec.LookPath(name) }

var moduleNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// PSModuleAvailable runs a read-only Get-Module -ListAvailable query.
func (HostProber) PSModuleAvailable(name string) (bool, error) {
	if !moduleNameRe.MatchString(name) {
		return false, fmt.Errorf("invalid module name %q", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	script := fmt.Sprintf("if (Get-Module -ListAvailable -Name '%s') { 'ADMUSTER_PRESENT' } else { 'ADMUSTER_ABSENT' }", name)
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	// The same module path the tool will see when it runs (see package psenv).
	cmd.Env = psenv.Environ()
	out, err := cmd.Output()
	s := string(out)
	switch {
	case strings.Contains(s, "ADMUSTER_PRESENT"):
		return true, nil
	case strings.Contains(s, "ADMUSTER_ABSENT"):
		return false, nil
	case err != nil:
		return false, err
	default:
		return false, fmt.Errorf("unexpected probe output")
	}
}

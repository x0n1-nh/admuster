package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/config"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/output"
	"github.com/x0n1-nh/admuster/internal/privilege"
	"github.com/x0n1-nh/admuster/internal/toolmgr"
)

// EventType enumerates engine lifecycle events delivered to a subscriber.
type EventType string

const (
	EvTaskStart   EventType = "task_start"
	EvTaskEnd     EventType = "task_end"
	EvTaskSkip    EventType = "task_skip"
	EvOutputLine  EventType = "output_line"
	EvInfo        EventType = "info"
	EvCampaignEnd EventType = "campaign_end"
)

// Event is a structured engine notification for the live console.
type Event struct {
	Type    EventType
	Task    *model.Task
	Stream  string // for EvOutputLine
	Message string // EvInfo, EvTaskSkip text; EvTaskStart of an interactive task: its instructions
}

// CredentialFunc obtains alternate credentials for a context (prompted once per
// distinct context and cached by the engine). It must never persist secrets.
type CredentialFunc func(ctx model.ExecContext) (*privilege.Credential, error)

// LaunchCheck returns why a task of an integration must not start, or nil.
type LaunchCheck func(t *model.Task, def *model.ToolDef) error

// Engine runs a campaign plan.
type Engine struct {
	Campaign *model.Campaign
	Catalog  *catalog.Catalog
	Tools    *toolmgr.Manager
	Log      *logx.Logger
	Redactor *logx.Redactor
	Layout   output.Layout
	Elevated bool

	// ContinueOnError lets the campaign proceed after a single tool fails.
	ContinueOnError bool
	// Check decides, just before the launch, whether an integration may start.
	// Without it no integration starts.
	Check LaunchCheck
	// CredFunc provides credentials for domain contexts.
	CredFunc CredentialFunc
	// OnEvent receives lifecycle events (may be nil).
	OnEvent func(Event)
	// Runner launches a task (defaults to privilege.Run). Tests substitute a
	// simulated runner to exercise the engine without real identities.
	Runner func(ctx context.Context, s privilege.Spec, onLine privilege.LineFunc) (privilege.Result, error)

	credCache map[model.ExecContext]*privilege.Credential
	// credRejected holds, per context, why a launch with that credential failed.
	// A credential that was refused is not tried again in this run: repeating a
	// wrong password can lock the account used for the campaign.
	credRejected map[model.ExecContext]string
}

// RunOptions tunes a run.
type RunOptions struct {
	Resume bool     // skip tasks already completed
	Only   []string // if non-empty, only these task ids are (re)run
	Skip   []string // task ids to force-skip
	DryRun bool     // resolve & preview only; execute nothing
	// Blocked maps task ids that the preflight found not runnable to the
	// reason; those tasks are recorded as BLOCKED and never launched.
	Blocked map[string]string
}

// WillRun reports whether the engine would attempt to launch t under opts
// (ignoring preflight blocking and dependencies). def is the tool's definition,
// nil when the catalog has none. The UI uses it to collect credentials only for
// tasks that will actually run.
func WillRun(t *model.Task, def *model.ToolDef, opts RunOptions) bool {
	return !ManualTask(t, def) && WillVisit(t, opts)
}

// WillVisit reports whether a run under opts does anything with t: starts it, or
// lists it as manual. The record of any other task must stay as it is.
func WillVisit(t *model.Task, opts RunOptions) bool {
	if !t.Enabled {
		return false
	}
	if len(opts.Only) > 0 {
		return toSet(opts.Only)[t.ID]
	}
	if opts.Resume && t.Status == model.StatusCompleted {
		return false
	}
	return !toSet(opts.Skip)[t.ID]
}

// ManualTask reports whether the program must not start t by itself. The saved
// campaign can make a task manual, but not automatic: that is for the tool's
// definition to say.
func ManualTask(t *model.Task, def *model.ToolDef) bool {
	if t.Manual || def == nil {
		return t.Manual
	}
	td := taskDef(def, t.ID)
	return td != nil && manualMark(def, *td)
}

func taskDef(def *model.ToolDef, id string) *model.TaskDef {
	for i := range def.Tasks {
		if def.Tasks[i].ID == id {
			return &def.Tasks[i]
		}
	}
	return nil
}

// unknown returns why a saved task is none of the catalog's, or "".
func unknown(t *model.Task, def *model.ToolDef) string {
	if def == nil {
		return fmt.Sprintf("the program has no tool %q", t.ToolID)
	}
	if taskDef(def, t.ID) == nil {
		return fmt.Sprintf("tool %s has no task %q", t.ToolID, t.ID)
	}
	return ""
}

func (e *Engine) emit(ev Event) {
	if e.OnEvent != nil {
		e.OnEvent(ev)
	}
}

func (e *Engine) save() {
	if err := config.SaveCampaign(e.Campaign); err != nil && e.Log != nil {
		e.Log.Warn("failed to persist campaign state", logx.F("error", err.Error()))
	}
}

// Run executes the campaign plan according to opts. It returns an error only on
// a fatal condition (e.g. cancellation); individual task failures are recorded
// on the tasks and do not, by default, abort the campaign.
func (e *Engine) Run(ctx context.Context, opts RunOptions) error {
	if e.credCache == nil {
		e.credCache = map[model.ExecContext]*privilege.Credential{}
	}
	if e.credRejected == nil {
		e.credRejected = map[model.ExecContext]string{}
	}
	if err := e.Layout.Ensure(); err != nil {
		return fmt.Errorf("prepare output dirs: %w", err)
	}

	only := toSet(opts.Only)
	skip := toSet(opts.Skip)

	if !opts.DryRun {
		e.Campaign.Status = model.CampaignRunning
		e.save()
	}

	interrupted := false
	for _, t := range e.Campaign.Tasks {
		if ctx.Err() != nil {
			// Operator interrupt: stop launching new tasks, leave the rest pending.
			interrupted = true
			break
		}
		if !t.Enabled {
			continue
		}

		// Selective rerun: when Only is set, reset & run only those; else skip.
		if len(only) > 0 {
			if !only[t.ID] {
				continue
			}
			t.Status = model.StatusPending
			t.Error = ""
			t.ExitCode = 0
		}

		// Resume: leave completed tasks untouched.
		if opts.Resume && t.Status == model.StatusCompleted && len(only) == 0 {
			e.emit(Event{Type: EvTaskSkip, Task: t, Message: "already completed (resume)"})
			continue
		}

		if skip[t.ID] {
			t.Status = model.StatusSkipped
			t.Error = "skipped by operator"
			e.emit(Event{Type: EvTaskSkip, Task: t, Message: "skipped by operator"})
			e.save()
			continue
		}

		// Manual / bruteforce-addon tasks are never auto-executed.
		def := e.Catalog.Tool(t.ToolID)
		if ManualTask(t, def) {
			t.Manual = true
			// The operator is about to run it by hand: they must know when it is not
			// what was approved, or not known at all.
			reason := unknown(t, def)
			if reason == "" {
				if err := e.mayRun(t, def); err != nil {
					reason = err.Error()
				}
			}
			if reason != "" {
				if opts.DryRun {
					e.emit(Event{Type: EvInfo, Task: t, Message: "[dry-run] MANUAL, DO NOT RUN (" + reason + ")"})
					continue
				}
				e.block(t, "do not run it by hand: "+reason)
				e.save()
				continue
			}
			t.Status, t.Error = model.StatusManual, ""
			if !opts.DryRun {
				e.Campaign.RecordIntegration(def, false)
			}
			e.emit(Event{Type: EvTaskSkip, Task: t, Message: "manual task — see checklist"})
			e.save()
			continue
		}

		// Preflight gate: a task whose tool/dependency/context is not ready is
		// recorded as BLOCKED with the diagnostic reason and never launched.
		if reason, ok := opts.Blocked[t.ID]; ok {
			if opts.DryRun {
				e.emit(Event{Type: EvInfo, Task: t, Message: "[dry-run] NOT RUNNABLE (" + reason + "): " + e.previewCommand(t)})
				continue
			}
			t.Status = model.StatusBlocked
			t.Error = "preflight: " + reason
			t.Diagnostic = ""
			e.emit(Event{Type: EvTaskSkip, Task: t, Message: "blocked by preflight: " + reason})
			if e.Log != nil {
				e.Log.TWarn(t.ID, "task blocked by preflight", logx.F("reason", reason))
			}
			e.save()
			continue
		}

		// A task the catalog does not know: what it would run cannot be said.
		if reason := unknown(t, def); reason != "" {
			if opts.DryRun {
				e.emit(Event{Type: EvInfo, Task: t, Message: "[dry-run] NOT RUNNABLE (" + reason + ")"})
				continue
			}
			e.block(t, reason)
			e.save()
			continue
		}

		// Dependency gate.
		if blocked, reason := e.dependencyBlocked(t); blocked {
			t.Status = model.StatusBlocked
			t.Error = reason
			e.emit(Event{Type: EvTaskSkip, Task: t, Message: "blocked: " + reason})
			e.save()
			continue
		}

		if opts.DryRun {
			e.emit(Event{Type: EvInfo, Task: t, Message: "[dry-run] " + e.previewCommand(t)})
			continue
		}

		e.runTask(ctx, t)
		e.save()

		if t.Status == model.StatusCancelled || ctx.Err() != nil {
			interrupted = true
			break
		}
		if t.Status == model.StatusFailed && !e.ContinueOnError {
			e.emit(Event{Type: EvInfo, Message: "aborting campaign: task failed and continue-on-error is off"})
			break
		}
	}

	if !opts.DryRun {
		e.Campaign.Status = e.finalStatus(interrupted)
		e.save()
	}
	e.emit(Event{Type: EvCampaignEnd, Message: "campaign run finished: " + string(e.Campaign.Status)})
	return nil
}

// finalStatus derives the campaign status from task outcomes.
func (e *Engine) finalStatus(interrupted bool) model.CampaignStatus {
	if interrupted {
		return model.CampaignInterrupted
	}
	var enabled, ran, bad int
	for _, t := range e.Campaign.Tasks {
		if !t.Enabled || t.Manual {
			continue
		}
		enabled++
		switch t.Status {
		case model.StatusCompleted:
			ran++
		case model.StatusFailed, model.StatusTimeout, model.StatusBlocked:
			ran++
			bad++
		case model.StatusCancelled:
			ran++
			return model.CampaignInterrupted
		}
	}
	if enabled == 0 {
		return model.CampaignCompleted
	}
	if bad == enabled {
		return model.CampaignFailed
	}
	if bad > 0 {
		return model.CampaignCompletedWithErros
	}
	return model.CampaignCompleted
}

// dependencyBlocked reports whether a prerequisite did not complete.
func (e *Engine) dependencyBlocked(t *model.Task) (bool, string) {
	for _, dep := range t.DependsOn {
		for _, other := range e.Campaign.Tasks {
			if other.ID == dep {
				if other.Status != model.StatusCompleted {
					return true, fmt.Sprintf("dependency %q is %s", dep, other.Status)
				}
			}
		}
	}
	return false, ""
}

// taskInstructions returns the description of the task taskID in the tool's
// definition, or "" if the definition has none.
func taskInstructions(def *model.ToolDef, taskID string) string {
	for _, td := range def.Tasks {
		if td.ID == taskID {
			return strings.TrimSpace(td.Description)
		}
	}
	return ""
}

// runTask executes a single task with timeout, capture and validation.
func (e *Engine) runTask(ctx context.Context, t *model.Task) {
	def := e.Catalog.Tool(t.ToolID)
	if def == nil {
		e.fail(t, "tool definition not found")
		return
	}

	// Resolve executable (unless enabler-only / interpreter-less with empty exe).
	exe, err := e.Tools.ResolveExecutable(def)
	if err != nil {
		e.fail(t, "tool not available: "+err.Error())
		return
	}
	if exe == "" && def.Interpreter == "" {
		e.fail(t, "no executable resolved for tool")
		return
	}
	t.Command = exe

	// Verify the EFFECTIVE execution context and block if it differs from what
	// was requested (e.g. a Standard User task under an elevated orchestrator).
	eff, ctxOK, ctxNote := privilege.VerifyContext(t.Context, e.Elevated)
	t.EffectiveContext = eff
	t.ContextNote = ctxNote
	if !ctxOK {
		t.EffectiveContext = eff
		e.terminal(t, model.StatusFailed, "execution-context mismatch — "+ctxNote)
		if e.Log != nil {
			e.Log.TError(t.ID, "context mismatch, task blocked",
				logx.F("requested", string(t.Context), "effective", string(eff)))
		}
		return
	}

	if err := os.MkdirAll(t.WorkingDir, 0o755); err != nil {
		e.fail(t, "create working dir: "+err.Error())
		return
	}

	// Credentials for domain contexts.
	var cred *privilege.Credential
	if t.Context.NeedsCredentials() {
		cred, err = e.credentialFor(t.Context)
		if err != nil {
			e.fail(t, "credentials: "+err.Error())
			return
		}
	}

	// Resolve run-time placeholders ({{username}}/{{password}}).
	args := e.resolveRuntimeArgs(t, cred)

	// The last thing before anything is touched: an integration starts only if it
	// is, right now, exactly what the operator approved.
	if err := e.mayRun(t, def); err != nil {
		e.block(t, "not started: "+err.Error())
		return
	}
	e.Campaign.RecordIntegration(def, false)

	// A new attempt never sees, and never destroys, what an earlier attempt left:
	// the old folder is kept next to it as <task>.attempt-N (still part of the
	// campaign folder, so it is hashed and archived as evidence).
	if err := setAsidePreviousAttempt(t.WorkingDir); err != nil {
		e.fail(t, "cannot set aside the previous attempt: "+err.Error())
		return
	}
	if err := os.MkdirAll(t.WorkingDir, 0o755); err != nil {
		e.fail(t, "create working dir: "+err.Error())
		return
	}

	stdoutLog, stderrLog := privilege.DefaultLogPaths(t.WorkingDir, t.ID)

	carriedUnclean := t.LogsUncleaned // an earlier interrupted attempt left a raw log
	t.UncleanedByThisRun = false
	if cred != nil {
		t.LogsUncleaned = true
	}
	t.Status = model.StatusRunning
	t.StartedAt = time.Now()
	t.FinishedAt = time.Time{}
	t.Error = ""
	t.Diagnostic = ""
	// An interactive task is driven by the operator: the start event carries the
	// task's own instructions from its definition, shown before the tool opens.
	start := Event{Type: EvTaskStart, Task: t}
	if t.Interactive {
		start.Message = taskInstructions(def, t.ID)
	}
	e.emit(start)
	if e.Log != nil {
		e.Log.TInfo(t.ID, "starting task", logx.F(
			"tool", t.ToolID, "context", string(t.Context),
			"command", e.Redactor.Redact(exe+" "+strings.Join(args, " "))))
	}

	timeout := time.Duration(t.TimeoutSecs) * time.Second
	if timeout <= 0 {
		timeout = time.Hour
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	spec := privilege.Spec{
		Context:     t.Context,
		Interpreter: def.Interpreter,
		Exe:         exe,
		Args:        args,
		WorkingDir:  t.WorkingDir,
		StdoutLog:   stdoutLog,
		StderrLog:   stderrLog,
		Cred:        cred,
		Elevated:    e.Elevated,
	}

	// Each captured line becomes one JSONL record, exactly as the tool emitted
	// it (fidelity). A per-stream sequence number lets multi-line messages
	// (e.g. PowerShell error records wrapped at console width) be reassembled.
	var outSeq, errSeq int64
	var tailMu sync.Mutex
	var errTail []string // recent stderr lines (live stream) for diagnostics
	onLine := func(stream, line string) {
		red := e.Redactor.Redact(line)
		e.emit(Event{Type: EvOutputLine, Task: t, Stream: stream, Message: red})
		var seq int64
		if stream == "stderr" {
			seq = atomic.AddInt64(&errSeq, 1)
			tailMu.Lock()
			errTail = append(errTail, red)
			if len(errTail) > 200 {
				errTail = errTail[len(errTail)-200:]
			}
			tailMu.Unlock()
		} else {
			seq = atomic.AddInt64(&outSeq, 1)
		}
		if e.Log != nil {
			// Output lines are logged at debug to keep normal logs readable.
			e.Log.TDebug(t.ID, red, logx.F("stream", stream, "seq", seq))
		}
	}

	runner := e.Runner
	if runner == nil {
		runner = privilege.Run
	}
	// A credentialed task: the campaign file must say, before the tool starts, that
	// its logs are not cleaned yet. If the program is killed during the task, that
	// file is all "Re-finalize" has. If it cannot be written, do not start.
	if cred != nil {
		if err := config.SaveCampaign(e.Campaign); err != nil {
			t.LogsUncleaned = carriedUnclean // nothing was started, nothing new to clean
			e.fail(t, "not started: the campaign file could not be saved, and it has to record that this task's log is not cleaned yet: "+err.Error())
			if e.Log != nil {
				e.Log.TError(t.ID, "task not started", logx.F("error", err.Error()))
			}
			return
		}
	}
	res, runErr := runner(runCtx, spec, onLine)
	t.FinishedAt = time.Now()
	t.ExitCode = res.ExitCode
	if privilege.Started(res, runErr) {
		e.Campaign.RecordIntegration(def, true)
	}
	if cred != nil && privilege.IsLaunchError(runErr) && runCtx.Err() == nil {
		// The tool never started under this identity (most often a wrong
		// password). Do not offer the same credential to the next task.
		e.credRejected[t.Context] = runErr.Error()
		delete(e.credCache, t.Context)
	}

	// Scrub any echoed exact secrets from the captured output before these logs
	// are hashed and archived for delivery. A credentialed tool that was timed out
	// or interrupted runs as another user, out of this program's reach, and may
	// still be writing: this cleaning is then not the last word and the mark stays.
	stillWriting := cred != nil && runCtx.Err() != nil
	cleaned := true
	if e.Redactor != nil {
		e1, e2 := e.Redactor.ScrubFile(stdoutLog), e.Redactor.ScrubFile(stderrLog)
		cleaned = e1 == nil && e2 == nil
	}
	if cleaned && !carriedUnclean && !stillWriting {
		t.LogsUncleaned = false
	}
	t.UncleanedByThisRun = cred != nil && t.LogsUncleaned && !carriedUnclean

	// Classify outcome. Timeout and operator-cancellation get distinct states.
	var status model.Status
	var reason string
	switch {
	case errors.Is(runCtx.Err(), context.DeadlineExceeded) && !errors.Is(ctx.Err(), context.Canceled):
		status, reason = model.StatusTimeout, fmt.Sprintf("timeout after %s", timeout)
	case errors.Is(ctx.Err(), context.Canceled):
		status, reason = model.StatusCancelled, "cancelled by operator (interrupt)"
	case runErr != nil:
		status, reason = model.StatusFailed, "execution error: "+runErr.Error()
	case t.ExpectExitZero && res.ExitCode != 0:
		status, reason = model.StatusFailed, fmt.Sprintf("non-zero exit code %d", res.ExitCode)
	default:
		e.complete(t)
		return
	}

	// Failure diagnostics: a short cause extracted from the tool's own output,
	// kept separate from the classification (t.Error) and from the full
	// evidence (the untouched stdout/stderr logs).
	if status == model.StatusFailed || status == model.StatusTimeout {
		tailMu.Lock()
		extra := append([]string(nil), errTail...)
		tailMu.Unlock()
		t.Diagnostic = output.Diagnose(stdoutLog, stderrLog, extra)
		if e.Redactor != nil {
			t.Diagnostic = e.Redactor.Redact(t.Diagnostic)
		}
		if e.Log != nil && t.Diagnostic != "" {
			e.Log.TError(t.ID, "task diagnostic", logx.F("diagnostic", t.Diagnostic,
				"stderr_log", stderrLog, "stdout_log", stdoutLog))
		}
	}
	e.terminal(t, status, reason)
}

// resolveRuntimeArgs substitutes {{username}}/{{password}} just before exec.
func (e *Engine) resolveRuntimeArgs(t *model.Task, cred *privilege.Credential) []string {
	user, pass := "", ""
	if cred != nil {
		user, pass = cred.Username, cred.Password
	}
	out := make([]string, len(t.Args))
	for i, a := range t.Args {
		a = strings.ReplaceAll(a, "{{username}}", user)
		a = strings.ReplaceAll(a, "{{password}}", pass)
		out[i] = a
	}
	return out
}

func (e *Engine) credentialFor(ctx model.ExecContext) (*privilege.Credential, error) {
	if why, bad := e.credRejected[ctx]; bad {
		return nil, fmt.Errorf("the %s credential was refused earlier in this run (%s); it is not tried again, to avoid locking the account. Resume the campaign to enter it again", ctx.Label(), why)
	}
	if c, ok := e.credCache[ctx]; ok {
		return c, nil
	}
	if e.CredFunc == nil {
		return nil, fmt.Errorf("no credential provider configured for %s", ctx)
	}
	c, err := e.CredFunc(ctx)
	if err != nil {
		return nil, err
	}
	if c != nil && e.Redactor != nil {
		e.Redactor.AddSecret(c.Password)
	}
	e.credCache[ctx] = c
	return c, nil
}

func (e *Engine) complete(t *model.Task) {
	// Validate outputs. A task counts as completed only when its declared
	// outputs are all there (VALID) or it declares none (UNVERIFIED: nothing to
	// check against, shown as such in the summary). Missing, empty, wrong or
	// partial output is a failure, so a campaign never reports success for
	// evidence that is not there.
	vr := output.ValidateTask(t, t.WorkingDir)
	t.OutputFiles = vr.FilesFound
	if vr.Verdict != output.VerdictValid && vr.Verdict != output.VerdictUnverified {
		stdoutLog, stderrLog := privilege.DefaultLogPaths(t.WorkingDir, t.ID)
		t.Diagnostic = output.Diagnose(stdoutLog, stderrLog, nil)
		if e.Redactor != nil {
			t.Diagnostic = e.Redactor.Redact(t.Diagnostic)
		}
		e.terminal(t, model.StatusFailed, "output "+string(vr.Verdict)+": "+vr.Note)
		return
	}
	t.Status = model.StatusCompleted
	e.emit(Event{Type: EvTaskEnd, Task: t})
	if e.Log != nil {
		e.Log.TInfo(t.ID, "task completed", logx.F("exit", t.ExitCode, "files", len(t.OutputFiles)))
	}
}

// setAsidePreviousAttempt moves a non-empty working folder of an earlier attempt
// to <folder>.attempt-N, so the new attempt starts clean and the old evidence
// is kept.
func setAsidePreviousAttempt(workDir string) error {
	entries, err := os.ReadDir(workDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	for n := 1; ; n++ {
		dst := fmt.Sprintf("%s.attempt-%d", workDir, n)
		if _, err := os.Stat(dst); os.IsNotExist(err) {
			return os.Rename(workDir, dst)
		}
	}
}

// terminal records a terminal outcome (failed/timeout/cancelled) with a reason.
func (e *Engine) terminal(t *model.Task, status model.Status, reason string) {
	t.Status = status
	t.Error = reason
	if t.FinishedAt.IsZero() {
		t.FinishedAt = time.Now()
	}
	e.emit(Event{Type: EvTaskEnd, Task: t})
	if e.Log != nil {
		e.Log.TError(t.ID, "task "+string(status), logx.F("reason", reason, "exit", t.ExitCode))
	}
}

// mayRun returns why a task of an integration must not run now, or nil. Other
// tools have nothing to approve.
func (e *Engine) mayRun(t *model.Task, def *model.ToolDef) error {
	if def.Integration == nil && def.Source.Type != model.SourceIntegration {
		return nil
	}
	if e.Check == nil {
		return errors.New("its approval cannot be checked")
	}
	return e.Check(t, def)
}

// block records a task that was not started because it must not be.
func (e *Engine) block(t *model.Task, reason string) {
	t.Status, t.Error, t.Diagnostic = model.StatusBlocked, reason, ""
	e.emit(Event{Type: EvTaskSkip, Task: t, Message: "blocked: " + reason})
	if e.Log != nil {
		e.Log.TWarn(t.ID, "task blocked", logx.F("reason", reason))
	}
}

func (e *Engine) fail(t *model.Task, reason string) {
	e.terminal(t, model.StatusFailed, reason)
}

// previewCommand renders a redacted, human-readable command line for dry-run.
func (e *Engine) previewCommand(t *model.Task) string {
	def := e.Catalog.Tool(t.ToolID)
	exe := t.Command // of an earlier run, as saved in the campaign
	if def != nil {
		if p, err := e.Tools.ResolveExecutable(def); err == nil {
			exe = p
		} else {
			exe = def.Executable + " (not installed)"
		}
	}
	prefix := ""
	if def != nil && def.Interpreter != "" {
		prefix = def.Interpreter + " "
	}
	line := fmt.Sprintf("%s%s %s", prefix, exe, strings.Join(t.Args, " "))
	if e.Redactor != nil {
		line = e.Redactor.Redact(line)
	}
	return fmt.Sprintf("[%s | %s] %s", t.Context.Label(), t.ToolName, line)
}

func toSet(ss []string) map[string]bool {
	m := map[string]bool{}
	for _, s := range ss {
		m[s] = true
	}
	return m
}

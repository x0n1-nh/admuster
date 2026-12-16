// Package privilege runs tasks under a chosen Windows execution context using
// only native Windows authorization mechanisms.
//
//   - standard_user : run in the current (non-elevated) token, output streamed.
//   - local_admin   : if already elevated, run directly; otherwise re-launch
//     elevated through UAC (Start-Process -Verb RunAs).
//   - domain_user / domain_admin : run under alternate credentials built as a
//     PowerShell PSCredential. The password is supplied to the
//     helper over stdin only — never on the command line, in an
//     environment variable, or on disk.
//
// This package implements NO UAC bypass and NO privilege escalation. It cannot
// grant rights the operator does not already have; it only selects an identity
// through mechanisms Windows itself provides, prompting as Windows requires.
package privilege

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/psenv"
)

// Credential holds alternate credentials in memory for the duration of a run.
// The password is never serialized; callers must not persist it.
type Credential struct {
	Username string // domain\user or user@domain
	Password string // in-memory only
}

// Spec fully describes one execution.
type Spec struct {
	Context     model.ExecContext
	Interpreter string   // "", "powershell", "python"
	Exe         string   // absolute path to tool/script (or interpreter target)
	Args        []string // resolved arguments
	WorkingDir  string
	StdoutLog   string // file to receive stdout
	StderrLog   string // file to receive stderr
	Cred        *Credential
	Elevated    bool // whether the current process is already elevated
}

// LineFunc receives each captured output line for live display. stream is
// "stdout" or "stderr".
type LineFunc func(stream, line string)

// Result reports the outcome of a run.
type Result struct {
	ExitCode int
	// Mode records how the task was actually launched, for the execution record.
	Mode string
}

// Run executes the spec, streaming output to onLine and persisting it to the
// configured log files. It blocks until completion, the context is cancelled,
// or (not here) a timeout fires via ctx. onLine may be nil.
func Run(ctx context.Context, s Spec, onLine LineFunc) (Result, error) {
	switch s.Context {
	case model.CtxDomainUser, model.CtxDomainAdmin:
		if s.Cred == nil || strings.TrimSpace(s.Cred.Username) == "" {
			return Result{}, fmt.Errorf("context %s requires credentials", s.Context)
		}
		return runCredentialed(ctx, s, onLine)
	case model.CtxLocalAdmin:
		// Skip UAC only when elevation is known to be real. When the token cannot
		// be read, IsElevated answers "elevated" (to block standard-user tasks);
		// for an administrator task that answer must not mean "no UAC prompt".
		if _, probeErr := elevationProbe(); s.Elevated && probeErr == nil {
			return runDirect(ctx, s, onLine, "direct-elevated")
		}
		return runElevated(ctx, s, onLine)
	case model.CtxStandardUser:
		return runDirect(ctx, s, onLine, "direct")
	default:
		return Result{}, &LaunchError{Message: fmt.Sprintf("unknown execution context %q", string(s.Context))}
	}
}

// Started reports whether the tool itself started, from what Run returned. A run
// that was stopped (timeout, interrupt) counts as started.
func Started(res Result, err error) bool {
	return err == nil || (res.Mode != "" && !IsLaunchError(err))
}

// interpreterArgv prepends the interpreter invocation to the tool's argv.
func interpreterArgv(s Spec) (string, []string) {
	switch strings.ToLower(s.Interpreter) {
	case "powershell":
		args := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", s.Exe}
		return "powershell.exe", append(args, s.Args...)
	case "python":
		// -I isolates the interpreter from the script's directory / env.
		return "python", append([]string{"-I", s.Exe}, s.Args...)
	default:
		return s.Exe, s.Args
	}
}

// runDirect streams the child's stdout/stderr live and to log files. The child
// is assigned to a kill-on-close Job Object so that, on timeout/cancel, the
// whole process tree is terminated (not just the direct child); this also
// guarantees the output pipes close so the reader goroutines unblock.
func runDirect(ctx context.Context, s Spec, onLine LineFunc, mode string) (Result, error) {
	name, argv := interpreterArgv(s)
	cmd := exec.CommandContext(ctx, name, argv...)
	cmd.Dir = s.WorkingDir
	// Every tool, not only the PowerShell ones: a program may start Windows
	// PowerShell itself. Only PSModulePath is left out (see package psenv).
	cmd.Env = psenv.Environ()

	// Prefer Job Object tree-kill over the default single-process kill.
	job, _ := newJobObject()
	if job != nil {
		cmd.Cancel = func() error {
			job.terminate(1)
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			return nil
		}
	}
	// Backstop: if a grandchild holds a pipe open, force-close after this delay.
	cmd.WaitDelay = 10 * time.Second

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		job.close()
		return Result{}, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		job.close()
		return Result{}, err
	}

	outFile, oerr := os.Create(s.StdoutLog)
	errFile, eerr := os.Create(s.StderrLog)
	defer closeIf(outFile)
	defer closeIf(errFile)
	if onLine != nil {
		if oerr != nil {
			onLine("stderr", "[privilege] warning: cannot create stdout log: "+oerr.Error())
		}
		if eerr != nil {
			onLine("stderr", "[privilege] warning: cannot create stderr log: "+eerr.Error())
		}
	}

	if err := cmd.Start(); err != nil {
		job.close()
		return Result{}, err
	}
	if job != nil {
		// Best-effort: a same-session process assigns cleanly.
		_ = job.assignPID(cmd.Process.Pid)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go pump(&wg, stdout, outFile, "stdout", onLine)
	go pump(&wg, stderr, errFile, "stderr", onLine)
	wg.Wait()

	err = cmd.Wait()
	job.close()
	return Result{ExitCode: exitCode(err), Mode: mode}, waitErr(err)
}

// runElevated re-launches the tool elevated via UAC. Because Start-Process
// -Verb RunAs cannot redirect streams, the tool's own file outputs are the
// record; stdout is not captured live. Exit code is returned via -PassThru.
func runElevated(ctx context.Context, s Spec, onLine LineFunc) (Result, error) {
	if onLine != nil {
		onLine("stdout", "[privilege] launching elevated via UAC (Start-Process -Verb RunAs); live output not captured, see tool output files")
	}
	ps, in := buildWrapper(s, true)
	return runPowerShellWrapper(ctx, ps, strings.NewReader(in), s, onLine, "elevated-runas")
}

// runCredentialed launches the tool under alternate credentials via a
// PSCredential. The password is written only to the helper's stdin.
func runCredentialed(ctx context.Context, s Spec, onLine LineFunc) (Result, error) {
	if onLine != nil {
		onLine("stdout", fmt.Sprintf("[privilege] launching as %s (alternate credentials)", s.Cred.Username))
	}
	ps, in := buildWrapper(s, false)
	return runPowerShellWrapper(ctx, ps, strings.NewReader(in), s, onLine, "credentialed")
}

// runPowerShellWrapper runs a PowerShell script passed via -Command, optionally
// feeding stdin, tailing the tool's stdout log for live display, and parsing a
// trailing "ADMUSTER_EXITCODE:<n>" marker emitted by the wrapper.
func runPowerShellWrapper(ctx context.Context, script string, stdin io.Reader, s Spec, onLine LineFunc, mode string) (Result, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe",
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Dir = s.WorkingDir
	cmd.Env = psenv.Environ() // no inherited PSModulePath; nothing of the run is added
	if stdin != nil {
		cmd.Stdin = stdin
	}

	// Job Object tree-kill for the wrapper. Note: a tool launched by the wrapper
	// via Start-Process at a different integrity level (UAC) or as a different
	// user (alternate credentials) runs outside this job and is not tree-killed.
	job, _ := newJobObject()
	if job != nil {
		cmd.Cancel = func() error {
			job.terminate(1)
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			return nil
		}
	}
	cmd.WaitDelay = 10 * time.Second

	wrapOut, err := cmd.StdoutPipe()
	if err != nil {
		job.close()
		return Result{}, err
	}
	cmd.Stderr = cmd.Stdout // fold wrapper stderr into its stdout stream

	if err := cmd.Start(); err != nil {
		job.close()
		return Result{}, err
	}
	if job != nil {
		_ = job.assignPID(cmd.Process.Pid)
	}

	// Tail the redirected tool stdout log for live display.
	stopTail := make(chan struct{})
	var tailWG sync.WaitGroup
	if onLine != nil {
		tailWG.Add(1)
		go tailFile(&tailWG, s.StdoutLog, "stdout", onLine, stopTail)
	}

	exit := -1
	gotExit := false
	launchFailed := ""
	sc := bufio.NewScanner(wrapOut)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "ADMUSTER_EXITCODE:") {
			v, convErr := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "ADMUSTER_EXITCODE:")))
			if convErr != nil {
				// An exit code that is not a number must never read as 0.
				launchFailed = "the helper reported an exit code that is not a number"
			} else {
				exit, gotExit = v, true
			}
			continue
		}
		if strings.HasPrefix(line, "ADMUSTER_LAUNCHFAILED:") {
			launchFailed = strings.TrimSpace(strings.TrimPrefix(line, "ADMUSTER_LAUNCHFAILED:"))
			if launchFailed == "" {
				launchFailed = "the helper reported a failure without a message"
			}
			continue
		}
		if onLine != nil && strings.TrimSpace(line) != "" {
			onLine("stderr", line) // wrapper diagnostics
		}
	}
	if sc.Err() != nil {
		_, _ = io.Copy(io.Discard, wrapOut) // never leave the pipe full: Wait would hang
	}
	werr := cmd.Wait()
	job.close()
	close(stopTail)
	tailWG.Wait()

	if ctx.Err() != nil {
		// Timeout or cancel: the helper was killed on purpose. This is the
		// caller's classification, not a launch failure (and must not make the
		// credential look refused).
		return Result{ExitCode: -1, Mode: mode}, ctx.Err()
	}
	if launchFailed == "" && !gotExit {
		// Neither an exit code nor a failure message: the helper itself broke.
		launchFailed = fmt.Sprintf("the helper ended without reporting the tool's exit code (helper exit %d)", exitCode(werr))
	}
	if launchFailed != "" {
		// Keep the cause with the task's evidence. Never replace a log that
		// already holds the tool's own output.
		if s.StderrLog != "" {
			if fi, statErr := os.Stat(s.StderrLog); statErr != nil || fi.Size() == 0 {
				_ = os.WriteFile(s.StderrLog, []byte("[privilege] launch failed: "+launchFailed+"\r\n"), 0o644)
			}
		}
		if onLine != nil {
			onLine("stderr", "[privilege] launch failed: "+launchFailed)
		}
		return Result{ExitCode: -1, Mode: mode}, &LaunchError{Message: launchFailed}
	}
	return Result{ExitCode: exit, Mode: mode}, nil
}

// LaunchError reports that the tool never started: a wrong password, a
// cancelled UAC prompt, a missing file, a refused logon. It is an error, never
// an exit code, so it can not be mistaken for a tool that ran and failed (or,
// for tools whose exit code is not trusted, for one that succeeded).
type LaunchError struct{ Message string }

func (e *LaunchError) Error() string { return "launch failed: " + e.Message }

// IsLaunchError reports whether err is a LaunchError.
func IsLaunchError(err error) bool {
	var le *LaunchError
	return errors.As(err, &le)
}

// wrapperConfig is what the helper needs to start the tool. It travels on the
// helper's standard input as base64 of UTF-8 JSON, so it is plain ASCII on the
// wire (no console code page can change it) and none of it, password included,
// becomes part of the helper's command text, where quotes, spaces and
// typographic characters could break or alter the command.
type wrapperConfig struct {
	File    string `json:"file"`
	ArgLine string `json:"argline"`
	Dir     string `json:"dir"`
	User    string `json:"user,omitempty"`
	Out     string `json:"out,omitempty"`
	Err     string `json:"err,omitempty"`
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// buildWrapper returns the helper PowerShell text for the elevated (UAC) or the
// credentialed route, and the text to write to its standard input. The helper
// text is constant: it contains no data of the run.
func buildWrapper(s Spec, elevated bool) (script, stdin string) {
	target, targetArgs := interpreterArgv(s)
	cfg := wrapperConfig{File: target, ArgLine: commandLine(targetArgs), Dir: s.WorkingDir}
	if elevated {
		j, _ := json.Marshal(cfg)
		return elevateScript, b64(string(j)) + "\r\n"
	}
	cfg.User, cfg.Out, cfg.Err = s.Cred.Username, s.StdoutLog, s.StderrLog
	j, _ := json.Marshal(cfg)
	return credentialScript, encodePasswordLine(s.Cred.Password) + b64(string(j)) + "\r\n"
}

// encodePasswordLine is the first line of the helper's standard input, and
// readPasswordPS the PowerShell that turns it back into $pw.
func encodePasswordLine(pw string) string { return b64(pw) + "\r\n" }

const readPasswordPS = "$pw = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine()))"

const readConfigPS = "$cfg = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine())) | ConvertFrom-Json"

// elevateScript is the Start-Process -Verb RunAs helper.
const elevateScript = `$ErrorActionPreference='Stop'
try {
  ` + readConfigPS + `
  $sp = @{ FilePath = $cfg.file; WorkingDirectory = $cfg.dir; PassThru = $true; Wait = $true }
  if ($cfg.argline -ne '') { $sp.ArgumentList = $cfg.argline }
  $p = Start-Process @sp -Verb RunAs
  if ($null -eq $p.ExitCode) { throw 'Windows did not report an exit code for the tool' }
  Write-Output ("ADMUSTER_EXITCODE:" + $p.ExitCode)
} catch {
  Write-Output ("ADMUSTER_LAUNCHFAILED:" + ($_.Exception.Message -replace '\s+', ' '))
}`

// credentialScript builds a PSCredential from the password on standard input
// and launches the tool with stream redirection to the task log files.
const credentialScript = `$ErrorActionPreference='Stop'
try {
  ` + readPasswordPS + `
  ` + readConfigPS + `
  $sec = ConvertTo-SecureString $pw -AsPlainText -Force
  $pw = $null
  $cred = New-Object System.Management.Automation.PSCredential($cfg.user, $sec)
  $sp = @{ FilePath = $cfg.file; WorkingDirectory = $cfg.dir; PassThru = $true }
  if ($cfg.argline -ne '') { $sp.ArgumentList = $cfg.argline }
  $p = Start-Process @sp -Credential $cred -RedirectStandardOutput $cfg.out -RedirectStandardError $cfg.err
  $null = $p.Handle   # keeps the process handle so ExitCode is not lost (known Start-Process quirk)
  $p.WaitForExit()
  if ($null -eq $p.ExitCode) { throw 'Windows did not report an exit code for the tool' }
  Write-Output ("ADMUSTER_EXITCODE:" + $p.ExitCode)
} catch {
  Write-Output ("ADMUSTER_LAUNCHFAILED:" + ($_.Exception.Message -replace '\s+', ' '))
}`

// quoteArg quotes one argument for a Windows command line, following the rules
// CommandLineToArgvW (and so every ordinary program) uses to split it again.
func quoteArg(a string) string {
	if a == "" {
		return `""`
	}
	if !strings.ContainsAny(a, " \t\n\v\"") {
		return a
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for i := 0; i < len(a); i++ {
		switch c := a[i]; c {
		case '\\':
			backslashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, backslashes*2+1))
			b.WriteByte('"')
			backslashes = 0
		default:
			b.WriteString(strings.Repeat(`\`, backslashes))
			backslashes = 0
			b.WriteByte(c)
		}
	}
	b.WriteString(strings.Repeat(`\`, backslashes*2))
	b.WriteByte('"')
	return b.String()
}

// commandLine joins arguments into one command-line string.
func commandLine(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = quoteArg(a)
	}
	return strings.Join(q, " ")
}

// --- helpers ---

func pump(wg *sync.WaitGroup, r io.Reader, f *os.File, stream string, onLine LineFunc) {
	defer wg.Done()
	// A line of any length is read to its end (in pieces): a tool that prints a
	// huge line must not stop the reading, or it would block on a full pipe.
	// The log file receives every byte; the live display gets the first piece.
	br := bufio.NewReaderSize(r, 64*1024)
	continuing := false
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err == nil {
			if f != nil {
				_, _ = f.Write(chunk)
				if !isPrefix {
					_, _ = f.WriteString("\r\n")
				}
			}
			if onLine != nil && !continuing {
				onLine(stream, string(chunk))
			}
			continuing = isPrefix
			continue
		}
		return
	}
}

func tailFile(wg *sync.WaitGroup, path, stream string, onLine LineFunc, stop <-chan struct{}) {
	defer wg.Done()
	var f *os.File
	var rd *bufio.Reader
	var pending string // holds an incomplete (no newline yet) line across ticks
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	// drainFinal emits any leftover partial line (called once at stop).
	emit := func(final bool) {
		if f == nil {
			nf, err := os.Open(path)
			if err != nil {
				return
			}
			f = nf
			rd = bufio.NewReader(f)
		}
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				// No newline yet: keep the fragment buffered for the next tick.
				pending += line
				break
			}
			onLine(stream, strings.TrimRight(pending+line, "\r\n"))
			pending = ""
		}
		if final && pending != "" {
			onLine(stream, strings.TrimRight(pending, "\r\n"))
			pending = ""
		}
	}
	for {
		select {
		case <-stop:
			emit(true) // final drain, including any trailing partial line
			if f != nil {
				_ = f.Close()
			}
			return
		case <-ticker.C:
			emit(false)
		}
	}
}

func closeIf(f *os.File) {
	if f != nil {
		_ = f.Close()
	}
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return -1
}

// waitErr suppresses *exec.ExitError (a non-zero exit is data, not a Go error)
// but surfaces real failures (binary not found, context cancelled, etc.).
func waitErr(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := err.(*exec.ExitError); ok {
		return nil
	}
	return err
}

// DefaultLogPaths returns conventional stdout/stderr log paths for a task id in
// its working directory.
func DefaultLogPaths(workdir, taskID string) (string, string) {
	return filepath.Join(workdir, taskID+".stdout.log"),
		filepath.Join(workdir, taskID+".stderr.log")
}

package privilege

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/psenv"
)

// Confirmation tests for the 1.2.1 audit. Each test
// states the CORRECT behaviour, so it fails while the defect is present. Only
// invented values are used; no domain and no real account is involved.

func auditCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func runPS(t *testing.T, script string, stdin string) (string, error) {
	t.Helper()
	c := exec.CommandContext(auditCtx(t), "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	c.Env = psenv.Environ() // the environment the product gives Windows PowerShell
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	b, err := c.CombinedOutput()
	return string(b), err
}

var credentialLine = regexp.MustCompile(`(?m)^\s*\$cred = .*\r?\n`)

// withoutIdentity turns the product's helper text into one that starts the same
// process as the current user and without UAC: it removes the credential and
// the " -Verb RunAs". Nothing else of the text is touched.
func withoutIdentity(w string) string {
	w = credentialLine.ReplaceAllString(w, "")
	w = strings.Replace(w, " -Credential $cred", "", 1)
	return strings.Replace(w, " -Verb RunAs", "", 1)
}

const (
	routeDirect     = "direct"
	routeElevated   = "elevated"
	routeCredential = "credentialed"
)

const auditArgScript = "$lines = New-Object System.Collections.Generic.List[string]\r\n" +
	"$lines.Add('COUNT=' + $args.Count)\r\n" +
	"foreach ($a in $args) { $lines.Add('ARG=[' + $a + ']') }\r\n" +
	"[IO.File]::WriteAllLines($env:ADMUSTER_PROBE_OUT, $lines.ToArray())\r\n"

// startProblem says why a route delivered nothing, or that it reported a failed
// launch; "" when the script ran. Without it a broken route shows only as empty
// output, and the reason it gave (ADMUSTER_LAUNCHFAILED) is lost.
func startProblem(said string, err error, delivered []byte) string {
	if err == nil && len(delivered) > 0 && !strings.Contains(said, "ADMUSTER_LAUNCHFAILED:") {
		return ""
	}
	return fmt.Sprintf("the script delivered %d bytes; process error: %v; output: %q", len(delivered), err, strings.TrimSpace(said))
}

// A route that cannot start the tool must leave its own reason in the test log.
func TestAuditStartProblemKeepsTheLaunchFailure(t *testing.T) {
	spec := Spec{Context: model.CtxLocalAdmin, Interpreter: "powershell", Exe: filepath.Join(t.TempDir(), "args.ps1"),
		WorkingDir: filepath.Join(t.TempDir(), "missing"), Cred: &Credential{Username: `.\unused`, Password: "Invented-Pw-0013"}}
	spec.StdoutLog, spec.StderrLog = filepath.Join(t.TempDir(), "o.log"), filepath.Join(t.TempDir(), "e.log")
	for _, elevated := range []bool{true, false} {
		w, in := buildWrapper(spec, elevated)
		said, err := runPS(t, withoutIdentity(w), in)
		note := startProblem(said, err, nil)
		_, reason, found := strings.Cut(note, "ADMUSTER_LAUNCHFAILED:")
		if !found || len(strings.TrimSpace(reason)) < 10 {
			t.Errorf("elevated=%v: the reason is not shown: %s", elevated, note)
		}
	}
	if note := startProblem("ADMUSTER_EXITCODE:0", nil, []byte("COUNT=0")); note != "" {
		t.Errorf("a route that worked is reported as a problem: %s", note)
	}
}

// auditArgs starts the argument-printing script directly, or through the text
// the product builds for the elevated or the credentialed route.
func auditArgs(t *testing.T, route, folder string, args []string) string {
	t.Helper()
	base := filepath.Join(t.TempDir(), folder)
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(base, "args.ps1")
	if err := os.WriteFile(script, []byte(auditArgScript), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "args.txt")
	t.Setenv("ADMUSTER_PROBE_OUT", out)
	spec := Spec{Context: model.CtxLocalAdmin, Interpreter: "powershell", Exe: script, Args: args, WorkingDir: base,
		StdoutLog: filepath.Join(base, "o.log"), StderrLog: filepath.Join(base, "e.log"),
		Cred: &Credential{Username: `.\unused`, Password: "Invented-Pw-0012"}}
	var said string
	var startErr error
	switch route {
	case routeDirect:
		target, targs := interpreterArgv(spec)
		c := exec.CommandContext(auditCtx(t), target, targs...)
		c.Env = psenv.Environ()
		text, err := c.CombinedOutput()
		said, startErr = string(text), err
	default:
		w, in := buildWrapper(spec, route == routeElevated)
		said, startErr = runPS(t, withoutIdentity(w), in)
	}
	b, _ := os.ReadFile(out)
	if note := startProblem(said, startErr, b); note != "" {
		t.Logf("%s route: %s", route, note)
	}
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n"))
}

func auditArgCase(t *testing.T, folder string, args []string) {
	t.Helper()
	for _, route := range []string{routeElevated, routeCredential} {
		if got := auditArgs(t, route, "plain", []string{"alpha", "omega"}); got != "COUNT=2\nARG=[alpha]\nARG=[omega]" {
			t.Fatalf("control failed: plain arguments through the %s route gave %q", route, got)
		}
		direct := auditArgs(t, routeDirect, folder, args)
		if direct == "" {
			t.Fatal("control failed: direct start produced nothing")
		}
		if wrapped := auditArgs(t, route, folder, args); wrapped != direct {
			t.Errorf("%s route: planned arguments differ from delivered ones\n direct : %q\n wrapper: %q", route, direct, wrapped)
		}
	}
}

// An argument with a space, an empty argument, a program folder with a space.
func TestAuditArgumentWithSpace(t *testing.T) {
	auditArgCase(t, "plain", []string{"alpha", "two words", "omega"})
}
func TestAuditProgramFolderWithSpace(t *testing.T) {
	auditArgCase(t, "dir with space", []string{"alpha", "omega"})
}
func TestAuditEmptyArgument(t *testing.T) {
	auditArgCase(t, "plain", []string{"alpha", "", "omega"})
}

// Values with typographic quotes (or with quotes of any kind) must
// reach the tool unchanged, and must not run anything.
func TestAuditQuotesInArgumentsArriveUnchanged(t *testing.T) {
	auditArgCase(t, "plain", []string{"admuster\u2019probe", "admuster\u2018probe", "admuster\u201cprobe\u201d", "it's", `say "hi"`, `back\slash\`})
}

func TestAuditTypographicQuoteCannotInjectCommands(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "injected.txt")
	// The first typographic quote ends the string; the "#" turns the rest of
	// the helper's line into a comment so that the text still parses.
	crafted := "x\u2019); Set-Content -LiteralPath \"" + marker + "\" -Value y; #"
	direct := auditArgs(t, routeDirect, "plain", []string{crafted})
	if direct == "" {
		t.Fatal("control failed: direct start produced nothing")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("control failed: the direct start itself created the marker")
	}
	for _, route := range []string{routeElevated, routeCredential} {
		// Control: a route that starts nothing creates no marker either, so the
		// route must first be seen delivering plain arguments.
		if got := auditArgs(t, route, "plain", []string{"alpha", "omega"}); got != "COUNT=2\nARG=[alpha]\nARG=[omega]" {
			t.Fatalf("control failed: plain arguments through the %s route gave %q", route, got)
		}
		if got := auditArgs(t, route, "plain", []string{crafted}); got != direct {
			t.Errorf("%s route: the crafted value did not arrive as the direct start delivers it\n direct : %q\n wrapper: %q", route, direct, got)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%s route: a value containing typographic quotes ran an extra PowerShell command", route)
		}
	}
	// A user name or folder with such a quote must not break or inject either;
	// the tool must still be seen starting from that folder.
	dirDirect := auditArgs(t, routeDirect, "dir\u2019s", []string{"alpha"})
	if dirDirect == "" {
		t.Fatal("control failed: direct start from a folder with a typographic quote produced nothing")
	}
	if got := auditArgs(t, routeElevated, "dir\u2019s", []string{"alpha"}); got != dirDirect {
		t.Errorf("a folder name with a typographic quote: the elevated route delivered %q, the direct start %q", got, dirDirect)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a folder name with a typographic quote ran an extra command")
	}
}

// A password with accented letters must reach the credential
// builder unchanged.
func TestAuditAccentedPasswordArrivesUnchanged(t *testing.T) {
	out := filepath.Join(t.TempDir(), "pw.txt")
	script := "$ErrorActionPreference='Stop'\ntry {\n" + readPasswordPS +
		"\n[IO.File]::WriteAllText('" + out + "', $pw)\n} catch { Write-Output $_.Exception.Message }"
	// Control: a plain password must arrive, or the cut script is not working.
	_, _ = runPS(t, script, encodePasswordLine("Plain-Pw-1234"))
	if b, _ := os.ReadFile(out); string(b) != "Plain-Pw-1234" {
		t.Fatalf("control failed: plain password arrived as %q", b)
	}
	pw := "P\u00e0ss\u00e9-w\u00f6rd-9\u20ac"
	_, _ = runPS(t, script, encodePasswordLine(pw))
	b, _ := os.ReadFile(out)
	if got := string(b); got != pw {
		t.Fatalf("password sent as %q was read as %q (bytes % x)", pw, got, b)
	}
}

// The password must not be part of the helper's command text, even
// when a tool takes it as an argument.
func TestAuditPasswordNotInHelperCommandText(t *testing.T) {
	pw := "Invented-Pw-0002"
	spec := Spec{Context: model.CtxDomainUser, Interpreter: "", Exe: `C:\t\tool.exe`, Args: []string{"--user", "u", "--password", pw},
		WorkingDir: `C:\w`, StdoutLog: `C:\o.log`, StderrLog: `C:\e.log`, Cred: &Credential{Username: `.\u`, Password: pw}}
	text, _ := buildWrapper(spec, false)
	if strings.Contains(text, pw) {
		t.Fatal("the password is written into the text of the helper command")
	}
}

// A secret printed by a tool must be removed from the log file
// that each launch route really writes, including secrets with accents.
func auditEncoding(t *testing.T, wrapped bool) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "emit.ps1")
	// A console that is not UTF-8 is the normal case on Windows (the OEM code
	// page). A test runner may switch its own console to UTF-8, so the
	// script puts the console back to the machine's OEM page before printing.
	body := "[Console]::OutputEncoding = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)\r\n" +
		"Write-Output 'admuster-plain-sentinel-1111'\r\n" +
		"Write-Output ('admuster-' + [char]0x00E0 + '-accent-sentinel-2222')\r\n"
	if err := os.WriteFile(script, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	outLog, errLog := filepath.Join(dir, "o.log"), filepath.Join(dir, "e.log")
	spec := Spec{Context: model.CtxStandardUser, Interpreter: "powershell", Exe: script, WorkingDir: dir, StdoutLog: outLog, StderrLog: errLog,
		Cred: &Credential{Username: `.\unused`, Password: "not-a-real-password"}}
	if wrapped {
		w, in := buildWrapper(spec, false)
		said, startErr := runPS(t, withoutIdentity(w), in)
		if log, _ := os.ReadFile(outLog); startProblem(said, startErr, log) != "" {
			t.Logf("credentialed route: %s", startProblem(said, startErr, log))
		}
	} else if _, err := Run(auditCtx(t), spec, nil); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(outLog)
	if !strings.Contains(string(before), "plain-sentinel-1111") || !strings.Contains(string(before), "accent-sentinel-2222") {
		t.Fatalf("control failed: log lacks the test lines: %q", before)
	}
	r := logx.NewRedactor()
	r.AddSecret("admuster-plain-sentinel-1111")
	r.AddSecret("admuster-\u00e0-accent-sentinel-2222")
	if err := r.ScrubFile(outLog); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(outLog)
	if strings.Contains(string(after), "plain-sentinel-1111") {
		t.Fatal("control failed: the plain secret was not removed")
	}
	if strings.Contains(string(after), "accent-sentinel-2222") {
		t.Fatalf("a secret with an accented letter stayed in the log after cleanup; log bytes: % x", after)
	}
}

func TestAuditAccentedSecretRemovedDirectRoute(t *testing.T)   { auditEncoding(t, false) }
func TestAuditAccentedSecretRemovedRedirectRoute(t *testing.T) { auditEncoding(t, true) }

// Other observation: a tool that prints a line longer than 8 MB must not stop
// the reading of its output (the tool would block on a full pipe).
func TestAuditLongOutputLineDoesNotStopCapture(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "long.ps1")
	body := "[Console]::Out.Write(('a' * (9MB)))\r\n[Console]::Out.WriteLine('')\r\nWrite-Output 'after-long-line'\r\n"
	if err := os.WriteFile(script, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	outLog, errLog := filepath.Join(dir, "o.log"), filepath.Join(dir, "e.log")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	res, err := Run(ctx, Spec{Context: model.CtxStandardUser, Interpreter: "powershell", Exe: script, WorkingDir: dir, StdoutLog: outLog, StderrLog: errLog}, nil)
	b, _ := os.ReadFile(outLog)
	if ctx.Err() != nil || err != nil || !strings.Contains(string(b), "after-long-line") {
		t.Fatalf("output capture stopped at the long line (exit %d, error %v, context %v, log size %d)", res.ExitCode, err, ctx.Err(), len(b))
	}
}

// When the elevation question cannot be answered, the program must
// assume it IS elevated (so a standard-user task is blocked), never the reverse.
func TestAuditElevationFailsClosed(t *testing.T) {
	old := elevationProbe
	defer func() { elevationProbe = old }()
	elevationProbe = func() (bool, error) { return false, errors.New("probe refused") }
	if !IsElevated() {
		t.Fatal("an unanswerable elevation check was reported as not elevated")
	}
}

// On a test machine: the real check answers, without error, and says "not
// elevated" for a user who is not an administrator.
func TestAuditRealTokenCheckAnswers(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	elevated, err := tokenElevation()
	if err != nil {
		t.Fatalf("the token check failed: %v", err)
	}
	if elevated {
		t.Skip("the test runs elevated: nothing to judge for the non-admin case")
	}
}

// Review finding: the helper's reply must be read exactly.
func wrapperRun(t *testing.T, ctx context.Context, script, existingErr string) (Result, error, string) {
	t.Helper()
	dir := t.TempDir()
	errLog := filepath.Join(dir, "e.log")
	if existingErr != "" {
		if err := os.WriteFile(errLog, []byte(existingErr), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := runPowerShellWrapper(ctx, script, nil, Spec{WorkingDir: dir, StdoutLog: filepath.Join(dir, "o.log"), StderrLog: errLog}, nil, "test")
	b, _ := os.ReadFile(errLog)
	return res, err, string(b)
}

// A tool that really exits with -1 is a tool that ran and failed: not a launch
// failure, and its own error log is kept.
func TestAuditWrapperExitCodeMinusOneIsARealExit(t *testing.T) {
	res, err, log := wrapperRun(t, auditCtx(t), "Write-Output 'ADMUSTER_EXITCODE:-1'", "the tool's own error text")
	if err != nil || res.ExitCode != -1 {
		t.Fatalf("exit -1 reported as result %+v, error %v", res, err)
	}
	if log != "the tool's own error text" {
		t.Fatalf("the tool's error log was changed: %q", log)
	}
}

// An exit code that is missing or not a number must never read as success.
func TestAuditWrapperEmptyExitCodeIsNotSuccess(t *testing.T) {
	_, err, _ := wrapperRun(t, auditCtx(t), "Write-Output 'ADMUSTER_EXITCODE:'", "")
	if !IsLaunchError(err) {
		t.Fatalf("an empty exit code was accepted (error %v)", err)
	}
}

// A timeout is the caller's to classify: it must not look like a refused logon.
func TestAuditWrapperTimeoutIsNotALaunchError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err, _ := wrapperRun(t, ctx, "Start-Sleep -Seconds 60", "")
	if err == nil || IsLaunchError(err) {
		t.Fatalf("a timeout was reported as %v", err)
	}
}

// Review: with an unreadable token, an administrator task must still go through
// the UAC path (never "already elevated, no prompt").
func TestAuditLocalAdminWithUnknownElevationDoesNotRunDirect(t *testing.T) {
	old := elevationProbe
	defer func() { elevationProbe = old }()
	elevationProbe = func() (bool, error) { return false, errors.New("probe refused") }
	dir := t.TempDir()
	// A tool that cannot start: the elevated path (Start-Process -Verb RunAs)
	// reports a launch failure with its own mode, the direct path does not.
	res, _ := Run(auditCtx(t), Spec{Context: model.CtxLocalAdmin, Elevated: true, Interpreter: "", Exe: filepath.Join(dir, "no-such-tool.exe"), WorkingDir: dir,
		StdoutLog: filepath.Join(dir, "o.log"), StderrLog: filepath.Join(dir, "e.log")}, nil)
	if res.Mode == "direct-elevated" {
		t.Fatal("an administrator task ran as 'direct-elevated' although elevation could not be confirmed")
	}
}

// End to end: a tool that prints its own command line shows
// the password in command-line-quoted form. After the log is cleaned, no part
// of the password may remain.
func TestAuditCommandLineQuotedPasswordIsCleaned(t *testing.T) {
	secret := `In"v\ent&<ed>%9^ pw`
	dir := t.TempDir()
	script := filepath.Join(dir, "echo-cmdline.ps1")
	if err := os.WriteFile(script, []byte("[Console]::Out.WriteLine('CMDLINE=' + [Environment]::CommandLine)\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outLog, errLog := filepath.Join(dir, "o.log"), filepath.Join(dir, "e.log")
	res, err := Run(auditCtx(t), Spec{Context: model.CtxStandardUser, Interpreter: "powershell", Exe: script, Args: []string{secret}, WorkingDir: dir, StdoutLog: outLog, StderrLog: errLog}, nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("run: %+v %v", res, err)
	}
	before, _ := os.ReadFile(outLog)
	if !strings.Contains(string(before), `ent&<ed>%9^`) {
		t.Fatalf("the tool did not print the argument (test precondition): %q", before)
	}
	r := logx.NewRedactor()
	r.AddSecret(secret)
	if err := r.ScrubFile(outLog); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(outLog)
	if strings.Contains(string(after), "ent&<ed>") || strings.Contains(string(after), "9^") {
		t.Fatalf("part of the password is still in the log: %q", after)
	}
}

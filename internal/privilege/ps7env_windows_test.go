//go:build windows

package privilege

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/psenv/psenvtest"
)

// An operator who starts the program from a PowerShell 7 window passes on a
// PSModulePath with which Windows PowerShell cannot load
// Microsoft.PowerShell.Security (ConvertTo-SecureString). These tests set that
// path themselves, so the condition holds whatever shell starts the tests, and
// then go through the product's own launch code: runPowerShellWrapper for the
// credentialed and elevated helpers, Run for the direct start.

const ps7Args = "COUNT=2\nARG=[alpha]\nARG=[omega]"

// ps7ToolScript is the argument-printing tool, made to need the Security module
// first: it writes nothing unless the module path it inherits from the helper
// lets it load. This makes the elevated route, whose helper uses no command of
// that module, a real check of what the tool receives.
const ps7ToolScript = "$ErrorActionPreference='Stop'\r\n$null = ConvertTo-SecureString 'x' -AsPlainText -Force\r\n" + auditArgScript

// wrapperUnderPS7Path runs the product's helper for one route (identity and
// UAC removed, as in the audit tests) through runPowerShellWrapper.
func wrapperUnderPS7Path(t *testing.T, elevated bool) (Result, error, string) {
	t.Helper()
	base := t.TempDir()
	script := filepath.Join(base, "args.ps1")
	if err := os.WriteFile(script, []byte(ps7ToolScript), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(base, "args.txt")
	t.Setenv("ADMUSTER_PROBE_OUT", out)
	spec := Spec{Context: model.CtxDomainUser, Interpreter: "powershell", Exe: script, Args: []string{"alpha", "omega"}, WorkingDir: base,
		StdoutLog: filepath.Join(base, "o.log"), StderrLog: filepath.Join(base, "e.log"),
		Cred: &Credential{Username: `.\unused`, Password: "Invented-Pw-0031"}}
	w, in := buildWrapper(spec, elevated)
	res, err := runPowerShellWrapper(auditCtx(t), withoutIdentity(w), strings.NewReader(in), spec, nil, "test")
	b, _ := os.ReadFile(out)
	return res, err, strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n"))
}

func TestPS7ModulePathCredentialedRouteLaunches(t *testing.T) {
	psenvtest.SetPowerShell7ModulePath(t)
	res, err, got := wrapperUnderPS7Path(t, false)
	if err != nil || res.ExitCode != 0 || got != ps7Args {
		t.Fatalf("credentialed helper under a PowerShell 7 module path: result %+v, error %v, tool received %q", res, err, got)
	}
}

func TestPS7ModulePathElevatedRouteLaunches(t *testing.T) {
	psenvtest.SetPowerShell7ModulePath(t)
	res, err, got := wrapperUnderPS7Path(t, true)
	if err != nil || res.ExitCode != 0 || got != ps7Args {
		t.Fatalf("elevated helper under a PowerShell 7 module path: result %+v, error %v, tool received %q", res, err, got)
	}
}

// A PowerShell tool started directly must be able to use the module too.
func TestPS7ModulePathDirectRouteLoadsSecurityModule(t *testing.T) {
	psenvtest.SetPowerShell7ModulePath(t)
	dir := t.TempDir()
	script := filepath.Join(dir, "sec.ps1")
	body := "$ErrorActionPreference='Stop'\r\n$null = ConvertTo-SecureString 'x' -AsPlainText -Force\r\nWrite-Output 'ADMUSTER_SECURITY_OK'\r\n"
	if err := os.WriteFile(script, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	outLog, errLog := filepath.Join(dir, "o.log"), filepath.Join(dir, "e.log")
	res, err := Run(auditCtx(t), Spec{Context: model.CtxStandardUser, Interpreter: "powershell", Exe: script, WorkingDir: dir, StdoutLog: outLog, StderrLog: errLog}, nil)
	o, _ := os.ReadFile(outLog)
	e, _ := os.ReadFile(errLog)
	if err != nil || res.ExitCode != 0 || !strings.Contains(string(o), "ADMUSTER_SECURITY_OK") {
		t.Fatalf("direct start under a PowerShell 7 module path: result %+v, error %v\nstdout: %s\nstderr: %s", res, err, o, e)
	}
}

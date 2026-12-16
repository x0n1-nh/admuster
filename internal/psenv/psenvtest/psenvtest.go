// Package psenvtest reproduces, inside a test, the environment a PowerShell 7
// window gives the programs it starts. Only tests import it.
package psenvtest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fakeManifest = `@{
  ModuleVersion = '7.0.0'
  RootModule = 'Microsoft.PowerShell.Security.psm1'
  CmdletsToExport = @('ConvertTo-SecureString', 'ConvertFrom-SecureString', 'Get-AuthenticodeSignature', 'Set-AuthenticodeSignature')
  FunctionsToExport = @()
  AliasesToExport = @()
  VariablesToExport = @()
}
`

const fakeModule = "throw 'stand-in for the PowerShell 7 module: Windows PowerShell cannot load it'\r\n"

// securityProbe prints its marker only when the Microsoft.PowerShell.Security
// module loads. Without 'Stop' the failed command is a non-terminating error and
// the marker would still be printed.
const securityProbe = "$ErrorActionPreference='Stop'; $null = ConvertTo-SecureString 'x' -AsPlainText -Force; 'ADMUSTER_SECURITY_OK'"

// SetPowerShell7ModulePath sets PSModulePath, for the rest of the test, in the
// shape PowerShell 7 gives its children: first a folder holding a
// Microsoft.PowerShell.Security that Windows PowerShell finds but cannot load
// (it stands in for PowerShell 7's own module folder, so the condition does not
// depend on PowerShell 7 being installed), then PowerShell 7's real module
// folder when it is installed, then Windows PowerShell's folders.
//
// It then checks that the condition is real: a Windows PowerShell child that
// inherits this PSModulePath must fail to run ConvertTo-SecureString, and fail
// for this reason (CouldNotAutoloadMatchingModule, as PowerShell 7's module
// gives on the GitHub runner). Otherwise the test stops with "CONDITION NOT
// REPRODUCED", because a pass would then prove nothing.
func SetPowerShell7ModulePath(t *testing.T) {
	t.Helper()
	fake := filepath.Join(t.TempDir(), "ps7-modules")
	mod := filepath.Join(fake, "Microsoft.PowerShell.Security")
	if err := os.MkdirAll(mod, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mod, "Microsoft.PowerShell.Security.psd1"), []byte(fakeManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mod, "Microsoft.PowerShell.Security.psm1"), []byte(fakeModule), 0o644); err != nil {
		t.Fatal(err)
	}
	parts := []string{fake}
	pf, root := os.Getenv("ProgramFiles"), os.Getenv("SystemRoot")
	if pf != "" {
		if p7 := filepath.Join(pf, "PowerShell", "7", "Modules"); isDir(p7) {
			parts = append(parts, p7)
		}
		parts = append(parts, filepath.Join(pf, "WindowsPowerShell", "Modules"))
	}
	if root != "" {
		parts = append(parts, filepath.Join(root, "system32", "WindowsPowerShell", "v1.0", "Modules"))
	}
	t.Setenv("PSModulePath", strings.Join(parts, ";"))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// Inherits this process's environment on purpose: this is what every child
	// started without psenv.Environ sees.
	out, _ := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", securityProbe).CombinedOutput()
	if strings.Contains(string(out), "ADMUSTER_SECURITY_OK") || !strings.Contains(string(out), "CouldNotAutoloadMatchingModule") {
		t.Fatalf("CONDITION NOT REPRODUCED: Windows PowerShell did not fail to load Microsoft.PowerShell.Security as expected with PSModulePath=%q; this test cannot judge the fix\n%s",
			os.Getenv("PSModulePath"), out)
	}
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

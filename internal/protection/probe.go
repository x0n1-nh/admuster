package protection

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/psenv"
)

// probeScript only reads: the antivirus products registered with Windows
// Security Center and, when the module is there, Get-MpComputerStatus. It needs
// no elevation. It holds no double quote, so it passes the command line intact.
const probeScript = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$o = @{ wsc_ok = $false; wsc_error = ''; products = @(); mp_module = $null; mp_ok = $false; mp_error = ''; realtime = $null; antivirus = $null; tamper = $null }
try {
  $o.products = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct | Select-Object -Property displayName, productState)
  $o.wsc_ok = $true
} catch { $o.wsc_error = '' + $_.Exception.Message }
try {
  try { $c = Get-Command -Name Get-MpComputerStatus; $o.mp_module = $true }
  catch { if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { $o.mp_module = $false } else { throw } }
  if ($o.mp_module) {
    $s = Get-MpComputerStatus
    $o.realtime = $s.RealTimeProtectionEnabled
    $o.antivirus = $s.AntivirusEnabled
    $o.tamper = $s.IsTamperProtected
    $o.mp_ok = $true
  }
} catch { $o.mp_error = '' + $_.Exception.Message }
ConvertTo-Json -InputObject $o -Depth 3 -Compress
`

const probeTimeout = 30 * time.Second

// Read queries the host. It never fails: what cannot be read is reported in the
// record and makes the state unknown.
func Read(ctx context.Context) model.ProtectionRecord {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	return read(ctx, powershellPath(), "-NoProfile", "-NonInteractive", "-Command", probeScript)
}

// read runs one probe command. Its stdin is left empty, so it cannot swallow
// answers piped to this program.
func read(ctx context.Context, name string, args ...string) model.ProtectionRecord {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = psenv.Environ()       // see package psenv: no inherited PSModulePath
	cmd.WaitDelay = 2 * time.Second // do not wait for whatever keeps the pipes open
	out, err := cmd.Output()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		err = errors.New("no answer in time")
	case errors.As(err, &exit) && len(exit.Stderr) > 0:
		first, _, _ := strings.Cut(strings.TrimSpace(string(exit.Stderr)), "\n")
		err = errors.New(err.Error() + ": " + first)
	}
	return Evaluate(out, err)
}

// powershellPath names Windows PowerShell by its full path, so that a program of
// the same name found first on PATH is not the one that answers.
func powershellPath() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		return filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	}
	return "powershell.exe"
}

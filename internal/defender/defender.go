// Package defender performs a read-only inspection of Windows Defender status.
// It never changes any protection setting; it only reports what it finds.
package defender

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/psenv"
)

// Status is the collected Defender state. Pointer/omitempty is avoided in favour
// of an explicit Available flag plus per-field strings so partial results are
// still presentable.
type Status struct {
	Available            bool     `json:"available"`
	AntivirusEnabled     string   `json:"antivirus_enabled"`
	RealTimeProtection   string   `json:"realtime_protection"`
	TamperProtection     string   `json:"tamper_protection"`
	ServiceState         string   `json:"service_state"`
	AMEngineVersion      string   `json:"am_engine_version"`
	AMSignatureVersion   string   `json:"am_signature_version"`
	AMProductVersion     string   `json:"am_product_version"`
	SignatureLastUpdated string   `json:"signature_last_updated"`
	Errors               []string `json:"errors,omitempty"`
}

// raw mirrors the JSON emitted by the PowerShell probe.
type raw struct {
	AMServiceEnabled              *bool  `json:"AMServiceEnabled"`
	RealTimeProtectionEnabled     *bool  `json:"RealTimeProtectionEnabled"`
	IsTamperProtected             *bool  `json:"IsTamperProtected"`
	AMServiceState                *int   `json:"AMServiceState"`
	AMEngineVersion               string `json:"AMEngineVersion"`
	AntivirusSignatureVersion     string `json:"AntivirusSignatureVersion"`
	AMProductVersion              string `json:"AMProductVersion"`
	AntivirusSignatureLastUpdated string `json:"AntivirusSignatureLastUpdated"`
	ServiceStatus                 string `json:"ServiceStatus"`
}

// The probe queries Get-MpComputerStatus (and the Defender service) and emits a
// single JSON object. Errors are tolerated field-by-field so a locked-down host
// still yields partial data.
const probeScript = `
$ErrorActionPreference = 'SilentlyContinue'
$o = [ordered]@{}
try {
  $s = Get-MpComputerStatus
  $o.AMServiceEnabled = [bool]$s.AMServiceEnabled
  $o.RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
  $o.IsTamperProtected = [bool]$s.IsTamperProtected
  $o.AMEngineVersion = [string]$s.AMEngineVersion
  $o.AntivirusSignatureVersion = [string]$s.AntivirusSignatureVersion
  $o.AMProductVersion = [string]$s.AMProductVersion
  $o.AntivirusSignatureLastUpdated = [string]$s.AntivirusSignatureLastUpdated
} catch {}
try {
  $svc = Get-Service -Name WinDefend
  $o.ServiceStatus = [string]$svc.Status
} catch {}
$o | ConvertTo-Json -Compress
`

// Check runs the read-only probe with a timeout and returns a Status. It never
// returns a nil Status; on total failure Available is false and Errors is set.
func Check(parent context.Context) *Status {
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()

	st := &Status{}
	cmd := exec.CommandContext(ctx, "powershell.exe",
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-Command", probeScript)
	cmd.Env = psenv.Environ() // no inherited PSModulePath (see package psenv)
	out, err := cmd.Output()
	if err != nil {
		st.Errors = append(st.Errors, "failed to run Defender probe: "+err.Error())
		if len(out) == 0 {
			return st
		}
	}

	text := strings.TrimSpace(string(out))
	if text == "" {
		st.Errors = append(st.Errors, "Defender probe returned no data (cmdlet may be unavailable on this host)")
		return st
	}

	var r raw
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		st.Errors = append(st.Errors, "could not parse Defender status: "+err.Error())
		return st
	}

	st.Available = true
	st.AntivirusEnabled = boolStr(r.AMServiceEnabled)
	st.RealTimeProtection = boolStr(r.RealTimeProtectionEnabled)
	st.TamperProtection = boolStr(r.IsTamperProtected)
	st.AMEngineVersion = orUnknown(r.AMEngineVersion)
	st.AMSignatureVersion = orUnknown(r.AntivirusSignatureVersion)
	st.AMProductVersion = orUnknown(r.AMProductVersion)
	st.SignatureLastUpdated = orUnknown(r.AntivirusSignatureLastUpdated)
	if r.ServiceStatus != "" {
		st.ServiceState = r.ServiceStatus
	} else {
		st.ServiceState = "unknown"
	}
	return st
}

func boolStr(b *bool) string {
	if b == nil {
		return "unknown"
	}
	if *b {
		return "enabled"
	}
	return "disabled"
}

func orUnknown(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unknown"
	}
	return s
}

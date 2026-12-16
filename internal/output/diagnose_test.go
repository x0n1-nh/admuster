package output

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// psRecord is the exact shape Windows PowerShell 5.1 writes to a redirected
// stderr for a terminating `throw` (Italian UI, wrapped at console width),
// captured on the build host. Synthetic message, real formatting.
const psRecord = "ActiveDirectory module not available. Install RSAT-AD-PowerShell or provide the portable module.\r\n" +
	"In C:\\tools\\golf\\golf_inventory.ps1:33 car:5\r\n" +
	"+     throw \"ActiveDirectory module not available. Install RSAT-AD-Power ...\r\n" +
	"+     ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\r\n" +
	"    + CategoryInfo          : OperationStopped: (ActiveDirectory...ortable module.:String) [], RuntimeException\r\n" +
	"    + FullyQualifiedErrorId : ActiveDirectory module not available. Install RSAT-AD-PowerShell or provide the portable \r\n" +
	"    module.\r\n" +
	" \r\n"

func writeTmp(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// The summary must show the explanatory cause, not only the exit code.
func TestDiagnosePowerShellErrorRecord(t *testing.T) {
	errP := writeTmp(t, "e.log", psRecord)
	got := Diagnose("", errP, nil)
	want := "ActiveDirectory module not available. Install RSAT-AD-PowerShell or provide the portable module."
	if got != want {
		t.Fatalf("diagnostic = %q\nwant %q", got, want)
	}
	// The evidence file is untouched.
	b, _ := os.ReadFile(errP)
	if string(b) != psRecord {
		t.Fatal("Diagnose must not modify the original stderr log")
	}
}

func TestDiagnoseLastOfSeveralRecordsAndEnglishLocation(t *testing.T) {
	body := "first problem\r\nAt C:\\x.ps1:1 char:1\r\n+ foo\r\n    + CategoryInfo : x\r\n \r\n" +
		"Access to the path is denied.\r\nAt C:\\x.ps1:9 char:3\r\n+ bar\r\n"
	if got := Diagnose("", writeTmp(t, "e.log", body), nil); got != "Access to the path is denied." {
		t.Fatalf("got %q", got)
	}
}

func TestDiagnoseWriteErrorStyle(t *testing.T) {
	body := "C:\\tools\\x.ps1 : cannot contact server dc01\r\n    + CategoryInfo          : NotSpecified: (:) [Write-Error], WriteErrorException\r\n"
	got := Diagnose("", writeTmp(t, "e.log", body), nil)
	if !strings.Contains(got, "cannot contact server dc01") {
		t.Fatalf("got %q", got)
	}
}

func TestDiagnoseGenericAndFallbacks(t *testing.T) {
	// Plain stderr: last error-looking line wins.
	if got := Diagnose("", writeTmp(t, "e.log", "starting\nERROR: LDAP bind failed (49)\ncleanup\n"), nil); got != "ERROR: LDAP bind failed (49)" {
		t.Fatalf("generic stderr: %q", got)
	}
	// Empty stderr file: fall back to live-only wrapper lines.
	if got := Diagnose("", writeTmp(t, "e.log", ""), []string{"The user name or password is incorrect"}); !strings.Contains(got, "password is incorrect") {
		t.Fatalf("extra stderr: %q", got)
	}
	// Nothing on stderr: stdout error line.
	out := writeTmp(t, "o.log", "[*] go\n[-] Exception: connection refused\n")
	if got := Diagnose(out, "", nil); !strings.Contains(got, "connection refused") {
		t.Fatalf("stdout fallback: %q", got)
	}
	// Nothing useful anywhere.
	if got := Diagnose(writeTmp(t, "o.log", "all good\n"), "", nil); got != "" {
		t.Fatalf("expected empty diagnostic, got %q", got)
	}
}

func TestDiagnoseClamped(t *testing.T) {
	long := strings.Repeat("x", 1000) + " error"
	got := Diagnose("", writeTmp(t, "e.log", long), nil)
	if n := len([]rune(got)); n > maxDiagnostic {
		t.Fatalf("diagnostic length %d > %d", n, maxDiagnostic)
	}
}

// A shape seen in practice: PowerShell wrapped the position line itself at the console
// width (observed with long tool paths).
func TestDiagnoseWrappedLocationLine(t *testing.T) {
	body := "ActiveDirectory module not available.\r\n" +
		`In C:\Users\synthetic\AppData\Local\Temp\Test123\001\tools\simtool\sim.` + "\r\n" +
		"ps1:3 car:1\r\n" +
		"+ throw 'ActiveDirectory module not available.'\r\n" +
		"    + CategoryInfo          : OperationStopped: (...) [], RuntimeException\r\n"
	if got := Diagnose("", writeTmp(t, "e.log", body), nil); got != "ActiveDirectory module not available." {
		t.Fatalf("got %q", got)
	}
	// A message that merely starts with a word and a path is NOT a location.
	if got := Diagnose("", writeTmp(t, "e.log", `Error C:\data\x.csv`+"\r\n"), nil); got != `Error C:\data\x.csv` {
		t.Fatalf("got %q", got)
	}
}

// W-01: PowerShell wraps the "At <path>:<line> char:<col>" line at the console
// width; the break can fall right before the last word.
func TestDiagnoseLocationLineWrappedBeforeLastWord(t *testing.T) {
	lines := []string{
		"ActiveDirectory module not available. Install RSAT-AD-PowerShell or provide the portable module.",
		`At C:\Users\synthetic\AppData\Local\Temp\TestEngineFailureDiagnosticAndJSONLSequence524608906\001\tools\simtool\sim.ps1:3 `,
		"char:1",
		"+ throw 'ActiveDirectory module not available. Install RSAT-AD-PowerShe ...",
		"+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~",
		"    + CategoryInfo          : OperationStopped: (ActiveDirectory...ortable module.:String) [], RuntimeException",
		"    + FullyQualifiedErrorId : ActiveDirectory module not available. Install RSAT-AD-PowerShell or provide the portable ",
		"    module.",
	}
	want := "ActiveDirectory module not available. Install RSAT-AD-PowerShell or provide the portable module."
	if got := diagnoseLines(lines, true); got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

package protection

import (
	"context"
	"crypto/sha256"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
)

// The guard only reads. Any command added to the probe has to be added here on
// purpose; nothing that changes a setting belongs in this list.
func TestProbeScriptUsesOnlyReadCommands(t *testing.T) {
	allowed := map[string]bool{
		"Get-CimInstance": true, "Get-Command": true, "Get-MpComputerStatus": true,
		"Select-Object": true, "ConvertTo-Json": true,
	}
	found := regexp.MustCompile(`\b[A-Za-z]+-[A-Z][A-Za-z]+\b`).FindAllString(probeScript, -1)
	if len(found) == 0 {
		t.Fatal("no command found in the probe")
	}
	for _, c := range found {
		if !allowed[c] {
			t.Errorf("command %q is not on the read-only list", c)
		}
	}
	for _, want := range []string{`root\SecurityCenter2`, "AntiVirusProduct", "displayName", "productState",
		"RealTimeProtectionEnabled", "AntivirusEnabled", "IsTamperProtected"} {
		if !strings.Contains(probeScript, want) {
			t.Errorf("probe does not read %s", want)
		}
	}
	// No other way to run something or to write: external programs, call
	// operator, static .NET members, redirection, double quotes (which the
	// Windows command line would mangle).
	for _, bad := range []string{".exe", "&", "::", ">", `"`, "`"} {
		if strings.Contains(probeScript, bad) {
			t.Errorf("probe contains %q", bad)
		}
	}
}

func TestReadFailsSafeWhenThereIsNoPowerShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("on Windows the real probe answers")
	}
	r := Read(context.Background())
	if r.State != model.ProtectionUnknown || len(r.Errors) == 0 {
		t.Fatalf("state=%q errors=%v", r.State, r.Errors)
	}
}

func TestReadUsesTheProbeOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a Unix shell as a stand-in for the probe")
	}
	r := read(context.Background(), "/bin/sh", "-c", "echo '"+string(probeJSON("["+defOn+"]", mpOn))+"'")
	if r.State != model.ProtectionActive {
		t.Fatalf("state=%q errors=%v", r.State, r.Errors)
	}
}

// A probe that hangs, even with a child holding its output open, ends as unknown.
func TestReadTimesOut(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a Unix shell as a stand-in for the probe")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	r := read(ctx, "/bin/sh", "-c", "sleep 30; echo late")
	if r.State != model.ProtectionUnknown {
		t.Fatalf("state=%q", r.State)
	}
	if time.Since(start) > 15*time.Second {
		t.Fatalf("took %s", time.Since(start))
	}
}

// The probe cannot be executed here, and a command filter cannot see aliases or
// external programs. So its exact text is pinned: any edit, however small, has to
// be repeated here on purpose, after checking that it still only reads and still
// fails as "unknown".
func TestProbeScriptIsPinned(t *testing.T) {
	const reviewed = "2386eb85a47db00fb963d02f6ee734bc7ad20d306e884e2a31f57776a9815c0b"
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(probeScript))); got != reviewed {
		t.Fatalf("the probe changed (sha256 %s): re-check it, then update the pin", got)
	}
}

// Only "no such command" means the module is absent. Any other failure of the
// lookup must leave the presence unreported, which ends as unknown.
func TestProbeDoesNotSwallowLookupFailures(t *testing.T) {
	if strings.Contains(probeScript, "SilentlyContinue -") || strings.Contains(probeScript, "-ErrorAction") {
		t.Error("an error action on a command hides its failure")
	}
	if !strings.Contains(probeScript, "ObjectNotFound") || !strings.Contains(probeScript, "throw") {
		t.Error("the lookup must tell 'not found' from other failures")
	}
}

// PowerShell 7 hands its module path to child processes, and Windows PowerShell
// then fails to load its own modules.
func TestReadDoesNotPassOnTheModulePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a Unix shell as a stand-in for the probe")
	}
	t.Setenv("PSModulePath", "/somewhere/else")
	r := read(context.Background(), "/bin/sh", "-c",
		`if [ -z "${PSModulePath+set}" ]; then echo '`+string(probeJSON("[]", mpAbsent))+`'; fi`)
	if r.State != model.ProtectionInactive {
		t.Fatalf("state=%q errors=%v", r.State, r.Errors)
	}
}

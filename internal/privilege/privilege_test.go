package privilege

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/model"
)

func TestQuoteArgFollowsCommandLineRules(t *testing.T) {
	cases := map[string]string{
		"":           `""`,
		"plain":      "plain",
		"a b":        `"a b"`,
		`say "hi"`:   `"say \"hi\""`,
		`C:\dir\`:    `C:\dir\`,
		`C:\my dir\`: `"C:\my dir\\"`,
		`a\"b`:       `"a\\\"b"`,
		"it's":       "it's",
	}
	for in, want := range cases {
		if got := quoteArg(in); got != want {
			t.Errorf("quoteArg(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestInterpreterArgvPowerShell(t *testing.T) {
	s := Spec{Interpreter: "powershell", Exe: `C:\t\x.ps1`, Args: []string{"-OutDir", "."}}
	name, argv := interpreterArgv(s)
	if name != "powershell.exe" {
		t.Fatalf("name = %s", name)
	}
	if argv[len(argv)-2] != "-OutDir" || argv[len(argv)-1] != "." {
		t.Fatalf("args not appended: %v", argv)
	}
	if !contains(argv, "-File") {
		t.Fatalf("missing -File: %v", argv)
	}
}

func TestInterpreterArgvPythonIsolated(t *testing.T) {
	s := Spec{Interpreter: "python", Exe: "t.py", Args: []string{"-x"}}
	name, argv := interpreterArgv(s)
	if name != "python" {
		t.Fatalf("name = %s", name)
	}
	if argv[0] != "-I" {
		t.Fatalf("expected -I isolation first, got %v", argv)
	}
}

func TestInterpreterArgvDirect(t *testing.T) {
	s := Spec{Exe: "tool.exe", Args: []string{"find"}}
	name, argv := interpreterArgv(s)
	if name != "tool.exe" || len(argv) != 1 || argv[0] != "find" {
		t.Fatalf("direct argv wrong: %s %v", name, argv)
	}
}

func TestCredentialScriptHidesPasswordArg(t *testing.T) {
	// The password must not appear as a Start-Process argument; it is read from
	// stdin inside the script.
	s, in := buildWrapper(Spec{Exe: `C:\t.exe`, Args: []string{"-x"}, WorkingDir: `C:\wd`, StdoutLog: "o.log", StderrLog: "e.log",
		Cred: &Credential{Username: `corp\user`, Password: "Invented-Pw-0013"}}, false)
	if strings.Contains(in, "Invented-Pw-0013") {
		t.Fatalf("the password must not travel in clear text, even on standard input")
	}
	if strings.Contains(s, "-Password") || strings.Contains(s, "plain") && strings.Contains(s, "argument") {
		t.Fatalf("unexpected password arg in script")
	}
	if !strings.Contains(s, "[Console]::In.ReadLine()") {
		t.Fatalf("script should read password from stdin")
	}
	if !strings.Contains(s, "-Credential $cred") {
		t.Fatalf("script should use PSCredential")
	}
}

func TestExecContextClassification(t *testing.T) {
	if !model.CtxLocalAdmin.NeedsElevation() {
		t.Fatal("local admin needs elevation")
	}
	if model.CtxStandardUser.NeedsCredentials() {
		t.Fatal("standard user needs no credentials")
	}
	if !model.CtxDomainAdmin.NeedsCredentials() {
		t.Fatal("domain admin needs credentials")
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func TestCommandLineJoinsQuotedArguments(t *testing.T) {
	if got := commandLine(nil); got != "" {
		t.Fatalf("empty args should yield an empty line, got %q", got)
	}
	if got := commandLine([]string{"look", "/everything", "two words", ""}); got != `look /everything "two words" ""` {
		t.Fatalf("got %q", got)
	}
}

// Start-Process rejects an empty -ArgumentList: an argument-less launch must
// leave the argument line empty so the helper omits it.
func TestWrapperWithoutArgsHasEmptyArgumentLine(t *testing.T) {
	for _, elevated := range []bool{false, true} {
		_, in := buildWrapper(Spec{Exe: `C:\t.exe`, WorkingDir: `C:\wd`, Cred: &Credential{Username: `corp\u`, Password: "x"}}, elevated)
		lines := strings.Split(strings.TrimSpace(in), "\r\n")
		raw, err := base64.StdEncoding.DecodeString(lines[len(lines)-1])
		if err != nil {
			t.Fatal(err)
		}
		var cfg wrapperConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.ArgLine != "" {
			t.Fatalf("elevated=%v: argument line = %q, want empty", elevated, cfg.ArgLine)
		}
	}
}

// TestRunDirectKillsProcessTree verifies that cancelling the context terminates
// the whole process tree (not just the direct child). A harmless PowerShell
// script spawns a background grandchild that appends to a marker file forever,
// then sleeps. After the timeout fires, Run must return promptly and the
// grandchild must stop writing — proving the Job Object tree-kill worked.
func TestRunDirectKillsProcessTree(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "alive.txt")
	child := filepath.Join(dir, "child.ps1")
	parent := filepath.Join(dir, "tree.ps1")

	// Child: a harmless loop that appends to the marker file.
	childBody := "$m = '" + marker + "'\nwhile($true){ Add-Content -LiteralPath $m -Value 'x'; Start-Sleep -Milliseconds 100 }\n"
	if err := os.WriteFile(child, []byte(childBody), 0o644); err != nil {
		t.Fatal(err)
	}
	// Parent: spawn the child as a grandchild, then sleep well beyond the timeout.
	parentBody := "Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-NonInteractive','-File','" + child + "' -WindowStyle Hidden\nStart-Sleep -Seconds 60\n"
	if err := os.WriteFile(parent, []byte(parentBody), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s := Spec{
		Context:     model.CtxStandardUser,
		Interpreter: "powershell",
		Exe:         parent,
		WorkingDir:  dir,
		StdoutLog:   filepath.Join(dir, "o.log"),
		StderrLog:   filepath.Join(dir, "e.log"),
	}
	start := time.Now()
	_, _ = Run(ctx, s, nil)
	if elapsed := time.Since(start); elapsed > 20*time.Second {
		t.Fatalf("Run did not return promptly after timeout (%s): tree-kill likely failed", elapsed)
	}

	// Let any surviving grandchild write, then check it has stopped.
	time.Sleep(500 * time.Millisecond)
	n1 := countLines(marker)
	if n1 == 0 {
		t.Skip("grandchild did not start in time on this host; skipping growth check")
	}
	time.Sleep(1500 * time.Millisecond)
	n2 := countLines(marker)
	if n2 != n1 {
		t.Fatalf("grandchild still alive (marker grew %d -> %d): process tree was not killed", n1, n2)
	}
	t.Logf("tree-kill verified: grandchild stopped at %d lines", n1)
}

func countLines(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n++
	}
	return n
}

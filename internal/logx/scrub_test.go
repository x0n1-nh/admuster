package logx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoggerRedactsSecretToFile proves a registered secret is masked in the
// persisted structured log file (item: no secrets in logs/metadata).
func TestLoggerRedactsSecretToFile(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "execution.jsonl")
	r := NewRedactor()
	r.AddSecret("P@ssw0rd-Secret")
	lg, err := New(logPath, LevelDebug, r)
	if err != nil {
		t.Fatal(err)
	}
	lg.Info("running tool with -p P@ssw0rd-Secret on the command line")
	lg.TInfo("task1", "credential for corp\\user:P@ssw0rd-Secret used")
	lg.Close()

	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "P@ssw0rd-Secret") {
		t.Fatalf("secret leaked into log file:\n%s", b)
	}
	if !strings.Contains(string(b), Mask) {
		t.Fatalf("expected redaction mask in log file:\n%s", b)
	}
}

func TestRedactExactOnlyLeavesPatterns(t *testing.T) {
	r := NewRedactor()
	// No exact secret registered: structural patterns must NOT be applied here
	// (exact-only is for raw tool output we don't want to corrupt).
	in := "connect user:notasecret@host and -p something"
	if got := r.RedactExactOnly(in); got != in {
		t.Fatalf("exact-only should leave non-exact text untouched: %q", got)
	}
	r.AddSecret("notasecret")
	got := r.RedactExactOnly(in)
	if contains(got, "notasecret") {
		t.Fatalf("exact secret not masked: %q", got)
	}
}

func TestScrubFileNoopWithoutSecrets(t *testing.T) {
	r := NewRedactor()
	dir := t.TempDir()
	p := filepath.Join(dir, "out.log")
	content := "password=hunter2 appears here\n"
	os.WriteFile(p, []byte(content), 0o644)
	if err := r.ScrubFile(p); err != nil {
		t.Fatal(err)
	}
	// No exact secrets registered → file untouched (byte-for-byte).
	b, _ := os.ReadFile(p)
	if string(b) != content {
		t.Fatalf("file changed despite no secrets: %q", b)
	}
}

func TestScrubFileMasksRegisteredSecret(t *testing.T) {
	r := NewRedactor()
	r.AddSecret("hunter2secret")
	dir := t.TempDir()
	p := filepath.Join(dir, "out.log")
	os.WriteFile(p, []byte("line1\ntool echoed hunter2secret oops\nline3\n"), 0o644)
	if err := r.ScrubFile(p); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if contains(string(b), "hunter2secret") {
		t.Fatalf("secret survived scrub: %q", b)
	}
	if !contains(string(b), "line1") || !contains(string(b), "line3") {
		t.Fatalf("scrub corrupted surrounding content: %q", b)
	}
}

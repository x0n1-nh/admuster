// Package reftest compares what the program prints with a saved reference. It is
// used by tests only.
//
// The references were made from the sources of v1.3.0 with output sent to a
// file, which is how a script reads it. A difference means that a script may no
// longer find what it looks for.
package reftest

import (
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var update = flag.Bool("update-reference", false, "write the references instead of comparing with them")

var masks = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`\b[0-9a-f]{64}\b`), "<SHA256>"},
	{regexp.MustCompile(`\b[0-9a-f]{12}\b`), "<SHA256-12>"},
	{regexp.MustCompile(`\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)`), "<TIME>"},
	{regexp.MustCompile(`\d{8}_\d{6}\b`), "<STAMP>"},
	{regexp.MustCompile(`\bADMUSTER-\d{8}\b`), "ADMUSTER-<DATE>"},
	{regexp.MustCompile(`\b\d\d:\d\d:\d\d\b`), "<CLOCK>"},
	{regexp.MustCompile(`(Run ended after |\()(\d+h)?(\d+m)?\d+(\.\d+)?(s|ms)\b`), "${1}<DURATION>"},
}

// Mask replaces what differs at every run (times, durations, hashes) and the
// path separator. Everything else is compared as printed.
func Mask(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, `\`, "/")
	for _, m := range masks {
		s = m.re.ReplaceAllString(s, m.with)
	}
	return s
}

// Path is where the reference called name is kept, from the test's own folder.
func Path(name string) string { return filepath.Join("testdata", "reference", name+".txt") }

// Compare fails the test when got differs from the reference file at path. The
// path is a parameter because a test may have changed its current folder.
func Compare(t *testing.T, path, got string) {
	t.Helper()
	got = Mask(got)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	have := strings.Split(got, "\n")
	for i := 0; i < len(want) || i < len(have); i++ {
		w, h := "<nothing: the text ends here>", "<nothing: the text ends here>"
		if i < len(want) {
			w = want[i]
		}
		if i < len(have) {
			h = have[i]
		}
		if w != h {
			t.Fatalf("output differs from %s at line %d\n reference: %q\n now:       %q\nScripts may read this text: look for them before changing the reference.",
				filepath.Base(path), i+1, w, h)
		}
	}
}

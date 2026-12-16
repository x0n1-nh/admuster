//go:build windows

package protection

import (
	"context"
	"os"
	"strings"
	"testing"
)

// The one test that runs the real query. It does not care what the machine's
// state is, only that PowerShell ran it and the answer was understood.
func TestRealProbeAnswers(t *testing.T) {
	r := Read(context.Background())
	for _, e := range r.Errors {
		for _, broken := range []string{"did not complete", "returned nothing", "could not be read"} {
			if strings.Contains(e, broken) {
				t.Fatalf("the probe itself failed: %s", e)
			}
		}
	}
	t.Logf("state=%s products=%+v defender=%+v errors=%v", r.State, r.Products, r.Defender, r.Errors)
}

// Piped input must never pass for an operator typing.
func TestPipeIsNotAConsole(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	old := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = old }()
	if StdinIsConsole() {
		t.Fatal("a pipe was taken for a console")
	}
}

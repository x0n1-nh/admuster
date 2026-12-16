package ui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/defender"
)

// A campaign records the Defender state it is given: the real probe takes
// seconds on Windows, and tests give their own.
func TestCampaignUsesTheDefenderCheckItIsGiven(t *testing.T) {
	a := referenceApp(t, campaignAnswers...)
	calls := 0
	a.defenderCheck = func(context.Context) *defender.Status {
		calls++
		return &defender.Status{Errors: []string{"stand-in for the test"}}
	}
	silence(t)
	if err := a.Run(); err != nil {
		t.Fatal(err)
	}
	if calls == 0 {
		t.Fatal("the campaign did not use the check it was given")
	}
	files, _ := filepath.Glob(filepath.Join("campaigns", "*", "environment.json"))
	if len(files) == 0 {
		files, _ = filepath.Glob(filepath.Join("campaigns", "environment.json"))
	}
	if len(files) != 1 {
		t.Fatalf("environment records: %v", files)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "stand-in for the test") {
		t.Errorf("the record does not carry the given state:\n%s", b)
	}
}

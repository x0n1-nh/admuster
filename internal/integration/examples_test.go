package integration

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestExamplesAreValid(t *testing.T) {
	found, err := filepath.Glob(filepath.Join("..", "..", "demo", "integrations", "*", "integration.json"))
	if err != nil || len(found) != 2 {
		t.Fatalf("%v %v", found, err)
	}
	for _, p := range found {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		d, err := Parse(b)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		file, err := os.ReadFile(filepath.Join(filepath.Dir(p), d.Artifact.File))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(file)); got != d.Artifact.SHA256 {
			t.Errorf("%s: sha256 of %s is %s", p, d.Artifact.File, got)
		}
		if d.ID != filepath.Base(filepath.Dir(p)) || !d.ReadOnly() {
			t.Errorf("%s: id %s, effects %s", p, d.ID, d.Effects)
		}
	}
}

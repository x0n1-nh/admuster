package catalog

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

// A typo'd field is said, not silently dropped, and the rest of the file counts.
func TestUnknownFieldOverrideWarns(t *testing.T) {
	c := loadWith(t, shippedtest.Release+".json", `{"id":"`+shippedtest.Release+`","executabel":"x.exe","tasks":[{"id":"`+shippedtest.ReleaseTask+`","arg":["a"],"timeout_seconds":60}]}`)
	if !warned(c, shippedtest.Release+".json", `unknown field "executabel"`) || !warned(c, shippedtest.Release+".json", `unknown field "arg"`) {
		t.Fatalf("warnings=%q", c.Warnings)
	}
	if got := c.Tool(shippedtest.Release); got.Tasks[0].TimeoutSeconds != 60 {
		t.Fatalf("override not applied as expected: %+v", got)
	}
}

func TestProfilesMergeNotReplace(t *testing.T) {
	dir := t.TempDir()
	profDir := filepath.Join(dir, "profiles")
	os.MkdirAll(profDir, 0o755)
	// Override "Standard" and add a brand-new profile; embedded Offline/Custom
	// must survive (merge, not wholesale replace).
	doc := `{"profiles":[{"name":"Standard","description":"custom","tools":["` + shippedtest.Release + `"]},{"name":"MyProfile","description":"x","tools":["` + shippedtest.Address + `"]}]}`
	os.WriteFile(filepath.Join(profDir, "profiles.json"), []byte(doc), 0o644)

	c, err := Load(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Profile("Standard"); p == nil || p.Description != "custom" {
		t.Fatalf("Standard not overridden: %+v", p)
	}
	if c.Profile("MyProfile") == nil {
		t.Fatal("new profile not added")
	}
	if c.Profile("Offline") == nil || c.Profile("Custom") == nil {
		t.Fatal("embedded profiles were wiped instead of merged")
	}
}

func TestDemoModeKeepsOnlySimulated(t *testing.T) {
	dir := t.TempDir()
	toolsDir := filepath.Join(dir, "tools")
	os.MkdirAll(toolsDir, 0o755)
	sim := `{"id":"demo-x","name":"Demo X","category":"audit","demo":true,"source":{"type":"manual"},"tasks":[]}`
	os.WriteFile(filepath.Join(toolsDir, "demo-x.json"), []byte(sim), 0o644)

	c, err := Load(dir, true) // demo mode
	if err != nil {
		t.Fatal(err)
	}
	if c.Tool(shippedtest.Release) != nil {
		t.Fatal("demo mode must exclude real (non-demo) tools")
	}
	if c.Tool("demo-x") == nil {
		t.Fatal("demo tool should be present")
	}
	for _, td := range c.Tools {
		if !td.Demo {
			t.Fatalf("non-demo tool leaked into demo catalog: %s", td.ID)
		}
	}
}

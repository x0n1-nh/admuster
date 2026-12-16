package catalog

import (
	"testing"
	"testing/fstest"

	"github.com/x0n1-nh/admuster/internal/model"
)

// An edition of the program may carry no tools at all: git does not even keep an
// empty data/tools folder.
func TestLoadWithoutToolsOrProfiles(t *testing.T) {
	for name, files := range map[string]fstest.MapFS{
		"nothing":       {},
		"no tools":      {"data/profiles/profiles.json": {Data: []byte(`{"profiles":[{"name":"Custom","tools":[]}]}`)}},
		"empty file":    {"data/profiles/profiles.json": {Data: []byte(`{"profiles":[]}`)}},
		"other folders": {"data/tools/README.md": {Data: []byte("x")}},
	} {
		c, err := LoadFrom(files, t.TempDir(), false)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(c.Tools) != 0 || len(c.Warnings) != 0 {
			t.Errorf("%s: tools=%d warnings=%v", name, len(c.Tools), c.Warnings)
		}
		if len(c.Profiles) != 1 || c.Profiles[0].Name != "Custom" || len(c.Profiles[0].Tools) != 0 {
			t.Errorf("%s: profiles=%+v", name, c.Profiles)
		}
	}
}

func TestAddonTool(t *testing.T) {
	plain := &model.ToolDef{ID: "a"}
	if New([]*model.ToolDef{plain}, nil).AddonTool() != nil {
		t.Error("a catalogue without such a tool says it has one")
	}
	c := New([]*model.ToolDef{plain, {ID: "b", BruteforceAddon: true}}, nil)
	if d := c.AddonTool(); d == nil || d.ID != "b" {
		t.Error("the add-on tool was not found")
	}
}

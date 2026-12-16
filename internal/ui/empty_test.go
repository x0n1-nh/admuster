package ui

import (
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/model"
)

// madeUpTool is a tool of no real product, for tests of the program itself.
func madeUpTool(id string) *model.ToolDef {
	return &model.ToolDef{ID: id, Name: "Made-up " + id, Category: "inventory", Executable: id + ".exe",
		Source: model.Source{Type: model.SourceManual}, DefaultContext: model.CtxStandardUser,
		Tasks: []model.TaskDef{{ID: id + "-task", Name: "Task of " + id, Args: []string{"-d", "{{domain}}"}}}}
}

func TestToolManagerWithNoTools(t *testing.T) {
	a := referenceApp(t, "1", "", "2", "", "3", "", "4", "", "7")
	a.Config.OfflineMode = false
	a.Catalog = catalog.New(nil, nil)
	out := printed(t, a.toolManagerScreen)
	if got := strings.Count(out, "No tools in this program."); got != 4 {
		t.Fatalf("said %d times that there are no tools, want 4:\n%s", got, out)
	}
	if a.p.eof {
		t.Fatal("the screen asked for more than it should")
	}
}

func TestNewCampaignWithNoTools(t *testing.T) {
	a := referenceApp(t, "must not be read")
	a.Catalog = catalog.New(nil, nil)
	var err error
	out := printed(t, func() { err = a.newCampaign() })
	if err == nil || !strings.Contains(err.Error(), "no tools") {
		t.Fatalf("err=%v", err)
	}
	if strings.Contains(out, "Client name") {
		t.Fatalf("it asked questions first:\n%s", out)
	}
	if got := entries(t, "."); len(got) != 0 {
		t.Fatalf("wrote %v", got)
	}
}

func TestAddonIsAskedByItsNameAndOnlyIfThereIsOne(t *testing.T) {
	answers := []string{"Example", "ID", "corp.example", "dc.corp.example", "", "out", "", "", "", "n"}
	ask := func(cat *catalog.Catalog) string {
		a := referenceApp(t, answers...)
		if cat != nil {
			a.Catalog = cat
		}
		return printed(t, func() { _ = a.newCampaign() })
	}
	const asked = "(registered as a separate, non-automated task)"
	extra := madeUpTool("extra")
	extra.Name, extra.BruteforceAddon, extra.DefaultContext = "Extra work", true, model.CtxDomainAdmin
	if out := ask(catalog.New([]*model.ToolDef{madeUpTool("one"), extra}, nil)); !strings.Contains(out, "Enable Extra work? "+asked) {
		t.Errorf("not asked by its name:\n%s", out)
	}
	if strings.Contains(ask(catalog.New([]*model.ToolDef{madeUpTool("one")}, nil)), asked) {
		t.Error("asked although the catalogue has no such tool")
	}

	c := &model.Campaign{Domain: "corp.example", DomainController: "dc.corp.example", BruteforceAddon: true}
	if w := validateScope(c, extra); len(w) != 1 || w[0] != "Extra work enabled but no admin privileges declared (it requires Domain Administrator)" {
		t.Errorf("warnings: %q", w)
	}
	c.HasAdmin = true
	if w := validateScope(c, extra); len(w) != 0 {
		t.Errorf("warnings with administrative rights: %q", w)
	}
}

package output

import (
	"os"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
)

func TestChecklistNamesTheAddonFromItsTask(t *testing.T) {
	task := &model.Task{ID: "x", ToolID: "extra", ToolName: "Extra work", Name: "Extra task", Enabled: true, Manual: true,
		BruteforceAddon: true, Context: model.CtxDomainAdmin}
	checklist := func(on bool) string {
		c := &model.Campaign{Client: "Example", ID: "ID", BruteforceAddon: on, Tasks: []*model.Task{task}}
		l := NewLayout(t.TempDir())
		if err := os.MkdirAll(l.Root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := l.WriteChecklist(c); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(l.ChecklistFile())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	want := "## Extra work\n\n- [ ] Extra work is enabled for this campaign. It is NOT executed automatically. Requires Domain Administrator. See the notes of its task.\n"
	if got := checklist(true); !strings.Contains(got, want) {
		t.Errorf("checklist:\n%s", got)
	}
	if got := checklist(false); strings.Contains(got, "## Extra work") {
		t.Errorf("in a campaign without it:\n%s", got)
	}
	task.PlanNote, task.Context = "planned as Domain User instead of Domain Administrator", model.CtxDomainUser
	if got := checklist(true); strings.Contains(got, "Requires Domain User") || !strings.Contains(got, "Note: planned as Domain User instead") {
		t.Errorf("lowered context:\n%s", got)
	}
	task.Enabled = false
	if got := checklist(true); strings.Contains(got, "## Extra work") {
		t.Errorf("task switched off:\n%s", got)
	}
}

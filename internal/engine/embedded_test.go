package engine

import (
	"testing"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

func init() { shippedtest.Use() }

// A script carried inside the program is never run by it, whatever an edited
// definition says.
func TestPlanNeverAutoRunsAnEmbeddedScript(t *testing.T) {
	cat, err := catalog.Load("", false)
	if err != nil {
		t.Fatal(err)
	}
	def := cat.Tool(shippedtest.Carried)
	def.Tasks[0].Manual = false
	c := &model.Campaign{ID: "c", Domain: "lab.example", OutputDir: t.TempDir()}
	tasks, err := BuildPlan(PlanInput{Campaign: c, Catalog: cat, SelectedTools: []string{shippedtest.Carried}})
	if err != nil || len(tasks) != 1 {
		t.Fatalf("tasks=%v err=%v", tasks, err)
	}
	if !tasks[0].Manual {
		t.Fatal("the carried script would be executed by the engine")
	}
}

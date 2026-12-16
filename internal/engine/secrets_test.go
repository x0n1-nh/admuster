package engine

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/shippedtest"
)

// TestPlanKeepsPasswordPlaceholder ensures run-time secrets are never baked into
// the persisted plan: the password token stays unresolved in Task.Args, so
// campaign.json (and any other serialization) cannot contain a real secret.
func TestPlanKeepsPasswordPlaceholder(t *testing.T) {
	cat, err := catalog.Load("", false)
	if err != nil {
		t.Fatal(err)
	}
	c := &model.Campaign{
		Client: "Acme", ID: "X", Domain: "corp.local", DomainController: "dc.corp.local",
		OutputDir: filepath.Join(t.TempDir(), "out"),
	}
	tasks, err := BuildPlan(PlanInput{
		Campaign: c, Catalog: cat, SelectedTools: []string{shippedtest.Credentials}, DefaultTimeout: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Tasks = tasks

	var task *model.Task
	for _, tk := range tasks {
		if tk.ID == shippedtest.CredentialsTask {
			task = tk
		}
	}
	if task == nil {
		t.Fatal(shippedtest.CredentialsTask + " task not found")
	}
	joined := strings.Join(task.Args, " ")
	if !strings.Contains(joined, "{{password}}") {
		t.Fatalf("password placeholder should remain unresolved in the plan: %v", task.Args)
	}

	// The serialized campaign must carry the placeholder, never a resolved secret.
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "{{password}}") {
		t.Fatal("serialized campaign lost the password placeholder")
	}
}

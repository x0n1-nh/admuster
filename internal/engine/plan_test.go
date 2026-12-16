package engine

import (
	"testing"

	"github.com/x0n1-nh/admuster/internal/model"
)

func TestResolveStringLeavesRuntimeTokens(t *testing.T) {
	vars := map[string]string{"domain": "corp.local", "client": "acme"}
	got := resolveString("-d {{domain}} -u {{username}} -o out_{{client}}", vars)
	want := "-d corp.local -u {{username}} -o out_acme"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestSanitizeToken(t *testing.T) {
	if got := sanitizeToken("Acme Corp / Ltd."); got != "Acme_Corp___Ltd_" {
		t.Fatalf("sanitize got %q", got)
	}
}

func TestTopoSortOrder(t *testing.T) {
	tasks := []*model.Task{
		{ID: "b", DependsOn: []string{"a"}},
		{ID: "a"},
		{ID: "c", DependsOn: []string{"b"}},
	}
	ordered, err := topoSort(tasks)
	if err != nil {
		t.Fatal(err)
	}
	pos := map[string]int{}
	for i, tk := range ordered {
		pos[tk.ID] = i
	}
	if !(pos["a"] < pos["b"] && pos["b"] < pos["c"]) {
		t.Fatalf("bad order: %v", ids(ordered))
	}
}

func TestTopoSortCycle(t *testing.T) {
	tasks := []*model.Task{
		{ID: "a", DependsOn: []string{"b"}},
		{ID: "b", DependsOn: []string{"a"}},
	}
	if _, err := topoSort(tasks); err == nil {
		t.Fatal("expected cycle error")
	}
}

func TestTopoSortDropsUnknownDep(t *testing.T) {
	tasks := []*model.Task{
		{ID: "a", DependsOn: []string{"missing"}},
	}
	ordered, err := topoSort(tasks)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ordered) != 1 || len(ordered[0].DependsOn) != 0 {
		t.Fatalf("unknown dep should be dropped: %+v", ordered[0])
	}
}

func ids(ts []*model.Task) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.ID
	}
	return out
}

package psenv

import (
	"strings"
	"testing"
)

func TestWithoutModulePathIgnoresCase(t *testing.T) {
	got := WithoutModulePath([]string{"A=1", "psmodulepath=x", "PSModulePath=y", "PSModulePathOther=z", "=C:=C:\\w"})
	if strings.Join(got, ";") != "A=1;PSModulePathOther=z;=C:=C:\\w" {
		t.Fatalf("env = %v", got)
	}
}

func TestEnvironDropsInheritedModulePathAndKeepsTheRest(t *testing.T) {
	t.Setenv("PSModulePath", `C:\Program Files\PowerShell\7\Modules`)
	t.Setenv("ADMUSTER_PSENV_KEEP", "kept")
	env := Environ("ADMUSTER_PSENV_EXTRA=added")
	var kept, extra bool
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		switch {
		case strings.EqualFold(name, "PSModulePath"):
			t.Fatalf("PSModulePath reached the child: %q", kv)
		case name == "ADMUSTER_PSENV_KEEP":
			kept = value == "kept"
		case name == "ADMUSTER_PSENV_EXTRA":
			extra = value == "added"
		}
	}
	if !kept || !extra {
		t.Fatalf("other variables lost (kept=%v extra=%v)", kept, extra)
	}
}

package engine

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/x0n1-nh/admuster/internal/privilege"
)

// An interactive task's start event carries its instructions, before the tool
// is launched; other tasks' start events carry nothing new.

const instrDef = `{
  "id":"instrtool","name":"Instr Tool","category":"audit","source":{"type":"manual"},
  "executable":"instr.ps1","interpreter":"powershell","default_context":"standard_user",
  "tasks":[
    {"id":"gui-with","name":"GUI With","description":"  Click Export, save into the task folder, then close the window.  ","interactive":true,"args":[],"timeout_seconds":60,"expect_exit_zero":false},
    {"id":"gui-without","name":"GUI Without","interactive":true,"args":[],"timeout_seconds":60,"expect_exit_zero":false},
    {"id":"auto-with","name":"Auto With","description":"Not an interactive task.","args":[],"timeout_seconds":60,"expect_exit_zero":false}]
}`

func TestInteractiveStartCarriesInstructionsBeforeLaunch(t *testing.T) {
	tmp := t.TempDir()
	dataDir, toolsDir := filepath.Join(tmp, "data"), filepath.Join(tmp, "tools")
	writeToolDef(t, dataDir, "instrtool", instrDef)
	writeToolScript(t, toolsDir, "instrtool", "instr.ps1", "exit 0\n")
	eng, _ := newTestEngine(t, dataDir, toolsDir, filepath.Join(tmp, "out"), []string{"instrtool"})

	started := map[string]string{} // task -> start message
	beforeRun := map[string]bool{} // task -> start event seen before the runner was called
	eng.OnEvent = func(ev Event) {
		if ev.Type == EvTaskStart && ev.Task != nil {
			started[ev.Task.ID] = ev.Message
		}
	}
	eng.Runner = func(ctx context.Context, s privilege.Spec, f privilege.LineFunc) (privilege.Result, error) {
		id := filepath.Base(s.WorkingDir)
		_, beforeRun[id] = started[id]
		return privilege.Result{ExitCode: 0}, nil
	}
	if err := eng.Run(context.Background(), RunOptions{}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"gui-with":    "Click Export, save into the task folder, then close the window.",
		"gui-without": "",
		"auto-with":   "",
	}
	for id, msg := range want {
		got, ok := started[id]
		if !ok {
			t.Fatalf("%s: no start event", id)
		}
		if got != msg {
			t.Errorf("%s: start message %q, want %q", id, got, msg)
		}
		if !beforeRun[id] {
			t.Errorf("%s: the start event did not come before the tool was launched", id)
		}
	}
}

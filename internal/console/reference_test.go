package console

import (
	"bytes"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/reftest"
)

// The plain view is what a run prints when its output goes to a file. One task
// per outcome, with the log entries the engine writes beside each event.
func TestReferencePlainView(t *testing.T) {
	for _, mode := range []Mode{ModeNormal, ModeVerbose, ModeDebug} {
		t.Run(mode.String(), func(t *testing.T) {
			task := func(id, tool, name string) *model.Task {
				return &model.Task{ID: id, ToolName: tool, Name: name, Enabled: true, Context: model.CtxDomainUser, Status: model.StatusPending}
			}
			c := &model.Campaign{Client: "Example Corp", ID: "REF-3", Domain: "corp.example", DomainController: "dc01.corp.example",
				Profile: "Custom", Tasks: []*model.Task{
					task("done", "Tool A", "Completes"), task("fails", "Tool B", "Fails"), task("slow", "Tool C", "Times out"),
					task("stopped", "Tool D", "Is stopped"), task("blocked", "Tool E", "Is blocked"),
					task("hand", "Tool F", "Is driven by hand"), task("left", "Tool G", "Never starts")}}
			c.Tasks[5].Interactive = true

			var buf bytes.Buffer
			d := NewDashboardWith(c, mode, Display{Dynamic: false}, &buf)
			d.heartbeat = time.Hour
			d.Start()
			start := func(i int, message string) {
				c.Tasks[i].Status, c.Tasks[i].StartedAt = model.StatusRunning, time.Now()
				d.HandleEvent(engine.Event{Type: engine.EvTaskStart, Task: c.Tasks[i], Message: message})
				d.Emit(logx.Entry{Level: "INFO", Task: c.Tasks[i].ID, Message: "starting task"})
			}
			end := func(i int, s model.Status, exit int, why, cause string) {
				x := c.Tasks[i]
				x.Status, x.FinishedAt, x.ExitCode, x.Error, x.Diagnostic = s, time.Now(), exit, why, cause
				if cause != "" {
					d.Emit(logx.Entry{Level: "ERROR", Task: x.ID, Message: "task diagnostic"})
				}
				d.HandleEvent(engine.Event{Type: engine.EvTaskEnd, Task: x})
				if s != model.StatusCompleted {
					d.Emit(logx.Entry{Level: "ERROR", Task: x.ID, Message: "task " + string(s)})
				}
			}
			line := func(i int, stream, text string) {
				d.HandleEvent(engine.Event{Type: engine.EvOutputLine, Task: c.Tasks[i], Stream: stream, Message: text})
			}
			start(0, "")
			line(0, "stdout", "collecting synthetic users")
			line(0, "stderr", "progress: 50%")
			end(0, model.StatusCompleted, 0, "", "")
			start(1, "")
			line(1, "stderr", "synthetic failure")
			end(1, model.StatusFailed, 1, "non-zero exit code 1", "synthetic failure")
			start(2, "")
			end(2, model.StatusTimeout, 0, "timeout after 1h0m0s", "")
			start(3, "")
			end(3, model.StatusCancelled, 0, "cancelled by operator (interrupt)", "")
			c.Tasks[4].Status = model.StatusBlocked
			d.HandleEvent(engine.Event{Type: engine.EvTaskSkip, Task: c.Tasks[4], Message: "blocked by preflight: MISSING TOOL: synthetic"})
			d.Emit(logx.Entry{Level: "WARN", Task: "blocked", Message: "task blocked by preflight"})
			start(5, "Open the window, choose the synthetic option, then close it.")
			end(5, model.StatusCompleted, 0, "", "")
			d.HandleEvent(engine.Event{Type: engine.EvInfo, Message: "synthetic information"})
			d.Stop()
			reftest.Compare(t, reftest.Path("plain-view-"+mode.String()), buf.String())
		})
	}
}

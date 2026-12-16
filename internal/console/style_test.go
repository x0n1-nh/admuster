package console

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
)

func TestStyleIsOffUnlessTheDisplayAllowsColour(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	if got := StyleFor(Display{Dynamic: true}).Bad("x"); got != "\x1b[31mx\x1b[0m" {
		t.Errorf("on a console: %q", got)
	}
	if got := StyleFor(Display{}).Bad("x"); got != "x" {
		t.Errorf("plain display: %q", got)
	}
	if got := (Style{}).Title("x"); got != "x" {
		t.Errorf("zero value: %q", got)
	}
	t.Setenv("NO_COLOR", "1")
	if got := StyleFor(Display{Dynamic: true}).Bad("x"); got != "x" {
		t.Errorf("NO_COLOR: %q", got)
	}
}

// One meaning per colour, the same in the live view and in the tables.
func TestOneColourPerOutcome(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	s := StyleFor(Display{Dynamic: true})
	for status, want := range map[model.Status]string{
		model.StatusCompleted: s.Good("x"), model.StatusFailed: s.Bad("x"), model.StatusTimeout: s.Bad("x"),
		model.StatusCancelled: s.Attention("x"), model.StatusSkipped: s.Attention("x"), model.StatusBlocked: s.Attention("x"),
		model.StatusManual: s.Attention("x"), model.StatusPending: s.Info("x"),
	} {
		if got := s.Status(status, "x"); got != want {
			t.Errorf("%s: %q, want %q", status, got, want)
		}
	}
}

// liveView is the full-screen view of a small campaign after f, as one frame.
func liveView(t *testing.T, mode Mode, f func(*Dashboard, *model.Campaign)) string {
	t.Helper()
	c := testCampaign()
	var buf bytes.Buffer
	d := NewDashboardWith(c, mode, Display{Dynamic: true, ASCII: true}, &buf)
	d.size = func() (int, int) { return 120, 30 }
	f(d, c)
	d.render()
	return buf.String()
}

// failTask sends what the engine sends when a task fails: the cause to the log,
// the event, then the outcome to the log.
func failTask(d *Dashboard, x *model.Task) {
	x.Status, x.StartedAt, x.FinishedAt = model.StatusFailed, time.Now(), time.Now()
	x.Error, x.Diagnostic, x.ExitCode = "non-zero exit code 1", "synthetic cause", 1
	d.Emit(logx.Entry{Level: "ERROR", Task: x.ID, Message: "task diagnostic"})
	d.HandleEvent(engine.Event{Type: engine.EvTaskEnd, Task: x})
	d.Emit(logx.Entry{Level: "ERROR", Task: x.ID, Message: "task failed"})
}

func TestLiveViewSaysAFailureOnce(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	frame := liveView(t, ModeNormal, func(d *Dashboard, c *model.Campaign) {
		failTask(d, c.Tasks[0])
		d.Emit(logx.Entry{Level: "ERROR", Message: "synthetic error of the program"})
	})
	for _, repeated := range []string{"task diagnostic", "task failed"} {
		if strings.Contains(frame, repeated) {
			t.Errorf("%q does not name the task and repeats the line that does:\n%s", repeated, frame)
		}
	}
	said := ""
	for _, l := range strings.Split(frame, "\r\n") {
		if strings.Contains(StripEscapes(l), "non-zero exit code 1 - synthetic cause") {
			if said != "" {
				t.Errorf("the failure is said twice:\n%s\n%s", said, l)
			}
			said = l
		}
	}
	if !strings.Contains(said, taskName()) || !strings.Contains(said, "\x1b[38;5;203m") {
		t.Errorf("the failure is not one red line with the name of the task: %q", said)
	}
	if !strings.Contains(frame, "synthetic error of the program") {
		t.Error("an error that belongs to no task is no longer shown")
	}
}

func taskName() string { return testCampaign().Tasks[0].Name }

// Many tools write their normal progress to the error stream.
func TestLiveViewDoesNotColourTheErrorStreamAsAnError(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	frame := liveView(t, ModeVerbose, func(d *Dashboard, c *model.Campaign) {
		d.HandleEvent(engine.Event{Type: engine.EvOutputLine, Task: c.Tasks[0], Stream: "stdout", Message: "synthetic line"})
		d.HandleEvent(engine.Event{Type: engine.EvOutputLine, Task: c.Tasks[0], Stream: "stderr", Message: "progress: 50%"})
	})
	if want := "\x1b[38;5;221m! progress: 50%\x1b[0m"; !strings.Contains(frame, want) {
		t.Errorf("want %q in:\n%q", want, frame)
	}
	if strings.Contains(frame, "\x1b[38;5;203m") {
		t.Errorf("red in a frame where nothing failed:\n%q", frame)
	}
	if !strings.Contains(frame, "\x1b[38;5;246msynthetic line") {
		t.Errorf("ordinary output changed:\n%q", frame)
	}
}

func TestLiveViewWithoutColourStillRedraws(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	frame := liveView(t, ModeNormal, func(d *Dashboard, c *model.Campaign) { failTask(d, c.Tasks[0]) })
	if !strings.HasPrefix(frame, "\x1b[H") {
		t.Error("the view is no longer redrawn in place")
	}
	if c := regexp.MustCompile(`\x1b\[[0-9;]*m`).FindString(frame); c != "" {
		t.Errorf("colour %q despite NO_COLOR", c)
	}
}

// Nothing failed yet: a red "0 failed" would be a false alarm.
func TestLiveViewCountsAreColouredOnlyWhenThereIsSomething(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	frame := liveView(t, ModeNormal, func(*Dashboard, *model.Campaign) {})
	if strings.Contains(frame, "\x1b[38;5;203m") {
		t.Errorf("red with no failure:\n%q", frame)
	}
	frame = liveView(t, ModeNormal, func(d *Dashboard, c *model.Campaign) { failTask(d, c.Tasks[0]) })
	if !strings.Contains(frame, "\x1b[38;5;203mXX 1 failed") {
		t.Errorf("one failure, not red:\n%q", frame)
	}
}

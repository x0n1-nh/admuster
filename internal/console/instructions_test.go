package console

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/model"
)

// An interactive task's instructions are shown at its start in lines of their
// own; every other line is the same as without them, in the same order.

const testInstructions = "Run the indicators. Then, before you close the window, export the report as CSV into " +
	`C:\Campaigns\Example\tools\gui\gui-run and copy the <date_time> folder of this run into it.`

var (
	clock   = regexp.MustCompile(`\[\d\d:\d\d:\d\d\] `)
	runTime = regexp.MustCompile(`Run ended after \S+`)
)

// plainRun feeds one task start and end through a plain dashboard and returns
// the output without timestamps.
func plainRun(t *testing.T, interactive bool, msg string) string {
	t.Helper()
	c := testCampaign()
	c.Tasks[0].Interactive = interactive
	var buf bytes.Buffer
	d := NewDashboardWith(c, ModeNormal, Display{Dynamic: false}, &buf)
	d.heartbeat = time.Hour
	d.Start()
	c.Tasks[0].Status = model.StatusRunning
	c.Tasks[0].StartedAt = time.Now()
	d.HandleEvent(engine.Event{Type: engine.EvTaskStart, Task: c.Tasks[0], Message: msg})
	c.Tasks[0].Status = model.StatusCompleted
	c.Tasks[0].FinishedAt = c.Tasks[0].StartedAt
	d.HandleEvent(engine.Event{Type: engine.EvTaskEnd, Task: c.Tasks[0]})
	d.Stop()
	return runTime.ReplaceAllString(clock.ReplaceAllString(buf.String(), ""), "Run ended after X")
}

func TestInteractiveStartShowsInstructionsAddedOnly(t *testing.T) {
	before := plainRun(t, true, "")
	with := plainRun(t, true, testInstructions)

	var added, kept []string
	for _, l := range strings.Split(with, "\r\n") {
		if strings.HasPrefix(l, "        to do: ") || strings.HasPrefix(l, "               ") {
			added = append(added, l)
		} else {
			kept = append(kept, l)
		}
	}
	if strings.Join(kept, "\r\n") != before {
		t.Fatalf("lines other than the instructions changed or moved:\n--- without ---\n%s\n--- with ---\n%s", before, with)
	}
	if len(added) < 2 {
		t.Fatalf("instructions not shown as wrapped lines: %q", added)
	}
	var text []string
	for _, l := range added {
		text = append(text, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "to do:")))
		if len(l) > len("        to do: ")+instructionWidth {
			t.Errorf("line longer than the set width: %q", l)
		}
	}
	if strings.Join(text, " ") != testInstructions {
		t.Errorf("instructions not shown whole:\n%s", strings.Join(text, "\n"))
	}
	// They follow the START line directly.
	lines := strings.Split(with, "\r\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "START ") {
			if i+1 >= len(lines) || !strings.HasPrefix(lines[i+1], "        to do: ") {
				t.Fatalf("instructions do not follow the START line:\n%s", with)
			}
		}
	}
}

func TestStartWithoutInstructionsRendersAsBefore(t *testing.T) {
	plain := plainRun(t, false, "")
	if got := plainRun(t, false, testInstructions); got != plain {
		t.Errorf("a non-interactive task showed instructions:\n%s", got)
	}
	if got := plainRun(t, true, "   "); got != plainRun(t, true, "") {
		t.Errorf("blank instructions changed the output:\n%s", got)
	}
	if strings.Contains(plain, "to do:") {
		t.Errorf("unexpected instructions line:\n%s", plain)
	}
}

func TestLiveViewPinsInstructionsFromTheFirstLine(t *testing.T) {
	c := testCampaign()
	c.Tasks[0].Interactive = true
	d, buf := newTestDashboard(c, ModeNormal)
	c.Tasks[0].Status = model.StatusRunning
	c.Tasks[0].StartedAt = time.Now()
	d.HandleEvent(engine.Event{Type: engine.EvTaskStart, Task: c.Tasks[0], Message: testInstructions})

	// Wide and tall enough: every line, from the first, within the width.
	all := d.instructionLines(50, 79)
	if len(all) < 2 || !strings.HasPrefix(all[0], "  to do: Run the indicators.") {
		t.Fatalf("instructions not from their first line: %q", all)
	}
	var words []string
	for _, l := range all {
		if visibleLen(l) > 79 {
			t.Errorf("line wider than the frame: %q", l)
		}
		words = append(words, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "to do:")))
	}
	if strings.Join(words, " ") != testInstructions {
		t.Errorf("instructions not whole: %q", words)
	}
	// Too few rows: the first lines, then how many are missing.
	few := d.instructionLines(2, 79)
	if len(few) != 2 || few[0] != all[0] || !strings.Contains(few[1], "more lines: enlarge the window") {
		t.Errorf("short view: %q", few)
	}
	// They are on screen, in every verbosity, while the task runs.
	for _, m := range []Mode{ModeNormal, ModeVerbose} {
		d.SetMode(m)
		buf.Reset()
		d.lastFrame = ""
		d.render()
		if !strings.Contains(buf.String(), "to do: Run the indicators.") {
			t.Errorf("mode %v: instructions not on screen:\n%s", m, buf.String())
		}
	}
	// Gone once the task ends.
	c.Tasks[0].Status = model.StatusCompleted
	c.Tasks[0].FinishedAt = time.Now()
	d.HandleEvent(engine.Event{Type: engine.EvTaskEnd, Task: c.Tasks[0]})
	if got := d.instructionLines(50, 79); got != nil {
		t.Errorf("instructions still pinned after the task ended: %q", got)
	}
}

// A live view with no interactive task draws exactly the same frame as before.
func TestLiveViewWithoutInstructionsUnchanged(t *testing.T) {
	for _, interactive := range []bool{false, true} {
		c := testCampaign()
		c.Tasks[0].Interactive = interactive
		d, buf := newTestDashboard(c, ModeNormal)
		d.startedAt = time.Now().Add(time.Hour)
		c.Tasks[0].Status = model.StatusRunning
		c.Tasks[0].StartedAt = d.startedAt
		msg := testInstructions
		if interactive {
			msg = ""
		}
		d.HandleEvent(engine.Event{Type: engine.EvTaskStart, Task: c.Tasks[0], Message: msg})
		if d.instructionLines(50, 79) != nil {
			t.Fatalf("interactive=%v: instructions pinned", interactive)
		}
		d.render()
		if strings.Contains(buf.String(), "to do:") {
			t.Errorf("interactive=%v: instructions on screen:\n%s", interactive, buf.String())
		}
	}
}

func TestWrapWords(t *testing.T) {
	cases := []struct {
		in   string
		n    int
		want []string
	}{
		{"", 10, nil},
		{"a b c", 3, []string{"a b", "c"}},
		{"  spaced   out  ", 20, []string{"spaced out"}},
		{"short averyveryverylongword x", 8, []string{"short", "averyveryverylongword", "x"}},
	}
	for _, c := range cases {
		got := wrapWords(c.in, c.n)
		if strings.Join(got, "|") != strings.Join(c.want, "|") || len(got) != len(c.want) {
			t.Errorf("wrapWords(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}

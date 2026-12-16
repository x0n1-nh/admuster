package console

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/model"
)

func TestFoldProgress(t *testing.T) {
	in := []logLine{
		{tool: "BravoCollect", text: "Resolved collection methods"},
		{tool: "BravoCollect", text: "Status: 412 objects finished (+412) -- Using 41 MB RAM"},
		{tool: "BravoCollect", text: "Status: 1,966 objects finished (+1,554) -- Using 52 MB RAM"},
		{tool: "BravoCollect", text: "Enumeration finished in 00:00:21"},
		{tool: "Other", text: "Enumeration finished in 00:00:22"},
	}
	got := foldProgress(in)
	if len(got) != 4 {
		t.Fatalf("%d lines: %+v", len(got), got)
	}
	if got[1].text != in[2].text || got[1].count != 2 {
		t.Errorf("the progress lines did not fold into the last one: %+v", got[1])
	}
	if got[0].count > 1 || got[2].count > 1 || got[3].count > 1 {
		t.Errorf("different lines folded: %+v", got)
	}
	if in[1].count != 0 {
		t.Errorf("the input was changed")
	}
}

// The rich run view fits the console: no line wider than cols-1, no frame
// taller than rows-1, the cursor homed once, hostile output cleaned.
func TestRichFrameFits(t *testing.T) {
	for _, size := range [][2]int{{60, 20}, {120, 40}} {
		for _, ascii := range []bool{false, true} {
			c := bigCampaign(13)
			c.Tasks[0].Status, c.Tasks[1].Status, c.Tasks[2].Status = model.StatusCompleted, model.StatusRunning, model.StatusPending
			c.Tasks[2].Interactive = true
			var buf bytes.Buffer
			d := NewDashboardWith(c, ModeNormal, Display{Dynamic: true, ASCII: ascii}, &buf)
			d.size = func() (int, int) { return size[0], size[1] }
			d.HandleEvent(engine.Event{Type: engine.EvTaskStart, Task: c.Tasks[2], Message: strings.Repeat("export the CSV into the task folder ", 12)})
			for i := 0; i < 200; i++ {
				d.HandleEvent(engine.Event{Type: engine.EvOutputLine, Task: c.Tasks[1], Stream: "stdout",
					Message: "line " + strconv.Itoa(i) + " \x1b[2J" + strings.Repeat(" long", 40)})
			}
			d.render()
			frame := buf.String()
			if !strings.Contains(frame, "\x1b[38;5;") {
				t.Fatalf("%v ascii=%v: not the rich view", size, ascii)
			}
			if strings.Count(frame, "\x1b[H") != 1 || strings.Contains(frame, "\x1b[2J") {
				t.Errorf("%v: frame must home once and carry no tool escape", size)
			}
			lines := strings.Split(frame, "\r\n")
			if len(lines) > size[1]-1 {
				t.Errorf("%v ascii=%v: %d lines", size, ascii, len(lines))
			}
			seen := StripEscapes(frame)
			for _, l := range strings.Split(seen, "\r\n") {
				if Width(l) > size[0]-1 {
					t.Errorf("%v ascii=%v: line of %d: %q", size, ascii, Width(l), l)
				}
			}
			for _, want := range []string{"Tasks", "Output", "needs you", "line 199"} {
				if !strings.Contains(seen, want) {
					t.Errorf("%v ascii=%v: %q missing:\n%s", size, ascii, want, seen)
				}
			}
			if ascii {
				for _, r := range seen {
					if r > 127 && !strings.ContainsRune("Società", r) {
						t.Errorf("ASCII frame with %q", r)
						break
					}
				}
			}
		}
	}
}

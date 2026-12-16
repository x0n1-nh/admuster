package console

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/model"
)

func testCampaign() *model.Campaign {
	return &model.Campaign{
		Client: "AcmeCorp", ID: "ADMUSTER-1", Domain: "acme.example", DomainController: "dc.acme.example", Profile: "Standard",
		Tasks: []*model.Task{
			{ID: "t1", ToolName: "AlphaCheck", Name: "Health Check", Context: model.CtxDomainUser, Enabled: true, Status: model.StatusPending},
			{ID: "t2", ToolName: "BravoCollect", Name: "Collection", Context: model.CtxDomainUser, Enabled: true, Status: model.StatusPending},
		},
	}
}

// newTestDashboard returns a dashboard that renders into buf with ANSI disabled.
func newTestDashboard(c *model.Campaign, mode Mode) (*Dashboard, *bytes.Buffer) {
	var buf bytes.Buffer
	d := NewDashboardWith(c, mode, Display{Dynamic: true}, &buf)
	d.vt = false // no escape sequences in captured output
	return d, &buf
}

func TestDashboardRendersFields(t *testing.T) {
	c := testCampaign()
	d, buf := newTestDashboard(c, ModeNormal)

	// Start task 1.
	c.Tasks[0].Status = model.StatusRunning
	c.Tasks[0].StartedAt = time.Now().Add(-3 * time.Second)
	d.HandleEvent(engine.Event{Type: engine.EvTaskStart, Task: c.Tasks[0]})
	d.render()
	d.w.Flush()

	out := buf.String()
	for _, want := range []string{"ADMuster", "AcmeCorp", "acme.example", "RUNNING", "AlphaCheck", "Health Check", "NEXT", "BravoCollect"} {
		if !strings.Contains(out, want) {
			t.Fatalf("render missing %q in:\n%s", want, out)
		}
	}

	// Complete task 1 → progress should reflect 1/2 done.
	buf.Reset()
	c.Tasks[0].Status = model.StatusCompleted
	c.Tasks[0].FinishedAt = time.Now()
	d.HandleEvent(engine.Event{Type: engine.EvTaskEnd, Task: c.Tasks[0]})
	d.render()
	d.w.Flush()
	out = buf.String()
	if !strings.Contains(out, "1 done") {
		t.Fatalf("expected '1 done' after completion, got:\n%s", out)
	}
	if !strings.Contains(out, "(1/2)") {
		t.Fatalf("expected progress (1/2), got:\n%s", out)
	}
}

// TestDashboardProgressVsSuccess checks the two separated metrics: a campaign
// that ends with 4 completed and 1 failed must show Progress 100% (all finished)
// and Success 80% (4 of 5 succeeded).
func TestDashboardProgressVsSuccess(t *testing.T) {
	c := &model.Campaign{
		Client: "C", ID: "1", Domain: "d", DomainController: "dc", Profile: "Standard",
		Tasks: []*model.Task{
			{ID: "a", ToolName: "T1", Name: "a", Enabled: true, Status: model.StatusCompleted},
			{ID: "b", ToolName: "T2", Name: "b", Enabled: true, Status: model.StatusCompleted},
			{ID: "c", ToolName: "T3", Name: "c", Enabled: true, Status: model.StatusCompleted},
			{ID: "d", ToolName: "T4", Name: "d", Enabled: true, Status: model.StatusCompleted},
			{ID: "e", ToolName: "T5", Name: "e", Enabled: true, Status: model.StatusFailed},
		},
	}
	d, buf := newTestDashboard(c, ModeNormal)
	d.render()
	d.w.Flush()
	out := buf.String()

	var progressLine, successLine string
	for _, ln := range strings.Split(out, "\n") {
		if strings.Contains(ln, "Progress:") {
			progressLine = ln
		}
		if strings.Contains(ln, "Success:") {
			successLine = ln
		}
	}
	if !strings.Contains(progressLine, "100%") || !strings.Contains(progressLine, "(5/5)") {
		t.Fatalf("progress should be 100%% (5/5), got: %q", progressLine)
	}
	if !strings.Contains(successLine, "80%") || !strings.Contains(successLine, "(4/5)") {
		t.Fatalf("success should be 80%% (4/5), got: %q", successLine)
	}
}

func TestDashboardVerboseShowsOutput(t *testing.T) {
	c := testCampaign()
	d, buf := newTestDashboard(c, ModeVerbose)
	d.HandleEvent(engine.Event{Type: engine.EvOutputLine, Task: c.Tasks[0], Stream: "stdout", Message: "collecting users..."})
	d.render()
	d.w.Flush()
	if !strings.Contains(buf.String(), "collecting users...") {
		t.Fatalf("verbose mode should show tool output:\n%s", buf.String())
	}
}

// TestDashboardConcurrentEventsNoPanic drives events from several goroutines
// while the render goroutine runs, mirroring how the engine's capture goroutines
// and main goroutine both feed the dashboard. It asserts no panic/deadlock.
// (The race detector cannot run in this environment — no C toolchain — but the
// snapshot design means the dashboard never reads the engine's live task state;
// run `go test -race ./...` on a host with a C compiler for machine proof.)
func TestDashboardConcurrentEventsNoPanic(t *testing.T) {
	c := testCampaign()
	d, _ := newTestDashboard(c, ModeDebug)

	done := make(chan struct{})
	var wg sync.WaitGroup

	// Render loop.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				d.render()
				d.w.Flush()
			}
		}
	}()

	// Output-line emitters (as from capture goroutines).
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				d.HandleEvent(engine.Event{Type: engine.EvOutputLine, Stream: "stdout", Message: "line"})
			}
		}()
	}

	// Task-state transitions (as from the engine main goroutine).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			c.Tasks[0].Status = model.StatusRunning
			d.HandleEvent(engine.Event{Type: engine.EvTaskStart, Task: c.Tasks[0]})
			c.Tasks[0].Status = model.StatusCompleted
			d.HandleEvent(engine.Event{Type: engine.EvTaskEnd, Task: c.Tasks[0]})
		}
	}()

	time.Sleep(300 * time.Millisecond)
	close(done)
	wg.Wait()
}

var csiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

func bigCampaign(n int) *model.Campaign {
	c := &model.Campaign{Client: "Società Sintetica", ID: "ADMUSTER-T", Domain: "corp.example", DomainController: "dc01.corp.example", Profile: "Custom"}
	for i := 0; i < n; i++ {
		c.Tasks = append(c.Tasks, &model.Task{
			ID: "t" + strconv.Itoa(i), ToolName: "Synthetic Tool With A Long Name " + strconv.Itoa(i),
			Name:    "Task with a deliberately very long descriptive name " + strconv.Itoa(i),
			Context: model.CtxDomainUser, Enabled: true, Status: model.StatusFailed,
			Error: "non-zero exit code 1", Diagnostic: strings.Repeat("synthetic cause ", 20),
		})
	}
	return c
}

// Every dynamic frame line must fit in width-1 columns (writing the
// last column makes conhost/RDP wrap and shift all following rows) and the
// frame must never reach the last row (which would scroll the screen).
func TestDynamicFrameFitsConsole(t *testing.T) {
	for _, ascii := range []bool{true, false} {
		c := bigCampaign(40)
		var buf bytes.Buffer
		d := NewDashboardWith(c, ModeNormal, Display{Dynamic: true, ASCII: ascii}, &buf)
		d.vt = true
		for i := 0; i < 50; i++ {
			d.pushNotice(strings.Repeat("notice ", 40))
		}
		d.render()
		d.w.Flush()
		cols, rows := TerminalSize()
		frame := buf.String()
		lines := strings.Split(frame, "\r\n")
		if len(lines) > rows-1 {
			t.Fatalf("ascii=%v: frame has %d lines, terminal has %d rows (must be <= rows-1)", ascii, len(lines), rows)
		}
		for i, l := range lines {
			if w := utf8.RuneCountInString(csiRe.ReplaceAllString(l, "")); w > cols-1 {
				t.Fatalf("ascii=%v: line %d is %d columns wide (max %d): %q", ascii, i, w, cols-1, l)
			}
		}
		if ascii {
			for _, r := range csiRe.ReplaceAllString(frame, "") {
				if r > 127 && !strings.ContainsRune("Società", r) {
					t.Fatalf("ASCII frame contains non-ASCII decoration %q", r)
				}
			}
		}
		if strings.Count(frame, "\x1b[H") != 1 || !strings.HasSuffix(frame, "\x1b[J") {
			t.Fatal("dynamic frame must home the cursor once and clear below instead of padding")
		}
	}
}

// A dynamic frame identical to the previous one is not rewritten.
func TestDynamicFrameSkipsIdenticalRedraw(t *testing.T) {
	c := testCampaign()
	var buf bytes.Buffer
	d := NewDashboardWith(c, ModeNormal, Display{Dynamic: true, ASCII: true}, &buf)
	d.vt = true
	d.startedAt = time.Now().Add(time.Hour) // freeze "elapsed" sign for the test
	d.render()
	n := buf.Len()
	d.render()
	if buf.Len() != n {
		t.Fatal("identical frame was redrawn")
	}
}

// Fallback: plain mode is append-only (no cursor control, no colour),
// ASCII-decorated, one line per event, and shows the failure cause.
func TestPlainModeAppendOnly(t *testing.T) {
	c := testCampaign()
	var buf bytes.Buffer
	d := NewDashboardWith(c, ModeVerbose, Display{Dynamic: false}, &buf)
	d.heartbeat = time.Hour
	d.Start()

	c.Tasks[0].Status = model.StatusRunning
	c.Tasks[0].StartedAt = time.Now()
	d.HandleEvent(engine.Event{Type: engine.EvTaskStart, Task: c.Tasks[0]})
	d.HandleEvent(engine.Event{Type: engine.EvOutputLine, Task: c.Tasks[0], Stream: "stdout", Message: "collecting synthetic users"})
	d.HandleEvent(engine.Event{Type: engine.EvOutputLine, Task: c.Tasks[0], Stream: "stderr", Message: "synthetic warning"})
	c.Tasks[0].Status = model.StatusFailed
	c.Tasks[0].FinishedAt = time.Now()
	c.Tasks[0].ExitCode = 1
	c.Tasks[0].Error = "non-zero exit code 1"
	c.Tasks[0].Diagnostic = "ActiveDirectory module not available."
	d.HandleEvent(engine.Event{Type: engine.EvTaskEnd, Task: c.Tasks[0]})
	c.Tasks[1].Status = model.StatusBlocked
	d.HandleEvent(engine.Event{Type: engine.EvTaskSkip, Task: c.Tasks[1], Message: "blocked by preflight: MISSING TOOL"})
	d.Stop()

	out := buf.String()
	if strings.Contains(out, "\x1b") {
		t.Fatal("plain mode must not emit escape sequences")
	}
	for _, r := range out {
		if r > 127 {
			t.Fatalf("plain mode must be ASCII-only for decoration, found %q", r)
		}
	}
	for _, want := range []string{"START", "[1/2]", "| collecting synthetic users", "! synthetic warning",
		"FAILED", "non-zero exit code 1", "cause: ActiveDirectory module not available.", "BLOCKED", "MISSING TOOL", "progress 100% (2/2)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("plain output missing %q:\n%s", want, out)
		}
	}
	// Append-only: the header appears exactly once (no redraw).
	if strings.Count(out, "=== ADMuster") != 1 {
		t.Fatalf("plain mode redrew the header:\n%s", out)
	}
}

func TestSelectDisplay(t *testing.T) {
	t.Setenv("ADMUSTER_CONSOLE", "plain")
	if d, _ := SelectDisplay("dynamic"); d.Dynamic {
		t.Fatal("ADMUSTER_CONSOLE=plain must override the preference")
	}
	t.Setenv("ADMUSTER_CONSOLE", "")
	if d, _ := SelectDisplay("plain"); d.Dynamic || !d.ASCII {
		t.Fatal("plain preference must give plain ASCII")
	}
	// Under `go test` stdout is not an interactive console: auto -> plain.
	if !IsConsole() {
		if d, why := SelectDisplay("auto"); d.Dynamic {
			t.Fatalf("auto on a non-console must be plain (%s)", why)
		}
	}
}

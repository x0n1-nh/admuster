// Package console renders the live execution view. It has two display modes:
//
//   - dynamic: a full-screen view redrawn in place with VT escape sequences
//     (running/next tool, counts, progress, task table, output tail);
//   - plain:   an append-only, line-per-event log with no cursor control and
//     ASCII-only decoration — the readable fallback for terminals or remote
//     sessions (RDP / Hyper-V enhanced session) where in-place redraw renders
//     poorly, and for redirected output.
//
// Both support Normal, Verbose and Debug verbosity.
//
// Concurrency model: the engine mutates its own *model.Task structs on its
// goroutine(s); the dashboard NEVER reads those live structs from the render
// goroutine. It keeps an internal snapshot ([]taskView) updated only from engine
// events (delivered synchronously on the engine's goroutines) and read by the
// render goroutine — both strictly under d.mu.
package console

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/x0n1-nh/admuster/internal/engine"
	"github.com/x0n1-nh/admuster/internal/logx"
	"github.com/x0n1-nh/admuster/internal/model"
)

// Mode is the console verbosity.
type Mode int

const (
	ModeNormal Mode = iota
	ModeVerbose
	ModeDebug
)

func ParseMode(s string) Mode {
	switch strings.ToLower(s) {
	case "verbose":
		return ModeVerbose
	case "debug":
		return ModeDebug
	default:
		return ModeNormal
	}
}

func (m Mode) String() string {
	switch m {
	case ModeVerbose:
		return "Verbose"
	case ModeDebug:
		return "Debug"
	default:
		return "Normal"
	}
}

type logLine struct {
	stream string
	text   string
	// For the rich view: whose line it is, or a notice; count is how many
	// progress lines were folded into this one (see foldProgress).
	task, tool string
	notice     bool
	count      int
}

// taskView is the dashboard's private, value-only snapshot of a task. It is
// never a pointer into the engine's live state.
type taskView struct {
	id       string
	toolName string
	name     string
	context  model.ExecContext
	status   model.Status
	enabled  bool
	manual   bool
	started  time.Time
	finished time.Time
	exitCode int
	errMsg   string
	diag     string
}

func (t taskView) duration() time.Duration {
	if t.started.IsZero() {
		return 0
	}
	end := t.finished
	if end.IsZero() {
		end = time.Now()
	}
	return end.Sub(t.started)
}

// header holds immutable campaign identity fields (set before the run, never
// mutated during it), so they are safe to read without the lock.
type header struct {
	client, id, domain, dc, profile string
	simulated                       bool
}

// Dashboard is the live execution view (dynamic or plain).
type Dashboard struct {
	mu        sync.Mutex
	hdr       header
	mode      Mode
	vt        bool // emit VT escape sequences (colour, cursor control)
	style     Style
	plain     bool // append-only line mode (no redraw)
	g         glyphs
	startedAt time.Time
	out       []logLine
	notices   []string
	tasks     []taskView
	index     map[string]int
	maxOut    int
	stop      chan struct{}
	done      chan struct{}
	w         *bufio.Writer
	lastFrame string
	heartbeat time.Duration
	// instr and instrTask: the instructions of the running interactive task,
	// pinned at the top of the live view's tail until that task ends.
	instr     string
	instrTask string
	// The rich view (see rich_view.go): its theme, the tools' lines and the
	// notices in the order they came, a frame counter for the spinner, and
	// the console size (nil: TerminalSize; tests set it).
	theme Theme
	feed  []logLine
	tick  int
	size  func() (cols, rows int)
}

// NewDashboard creates a dashboard for a campaign using the automatically
// selected display (see SelectDisplay), taking an initial snapshot of its
// tasks. The campaign pointer is NOT retained for task-state reads.
func NewDashboard(c *model.Campaign, mode Mode) *Dashboard {
	disp, _ := SelectDisplay("")
	return NewDashboardWith(c, mode, disp, os.Stdout)
}

// NewDashboardWith creates a dashboard with an explicit display and writer.
func NewDashboardWith(c *model.Campaign, mode Mode, disp Display, w io.Writer) *Dashboard {
	d := &Dashboard{
		hdr:       header{client: c.Client, id: c.ID, domain: c.Domain, dc: c.DomainController, profile: c.Profile, simulated: c.Simulated},
		mode:      mode,
		startedAt: time.Now(),
		maxOut:    500,
		index:     map[string]int{},
		w:         bufio.NewWriter(w),
		heartbeat: 30 * time.Second,
	}
	d.applyDisplay(disp)
	for _, t := range c.Tasks {
		d.index[t.ID] = len(d.tasks)
		d.tasks = append(d.tasks, taskView{
			id: t.ID, toolName: t.ToolName, name: t.Name, context: t.Context,
			status: t.Status, enabled: t.Enabled, manual: t.Manual,
			started: t.StartedAt, finished: t.FinishedAt, exitCode: t.ExitCode,
			errMsg: t.Error, diag: t.Diagnostic,
		})
	}
	return d
}

func (d *Dashboard) applyDisplay(disp Display) {
	d.plain = !disp.Dynamic
	d.vt = disp.Dynamic
	d.style = StyleFor(disp)
	d.theme = ThemeFor(disp, 0)
	if disp.ASCII || d.plain {
		d.g = asciiGlyphs
	} else {
		d.g = unicodeGlyphs
	}
}

// Plain reports whether the dashboard runs in append-only mode.
func (d *Dashboard) Plain() bool { return d.plain }

// Start begins rendering.
func (d *Dashboard) Start() {
	d.stop = make(chan struct{})
	d.done = make(chan struct{})
	if d.plain {
		d.mu.Lock()
		d.plainHeader()
		d.w.Flush()
		d.mu.Unlock()
		go d.plainLoop()
		return
	}
	if d.vt {
		fmt.Fprint(d.w, "\x1b[2J\x1b[H\x1b[?25l") // clear, home, hide cursor
		d.w.Flush()
	}
	go d.loop()
}

// Stop ends rendering and writes the final state.
func (d *Dashboard) Stop() {
	if d.stop == nil {
		return
	}
	close(d.stop)
	<-d.done
	if d.plain {
		d.mu.Lock()
		d.plainFooter()
		d.w.Flush()
		d.mu.Unlock()
		return
	}
	d.render()
	if d.vt {
		fmt.Fprint(d.w, "\x1b[?25h") // show cursor
	}
	d.w.Flush()
}

func (d *Dashboard) loop() {
	// 500 ms keeps the view live without flooding slow remote sessions.
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	defer close(d.done)
	for {
		select {
		case <-d.stop:
			return
		case <-t.C:
			d.render()
		}
	}
}

// plainLoop prints a periodic heartbeat while a task runs, so a long task does
// not look hung in append-only mode.
func (d *Dashboard) plainLoop() {
	defer close(d.done)
	t := time.NewTicker(d.heartbeat)
	defer t.Stop()
	for {
		select {
		case <-d.stop:
			return
		case <-t.C:
			d.mu.Lock()
			if cur := d.runningTask(); cur != nil {
				cn := d.counts()
				d.plainLine(fmt.Sprintf("..... still running: %s - %s (%s) | finished %d/%d",
					cur.toolName, cur.name, cur.duration().Round(time.Second), cn.terminated, cn.total))
				d.w.Flush()
			}
			d.mu.Unlock()
		}
	}
}

// HandleEvent updates dashboard state from an engine event. Task-state events
// (start/end/skip) arrive on the engine's main goroutine (the sole writer of
// those task fields), so reading ev.Task here is safe; the snapshot is then
// updated under d.mu for the render goroutine. Output-line events may arrive on
// capture goroutines but never read task fields.
func (d *Dashboard) HandleEvent(ev engine.Event) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch ev.Type {
	case engine.EvTaskStart:
		d.updateTask(ev.Task)
		if ev.Task != nil {
			d.pushNotice(fmt.Sprintf("%s %s - %s", d.g.run, ev.Task.ToolName, ev.Task.Name))
			if d.plain {
				cn := d.counts()
				d.plainLine(fmt.Sprintf("START   [%d/%d] %s - %s  (context: %s)",
					cn.terminated+1, cn.total, ev.Task.ToolName, ev.Task.Name, ev.Task.Context.Label()))
			}
			// An interactive task's instructions, in lines of their own after
			// the lines above (which stay as they were).
			if ev.Task.Interactive && strings.TrimSpace(ev.Message) != "" {
				d.instr, d.instrTask = strings.TrimSpace(ev.Message), ev.Task.ID
				if d.plain {
					for i, l := range wrapWords(ev.Message, instructionWidth) {
						lead := "to do: "
						if i > 0 {
							lead = "       "
						}
						d.plainLine("        " + lead + l)
					}
				}
			}
		}
	case engine.EvTaskEnd:
		d.updateTask(ev.Task)
		if ev.Task == nil {
			break
		}
		if ev.Task.ID == d.instrTask {
			d.instr, d.instrTask = "", ""
		}
		t := ev.Task
		if t.Status != model.StatusCompleted {
			msg := fmt.Sprintf("%s %s %s: %s", d.g.fail, t.Name, t.Status, t.Error)
			if t.Diagnostic != "" {
				msg += " - " + t.Diagnostic
			}
			d.noteOnly(d.c(statusColour(t.Status), msg)) // the rich view says it in the task's row
		}
		if d.plain {
			label := strings.ToUpper(string(t.Status))
			line := fmt.Sprintf("%-7s %s - %s  (%s, exit %d)", label, t.ToolName, t.Name,
				t.Duration().Round(time.Second), t.ExitCode)
			switch {
			case t.Error != "" && t.Status == model.StatusCompleted:
				line += "  [note: " + t.Error + "]"
			case t.Error != "":
				line += ": " + t.Error
			}
			d.plainLine(line)
			if t.Diagnostic != "" {
				d.plainLine("        cause: " + t.Diagnostic)
			}
		}
	case engine.EvTaskSkip:
		d.updateTask(ev.Task)
		if ev.Task != nil {
			d.noteOnly(d.c(cYellow, fmt.Sprintf("%s %s: %s", d.g.skip, ev.Task.Name, ev.Message)))
			if d.plain {
				d.plainLine(fmt.Sprintf("%-7s %s - %s: %s", strings.ToUpper(string(ev.Task.Status)),
					ev.Task.ToolName, ev.Task.Name, ev.Message))
			}
		}
	case engine.EvOutputLine:
		fed := logLine{stream: ev.Stream, text: ev.Message}
		if ev.Task != nil { // ID and ToolName are set at planning and never change during the run
			fed.task, fed.tool = ev.Task.ID, ev.Task.ToolName
		}
		d.addFeed(fed)
		d.out = append(d.out, logLine{stream: ev.Stream, text: ev.Message})
		if len(d.out) > d.maxOut {
			d.out = d.out[len(d.out)-d.maxOut:]
		}
		if d.plain && d.mode != ModeNormal {
			prefix := "    | "
			if ev.Stream == "stderr" {
				prefix = "    ! "
			}
			fmt.Fprint(d.w, prefix+ev.Message+"\r\n")
			d.w.Flush()
		}
	case engine.EvInfo:
		if ev.Message != "" {
			d.pushNotice(ev.Message)
			if d.plain {
				d.plainLine("info    " + ev.Message)
			}
		}
	}
}

// updateTask copies the mutable fields of a live task into the snapshot. Caller
// holds d.mu. Reading ev.Task is safe because task-state events are emitted on
// the engine's writer goroutine.
func (d *Dashboard) updateTask(t *model.Task) {
	if t == nil {
		return
	}
	i, ok := d.index[t.ID]
	if !ok {
		return
	}
	v := &d.tasks[i]
	v.status = t.Status
	v.started = t.StartedAt
	v.finished = t.FinishedAt
	v.exitCode = t.ExitCode
	v.errMsg = t.Error
	v.diag = t.Diagnostic
	v.context = t.Context
}

// Emit implements logx.Sink so warnings/errors surface in the notices panel. An
// entry about a task gets no notice of its own: the engine sends an event with
// each of them, and that notice names the task and the reason.
func (d *Dashboard) Emit(e logx.Entry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ofTask := d.index[e.Task]
	switch e.Level {
	case "ERROR":
		if !ofTask {
			d.pushAlert(d.c(cYellow, d.g.warn+" "+e.Message))
		}
		if d.plain && d.mode != ModeNormal {
			d.plainLine("ERROR   " + e.Message)
		}
	case "WARN":
		if d.mode != ModeNormal {
			if !ofTask {
				d.pushAlert(d.c(cYellow, "! "+e.Message))
			}
			if d.plain {
				d.plainLine("WARN    " + e.Message)
			}
		}
	}
}

func (d *Dashboard) pushNotice(s string) {
	d.addFeed(logLine{notice: true, text: StripEscapes(s)})
	d.noteOnly(s)
}

// pushAlert is a notice the rich view shows in the attention colour.
func (d *Dashboard) pushAlert(s string) {
	d.addFeed(logLine{notice: true, stream: "stderr", text: StripEscapes(s)})
	d.noteOnly(s)
}

// noteOnly is a notice for the classic live view only. Caller holds d.mu.
func (d *Dashboard) noteOnly(s string) {
	d.notices = append(d.notices, time.Now().Format("15:04:05")+" "+s)
	if len(d.notices) > 200 {
		d.notices = d.notices[len(d.notices)-200:]
	}
}

// SetMode changes verbosity live.
func (d *Dashboard) SetMode(m Mode) {
	d.mu.Lock()
	d.mode = m
	d.mu.Unlock()
}

// --- plain (append-only) mode; caller holds d.mu ---

func (d *Dashboard) plainLine(s string) {
	fmt.Fprint(d.w, "["+time.Now().Format("15:04:05")+"] "+s+"\r\n")
	d.w.Flush()
}

func (d *Dashboard) plainHeader() {
	title := fmt.Sprintf("=== ADMuster - %s / %s ===", d.hdr.client, d.hdr.id)
	if d.hdr.simulated {
		title += "  [DEMO MODE - simulated]"
	}
	fmt.Fprint(d.w, "\r\n"+title+"\r\n")
	fmt.Fprintf(d.w, "Domain: %s  DC: %s  Profile: %s  Verbosity: %s  Display: plain (append-only)\r\n",
		d.hdr.domain, d.hdr.dc, d.hdr.profile, d.mode)
	cn := d.counts()
	fmt.Fprintf(d.w, "Tasks planned: %d\r\n", cn.total)
	fmt.Fprint(d.w, strings.Repeat("-", 60)+"\r\n")
}

func (d *Dashboard) plainFooter() {
	cn := d.counts()
	fmt.Fprint(d.w, strings.Repeat("-", 60)+"\r\n")
	fmt.Fprintf(d.w, "Run ended after %s - progress %s - success %s\r\n",
		time.Since(d.startedAt).Round(time.Second),
		ratio(cn.terminated, cn.total), ratio(cn.done, cn.total))
	fmt.Fprintf(d.w, "done %d, failed %d, cancelled %d, other finished %d, pending %d\r\n",
		cn.done, cn.failed, cn.cancelled, cn.terminated-cn.done-cn.failed-cn.cancelled, cn.remaining)
}

func ratio(v, total int) string {
	if total <= 0 {
		return "0% (0/0)"
	}
	return fmt.Sprintf("%d%% (%d/%d)", v*100/total, v, total)
}

// --- dynamic (redraw) mode ---

// frameWidth is the maximum visible width of a dynamic line. One column is
// left free: writing into the last column makes several Windows consoles (and
// RDP-hosted conhost) wrap immediately, which pushed every following row down
// — the "concatenated rows / misplaced separators" seen in the lab.
func frameWidth(cols int) int {
	if cols < 41 {
		cols = 41
	}
	return cols - 1
}

func (d *Dashboard) render() {
	d.mu.Lock()
	defer d.mu.Unlock()

	cols, rows := TerminalSize()
	if d.size != nil {
		cols, rows = d.size()
	}
	if rows < 15 {
		rows = 15
	}
	if d.vt && d.theme.On {
		d.writeFrame(d.richFrame(frameWidth(cols), rows-1))
		return
	}
	width := frameWidth(cols)
	maxLines := rows - 1 // never write on the last row: it would scroll the screen

	var lines []string
	add := func(s string) { lines = append(lines, truncateE(s, width, d.g.ellipsis)) }
	sep := strings.Repeat(d.g.hr, min(width, 100))

	elapsed := time.Since(d.startedAt).Round(time.Second)
	cn := d.counts()

	title := fmt.Sprintf("ADMuster - %s / %s", d.hdr.client, d.hdr.id)
	if d.hdr.simulated {
		title += "   [DEMO MODE - simulated]"
	}
	add(d.c(cBold, title))
	add(fmt.Sprintf("Domain: %s   DC: %s   Profile: %s   Mode: %s",
		d.hdr.domain, d.hdr.dc, d.hdr.profile, d.mode))
	// Two distinct metrics:
	//   Progress = tasks finished (terminated) / total.
	//   Success  = tasks completed successfully / total.
	add(fmt.Sprintf("Elapsed: %s   Progress: %s", elapsed, d.progressBar(cn.terminated, cn.total, 20)))
	add(fmt.Sprintf("              Success:  %s", d.progressBar(cn.done, cn.total, 20)))
	cancelledStr := ""
	if cn.cancelled > 0 {
		cancelledStr = fmt.Sprintf(" · %s", d.c(cYellow, fmt.Sprintf("%d cancelled", cn.cancelled)))
	}
	done, failed := fmt.Sprintf("%d done", cn.done), fmt.Sprintf("%d failed", cn.failed)
	if cn.done > 0 {
		done = d.c(cGreen, done)
	}
	if cn.failed > 0 {
		failed = d.c(cRed, failed)
	}
	add(strings.ReplaceAll(fmt.Sprintf("Tasks: %d total · %s · %s%s · %d running · %d remaining",
		cn.total, done, failed, cancelledStr, cn.running, cn.remaining), "·", d.g.dot))
	add(sep)

	if cur := d.runningTask(); cur != nil {
		add(d.c(cCyan, fmt.Sprintf("%s RUNNING: %s - %s  [%s]  %s", d.g.run,
			cur.toolName, cur.name, cur.context.Label(), cur.duration().Round(time.Second))))
	} else if cn.total > 0 && cn.terminated >= cn.total {
		add(d.c(cDim, d.g.run+" RUNNING: (all tasks finished)"))
	} else {
		add(d.c(cDim, d.g.run+" RUNNING: (idle)"))
	}
	if nx := d.nextPending(); nx != nil {
		add(d.c(cDim, fmt.Sprintf("%s NEXT: %s - %s", d.g.next, nx.toolName, nx.name)))
	} else {
		add(d.c(cDim, d.g.next+" NEXT: (none)"))
	}
	add(sep)

	// Task table: at most half of the remaining rows, the rest for the tail.
	taskRows := d.taskLines()
	budget := maxLines - len(lines) - 1 /*sep*/ - 3 /*min tail*/
	maxTaskRows := budget
	if half := (maxLines - len(lines)) / 2; half < maxTaskRows {
		maxTaskRows = half
	}
	if maxTaskRows < 3 {
		maxTaskRows = 3
	}
	if len(taskRows) > maxTaskRows {
		for _, r := range taskRows[:maxTaskRows-1] {
			add(r)
		}
		add(d.c(cDim, fmt.Sprintf("  %s %d more tasks", d.g.ellipsis, len(taskRows)-maxTaskRows+1)))
	} else {
		for _, r := range taskRows {
			add(r)
		}
	}
	add(sep)

	outRows := maxLines - len(lines)
	if outRows < 0 {
		outRows = 0
	}
	pinned := d.instructionLines(outRows, width)
	for _, l := range pinned {
		add(l)
	}
	for _, t := range d.tailLines(outRows - len(pinned)) {
		add(t)
	}
	if len(lines) > maxLines {
		lines = lines[:maxLines]
	}

	d.writeFrame(lines)
}

// writeFrame draws the lines from the top of the screen (dynamic) or appends
// them. Caller holds d.mu.
func (d *Dashboard) writeFrame(lines []string) {
	var b strings.Builder
	if d.vt {
		b.WriteString("\x1b[H")
	}
	for i, l := range lines {
		if d.vt {
			b.WriteString("\x1b[2K")
		}
		b.WriteString(l)
		if i < len(lines)-1 || !d.vt {
			b.WriteString("\r\n")
		}
	}
	if d.vt {
		// Clear whatever an earlier, longer frame left below (no blank padding).
		b.WriteString("\x1b[J")
	}
	frame := b.String()
	if d.vt && frame == d.lastFrame {
		return // nothing changed: avoid redundant redraws over remote sessions
	}
	d.lastFrame = frame
	d.w.WriteString(frame)
	d.w.Flush()
}

// campaignCounts holds the dashboard metrics. terminated = tasks that reached a
// terminal state (completed/failed/skipped/blocked); done = completed only.
type campaignCounts struct {
	total, done, failed, cancelled, terminated, running, remaining int
}

func (d *Dashboard) counts() campaignCounts {
	var c campaignCounts
	for i := range d.tasks {
		t := &d.tasks[i]
		if !t.enabled || t.manual {
			continue
		}
		c.total++
		switch t.status {
		case model.StatusCompleted:
			c.done++
			c.terminated++
		case model.StatusFailed, model.StatusTimeout:
			c.failed++
			c.terminated++
		case model.StatusCancelled:
			c.cancelled++
			c.terminated++
		case model.StatusSkipped, model.StatusBlocked:
			c.terminated++
		case model.StatusRunning:
			c.running++
		case model.StatusPending:
			c.remaining++
		}
	}
	return c
}

func (d *Dashboard) runningTask() *taskView {
	for i := range d.tasks {
		if d.tasks[i].status == model.StatusRunning {
			return &d.tasks[i]
		}
	}
	return nil
}

func (d *Dashboard) nextPending() *taskView {
	for i := range d.tasks {
		t := &d.tasks[i]
		if t.enabled && !t.manual && t.status == model.StatusPending {
			return t
		}
	}
	return nil
}

func (d *Dashboard) taskLines() []string {
	var rows []string
	for i := range d.tasks {
		if !d.tasks[i].enabled {
			continue
		}
		rows = append(rows, d.taskLine(&d.tasks[i]))
	}
	return rows
}

func (d *Dashboard) taskLine(t *taskView) string {
	sym, col := d.statusSymbol(t.status)
	dur := ""
	if t.duration() > 0 {
		dur = t.duration().Round(time.Second).String()
	}
	extra, extraCol := "", cDim
	switch {
	case t.manual:
		extra = " (manual)"
	case t.errMsg != "" && t.status != model.StatusCompleted && t.status != model.StatusRunning:
		extra, extraCol = " - "+t.errMsg, col // not pre-truncated; the frame clamp trims to width
		if t.diag != "" {
			extra += " - " + t.diag
		}
	}
	ell := d.g.ellipsis
	// Rune/ANSI-aware column padding keeps alignment with Unicode names.
	return fmt.Sprintf("  %s %s %s %s %s%s",
		d.c(col, sym),
		pad(truncateE(t.toolName, 20, ell), 20),
		pad(truncateE(t.name, 30, ell), 30),
		pad(t.context.Label(), 20),
		pad(dur, 8),
		d.c(extraCol, extra))
}

// instructionLines are the running interactive task's instructions for the
// live view: from their first line, wrapped to the frame width, at most n rows;
// when they do not fit, the last row says how many lines are missing. None when
// no interactive task with instructions is running. Caller holds d.mu.
func (d *Dashboard) instructionLines(n, width int) []string {
	if d.instr == "" || n <= 0 {
		return nil
	}
	const first, next = "  to do: ", "         "
	var out []string
	for i, l := range wrapWords(d.instr, width-len(first)) {
		lead := first
		if i > 0 {
			lead = next
		}
		out = append(out, lead+l)
	}
	if len(out) > n {
		missing := len(out) - (n - 1)
		out = append(out[:n-1], fmt.Sprintf("%s(%d more lines: enlarge the window)", next, missing))
	}
	return out
}

func (d *Dashboard) tailLines(n int) []string {
	if n <= 0 {
		return nil
	}
	var src []string
	if d.mode == ModeNormal {
		src = append(src, d.notices...)
	} else {
		for _, l := range d.out {
			if l.stream == "stderr" {
				src = append(src, d.c(cDim, "! "+l.text)) // many tools write normal progress here
			} else {
				src = append(src, l.text)
			}
		}
	}
	if len(src) > n {
		src = src[len(src)-n:]
	}
	return src
}

// --- styling ---

type color string

const (
	cReset  color = "\x1b[0m"
	cBold   color = "\x1b[1m"
	cDim    color = "\x1b[2m"
	cRed    color = "\x1b[31m"
	cGreen  color = "\x1b[32m"
	cYellow color = "\x1b[33m"
	cCyan   color = "\x1b[36m"
)

func (d *Dashboard) c(col color, s string) string {
	if !d.vt {
		return s
	}
	return d.style.paint(col, s)
}

// glyphs is the decoration set. The ASCII set renders identically on every
// console font/code page (some RDP/conhost fonts draw box/arrow glyphs at
// double width, which breaks column alignment and line wrapping).
type glyphs struct {
	ok, fail, run, next, timeout, cancel, skip, manual, pending string
	hr, barFull, barEmpty, ellipsis, dot, warn                  string
}

var unicodeGlyphs = glyphs{
	ok: "✓", fail: "✗", run: "▶", next: "→", timeout: "T", cancel: "C", skip: "⊘", manual: "✎", pending: "·",
	hr: "─", barFull: "█", barEmpty: "░", ellipsis: "…", dot: "·", warn: "⚠",
}

var asciiGlyphs = glyphs{
	ok: "+", fail: "x", run: ">", next: "->", timeout: "T", cancel: "C", skip: "/", manual: "m", pending: ".",
	hr: "-", barFull: "#", barEmpty: ".", ellipsis: "~", dot: "|", warn: "!",
}

func (d *Dashboard) statusSymbol(s model.Status) (string, color) {
	sym := d.g.pending
	switch s {
	case model.StatusCompleted:
		sym = d.g.ok
	case model.StatusFailed:
		sym = d.g.fail
	case model.StatusRunning:
		sym = d.g.run
	case model.StatusTimeout:
		sym = d.g.timeout
	case model.StatusCancelled:
		sym = d.g.cancel
	case model.StatusSkipped, model.StatusBlocked:
		sym = d.g.skip
	case model.StatusManual:
		sym = d.g.manual
	}
	return sym, statusColour(s)
}

func (d *Dashboard) progressBar(value, total, width int) string {
	return progressBarG(value, total, width, d.g)
}

func progressBar(value, total, width int) string {
	return progressBarG(value, total, width, unicodeGlyphs)
}

func progressBarG(value, total, width int, g glyphs) string {
	if total <= 0 {
		return "[" + strings.Repeat(" ", width) + "] 0% (0/0)"
	}
	filled := value * width / total
	if filled > width {
		filled = width
	}
	pct := value * 100 / total
	bar := strings.Repeat(g.barFull, filled) + strings.Repeat(g.barEmpty, width-filled)
	return fmt.Sprintf("[%s] %3d%% (%d/%d)", bar, pct, value, total)
}

// instructionWidth is the line length of an interactive task's instructions in
// plain mode (append-only lines are never cut; the live view wraps them to its
// own width).
const instructionWidth = 70

// wrapWords splits s into lines of at most n runes, breaking at spaces; a word
// longer than n gets a line of its own. Whitespace runs count as one space.
func wrapWords(s string, n int) []string {
	var lines []string
	cur := ""
	for _, w := range strings.Fields(s) {
		switch {
		case cur == "":
			cur = w
		case len([]rune(cur))+1+len([]rune(w)) <= n:
			cur += " " + w
		default:
			lines = append(lines, cur)
			cur = w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

// truncate shortens s to at most n visible columns with a Unicode ellipsis.
func truncate(s string, n int) string { return truncateE(s, n, "…") }

// truncateE shortens s to at most n visible columns, counting by rune (never by
// byte, so multi-byte UTF-8 is never cut mid-character) and skipping ANSI escape
// sequences. ell replaces the removed tail.
func truncateE(s string, n int, ell string) string {
	if n <= 0 {
		return ""
	}
	if visibleLen(s) <= n {
		return s
	}
	target := n - visibleLen(ell) // leave room for the ellipsis
	if target < 0 {
		target = 0
	}
	var b strings.Builder
	count := 0
	inEsc := false
	for _, r := range s {
		if r == '\x1b' {
			inEsc = true
			b.WriteRune(r)
			continue
		}
		if inEsc {
			b.WriteRune(r)
			if r == 'm' {
				inEsc = false
			}
			continue
		}
		if count >= target {
			break
		}
		b.WriteRune(r)
		count++
	}
	b.WriteString(ell)
	if strings.Contains(s, "\x1b[") {
		b.WriteString(string(cReset))
	}
	return b.String()
}

// pad right-pads s with spaces to n visible columns (rune/ANSI aware).
func pad(s string, n int) string {
	v := visibleLen(s)
	if v >= n {
		return s
	}
	return s + strings.Repeat(" ", n-v)
}

func visibleLen(s string) int {
	n := 0
	inEsc := false
	for _, r := range s {
		if r == '\x1b' {
			inEsc = true
			continue
		}
		if inEsc {
			if r == 'm' {
				inEsc = false
			}
			continue
		}
		n++
	}
	return n
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

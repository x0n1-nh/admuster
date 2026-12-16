package console

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/x0n1-nh/admuster/internal/model"
)

// The steps of a new campaign; the run is the last.
var runSteps = []string{"Scope", "Rights", "Tools", "Parameters", "Plan", "Run"}

const maxFeed = 1000

// addFeed keeps a line for the rich view. Caller holds d.mu.
func (d *Dashboard) addFeed(l logLine) {
	d.feed = append(d.feed, l)
	if len(d.feed) > maxFeed {
		d.feed = d.feed[len(d.feed)-maxFeed:]
	}
}

var numberRun = regexp.MustCompile(`[0-9][0-9.,:]*`)

// foldProgress folds a line that only repeats the one before it with other
// numbers (a progress counter) into the later one, and counts them. The input
// is not changed.
func foldProgress(lines []logLine) []logLine {
	var out []logLine
	for _, l := range lines {
		if l.count == 0 {
			l.count = 1
		}
		if n := len(out); n > 0 && !l.notice && !out[n-1].notice && out[n-1].task == l.task && out[n-1].tool == l.tool &&
			out[n-1].stream == l.stream && numberRun.ReplaceAllString(out[n-1].text, "#") == numberRun.ReplaceAllString(l.text, "#") {
			l.count += out[n-1].count
			out[n-1] = l
			continue
		}
		out = append(out, l)
	}
	return out
}

// clean makes a tool's text safe on one line of the screen.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if !unicode.IsPrint(r) || r == 0x2800 {
			return '?'
		}
		return r
	}, s)
}

// richFrame is the run view in the rich style, at most maxLines lines of at
// most width columns. Caller holds d.mu.
func (d *Dashboard) richFrame(width, maxLines int) []string {
	t := d.theme
	t.Width = width
	d.tick++
	var lines []string
	add := func(s string) { lines = append(lines, t.Fit(s)) }
	sep := t.Paint(ToneFaint, map[bool]string{true: "  ·  ", false: "  -  "}[t.Unicode])
	cn := d.counts()

	// Who, where, and how far.
	add("")
	head := "  " + t.Bold(clean(d.hdr.client+" / "+d.hdr.id)) +
		t.Paint(ToneFaint, sep+clean(d.hdr.domain)+sep+clean(d.hdr.dc)+sep+clean(d.hdr.profile)+sep+d.mode.String())
	if d.hdr.simulated {
		head = "  " + t.Badge(ToneAttention, "DEMO") + head
	}
	add(head)
	add("  " + t.Steps(runSteps, 6))
	add("")
	add("  " + d.richBar(t, cn.terminated, cn.total, min(50, max(10, width-30))) + "  " +
		t.Paint(ToneInfo, time.Since(d.startedAt).Round(time.Second).String()+" elapsed"))
	add("  " + d.richCounts(t, cn))
	add(t.Rule("Tasks"))

	// The footer and the needs-you card are kept; the tasks get at most half
	// of what is left, the output the rest.
	card := d.needsYou(t, width, maxLines/3)
	foot := []string{"", t.Paint(ToneFaint, t.Fit("  Ctrl+C stops the running task"+sep+"all output is in the logs"))}
	left := maxLines - len(lines) - 1 /*output rule*/ - len(card) - len(foot)
	rows := d.richTaskRows(t)
	most := max(min(len(rows), left/2), min(len(rows), 2))
	if len(rows) > most {
		// Keep the running task in view.
		at := 0
		for i := range d.tasks {
			if !d.tasks[i].enabled {
				continue
			}
			if d.tasks[i].status == model.StatusRunning {
				break
			}
			at++
		}
		from := max(0, min(at-(most-1)/2, len(rows)-(most-1)))
		for _, r := range rows[from : from+most-1] {
			add(r)
		}
		add(t.Paint(ToneFaint, fmt.Sprintf("  %s %d more tasks", t.Glyph("ellipsis"), len(rows)-(most-1))))
	} else {
		for _, r := range rows {
			add(r)
		}
	}
	add(t.Rule("Output"))
	out := d.richOutput(t, maxLines-len(lines)-len(card)-len(foot))
	for _, l := range out {
		add(l)
	}
	for _, l := range card {
		add(l)
	}
	for _, l := range foot {
		add(l)
	}
	if len(lines) > maxLines {
		lines = lines[:maxLines]
	}
	return lines
}

// richBar is the progress bar in the green gradient, with the percent.
func (d *Dashboard) richBar(t Theme, value, total, width int) string {
	fill, pct := 0, 0
	if total > 0 {
		fill, pct = min(value*width/total, width), value*100/total
	}
	var b strings.Builder
	for i := 0; i < width; i++ {
		if i < fill {
			b.WriteString(fg(barCodes[i*len(barCodes)/width], t.Glyph("bar")))
		} else {
			b.WriteString(t.Paint(ToneFaint, t.Glyph("barEmpty")))
		}
	}
	return b.String() + "  " + t.Bold(fmt.Sprintf("%3d%%", pct))
}

func (d *Dashboard) richCounts(t Theme, cn campaignCounts) string {
	blocked, skipped := 0, 0
	for i := range d.tasks {
		if !d.tasks[i].enabled || d.tasks[i].manual {
			continue
		}
		switch d.tasks[i].status {
		case model.StatusBlocked:
			blocked++
		case model.StatusSkipped:
			skipped++
		}
	}
	parts := []string{t.Paint(ToneGood, fmt.Sprintf("%s %d done", t.Glyph("ok"), cn.done))}
	failed := t.Paint(ToneFaint, fmt.Sprintf("%s %d failed", t.Glyph("ko"), cn.failed))
	if cn.failed > 0 {
		failed = t.Paint(ToneBad, fmt.Sprintf("%s %d failed", t.Glyph("ko"), cn.failed))
	}
	parts = append(parts, failed)
	if cn.cancelled > 0 {
		parts = append(parts, t.Paint(ToneAttention, fmt.Sprintf("%d cancelled", cn.cancelled)))
	}
	if blocked > 0 {
		parts = append(parts, t.Paint(ToneAttention, fmt.Sprintf("%s %d blocked", t.Glyph("warn"), blocked)))
	}
	if skipped > 0 {
		parts = append(parts, t.Paint(ToneAttention, fmt.Sprintf("%d skipped", skipped)))
	}
	parts = append(parts, t.Paint(ToneRunning, fmt.Sprintf("%d running", cn.running)), t.Paint(ToneFaint, fmt.Sprintf("%d waiting", cn.remaining)))
	return strings.Join(parts, "   ")
}

// richTaskRows are the enabled tasks: symbol, tool, task, and how it stands.
func (d *Dashboard) richTaskRows(t Theme) []string {
	var rows []string
	for i := range d.tasks {
		v := &d.tasks[i]
		if !v.enabled {
			continue
		}
		dur := ""
		if v.duration() > 0 {
			dur = " " + t.Paint(ToneFaint, v.duration().Round(time.Second).String())
		}
		why := clean(v.errMsg)
		if v.diag != "" {
			why += " - " + clean(v.diag)
		}
		var icon, state string
		switch {
		case v.manual:
			icon, state = t.Paint(ToneFaint, t.Glyph("dot")), t.Paint(ToneFaint, "by hand")
		case v.status == model.StatusRunning:
			icon, state = t.Paint(ToneRunning, t.Spinner(d.tick)), t.Paint(ToneRunning, "running")+dur
		case v.status == model.StatusCompleted:
			icon, state = t.Paint(ToneGood, t.Glyph("ok")), t.Paint(ToneGood, "completed")+dur
			if v.errMsg != "" {
				state += t.Paint(ToneInfo, " - note: "+clean(v.errMsg))
			}
		case v.status == model.StatusFailed || v.status == model.StatusTimeout:
			icon = t.Paint(ToneBad, t.Glyph("ko"))
			state = t.Paint(ToneBad, fmt.Sprintf("%s - exit %d - %s", strings.ToLower(string(v.status)), v.exitCode, why)) + dur
		case v.status == model.StatusCancelled:
			icon, state = t.Paint(ToneAttention, t.Glyph("ko")), t.Paint(ToneAttention, "cancelled - "+why)
		case v.status == model.StatusBlocked || v.status == model.StatusSkipped:
			icon, state = t.Paint(ToneAttention, t.Glyph("warn")), t.Paint(ToneAttention, strings.ToLower(string(v.status))+" - "+why)
		default:
			icon, state = t.Paint(ToneFaint, t.Glyph("dot")), t.Paint(ToneFaint, "waiting")
		}
		ell := t.Glyph("ellipsis")
		rows = append(rows, "  "+icon+" "+t.Bold(Pad(Fit(clean(v.toolName), 16, ell), 16))+" "+
			t.Paint(ToneInfo, Pad(Fit(clean(v.name), 20, ell), 20))+" "+state)
	}
	return rows
}

// richOutput is the last n lines of the output area: in Normal the running
// tool's lines and the notices, in Verbose and Debug every tool's lines.
func (d *Dashboard) richOutput(t Theme, n int) []string {
	if n <= 0 {
		return nil
	}
	focus := ""
	if cur := d.runningTask(); cur != nil {
		focus = cur.id
	} else {
		for i := len(d.feed) - 1; i >= 0; i-- {
			if !d.feed[i].notice {
				focus = d.feed[i].task
				break
			}
		}
	}
	var src []logLine
	for _, l := range d.feed {
		if d.mode == ModeNormal && !l.notice && l.task != focus {
			continue
		}
		src = append(src, l)
	}
	src = foldProgress(src)
	if len(src) > n {
		src = src[len(src)-n:]
	}
	ell := t.Glyph("ellipsis")
	var out []string
	for _, l := range src {
		var tag string
		switch {
		case l.notice:
			tag = Pad("", 12)
		case t.Unicode:
			tag = t.Tag(l.tool, t.Glyph("tag")+Pad(Fit(clean(l.tool), 11, ell), 11))
		default:
			tag = t.Tag(l.tool, Pad(Fit(clean(l.tool), 11, ell), 11)+"|")
		}
		text := clean(l.text)
		switch {
		case l.notice && l.stream == "stderr":
			text = t.Paint(ToneAttention, text)
		case l.notice:
			text = t.Paint(ToneFaint, text)
		case l.stream == "stderr":
			text = t.Paint(ToneAttention, "! "+text)
		default:
			text = t.Paint(ToneInfo, text)
		}
		if l.count > 1 {
			text += t.Paint(ToneFaint, fmt.Sprintf(" %s%d", map[bool]string{true: "×", false: "x"}[t.Unicode], l.count))
		}
		out = append(out, "  "+tag+" "+text)
	}
	return out
}

// needsYou is the card of the running interactive task's instructions, at most
// n lines; empty when no such task runs.
func (d *Dashboard) needsYou(t Theme, width, n int) []string {
	if d.instr == "" || n < 4 {
		return nil
	}
	tool := "A task"
	if i, ok := d.index[d.instrTask]; ok {
		tool = clean(d.tasks[i].toolName)
	}
	body := wrapWords("to do: "+clean(d.instr), max(width-4, 10))
	if room := n - 3; len(body) > room {
		missing := len(body) - (room - 1)
		body = append(body[:room-1], fmt.Sprintf("(%d more lines: enlarge the window)", missing))
	}
	return append([]string{""}, t.Card(tool+" needs you", ToneAttention, body)...)
}

package ui

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/model"
	"github.com/x0n1-nh/admuster/internal/output"
)

// relTo is path relative to the campaign folder when it is inside it.
func relTo(dir, path string) string {
	if rel, err := filepath.Rel(dir, path); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return path
}

// chunks cuts s into pieces of at most n characters (a path has no spaces to
// break at).
func chunks(s string, n int) []string {
	r := []rune(s)
	var out []string
	for len(r) > n {
		out = append(out, string(r[:n]))
		r = r[n:]
	}
	return append(out, string(r))
}

// richArchive is the archive line of the summary: format, check and a short
// fingerprint (the whole one is in the sidecar file).
func richArchive(t console.Theme, dir string, arch *output.ArchiveResult, partial bool) []string {
	format := "standard ZIP"
	if arch.Encrypted {
		format = "AES-256 ZIP (not Windows Explorer: use 7-Zip/WinZip)"
	}
	if partial {
		format += ", PARTIAL"
	}
	check := t.Paint(console.ToneGood, t.Glyph("ok")+" verified")
	if !arch.Verified {
		check = t.Paint(console.ToneBad, t.Glyph("ko")+" not verified")
	}
	sum := arch.SHA256
	if len(sum) > 16 {
		sum = sum[:8] + t.Glyph("ellipsis") + sum[len(sum)-8:]
	}
	lines := []string{t.KV("Archive", shown(relTo(dir, arch.Path)), 10),
		t.KV("", format+t.Paint(console.ToneFaint, " "+t.Glyph("dot")+" ")+check+t.Paint(console.ToneFaint, " "+t.Glyph("dot")+" sha256 "+sum+" (sidecar .sha256)"), 10)}
	if arch.Note != "" && !arch.Verified {
		lines = append(lines, t.KV("", t.Paint(console.ToneAttention, shown(arch.Note)), 10))
	}
	return lines
}

// richSummary is the end of a run in the rich style. False when plain.
func (a *App) richSummary(c *model.Campaign, layout output.Layout) bool {
	t, ok := a.p.themed()
	if !ok {
		return false
	}
	var total, done, failed, timeout, cancelled, blocked, pending, manual int
	var first, last time.Time
	for _, task := range c.Tasks {
		if !task.Enabled {
			continue
		}
		if !task.StartedAt.IsZero() && (first.IsZero() || task.StartedAt.Before(first)) {
			first = task.StartedAt
		}
		if task.FinishedAt.After(last) {
			last = task.FinishedAt
		}
		if task.Manual {
			manual++
			continue
		}
		total++
		switch task.Status {
		case model.StatusCompleted:
			done++
		case model.StatusFailed:
			failed++
		case model.StatusTimeout:
			timeout++
		case model.StatusCancelled:
			cancelled++
		case model.StatusSkipped, model.StatusBlocked:
			blocked++
		default:
			pending++
		}
	}
	W := max(t.Width, 40)
	tone := console.ToneAttention
	switch c.Status {
	case model.CampaignCompleted:
		tone = console.ToneGood
	case model.CampaignFailed:
		tone = console.ToneBad
	}
	head := "  " + t.Badge(tone, strings.ReplaceAll(string(c.Status), "_", " ")) + "  " + t.Bold(shown(c.Client+" / "+c.ID))
	if !first.IsZero() && last.After(first) {
		head += t.Paint(console.ToneFaint, "  "+t.Glyph("dot")+"  "+last.Sub(first).Round(time.Second).String())
	}
	fmt.Println()
	fmt.Println(t.Fit(head))
	sep := t.Paint(console.ToneFaint, "   ")
	count := func(n int, tone console.Tone, s string) string {
		if n == 0 {
			tone = console.ToneFaint
		}
		return t.Paint(tone, s)
	}
	parts := []string{count(done, console.ToneGood, fmt.Sprintf("%s %d done", t.Glyph("ok"), done)),
		count(failed, console.ToneBad, fmt.Sprintf("%s %d failed", t.Glyph("ko"), failed))}
	if timeout > 0 {
		parts = append(parts, t.Paint(console.ToneBad, fmt.Sprintf("%d timed out", timeout)))
	}
	if cancelled > 0 {
		parts = append(parts, t.Paint(console.ToneAttention, fmt.Sprintf("%d cancelled", cancelled)))
	}
	if blocked > 0 {
		parts = append(parts, t.Paint(console.ToneAttention, fmt.Sprintf("%s %d skipped/blocked", t.Glyph("warn"), blocked)))
	}
	if pending > 0 {
		parts = append(parts, t.Paint(console.ToneInfo, fmt.Sprintf("%d pending", pending)))
	}
	if manual > 0 {
		parts = append(parts, t.Paint(console.ToneInfo, fmt.Sprintf("%d by hand", manual)))
	}
	fmt.Println(t.Fit("  " + strings.Join(parts, sep)))
	fmt.Println(t.Fit(t.Paint(console.ToneInfo, fmt.Sprintf("  %d of %d finished, %d succeeded", done+failed+timeout+cancelled+blocked, total, done))))

	under := func(tone console.Tone, s string) {
		for _, l := range wrapKeepIndent("      "+s, W) {
			fmt.Println(t.Paint(tone, l))
		}
	}
	var issues []*model.Task
	for _, task := range c.Tasks {
		if task.Enabled && task.Error != "" && output.IsIssue(task.Status) {
			issues = append(issues, task)
		}
	}
	if len(issues) > 0 {
		fmt.Println()
		fmt.Println(t.Rule("Needs a look"))
		for _, task := range issues {
			icon, tone := t.Glyph("ko"), console.ToneBad
			if task.Status != model.StatusFailed && task.Status != model.StatusTimeout {
				icon, tone = t.Glyph("warn"), console.ToneAttention
			}
			fmt.Println(t.Fit("  " + t.Paint(tone, icon) + " " + t.Bold(shown(task.Name)) + t.Paint(console.ToneFaint, "  "+shown(task.ToolName)+"  ") +
				t.Paint(tone, strings.ToLower(string(task.Status)))))
			under(tone, shown(task.Error))
			if task.Diagnostic != "" {
				under(console.ToneInfo, "cause: "+shown(task.Diagnostic))
			}
			if ev := output.EvidencePaths(c.OutputDir, task); ev != "" {
				under(console.ToneFaint, "evidence: "+shown(strings.ReplaceAll(ev, "`", "")))
			}
		}
	}

	fmt.Println()
	fmt.Println(t.Rule("Files"))
	folder := chunks(shown(c.OutputDir), max(W-12, 10))
	fmt.Println("  " + t.KV("Folder", folder[0], 10))
	for _, more := range folder[1:] {
		fmt.Println("  " + t.KV("", more, 10))
	}
	fmt.Println(t.Fit("  " + t.KV("Summary", shown(relTo(c.OutputDir, layout.SummaryFile())), 10)))
	fmt.Println(t.Fit("  " + t.KV("Logs", shown(relTo(c.OutputDir, layout.LogsDir())), 10)))
	if a.archive != nil {
		for _, l := range richArchive(t, c.OutputDir, a.archive, a.archivePartial) {
			fmt.Println(t.Fit("  " + l))
		}
		a.archive = nil
	}
	if c.ProtectionOverridden() {
		fmt.Println(t.Fit(t.Paint(console.ToneAttention, "  "+t.Glyph("warn")+" Protection: OVERRIDE recorded for this campaign (see summary.md)")))
	}

	fmt.Println()
	fmt.Println(t.Rule("Next"))
	arrow := t.Paint(console.ToneAccent, t.Glyph("arrow"))
	if c.Status == model.CampaignInterrupted || c.Status == model.CampaignFailed || c.Status == model.CampaignCompletedWithErros {
		fmt.Println(t.Fit("  " + arrow + " Resume is available (main menu 2 -> Resume) to re-run failed/blocked/pending tasks"))
	}
	fmt.Println(t.Fit("  " + arrow + " Read summary.md in the campaign folder"))
	return true
}

// sayArchiveLeft says the archive kept for the summary when no summary follows.
func (a *App) sayArchiveLeft(c *model.Campaign) {
	t, rich := a.p.themed()
	if !rich || a.archive == nil {
		return
	}
	fmt.Println()
	for _, l := range richArchive(t, c.OutputDir, a.archive, a.archivePartial) {
		fmt.Println(l)
	}
	a.archive = nil
}

package ui

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/x0n1-nh/admuster/internal/console"
	"github.com/x0n1-nh/admuster/internal/integration"
	"github.com/x0n1-nh/admuster/internal/model"
)

// The title in block letters, two rows; drawn only where it fits.
var titleRows = [2][]string{
	{"▄▀█", "█▀▄", "█▀▄▀█", "█ █", "█▀ ", "▀█▀", "█▀▀", "█▀█"},
	{"█▀█", "█▄▀", "█ ▀ █", "█▄█", "▄█ ", " █ ", "██▄", "█▀▄"},
}

// startTitle is the program's name and what it is, for the top of the start
// screen.
func startTitle(t console.Theme, version, edition string) []string {
	var lines []string
	big := "  " + strings.Join(titleRows[0], " ")
	if t.Unicode && console.Width(big) <= t.Width {
		for _, row := range titleRows {
			lines = append(lines, "  "+t.Gradient(strings.Join(row, " ")))
		}
	} else {
		lines = append(lines, "  "+t.Gradient("== ADMUSTER =="))
	}
	sep := t.Paint(console.ToneFaint, map[bool]string{true: "  ·  ", false: "  -  "}[t.Unicode])
	what := t.Paint(console.ToneInfo, "Active Directory security assessment")
	which := t.Paint(console.ToneText, "v"+version)
	if edition != "" {
		which += sep + t.Paint(console.ToneIntegration, edition+" edition")
	}
	if one := "  " + what + sep + which; console.Width(one) <= t.Width {
		return append(lines, one)
	}
	return append(lines, "  "+what, "  "+which)
}

var paintedLine = regexp.MustCompile(`^((?:\x1b\[[0-9;]*m)+)(.*?)((?:\x1b\[[0-9;]*m)+)$`)

// guardBar puts a bar in the tone of the guard's result before each of its
// lines, wrapping a line too long for the screen; no word is cut.
func guardBar(t console.Theme, tone console.Tone) func(string) string {
	mark := t.Paint(tone, t.Glyph("tag")) + " "
	room := max(t.Width-2, 20)
	return func(line string) string {
		pre, body, post := "", line, ""
		if m := paintedLine.FindStringSubmatch(line); m != nil {
			pre, body, post = m[1], m[2], m[3]
		}
		parts := wrapKeepIndent(body, room)
		for i, p := range parts {
			if pre != "" {
				p = pre + p + post
			}
			parts[i] = mark + p
		}
		return strings.Join(parts, "\n")
	}
}

// wrapKeepIndent breaks s at spaces into lines of at most width characters;
// the next lines keep the first one's indent.
func wrapKeepIndent(s string, width int) []string {
	if console.Width(s) <= width {
		return []string{s}
	}
	indent := s[:len(s)-len(strings.TrimLeft(s, " "))]
	var lines []string
	cur := indent
	for _, w := range strings.Fields(s) {
		switch {
		case strings.TrimSpace(cur) == "":
			cur += w
		case console.Width(cur)+1+console.Width(w) <= width:
			cur += " " + w
		default:
			lines = append(lines, cur)
			cur = indent + w
		}
	}
	return append(lines, cur)
}

// toolsFound counts the tools whose program is on this machine, the tools that
// need one, and the integrations.
func (a *App) toolsFound() (found, total, integrations int) {
	tm := a.toolManager()
	for _, def := range a.Catalog.Tools {
		if def.Integration != nil {
			integrations++
		}
		if def.Executable == "" && def.Interpreter == "" {
			continue
		}
		total++
		if exe, err := tm.ResolveExecutable(def); err == nil && exe != "" {
			found++
		}
	}
	return found, total, integrations
}

// richBanner is the start screen's card about this machine.
func (a *App) richBanner(t console.Theme) {
	kv := func(k, v string) string { return t.KV(k, v, 11) }
	yes := func(ok bool, good, bad string) string {
		if ok {
			return t.Paint(console.ToneGood, good)
		}
		return t.Paint(console.ToneAttention, bad)
	}
	lines := []string{
		kv("Folder", a.Paths.Base),
		kv("Tools dir", a.Paths.ToolsDir),
		kv("Elevated", yes(a.Elevated, "yes", "no")+map[bool]string{true: "", false: t.Paint(console.ToneInfo, " (UAC asked when needed)")}[a.Elevated]),
		kv("Network", map[bool]string{true: t.Paint(console.ToneInfo, "offline"), false: t.Paint(console.ToneGood, "online")}[a.Config.OfflineMode]),
	}
	if a.Config.DemoMode {
		lines = append(lines, kv("Demo", t.Paint(console.ToneAttention, "on: simulated tools only, no real AD, no downloads")))
	}
	if r := a.protection; r != nil {
		v := yes(r.State == model.ProtectionInactive, string(r.State), string(r.State))
		if r.Override != nil {
			v += t.Paint(console.ToneAttention, ", override ("+r.Override.Method+"), recorded in each campaign")
		}
		lines = append(lines, kv("Antivirus", v))
	}
	found, total, integ := a.toolsFound()
	tools := fmt.Sprintf("%d of %d found", found, total)
	if integ > 0 {
		tools += t.Paint(console.ToneFaint, map[bool]string{true: " · ", false: " - "}[t.Unicode]) +
			t.Paint(console.ToneIntegration, fmt.Sprintf("%d integration%s", integ, map[bool]string{true: "", false: "s"}[integ == 1]))
	}
	lines = append(lines, kv("Tools", tools))
	fmt.Println()
	for _, l := range t.Card("This machine", console.ToneFaint, lines) {
		fmt.Println(l)
	}
	for _, w := range a.Catalog.Warnings {
		fmt.Println(t.Paint(console.ToneAttention, t.Fit("  ! "+integration.Printable(w))))
	}
}
